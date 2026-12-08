//! Read-only registry, SCM, filesystem and COM/WMI collectors. No command execution.
use super::snapshots::{Item, Snapshot, broad_exclusion};
use r13_model::{
    SecurityCheck, SecurityCheckState as State, SecurityEventKind as Kind, SecurityFlag as Flag,
    SecurityOrigin as Origin, SecurityStatus,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::WindowsFirewall::*;
use windows::Win32::System::Com::*;
use windows::Win32::System::Ole::{SafeArrayGetDim, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows::Win32::System::Registry::*;
use windows::Win32::System::Services::*;
use windows::Win32::System::Variant::*;
use windows::Win32::System::Wmi::*;
use windows::core::{BSTR, PCWSTR, PWSTR};

pub(super) fn fingerprint(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
/// Executable-only metadata; arguments never become a related-image string.
pub(super) fn executable_metadata(command: &str) -> Option<String> {
    let text = command.trim();
    if let Some(quoted) = text.strip_prefix('"') {
        return quoted.split('"').next().filter(|s| !s.is_empty()).map(String::from);
    }
    let lower = text.to_ascii_lowercase();
    let mut ends = vec![];
    for ext in [".exe", ".com", ".sys", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js"] {
        for (index, _) in lower.match_indices(ext) {
            let end = index + ext.len();
            if end == text.len() || text.as_bytes().get(end).is_some_and(u8::is_ascii_whitespace) {
                ends.push(end)
            }
        }
    }
    ends.into_iter().min().map(|end| text[..end].into())
}
pub(super) fn task_metadata(xml: &str) -> Result<Item, String> {
    use quick_xml::{Reader, events::Event};
    if xml.len() > 256 * 1024 {
        return Err("security.task_size".into());
    }
    let mut r = Reader::from_str(xml);
    r.config_mut().trim_text(true);
    r.config_mut().expand_empty_elements = true;
    let mut stack = Vec::new();
    let mut fields = BTreeMap::<String, String>::new();
    let mut actions = Vec::new();
    let mut nodes = 0;
    loop {
        match r.read_event().map_err(|_| "security.task_xml")? {
            Event::Start(e) => {
                nodes += 1;
                if nodes > 4096 || stack.len() > 32 {
                    return Err("security.task_size".into());
                }
                stack.push(String::from_utf8_lossy(e.local_name().as_ref()).into_owned());
            }
            Event::Text(t) => {
                if let Some(name) = stack.last()
                    && matches!(name.as_str(), "Command" | "Arguments" | "UserId" | "RunLevel")
                {
                    let text = t.xml_content().map_err(|_| "security.task_xml")?;
                    let value = fields.entry(name.clone()).or_default();
                    if value.len() + text.len() > 32768 {
                        return Err("security.task_size".into());
                    }
                    value.push_str(&text);
                }
            }
            Event::GeneralRef(t) => {
                if let Some(name) = stack.last()
                    && matches!(name.as_str(), "Command" | "Arguments" | "UserId" | "RunLevel")
                {
                    let reference = t.decode().map_err(|_| "security.task_xml")?;
                    let ch = t
                        .resolve_char_ref()
                        .map_err(|_| "security.task_xml")?
                        .or_else(|| match reference.as_ref() {
                            "amp" => Some('&'),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            _ => None,
                        })
                        .ok_or("security.task_xml")?;
                    fields.entry(name.clone()).or_default().push(ch);
                }
            }
            Event::End(e) => {
                if e.local_name().as_ref() == b"Exec" {
                    if actions.len() >= 32 {
                        return Err("security.capacity".into());
                    }
                    if let Some(command) = fields.remove("Command") {
                        actions.push((command, fields.remove("Arguments")));
                    }
                }
                stack.pop();
            }
            Event::DocType(_) => return Err("security.task_dtd".into()),
            Event::Eof => {
                if !stack.is_empty() {
                    return Err("security.task_xml".into());
                }
                break;
            }
            _ => {}
        }
    }
    if let Some(command) = fields.remove("Command") {
        actions.push((command, fields.remove("Arguments")));
    }
    let command = actions.first().and_then(|(image, _)| executable_metadata(image));
    let account = fields.remove("UserId").unwrap_or_default();
    let level = fields.remove("RunLevel").unwrap_or_default();
    let mut flags = vec![Flag::Autorun];
    if account.eq_ignore_ascii_case("SYSTEM") || account == "S-1-5-18" {
        flags.push(Flag::SystemAccount)
    }
    if level.eq_ignore_ascii_case("HighestAvailable") {
        flags.push(Flag::Elevated)
    }
    for (image, args) in &actions {
        flags.extend(r13_analytics::security::classify_launch(image, None, args.as_deref()).flags);
        let mut target = Item { value: String::new(), image: executable_metadata(image), flags: vec![] };
        enrich(&mut target);
        flags.extend(target.flags);
    }
    let mut result = item(
        format!(
            "sha256={};account={account};level={level};command={}",
            fingerprint(xml.as_bytes()),
            command.as_deref().unwrap_or("")
        ),
        command,
        flags,
    );
    result.flags.sort_by_key(|f| format!("{f:?}"));
    result.flags.dedup();
    Ok(result)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn err(e: windows::core::Error) -> String {
    format!("security.query_failed:{:08x}", e.code().0)
}

pub(super) struct Apartment;
impl Apartment {
    pub fn new() -> Result<Self, String> {
        // SAFETY: each defense thread initializes and owns its COM apartment.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok().map_err(err)?;
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: This thread successfully initialized this apartment and releases it once.
        unsafe { CoUninitialize() }
    }
}

pub(super) fn local_file_path(path: &Path) -> bool {
    let original = path.to_string_lossy();
    let text = original.strip_prefix(r"\\?\").unwrap_or(&original);
    let bytes = text.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
        || text[2..].contains(':')
        || text.contains('\0')
        || path.components().any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return false;
    }
    let root: Vec<u16> = text[..3].encode_utf16().chain(Some(0)).collect();
    // DRIVE_FIXED only: mapped network drives and device paths never reach file inspection.
    // SAFETY: The root is a NUL-terminated local drive root, alive for the call.
    (unsafe { windows::Win32::Storage::FileSystem::GetDriveTypeW(PCWSTR(root.as_ptr())) }) == 3
}
/// Holds local directory ancestors without write/delete sharing during inspection.
pub(crate) fn local_guard(path: &Path) -> Result<Vec<r13_winsec::OwnedHandle>, String> {
    use windows::Win32::Storage::FileSystem::*;
    if !local_file_path(path) {
        return Err("security.nonlocal_path".into());
    }
    let mut parents: Vec<_> = path.ancestors().skip(1).collect();
    parents.reverse();
    let mut handles = vec![];
    for parent in parents {
        let name = wide(&parent.to_string_lossy());
        // Parent handles stop a rename or reparse mutation while the descendant is inspected.
        // SAFETY: The NUL-terminated local path remains alive; read-only parent handles are owned below.
        let raw = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(err)?;
        // SAFETY: The successful call returned a newly owned valid kernel handle, released only by this wrapper.
        let handle = unsafe { r13_winsec::OwnedHandle::from_raw(raw) }.ok_or("security.query_failed")?;
        let mut attributes = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: The owned handle is live and the writable output has the exact declared structure size.
        unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw(),
                FileAttributeTagInfo,
                (&mut attributes as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(err)?;
        if attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err("security.nonlocal_path".into());
        }
        handles.push(handle);
    }
    Ok(handles)
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the registry handle returned by RegOpenKeyExW and closes it once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}
fn open(root: HKEY, path: &str, view: REG_SAM_FLAGS) -> Result<Option<Key>, String> {
    let mut key = HKEY::default();
    let path = wide(path);
    // SAFETY: The NUL-terminated path and writable out-handle are valid; access is read-only.
    let code = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), None, KEY_READ | view, &mut key) };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if code != ERROR_SUCCESS {
        return Err(format!("security.registry_read:{}", code.0));
    }
    Ok(Some(Key(key)))
}
pub(super) fn reg_values(root: HKEY, path: &str, view: REG_SAM_FLAGS) -> Result<BTreeMap<String, String>, String> {
    let Some(key) = open(root, path, view)? else { return Ok(BTreeMap::new()) };
    let mut out = BTreeMap::new();
    for i in 0..4096u32 {
        let mut name = vec![0u16; 16384];
        let mut n = name.len() as u32;
        let mut data = vec![0u8; 65536];
        let mut len = data.len() as u32;
        let mut ty = 0;
        // SAFETY: Name and byte buffers remain live and their writable lengths match their capacities.
        let code = unsafe {
            RegEnumValueW(
                key.0,
                i,
                Some(PWSTR(name.as_mut_ptr())),
                &mut n,
                None,
                Some(&mut ty),
                Some(data.as_mut_ptr()),
                Some(&mut len),
            )
        };
        if code == ERROR_NO_MORE_ITEMS {
            return Ok(out);
        }
        if code != ERROR_SUCCESS {
            return Err(format!("security.registry_read:{}", code.0));
        }
        let value = if ty == REG_DWORD.0 && len == 4 {
            u32::from_le_bytes(data[..4].try_into().unwrap_or_default()).to_string()
        } else if [REG_SZ.0, REG_EXPAND_SZ.0, REG_MULTI_SZ.0].contains(&ty) {
            let u: Vec<u16> =
                data[..len as usize].as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
            String::from_utf16_lossy(&u).trim_end_matches('\0').replace('\0', ";")
        } else {
            format!("type={ty};bytes={len}")
        };
        out.insert(String::from_utf16_lossy(&name[..n as usize]), value);
    }
    Err("security.capacity".into())
}
fn subkeys(root: HKEY, path: &str) -> Result<Vec<String>, String> {
    let Some(key) = open(root, path, KEY_WOW64_64KEY)? else { return Ok(vec![]) };
    let mut out = vec![];
    for i in 0..1024 {
        let mut name = vec![0u16; 256];
        let mut n = name.len() as u32;
        // SAFETY: The live registry key and name buffer are valid, with its exact writable capacity.
        let code = unsafe { RegEnumKeyExW(key.0, i, Some(PWSTR(name.as_mut_ptr())), &mut n, None, None, None, None) };
        if code == ERROR_NO_MORE_ITEMS {
            return Ok(out);
        }
        if code != ERROR_SUCCESS {
            return Err(format!("security.registry_read:{}", code.0));
        }
        out.push(String::from_utf16_lossy(&name[..n as usize]));
    }
    Err("security.capacity".into())
}
fn dword(path: &str, name: &str) -> Result<Option<u32>, String> {
    Ok(reg_values(HKEY_LOCAL_MACHINE, path, KEY_WOW64_64KEY)?.get(name).and_then(|x| x.parse().ok()))
}

struct Value(VARIANT);
impl Drop for Value {
    fn drop(&mut self) {
        // SAFETY: WMI initialized this owned VARIANT; its allocation is released once.
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}
fn scalar(v: &VARIANT) -> Option<String> {
    let mut buf = vec![0u16; 4096];
    // SAFETY: The input is a live initialized VARIANT and the UTF-16 output slice is writable.
    unsafe { VariantToString(v, &mut buf) }.ok()?;
    let n = buf.iter().position(|x| *x == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}
fn texts(v: &VARIANT) -> Result<Vec<String>, String> {
    // SAFETY: WMI owns and initializes the VARIANT; inspect the tag before its union member.
    unsafe {
        let inner = &v.Anonymous.Anonymous;
        let ty = inner.vt.0;
        if ty & VT_ARRAY.0 == 0 {
            if ty == VT_BSTR.0 {
                let text = &inner.Anonymous.bstrVal;
                if text.len() > 32768 {
                    return Err("security.capacity".into());
                }
                return Ok(vec![text.to_string()]);
            }
            return Ok(scalar(v).into_iter().collect());
        }
        let array = inner.Anonymous.parray;
        if array.is_null() || SafeArrayGetDim(array) != 1 {
            return Err("security.wmi_array".into());
        }
        let low = SafeArrayGetLBound(array, 1).map_err(err)?;
        let high = SafeArrayGetUBound(array, 1).map_err(err)?;
        if high.saturating_sub(low) > 4095 {
            return Err("security.capacity".into());
        }
        let mut out = vec![];
        for i in low..=high {
            let text = match ty & !VT_ARRAY.0 {
                n if n == VT_BSTR.0 => {
                    let mut text = BSTR::new();
                    SafeArrayGetElement(array, &i, (&mut text as *mut BSTR).cast()).map_err(err)?;
                    if text.len() > 2048 {
                        return Err("security.capacity".into());
                    }
                    text.to_string()
                }
                n if n == VT_I4.0 || n == VT_UI4.0 => {
                    let mut n = 0u32;
                    SafeArrayGetElement(array, &i, (&mut n as *mut u32).cast()).map_err(err)?;
                    n.to_string()
                }
                n if n == VT_UI1.0 => {
                    let mut n = 0u8;
                    SafeArrayGetElement(array, &i, (&mut n as *mut u8).cast()).map_err(err)?;
                    n.to_string()
                }
                _ => return Err("security.wmi_array_type".into()),
            };
            out.push(text)
        }
        Ok(out)
    }
}
pub(super) fn wmi(namespace: &str, query: &str, fields: &[&str]) -> Result<Vec<BTreeMap<String, Vec<String>>>, String> {
    // SAFETY: The current thread initialized COM and requests the documented local interface.
    let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(err)?;
    // SAFETY: The BSTR arguments live through this read-only local WMI connection; no credentials are supplied.
    let service = unsafe {
        locator.ConnectServer(
            &BSTR::from(namespace),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
            &BSTR::new(),
            None,
        )
    }
    .map_err(err)?;
    // SAFETY: The live WMI interface is COM-owned; default local credentials and impersonation level are explicit.
    unsafe {
        CoSetProxyBlanket(
            &service,
            10,
            0,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(err)?;
    // SAFETY: Live BSTR query arguments outlive the call and the read-only enumerator is COM-owned.
    let cursor = unsafe {
        service.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(query),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(err)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut out = vec![];
    while out.len() < 4096 {
        if Instant::now() >= deadline {
            return Err("security.wmi_timeout".into());
        }
        let mut objects = [None];
        let mut count = 0;
        // SAFETY: The live enumerator writes into one initialized object slot and its valid count pointer.
        let status = unsafe { cursor.Next(200, &mut objects, &mut count) };
        status.ok().map_err(err)?;
        if count == 0 {
            if status == windows::core::HRESULT(0x40004) {
                continue;
            }
            break;
        }
        let Some(object) = objects[0].take() else { continue };
        let mut row = BTreeMap::new();
        for field in fields {
            let name = wide(field);
            let mut value = Value(VARIANT::default());
            // SAFETY: The property name is NUL-terminated and the owned VARIANT output is initialized and writable.
            if unsafe { object.Get(PCWSTR(name.as_ptr()), 0, &mut value.0, None, None) }.is_ok() {
                row.insert((*field).into(), texts(&value.0)?);
            }
        }
        out.push(row)
    }
    if out.len() == 4096 {
        return Err("security.capacity".into());
    }
    Ok(out)
}
fn first(row: &BTreeMap<String, Vec<String>>, key: &str) -> Option<String> {
    row.get(key)?.first().cloned()
}
fn check(id: &str, value: Option<String>, enabled: impl FnOnce(&str) -> bool, reason: Option<String>) -> SecurityCheck {
    let state = match &value {
        Some(v) if enabled(v) => State::Enabled,
        Some(_) => State::Disabled,
        None => State::Unknown,
    };
    SecurityCheck { id: id.into(), state, value, reason }
}
fn truth(s: &str) -> bool {
    matches!(s.to_ascii_lowercase().as_str(), "true" | "-1" | "1")
}

fn audit_policy_result(information: Option<&[u32]>) -> Result<(), String> {
    let Some(information) = information.filter(|flags| !flags.is_empty()) else {
        return Err("security.query_failed".into());
    };
    if information.iter().all(|flags| flags & 1 != 0) { Ok(()) } else { Err("security.audit_unavailable".into()) }
}
/// Whether the subcategories supplying our Security records have success auditing.
pub(super) fn audit_coverage() -> Result<(), String> {
    #[repr(C)]
    struct Policy {
        subcategory: windows::core::GUID,
        information: u32,
        category: windows::core::GUID,
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn AuditQuerySystemPolicy(ids: *const windows::core::GUID, count: u32, policy: *mut *mut Policy) -> i32;
        fn AuditFree(buffer: *const std::ffi::c_void);
    }
    let ids = [
        0x0cce922b_69ae_11d9_bed3_505054503030,
        0x0cce9215_69ae_11d9_bed3_505054503030,
        0x0cce9235_69ae_11d9_bed3_505054503030,
        0x0cce9237_69ae_11d9_bed3_505054503030,
        0x0cce9211_69ae_11d9_bed3_505054503030,
    ]
    .map(windows::core::GUID::from_u128);
    let mut pointer = std::ptr::null_mut();
    // SAFETY: the API allocates `ids.len()` entries; read them while owned, then AuditFree once.
    if unsafe { AuditQuerySystemPolicy(ids.as_ptr(), ids.len() as u32, &mut pointer) } == 0 || pointer.is_null() {
        return audit_policy_result(None);
    }
    // SAFETY: The successful audit query allocated one policy record for each requested GUID.
    let information: Vec<_> =
        unsafe { std::slice::from_raw_parts(pointer, ids.len()) }.iter().map(|p| p.information).collect();
    // SAFETY: The successful audit query allocated this block and it is released exactly once after use.
    unsafe { AuditFree(pointer.cast()) };
    audit_policy_result(Some(&information))
}
pub(super) fn os_status() -> SecurityStatus {
    let mut checks = vec![];
    let fields = [
        "AMRunningMode",
        "AntivirusEnabled",
        "RealTimeProtectionEnabled",
        "BehaviorMonitorEnabled",
        "IsTamperProtected",
    ];
    let defender = wmi(r"ROOT\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus", &fields);
    let row = defender.as_ref().ok().and_then(|r| r.first());
    for (id, field) in [
        ("defender.active", "AMRunningMode"),
        ("defender.realtime", "RealTimeProtectionEnabled"),
        ("defender.behavior", "BehaviorMonitorEnabled"),
        ("defender.tamper", "IsTamperProtected"),
    ] {
        let value = row.and_then(|r| first(r, field));
        let reason = if value.is_none() {
            Some(defender.as_ref().err().cloned().unwrap_or_else(|| "security.not_available".into()))
        } else {
            None
        };
        checks.push(check(
            id,
            value,
            |s| if field == "AMRunningMode" { s.eq_ignore_ascii_case("normal") } else { truth(s) },
            reason,
        ));
    }
    let pref = wmi(
        r"ROOT\Microsoft\Windows\Defender",
        "SELECT * FROM MSFT_MpPreference",
        &[
            "ExclusionPath",
            "ExclusionExtension",
            "ExclusionProcess",
            "AttackSurfaceReductionRules_Ids",
            "AttackSurfaceReductionRules_Actions",
        ],
    );
    if let Some(row) = pref.as_ref().ok().and_then(|r| r.first()) {
        let broad: Vec<_> = ["ExclusionPath", "ExclusionExtension", "ExclusionProcess"]
            .iter()
            .flat_map(|k| row.get(*k).into_iter().flatten())
            .filter(|s| broad_exclusion(s))
            .cloned()
            .collect();
        checks.push(check(
            "defender.exclusions",
            Some(if broad.is_empty() { "narrow".into() } else { broad.join("; ") }),
            |s| s == "narrow",
            None,
        ));
        let ids = row.get("AttackSurfaceReductionRules_Ids").cloned().unwrap_or_default();
        let actions = row.get("AttackSurfaceReductionRules_Actions").cloned().unwrap_or_default();
        let pairs: Vec<_> = ids.iter().zip(&actions).map(|(id, a)| format!("{id}={a}")).collect();
        checks.push(SecurityCheck {
            id: "asr".into(),
            state: if actions.iter().any(|a| a == "1") { State::Enabled } else { State::Disabled },
            value: Some(pairs.join(";")),
            reason: None,
        });
    } else {
        for id in ["defender.exclusions", "asr"] {
            checks.push(check(
                id,
                None,
                truth,
                Some(pref.as_ref().err().cloned().unwrap_or_else(|| "security.not_available".into())),
            ));
        }
    }
    // SAFETY: The current thread initialized COM and requests the documented local interface.
    let policy: Result<INetFwPolicy2, _> = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) };
    for (id, profile) in [
        ("firewall.domain", NET_FW_PROFILE2_DOMAIN),
        ("firewall.private", NET_FW_PROFILE2_PRIVATE),
        ("firewall.public", NET_FW_PROFILE2_PUBLIC),
    ] {
        let value = policy
            .as_ref()
            .ok()
            // SAFETY: The COM policy interface is live and the profile constant is a documented read-only selector.
            .and_then(|p| unsafe { p.get_FirewallEnabled(profile) }.ok())
            .map(|v| if v.0 != 0 { "true" } else { "false" }.into());
        let missing = value.is_none();
        checks.push(check(id, value, truth, missing.then(|| "security.firewall_unavailable".into())));
    }
    let secure = dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
    let value = secure.as_ref().ok().copied().flatten().map(|v| v.to_string());
    let missing = value.is_none();
    checks.push(check("secure_boot", value, truth, missing.then(|| "security.not_available".into())));
    let guard = wmi(
        r"ROOT\Microsoft\Windows\DeviceGuard",
        "SELECT * FROM Win32_DeviceGuard",
        &["VirtualizationBasedSecurityStatus", "SecurityServicesRunning"],
    );
    let row = guard.as_ref().ok().and_then(|rows| rows.first());
    checks.push(check(
        "vbs",
        row.and_then(|r| first(r, "VirtualizationBasedSecurityStatus")),
        |s| s == "2",
        guard.as_ref().err().cloned(),
    ));
    for (id, n) in [("credential_guard", "1"), ("hvci", "2")] {
        let value = row
            .and_then(|r| r.get("SecurityServicesRunning"))
            .map(|values| if values.iter().any(|s| s == n) { "true" } else { "false" }.into());
        let missing = value.is_none();
        checks.push(check(id, value, truth, missing.then(|| "security.not_available".into())));
    }
    // RunAsPPL is configuration; retain that scope in the value instead of claiming current process protection.
    let lsa = dword(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
    let value = lsa.as_ref().ok().copied().flatten().map(|v| format!("configured:{v}"));
    let missing = value.is_none();
    checks.push(check(
        "lsa_protection",
        value,
        |s| s == "configured:1" || s == "configured:2",
        missing.then(|| "security.not_available".into()),
    ));
    SecurityStatus { updated_utc_ms: r13_winsec::clock::now().utc_ms, checks }
}

fn persistence(scope: &str, origin: Origin) -> Snapshot {
    Snapshot::new(scope, origin, Kind::PersistenceChanged)
}
fn target_image(command: &str) -> Option<PathBuf> {
    let text = command.trim();
    let target = if let Some(rest) = text.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let token = text.split_whitespace().next()?;
        if ![".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js"]
            .iter()
            .any(|ext| token.to_ascii_lowercase().ends_with(ext))
        {
            return None;
        }
        token
    };
    let path = PathBuf::from(target);
    local_file_path(&path).then_some(path)
}
fn enrich(item: &mut Item) {
    use std::os::windows::fs::MetadataExt;
    let Some(command) = &item.image else { return };
    let Some(path) = target_image(command) else { return };
    let text = path.to_string_lossy().to_lowercase();
    if text.contains("\\users\\") || text.contains("\\programdata\\") || text.contains("\\temp\\") {
        item.flags.push(Flag::UserWritable)
    }
    let Ok(_parents) = local_guard(&path) else { return };
    let Ok(_file) = r13_winsec::file::FileIdentityGuard::open(&path) else { return };
    let Ok(metadata) = std::fs::symlink_metadata(&path) else { return };
    if metadata.file_attributes() & 0x400 != 0 {
        return;
    }
    let newest = r13_model::filetime_to_unix_ms(metadata.creation_time().max(metadata.last_write_time()));
    let age = r13_winsec::clock::now().utc_ms.saturating_sub(newest);
    if (0..604_800_000).contains(&age) {
        item.flags.push(Flag::RecentFile)
    }
    type Cache = BTreeMap<String, (u64, u64, r13_model::SignatureState)>;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Cache>> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let fingerprint = (metadata.len(), metadata.last_write_time());
    let cached = cache
        .lock()
        .ok()
        .and_then(|c| c.get(&text).copied())
        .filter(|(size, write, _)| (*size, *write) == fingerprint)
        .map(|(_, _, s)| s);
    let signature = cached.unwrap_or_else(|| {
        let state = r13_winsec::file::identify(&text).signature;
        if let Ok(mut c) = cache.lock() {
            if c.len() >= 2048 {
                c.pop_first();
            }
            c.insert(text, (fingerprint.0, fingerprint.1, state));
        }
        state
    });
    match signature {
        r13_model::SignatureState::Unsigned => item.flags.push(Flag::Unsigned),
        r13_model::SignatureState::Untrusted => item.flags.push(Flag::Untrusted),
        _ => {}
    }
}
fn item(value: String, image: Option<String>, flags: Vec<Flag>) -> Item {
    let mut item = Item { value, image, flags };
    enrich(&mut item);
    item
}
pub(super) fn registry_snapshots() -> Vec<Snapshot> {
    let mut out = vec![];
    let mut roots = vec![(HKEY_LOCAL_MACHINE, "HKLM".into(), String::new())];
    match subkeys(HKEY_USERS, "") {
        Ok(keys) => {
            for sid in keys.into_iter().filter(|s| s.starts_with("S-1-") && !s.ends_with("_Classes")) {
                roots.push((HKEY_USERS, format!("HKU\\{sid}"), format!("{sid}\\")));
            }
        }
        Err(e) => {
            let mut s = persistence("run.profiles", Origin::RegistrySnapshot);
            s.errors.push(e);
            out.push(s)
        }
    }
    for (root, label, prefix) in roots {
        for (view, word) in [(KEY_WOW64_64KEY, "64"), (KEY_WOW64_32KEY, "32")] {
            for key in ["Run", "RunOnce"] {
                let path = format!("{prefix}Software\\Microsoft\\Windows\\CurrentVersion\\{key}");
                let mut s = persistence(&format!("{label}.{key}.{word}"), Origin::RegistrySnapshot);
                match reg_values(root, &path, view) {
                    Ok(values) => {
                        for (name, value) in values {
                            let image = target_image(&value).map(|p| p.to_string_lossy().into_owned());
                            let mut flags = vec![Flag::Autorun];
                            let executable =
                                image.as_deref().unwrap_or_else(|| value.split_whitespace().next().unwrap_or(""));
                            flags
                                .extend(r13_analytics::security::classify_launch(executable, None, Some(&value)).flags);
                            let metadata = format!(
                                "command_sha256={};target={}",
                                fingerprint(value.as_bytes()),
                                image.as_deref().unwrap_or("")
                            );
                            s.insert(format!("{label}\\{key}\\{name} [{word}]"), item(metadata, image, flags));
                        }
                    }
                    Err(e) => s.errors.push(e),
                }
                out.push(s)
            }
        }
    }
    out
}

pub(super) fn startup_snapshots() -> Vec<Snapshot> {
    let mut folders = vec![
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
    ];
    let mut errors = vec![];
    match subkeys(HKEY_USERS, "") {
        Ok(keys) => {
            for sid in keys.into_iter().filter(|s| s.starts_with("S-1-") && !s.ends_with("_Classes")) {
                let path = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
                match reg_values(HKEY_LOCAL_MACHINE, &path, KEY_WOW64_64KEY) {
                    Ok(v) => {
                        if let Some(profile) = v.get("ProfileImagePath") {
                            let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
                            let profile = profile.replace("%SystemDrive%", &drive).replace("%SYSTEMDRIVE%", &drive);
                            let shell_key =
                                format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
                            let configured = match reg_values(HKEY_USERS, &shell_key, KEY_WOW64_64KEY) {
                                Ok(values) => values.get("Startup").cloned(),
                                Err(e) => {
                                    errors.push(e);
                                    None
                                }
                            };
                            let startup = configured
                                .map(|p| {
                                    let appdata = format!(r"{profile}\AppData\Roaming");
                                    p.replace("%USERPROFILE%", &profile)
                                        .replace("%userprofile%", &profile)
                                        .replace("%APPDATA%", &appdata)
                                        .replace("%appdata%", &appdata)
                                })
                                .unwrap_or_else(|| {
                                    format!(r"{profile}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
                                });
                            folders.push(PathBuf::from(startup));
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        Err(e) => errors.push(e),
    }
    let mut out = vec![];
    for folder in folders {
        let mut s = persistence(&format!("startup:{}", folder.display()), Origin::RegistrySnapshot);
        files(&folder, &folder, false, 0, &mut s);
        out.push(s)
    }
    if !errors.is_empty() {
        let mut s = persistence("startup.profiles", Origin::RegistrySnapshot);
        s.errors = errors;
        out.push(s)
    }
    out
}
fn files(root: &Path, folder: &Path, recursive: bool, depth: usize, s: &mut Snapshot) {
    if !local_file_path(folder) {
        s.errors.push("security.nonlocal_path".into());
        return;
    }
    let _ancestors = match local_guard(folder) {
        Ok(g) => g,
        Err(e) => {
            s.errors.push(e);
            return;
        }
    };
    use std::os::windows::fs::MetadataExt;
    match std::fs::symlink_metadata(folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            s.errors.push("security.directory_read".into());
            return;
        }
        Ok(m) if m.file_attributes() & 0x400 != 0 => {
            s.errors.push("security.nonlocal_path".into());
            return;
        }
        _ => {}
    }
    let _parents = match local_guard(&folder.join(".")) {
        Ok(guard) => guard,
        Err(e) => {
            s.errors.push(e);
            return;
        }
    };
    if depth > 12 {
        s.errors.push("security.capacity".into());
        return;
    }
    let entries = match std::fs::read_dir(folder) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            s.errors.push("security.directory_read".into());
            return;
        }
    };
    for entry in entries {
        if s.items.len() >= 4096 {
            s.errors.push("security.capacity".into());
            break;
        }
        let Ok(entry) = entry else {
            s.errors.push("security.directory_read".into());
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            s.errors.push("security.file_read".into());
            continue;
        };
        if meta.file_attributes() & 0x400 != 0 {
            continue;
        }
        let path = entry.path();
        if meta.is_dir() {
            if recursive {
                files(root, &path, true, depth + 1, s)
            }
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
        let value = if s.origin == Origin::TaskSnapshot {
            match r13_winsec::file::read_regular(&path, 256 * 1024) {
                Ok(Some(bytes)) => {
                    let xml = if bytes.starts_with(&[0xff, 0xfe]) {
                        if bytes.len() % 2 != 0 {
                            s.errors.push("security.task_encoding".into());
                            continue;
                        }
                        let u: Vec<_> =
                            bytes[2..].as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
                        match String::from_utf16(&u) {
                            Ok(s) => s,
                            Err(_) => {
                                s.errors.push("security.task_encoding".into());
                                continue;
                            }
                        }
                    } else {
                        match String::from_utf8(bytes) {
                            Ok(s) => s,
                            Err(_) => {
                                s.errors.push("security.task_encoding".into());
                                continue;
                            }
                        }
                    };
                    match task_metadata(&xml) {
                        Ok(item) => item,
                        Err(e) => {
                            s.errors.push(e);
                            continue;
                        }
                    }
                }
                _ => {
                    s.errors.push("security.task_read".into());
                    continue;
                }
            }
        } else {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            let image = matches!(ext.as_str(), "exe" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "js")
                .then(|| path.to_string_lossy().into_owned());
            item(format!("bytes={};modified={}", meta.len(), meta.last_write_time()), image, vec![Flag::Autorun])
        };
        s.insert(format!("{}\\{relative}", s.scope), value);
    }
}
pub(super) fn task_snapshot() -> Snapshot {
    let mut s = persistence("tasks", Origin::TaskSnapshot);
    let root =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())).join(r"System32\Tasks");
    files(&root, &root, true, 0, &mut s);
    s
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: This wrapper exclusively owns the valid SCM/service handle and releases it once.
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}
pub(super) fn service_snapshot() -> Snapshot {
    let mut s = persistence("scm", Origin::ServiceSnapshot);
    // SAFETY: Null server/database select the local SCM; the requested rights only enumerate and query.
    let manager = match unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT)
    } {
        Ok(h) => Service(h),
        Err(e) => {
            s.errors.push(err(e));
            return s;
        }
    };
    // EnumServicesStatusEx RPC buffers are limited to 256 KiB on supported Windows.
    let mut buffer = vec![0u64; 256 * 1024 / 8];
    let mut needed = 0;
    let mut returned = 0;
    let mut resume = 0;
    // SAFETY: The aligned allocation is live and this mutable byte slice spans its exact capacity.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), buffer.len() * 8) };
    // SAFETY: The aligned writable byte buffer and initialized out-counters remain live for the call.
    if let Err(e) = unsafe {
        EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            Some(bytes),
            &mut needed,
            &mut returned,
            Some(&mut resume),
            PCWSTR::null(),
        )
    } {
        s.errors.push(err(e));
        return s;
    }
    if returned as usize > 4096 || returned as usize * size_of::<ENUM_SERVICE_STATUS_PROCESSW>() > buffer.len() * 8 {
        s.errors.push("security.capacity".into());
        return s;
    }
    // SAFETY: Enumeration initialized this many aligned records, whose total size was checked above.
    let entries = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), returned as usize)
    };
    s.partial_entries = true;
    for entry in entries {
        // SAFETY: The successful SCM enumeration returned this NUL-terminated name inside its live buffer.
        let Ok(name) = (unsafe { entry.lpServiceName.to_string() }) else { continue };
        let name_w = wide(&name);
        // SAFETY: The SCM handle is live and the NUL-terminated service name outlives this query-only open.
        let handle = match unsafe { OpenServiceW(manager.0, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_CONFIG) } {
            Ok(h) => Service(h),
            Err(e) => {
                s.errors.push(err(e));
                s.insert(
                    format!("service:{name}"),
                    Item { value: "configuration=unknown".into(), image: None, flags: vec![Flag::Autorun] },
                );
                continue;
            }
        };
        let mut needed = 0;
        // SAFETY: The live service handle is queried with either a size probe or its bounded aligned writable buffer.
        let _ = unsafe { QueryServiceConfigW(handle.0, None, 0, &mut needed) };
        if needed == 0 || needed > 65536 {
            s.errors.push("security.service_config".into());
            s.insert(
                format!("service:{name}"),
                Item { value: "configuration=unknown".into(), image: None, flags: vec![Flag::Autorun] },
            );
            continue;
        }
        let mut config = vec![0u64; (needed as usize).div_ceil(8)];
        let ptr = config.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: The live service handle is queried with either a size probe or its bounded aligned writable buffer.
        if let Err(e) = unsafe { QueryServiceConfigW(handle.0, Some(ptr), needed, &mut needed) } {
            s.errors.push(err(e));
            s.insert(
                format!("service:{name}"),
                Item { value: "configuration=unknown".into(), image: None, flags: vec![Flag::Autorun] },
            );
            continue;
        }
        // SAFETY: The successful configuration query initialized this aligned structure inside the live buffer.
        let c = unsafe { &*ptr };
        // SAFETY: The successful configuration query supplied this string inside its still-live buffer.
        let image = unsafe { c.lpBinaryPathName.to_string() }.unwrap_or_default();
        // SAFETY: The successful configuration query supplied this optional string inside its still-live buffer.
        let account = unsafe { c.lpServiceStartName.to_string() }.unwrap_or_default();
        let mut flags = vec![Flag::Autorun];
        if account.eq_ignore_ascii_case("LocalSystem") {
            flags.push(Flag::SystemAccount)
        }
        let target = target_image(&image).map(|p| p.to_string_lossy().into_owned()).or_else(|| {
            if c.dwServiceType == SERVICE_KERNEL_DRIVER || c.dwServiceType == SERVICE_FILE_SYSTEM_DRIVER {
                Some(image.clone())
            } else {
                None
            }
        });
        if let Some(target) = &target {
            flags.extend(r13_analytics::security::classify_launch(target, None, Some(&image)).flags);
        }
        s.insert(
            format!("service:{name}"),
            item(
                format!(
                    "type={};start={};account={account};command_sha256={};image={}",
                    c.dwServiceType.0,
                    c.dwStartType.0,
                    fingerprint(image.as_bytes()),
                    target.as_deref().unwrap_or("")
                ),
                target,
                flags,
            ),
        );
    }
    s
}
pub(super) fn wmi_snapshot() -> Snapshot {
    let mut s = persistence("wmi.subscription", Origin::WmiSnapshot);
    for class in ["__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer", "__FilterToConsumerBinding"]
    {
        match wmi(
            r"ROOT\subscription",
            &format!("SELECT * FROM {class}"),
            &[
                "__RELPATH",
                "Name",
                "Query",
                "CommandLineTemplate",
                "ExecutablePath",
                "ScriptingEngine",
                "ScriptText",
                "Filter",
                "Consumer",
            ],
        ) {
            Ok(rows) => {
                for mut row in rows {
                    let key = first(&row, "__RELPATH")
                        .unwrap_or_else(|| format!("{class}:{}", first(&row, "Name").unwrap_or_default()));
                    let command = first(&row, "CommandLineTemplate");
                    row.remove("CommandLineTemplate");
                    if let Some(script) = row.remove("ScriptText") {
                        row.insert("ScriptSHA256".into(), vec![fingerprint(script.join("").as_bytes())]);
                    }
                    let image = first(&row, "ExecutablePath").or_else(|| {
                        command.as_deref().and_then(target_image).map(|p| p.to_string_lossy().into_owned())
                    });
                    let mut flags = vec![Flag::Autorun];
                    if row.contains_key("ScriptingEngine") {
                        flags.push(Flag::ScriptHost)
                    }
                    if let Some(command) = command {
                        row.insert("CommandTemplateSHA256".into(), vec![fingerprint(command.as_bytes())]);
                        if let Some(image) = &image {
                            flags.extend(r13_analytics::security::classify_launch(image, None, Some(&command)).flags)
                        }
                    }
                    let value = serde_json::to_string(&row).unwrap_or_default();
                    s.insert(format!("wmi:{key}"), item(value, image, flags));
                }
            }
            Err(e) => s.errors.push(e),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_disabled_is_distinct_from_an_unavailable_policy_query() {
        assert_eq!(audit_policy_result(Some(&[1, 3, 1, 1, 1])), Ok(()));
        assert_eq!(audit_policy_result(Some(&[1, 4, 1, 1, 1])), Err("security.audit_unavailable".into()));
        assert_eq!(audit_policy_result(None), Err("security.query_failed".into()));
        assert_eq!(audit_policy_result(Some(&[])), Err("security.query_failed".into()));
    }
    #[test]
    fn task_metadata_retains_target_and_privileges_without_argument_contents() {
        let xml = r#"<Task><Principals><Principal><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><Exec><Command>C:\Users\Public\tool.exe</Command><Arguments>--password PRIVATE_CANARY</Arguments></Exec></Actions></Task>"#;
        let result = task_metadata(xml).unwrap();
        assert!(result.flags.contains(&Flag::SystemAccount));
        assert!(result.flags.contains(&Flag::Elevated));
        assert!(result.flags.contains(&Flag::UserWritable));
        assert_eq!(result.image.as_deref(), Some(r"C:\Users\Public\tool.exe"));
        assert!(!result.value.contains("PRIVATE_CANARY"));
        assert!(result.value.contains("sha256="));
    }
    #[test]
    fn task_dtd_and_remote_file_targets_are_rejected_for_inspection() {
        assert!(task_metadata("<!DOCTYPE Task><Task/>").is_err());
        assert!(!local_file_path(Path::new(r"\\server\share\evil.exe")));
        assert!(target_image(r"\\server\share\evil.exe").is_none());
        assert!(target_image(r"C:\x.exe:stream").is_none());
    }
}
