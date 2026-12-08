//! Sampled LSASS handle grants. No target memory is read and no foreign handle is duplicated.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::mem::{size_of, transmute};

use r13_model::{ProcessKey, SecurityEvent, SecurityEventKind, SecurityFlag, SecurityOrigin};
use r13_winsec::handle::OwnedHandle;
use windows::Win32::Foundation::{FILETIME, HANDLE};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

const PROCESS_INFORMATION: u32 = 5;
const EXTENDED_HANDLES: u32 = 64;
const LENGTH_MISMATCH: i32 = 0xc0000004u32 as i32;
const MAX_HANDLES: usize = 500_000;
const MAX_TRACKED: usize = 4_096;
const MAX_EVENTS: usize = 256;
const VM_READ: u32 = 0x0010;
const VM_WRITE: u32 = 0x0020;
const VM_OPERATION: u32 = 0x0008;
const CREATE_THREAD: u32 = 0x0002;
const DUP_HANDLE: u32 = 0x0040;
const DANGEROUS: u32 = VM_READ | VM_WRITE | VM_OPERATION | CREATE_THREAD | DUP_HANDLE;

type QuerySystem = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct HandleEntry {
    object: usize,
    owner: usize,
    handle: usize,
    access: u32,
    trace: u16,
    object_type: u16,
    attributes: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: usize,
}

// Prefix of SYSTEM_PROCESS_INFORMATION through UniqueProcessId. Only these
// bounded, validated fields are interpreted; the variable thread tail is skipped.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct ProcessPrefix {
    next: u32,
    threads: u32,
    private_working_set: i64,
    hard_faults: u32,
    high_watermark: u32,
    cycle_time: u64,
    created: i64,
    user_time: i64,
    kernel_time: i64,
    image: UnicodeString,
    priority: i32,
    pid: usize,
}

#[derive(Debug)]
struct NativeBuffer {
    words: Vec<usize>,
    used: usize,
}

impl NativeBuffer {
    fn bytes(&self) -> &[u8] {
        // SAFETY: every byte of the initialized allocation is readable, and
        // used was checked against the allocation by query_information.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.used) }
    }
}

fn resolve_query() -> Result<QuerySystem, String> {
    let dll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    // SAFETY: both names are terminated; ntdll is already loaded for this process.
    let module = unsafe { GetModuleHandleW(dll.as_ptr()) };
    if module.is_null() {
        return Err("process_access.ntdll_unavailable".into());
    }
    // SAFETY: module remains loaded for the process lifetime; export name is terminated.
    let address = unsafe { GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast()) };
    if address.is_null() {
        return Err("process_access.query_unsupported".into());
    }
    // SAFETY: this named ntdll export has the documented NTAPI signature above.
    Ok(unsafe { transmute::<*mut c_void, QuerySystem>(address) })
}

fn query_information(query: QuerySystem, class: u32, max: usize) -> Result<NativeBuffer, String> {
    let mut capacity = 256 * 1024usize;
    for _ in 0..8 {
        if capacity > max {
            return Err("process_access.snapshot_capacity".into());
        }
        let mut words = vec![0usize; capacity.div_ceil(size_of::<usize>())];
        let bytes = words.len() * size_of::<usize>();
        let mut needed = 0;
        // SAFETY: words is an aligned writable initialized buffer of bytes bytes;
        // needed is writable and the function pointer was resolved by name.
        let status = unsafe { query(class, words.as_mut_ptr().cast(), bytes as u32, &mut needed) };
        if status == LENGTH_MISMATCH {
            capacity = (needed as usize).max(capacity.saturating_mul(2));
            continue;
        }
        if status < 0 {
            return Err(format!("process_access.ntstatus_{:08x}", status as u32));
        }
        let used = needed as usize;
        if used == 0 || used > bytes {
            return Err("process_access.invalid_snapshot_length".into());
        }
        return Ok(NativeBuffer { words, used });
    }
    Err("process_access.snapshot_unstable".into())
}

fn read_value<T: Copy>(bytes: &[u8], at: usize) -> Result<T, String> {
    let end = at.checked_add(size_of::<T>()).ok_or("process_access.invalid_snapshot")?;
    let source = bytes.get(at..end).ok_or("process_access.invalid_snapshot")?;
    // SAFETY: the complete object representation is within source, T is an
    // integer-only C layout used above, and read_unaligned imposes no alignment.
    Ok(unsafe { source.as_ptr().cast::<T>().read_unaligned() })
}

fn handle_entries(buffer: &NativeBuffer) -> Result<Vec<HandleEntry>, String> {
    let bytes = buffer.bytes();
    let count: usize = read_value(bytes, 0)?;
    let header = 2 * size_of::<usize>();
    if count > MAX_HANDLES || count > bytes.len().saturating_sub(header) / size_of::<HandleEntry>() {
        return Err("process_access.invalid_handle_count".into());
    }
    (0..count).map(|i| read_value(bytes, header + i * size_of::<HandleEntry>())).collect()
}

fn process_entries(buffer: &NativeBuffer) -> Result<BTreeMap<u32, (ProcessKey, String)>, String> {
    let bytes = buffer.bytes();
    let base = bytes.as_ptr() as usize;
    let mut offset = 0;
    let mut entries = BTreeMap::new();
    for _ in 0..65_536 {
        let entry: ProcessPrefix = read_value(bytes, offset)?;
        let pid = u32::try_from(entry.pid).map_err(|_| "process_access.invalid_pid")?;
        if pid != 0 && pid & 3 == 0 && entry.created > 0 {
            let name = if entry.image.length == 0 {
                String::new()
            } else {
                let length = entry.image.length as usize;
                if length & 1 != 0 || entry.image.length > entry.image.maximum_length {
                    return Err("process_access.invalid_process_name".into());
                }
                let start = entry.image.buffer.checked_sub(base).ok_or("process_access.invalid_process_name")?;
                let end = start.checked_add(length).ok_or("process_access.invalid_process_name")?;
                let raw = bytes.get(start..end).ok_or("process_access.invalid_process_name")?;
                let wide: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|pair| u16::from_ne_bytes(*pair)).collect();
                String::from_utf16_lossy(&wide)
            };
            entries.insert(pid, (ProcessKey::new(pid, entry.created as u64), name));
        }
        if entry.next == 0 {
            return Ok(entries);
        }
        if (entry.next as usize) < size_of::<ProcessPrefix>() {
            return Err("process_access.invalid_process_chain".into());
        }
        offset = offset.checked_add(entry.next as usize).ok_or("process_access.invalid_process_chain")?;
    }
    Err("process_access.process_capacity".into())
}

fn key_through(handle: HANDLE, pid: u32) -> Result<ProcessKey, String> {
    let (mut created, mut exited, mut kernel, mut user) =
        (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: handle is kept open by Sampler and every out pointer is valid.
    unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }
        .map_err(|error| format!("process_access.creation_{:08x}", error.code().0 as u32))?;
    let created = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if created == 0 {
        return Err("process_access.unknown_target_instance".into());
    }
    Ok(ProcessKey::new(pid, created))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Grant {
    owner: ProcessKey,
    handle: usize,
    access: u32,
}

/// Bounded sampler. The first complete sample establishes a quiet baseline.
#[derive(Debug)]
pub struct Sampler {
    query: QuerySystem,
    target: OwnedHandle,
    target_key: ProcessKey,
    target_image: String,
    previous: Option<BTreeSet<Grant>>,
    lost: u64,
    unattributed: usize,
}

impl Sampler {
    /// Pins the real system LSASS process using query-only access.
    pub fn new() -> Result<Self, String> {
        let query = resolve_query()?;
        let processes = process_entries(&query_information(query, PROCESS_INFORMATION, 16 * 1024 * 1024)?)?;
        let mut candidates = processes.values().filter(|(_, name)| name.eq_ignore_ascii_case("lsass.exe"));
        let target_key = candidates.next().map(|(key, _)| *key).ok_or("process_access.lsass_not_found")?;
        if candidates.next().is_some() {
            return Err("process_access.ambiguous_lsass".into());
        }
        // SAFETY: the PID came from the native process table and access is query-only.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, target_key.pid) }
            .map_err(|error| format!("process_access.target_open_{:08x}", error.code().0 as u32))?;
        // SAFETY: OpenProcess returned a fresh handle owned here.
        let target = unsafe { OwnedHandle::from_raw(raw) }.ok_or("process_access.invalid_target_handle")?;
        if key_through(target.as_raw(), target_key.pid)? != target_key {
            return Err("process_access.target_reused".into());
        }
        let mut image = vec![0u16; 32_768];
        let mut length = image.len() as u32;
        // SAFETY: target is live and image is writable for length UTF-16 units.
        unsafe {
            QueryFullProcessImageNameW(target.as_raw(), PROCESS_NAME_WIN32, PWSTR(image.as_mut_ptr()), &mut length)
        }
        .map_err(|error| format!("process_access.target_image_{:08x}", error.code().0 as u32))?;
        let target_image =
            String::from_utf16_lossy(image.get(..length as usize).ok_or("process_access.target_image_length")?);
        let mut windows = [0u16; 32_768];
        // SAFETY: windows is a writable buffer of the supplied length.
        let length = unsafe { GetWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
        if length == 0 || length >= windows.len() {
            return Err("process_access.windows_directory_unavailable".into());
        }
        let expected = format!("{}\\System32\\lsass.exe", String::from_utf16_lossy(&windows[..length]));
        if !target_image.eq_ignore_ascii_case(&expected) {
            return Err("process_access.target_identity_mismatch".into());
        }
        Ok(Self { query, target, target_key, target_image, previous: None, lost: 0, unattributed: 0 })
    }

    /// Metadata for diagnostics, including grants whose owner could not be pinned to an instance.
    pub fn detail(&self) -> String {
        format!("5s handle samples; target={}; unattributed={}", self.target_key.pid, self.unattributed)
    }

    /// Known findings omitted by the output cap since the previous call.
    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.lost)
    }

    /// Reads one sample. Exact owner keys must agree before and after the handle snapshot.
    pub fn poll(&mut self) -> Result<Vec<SecurityEvent>, String> {
        let before = process_entries(&query_information(self.query, PROCESS_INFORMATION, 16 * 1024 * 1024)?)?;
        let handles = handle_entries(&query_information(self.query, EXTENDED_HANDLES, 32 * 1024 * 1024)?)?;
        let after = process_entries(&query_information(self.query, PROCESS_INFORMATION, 16 * 1024 * 1024)?)?;
        // SAFETY: no pointers or owned resources are involved.
        let our_pid = unsafe { GetCurrentProcessId() } as usize;
        let anchor = handles
            .iter()
            .find(|entry| entry.owner == our_pid && entry.handle == self.target.as_raw().0 as usize)
            .copied()
            .ok_or("process_access.target_handle_missing")?;
        if anchor.object == 0 || anchor.object_type == 0 {
            return Err("process_access.object_unavailable".into());
        }
        self.unattributed = 0;
        let mut current = BTreeSet::new();
        for entry in handles {
            if entry.object != anchor.object || entry.object_type != anchor.object_type || entry.access & DANGEROUS == 0
            {
                continue;
            }
            let Ok(pid) = u32::try_from(entry.owner) else { continue };
            if pid == self.target_key.pid || entry.owner == our_pid {
                continue;
            }
            let Some((owner, _)) =
                before.get(&pid).filter(|(key, _)| after.get(&pid).is_some_and(|(other, _)| other == key))
            else {
                self.unattributed += 1;
                continue;
            };
            current.insert(Grant { owner: *owner, handle: entry.handle, access: entry.access });
            if current.len() > MAX_TRACKED {
                return Err("process_access.grant_capacity".into());
            }
        }
        let events = self.compare(current);
        Ok(events)
    }

    fn compare(&mut self, current: BTreeSet<Grant>) -> Vec<SecurityEvent> {
        let grouped = new_grants(&mut self.previous, current);
        let mut events = Vec::new();
        for ((owner, access), count) in grouped {
            if events.len() >= MAX_EVENTS {
                self.lost = self.lost.saturating_add(u64::from(count));
                continue;
            }
            let mut event =
                SecurityEvent::new(SecurityEventKind::ProcessAccess, &self.target_image, SecurityOrigin::HandleSample);
            event.process = Some(owner);
            event.after =
                Some(format!("granted_access=0x{access:08x};target_pid={};sampled=true", self.target_key.pid));
            event.related_image = Some(self.target_image.clone());
            event.flags = vec![SecurityFlag::DangerousAccess, SecurityFlag::LsassTarget];
            if access & VM_READ != 0 {
                event.flags.push(SecurityFlag::Read);
            }
            if access & (VM_WRITE | VM_OPERATION | CREATE_THREAD) != 0 {
                event.flags.push(SecurityFlag::Write);
            }
            event.count = count;
            events.push(event);
        }
        events
    }
}

fn new_grants(previous: &mut Option<BTreeSet<Grant>>, current: BTreeSet<Grant>) -> BTreeMap<(ProcessKey, u32), u32> {
    let mut grouped = BTreeMap::new();
    if let Some(previous) = previous {
        for grant in current.difference(previous) {
            *grouped.entry((grant.owner, grant.access)).or_default() += 1;
        }
    }
    *previous = Some(current);
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_layout_matches_extended_handle_abi() {
        assert_eq!(size_of::<HandleEntry>(), if size_of::<usize>() == 8 { 40 } else { 28 });
        assert_eq!(std::mem::offset_of!(ProcessPrefix, created), 32);
        assert_eq!(std::mem::offset_of!(ProcessPrefix, image), 56);
    }

    #[test]
    fn malformed_or_truncated_tables_are_not_empty_success() {
        let buffer = NativeBuffer { words: vec![usize::MAX, 0, 0], used: 3 * size_of::<usize>() };
        assert!(handle_entries(&buffer).is_err());
        let buffer = NativeBuffer { words: vec![0], used: 1 };
        assert!(process_entries(&buffer).is_err());
    }

    #[test]
    fn baseline_repeated_grants_and_query_only_access_do_not_alert() {
        let grant = Grant { owner: ProcessKey::new(100, 7), handle: 8, access: VM_READ };
        let mut previous = None;
        assert!(new_grants(&mut previous, BTreeSet::from([grant])).is_empty());
        assert!(new_grants(&mut previous, BTreeSet::from([grant])).is_empty());
        assert_eq!(0x1000 & DANGEROUS, 0, "limited query access is not a dangerous grant");
        assert_eq!(0x00100000 & DANGEROUS, 0, "synchronization alone is not a dangerous grant");
    }

    #[test]
    fn new_handles_are_grouped_but_access_upgrade_and_pid_reuse_are_new() {
        let owner = ProcessKey::new(100, 7);
        let grant = Grant { owner, handle: 8, access: VM_READ };
        let mut previous = Some(BTreeSet::new());
        let grouped = new_grants(&mut previous, BTreeSet::from([grant, Grant { handle: 12, ..grant }]));
        assert_eq!(grouped.get(&(owner, VM_READ)), Some(&2));
        let upgraded = Grant { access: VM_READ | VM_WRITE, ..grant };
        assert_eq!(new_grants(&mut previous, BTreeSet::from([upgraded])).get(&(owner, upgraded.access)), Some(&1));
        let reused = Grant { owner: ProcessKey::new(100, 9), ..upgraded };
        assert_eq!(new_grants(&mut previous, BTreeSet::from([reused])).get(&(reused.owner, reused.access)), Some(&1));
        assert!(new_grants(&mut previous, BTreeSet::new()).is_empty());
        assert_eq!(new_grants(&mut previous, BTreeSet::from([reused])).get(&(reused.owner, reused.access)), Some(&1));
    }

    #[test]
    fn process_query_is_metadata_only_and_snapshot_is_bounded() {
        let query = resolve_query().expect("ntdll export");
        let buffer =
            query_information(query, PROCESS_INFORMATION, 16 * 1024 * 1024).expect("read-only process metadata");
        let entries = process_entries(&buffer).expect("validated process table");
        // SAFETY: plain call, no pointers.
        let pid = unsafe { GetCurrentProcessId() };
        assert!(entries.get(&pid).is_some_and(|(key, _)| key.is_exact()));
    }

    #[test]
    fn read_only_lsass_sample_reports_success_or_a_precise_failure() {
        match Sampler::new() {
            Ok(mut sampler) => match sampler.poll() {
                Ok(events) => {
                    eprintln!("process_access read-only smoke: {}", sampler.detail());
                    assert!(events.is_empty(), "baseline must never become a new grant");
                }
                Err(reason) => {
                    eprintln!("process_access read-only smoke unavailable: {reason}");
                    assert!(reason.starts_with("process_access."));
                }
            },
            Err(reason) => {
                eprintln!("process_access read-only smoke unavailable: {reason}");
                assert!(reason.starts_with("process_access."));
            }
        }
    }
}
