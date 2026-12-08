//! Native, content-bound notification exceptions. They never change service policy or enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};

use r13_model::{BootId, JournalRecord, ObservationKind, RecordBody, SecurityEventKind, ServerMessage};
use r13_winsec::file::{read_regular, replace_file};
use r13_winsec::handle::LocalMem;
use r13_winsec::security::{SID_BUILTIN_ADMINISTRATORS, SID_LOCAL_SYSTEM, SecurityDescriptor};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED,
};
use windows::Win32::Storage::FileSystem::GetDriveTypeW;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath};
use windows::core::{PCWSTR, PWSTR};

use crate::bridge::LinkState;
use crate::link::{Audience, HostEvent, PageId};

const FILE_NAME: &str = "security-alerts.json";
const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_RULES: usize = 256;
const MAX_RECORDS: usize = 256;
const TTL_MS: i64 = 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS: i64 = 5_000;

/// An exact kind, executable content and location, with a bounded lifetime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityMute {
    pub kind: SecurityEventKind,
    pub sha256: String,
    pub path: String,
    pub expires_utc_ms: i64,
}

impl SecurityMute {
    /// Stable identifier used only to remove this exact exception.
    pub fn key(&self) -> String {
        let kind = serde_json::to_string(&self.kind).expect("security kind serialization");
        format!("{}:{}:{}", kind.trim_matches('"'), self.sha256.to_ascii_lowercase(), self.path.to_lowercase())
    }
}

fn content_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn local_path(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() > 2048
        || bytes.len() <= 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
        || text[2..].contains(':')
        || text.chars().any(|ch| ch.is_control() || matches!(ch, '"' | '<' | '>' | '|' | '*' | '?'))
    {
        return None;
    }
    let path = text.replace('/', "\\");
    if Path::new(&path).components().any(|component| matches!(component, Component::CurDir | Component::ParentDir)) {
        return None;
    }
    Some(path)
}

fn valid(rule: &SecurityMute, now: i64) -> bool {
    content_hash(&rule.sha256)
        && local_path(&rule.path).is_some()
        && rule.expires_utc_ms > now
        && rule.expires_utc_ms <= now.saturating_add(TTL_MS).saturating_add(CLOCK_SKEW_MS)
}

fn parse(bytes: &[u8], now: i64) -> Vec<SecurityMute> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_FILE_BYTES {
        return Vec::new();
    }
    let Ok(rules) = serde_json::from_slice::<Vec<SecurityMute>>(bytes) else { return Vec::new() };
    if rules.len() > MAX_RULES {
        return Vec::new();
    }
    let mut keys = BTreeSet::new();
    let mut active = Vec::new();
    for rule in rules {
        if !content_hash(&rule.sha256)
            || local_path(&rule.path).is_none()
            || rule.expires_utc_ms > now.saturating_add(TTL_MS).saturating_add(CLOCK_SKEW_MS)
            || !keys.insert(rule.key())
        {
            return Vec::new();
        }
        if valid(&rule, now) {
            active.push(rule);
        }
    }
    active
}

#[derive(Debug)]
struct Root {
    path: PathBuf,
    // No FILE_SHARE_DELETE: each checked ancestor remains the same directory.
    guards: Vec<File>,
    #[cfg(test)]
    test_acl: bool,
}

fn admin_acl(file: &File) -> Result<(), &'static str> {
    let mut owner = PSID::default();
    let mut raw = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the directory handle is open with READ_CONTROL and all output
    // pointers are writable; returned pointers are held by memory below.
    let status = unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut raw),
        )
    };
    if status != ERROR_SUCCESS {
        return Err("not_available");
    }
    // SAFETY: successful GetSecurityInfo returns an exclusively owned LocalAlloc block.
    let _memory = unsafe { LocalMem::from_raw(raw.0) }.ok_or("not_available")?;
    let mut owner_text = PWSTR::null();
    // SAFETY: owner points into the live OS-validated descriptor.
    unsafe { ConvertSidToStringSidW(owner, &mut owner_text) }.map_err(|_| "not_available")?;
    // SAFETY: ConvertSidToStringSidW returned a fresh LocalAlloc string.
    let _owner_memory = unsafe { LocalMem::from_raw(owner_text.0.cast()) }.ok_or("not_available")?;
    // SAFETY: the API returns a terminated string alive until _owner_memory drops.
    let owner = String::from_utf16_lossy(unsafe { owner_text.as_wide() });
    if owner != SID_LOCAL_SYSTEM && owner != SID_BUILTIN_ADMINISTRATORS {
        return Err("not_available");
    }
    let (mut control, mut revision) = (0u16, 0u32);
    // SAFETY: raw is live; both output pointers are writable.
    unsafe { GetSecurityDescriptorControl(raw, &mut control, &mut revision) }.map_err(|_| "not_available")?;
    if control & SE_DACL_PROTECTED.0 == 0 {
        return Err("not_available");
    }
    let mut text = PWSTR::null();
    // SAFETY: raw is the live descriptor and text receives a new system allocation.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            raw,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    }
    .map_err(|_| "not_available")?;
    // SAFETY: the conversion returned an owned LocalAlloc string.
    let _text_memory = unsafe { LocalMem::from_raw(text.0.cast()) }.ok_or("not_available")?;
    // SAFETY: text is a terminated API string owned by _text_memory.
    let descriptor = SecurityDescriptor::from_sddl(&String::from_utf16_lossy(unsafe { text.as_wide() }))
        .map_err(|_| "not_available")?;
    let entries = descriptor.dacl().map_err(|_| "not_available")?;
    if entries.len() != 2
        || !entries.iter().all(|ace| ace.allow && ace.file_mask() == 0x001f01ff)
        || !entries.iter().any(|ace| ace.sid == SID_LOCAL_SYSTEM)
        || !entries.iter().any(|ace| ace.sid == SID_BUILTIN_ADMINISTRATORS)
    {
        return Err("not_available");
    }
    Ok(())
}

impl Root {
    fn locate() -> Result<Self, &'static str> {
        // SAFETY: fixed machine-wide known-folder GUID, no untrusted token or environment.
        let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DONT_VERIFY, None) }
            .map_err(|_| "not_available")?;
        // SAFETY: the shell returned a terminated allocation valid until freed below.
        let text = String::from_utf16_lossy(unsafe { raw.as_wide() });
        // SAFETY: the shell allocated raw with CoTaskMemAlloc; it is freed exactly once.
        unsafe { CoTaskMemFree(Some(raw.0.cast())) };
        let path = PathBuf::from(local_path(&text).ok_or("not_available")?).join("RADAR-13");
        let mut guards = Vec::new();
        let mut current = PathBuf::new();
        for component in path.components() {
            current.push(component.as_os_str());
            if matches!(component, Component::Prefix(_)) {
                continue;
            }
            let file = OpenOptions::new()
                .read(true)
                .access_mode(0x00020080)
                .share_mode(3)
                .custom_flags(0x02200000)
                .open(&current)
                .map_err(|_| "not_available")?;
            if file.metadata().map_err(|_| "not_available")?.file_attributes() & 0x410 != 0x10 {
                return Err("not_available");
            }
            guards.push(file);
        }
        let drive: Vec<u16> = text.chars().take(3).collect::<String>().encode_utf16().chain(Some(0)).collect();
        // SAFETY: drive is a terminated root path from the shell's known folder.
        if unsafe { GetDriveTypeW(PCWSTR(drive.as_ptr())) } != 3 {
            return Err("not_available");
        }
        admin_acl(guards.last().ok_or("not_available")?)?;
        Ok(Self {
            path,
            guards,
            #[cfg(test)]
            test_acl: false,
        })
    }

    fn save(&self, rules: &[SecurityMute]) -> Result<(), &'static str> {
        #[cfg(test)]
        let verify_acl = !self.test_acl;
        #[cfg(not(test))]
        let verify_acl = true;
        if verify_acl {
            admin_acl(self.guards.last().ok_or("not_available")?)?;
        }
        let bytes = serde_json::to_vec(rules).map_err(|_| "save_failed")?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err("save_failed");
        }
        replace_file(&self.path, FILE_NAME, &bytes).map_err(|_| "save_failed")
    }
}

#[derive(Debug)]
struct Verified {
    kind: SecurityEventKind,
    sha256: String,
    path: String,
}

fn verified(record: &JournalRecord) -> Option<Verified> {
    let RecordBody::Observation { observation, app: Some(app), .. } = &record.body else { return None };
    let ObservationKind::Security { event } = &observation.kind else { return None };
    if !event.process.is_some_and(|key| key.is_exact() && key.pid != 0 && key.pid & 3 == 0) {
        return None;
    }
    let sha256 = app.sha256.as_ref()?.to_ascii_lowercase();
    if !content_hash(&sha256) {
        return None;
    }
    Some(Verified { kind: event.kind, sha256, path: local_path(&app.path)? })
}

fn eligible(to: Audience) -> bool {
    matches!(to, Audience::All | Audience::Page(crate::link::PageAddr { page: PageId::Main, .. }))
}

/// Host-owned exception file and a bounded cache of verified native records.
#[derive(Debug)]
pub struct NativeMuteStore {
    root: Option<Root>,
    rules: Vec<SecurityMute>,
    records: BTreeMap<u64, Verified>,
    identity: Option<(BootId, u64)>,
    connected: bool,
}

impl NativeMuteStore {
    /// Disabled modes do not locate, read or create production directories.
    pub fn new(enabled: bool) -> Self {
        let root = enabled.then(Root::locate).and_then(Result::ok);
        let now = r13_winsec::clock::now().utc_ms;
        let rules = root
            .as_ref()
            .and_then(|root| read_regular(&root.path.join(FILE_NAME), MAX_FILE_BYTES).ok().flatten())
            .map_or_else(Vec::new, |bytes| parse(&bytes, now));
        Self { root, rules, records: BTreeMap::new(), identity: None, connected: false }
    }

    pub fn available(&self) -> bool {
        self.root.is_some()
    }

    /// Cache only native service records visible to the main page or all pages.
    pub fn remember(&mut self, host: &HostEvent) {
        match host {
            HostEvent::Link(update) => {
                self.connected = update.state == LinkState::Connected;
                if !self.connected {
                    self.records.clear();
                    self.identity = None;
                }
            }
            HostEvent::Message { message, to } if self.connected && eligible(*to) => match message {
                ServerMessage::Welcome { heartbeat, .. }
                | ServerMessage::Heartbeat { heartbeat }
                | ServerMessage::Status { heartbeat, .. } => {
                    let identity = (heartbeat.boot.clone(), heartbeat.generation);
                    if self.identity.as_ref() != Some(&identity) {
                        self.records.clear();
                        self.identity = Some(identity);
                    }
                }
                ServerMessage::Event { record } => self.cache(record),
                ServerMessage::Events { records, .. } => {
                    for record in records {
                        self.cache(record);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn cache(&mut self, record: &JournalRecord) {
        if !self.available()
            || self
                .identity
                .as_ref()
                .is_none_or(|(boot, generation)| *boot != record.boot || *generation != record.generation)
        {
            return;
        }
        if let Some(record_data) = verified(record) {
            self.records.insert(record.seq, record_data);
            if self.records.len() > MAX_RECORDS {
                self.records.pop_first();
            }
        }
    }

    /// Suppresses notifications for exact content, location and kind, never policy actions.
    pub fn is_muted(&self, host: &HostEvent, now_utc_ms: i64) -> bool {
        if !self.available() || !self.connected {
            return false;
        }
        let HostEvent::Message { message: ServerMessage::Event { record }, to } = host else { return false };
        if !eligible(*to)
            || self
                .identity
                .as_ref()
                .is_none_or(|(boot, generation)| *boot != record.boot || *generation != record.generation)
        {
            return false;
        }
        let Some(record) = verified(record) else { return false };
        self.rules.iter().any(|rule| {
            valid(rule, now_utc_ms)
                && rule.kind == record.kind
                && rule.sha256 == record.sha256
                && rule.path.to_lowercase() == record.path.to_lowercase()
        })
    }

    /// The page supplies only a sequence; identity always comes from the verified cache.
    pub fn add(&mut self, seq: u64, now_utc_ms: i64) -> Result<(), &'static str> {
        let root = self.root.as_ref().ok_or("not_available")?;
        let record = self.records.get(&seq).filter(|_| self.connected).ok_or("unverified_record")?;
        let expires_utc_ms = now_utc_ms.checked_add(TTL_MS).ok_or("save_failed")?;
        let rule = SecurityMute {
            kind: record.kind,
            sha256: record.sha256.clone(),
            path: record.path.clone(),
            expires_utc_ms,
        };
        let key = rule.key();
        let mut next: Vec<_> =
            self.rules.iter().filter(|rule| valid(rule, now_utc_ms) && rule.key() != key).cloned().collect();
        if next.len() >= MAX_RULES {
            return Err("save_failed");
        }
        next.push(rule);
        root.save(&next)?;
        self.rules = next;
        Ok(())
    }

    pub fn remove(&mut self, key: &str, now_utc_ms: i64) -> Result<(), &'static str> {
        let root = self.root.as_ref().ok_or("not_available")?;
        if !self.rules.iter().any(|rule| rule.key() == key && valid(rule, now_utc_ms)) {
            return Err("unverified_record");
        }
        let next: Vec<_> =
            self.rules.iter().filter(|rule| valid(rule, now_utc_ms) && rule.key() != key).cloned().collect();
        root.save(&next)?;
        self.rules = next;
        Ok(())
    }

    pub fn items(&self, now_utc_ms: i64) -> Vec<SecurityMute> {
        if !self.available() {
            return Vec::new();
        }
        self.rules.iter().filter(|rule| valid(rule, now_utc_ms)).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::LinkUpdate;
    use crate::link::PageAddr;

    fn store(path: PathBuf, now: i64) -> NativeMuteStore {
        let rules = read_regular(&path.join(FILE_NAME), MAX_FILE_BYTES)
            .ok()
            .flatten()
            .map_or_else(Vec::new, |bytes| parse(&bytes, now));
        NativeMuteStore {
            root: Some(Root { path, guards: Vec::new(), test_acl: true }),
            rules,
            records: BTreeMap::new(),
            identity: Some((BootId("b".into()), 7)),
            connected: true,
        }
    }

    fn record(seq: u64, kind: SecurityEventKind, hash: char, path: &str) -> JournalRecord {
        let mut app = crate::testing::sample_prompt().app;
        app.path = path.into();
        app.sha256 = Some(hash.to_string().repeat(64));
        let mut event = r13_model::SecurityEvent::new(kind, "metadata", r13_model::SecurityOrigin::ProcessTelemetry);
        event.process = Some(r13_model::ProcessKey::new(100, 1));
        let at = r13_model::Timestamp::new(1000, 1);
        JournalRecord {
            schema: r13_model::JOURNAL_SCHEMA,
            seq,
            boot: BootId("b".into()),
            generation: 7,
            at,
            policy_version: 1,
            body: RecordBody::Observation {
                observation: r13_model::Observation {
                    at,
                    source: r13_model::SourceId::ProcessExecution,
                    evidence: r13_model::Evidence::Derived,
                    kind: ObservationKind::Security { event },
                },
                app: Some(app),
                session: Some(1),
                verdict: None,
                risk: None,
            },
            prev: "0".into(),
            hash: "1".into(),
        }
    }

    fn message(record: JournalRecord) -> HostEvent {
        HostEvent::Message { message: ServerMessage::Event { record }, to: Audience::All }
    }

    #[test]
    fn exact_content_kind_location_and_expiry_are_required_and_unmute_persists() {
        let dir = crate::testing::temp_dir("security-mutes");
        let mut store = store(dir.clone(), 1000);
        let event = message(record(1, SecurityEventKind::ProcessLaunch, 'a', r"C:\Tools\a.exe"));
        store.remember(&event);
        store.add(1, 1000).unwrap();
        assert!(store.is_muted(&event, 1001));
        assert!(!store.is_muted(&message(record(2, SecurityEventKind::ProcessLaunch, 'b', r"C:\Tools\a.exe")), 1001));
        assert!(!store.is_muted(&message(record(3, SecurityEventKind::ProcessAccess, 'a', r"C:\Tools\a.exe")), 1001));
        assert!(!store.is_muted(&message(record(4, SecurityEventKind::ProcessLaunch, 'a', r"D:\Tools\a.exe")), 1001));
        assert!(!store.is_muted(&event, 1000 + TTL_MS));
        let key = store.items(1001)[0].key();
        store.remove(&key, 1001).unwrap();
        assert!(!store.is_muted(&event, 1002));
        assert_eq!(read_regular(&dir.join(FILE_NAME), MAX_FILE_BYTES).unwrap().unwrap(), b"[]");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_oversized_future_and_duplicate_rules_fail_closed() {
        assert!(parse(b"", 0).is_empty());
        assert!(parse(b"not json", 0).is_empty());
        let rule = SecurityMute {
            kind: SecurityEventKind::ProcessLaunch,
            sha256: "a".repeat(64),
            path: r"C:\a.exe".into(),
            expires_utc_ms: TTL_MS + 5001,
        };
        assert!(parse(&serde_json::to_vec(&vec![rule.clone()]).unwrap(), 0).is_empty());
        let rule = SecurityMute { expires_utc_ms: 1000, ..rule };
        assert!(parse(&serde_json::to_vec(&vec![rule.clone(); 257]).unwrap(), 0).is_empty());
        assert!(parse(&serde_json::to_vec(&vec![rule.clone(), rule]).unwrap(), 0).is_empty());
        assert!(parse(&vec![b' '; MAX_FILE_BYTES as usize + 1], 0).is_empty());
        assert!(local_path(r"\\server\share\x.exe").is_none());
        assert!(local_path(r"C:\..\x.exe").is_none());
    }

    #[test]
    fn cache_is_bounded_cleared_on_disconnect_and_only_main_records_authorize() {
        let dir = crate::testing::temp_dir("security-mute-cache");
        let mut store = store(dir.clone(), 0);
        let records: Vec<_> =
            (1..=300).map(|seq| record(seq, SecurityEventKind::ProcessLaunch, 'a', r"C:\a.exe")).collect();
        store.remember(&HostEvent::Message {
            message: ServerMessage::Events { request: 1, records, more: false },
            to: Audience::Page(PageAddr { page: PageId::Main, epoch: 1 }),
        });
        assert_eq!(store.records.len(), 256);
        assert!(!store.records.contains_key(&1));
        let foreign = HostEvent::Message {
            message: ServerMessage::Event { record: record(301, SecurityEventKind::ProcessLaunch, 'a', r"C:\a.exe") },
            to: Audience::Page(PageAddr { page: PageId::Popup, epoch: 1 }),
        };
        store.remember(&foreign);
        assert_eq!(store.add(301, 1000), Err("unverified_record"));
        store.remember(&HostEvent::Link(LinkUpdate::new(LinkState::Lost, None)));
        assert!(store.records.is_empty());
        assert_eq!(store.add(300, 1000), Err("unverified_record"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_atomic_save_does_not_change_committed_memory() {
        let dir = crate::testing::temp_dir("security-mute-failure");
        let mut store = store(dir.clone(), 0);
        let event = message(record(1, SecurityEventKind::ProcessLaunch, 'a', r"C:\a.exe"));
        store.remember(&event);
        std::fs::create_dir(dir.join(FILE_NAME)).unwrap();
        assert_eq!(store.add(1, 1000), Err("save_failed"));
        assert!(store.items(1000).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_mode_has_no_production_path_or_exceptions() {
        let mut store = NativeMuteStore::new(false);
        assert!(!store.available());
        assert!(store.items(0).is_empty());
        assert_eq!(store.add(1, 1000), Err("not_available"));
        assert_eq!(store.remove("anything", 1000), Err("not_available"));
    }

    #[test]
    fn reload_keeps_exact_rules_and_removing_one_path_preserves_the_other() {
        let dir = crate::testing::temp_dir("security-mute-reload");
        let mut saved = store(dir.clone(), 1000);
        let first = message(record(1, SecurityEventKind::ProcessLaunch, 'a', r"C:\Tools\a.exe"));
        let second = message(record(2, SecurityEventKind::ProcessLaunch, 'a', r"D:\Tools\a.exe"));
        let other_kind = message(record(3, SecurityEventKind::ProcessAccess, 'a', r"C:\Tools\a.exe"));
        for (seq, event) in [(1, &first), (2, &second), (3, &other_kind)] {
            saved.remember(event);
            saved.add(seq, 1000).unwrap();
        }
        let mut loaded = store(dir.clone(), 1001);
        assert_eq!(loaded.items(1001).len(), 3);
        assert!(loaded.is_muted(&first, 1001));
        assert!(loaded.is_muted(&second, 1001));
        assert!(loaded.is_muted(&other_kind, 1001));
        let key = loaded.items(1001).iter().find(|rule| rule.path.starts_with('D')).unwrap().key();
        loaded.remove(&key, 1001).unwrap();
        assert!(loaded.is_muted(&first, 1002));
        assert!(!loaded.is_muted(&second, 1002));
        assert!(loaded.is_muted(&other_kind, 1002));
        assert_eq!(store(dir.clone(), 1002).items(1002).len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn new_generation_and_unverified_identity_cannot_authorize_exceptions() {
        let dir = crate::testing::temp_dir("security-mute-identity");
        let mut store = store(dir.clone(), 1000);
        let event = message(record(1, SecurityEventKind::ProcessLaunch, 'a', r"C:\a.exe"));
        store.remember(&event);
        assert!(store.records.contains_key(&1));
        let heartbeat = serde_json::from_value(serde_json::json!({
            "boot":"b", "generation":8, "beat":1, "utc_ms":1001,
            "journal_seq":1, "journal_head":"0", "policy_version":1,
            "mode":"ask", "sources":[], "capabilities":[]
        }))
        .unwrap();
        store.remember(&HostEvent::Message { message: ServerMessage::Heartbeat { heartbeat }, to: Audience::All });
        assert!(store.records.is_empty());
        store.remember(&event);
        assert_eq!(store.add(1, 1001), Err("unverified_record"));
        for case in 0..4 {
            let mut item = record(2 + case, SecurityEventKind::ProcessLaunch, 'a', r"C:\a.exe");
            item.generation = 8;
            if let RecordBody::Observation { observation, app, .. } = &mut item.body {
                match case {
                    0 => {
                        if let ObservationKind::Security { event } = &mut observation.kind {
                            event.process = Some(r13_model::ProcessKey::new(100, 0));
                        }
                    }
                    1 => app.as_mut().unwrap().sha256 = None,
                    2 => app.as_mut().unwrap().path = r"\\server\share\a.exe".into(),
                    _ => app.as_mut().unwrap().sha256 = Some("x".repeat(64)),
                }
            }
            store.remember(&message(item));
            assert_eq!(store.add(2 + case, 1001), Err("unverified_record"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rule_limit_refuses_new_entries_without_changing_the_file() {
        let dir = crate::testing::temp_dir("security-mute-limit");
        let mut store = store(dir.clone(), 1000);
        store.rules = (0..MAX_RULES)
            .map(|index| SecurityMute {
                kind: SecurityEventKind::ProcessLaunch,
                sha256: format!("{index:064x}"),
                path: r"C:\a.exe".into(),
                expires_utc_ms: 2000,
            })
            .collect();
        store.root.as_ref().unwrap().save(&store.rules).unwrap();
        let before = read_regular(&dir.join(FILE_NAME), MAX_FILE_BYTES).unwrap().unwrap();
        let event = message(record(1, SecurityEventKind::ProcessLaunch, 'a', r"C:\a.exe"));
        store.remember(&event);
        assert_eq!(store.add(1, 1000), Err("save_failed"));
        assert_eq!(store.items(1000).len(), MAX_RULES);
        assert_eq!(read_regular(&dir.join(FILE_NAME), MAX_FILE_BYTES).unwrap().unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
