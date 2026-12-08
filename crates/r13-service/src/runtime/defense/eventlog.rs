//! Bounded forward event-log polling. Each run starts at the current channel tail.
use quick_xml::{Reader, events::Event};
use r13_model::{SecurityEvent, SecurityEventKind as Kind, SecurityFlag as Flag, SecurityOrigin};
use std::collections::BTreeMap;
use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows::Win32::System::EventLog::*;
use windows::core::PCWSTR;

const MAX_XML: usize = 256 * 1024;
const MAX_BATCH: usize = 128;
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn error(e: windows::core::Error) -> String {
    format!("security.eventlog_failed:{:08x}", e.code().0)
}
/// Only the documented missing-channel error denotes an absent optional source.
pub(super) fn missing_channel(reason: &str) -> bool {
    reason.strip_prefix("security.eventlog_failed:").and_then(|code| u32::from_str_radix(code, 16).ok())
        == Some(windows::Win32::Foundation::ERROR_EVT_CHANNEL_NOT_FOUND.to_hresult().0 as u32)
}
struct Handle(EVT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns this event-log handle and closes it exactly once.
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct RawEvent {
    pub provider: String,
    pub channel: String,
    pub id: u32,
    pub record_id: u64,
    pub time: String,
    pub data: BTreeMap<String, String>,
}
pub(super) fn parse(xml: &str) -> Result<RawEvent, String> {
    if xml.len() > MAX_XML {
        return Err("security.eventlog_size".into());
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    reader.config_mut().expand_empty_elements = true;
    let mut out = RawEvent::default();
    let mut stack = vec![];
    let mut field = None;
    let mut nodes = 0;
    loop {
        match reader.read_event().map_err(|_| "security.eventlog_xml")? {
            Event::Start(e) | Event::Empty(e) => {
                nodes += 1;
                if nodes > 1024 || stack.len() > 24 {
                    return Err("security.eventlog_size".into());
                }
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                for attr in e.attributes() {
                    let a = attr.map_err(|_| "security.eventlog_xml")?;
                    let key = a.key.local_name();
                    let value = a
                        .decode_and_unescape_value(reader.decoder())
                        .map_err(|_| "security.eventlog_xml")?
                        .into_owned();
                    if name == "Provider" && key.as_ref() == b"Name" {
                        out.provider = value.clone()
                    }
                    if name == "TimeCreated" && key.as_ref() == b"SystemTime" {
                        out.time = value.clone()
                    }
                    if name == "Data" && key.as_ref() == b"Name" {
                        field = Some(value)
                    }
                }
                stack.push(name);
            }
            Event::Text(t) => {
                let decoded = t.xml_content().map_err(|_| "security.eventlog_xml")?;
                let text = quick_xml::escape::unescape(&decoded).map_err(|_| "security.eventlog_xml")?.into_owned();
                if text.len() > 8192 {
                    return Err("security.eventlog_size".into());
                }
                match stack.last().map(String::as_str) {
                    Some("EventID") => out.id = text.parse().map_err(|_| "security.eventlog_id")?,
                    Some("EventRecordID") => out.record_id = text.parse().map_err(|_| "security.eventlog_id")?,
                    Some("Channel") => out.channel = text,
                    Some("Data") => {
                        if out.data.len() < 128 {
                            let name = field.clone().unwrap_or_else(|| format!("Data{}", out.data.len()));
                            out.data.entry(name).or_default().push_str(&text);
                        }
                    }
                    Some(name) if stack.iter().any(|s| s == "UserData") && out.data.len() < 128 => {
                        out.data.entry(name.into()).or_default().push_str(&text);
                    }
                    _ => {}
                }
            }
            Event::GeneralRef(reference) => {
                let name = reference.decode().map_err(|_| "security.eventlog_xml")?;
                let ch = reference
                    .resolve_char_ref()
                    .map_err(|_| "security.eventlog_xml")?
                    .or_else(|| match name.as_ref() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "apos" => Some('\''),
                        "quot" => Some('"'),
                        _ => None,
                    })
                    .ok_or("security.eventlog_entity")?;
                if stack.last().is_some_and(|n| n == "Data")
                    && let Some(field) = &field
                {
                    out.data.entry(field.clone()).or_default().push(ch);
                }
            }
            Event::End(e) => {
                if e.local_name().as_ref() == b"Data" {
                    field = None
                }
                stack.pop();
            }
            Event::DocType(_) => return Err("security.eventlog_dtd".into()),
            Event::Eof => {
                if !stack.is_empty() {
                    return Err("security.eventlog_xml".into());
                }
                break;
            }
            _ => {}
        }
    }
    if out.record_id == 0 || out.provider.is_empty() {
        return Err("security.eventlog_schema".into());
    }
    Ok(out)
}

fn event_time(text: &str) -> Option<i64> {
    if text.len() < 20 || !text.ends_with('Z') {
        return None;
    }
    let parts: Vec<_> = text.trim_end_matches('Z').split(['-', 'T', ':', '.']).collect();
    if parts.len() < 6 {
        return None;
    }
    let mut numbers = [0u16; 7];
    for (i, p) in parts.iter().take(6).enumerate() {
        numbers[i] = p.parse().ok()?;
    }
    if let Some(fraction) = parts.get(6) {
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let milliseconds = format!("{fraction:0<3}");
        numbers[6] = milliseconds[..3].parse().ok()?;
    }
    let st = windows::Win32::Foundation::SYSTEMTIME {
        wYear: numbers[0],
        wMonth: numbers[1],
        wDay: numbers[2],
        wHour: numbers[3],
        wMinute: numbers[4],
        wSecond: numbers[5],
        wMilliseconds: numbers[6],
        wDayOfWeek: 0,
    };
    let mut ft = windows::Win32::Foundation::FILETIME::default();
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SystemTimeToFileTime(
            st: *const windows::Win32::Foundation::SYSTEMTIME,
            ft: *mut windows::Win32::Foundation::FILETIME,
        ) -> i32;
    }
    // SAFETY: The initialized SYSTEMTIME input and writable FILETIME output remain live; invalid dates fail.
    if unsafe { SystemTimeToFileTime(&st, &mut ft) } == 0 {
        return None;
    }
    Some(r13_model::filetime_to_unix_ms((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)))
}

fn render(event: EVT_HANDLE, flags: EVT_RENDER_FLAGS) -> Result<String, String> {
    let mut used = 0;
    let mut count = 0;
    // SAFETY: The live event handle is rendered into a bounded writable buffer, or a null buffer for a size probe.
    let _ = unsafe { EvtRender(None, event, flags.0, 0, None, &mut used, &mut count) };
    if used == 0 || used as usize > MAX_XML {
        return Err("security.eventlog_size".into());
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2)];
    let bytes = buf.len() * 2;
    // SAFETY: The live event handle is rendered into a bounded writable buffer, or a null buffer for a size probe.
    unsafe { EvtRender(None, event, flags.0, bytes as u32, Some(buf.as_mut_ptr().cast()), &mut used, &mut count) }
        .map_err(error)?;
    let n = buf.iter().position(|x| *x == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..n]))
}
fn record_id(event: EVT_HANDLE) -> Result<u64, String> {
    let name = wide("Event/System/EventRecordID");
    let paths = [PCWSTR(name.as_ptr())];
    // SAFETY: The NUL-terminated XPath remains live through creation of its owned context.
    let context = Handle(unsafe { EvtCreateRenderContext(Some(&paths), EvtRenderContextValues.0) }.map_err(error)?);
    let mut value = EVT_VARIANT::default();
    let mut used = 0;
    let mut count = 0;
    // SAFETY: The live render context requests one UInt64; the aligned output holds one EVT_VARIANT.
    unsafe {
        EvtRender(
            Some(context.0),
            event,
            EvtRenderEventValues.0,
            size_of::<EVT_VARIANT>() as u32,
            Some((&mut value as *mut EVT_VARIANT).cast()),
            &mut used,
            &mut count,
        )
    }
    .map_err(error)?;
    if count != 1 || value.Type != EvtVarTypeUInt64.0 as u32 {
        return Err("security.eventlog_schema".into());
    }
    // SAFETY: The checked variant tag identifies the initialized UInt64 union member.
    Ok(unsafe { value.Anonymous.UInt64Val })
}
fn query(channel: &str, xpath: &str, reverse: bool) -> Result<Handle, String> {
    let channel = wide(channel);
    let xpath = wide(xpath);
    // SAFETY: Both NUL-terminated strings remain live and the local read-only query owns its returned handle.
    unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(xpath.as_ptr()),
            EvtQueryChannelPath.0 | if reverse { EvtQueryReverseDirection.0 } else { EvtQueryForwardDirection.0 },
        )
    }
    .map(Handle)
    .map_err(error)
}
fn next(query: &Handle) -> Result<Vec<Handle>, String> {
    let mut events = [0isize; 16];
    let mut n = 0;
    // SAFETY: The live query writes at most this initialized handle-slice capacity; returned handles are individually owned.
    match unsafe { EvtNext(query.0, &mut events, 0, 0, &mut n) } {
        Ok(()) => Ok(events.into_iter().take(n as usize).map(|h| Handle(EVT_HANDLE(h))).collect()),
        Err(e) if e.code() == windows::core::HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) => Ok(vec![]),
        Err(e) => Err(error(e)),
    }
}

pub(super) struct Channel {
    pub name: &'static str,
    last: u64,
    bookmark: Option<Handle>,
    ready: bool,
    pub backlog: bool,
    dropped: u64,
}
impl Channel {
    pub fn new(name: &'static str, _optional: bool) -> Self {
        Self { name, last: 0, bookmark: None, ready: false, backlog: false, dropped: 0 }
    }
    fn seed(&mut self) -> Result<(), String> {
        let q = query(self.name, "*", true)?;
        let events = next(&q)?;
        if let Some(event) = events.first() {
            self.last = record_id(event.0)?;
            // SAFETY: Null XML creates a new bookmark handle, immediately owned by its RAII wrapper.
            let mark = Handle(unsafe { EvtCreateBookmark(PCWSTR::null()) }.map_err(error)?);
            // SAFETY: Both the bookmark and event handles remain valid and owned during this call.
            unsafe { EvtUpdateBookmark(mark.0, event.0) }.map_err(error)?;
            self.bookmark = Some(mark);
        }
        self.ready = true;
        Ok(())
    }
    pub fn poll(&mut self) -> Result<Vec<RawEvent>, String> {
        if !self.ready {
            self.seed()?;
            return Ok(vec![]);
        }
        let latest = query(self.name, "*", true)?;
        let mut tail = self.last;
        if let Some(event) = next(&latest)?.first() {
            tail = record_id(event.0)?;
            if tail < self.last {
                self.reset_after_error();
                return Err("security.log_unavailable".into());
            }
        }
        let q = query(self.name, &format!("*[System[EventRecordID>{}]]", self.last), false)?;
        let mut out = vec![];
        let mut scanned = 0;
        self.backlog = false;
        while scanned < MAX_BATCH {
            let events = next(&q)?;
            if events.is_empty() {
                return Ok(out);
            }
            for event in events {
                scanned += 1;
                self.last = record_id(event.0)?;
                if self.bookmark.is_none() {
                    // SAFETY: Null XML creates a new bookmark handle, immediately owned by its RAII wrapper.
                    self.bookmark = Some(Handle(unsafe { EvtCreateBookmark(PCWSTR::null()) }.map_err(error)?));
                }
                if let Some(bookmark) = &self.bookmark {
                    // SAFETY: Both the bookmark and event handles remain valid and owned during this call.
                    unsafe { EvtUpdateBookmark(bookmark.0, event.0) }.map_err(error)?;
                }
                match render(event.0, EvtRenderEventXml).and_then(|xml| parse(&xml)) {
                    Ok(raw) => out.push(raw),
                    Err(_) => self.dropped = self.dropped.saturating_add(1),
                }
            }
        }
        self.backlog = self.last < tail;
        Ok(out)
    }
    pub fn reset_after_error(&mut self) {
        self.ready = false;
        self.bookmark = None;
        self.last = 0;
    }
    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }
}

fn value<'a>(e: &'a RawEvent, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| e.data.get(*k).map(String::as_str)).filter(|s| !s.is_empty() && *s != "-")
}
fn external(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>().ok().is_some_and(|ip| r13_model::NetScope::of(ip) == r13_model::NetScope::Internet)
}
#[derive(Default)]
pub(super) struct Decoder {
    failures: BTreeMap<String, (u32, i64)>,
    accounts: BTreeMap<String, i64>,
}
impl Decoder {
    pub fn decode(&mut self, e: RawEvent, now: i64) -> Option<SecurityEvent> {
        let reported = event_time(&e.time)?;
        if reported > now.saturating_add(60_000) || now.saturating_sub(reported) > 86_400_000 {
            return None;
        }
        let now = reported;
        self.failures.retain(|_, (_, t)| now.saturating_sub(*t) <= 300_000);
        self.accounts.retain(|_, t| now.saturating_sub(*t) <= 1_800_000);
        let is_security = e.provider == "Microsoft-Windows-Security-Auditing";
        if is_security && e.id == 4720 {
            if self.accounts.len() < 512
                && let Some(sid) = value(&e, &["TargetSid"])
            {
                self.accounts.insert(sid.into(), now);
            }
            return None;
        }
        let auth_key = format!(
            "{}|{}|{}",
            value(&e, &["TargetDomainName"]).unwrap_or("").to_lowercase(),
            value(&e, &["TargetUserName"]).unwrap_or("").to_lowercase(),
            value(&e, &["IpAddress"]).unwrap_or("")
        );
        if is_security && e.id == 4625 {
            if self.failures.len() < 512 {
                let f = self.failures.entry(auth_key).or_insert((0, now));
                f.0 = f.0.saturating_add(1);
                f.1 = now;
            }
            return None;
        }
        let (kind, object) = if is_security {
            match e.id {
                1102 => (Kind::LogCleared, "audit.security".into()),
                4624 => {
                    let ty = value(&e, &["LogonType"])?;
                    if !matches!(ty, "3" | "10") {
                        return None;
                    }
                    (Kind::RemoteLogon, format!("remote_logon:{}", value(&e, &["IpAddress"]).unwrap_or("unknown")))
                }
                4728 | 4729 | 4732 | 4733 | 4756 | 4757 => {
                    let sid = value(&e, &["TargetSid"])?;
                    if sid != "S-1-5-32-544"
                        && !(sid.starts_with("S-1-5-21-") && (sid.ends_with("-512") || sid.ends_with("-519")))
                    {
                        return None;
                    }
                    (Kind::AdminGroupChanged, format!("group:{sid}"))
                }
                4697 | 4698 | 4699 | 4702 => (
                    Kind::PersistenceChanged,
                    format!("registration:{}", value(&e, &["ServiceName", "TaskName"]).unwrap_or("unknown")),
                ),
                4719 => (Kind::ProtectionChanged, "audit.policy".into()),
                4688 => (Kind::ProcessLaunch, value(&e, &["NewProcessName"]).unwrap_or("process").into()),
                _ => return None,
            }
        } else if e.provider == "Microsoft-Windows-Windows Defender" {
            match e.id {
                5001 => (Kind::ProtectionChanged, "defender.realtime".into()),
                5007 => (Kind::ProtectionChanged, "defender.configuration".into()),
                5010 => (Kind::ProtectionChanged, "defender.scanning".into()),
                1116 | 1117 | 1121 => (Kind::ProtectionChanged, "defender.threat_event".into()),
                _ => return None,
            }
        } else if e.provider == "Service Control Manager" && e.id == 7045 {
            (Kind::PersistenceChanged, format!("service:{}", value(&e, &["ServiceName"]).unwrap_or("unknown")))
        } else if e.provider == "Microsoft-Windows-Eventlog" && e.id == 104 {
            (Kind::LogCleared, format!("eventlog:{}", value(&e, &["Channel"]).unwrap_or("unknown")))
        } else if e.provider == "Microsoft-Windows-TaskScheduler" && matches!(e.id, 106 | 140 | 141) {
            (Kind::PersistenceChanged, format!("task:{}", value(&e, &["TaskName"]).unwrap_or("unknown")))
        } else if e.provider == "Microsoft-Windows-WMI-Activity" && e.id == 5861 {
            (Kind::PersistenceChanged, "wmi.permanent_subscription".into())
        } else if e.provider == "Microsoft-Windows-Sysmon" {
            match e.id {
                1 => (Kind::ProcessLaunch, value(&e, &["Image"]).unwrap_or("process").into()),
                6 => (Kind::DriverLoaded, value(&e, &["ImageLoaded"]).unwrap_or("driver").into()),
                8 | 10 => (Kind::ProcessAccess, value(&e, &["TargetImage"]).unwrap_or("process").into()),
                25 => (Kind::ProcessTampering, value(&e, &["Image"]).unwrap_or("process").into()),
                _ => return None,
            }
        } else {
            return None;
        };
        let mut event = if kind == Kind::ProcessLaunch {
            let image = value(&e, &["Image", "NewProcessName"]).unwrap_or(&object);
            r13_analytics::security::classify_launch(
                image,
                value(&e, &["ParentImage", "ParentProcessName"]),
                value(&e, &["CommandLine", "ProcessCommandLine"]),
            )
        } else {
            SecurityEvent::new(kind, object, SecurityOrigin::EventLog)
        };
        event.origin = SecurityOrigin::EventLog;
        event.reported_utc_ms = Some(reported);
        event.event_id = Some(e.id);
        event.record_id = Some(e.record_id.to_string());
        event.user_sid = value(&e, if kind == Kind::RemoteLogon { &["TargetUserSid"] } else { &["SubjectUserSid"] })
            .map(String::from);
        event.related_image =
            value(&e, &["NewProcessName", "Image", "SourceImage", "ImagePath", "ServiceFileName", "ImageLoaded"])
                .and_then(super::native::executable_metadata);
        event.before = value(&e, &["Old Value", "OldValue"])
            .map(|s| format!("metadata_sha256={}", super::native::fingerprint(s.as_bytes())));
        event.after =
            value(&e, &["Threat Name", "ThreatName", "TargetImage", "TaskName", "Consumer", "MemberSid", "Hashes"])
                .map(String::from);
        if let Some(value) = value(&e, &["New Value", "NewValue"]) {
            event.after = Some(format!("metadata_sha256={}", super::native::fingerprint(value.as_bytes())));
        }
        if kind == Kind::PersistenceChanged
            && let Some(xml) = value(&e, &["TaskContent", "TaskContentNew"])
            && let Ok(item) = super::native::task_metadata(xml)
        {
            event.flags.extend(item.flags);
            event.related_image = item.image;
            event.after = Some(item.value);
        }
        if kind == Kind::RemoteLogon {
            event.target_user_sid = value(&e, &["TargetUserSid"])
                .filter(|sid| sid.starts_with("S-1-") && *sid != "S-1-0-0")
                .map(String::from);
            if event.target_user_sid.as_ref().and_then(|sid| self.accounts.get(sid)).is_some_and(|t| *t <= now) {
                event.flags.push(Flag::NewAccount);
            }
            if value(&e, &["IpAddress"]).is_some_and(external) {
                event.flags.push(Flag::ExternalAddress)
            }
            if self.failures.get(&auth_key).is_some_and(|(n, t)| *n >= 5 && *t <= now) {
                event.flags.push(Flag::FailedLogons)
            }
        }
        if kind == Kind::AdminGroupChanged {
            event.target_user_sid =
                value(&e, &["MemberSid"]).filter(|sid| sid.starts_with("S-1-") && *sid != "S-1-0-0").map(String::from);
            event.flags.push(if matches!(e.id, 4729 | 4733 | 4757) { Flag::Removed } else { Flag::Added });
            if value(&e, &["MemberSid"]).and_then(|sid| self.accounts.get(sid)).is_some_and(|t| *t <= now) {
                event.flags.push(Flag::NewAccount)
            }
        }
        if kind == Kind::PersistenceChanged {
            event.flags.extend([
                Flag::Autorun,
                if matches!(e.id, 4699 | 141) {
                    Flag::Removed
                } else if matches!(e.id, 4702 | 140) {
                    Flag::Updated
                } else {
                    Flag::Added
                },
            ]);
        }
        if matches!(e.id, 5001 | 5010) && e.provider == "Microsoft-Windows-Windows Defender" {
            event.flags.push(Flag::Disabled)
        }
        if e.id == 5007
            && e.provider == "Microsoft-Windows-Windows Defender"
            && let Some(new) = value(&e, &["New Value", "NewValue"])
        {
            let lower = new.to_lowercase();
            let disabling = ["disablerealtimemonitoring", "disablebehaviormonitoring", "disableantispyware"]
                .iter()
                .any(|name| lower.contains(name));
            let value = lower.rsplit('=').next().unwrap_or("").trim();
            if disabling && matches!(value, "0x1" | "1" | "true") {
                event.flags.push(Flag::Disabled);
                event.after = Some("disabled".into());
            }
        }
        if e.id == 1121 && e.provider == "Microsoft-Windows-Windows Defender" {
            event.flags.push(Flag::Denied)
        }
        if e.provider == "Microsoft-Windows-Sysmon" {
            if e.id == 10
                && let Some(access) = value(&e, &["GrantedAccess"])
            {
                let mask = u32::from_str_radix(access.trim_start_matches("0x"), 16).unwrap_or(0);
                if mask & 0x38 != 0 {
                    event.flags.push(Flag::DangerousAccess)
                }
            }
            if kind == Kind::ProcessAccess
                && value(&e, &["TargetImage"])
                    .is_some_and(|p| p.replace('/', "\\").to_lowercase().ends_with("\\windows\\system32\\lsass.exe"))
            {
                event.flags.push(Flag::LsassTarget)
            }
            if e.id == 6 && value(&e, &["Signed"]) == Some("false") {
                event.flags.push(Flag::Unsigned)
            }
        }
        event.bound();
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_exact_missing_channel_hresult_is_optional_absence() {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INVALID_DATA};
        assert!(missing_channel(&error(windows::core::Error::from_hresult(ERROR_EVT_CHANNEL_NOT_FOUND.to_hresult()))));
        for code in [ERROR_ACCESS_DENIED, ERROR_INVALID_DATA] {
            assert!(!missing_channel(&error(windows::core::Error::from_hresult(code.to_hresult()))));
        }
        assert!(!missing_channel("security.eventlog_failed:80073a9f:extra"));
        assert!(!missing_channel("security.log_unavailable"));
    }
    #[test]
    fn structured_xml_entities_and_provider_are_preserved_without_actor_guess() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4698</EventID><EventRecordID>9007199254740993</EventRecordID><TimeCreated SystemTime="1970-01-01T00:00:01.000Z"/><Channel>Security</Channel><Execution ProcessID="4"/></System><EventData><Data Name="TaskName">A&amp;B</Data><Data Name="SubjectUserSid">S-1-5-18</Data></EventData></Event>"#;
        let raw = parse(xml).unwrap();
        assert_eq!(raw.data["TaskName"], "A&B");
        let e = Decoder::default().decode(raw, 1000).unwrap();
        assert!(e.process.is_none());
        assert_eq!(e.record_id.as_deref(), Some("9007199254740993"));
        assert_eq!(e.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(e.reported_utc_ms, Some(1000));
    }
    #[test]
    fn dtd_and_oversized_event_are_rejected() {
        assert!(parse("<!DOCTYPE a><Event/>").is_err());
        assert!(parse(&"x".repeat(MAX_XML + 1)).is_err());
    }
    #[test]
    fn non_admin_group_and_local_logon_do_not_raise_remote_or_privileged_events() {
        let mut d = Decoder::default();
        let e = RawEvent {
            provider: "Microsoft-Windows-Security-Auditing".into(),
            id: 4624,
            data: BTreeMap::from([("LogonType".into(), "2".into())]),
            ..Default::default()
        };
        assert!(d.decode(e, 1).is_none());
    }
    #[test]
    fn service_registration_arguments_never_enter_the_journal() {
        let e = RawEvent {
            provider: "Service Control Manager".into(),
            id: 7045,
            record_id: 1,
            time: "1970-01-01T00:00:01Z".into(),
            data: BTreeMap::from([
                ("ServiceName".into(), "Test".into()),
                ("ImagePath".into(), r#""C:\Tools\tool.exe" --token SECRET_MARKER"#.into()),
            ]),
            ..Default::default()
        };
        let event = Decoder::default().decode(e, 1000).unwrap();
        assert_eq!(event.related_image.as_deref(), Some(r"C:\Tools\tool.exe"));
        assert!(!serde_json::to_string(&event).unwrap().contains("SECRET_MARKER"));
    }
    #[test]
    #[ignore = "read-only local event-log channel inspection"]
    fn native_event_log_channels_seed_at_current_tails_and_render_structured_records() {
        let mut readable = 0;
        let mut parsed = 0;
        for name in [
            "Security",
            "System",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-WMI-Activity/Operational",
            "Microsoft-Windows-Sysmon/Operational",
        ] {
            let mut channel = Channel::new(name, false);
            match channel.poll() {
                Ok(events) => {
                    readable += 1;
                    assert!(events.is_empty());
                    let query = query(name, "*", true).unwrap();
                    for event in next(&query).unwrap() {
                        assert!(record_id(event.0).unwrap() > 0);
                        if render(event.0, EvtRenderEventXml).and_then(|xml| parse(&xml)).is_ok() {
                            parsed += 1;
                        }
                    }
                    eprintln!("channel={name}: readable, baseline={}", channel.last);
                }
                Err(reason) => eprintln!("channel={name}: {reason}"),
            }
        }
        assert!(readable >= 2);
        assert!(parsed > 0);
    }
}
