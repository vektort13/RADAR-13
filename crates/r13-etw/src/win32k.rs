//! Adapter for the `Microsoft-Windows-Win32k` provider: clipboard calls,
//! window hooks, Raw Input registrations and key-state polling.
//!
//! # What the provider reports (measured on Windows 11 25H2, build 26200.9974)
//!
//! | id | keyword | fields used here | result of the adapter |
//! |---|---|---|---|
//! | 463 | `ReadClipboard` | `CallerPid`, `CallerProcessCreateTime`, `OwnerPid`, `OwnerProcessCreateTime`, `ClipboardSequenceNumber` | [`ClipboardCall::Read`] |
//! | 460 | `WriteClipboard` | `Pid`, `ProcessCreateTime` | [`ClipboardCall::Set`] |
//! | 459 | `WriteClipboard` | `Pid`, `ProcessCreateTime` | [`ClipboardCall::SetDenied`] |
//! | 1001 | `AuditApiCalls` | `ProcessId`, `ProcessCreateTime`, `UsagePage`, `Usage`, `Flags`, `cWindows`, `cVisWindows`, `ReturnValue` | `RawInputRegistration` |
//! | 1002 | `AuditApiCalls` | `FilterType`, `pstrLib`, `ReturnValue` (+ header PID) | `WindowsHook` |
//! | 1003 | `AuditApiCalls` | `PID`, `BackgroundCallCount`, optional `MsSinceLastKeyEvent` and `ProcessCreateTime` | `KeyStatePolling` |
//!
//! What the events mean, as the laboratory established it
//! (`lab/results/26200.9974/findings.json`):
//!
//! * **463** is written once per `GetClipboardData` *call*, before the data
//!   is handed over, for every format and also for failed calls. It has no
//!   format and no result.
//! * **460** is written once per `SetClipboardData` *call*, at entry: real
//!   writes, promises of delayed rendering, the owner's rendering calls,
//!   failed calls, and the call Windows makes on behalf of a reader that asks
//!   for a text format which has to be converted.
//! * **459** follows the 460 of the same call (about a microsecond later)
//!   when the write is refused by a job object's user-interface restriction.
//! * **1001** is written per `RAWINPUTDEVICE` entry of a
//!   `RegisterRawInputDevices` call, in the order of the array, each with
//!   its own `UsagePage`, `Usage` and `Flags`, removals (`RIDEV_REMOVE`)
//!   included. Measured on build 26200.9974 with arrays of two and three
//!   entries (keyboard first, in the middle and last;
//!   `lab/scripts/q10-raw-input-arrays.ps1`): a keyboard entry is never
//!   hidden behind another device of the same call.
//! * **1002** is written per `SetWindowsHookEx` call for every hook type.
//!   Calls that fail inside the hook-setting routine are logged with a zero
//!   return value; calls refused by earlier validation leave no event.
//! * **1003** is *not* written per call. At the next keyboard event the
//!   kernel writes one event for each background process whose call counter
//!   qualifies. The polling process is named in the payload; the event header
//!   belongs to whichever thread handled the key event.
//!
//! # Translation rules
//!
//! [`Win32kAdapter::translate`] ignores (returns `Ok(None)` for) events of
//! other providers and for event ids not in [`ALL_EVENT_IDS`], without
//! decoding them. For the six known ids the payload is decoded with the
//! provider's own schema ([`crate::tdh`]) and the fields are fetched **by
//! name**. The three clipboard ids become a raw [`ClipboardCall`]: what one
//! `SetClipboardData` call was can only be said from its neighbours, which is
//! the job of [`crate::clipboard::ClipboardNormalizer`]. The other three ids
//! become a finished `r13_model::ObservationKind`. [`Win32kEvent`] holds
//! either.
//!
//! 1. **463** → `ClipboardCall::Read { caller, owner, sequence, at }`.
//!    `caller` is `(CallerPid, CallerProcessCreateTime)`. `owner` is `None`
//!    when `OwnerPid` is 0 (there is no owner window), otherwise `(OwnerPid,
//!    OwnerProcessCreateTime)`. `at` is the time in the event header.
//! 2. **460** → `ClipboardCall::Set { process, at }` and **459** →
//!    `ClipboardCall::SetDenied { process, at }`, with `process = (Pid,
//!    ProcessCreateTime)`; if the payload has no `ProcessCreateTime` the key
//!    is weak.
//! 3. **1001** → `RawInputRegistration`. `process` is `(ProcessId,
//!    ProcessCreateTime)` from the payload; `succeeded` is `ReturnValue != 0`.
//!    Whether the registration concerns the keyboard is decided by the reader
//!    with `r13_model::raw_input::covers_keyboard`; nothing is dropped here.
//! 4. **1002** → `WindowsHook`, for every hook type. The payload has no
//!    process identity, so `process` is the *weak* key of the event header's
//!    PID (checked live: the header carries the PID and thread id of the
//!    caller of `SetWindowsHookEx`); the service upgrades it from its process
//!    table. `hook_type` is `FilterType` reinterpreted as `i32`
//!    (`WH_MSGFILTER` is -1). `module` is `pstrLib`, except that an empty
//!    string and the literal text `NULL` mean "no module": the provider
//!    writes the four characters `NULL` when the hook was installed without a
//!    module or with the caller's own executable. `succeeded` is
//!    `ReturnValue != 0`. Which calls can see keystrokes is decided by the
//!    model (`r13_model::hook::call_sees_keystrokes`, from the type and the
//!    module), not here.
//! 5. **1003** → `KeyStatePolling`. `process` is the **payload** `PID`; the
//!    header PID is never used, because it names another process. The key is
//!    exact only if the payload also carries `ProcessCreateTime` (it does not
//!    on build 26200, so the key is weak there and the service has to resolve
//!    it against its own table of recent processes). `ms_since_last_key` is
//!    `MsSinceLastKeyEvent`, the time since the previous key event, in which
//!    the polling happened: the service attributes the PID over that
//!    interval, not at the delivery time. The field is optional: an event
//!    without it is translated with `None` (the service then uses the event
//!    time alone), not refused.
//!
//! A creation time of 0 always yields a weak key (`ProcessKey::is_exact()` is false).
//!
//! If a required field is missing or has an unexpected type the result is
//! [`AdapterError::SchemaMismatch`] naming the event id and field; nothing is
//! ever read by offset.
//!
//! # Limits
//!
//! * Only the fields the RADAR-13 model has a place for are translated; the
//!   rest of the payload (window handles, thread start address, module of the
//!   thread start address, hook procedure address) is decoded but dropped.
//! * A hook module whose name is exactly `NULL` (no path, no extension) is
//!   indistinguishable from "no module" and is reported as `None`.
//! * The provider reports *API calls*. A read is reported when the request is
//!   made; nothing here can stop it, and nothing says whether data came back.
//! * Not visible to this provider at all, so never reported: opening,
//!   closing and emptying the clipboard, format enumeration, clipboard
//!   listeners and sequence-number polling, data taken through OLE from a
//!   clipboard that was not flushed, reads refused by a job restriction,
//!   `UnhookWindowsHookEx`, `RegisterHotKey`, `GetKeyState` and
//!   `GetKeyboardState`.
//! * Event 1003 is lossy by design: the kernel tracks about ten processes
//!   between two key events, reports nothing until a key event happens and
//!   nothing for slow pollers, and the report can arrive after the polling
//!   process has exited (its PID may have been reused by then).
//! * Live coverage by this crate on build 26200.9974: 460, 463, 1001 and 1002
//!   were captured from real calls and translated. 459 and 1003 were captured
//!   by the laboratory scripts, not by this crate's own tests; here their
//!   registered schema was checked and the translation was exercised with
//!   synthetic events.

use r13_model::{ObservationKind, ProcessKey, SourceId};

use crate::adapter::{AdapterError, Expect};
use crate::clipboard::ClipboardCall;
use crate::tdh::{Decoder, Fields};
use crate::{Guid, RawEvent};

/// `Microsoft-Windows-Win32k` provider GUID: `{8C416C79-D49B-4F01-A467-E56D3AA8234C}`.
pub const PROVIDER: Guid = Guid::from_u128(0x8C416C79_D49B_4F01_A467_E56D3AA8234C);

/// Keyword `AuditApiCalls`: hooks, Raw Input registrations, key-state polling.
pub const KEYWORD_AUDIT_API_CALLS: u64 = 0x400;
/// Keyword `WriteClipboard`.
pub const KEYWORD_WRITE_CLIPBOARD: u64 = 0x0400_0000_0000;
/// Keyword `ReadClipboard`.
pub const KEYWORD_READ_CLIPBOARD: u64 = 0x0800_0000_0000;
/// Both clipboard keywords: what the `Win32kClipboard` sensor enables.
pub const KEYWORDS_CLIPBOARD: u64 = KEYWORD_WRITE_CLIPBOARD | KEYWORD_READ_CLIPBOARD;
/// What the `Win32kKeyboard` sensor enables.
pub const KEYWORDS_KEYBOARD: u64 = KEYWORD_AUDIT_API_CALLS;
/// Every keyword this adapter understands.
pub const KEYWORDS_ALL: u64 = KEYWORDS_CLIPBOARD | KEYWORDS_KEYBOARD;

/// Level at which all the events below are logged (informational).
pub const LEVEL: u8 = 4;

/// `GetClipboardData` was called.
pub const EVENT_READ_CLIPBOARD: u16 = 463;
/// A `SetClipboardData` call was refused by a job object's user-interface
/// restriction. Follows the 460 of the same call.
pub const EVENT_WRITE_CLIPBOARD_DENIED: u16 = 459;
/// `SetClipboardData` was called.
pub const EVENT_WRITE_CLIPBOARD: u16 = 460;
/// `RegisterRawInputDevices` was called.
pub const EVENT_REGISTER_RAW_INPUT: u16 = 1001;
/// `SetWindowsHookEx` was called.
pub const EVENT_SET_WINDOWS_HOOK: u16 = 1002;
/// Background `GetAsyncKeyState` polling was noticed.
pub const EVENT_GET_ASYNC_KEY_STATE: u16 = 1003;

/// Event ids of the `Win32kClipboard` sensor.
pub const CLIPBOARD_EVENT_IDS: [u16; 3] = [EVENT_WRITE_CLIPBOARD_DENIED, EVENT_WRITE_CLIPBOARD, EVENT_READ_CLIPBOARD];
/// Event ids of the `Win32kKeyboard` sensor.
pub const KEYBOARD_EVENT_IDS: [u16; 3] = [EVENT_REGISTER_RAW_INPUT, EVENT_SET_WINDOWS_HOOK, EVENT_GET_ASYNC_KEY_STATE];
/// Every event id this adapter translates.
pub const ALL_EVENT_IDS: [u16; 6] = [
    EVENT_WRITE_CLIPBOARD_DENIED,
    EVENT_WRITE_CLIPBOARD,
    EVENT_READ_CLIPBOARD,
    EVENT_REGISTER_RAW_INPUT,
    EVENT_SET_WINDOWS_HOOK,
    EVENT_GET_ASYNC_KEY_STATE,
];

/// Which sensor an event id of this provider belongs to; `None` for ids the
/// adapter does not translate.
pub const fn source_of(event_id: u16) -> Option<SourceId> {
    match event_id {
        EVENT_WRITE_CLIPBOARD_DENIED | EVENT_WRITE_CLIPBOARD | EVENT_READ_CLIPBOARD => Some(SourceId::Win32kClipboard),
        EVENT_REGISTER_RAW_INPUT | EVENT_SET_WINDOWS_HOOK | EVENT_GET_ASYNC_KEY_STATE => Some(SourceId::Win32kKeyboard),
        _ => None,
    }
}

/// The keyword mask to enable for a sensor; `None` for sources that are not Win32k sensors.
pub const fn keywords_of(source: SourceId) -> Option<u64> {
    match source {
        SourceId::Win32kClipboard => Some(KEYWORDS_CLIPBOARD),
        SourceId::Win32kKeyboard => Some(KEYWORDS_KEYBOARD),
        _ => None,
    }
}

/// The event ids of a sensor; `None` for sources that are not Win32k sensors.
pub const fn event_ids_of(source: SourceId) -> Option<&'static [u16]> {
    match source {
        SourceId::Win32kClipboard => Some(&CLIPBOARD_EVENT_IDS),
        SourceId::Win32kKeyboard => Some(&KEYBOARD_EVENT_IDS),
        _ => None,
    }
}

/// What the provider puts into `pstrLib` of event 1002 when the hook was
/// installed without a module.
const HOOK_NO_MODULE: &str = "NULL";

/// What the adapter makes of one Win32k event.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "observations are owned values passed directly to the bounded sensor queue"
)]
pub enum Win32kEvent {
    /// One raw clipboard call (events 459, 460 and 463). Not an observation
    /// yet: feed it to [`crate::clipboard::ClipboardNormalizer`].
    Clipboard(ClipboardCall),
    /// A finished observation of the keyboard sensor (events 1001, 1002 and 1003).
    Observation(ObservationKind),
}

impl Win32kEvent {
    /// The sensor the event belongs to.
    pub const fn source(&self) -> SourceId {
        match self {
            Win32kEvent::Clipboard(_) => SourceId::Win32kClipboard,
            Win32kEvent::Observation(_) => SourceId::Win32kKeyboard,
        }
    }

    /// The raw clipboard call, when the event is one.
    pub const fn clipboard(&self) -> Option<&ClipboardCall> {
        match self {
            Win32kEvent::Clipboard(call) => Some(call),
            Win32kEvent::Observation(_) => None,
        }
    }

    /// The finished observation, when the event is one.
    pub const fn observation(&self) -> Option<&ObservationKind> {
        match self {
            Win32kEvent::Clipboard(_) => None,
            Win32kEvent::Observation(kind) => Some(kind),
        }
    }
}

/// Translates Win32k events. Holds the schema cache, so keep one adapter per
/// consumer thread for the life of the session.
#[derive(Debug, Default)]
pub struct Win32kAdapter {
    decoder: Decoder,
}

impl Win32kAdapter {
    /// A new adapter with an empty schema cache.
    pub fn new() -> Self {
        Self { decoder: Decoder::new() }
    }

    /// A new adapter that decodes with the given decoder (for example one
    /// pre-seeded with schemas, for tests and offline replays).
    pub fn with_decoder(decoder: Decoder) -> Self {
        Self { decoder }
    }

    /// Translates one event (module documentation, *Translation rules*).
    ///
    /// Returns `Ok(None)` for events this adapter is not about.
    pub fn translate(&mut self, event: &RawEvent<'_>) -> Result<Option<Win32kEvent>, AdapterError> {
        if event.provider() != PROVIDER || source_of(event.id()).is_none() {
            return Ok(None);
        }
        let fields =
            self.decoder.decode(event).map_err(|error| AdapterError::Decode { event_id: event.id(), error })?;
        Self::translate_fields(event.id(), event.pid(), event.timestamp(), &fields)
    }

    /// The pure part of [`Win32kAdapter::translate`]: from an event id, the
    /// header PID, the header time (FILETIME ticks) and already decoded
    /// fields to the adapter's result.
    pub fn translate_fields(
        event_id: u16,
        header_pid: u32,
        header_time: u64,
        fields: &Fields,
    ) -> Result<Option<Win32kEvent>, AdapterError> {
        let e = Expect { event_id, fields };
        let kind = match event_id {
            EVENT_READ_CLIPBOARD => {
                let caller = ProcessKey::new(e.u32("CallerPid")?, e.filetime("CallerProcessCreateTime")?);
                let owner_pid = e.u32("OwnerPid")?;
                let owner_created = e.filetime("OwnerProcessCreateTime")?;
                return Ok(Some(Win32kEvent::Clipboard(ClipboardCall::Read {
                    caller,
                    owner: (owner_pid != 0).then_some(ProcessKey::new(owner_pid, owner_created)),
                    sequence: e.u32("ClipboardSequenceNumber")?,
                    at: header_time,
                })));
            }
            EVENT_WRITE_CLIPBOARD_DENIED | EVENT_WRITE_CLIPBOARD => {
                let pid = e.u32("Pid")?;
                let created = if e.has("ProcessCreateTime") { e.filetime("ProcessCreateTime")? } else { 0 };
                let process = ProcessKey::new(pid, created);
                let call = if event_id == EVENT_WRITE_CLIPBOARD_DENIED {
                    ClipboardCall::SetDenied { process, at: header_time }
                } else {
                    ClipboardCall::Set { process, at: header_time }
                };
                return Ok(Some(Win32kEvent::Clipboard(call)));
            }
            EVENT_REGISTER_RAW_INPUT => ObservationKind::RawInputRegistration {
                process: ProcessKey::new(e.u32("ProcessId")?, e.filetime("ProcessCreateTime")?),
                usage_page: e.u16("UsagePage")?,
                usage: e.u16("Usage")?,
                flags: e.u32("Flags")?,
                windows: e.u32("cWindows")?,
                visible_windows: e.u32("cVisWindows")?,
                succeeded: e.u32("ReturnValue")? != 0,
            },
            EVENT_SET_WINDOWS_HOOK => {
                let module = e.str("pstrLib")?;
                ObservationKind::WindowsHook {
                    process: ProcessKey::weak(header_pid),
                    // Two's-complement reinterpretation: WH_MSGFILTER (-1) arrives as 0xFFFF_FFFF.
                    hook_type: e.u32("FilterType")?.cast_signed(),
                    module: (!module.is_empty() && module != HOOK_NO_MODULE).then(|| module.to_string()),
                    succeeded: e.u32("ReturnValue")? != 0,
                    repeats: None,
                }
            }
            EVENT_GET_ASYNC_KEY_STATE => {
                // The poller is named in the payload only. The header PID is
                // the process whose thread handled the key event: using it
                // would accuse the wrong program, so a payload without `PID`
                // is a schema mismatch, never a fallback to the header.
                let pid = e.u32("PID")?;
                let created = if e.has("ProcessCreateTime") { e.filetime("ProcessCreateTime")? } else { 0 };
                // The interval locates the polling in time; without it the
                // service uses the event time alone, so its absence is not a
                // reason to lose the event.
                let ms_since_last_key =
                    if e.has("MsSinceLastKeyEvent") { Some(e.u32("MsSinceLastKeyEvent")?) } else { None };
                ObservationKind::KeyStatePolling {
                    process: ProcessKey::new(pid, created),
                    background_calls: e.u32("BackgroundCallCount")?,
                    ms_since_last_key,
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(Win32kEvent::Observation(kind)))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::tdh::{InType, Schema, SchemaBuilder};

    /// The schemas of the six events as registered on build 26200.9974.
    pub(crate) fn schemas() -> Vec<Schema> {
        let b = |id| SchemaBuilder::new(PROVIDER, id, 0);
        let write = |id| b(id).field("Pid", InType::UInt32).field("ProcessCreateTime", InType::FileTime).build();
        [
            b(463)
                .field("CallerPid", InType::UInt32)
                .field("CallerProcessCreateTime", InType::FileTime)
                .field("OwnerPid", InType::UInt32)
                .field("OwnerProcessCreateTime", InType::FileTime)
                .field("ClipboardSequenceNumber", InType::UInt32)
                .build(),
            write(459),
            write(460),
            b(1001)
                .field("ReturnValue", InType::UInt32)
                .field("UsagePage", InType::UInt16)
                .field("Usage", InType::UInt16)
                .field("Flags", InType::UInt32)
                .field("hwndTarget", InType::Pointer)
                .field("ThreadStartAddress", InType::Pointer)
                .field("ThreadCreateTime", InType::FileTime)
                .field("ThreadId", InType::UInt32)
                .field("cWindows", InType::UInt32)
                .field("cVisWindows", InType::UInt32)
                .field("ThreadInfoFlags", InType::UInt64)
                .field("ProcessId", InType::UInt32)
                .field("ProcessCreateTime", InType::FileTime)
                .field("ProcessStartKey", InType::UInt64)
                .field("ThreadStartAddressMappedModuleName", InType::UnicodeString)
                .field("ThreadStartAddressQueryResult", InType::UInt32)
                .field("ThreadStartAddressVadAllocationBase", InType::Pointer)
                .field("ThreadStartAddressVadAllocationProtect", InType::UInt32)
                .field("ThreadStartAddressVadRegionType", InType::UInt32)
                .field("ThreadStartAddressVadRegionSize", InType::Pointer)
                .field("ThreadStartAddressVadProtect", InType::UInt32)
                .build(),
            b(1002)
                .field("FilterType", InType::UInt32)
                .field("pstrLib", InType::UnicodeString)
                .field("hmod", InType::Pointer)
                .field("pfnFilterProc", InType::Pointer)
                .field("ReturnValue", InType::UInt32)
                .build(),
            b(1003)
                .field("PID", InType::UInt32)
                .field("MsSinceLastKeyEvent", InType::UInt32)
                .field("BackgroundCallCount", InType::UInt32)
                .build(),
        ]
        .into_iter()
        .map(|schema| schema.expect("static schema"))
        .collect()
    }

    pub(crate) fn seeded_adapter() -> Win32kAdapter {
        let mut decoder = Decoder::new();
        for schema in schemas() {
            decoder.insert_schema(schema);
        }
        Win32kAdapter::with_decoder(decoder)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::seeded_adapter;
    use super::*;
    use crate::event::test_support::header;
    use crate::tdh::payload_support::Payload;
    use crate::tdh::{DecodeError, FieldError, Value};
    use r13_model::Capability;

    const T1: u64 = 134_000_000_000_000_000;
    const T2: u64 = 133_999_999_000_000_000;
    /// Header time used by the pure translation tests.
    const AT: u64 = 134_000_000_500_000_000;

    /// `translate_fields` with a neutral header time.
    fn translate(event_id: u16, header_pid: u32, fields: &Fields) -> Result<Option<Win32kEvent>, AdapterError> {
        Win32kAdapter::translate_fields(event_id, header_pid, AT, fields)
    }

    fn observation(kind: ObservationKind) -> Result<Option<Win32kEvent>, AdapterError> {
        Ok(Some(Win32kEvent::Observation(kind)))
    }

    fn clipboard(call: ClipboardCall) -> Result<Option<Win32kEvent>, AdapterError> {
        Ok(Some(Win32kEvent::Clipboard(call)))
    }

    /// The observation of a translation that must have produced one.
    fn kind_of(result: Result<Option<Win32kEvent>, AdapterError>) -> ObservationKind {
        match result {
            Ok(Some(Win32kEvent::Observation(kind))) => kind,
            other => panic!("expected an observation, got {other:?}"),
        }
    }

    #[test]
    fn constants_match_the_manifest() {
        assert_eq!(PROVIDER.to_string(), "8c416c79-d49b-4f01-a467-e56d3aa8234c");
        assert_eq!(KEYWORD_AUDIT_API_CALLS, 0x400);
        assert_eq!(KEYWORD_WRITE_CLIPBOARD, 0x40000000000);
        assert_eq!(KEYWORD_READ_CLIPBOARD, 0x80000000000);
        assert_eq!(KEYWORDS_CLIPBOARD, 0xC0000000000);
        assert_eq!(KEYWORDS_ALL, 0xC0000000400);
        assert_eq!(ALL_EVENT_IDS, [459, 460, 463, 1001, 1002, 1003]);
    }

    #[test]
    fn every_id_belongs_to_exactly_one_sensor() {
        for id in CLIPBOARD_EVENT_IDS {
            assert_eq!(source_of(id), Some(SourceId::Win32kClipboard));
        }
        for id in KEYBOARD_EVENT_IDS {
            assert_eq!(source_of(id), Some(SourceId::Win32kKeyboard));
        }
        for id in [0u16, 1, 458, 461, 462, 464, 1000, 1004, u16::MAX] {
            assert_eq!(source_of(id), None, "id {id}");
        }
        for id in ALL_EVENT_IDS {
            let source = source_of(id).unwrap();
            assert!(event_ids_of(source).unwrap().contains(&id));
        }
        assert_eq!(keywords_of(SourceId::Win32kClipboard), Some(KEYWORDS_CLIPBOARD));
        assert_eq!(keywords_of(SourceId::Win32kKeyboard), Some(KEYWORD_AUDIT_API_CALLS));
        for other in [SourceId::KernelProcess, SourceId::Wts, SourceId::Wfp, SourceId::WfpInbound, SourceId::Journal] {
            assert_eq!(keywords_of(other), None);
            assert_eq!(event_ids_of(other), None);
        }
    }

    fn read_fields(owner_pid: u32) -> Fields {
        Fields::from_pairs([
            ("CallerPid", Value::U32(29116)),
            ("CallerProcessCreateTime", Value::FileTime(T1)),
            ("OwnerPid", Value::U32(owner_pid)),
            ("OwnerProcessCreateTime", Value::FileTime(if owner_pid == 0 { 0 } else { T2 })),
            ("ClipboardSequenceNumber", Value::U32(7174)),
        ])
    }

    #[test]
    fn clipboard_read_with_and_without_owner() {
        assert_eq!(
            translate(463, 1, &read_fields(26140)),
            clipboard(ClipboardCall::Read {
                caller: ProcessKey::new(29116, T1),
                owner: Some(ProcessKey::new(26140, T2)),
                sequence: 7174,
                at: AT,
            })
        );
        assert_eq!(
            translate(463, 1, &read_fields(0)),
            clipboard(ClipboardCall::Read { caller: ProcessKey::new(29116, T1), owner: None, sequence: 7174, at: AT })
        );
    }

    #[test]
    fn clipboard_read_ignores_the_header_pid_and_carries_the_header_time() {
        let a = translate(463, 1, &read_fields(5)).unwrap();
        let b = translate(463, 99999, &read_fields(5)).unwrap();
        assert_eq!(a, b);
        let later = Win32kAdapter::translate_fields(463, 1, AT + 2_000, &read_fields(5)).unwrap().unwrap();
        assert!(matches!(later, Win32kEvent::Clipboard(ClipboardCall::Read { at, .. }) if at == AT + 2_000));
    }

    #[test]
    fn clipboard_set_and_denied_set_are_different_raw_calls() {
        let fields = Fields::from_pairs([("Pid", Value::U32(4321)), ("ProcessCreateTime", Value::FileTime(T1))]);
        let process = ProcessKey::new(4321, T1);
        assert_eq!(translate(460, 1, &fields), clipboard(ClipboardCall::Set { process, at: AT }));
        assert_eq!(translate(459, 1, &fields), clipboard(ClipboardCall::SetDenied { process, at: AT }));
        // Neither is an observation yet, and both belong to the clipboard sensor.
        let event = translate(460, 1, &fields).unwrap().unwrap();
        assert_eq!(event.source(), SourceId::Win32kClipboard);
        assert_eq!(event.observation(), None);
        assert_eq!(event.clipboard(), Some(&ClipboardCall::Set { process, at: AT }));
    }

    #[test]
    fn clipboard_set_without_create_time_is_weak_but_without_pid_is_a_mismatch() {
        let no_time = Fields::from_pairs([("Pid", Value::U32(4321))]);
        let got = translate(459, 1, &no_time).unwrap().unwrap();
        assert_eq!(got, Win32kEvent::Clipboard(ClipboardCall::SetDenied { process: ProcessKey::weak(4321), at: AT }));
        assert!(!got.clipboard().unwrap().process().is_exact());

        let no_pid = Fields::from_pairs([("ProcessCreateTime", Value::FileTime(T1))]);
        assert_eq!(
            translate(460, 77, &no_pid),
            Err(AdapterError::SchemaMismatch {
                event_id: 460,
                field: "Pid",
                cause: FieldError::Missing { field: "Pid".into() }
            })
        );

        // A create time of the wrong type is not silently treated as absent.
        let bad_time = Fields::from_pairs([("Pid", Value::U32(1)), ("ProcessCreateTime", Value::U64(T1))]);
        assert!(matches!(
            translate(459, 1, &bad_time),
            Err(AdapterError::SchemaMismatch { event_id: 459, field: "ProcessCreateTime", .. })
        ));
    }

    fn raw_input_fields(return_value: u32, flags: u32) -> Fields {
        Fields::from_pairs([
            ("ReturnValue", Value::U32(return_value)),
            ("UsagePage", Value::U16(1)),
            ("Usage", Value::U16(6)),
            ("Flags", Value::U32(flags)),
            ("hwndTarget", Value::Pointer(0)),
            ("cWindows", Value::U32(3)),
            ("cVisWindows", Value::U32(1)),
            ("ProcessId", Value::U32(5000)),
            ("ProcessCreateTime", Value::FileTime(T1)),
        ])
    }

    #[test]
    fn raw_input_registration() {
        let got = translate(1001, 1, &raw_input_fields(1, 0x100)).unwrap().unwrap();
        assert_eq!(got.source(), SourceId::Win32kKeyboard);
        assert_eq!(got.clipboard(), None);
        assert_eq!(
            got.observation(),
            Some(&ObservationKind::RawInputRegistration {
                process: ProcessKey::new(5000, T1),
                usage_page: 1,
                usage: 6,
                flags: 0x100,
                windows: 3,
                visible_windows: 1,
                succeeded: true,
            })
        );
        let failed = kind_of(translate(1001, 1, &raw_input_fields(0, 1)));
        assert!(matches!(failed, ObservationKind::RawInputRegistration { succeeded: false, flags: 1, .. }));
    }

    fn hook_fields(filter_type: u32, lib: &str, return_value: u32) -> Fields {
        Fields::from_pairs([
            ("FilterType", Value::U32(filter_type)),
            ("pstrLib", Value::WideString(lib.into())),
            ("hmod", Value::Pointer(0x7FF6_0000_0000)),
            ("pfnFilterProc", Value::Pointer(0x7FF6_0000_1234)),
            ("ReturnValue", Value::U32(return_value)),
        ])
    }

    #[test]
    fn windows_hook_uses_the_header_pid_as_a_weak_key() {
        let got = kind_of(translate(1002, 4242, &hook_fields(13, "C:\\x\\hook.dll", 0x1234)));
        assert_eq!(
            got,
            ObservationKind::WindowsHook {
                process: ProcessKey::weak(4242),
                hook_type: r13_model::hook::WH_KEYBOARD_LL,
                module: Some("C:\\x\\hook.dll".into()),
                succeeded: true,
                repeats: None,
            }
        );
        assert!(!got.subject().unwrap().is_exact());
    }

    #[test]
    fn windows_hook_without_a_module() {
        // The provider's own spelling of "no module", as captured live.
        assert_eq!(
            translate(1002, 7, &hook_fields(4, "NULL", 1)),
            observation(ObservationKind::WindowsHook {
                process: ProcessKey::weak(7),
                hook_type: 4,
                module: None,
                succeeded: true,
                repeats: None,
            })
        );
        // Only the exact text is special: these are module names.
        for name in ["null", "NULL.dll", " NULL", "C:\\NULL"] {
            let got = kind_of(translate(1002, 7, &hook_fields(4, name, 1)));
            assert!(
                matches!(&got, ObservationKind::WindowsHook { module: Some(m), .. } if m == name),
                "{name}: {got:?}"
            );
        }
    }

    #[test]
    fn windows_hook_empty_module_failed_call_and_negative_type() {
        assert_eq!(
            translate(1002, 7, &hook_fields(0xFFFF_FFFF, "", 0)),
            observation(ObservationKind::WindowsHook {
                process: ProcessKey::weak(7),
                hook_type: -1,
                module: None,
                succeeded: false,
                repeats: None,
            })
        );
    }

    /// Every hook type the laboratory saw in event 1002 becomes a
    /// `WindowsHook`; none is dropped here. Which of them concern the
    /// keyboard is the model's decision.
    #[test]
    fn every_hook_type_is_reported_and_the_model_decides_the_capability() {
        let types: [(i32, bool); 13] = [
            (-1, false), // WH_MSGFILTER
            (0, true),   // WH_JOURNALRECORD
            (2, true),   // WH_KEYBOARD
            (3, true),   // WH_GETMESSAGE
            (4, false),  // WH_CALLWNDPROC
            (5, false),  // WH_CBT
            (7, false),  // WH_MOUSE
            (9, false),  // WH_DEBUG
            (10, false), // WH_SHELL
            (11, false), // WH_FOREGROUNDIDLE
            (12, false), // WH_CALLWNDPROCRET
            (13, true),  // WH_KEYBOARD_LL
            (14, false), // WH_MOUSE_LL
        ];
        for (hook_type, keyboard) in types {
            let got = kind_of(translate(1002, 7, &hook_fields(hook_type.cast_unsigned(), "NULL", 1)));
            assert!(
                matches!(got, ObservationKind::WindowsHook { hook_type: t, .. } if t == hook_type),
                "{hook_type}: {got:?}"
            );
            assert_eq!(got.capability(), keyboard.then_some(Capability::KbdHook), "hook type {hook_type}");
        }
        // An unknown type is passed on as it is, too.
        let unknown = kind_of(translate(1002, 7, &hook_fields(99, "NULL", 1)));
        assert!(matches!(unknown, ObservationKind::WindowsHook { hook_type: 99, .. }));
        assert_eq!(unknown.capability(), None);
    }

    #[test]
    fn key_state_polling_takes_the_poller_from_the_payload_never_from_the_header() {
        // As captured by the laboratory: header PID 60800 (the process whose
        // thread handled the key event), payload PID 4492 (the poller).
        let fields = Fields::from_pairs([
            ("PID", Value::U32(4492)),
            ("MsSinceLastKeyEvent", Value::U32(47)),
            ("BackgroundCallCount", Value::U32(5000)),
        ]);
        assert_eq!(
            translate(1003, 60800, &fields),
            observation(ObservationKind::KeyStatePolling {
                process: ProcessKey::weak(4492),
                background_calls: 5000,
                ms_since_last_key: Some(47)
            })
        );
        // The header PID has no influence at all.
        assert_eq!(translate(1003, 60800, &fields), translate(1003, 4, &fields));
    }

    #[test]
    fn key_state_polling_without_its_interval_is_kept() {
        // The interval only locates the polling in time: an event without it
        // is translated with `None` and the service uses the event time.
        let fields = Fields::from_pairs([("PID", Value::U32(4492)), ("BackgroundCallCount", Value::U32(5000))]);
        assert_eq!(
            translate(1003, 60800, &fields),
            observation(ObservationKind::KeyStatePolling {
                process: ProcessKey::weak(4492),
                background_calls: 5000,
                ms_since_last_key: None
            })
        );
        // Present with the wrong type it is still a schema mismatch.
        let bad = Fields::from_pairs([
            ("PID", Value::U32(4492)),
            ("MsSinceLastKeyEvent", Value::WideString("47".into())),
            ("BackgroundCallCount", Value::U32(5000)),
        ]);
        assert!(matches!(
            translate(1003, 4, &bad),
            Err(AdapterError::SchemaMismatch { event_id: 1003, field: "MsSinceLastKeyEvent", .. })
        ));
    }

    #[test]
    fn key_state_polling_schema_variants() {
        // No PID in the payload: a schema mismatch. The header PID names
        // another process and must not be used as a fallback.
        let no_pid =
            Fields::from_pairs([("MsSinceLastKeyEvent", Value::U32(1)), ("BackgroundCallCount", Value::U32(2))]);
        assert_eq!(
            translate(1003, 4242, &no_pid),
            Err(AdapterError::SchemaMismatch {
                event_id: 1003,
                field: "PID",
                cause: FieldError::Missing { field: "PID".into() }
            })
        );
        // A create time in the payload makes the key exact.
        let with_time = Fields::from_pairs([
            ("PID", Value::U32(900)),
            ("ProcessCreateTime", Value::FileTime(T1)),
            ("MsSinceLastKeyEvent", Value::U32(1)),
            ("BackgroundCallCount", Value::U32(2)),
        ]);
        let got = kind_of(translate(1003, 4, &with_time));
        assert_eq!(got.subject(), Some(ProcessKey::new(900, T1)));
        // The counters are not optional.
        let no_counter = Fields::from_pairs([("PID", Value::U32(900)), ("MsSinceLastKeyEvent", Value::U32(1))]);
        assert!(matches!(
            translate(1003, 4, &no_counter),
            Err(AdapterError::SchemaMismatch { event_id: 1003, field: "BackgroundCallCount", .. })
        ));
        // A PID of the wrong type is a mismatch as well.
        let bad_pid = Fields::from_pairs([
            ("PID", Value::WideString("900".into())),
            ("MsSinceLastKeyEvent", Value::U32(1)),
            ("BackgroundCallCount", Value::U32(2)),
        ]);
        assert!(matches!(
            translate(1003, 4, &bad_pid),
            Err(AdapterError::SchemaMismatch { event_id: 1003, field: "PID", .. })
        ));
    }

    #[test]
    fn each_required_field_is_reported_when_missing() {
        let polling = Fields::from_pairs([
            ("PID", Value::U32(900)),
            ("MsSinceLastKeyEvent", Value::U32(1)),
            ("BackgroundCallCount", Value::U32(2)),
        ]);
        let set = Fields::from_pairs([("Pid", Value::U32(4321)), ("ProcessCreateTime", Value::FileTime(T1))]);
        let cases: [(u16, Fields, &[&str]); 6] = [
            (
                463,
                read_fields(5),
                &[
                    "CallerPid",
                    "CallerProcessCreateTime",
                    "OwnerPid",
                    "OwnerProcessCreateTime",
                    "ClipboardSequenceNumber",
                ],
            ),
            (460, set.clone(), &["Pid"]),
            (459, set, &["Pid"]),
            (
                1001,
                raw_input_fields(1, 0),
                &[
                    "ProcessId",
                    "ProcessCreateTime",
                    "UsagePage",
                    "Usage",
                    "Flags",
                    "cWindows",
                    "cVisWindows",
                    "ReturnValue",
                ],
            ),
            (1002, hook_fields(13, "", 1), &["FilterType", "pstrLib", "ReturnValue"]),
            (1003, polling, &["PID", "BackgroundCallCount"]),
        ];
        for (id, full, required) in cases {
            assert!(translate(id, 1, &full).unwrap().is_some());
            for missing in required {
                let without =
                    Fields::from_pairs(full.iter().filter(|(name, _)| name != missing).map(|(n, v)| (n, v.clone())));
                match translate(id, 1, &without) {
                    Err(AdapterError::SchemaMismatch { event_id, field, cause: FieldError::Missing { .. } }) => {
                        assert_eq!((event_id, field), (id, *missing));
                    }
                    other => panic!("event {id} without {missing}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn wrong_types_are_mismatches() {
        let mut pairs: Vec<(String, Value)> = read_fields(5).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[0].1 = Value::U64(29116); // CallerPid widened beyond what the adapter accepts
        assert!(matches!(
            translate(463, 1, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch {
                event_id: 463,
                field: "CallerPid",
                cause: FieldError::WrongType { found: "u64", .. }
            })
        ));
        let mut pairs: Vec<(String, Value)> = read_fields(5).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[1].1 = Value::U64(T1); // a FILETIME declared as a plain integer
        assert!(matches!(
            translate(463, 1, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch { field: "CallerProcessCreateTime", .. })
        ));
        let mut pairs: Vec<(String, Value)> =
            raw_input_fields(1, 0).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[1].1 = Value::U32(1); // UsagePage wider than u16
        assert!(matches!(
            translate(1001, 1, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch { field: "UsagePage", .. })
        ));
        let mut pairs: Vec<(String, Value)> =
            hook_fields(13, "", 1).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[1].1 = Value::Pointer(0); // pstrLib as a raw pointer
        assert!(matches!(
            translate(1002, 1, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch { field: "pstrLib", .. })
        ));
    }

    #[test]
    fn unknown_ids_translate_to_nothing() {
        assert_eq!(translate(461, 1, &Fields::default()), Ok(None));
        assert_eq!(translate(0, 1, &read_fields(1)), Ok(None));
    }

    #[test]
    fn translate_decodes_a_real_shaped_payload_end_to_end() {
        let mut adapter = seeded_adapter();
        let data = Payload::new().u32(29116).u64(T1).u32(26140).u64(T2).u32(7174).build();
        let read_header = header(PROVIDER, 463, 0, 29116);
        let event = RawEvent::synthetic(read_header, &data);
        assert_eq!(
            adapter.translate(&event),
            clipboard(ClipboardCall::Read {
                caller: ProcessKey::new(29116, T1),
                owner: Some(ProcessKey::new(26140, T2)),
                sequence: 7174,
                at: read_header.timestamp,
            })
        );

        // 460 and 459 share one layout; the time comes from the header at 100 ns resolution.
        let data = Payload::new().u32(0xFA00).u64(T1).build();
        let mut set_header = header(PROVIDER, 460, 0, 0xFA00);
        set_header.timestamp = T1 + 9_850;
        let process = ProcessKey::new(0xFA00, T1);
        assert_eq!(
            adapter.translate(&RawEvent::synthetic(set_header, &data)),
            clipboard(ClipboardCall::Set { process, at: T1 + 9_850 })
        );
        let mut denied_header = header(PROVIDER, 459, 0, 0xFA00);
        denied_header.timestamp = T1 + 9_860;
        assert_eq!(
            adapter.translate(&RawEvent::synthetic(denied_header, &data)),
            clipboard(ClipboardCall::SetDenied { process, at: T1 + 9_860 })
        );

        // 1001 with the full 21-field layout, 64-bit pointers.
        let data = Payload::new()
            .u32(1) // ReturnValue
            .u16(1) // UsagePage
            .u16(6) // Usage
            .u32(1) // Flags = RIDEV_REMOVE
            .u64(0) // hwndTarget
            .u64(0x7FF6_1234_0000) // ThreadStartAddress
            .u64(T2) // ThreadCreateTime
            .u32(100) // ThreadId
            .u32(0) // cWindows
            .u32(0) // cVisWindows
            .u64(0) // ThreadInfoFlags
            .u32(5000) // ProcessId
            .u64(T1) // ProcessCreateTime
            .u64(0x0011_0000_0000_0042) // ProcessStartKey
            .wstr("\\Device\\HarddiskVolume3\\x\\etw_tail.exe")
            .u32(0)
            .u64(0x7FF6_1234_0000)
            .u32(0x80)
            .u32(0x0100_0000)
            .u64(0x1000)
            .u32(0x20)
            .build();
        let event = RawEvent::synthetic(header(PROVIDER, 1001, 0, 5000), &data);
        assert_eq!(
            adapter.translate(&event),
            observation(ObservationKind::RawInputRegistration {
                process: ProcessKey::new(5000, T1),
                usage_page: 1,
                usage: 6,
                flags: 1,
                windows: 0,
                visible_windows: 0,
                succeeded: true,
            })
        );

        // 1002: the header PID is the only process information.
        let data = Payload::new().u32(13).wstr("").u64(0).u64(0x7FF6_0000_1234).u32(0xABCD).build();
        let event = RawEvent::synthetic(header(PROVIDER, 1002, 0, 31337), &data);
        assert_eq!(
            adapter.translate(&event),
            observation(ObservationKind::WindowsHook {
                process: ProcessKey::weak(31337),
                hook_type: 13,
                module: None,
                succeeded: true,
                repeats: None,
            })
        );

        // 1003: the payload PID is the only process information that counts.
        let data = Payload::new().u32(4492).u32(47).u32(5000).build();
        let event = RawEvent::synthetic(header(PROVIDER, 1003, 0, 60800), &data);
        assert_eq!(
            adapter.translate(&event),
            observation(ObservationKind::KeyStatePolling {
                process: ProcessKey::weak(4492),
                background_calls: 5000,
                ms_since_last_key: Some(47)
            })
        );
    }

    #[test]
    fn translate_reports_truncated_payloads_as_decode_errors() {
        let mut adapter = seeded_adapter();
        let full = Payload::new().u32(29116).u64(T1).u32(26140).u64(T2).u32(7174).build();
        for len in 0..full.len() {
            let event = RawEvent::synthetic(header(PROVIDER, 463, 0, 1), &full[..len]);
            assert!(
                matches!(
                    adapter.translate(&event),
                    Err(AdapterError::Decode { event_id: 463, error: DecodeError::Truncated { .. } })
                ),
                "length {len}"
            );
        }
    }

    #[test]
    fn translate_skips_other_providers_and_ids_without_decoding() {
        // No schemas are seeded: any decode attempt would have to ask TDH and
        // would show up as a cache miss.
        let mut adapter = Win32kAdapter::new();
        let other_provider = RawEvent::synthetic(header(Guid::from_u128(1), 463, 0, 1), &[1, 2, 3]);
        assert_eq!(adapter.translate(&other_provider), Ok(None));
        let other_id = RawEvent::synthetic(header(PROVIDER, 464, 0, 1), &[1, 2, 3]);
        assert_eq!(adapter.translate(&other_id), Ok(None));
        assert_eq!(adapter.decoder.cache_stats().misses, 0);
    }

    #[test]
    fn a_schema_without_the_expected_field_is_a_mismatch_not_a_guess() {
        // The provider "renamed" CallerPid: the adapter must refuse rather than read by position.
        let mut decoder = Decoder::new();
        decoder.insert_schema(
            crate::tdh::SchemaBuilder::new(PROVIDER, 463, 0)
                .field("Caller", crate::tdh::InType::UInt32)
                .field("CallerProcessCreateTime", crate::tdh::InType::FileTime)
                .field("OwnerPid", crate::tdh::InType::UInt32)
                .field("OwnerProcessCreateTime", crate::tdh::InType::FileTime)
                .field("ClipboardSequenceNumber", crate::tdh::InType::UInt32)
                .build()
                .unwrap(),
        );
        let mut adapter = Win32kAdapter::with_decoder(decoder);
        let data = Payload::new().u32(29116).u64(T1).u32(26140).u64(T2).u32(7174).build();
        let event = RawEvent::synthetic(header(PROVIDER, 463, 0, 1), &data);
        assert!(matches!(
            adapter.translate(&event),
            Err(AdapterError::SchemaMismatch { event_id: 463, field: "CallerPid", .. })
        ));
    }

    /// Asks TDH for the schemas registered on this machine and checks that
    /// every field the adapter needs is there with an accepted type. Needs no
    /// elevation, but depends on the Windows build (written for 26200).
    #[test]
    #[ignore = "depends on the Windows build: reads the Win32k manifest registered on this machine"]
    fn live_registered_schemas_have_the_fields_the_adapter_needs() {
        use crate::tdh::InType;
        let expected: [(u16, &[(&str, InType)]); 6] = [
            (
                463,
                &[
                    ("CallerPid", InType::UInt32),
                    ("CallerProcessCreateTime", InType::FileTime),
                    ("OwnerPid", InType::UInt32),
                    ("OwnerProcessCreateTime", InType::FileTime),
                    ("ClipboardSequenceNumber", InType::UInt32),
                ],
            ),
            (459, &[("Pid", InType::UInt32), ("ProcessCreateTime", InType::FileTime)]),
            (460, &[("Pid", InType::UInt32), ("ProcessCreateTime", InType::FileTime)]),
            (
                1001,
                &[
                    ("ReturnValue", InType::UInt32),
                    ("UsagePage", InType::UInt16),
                    ("Usage", InType::UInt16),
                    ("Flags", InType::UInt32),
                    ("cWindows", InType::UInt32),
                    ("cVisWindows", InType::UInt32),
                    ("ProcessId", InType::UInt32),
                    ("ProcessCreateTime", InType::FileTime),
                ],
            ),
            (
                1002,
                &[("FilterType", InType::UInt32), ("pstrLib", InType::UnicodeString), ("ReturnValue", InType::UInt32)],
            ),
            (
                1003,
                &[
                    ("PID", InType::UInt32),
                    ("MsSinceLastKeyEvent", InType::UInt32),
                    ("BackgroundCallCount", InType::UInt32),
                ],
            ),
        ];
        let mut decoder = Decoder::new();
        for (id, fields) in expected {
            let event = RawEvent::synthetic(header(PROVIDER, id, 0, 1), &[]);
            let schema = decoder.schema(&event).unwrap_or_else(|e| panic!("event {id}: {e}"));
            for (name, in_type) in fields {
                let field = schema.field(name).unwrap_or_else(|| panic!("event {id}: field {name} missing"));
                assert_eq!(field.in_type, Some(*in_type), "event {id} field {name}");
            }
        }
    }

    /// Needs an elevated process. Checks the one thing about event 1002 the
    /// payload cannot tell: that the event header's PID is the process that
    /// called `SetWindowsHookEx`.
    ///
    /// The hook is `WH_CALLWNDPROC`, scoped to the test's own thread, which
    /// has no window: the procedure can never be called and no input of any
    /// kind can reach it. It is removed immediately.
    #[test]
    #[ignore = "needs elevation: starts a real ETW session"]
    fn live_hook_event_names_the_caller_in_its_header() {
        use crate::consumer::Consumer;
        use crate::session::{SessionConfig, TraceSession};
        use std::sync::mpsc::sync_channel;
        use std::time::{Duration, Instant};
        use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
        use windows::Win32::System::Threading::GetCurrentThreadId;
        use windows::Win32::UI::WindowsAndMessaging::{
            CallNextHookEx, SetWindowsHookExW, UnhookWindowsHookEx, WH_CALLWNDPROC,
        };

        unsafe extern "system" fn pass_on(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
            // SAFETY: forwards the unchanged arguments, as every hook procedure must.
            unsafe { CallNextHookEx(None, code, wparam, lparam) }
        }

        let name = format!("RADAR13-dev-etw-test-hook-{}", std::process::id());
        let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        session.enable_provider(PROVIDER, LEVEL, KEYWORDS_KEYBOARD, Some(&[EVENT_SET_WINDOWS_HOOK])).unwrap();
        let (tx, rx) = sync_channel(256);
        let mut adapter = Win32kAdapter::new();
        let consumer = Consumer::spawn(&name, move |event| {
            if event.provider() == PROVIDER && event.id() == EVENT_SET_WINDOWS_HOOK {
                let _ = tx.try_send((event.pid(), event.tid(), adapter.translate(event)));
            }
        })
        .unwrap();

        // SAFETY: no preconditions; returns the calling thread's id.
        let own_tid = unsafe { GetCurrentThreadId() };
        // SAFETY: `pass_on` is a valid hook procedure for the life of the
        // process; a null module is allowed for a hook on a thread of this
        // process; the thread id is this thread's.
        let hook = unsafe { SetWindowsHookExW(WH_CALLWNDPROC, Some(pass_on), None, own_tid) }.unwrap();
        // SAFETY: `hook` was just returned by SetWindowsHookExW and is removed once.
        unsafe { UnhookWindowsHookEx(hook) }.unwrap();
        session.flush().unwrap();

        let own_pid = std::process::id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let found = loop {
            let left =
                deadline.checked_duration_since(Instant::now()).expect("no 1002 event for this process within 5 s");
            let (pid, tid, translated) = rx.recv_timeout(left).expect("no 1002 event for this process within 5 s");
            // Other processes on the machine may install hooks in the same seconds.
            if pid == own_pid {
                break (tid, translated.unwrap());
            }
        };
        println!("1002 for this process: header tid {} (caller tid {own_tid}), {:?}", found.0, found.1);
        assert_eq!(found.0, own_tid, "the header also names the calling thread");
        match found.1 {
            Some(Win32kEvent::Observation(kind @ ObservationKind::WindowsHook { .. })) => {
                assert_eq!(
                    kind,
                    ObservationKind::WindowsHook {
                        process: ProcessKey::weak(own_pid),
                        hook_type: 4, // WH_CALLWNDPROC
                        module: None, // no module was given (the payload says NULL)
                        succeeded: true,
                        repeats: None,
                    }
                );
                assert_eq!(
                    kind.capability(),
                    None,
                    "a WH_CALLWNDPROC hook is recorded but is not a keyboard capability"
                );
            }
            other => panic!("unexpected translation: {other:?}"),
        }
        let report = consumer.stop(Duration::from_secs(5));
        assert!(report.ended);
        session.stop().unwrap();
    }
}
