//! `r13-probe schema`: ladder step 1, read through `r13-etw`.
//!
//! # Algorithm
//!
//! 1. For every event in [`EVENTS`] and every version `0..=`[`MAX_VERSION_PROBE`],
//!    ask TDH for the registered schema through [`r13_etw::tdh::Decoder::schema`]
//!    with a synthetic record that carries only the provider GUID, id and
//!    version (enough for manifest providers). `SchemaNotFound` means "this
//!    version is not registered"; any other error is recorded.
//! 2. The highest registered version is the one checked: live events carry it
//!    (Kernel-Process 1 is v4 on build 26200.9974; Win32k events are all v0).
//! 3. Every field the adapter reads ([`EventSpec::required`]) must be present
//!    with an accepted input type ([`FieldType::accepts`]). Optional fields
//!    ([`EventSpec::optional`]) are reported when absent but do not fail the
//!    row: the adapter works without them, with less precision.
//! 4. The event is `verified` when a version exists, no lookup failed with an
//!    unexpected error and nothing required is missing.
//!
//! [`MAX_VERSION_PROBE`] is 7: the highest version seen in the lab manifests
//! is 4, and every probe is one TDH call, so scanning a few more is cheap and
//! notices a newer version on a later build.
//!
//! # What it does NOT prove
//!
//! A registered schema says nothing about whether, when or for whom the event
//! is written (steps 2..=5). A schema found by TDH may also differ from what a
//! live event of an unexpected version carries; the live run decodes every
//! event with its own version and counts failures as undecoded.
//!
//! Needs no elevation: TDH reads the registered manifests.

use serde::{Deserialize, Serialize};

use r13_etw::tdh::{DecodeError, Decoder, InType, Schema};
use r13_etw::{EventHeader, RawEvent, kernel_process, win32k};

use crate::evaluate::Provider;

/// Highest event version probed (module documentation).
pub const MAX_VERSION_PROBE: u8 = 7;

/// The value kind an adapter reads from a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// 32-bit unsigned.
    U32,
    /// 16-bit unsigned.
    U16,
    /// 64-bit unsigned.
    U64,
    /// FILETIME.
    FileTime,
    /// A string.
    Str,
    /// A pointer.
    Pointer,
}

impl FieldType {
    /// Whether a field of this TDH input type yields the value the adapter reads.
    pub const fn accepts(self, in_type: InType) -> bool {
        match self {
            FieldType::U32 => matches!(in_type, InType::UInt32 | InType::HexInt32),
            FieldType::U16 => matches!(in_type, InType::UInt16),
            FieldType::U64 => matches!(in_type, InType::UInt64 | InType::HexInt64),
            FieldType::FileTime => matches!(in_type, InType::FileTime),
            FieldType::Str => matches!(
                in_type,
                InType::UnicodeString
                    | InType::AnsiString
                    | InType::CountedString
                    | InType::CountedAnsiString
                    | InType::NonNullTerminatedString
                    | InType::NonNullTerminatedAnsiString
            ),
            FieldType::Pointer => matches!(in_type, InType::Pointer | InType::SizeT),
        }
    }
}

/// An event whose schema is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventSpec {
    /// Provider.
    pub provider: Provider,
    /// Event id.
    pub id: u16,
    /// Short English name.
    pub name: &'static str,
    /// Fields the adapter reads.
    pub required: &'static [(&'static str, FieldType)],
    /// Fields the adapter uses when present.
    pub optional: &'static [(&'static str, FieldType)],
}

use FieldType::{FileTime as FT, Pointer as PTR, Str as STR, U16, U32, U64};

const PROCESS_FIELDS: &[(&str, FieldType)] =
    &[("ProcessID", U32), ("CreateTime", FT), ("ParentProcessID", U32), ("SessionID", U32), ("ImageName", STR)];
const PROCESS_SEQUENCES: &[(&str, FieldType)] = &[("ProcessSequenceNumber", U64), ("ParentProcessSequenceNumber", U64)];

/// The events of the task: Win32k 459, 460, 463, 1000..=1003, Kernel-Process 1, 2, 15.
pub const EVENTS: &[EventSpec] = &[
    EventSpec {
        provider: Provider::Win32k,
        id: 459,
        name: "WriteClipboard denied by UI limit",
        required: &[("Pid", U32), ("ProcessCreateTime", FT)],
        optional: &[],
    },
    EventSpec {
        provider: Provider::Win32k,
        id: 460,
        name: "SetClipboardData",
        required: &[("Pid", U32), ("ProcessCreateTime", FT)],
        optional: &[],
    },
    EventSpec {
        provider: Provider::Win32k,
        id: 463,
        name: "GetClipboardData",
        required: &[
            ("CallerPid", U32),
            ("CallerProcessCreateTime", FT),
            ("OwnerPid", U32),
            ("OwnerProcessCreateTime", FT),
            ("ClipboardSequenceNumber", U32),
        ],
        optional: &[],
    },
    EventSpec {
        provider: Provider::Win32k,
        id: 1000,
        name: "SetWinEventHook",
        required: &[
            ("eventMin", U32),
            ("eventMax", U32),
            ("idEventProcess", U32),
            ("idEventThread", U32),
            ("Flags", U32),
            ("HookInstance", PTR),
        ],
        optional: &[],
    },
    EventSpec {
        provider: Provider::Win32k,
        id: 1001,
        name: "RegisterRawInputDevices",
        required: &[
            ("ReturnValue", U32),
            ("UsagePage", U16),
            ("Usage", U16),
            ("Flags", U32),
            ("cWindows", U32),
            ("cVisWindows", U32),
            ("ProcessId", U32),
            ("ProcessCreateTime", FT),
        ],
        optional: &[],
    },
    EventSpec {
        provider: Provider::Win32k,
        id: 1002,
        name: "SetWindowsHookEx",
        required: &[("FilterType", U32), ("pstrLib", STR), ("ReturnValue", U32)],
        optional: &[],
    },
    EventSpec {
        provider: Provider::Win32k,
        id: 1003,
        name: "GetAsyncKeyState background polling",
        required: &[("PID", U32), ("MsSinceLastKeyEvent", U32), ("BackgroundCallCount", U32)],
        optional: &[],
    },
    EventSpec {
        provider: Provider::KernelProcess,
        id: 1,
        name: "ProcessStart",
        required: PROCESS_FIELDS,
        optional: PROCESS_SEQUENCES,
    },
    EventSpec {
        provider: Provider::KernelProcess,
        id: 2,
        name: "ProcessStop",
        required: &[("ProcessID", U32), ("CreateTime", FT), ("ExitCode", U32)],
        optional: &[],
    },
    EventSpec {
        provider: Provider::KernelProcess,
        id: 15,
        name: "ProcessRundown",
        required: PROCESS_FIELDS,
        optional: PROCESS_SEQUENCES,
    },
];

/// One field of a schema, as reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldEntry {
    /// Field name.
    pub name: String,
    /// TDH input type (debug form), `null` for a structure.
    pub in_type: Option<String>,
}

/// The schema result of one event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaResult {
    /// Provider.
    pub provider: Provider,
    /// Event id.
    pub id: u16,
    /// Short English name.
    pub name: String,
    /// Registered versions found in `0..=MAX_VERSION_PROBE`.
    pub versions: Vec<u8>,
    /// The version checked (highest registered).
    pub checked_version: Option<u8>,
    /// Fields of the checked version, in schema order.
    pub fields: Vec<FieldEntry>,
    /// Required fields absent or of an unaccepted type.
    pub missing: Vec<String>,
    /// Optional fields absent or of an unaccepted type.
    pub optional_missing: Vec<String>,
    /// Lookup errors other than "not registered".
    pub errors: Vec<String>,
    /// Present, complete and without errors.
    pub verified: bool,
}

impl SchemaResult {
    /// A verified result with no fields (tests of other modules).
    #[cfg(test)]
    pub fn test_verified(provider: Provider, id: u16) -> Self {
        Self {
            provider,
            id,
            name: String::new(),
            versions: vec![0],
            checked_version: Some(0),
            fields: Vec::new(),
            missing: Vec::new(),
            optional_missing: Vec::new(),
            errors: Vec::new(),
            verified: true,
        }
    }

    /// A failed result (tests of other modules).
    #[cfg(test)]
    pub fn test_failed(provider: Provider, id: u16) -> Self {
        Self { versions: Vec::new(), checked_version: None, verified: false, ..Self::test_verified(provider, id) }
    }
}

/// Checks a schema against an event spec: (required missing, optional missing).
pub fn judge(spec: &EventSpec, schema: &Schema) -> (Vec<String>, Vec<String>) {
    let check = |fields: &[(&str, FieldType)]| {
        fields
            .iter()
            .filter_map(|(name, kind)| match schema.field(name) {
                Some(f) if f.in_type.is_some_and(|t| kind.accepts(t)) && !f.is_array => None,
                Some(f) => Some(format!("{name} (type {:?})", f.in_type)),
                None => Some((*name).to_string()),
            })
            .collect::<Vec<_>>()
    };
    (check(spec.required), check(spec.optional))
}

/// The provider GUID of a provider.
pub const fn provider_guid(provider: Provider) -> r13_etw::Guid {
    match provider {
        Provider::Win32k => win32k::PROVIDER,
        Provider::KernelProcess => kernel_process::PROVIDER,
    }
}

/// Russian-free display name of a provider.
pub const fn provider_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Win32k => "Microsoft-Windows-Win32k",
        Provider::KernelProcess => "Microsoft-Windows-Kernel-Process",
    }
}

fn lookup(
    decoder: &mut Decoder,
    provider: Provider,
    id: u16,
    version: u8,
) -> Result<std::sync::Arc<Schema>, DecodeError> {
    let header = EventHeader {
        provider: provider_guid(provider),
        id,
        version,
        channel: 0,
        level: 0,
        opcode: 0,
        task: 0,
        keyword: 0,
        pid: 0,
        tid: 0,
        timestamp: 0,
        is_32bit: false,
    };
    decoder.schema(&RawEvent::synthetic(header, &[]))
}

/// Checks one event (live TDH lookups).
pub fn probe_event(decoder: &mut Decoder, spec: &EventSpec) -> SchemaResult {
    let mut versions = Vec::new();
    let mut errors = Vec::new();
    let mut checked: Option<(u8, std::sync::Arc<Schema>)> = None;
    for version in 0..=MAX_VERSION_PROBE {
        match lookup(decoder, spec.provider, spec.id, version) {
            Ok(schema) => {
                versions.push(version);
                checked = Some((version, schema));
            }
            Err(DecodeError::SchemaNotFound) => {}
            Err(e) => errors.push(format!("v{version}: {e}")),
        }
    }
    let (fields, missing, optional_missing) = match &checked {
        Some((_, schema)) => {
            let fields = schema
                .fields()
                .map(|f| FieldEntry { name: f.name.to_string(), in_type: f.in_type.map(|t| format!("{t:?}")) })
                .collect();
            let (m, o) = judge(spec, schema);
            (fields, m, o)
        }
        None => (Vec::new(), spec.required.iter().map(|(n, _)| (*n).to_string()).collect(), Vec::new()),
    };
    let verified = checked.is_some() && missing.is_empty() && errors.is_empty();
    SchemaResult {
        provider: spec.provider,
        id: spec.id,
        name: spec.name.to_string(),
        versions,
        checked_version: checked.map(|(v, _)| v),
        fields,
        missing,
        optional_missing,
        errors,
        verified,
    }
}

/// Checks every event of [`EVENTS`].
pub fn probe_all() -> Vec<SchemaResult> {
    let mut decoder = Decoder::new();
    EVENTS.iter().map(|spec| probe_event(&mut decoder, spec)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_etw::tdh::SchemaBuilder;

    fn spec(provider: Provider, id: u16) -> &'static EventSpec {
        EVENTS.iter().find(|e| e.provider == provider && e.id == id).unwrap_or(&EVENTS[0])
    }

    #[test]
    fn the_task_list_of_events_is_complete() {
        let ids: Vec<(Provider, u16)> = EVENTS.iter().map(|e| (e.provider, e.id)).collect();
        for id in [459, 460, 463, 1000, 1001, 1002, 1003] {
            assert!(ids.contains(&(Provider::Win32k, id)), "{id}");
        }
        for id in [1, 2, 15] {
            assert!(ids.contains(&(Provider::KernelProcess, id)), "{id}");
        }
    }

    #[test]
    fn judge_reports_missing_and_mistyped_fields() {
        let s = spec(Provider::Win32k, 463);
        let full = SchemaBuilder::new(win32k::PROVIDER, 463, 0)
            .field("CallerPid", InType::UInt32)
            .field("CallerProcessCreateTime", InType::FileTime)
            .field("OwnerPid", InType::HexInt32)
            .field("OwnerProcessCreateTime", InType::FileTime)
            .field("ClipboardSequenceNumber", InType::UInt32)
            .build();
        let Ok(full) = full else { panic!("schema builds") };
        assert_eq!(judge(s, &full), (Vec::new(), Vec::new()));
        let partial = SchemaBuilder::new(win32k::PROVIDER, 463, 0)
            .field("CallerPid", InType::UInt64)
            .field("CallerProcessCreateTime", InType::FileTime)
            .build();
        let Ok(partial) = partial else { panic!("schema builds") };
        let (missing, _) = judge(s, &partial);
        assert_eq!(missing.len(), 4, "{missing:?}");
        assert!(missing.iter().any(|m| m.starts_with("CallerPid (type")));
    }

    #[test]
    fn optional_fields_do_not_fail() {
        let s = spec(Provider::KernelProcess, 1);
        let schema = SchemaBuilder::new(kernel_process::PROVIDER, 1, 4)
            .field("ProcessID", InType::UInt32)
            .field("CreateTime", InType::FileTime)
            .field("ParentProcessID", InType::UInt32)
            .field("SessionID", InType::UInt32)
            .field("ImageName", InType::UnicodeString)
            .build();
        let Ok(schema) = schema else { panic!("schema builds") };
        let (missing, optional) = judge(s, &schema);
        assert!(missing.is_empty());
        assert_eq!(optional, vec!["ProcessSequenceNumber".to_string(), "ParentProcessSequenceNumber".to_string()]);
    }

    #[test]
    fn field_types() {
        assert!(FieldType::U32.accepts(InType::HexInt32));
        assert!(!FieldType::U32.accepts(InType::UInt64));
        assert!(FieldType::Str.accepts(InType::UnicodeString));
        assert!(FieldType::Pointer.accepts(InType::SizeT));
        assert!(!FieldType::FileTime.accepts(InType::UInt64));
    }

    /// Live: TDH on this machine. Needs no elevation.
    #[test]
    fn live_schemas_are_registered() {
        let results = probe_all();
        for r in &results {
            assert!(r.verified, "{r:?}");
        }
        let kp1 = results.iter().find(|r| r.provider == Provider::KernelProcess && r.id == 1);
        assert!(kp1.is_some_and(|r| r.versions.contains(&0) && r.checked_version >= Some(1)), "{kp1:?}");
    }
}
