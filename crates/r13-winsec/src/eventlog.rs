//! The Windows Event Log as an external witness of journal checkpoints:
//! writing one checkpoint event ([`report_checkpoint`]), reading checkpoint
//! events back ([`read_checkpoints`]), and reading the facts of a log that
//! bound what such an event proves ([`channel_facts`]).
//!
//! The journal of RADAR-13 lives in files that whoever controls the service's
//! data directory can rewrite. An event in the Windows **Application** log is
//! kept by the Windows Event Log service in its own file instead, so deleting
//! or rolling back RADAR-13's directories does not take the event with it.
//! This module only moves events in and out of the log; what the journal
//! makes of them is specified in `r13_journal::witness`.
//!
//! # Writing ([`report_checkpoint`])
//!
//! 1. The source name is checked by [`validate_source`]: 1 to
//!    [`MAX_SOURCE_CHARS`] (64) characters, each an ASCII letter or digit,
//!    space, `-`, `_` or `.`. Anything else is refused with
//!    [`EventLogError::InvalidSource`] before any system call. The reader
//!    puts the same name into an XPath query, so a quote or a bracket must
//!    never reach it.
//! 2. The insertion strings are checked: at most [`MAX_INSERTION_STRINGS`]
//!    (8) strings, each at most [`MAX_INSERTION_STRING_CHARS`] (256) UTF-16
//!    units, no NUL character ([`EventLogError::InvalidStrings`], no system
//!    call). The Event Log itself accepts up to 31 839 characters per string;
//!    a checkpoint needs at most about 180 for its sentence and 84 for its
//!    three fields.
//! 3. **The checkpoint form.** When the event id is [`CHECKPOINT_EVENT_ID`]
//!    and the strings are exactly the three machine fields of a checkpoint
//!    as [`checkpoint_strings`] makes them (and [`parse_checkpoint_strings`]
//!    accepts them), the event is written with the sentence of
//!    [`checkpoint_sentence`] in front: four strings,
//!    [`checkpoint_event_strings`]. Any other strings are written as given.
//!    So a caller that passes the three fields writes the current form
//!    without knowing about the sentence.
//! 4. `RegisterEventSourceW` on the local computer. For a source name that
//!    is not registered under
//!    `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\<source>`
//!    the Event Log service writes the event into the Application log anyway;
//!    Event Viewer then says that the description cannot be found and shows
//!    the insertion strings. The installer registers the product source with
//!    the message file [`GENERIC_MESSAGE_FILE`] when Windows has it: every
//!    message of that file is `%1`, so Event Viewer shows string 1, the
//!    sentence, as the event's text. This module never writes the registry:
//!    registering the product source is the installer's job, and the lab
//!    source [`LAB_SOURCE`] stays unregistered.
//! 5. `ReportEventW`: type information, category 0, the caller's event id,
//!    no user SID, the strings, no binary data.
//! 6. `DeregisterEventSource`. The source handle is released on every path,
//!    including errors; a failure to release it is not reported (the event
//!    was written).
//!
//! The call is synchronous: it returns when the Event Log service has taken
//! the event through its local RPC interface. Its duration is the service's,
//! not RADAR-13's; on build 26200.9974 it took 0.2 to 0.5 ms per event
//! (`lab/results/26200.9974/eventlog-witness-lab.json`).
//!
//! # The checkpoint event
//!
//! Event id [`CHECKPOINT_EVENT_ID`] = 1001 ("journal checkpoint"), written
//! with all qualifier bits 0, and exactly [`CHECKPOINT_EVENT_STRINGS`] = 4
//! insertion strings in this order ([`checkpoint_event_strings`]):
//!
//! | # | content | form |
//! |---|---|---|
//! | 1 | the sentence for people ([`checkpoint_sentence`]) | `RADAR-13 journal checkpoint: record <seq>, hash <hash>, recorded at <YYYY-MM-DD hh:mm:ss.mmm> UTC.` |
//! | 2 | `seq` of the checkpoint record | decimal `u64` without sign or leading zeros |
//! | 3 | `hash` of that record | 64 lower-case hexadecimal characters |
//! | 4 | `utc_ms`, the record's wall clock | decimal `i64`, `-` only for negative values, no leading zeros, never `-0` |
//!
//! Strings 2 to 4 are the [`CHECKPOINT_STRINGS`] = 3 machine fields
//! ([`checkpoint_strings`]); the reader takes the checkpoint from them alone.
//! The sentence repeats them for Event Viewer, whose text for a source
//! registered with [`GENERIC_MESSAGE_FILE`] is string 1. Its time is the
//! proleptic Gregorian calendar date of `utc_ms`, for any `i64`.
//!
//! Versions before this one wrote the three machine fields alone (the lab
//! source holds such events). [`parse_checkpoint_strings`] accepts both
//! forms, four strings or three, and nothing else ([`Malformed`]). In the
//! four-string form string 1 must be text within the bounds; its content is
//! **not** compared with the fields: it is for people, and a reader that
//! trusted it would trust text anyone can write. (A sentence that does not
//! match is therefore not reported; the fields decide.)
//!
//! There is no journal identity string: the journal has none in this
//! version.
//!
//! The event id alone identifies nothing: other sources use 1001 too
//! (Windows Error Reporting writes its reports as event 1001 with more than
//! eight strings). Only the provider filter of the query and the exact form
//! above make an event a checkpoint event.
//!
//! # Reading ([`read_checkpoints`])
//!
//! 1. The source name is checked as for writing; `max` is clamped to
//!    [`MAX_WITNESS_EVENTS`] (4096).
//! 2. `EvtQuery` on the channel `Application` with the XPath filter
//!    `*[System[Provider[@Name='<source>']]]` and the reverse direction:
//!    the newest event comes first.
//! 3. Two render contexts: one with the value paths of [`SYSTEM_VALUE_PATHS`]
//!    (provider name, event id, qualifiers, record id, time created; nothing
//!    else of the system part, so the computer name and the user SID of an
//!    event are never even rendered) and the user context (the `EventData`
//!    values, which are the insertion strings of a classic event).
//! 4. `EvtNext` in batches of at most [`NEXT_BATCH`] (64) events, each call
//!    waiting at most [`NEXT_TIMEOUT_MS`] (5 s); the whole read must finish
//!    within [`READ_DEADLINE_MS`] (30 s), otherwise it fails with
//!    [`EventLogError::TimedOut`] and returns nothing.
//! 5. Every event (at most `max`, in the order the log returns them) is
//!    rendered into one reused buffer of at most [`MAX_RENDER_BYTES`]
//!    (64 KiB). An event whose provider name is not the source (compared
//!    ignoring ASCII case, as the Event Log compares source names), whose
//!    event id is not 1001 or whose qualifiers are not 0 is counted in
//!    [`CheckpointRead::other_events`] and not listed. Every other event is
//!    listed in [`CheckpointRead::events`] with its record id, the time the
//!    log stored it, and either the parsed checkpoint or why it is
//!    [`Malformed`]: values that cannot be rendered, a count of strings other
//!    than 4 or 3, a value that is not text of at most 256 units inside the
//!    render buffer, or a field not in the exact form above.
//! 6. If the log holds another event after the `max`-th, `more` is set; it is
//!    not read.
//!
//! Malformed events are listed and counted, never repaired and never trusted.
//!
//! # Bounds
//!
//! | constant | value | why |
//! |---|---|---|
//! | [`MAX_WITNESS_EVENTS`] | 4096 | events examined by one read; with a checkpoint every 1000 records this covers more than four million records. On build 26200.9974 a read of 3188 events of one source took about 41 ms, a read of 3 events about 21 ms |
//! | [`MAX_RENDER_BYTES`] | 64 KiB | one event's rendered values; a checkpoint event needs a few hundred bytes |
//! | [`MAX_INSERTION_STRINGS`] | 8 | strings written or accepted per event |
//! | [`MAX_INSERTION_STRING_CHARS`] | 256 | UTF-16 units per string |
//! | [`MAX_SOURCE_CHARS`] | 64 | length of a source name |
//! | [`MAX_CHANNEL_PROPERTY_BYTES`] | 8 KiB | one channel property ([`channel_facts`]) |
//!
//! Memory of one read: at most 4096 listed events of about 150 bytes each
//! plus one render buffer.
//!
//! # What a checkpoint event proves, and what it does not
//!
//! * It is stored by the Event Log service in the Application log's own file.
//!   Removing, replacing or rolling back RADAR-13's data and anchor
//!   directories leaves it in place.
//! * It does **not** prove who wrote it. Source names are not authenticated:
//!   any account with write access to the Application channel can write an
//!   event under the name `RADAR-13` (registering the source does not change
//!   that). On build 26200.9974 the channel's access list ([`channel_facts`])
//!   lets these write: SYSTEM, Administrators, Server Operators, interactive
//!   users, service and batch logons, write-restricted code, all application
//!   packages and one application capability. In short, any program a user
//!   runs can write one. A false event can therefore make a correct journal
//!   look contradicted.
//! * It does **not** survive an administrator who wants it gone: the log can
//!   be cleared (Windows then writes event 104 of `Microsoft-Windows-Eventlog`
//!   to the **System** log, which this module does not read), and an
//!   administrator can stop the Event Log service and replace its file. On
//!   build 26200.9974 the access list lets SYSTEM, Administrators and Server
//!   Operators clear the Application log.
//! * An administrator who rewrites the journal can also write events that
//!   match the rewritten journal. Such events are stored with the time they
//!   were written ([`CheckpointEvent::logged_utc_ms`]), which differs from
//!   the time they state unless the clock was turned back as well.
//! * The log is size-limited ([`ChannelFacts::max_size_bytes`]) and, unless
//!   configured otherwise, overwrites its oldest events when full
//!   ([`ChannelFacts::retain_when_full`] `false`): old checkpoints lose their
//!   witness. On build 26200.9974 the Application log was 20 MiB, overwriting,
//!   without automatic backup. How long an event survives depends on how much
//!   every other program logs.
//!
//! # Errors
//!
//! [`EventLogError`] separates what the caller can act on: an invalid name
//! or string (nothing was called), access denied, a channel that does not
//! exist, the Event Log service not answering (`RPC_S_SERVER_UNAVAILABLE`,
//! `EPT_S_NOT_REGISTERED`), a time limit, and any other failure of a write
//! or of a query with the API name and the raw code.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT,
    HANDLE,
};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, EVT_CHANNEL_CONFIG_PROPERTY_ID, EVT_HANDLE, EVT_VARIANT,
    EVT_VARIANT_TYPE_ARRAY, EvtChannelConfigAccess, EvtChannelLoggingConfigAutoBackup, EvtChannelLoggingConfigMaxSize,
    EvtChannelLoggingConfigRetention, EvtClose, EvtCreateRenderContext, EvtGetChannelConfigProperty, EvtNext,
    EvtOpenChannelConfig, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderContextUser,
    EvtRenderContextValues, EvtRenderEventValues, EvtVarTypeBoolean, EvtVarTypeFileTime, EvtVarTypeNull,
    EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt64, RegisterEventSourceW, ReportEventW,
};
use windows::core::{PCWSTR, w};

use crate::error::WinError;
use crate::util::to_wide;

/// The channel every function of this module writes to and reads from.
pub const APPLICATION_CHANNEL: &str = "Application";

/// The event source of the installed product. The installer registers it;
/// the developer service never writes under it.
pub const PRODUCT_SOURCE: &str = "RADAR-13";

/// The event source of lab runs. It is never registered, so lab events
/// cannot be mistaken for the product's, and nothing is left in the
/// registry.
pub const LAB_SOURCE: &str = "RADAR-13-Lab";

/// Event id of a journal checkpoint event (qualifier bits 0).
pub const CHECKPOINT_EVENT_ID: u32 = 1001;

/// Number of machine fields of a checkpoint: `seq`, `hash`, `utc_ms`
/// ([`checkpoint_strings`]). The event carries them as strings 2 to 4, after
/// the sentence ([`CHECKPOINT_EVENT_STRINGS`]).
pub const CHECKPOINT_STRINGS: usize = 3;

/// Number of insertion strings of a checkpoint event written by this
/// version: the sentence, then the [`CHECKPOINT_STRINGS`] machine fields.
pub const CHECKPOINT_EVENT_STRINGS: usize = 4;

/// The message file the installer registers for the product source, as the
/// registry value `EventMessageFile` (`REG_EXPAND_SZ`). Part of the .NET
/// Framework 4 that Windows 10 and 11 include; every event id of it renders
/// as `%1`, insertion string 1. The installer registers it only when the
/// file exists and registers no message file otherwise (`r13-setup`,
/// `layout::EVENT_MESSAGE_FILE` repeats the value; each side pins it).
/// Measured on build 26200.9974 without registering anything (the ignored
/// live test `the_generic_message_file_renders_insertion_string_one` maps
/// the file as data and formats ids 1001, 1 and 65535 with the checkpoint
/// strings): the text is the sentence alone. Event Viewer itself showing a
/// registered source this way was not observed: nothing was installed.
pub const GENERIC_MESSAGE_FILE: &str = r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";

/// Longest accepted source name, in characters.
pub const MAX_SOURCE_CHARS: usize = 64;

/// Most insertion strings written with, or accepted from, one event.
pub const MAX_INSERTION_STRINGS: usize = 8;

/// Longest insertion string written or accepted, in UTF-16 units.
pub const MAX_INSERTION_STRING_CHARS: usize = 256;

/// Most events one [`read_checkpoints`] examines (newest first).
pub const MAX_WITNESS_EVENTS: usize = 4096;

/// Largest rendered event accepted, in bytes.
pub const MAX_RENDER_BYTES: usize = 64 * 1024;

/// Largest channel property accepted by [`channel_facts`], in bytes.
pub const MAX_CHANNEL_PROPERTY_BYTES: usize = 8 * 1024;

/// Events requested per `EvtNext` call.
pub const NEXT_BATCH: usize = 64;

/// Longest wait of one `EvtNext` call, in milliseconds.
pub const NEXT_TIMEOUT_MS: u32 = 5_000;

/// Longest duration of one [`read_checkpoints`], in milliseconds.
pub const READ_DEADLINE_MS: u64 = 30_000;

/// The system values rendered for every event, in this order: provider name,
/// event id (low 16 bits), qualifiers (high 16 bits), the log's record id
/// and the time the log stored the event.
pub const SYSTEM_VALUE_PATHS: [&str; 5] = [
    "Event/System/Provider/@Name",
    "Event/System/EventID",
    "Event/System/EventID/@Qualifiers",
    "Event/System/EventRecordID",
    "Event/System/TimeCreated/@SystemTime",
];

/// `RPC_S_SERVER_UNAVAILABLE`: the Event Log service does not answer.
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
/// `EPT_S_NOT_REGISTERED`: the Event Log service's endpoint is not there.
const EPT_S_NOT_REGISTERED: u32 = 1753;

/// Milliseconds between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH_MS: i64 = 11_644_473_600_000;

/// Why an Event Log operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventLogError {
    /// The source name is empty, too long or has a character outside the
    /// allowed set (see [`validate_source`]). Nothing was called.
    InvalidSource,
    /// The insertion strings, or the checkpoint values to be written, were
    /// refused. Nothing was called.
    InvalidStrings {
        /// Stable description of what was wrong.
        what: &'static str,
    },
    /// The system refused access (`ERROR_ACCESS_DENIED`).
    AccessDenied {
        /// The API that refused.
        api: &'static str,
    },
    /// The channel does not exist (`ERROR_EVT_CHANNEL_NOT_FOUND`).
    ChannelNotFound,
    /// The Event Log service did not answer (`RPC_S_SERVER_UNAVAILABLE` or
    /// `EPT_S_NOT_REGISTERED`): typically the service is stopped.
    Unavailable {
        /// The API that failed.
        api: &'static str,
        /// The Win32 code.
        code: u32,
    },
    /// Writing failed for another reason.
    WriteFailed {
        /// The API that failed.
        api: &'static str,
        /// The Win32 code, or the raw `HRESULT` bits when the failure was not
        /// a Win32 code.
        code: u32,
    },
    /// Querying, reading or rendering failed for another reason.
    QueryFailed {
        /// The API that failed.
        api: &'static str,
        /// The Win32 code, or the raw `HRESULT` bits when the failure was not
        /// a Win32 code.
        code: u32,
    },
    /// The read did not finish within [`READ_DEADLINE_MS`], or one `EvtNext`
    /// call ran into its timeout (`ERROR_TIMEOUT`).
    TimedOut,
}

impl EventLogError {
    /// Stable lower-case word for logs and health details: `invalid_source`,
    /// `invalid_strings`, `access_denied`, `channel_not_found`,
    /// `unavailable`, `write_failed`, `query_failed`, `timed_out`.
    pub const fn word(&self) -> &'static str {
        match self {
            EventLogError::InvalidSource => "invalid_source",
            EventLogError::InvalidStrings { .. } => "invalid_strings",
            EventLogError::AccessDenied { .. } => "access_denied",
            EventLogError::ChannelNotFound => "channel_not_found",
            EventLogError::Unavailable { .. } => "unavailable",
            EventLogError::WriteFailed { .. } => "write_failed",
            EventLogError::QueryFailed { .. } => "query_failed",
            EventLogError::TimedOut => "timed_out",
        }
    }

    /// Classifies a failure of `api`. `writing` selects
    /// [`EventLogError::WriteFailed`] over [`EventLogError::QueryFailed`] for
    /// codes without a variant of their own.
    fn classify(api: &'static str, error: &windows::core::Error, writing: bool) -> Self {
        let raw = match WinError::from_win(api, error) {
            WinError::Api { code, .. } => code,
            WinError::Status { status, .. } => status as u32,
            _ => 0,
        };
        Self::from_code(api, raw, writing)
    }

    /// The classification of [`EventLogError::classify`] on a raw code.
    fn from_code(api: &'static str, code: u32, writing: bool) -> Self {
        match code {
            c if c == ERROR_ACCESS_DENIED.0 => EventLogError::AccessDenied { api },
            c if c == ERROR_EVT_CHANNEL_NOT_FOUND.0 => EventLogError::ChannelNotFound,
            c if c == ERROR_TIMEOUT.0 => EventLogError::TimedOut,
            RPC_S_SERVER_UNAVAILABLE | EPT_S_NOT_REGISTERED => EventLogError::Unavailable { api, code },
            _ if writing => EventLogError::WriteFailed { api, code },
            _ => EventLogError::QueryFailed { api, code },
        }
    }
}

impl std::fmt::Display for EventLogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EventLogError::InvalidSource => f.write_str("invalid event source name"),
            EventLogError::InvalidStrings { what } => write!(f, "invalid event strings: {what}"),
            EventLogError::AccessDenied { api } => write!(f, "{api}: access denied"),
            EventLogError::ChannelNotFound => f.write_str("event log channel not found"),
            EventLogError::Unavailable { api, code } => {
                write!(f, "{api}: the Event Log service is unavailable ({code})")
            }
            EventLogError::WriteFailed { api, code } => write!(f, "{api} failed with code {code}"),
            EventLogError::QueryFailed { api, code } => write!(f, "{api} failed with code {code}"),
            EventLogError::TimedOut => f.write_str("event log read timed out"),
        }
    }
}

impl std::error::Error for EventLogError {}

/// Why a listed event is not a checkpoint statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Malformed {
    /// The event's system or user values could not be rendered within
    /// [`MAX_RENDER_BYTES`], or had an unexpected shape.
    Unrenderable,
    /// The event has a number of insertion strings other than
    /// [`CHECKPOINT_EVENT_STRINGS`] (4) or, the earlier form,
    /// [`CHECKPOINT_STRINGS`] (3).
    StringCount {
        /// How many it has (counted up to [`MAX_INSERTION_STRINGS`] + 1).
        found: u32,
    },
    /// An insertion string is not text, is longer than
    /// [`MAX_INSERTION_STRING_CHARS`], is not valid UTF-16, or does not lie
    /// inside the render buffer.
    NotText,
    /// The `seq` field (string 2, or 1 in the earlier form) is not a
    /// canonical decimal `u64`.
    Seq,
    /// The `hash` field is not 64 lower-case hexadecimal characters.
    Hash,
    /// The `utc_ms` field is not a canonical decimal `i64`.
    UtcMs,
}

impl Malformed {
    /// Stable lower-case word: `unrenderable`, `string_count`, `not_text`,
    /// `seq`, `hash`, `utc_ms`.
    pub const fn word(&self) -> &'static str {
        match self {
            Malformed::Unrenderable => "unrenderable",
            Malformed::StringCount { .. } => "string_count",
            Malformed::NotText => "not_text",
            Malformed::Seq => "seq",
            Malformed::Hash => "hash",
            Malformed::UtcMs => "utc_ms",
        }
    }
}

/// The content of a well-formed checkpoint event.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParsedCheckpoint {
    /// The checkpoint record's `seq`.
    pub seq: u64,
    /// The record's hash, 64 lower-case hexadecimal characters.
    pub hash: String,
    /// The record's wall clock, Unix milliseconds.
    pub utc_ms: i64,
}

/// One event of the source with the checkpoint event id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointEvent {
    /// The log's `EventRecordID`, `None` when it could not be rendered. A
    /// counter of the whole log (every source), informational only.
    pub record_id: Option<u64>,
    /// When the log stored the event (`TimeCreated`), Unix milliseconds;
    /// `None` when it could not be rendered.
    pub logged_utc_ms: Option<i64>,
    /// The checkpoint the strings state, or why they do not state one.
    pub content: Result<ParsedCheckpoint, Malformed>,
}

/// What [`read_checkpoints`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointRead {
    /// Events of the source with the checkpoint id, newest first (the order
    /// of the log), at most the `max` of the call.
    pub events: Vec<CheckpointEvent>,
    /// Events examined: `events.len() + other_events`.
    pub examined: u64,
    /// Events of the source with another event id or qualifiers, or whose
    /// rendered provider name is not the source. Not listed.
    pub other_events: u64,
    /// The log holds at least one more event of the source after the last
    /// one examined; it was not read.
    pub more: bool,
}

/// Facts of a channel that bound what its events prove. Each field is
/// `None` when that property could not be read or had an unexpected type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelFacts {
    /// Largest size of the log file in bytes.
    pub max_size_bytes: Option<u64>,
    /// `true`: when full, the log keeps its events and refuses new ones (or
    /// archives, see `auto_backup`). `false`: when full, the oldest events
    /// are overwritten.
    pub retain_when_full: Option<bool>,
    /// `true`: a full log is archived to a new file and started afresh.
    pub auto_backup: Option<bool>,
    /// The channel's access list as SDDL: who may read, write and clear it.
    /// It may name SIDs of this computer; do not publish it as is.
    pub access_sddl: Option<String>,
}

/// Checks an event source name (module documentation, *Writing*, step 1).
pub fn validate_source(source: &str) -> Result<(), EventLogError> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.');
    if source.is_empty() || source.len() > MAX_SOURCE_CHARS || !source.chars().all(allowed) {
        return Err(EventLogError::InvalidSource);
    }
    Ok(())
}

/// Converts the insertion strings, refusing what the module documentation
/// (*Writing*, step 2) refuses.
fn wide_strings(strings: &[&str]) -> Result<Vec<Vec<u16>>, EventLogError> {
    if strings.len() > MAX_INSERTION_STRINGS {
        return Err(EventLogError::InvalidStrings { what: "more than MAX_INSERTION_STRINGS strings" });
    }
    let mut out = Vec::with_capacity(strings.len());
    for text in strings {
        let wide = to_wide(text).map_err(|_| EventLogError::InvalidStrings { what: "a string contains NUL" })?;
        if wide.len() > MAX_INSERTION_STRING_CHARS + 1 {
            return Err(EventLogError::InvalidStrings { what: "a string is longer than MAX_INSERTION_STRING_CHARS" });
        }
        out.push(wide);
    }
    Ok(out)
}

/// An event source handle, released with `DeregisterEventSource`.
struct SourceHandle(HANDLE);

impl Drop for SourceHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful RegisterEventSourceW and
        // is released only here.
        let _ = unsafe { DeregisterEventSource(self.0) };
    }
}

/// Writes one event to the Application log under `source` (module
/// documentation, *Writing*). Three machine fields of a checkpoint under
/// [`CHECKPOINT_EVENT_ID`] are written in the checkpoint form, with the
/// sentence first (*Writing*, step 3).
///
/// # Errors
///
/// [`EventLogError::InvalidSource`] and [`EventLogError::InvalidStrings`]
/// without any system call; [`EventLogError::AccessDenied`],
/// [`EventLogError::Unavailable`] or [`EventLogError::WriteFailed`] when
/// `RegisterEventSourceW` or `ReportEventW` fails.
pub fn report_checkpoint(source: &str, event_id: u32, strings: &[&str]) -> Result<(), EventLogError> {
    validate_source(source)?;
    let event_strings = event_form(event_id, strings);
    let owned: Vec<&str> = match &event_strings {
        Some(full) => full.iter().map(String::as_str).collect(),
        None => strings.to_vec(),
    };
    let wide = wide_strings(&owned)?;
    let pointers: Vec<PCWSTR> = wide.iter().map(|text| PCWSTR(text.as_ptr())).collect();
    let source_wide = to_wide(source).map_err(|_| EventLogError::InvalidSource)?;
    // SAFETY: `source_wide` is NUL-terminated and outlives the call; a null
    // server name selects the local computer.
    let raw = unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source_wide.as_ptr())) }
        .map_err(|error| EventLogError::classify("RegisterEventSourceW", &error, true))?;
    let handle = SourceHandle(raw);
    // SAFETY: the handle is a live event source; every pointer refers to a
    // NUL-terminated buffer in `wide`, alive until after the call; there are
    // at most MAX_INSERTION_STRINGS (8) of them, so the binding's conversion
    // of the count to u16 cannot fail; no SID and no binary data are passed.
    unsafe { ReportEventW(handle.0, EVENTLOG_INFORMATION_TYPE, 0, event_id, None, 0, Some(pointers.as_slice()), None) }
        .map_err(|error| EventLogError::classify("ReportEventW", &error, true))?;
    drop(handle);
    Ok(())
}

/// The four strings of the checkpoint form when `strings` are exactly the
/// three machine fields of a checkpoint under [`CHECKPOINT_EVENT_ID`];
/// `None` otherwise (the strings are then written as given).
fn event_form(event_id: u32, strings: &[&str]) -> Option<[String; CHECKPOINT_EVENT_STRINGS]> {
    if event_id != CHECKPOINT_EVENT_ID || strings.len() != CHECKPOINT_STRINGS {
        return None;
    }
    let parsed = parse_checkpoint_strings(strings).ok()?;
    checkpoint_event_strings(parsed.seq, &parsed.hash, parsed.utc_ms).ok()
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian
/// (H. Hinnant's `civil_from_days`); exact for every day an `i64` of
/// milliseconds can name.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `YYYY-MM-DD hh:mm:ss.mmm` (UTC) of Unix milliseconds.
fn utc_text(utc_ms: i64) -> String {
    let (year, month, day) = civil_from_days(utc_ms.div_euclid(86_400_000));
    let ms = utc_ms.rem_euclid(86_400_000);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03}",
        ms / 3_600_000,
        ms / 60_000 % 60,
        ms / 1_000 % 60,
        ms % 1_000
    )
}

/// The sentence of a checkpoint event, insertion string 1 (module
/// documentation, *The checkpoint event*): what Event Viewer shows as the
/// event's text when the source is registered with
/// [`GENERIC_MESSAGE_FILE`]. At most 175 characters for any `seq`, a
/// 64-character hash and any `utc_ms`.
pub fn checkpoint_sentence(seq: u64, hash: &str, utc_ms: i64) -> String {
    format!("RADAR-13 journal checkpoint: record {seq}, hash {hash}, recorded at {} UTC.", utc_text(utc_ms))
}

/// The insertion strings of a checkpoint event as this version writes them:
/// [`checkpoint_sentence`], then the three fields of [`checkpoint_strings`].
///
/// # Errors
///
/// [`EventLogError::InvalidStrings`] when `hash` is not 64 lower-case
/// hexadecimal characters.
pub fn checkpoint_event_strings(
    seq: u64,
    hash: &str,
    utc_ms: i64,
) -> Result<[String; CHECKPOINT_EVENT_STRINGS], EventLogError> {
    let [seq_text, hash_text, utc_text] = checkpoint_strings(seq, hash, utc_ms)?;
    Ok([checkpoint_sentence(seq, hash, utc_ms), seq_text, hash_text, utc_text])
}

/// Whether `text` is exactly 64 lower-case hexadecimal characters.
fn is_lower_hex_64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses a canonical decimal `u64`: digits only, no leading zero except for
/// `0` itself.
fn parse_canonical_u64(text: &str) -> Option<u64> {
    let digits_ok = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits_ok || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

/// Parses a canonical decimal `i64`: an optional `-` followed by a canonical
/// unsigned number; `-0` is refused.
fn parse_canonical_i64(text: &str) -> Option<i64> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let digits_ok = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    if !digits_ok || (digits.len() > 1 && digits.starts_with('0')) || (negative && digits == "0") {
        return None;
    }
    text.parse().ok()
}

/// The three machine fields of a checkpoint (module documentation, *The
/// checkpoint event*): strings 2 to 4 of the event. [`report_checkpoint`]
/// puts the sentence in front of them.
///
/// # Errors
///
/// [`EventLogError::InvalidStrings`] when `hash` is not 64 lower-case
/// hexadecimal characters.
pub fn checkpoint_strings(seq: u64, hash: &str, utc_ms: i64) -> Result<[String; CHECKPOINT_STRINGS], EventLogError> {
    if !is_lower_hex_64(hash) {
        return Err(EventLogError::InvalidStrings { what: "hash is not 64 lower-case hexadecimal characters" });
    }
    Ok([seq.to_string(), hash.to_string(), utc_ms.to_string()])
}

/// Parses the insertion strings of a checkpoint event: the four strings of
/// [`checkpoint_event_strings`] (the sentence is not interpreted), or the
/// three machine fields alone, the form of earlier versions.
///
/// # Errors
///
/// The first problem found, in this order: [`Malformed::StringCount`],
/// [`Malformed::Seq`], [`Malformed::Hash`], [`Malformed::UtcMs`].
pub fn parse_checkpoint_strings<S: AsRef<str>>(strings: &[S]) -> Result<ParsedCheckpoint, Malformed> {
    let (seq, hash, utc_ms) = match strings {
        [_, seq, hash, utc_ms] | [seq, hash, utc_ms] => (seq, hash, utc_ms),
        _ => {
            let found = u32::try_from(strings.len()).unwrap_or(u32::MAX);
            return Err(Malformed::StringCount { found });
        }
    };
    let seq = parse_canonical_u64(seq.as_ref()).ok_or(Malformed::Seq)?;
    let hash = hash.as_ref();
    if !is_lower_hex_64(hash) {
        return Err(Malformed::Hash);
    }
    let utc_ms = parse_canonical_i64(utc_ms.as_ref()).ok_or(Malformed::UtcMs)?;
    Ok(ParsedCheckpoint { seq, hash: hash.to_string(), utc_ms })
}

/// Converts FILETIME ticks (100 ns since 1601-01-01 UTC) to Unix
/// milliseconds; `None` when the result does not fit.
pub fn filetime_to_unix_ms(ticks: u64) -> Option<i64> {
    i64::try_from(ticks / 10_000).ok()?.checked_sub(FILETIME_UNIX_EPOCH_MS)
}

/// An `EVT_HANDLE`, closed with `EvtClose` when dropped.
struct EvtObject(EVT_HANDLE);

impl Drop for EvtObject {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle came from an Evt* function, is owned by this
            // value and is closed only here.
            let _ = unsafe { EvtClose(self.0) };
        }
    }
}

/// The type tag of a variant without the array flag; `None` for arrays.
fn scalar_type(value: &EVT_VARIANT) -> Option<i32> {
    if value.Type & EVT_VARIANT_TYPE_ARRAY != 0 {
        return None;
    }
    i32::try_from(value.Type).ok()
}

/// A buffer for `EvtRender`, 8-byte aligned as `EVT_VARIANT` requires, that
/// grows up to [`MAX_RENDER_BYTES`] and is reused across events.
struct RenderBuffer {
    words: Vec<u64>,
}

/// Values rendered into a [`RenderBuffer`].
struct Rendered<'b> {
    values: &'b [EVT_VARIANT],
    /// The used part of the buffer as UTF-16 units (strings point into it).
    units: &'b [u16],
    /// Address of the buffer's first byte.
    base: usize,
}

impl RenderBuffer {
    fn new() -> Self {
        Self { words: vec![0u64; 512] }
    }

    fn render(&mut self, context: EVT_HANDLE, event: EVT_HANDLE) -> Option<Rendered<'_>> {
        let mut used = 0u32;
        let mut count = 0u32;
        let capacity = u32::try_from(self.words.len() * 8).ok()?;
        // SAFETY: the buffer is valid for writes of `capacity` bytes; both
        // out pointers are valid; the handles are live.
        let first = unsafe {
            EvtRender(
                Some(context),
                event,
                EvtRenderEventValues.0,
                capacity,
                Some(self.words.as_mut_ptr().cast()),
                &mut used,
                &mut count,
            )
        };
        if let Err(error) = first {
            if WinError::from_win("EvtRender", &error).win32_code() != Some(ERROR_INSUFFICIENT_BUFFER.0) {
                return None;
            }
            let needed = usize::try_from(used).ok()?;
            if needed > MAX_RENDER_BYTES {
                return None;
            }
            self.words.resize(needed.div_ceil(8), 0);
            let capacity = u32::try_from(self.words.len() * 8).ok()?;
            // SAFETY: as above, with the enlarged buffer.
            unsafe {
                EvtRender(
                    Some(context),
                    event,
                    EvtRenderEventValues.0,
                    capacity,
                    Some(self.words.as_mut_ptr().cast()),
                    &mut used,
                    &mut count,
                )
            }
            .ok()?;
        }
        let used = usize::try_from(used).ok()?;
        let count = usize::try_from(count).ok()?;
        let bytes = self.words.len() * 8;
        let array_bytes = count.checked_mul(std::mem::size_of::<EVT_VARIANT>())?;
        if used > bytes || array_bytes > used {
            return None;
        }
        let base = self.words.as_ptr() as usize;
        // SAFETY: the buffer is initialised (zeroed, then written by
        // EvtRender), 8-byte aligned, and holds `count` variants in its first
        // `array_bytes` <= `used` <= `bytes` bytes.
        let values = unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<EVT_VARIANT>(), count) };
        // SAFETY: the same initialised buffer seen as `used / 2` UTF-16 units;
        // u16 needs less alignment than u64 and every bit pattern is valid.
        let units = unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u16>(), used / 2) };
        Some(Rendered { values, units, base })
    }
}

impl Rendered<'_> {
    /// The string held by value `index`, read from inside the buffer only.
    fn string(&self, index: usize, max_units: usize) -> Option<String> {
        let value = self.values.get(index)?;
        if scalar_type(value)? != EvtVarTypeString.0 {
            return None;
        }
        // SAFETY: the type tag says the union holds `StringVal`; the pointer
        // value is read, never dereferenced.
        let pointer = unsafe { value.Anonymous.StringVal }.0 as usize;
        string_in_units(self.units, self.base, pointer, max_units)
    }

    fn u16_value(&self, index: usize) -> Option<u16> {
        let value = self.values.get(index)?;
        if scalar_type(value)? != EvtVarTypeUInt16.0 {
            return None;
        }
        // SAFETY: the type tag says the union holds `UInt16Val`.
        Some(unsafe { value.Anonymous.UInt16Val })
    }

    fn u64_value(&self, index: usize) -> Option<u64> {
        let value = self.values.get(index)?;
        if scalar_type(value)? != EvtVarTypeUInt64.0 {
            return None;
        }
        // SAFETY: the type tag says the union holds `UInt64Val`.
        Some(unsafe { value.Anonymous.UInt64Val })
    }

    fn filetime_value(&self, index: usize) -> Option<u64> {
        let value = self.values.get(index)?;
        if scalar_type(value)? != EvtVarTypeFileTime.0 {
            return None;
        }
        // SAFETY: the type tag says the union holds `FileTimeVal`.
        Some(unsafe { value.Anonymous.FileTimeVal })
    }

    fn is_null(&self, index: usize) -> bool {
        self.values.get(index).and_then(scalar_type) == Some(EvtVarTypeNull.0)
    }
}

/// Decodes the NUL-terminated UTF-16 string at address `pointer`, which must
/// lie inside `units` (whose first unit is at address `base`), be 2-byte
/// aligned relative to it, end with a NUL inside it and have at most
/// `max_units` units before the NUL. Invalid UTF-16 is refused.
fn string_in_units(units: &[u16], base: usize, pointer: usize, max_units: usize) -> Option<String> {
    let offset = pointer.checked_sub(base)?;
    if offset % 2 != 0 {
        return None;
    }
    let tail = units.get(offset / 2..)?;
    let end = tail.iter().position(|&unit| unit == 0)?;
    if end > max_units {
        return None;
    }
    String::from_utf16(tail.get(..end)?).ok()
}

/// The two render contexts of a read.
struct Contexts {
    system: EvtObject,
    user: EvtObject,
}

impl Contexts {
    fn new() -> Result<Self, EventLogError> {
        let paths = [
            w!("Event/System/Provider/@Name"),
            w!("Event/System/EventID"),
            w!("Event/System/EventID/@Qualifiers"),
            w!("Event/System/EventRecordID"),
            w!("Event/System/TimeCreated/@SystemTime"),
        ];
        // SAFETY: the paths are static NUL-terminated literals.
        let system = unsafe { EvtCreateRenderContext(Some(paths.as_slice()), EvtRenderContextValues.0) }
            .map_err(|error| EventLogError::classify("EvtCreateRenderContext", &error, false))?;
        let system = EvtObject(system);
        // SAFETY: no paths are passed for the user context.
        let user = unsafe { EvtCreateRenderContext(None, EvtRenderContextUser.0) }
            .map_err(|error| EventLogError::classify("EvtCreateRenderContext", &error, false))?;
        Ok(Self { system, user: EvtObject(user) })
    }
}

/// How one event was classified.
enum Classified {
    Listed(CheckpointEvent),
    Other,
}

/// Classifies one event (module documentation, *Reading*, step 5).
fn classify_event(event: EVT_HANDLE, contexts: &Contexts, buffer: &mut RenderBuffer, source: &str) -> Classified {
    let unrenderable = || {
        Classified::Listed(CheckpointEvent {
            record_id: None,
            logged_utc_ms: None,
            content: Err(Malformed::Unrenderable),
        })
    };
    let (record_id, logged_utc_ms) = {
        let Some(system) = buffer.render(contexts.system.0, event) else { return unrenderable() };
        if system.values.len() != SYSTEM_VALUE_PATHS.len() {
            return unrenderable();
        }
        let Some(provider) = system.string(0, MAX_SOURCE_CHARS) else { return unrenderable() };
        let Some(event_id) = system.u16_value(1) else { return unrenderable() };
        let qualifiers = if system.is_null(2) { Some(0) } else { system.u16_value(2) };
        if !provider.eq_ignore_ascii_case(source) || u32::from(event_id) != CHECKPOINT_EVENT_ID || qualifiers != Some(0)
        {
            return Classified::Other;
        }
        (system.u64_value(3), system.filetime_value(4).and_then(filetime_to_unix_ms))
    };
    let content = match buffer.render(contexts.user.0, event) {
        None => Err(Malformed::Unrenderable),
        Some(user) => insertion_strings(&user).and_then(|strings| parse_checkpoint_strings(strings.as_slice())),
    };
    Classified::Listed(CheckpointEvent { record_id, logged_utc_ms, content })
}

/// The insertion strings of a rendered user context, with the bounds of the
/// module documentation.
fn insertion_strings(user: &Rendered<'_>) -> Result<Vec<String>, Malformed> {
    if user.values.len() > MAX_INSERTION_STRINGS {
        let found = u32::try_from(MAX_INSERTION_STRINGS + 1).unwrap_or(u32::MAX);
        return Err(Malformed::StringCount { found });
    }
    (0..user.values.len())
        .map(|index| user.string(index, MAX_INSERTION_STRING_CHARS).ok_or(Malformed::NotText))
        .collect()
}

/// Reads the checkpoint events of `source` from the Application log, newest
/// first (module documentation, *Reading*).
///
/// # Errors
///
/// [`EventLogError::InvalidSource`] without a system call;
/// [`EventLogError::AccessDenied`], [`EventLogError::ChannelNotFound`],
/// [`EventLogError::Unavailable`], [`EventLogError::TimedOut`] or
/// [`EventLogError::QueryFailed`] from the query. A failure to render one
/// event is not an error: the event is listed as [`Malformed::Unrenderable`].
pub fn read_checkpoints(source: &str, max: usize) -> Result<CheckpointRead, EventLogError> {
    validate_source(source)?;
    let query = format!("*[System[Provider[@Name='{source}']]]");
    read_channel(APPLICATION_CHANNEL, &query, source, max.min(MAX_WITNESS_EVENTS))
}

/// The read of [`read_checkpoints`] on any channel and query (the tests use
/// it with a channel that does not exist).
pub(crate) fn read_channel(
    channel: &str,
    query: &str,
    source: &str,
    max: usize,
) -> Result<CheckpointRead, EventLogError> {
    let started = Instant::now();
    let deadline = Duration::from_millis(READ_DEADLINE_MS);
    let channel_wide = to_wide(channel).map_err(|_| EventLogError::ChannelNotFound)?;
    let query_wide = to_wide(query).map_err(|_| EventLogError::InvalidSource)?;
    // SAFETY: both strings are NUL-terminated and outlive the call; no
    // session means the local computer.
    let results = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel_wide.as_ptr()),
            PCWSTR(query_wide.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .map_err(|error| EventLogError::classify("EvtQuery", &error, false))?;
    let results = EvtObject(results);
    let contexts = Contexts::new()?;
    let mut buffer = RenderBuffer::new();
    let mut read = CheckpointRead::default();
    let mut slots = [0isize; NEXT_BATCH];
    loop {
        let elapsed = started.elapsed();
        if elapsed >= deadline {
            return Err(EventLogError::TimedOut);
        }
        let left_ms = u32::try_from((deadline - elapsed).as_millis()).unwrap_or(u32::MAX);
        let timeout = NEXT_TIMEOUT_MS.min(left_ms.max(1));
        let examined = usize::try_from(read.examined).unwrap_or(usize::MAX);
        // One more than still allowed, so that `more` is known without
        // another call.
        let want = max.saturating_sub(examined).saturating_add(1).min(NEXT_BATCH);
        let mut returned = 0u32;
        let batch = slots.get_mut(..want).unwrap_or(&mut []);
        // SAFETY: the result set is live; `batch` is valid for `want`
        // handles and `returned` for one write.
        let next = unsafe { EvtNext(results.0, batch, timeout, 0, &mut returned) };
        if let Err(error) = next {
            if WinError::from_win("EvtNext", &error).win32_code() == Some(ERROR_NO_MORE_ITEMS.0) {
                break;
            }
            return Err(EventLogError::classify("EvtNext", &error, false));
        }
        let returned = usize::try_from(returned).unwrap_or(0).min(want);
        // Own every returned handle first, so that each one is closed.
        let events: Vec<EvtObject> =
            slots.get(..returned).unwrap_or(&[]).iter().map(|&raw| EvtObject(EVT_HANDLE(raw))).collect();
        for event in &events {
            if usize::try_from(read.examined).unwrap_or(usize::MAX) >= max {
                read.more = true;
                break;
            }
            read.examined = read.examined.saturating_add(1);
            match classify_event(event.0, &contexts, &mut buffer, source) {
                Classified::Listed(listed) => read.events.push(listed),
                Classified::Other => read.other_events = read.other_events.saturating_add(1),
            }
        }
        if read.more || returned == 0 {
            break;
        }
    }
    Ok(read)
}

/// One channel configuration property, or `None` when it cannot be read or
/// is larger than [`MAX_CHANNEL_PROPERTY_BYTES`].
fn channel_property<T>(
    config: EVT_HANDLE,
    property: EVT_CHANNEL_CONFIG_PROPERTY_ID,
    take: impl FnOnce(&Rendered<'_>) -> Option<T>,
) -> Option<T> {
    let mut words = vec![0u64; 64];
    let mut used = 0u32;
    for _ in 0..2 {
        let capacity = u32::try_from(words.len() * 8).ok()?;
        // SAFETY: the buffer is valid for writes of `capacity` bytes and
        // 8-byte aligned for EVT_VARIANT; `used` is valid for one write.
        let result = unsafe {
            EvtGetChannelConfigProperty(config, property, 0, capacity, Some(words.as_mut_ptr().cast()), &mut used)
        };
        match result {
            Ok(()) => {
                let used = usize::try_from(used).ok()?;
                if used > words.len() * 8 || used < std::mem::size_of::<EVT_VARIANT>() {
                    return None;
                }
                let base = words.as_ptr() as usize;
                // SAFETY: the initialised, aligned buffer holds one variant in
                // its first `used` >= size_of::<EVT_VARIANT>() bytes.
                let values = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<EVT_VARIANT>(), 1) };
                // SAFETY: the same buffer as `used / 2` UTF-16 units.
                let units = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u16>(), used / 2) };
                return take(&Rendered { values, units, base });
            }
            Err(error) => {
                if WinError::from_win("EvtGetChannelConfigProperty", &error).win32_code()
                    != Some(ERROR_INSUFFICIENT_BUFFER.0)
                {
                    return None;
                }
                let needed = usize::try_from(used).ok()?;
                if needed > MAX_CHANNEL_PROPERTY_BYTES {
                    return None;
                }
                words.resize(needed.div_ceil(8), 0);
            }
        }
    }
    None
}

/// Reads the facts of `channel` that bound what its events prove: size,
/// what happens when it is full, and its access list. Read-only.
///
/// # Errors
///
/// [`EventLogError::ChannelNotFound`], [`EventLogError::AccessDenied`] or
/// [`EventLogError::QueryFailed`] when the channel's configuration cannot be
/// opened. A single property that cannot be read is `None`.
pub fn channel_facts(channel: &str) -> Result<ChannelFacts, EventLogError> {
    let wide = to_wide(channel).map_err(|_| EventLogError::ChannelNotFound)?;
    // SAFETY: `wide` is NUL-terminated and outlives the call; no session
    // means the local computer.
    let config = unsafe { EvtOpenChannelConfig(None, PCWSTR(wide.as_ptr()), 0) }
        .map_err(|error| EventLogError::classify("EvtOpenChannelConfig", &error, false))?;
    let config = EvtObject(config);
    let boolean = |rendered: &Rendered<'_>| {
        let value = rendered.values.first()?;
        if scalar_type(value)? != EvtVarTypeBoolean.0 {
            return None;
        }
        // SAFETY: the type tag says the union holds `BooleanVal`.
        Some(unsafe { value.Anonymous.BooleanVal }.as_bool())
    };
    Ok(ChannelFacts {
        max_size_bytes: channel_property(config.0, EvtChannelLoggingConfigMaxSize, |r| r.u64_value(0)),
        retain_when_full: channel_property(config.0, EvtChannelLoggingConfigRetention, boolean),
        auto_backup: channel_property(config.0, EvtChannelLoggingConfigAutoBackup, boolean),
        access_sddl: channel_property(config.0, EvtChannelConfigAccess, |r| {
            r.string(0, MAX_CHANNEL_PROPERTY_BYTES / 2)
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn source_names() {
        for good in [PRODUCT_SOURCE, LAB_SOURCE, "a", "Windows Error Reporting", "x.y_z-1"] {
            assert_eq!(validate_source(good), Ok(()), "{good}");
        }
        let long = "a".repeat(MAX_SOURCE_CHARS + 1);
        for bad in ["", long.as_str(), "a'b", "a\"b", "a]b", "a[b", "a/b", "a\\b", "a\0b", "r\u{e9}", "a\tb"] {
            assert_eq!(validate_source(bad), Err(EventLogError::InvalidSource), "{bad:?}");
        }
        assert_eq!(validate_source(&"a".repeat(MAX_SOURCE_CHARS)), Ok(()));
    }

    #[test]
    fn invalid_arguments_are_refused_before_any_call() {
        // None of these reaches RegisterEventSourceW: nothing is written.
        assert_eq!(report_checkpoint("bad'name", CHECKPOINT_EVENT_ID, &["1"]), Err(EventLogError::InvalidSource));
        let nine = ["x"; MAX_INSERTION_STRINGS + 1];
        assert!(matches!(
            report_checkpoint(LAB_SOURCE, CHECKPOINT_EVENT_ID, &nine),
            Err(EventLogError::InvalidStrings { .. })
        ));
        let long = "x".repeat(MAX_INSERTION_STRING_CHARS + 1);
        assert!(matches!(
            report_checkpoint(LAB_SOURCE, CHECKPOINT_EVENT_ID, &[long.as_str()]),
            Err(EventLogError::InvalidStrings { .. })
        ));
        assert!(matches!(
            report_checkpoint(LAB_SOURCE, CHECKPOINT_EVENT_ID, &["a\0b"]),
            Err(EventLogError::InvalidStrings { .. })
        ));
        assert_eq!(read_checkpoints("x']|*[('", 1), Err(EventLogError::InvalidSource));
    }

    #[test]
    fn strings_at_the_caps_are_accepted_by_the_conversion() {
        let exact = "x".repeat(MAX_INSERTION_STRING_CHARS);
        let eight = [exact.as_str(); MAX_INSERTION_STRINGS];
        let wide = wide_strings(&eight).unwrap();
        assert_eq!(wide.len(), MAX_INSERTION_STRINGS);
        assert!(wide.iter().all(|w| w.len() == MAX_INSERTION_STRING_CHARS + 1 && w.last() == Some(&0)));
        assert!(wide_strings(&[]).unwrap().is_empty());
    }

    #[test]
    fn checkpoint_strings_round_trip() {
        for (seq, utc_ms) in [(1, 0), (1000, 1_796_515_200_000), (u64::MAX, i64::MIN), (42, -1), (7, i64::MAX)] {
            let strings = checkpoint_strings(seq, HASH, utc_ms).unwrap();
            assert_eq!(
                parse_checkpoint_strings(&strings),
                Ok(ParsedCheckpoint { seq, hash: HASH.to_string(), utc_ms }),
                "{strings:?}"
            );
        }
        assert!(matches!(checkpoint_strings(1, &HASH.to_uppercase(), 0), Err(EventLogError::InvalidStrings { .. })));
        assert!(matches!(checkpoint_strings(1, "abc", 0), Err(EventLogError::InvalidStrings { .. })));
    }

    #[test]
    fn checkpoint_strings_are_parsed_strictly() {
        let ok = |seq: &str, hash: &str, utc: &str| parse_checkpoint_strings(&[seq, hash, utc]);
        assert!(ok("12", HASH, "34").is_ok());
        assert!(ok("0", HASH, "0").is_ok(), "0 is canonical; the journal judges the range");
        for seq in ["", "01", "+1", "-1", " 1", "1 ", "1.0", "0x1", "18446744073709551616", "１"] {
            assert_eq!(ok(seq, HASH, "1"), Err(Malformed::Seq), "{seq:?}");
        }
        let upper = HASH.to_uppercase();
        let short = &HASH[..63];
        let long = format!("{HASH}0");
        let spaced = format!(" {}", &HASH[1..]);
        for hash in [upper.as_str(), short, long.as_str(), spaced.as_str(), "", &"g".repeat(64)] {
            assert_eq!(ok("1", hash, "1"), Err(Malformed::Hash), "{hash:?}");
        }
        for utc in ["", "-0", "01", "-01", "+5", "1e3", "9223372036854775808", "-9223372036854775809", "--1", "-"] {
            assert_eq!(ok("1", HASH, utc), Err(Malformed::UtcMs), "{utc:?}");
        }
        assert_eq!(parse_checkpoint_strings::<&str>(&[]), Err(Malformed::StringCount { found: 0 }));
        assert_eq!(parse_checkpoint_strings(&["1", HASH]), Err(Malformed::StringCount { found: 2 }));
        assert_eq!(parse_checkpoint_strings(&["s", "1", HASH, "1", "x"]), Err(Malformed::StringCount { found: 5 }));
        // The first problem in string order wins.
        assert_eq!(ok("x", "y", "z"), Err(Malformed::Seq));
        // In the four-string form the fields are strings 2 to 4 and are parsed as strictly.
        let four = |seq: &str, hash: &str, utc: &str| parse_checkpoint_strings(&["sentence", seq, hash, utc]);
        assert_eq!(four("12", HASH, "34"), Ok(ParsedCheckpoint { seq: 12, hash: HASH.to_string(), utc_ms: 34 }));
        assert_eq!(four("01", HASH, "1"), Err(Malformed::Seq));
        assert_eq!(four("1", &HASH.to_uppercase(), "1"), Err(Malformed::Hash));
        assert_eq!(four("1", HASH, "-0"), Err(Malformed::UtcMs));
        // A three-field event with an extra string in front is the four-string form,
        // never three fields shifted by one.
        assert_eq!(parse_checkpoint_strings(&["1", HASH, "1", "2"]), Err(Malformed::Seq));
    }

    #[test]
    fn the_event_form_puts_a_sentence_before_the_fields() {
        let strings = checkpoint_event_strings(1000, HASH, 1_796_515_200_123).unwrap();
        assert_eq!(strings.len(), CHECKPOINT_EVENT_STRINGS);
        assert_eq!(
            strings[0],
            format!("RADAR-13 journal checkpoint: record 1000, hash {HASH}, recorded at 2026-12-06 00:00:00.123 UTC.")
        );
        assert_eq!(strings[1..], checkpoint_strings(1000, HASH, 1_796_515_200_123).unwrap());
        assert_eq!(
            parse_checkpoint_strings(&strings),
            Ok(ParsedCheckpoint { seq: 1000, hash: HASH.to_string(), utc_ms: 1_796_515_200_123 })
        );
        assert!(matches!(checkpoint_event_strings(1, "abc", 0), Err(EventLogError::InvalidStrings { .. })));
        // The sentence is not interpreted: the fields decide.
        let mut other = strings.clone();
        other[0] = "something else entirely".to_string();
        assert_eq!(parse_checkpoint_strings(&other), parse_checkpoint_strings(&strings));
    }

    #[test]
    fn the_sentence_states_the_time_in_utc_and_fits_the_string_cap() {
        assert_eq!(utc_text(0), "1970-01-01 00:00:00.000");
        assert_eq!(utc_text(-1), "1969-12-31 23:59:59.999");
        assert_eq!(utc_text(951_782_400_000), "2000-02-29 00:00:00.000");
        assert_eq!(utc_text(1_796_515_200_000 + 86_399_999), "2026-12-06 23:59:59.999");
        let mut longest = 0;
        for (seq, utc_ms) in [(u64::MAX, i64::MIN), (u64::MAX, i64::MAX), (0, 0), (u64::MAX, -1)] {
            let sentence = checkpoint_sentence(seq, HASH, utc_ms);
            assert!(sentence.starts_with("RADAR-13 journal checkpoint: record ") && sentence.ends_with(" UTC."));
            longest = longest.max(sentence.encode_utf16().count());
            // Every string of the event passes the writer's own check.
            let strings = checkpoint_event_strings(seq, HASH, utc_ms).unwrap();
            let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
            assert!(wide_strings(&refs).is_ok());
        }
        assert_eq!(longest, 175, "the documented maximum");
        assert!(longest <= MAX_INSERTION_STRING_CHARS);
    }

    #[test]
    fn three_checkpoint_fields_are_written_in_the_event_form() {
        let fields = checkpoint_strings(7, HASH, 42).unwrap();
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        assert_eq!(event_form(CHECKPOINT_EVENT_ID, &refs), Some(checkpoint_event_strings(7, HASH, 42).unwrap()));
        // Another id, fields that are not a checkpoint, or already four strings: written as given.
        assert_eq!(event_form(1002, &refs), None);
        let upper = HASH.to_uppercase();
        assert_eq!(event_form(CHECKPOINT_EVENT_ID, &["7", upper.as_str(), "42"]), None);
        let full = checkpoint_event_strings(7, HASH, 42).unwrap();
        let full_refs: Vec<&str> = full.iter().map(String::as_str).collect();
        assert_eq!(event_form(CHECKPOINT_EVENT_ID, &full_refs), None);
        assert_eq!(event_form(CHECKPOINT_EVENT_ID, &[]), None);
    }

    #[test]
    fn the_generic_message_file_is_the_framework_one() {
        assert_eq!(GENERIC_MESSAGE_FILE, r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll");
        assert!(GENERIC_MESSAGE_FILE.starts_with("%SystemRoot%\\"), "expanded by the Event Log, not by the installer");
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), Some(0));
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000 + 10_000), Some(1));
        assert_eq!(filetime_to_unix_ms(0), Some(-FILETIME_UNIX_EPOCH_MS));
        assert_eq!(filetime_to_unix_ms(u64::MAX), Some(1_844_674_407_370_955 - FILETIME_UNIX_EPOCH_MS));
    }

    #[test]
    fn strings_are_read_from_inside_the_buffer_only() {
        let units: Vec<u16> = "ab\0cd\0ef".encode_utf16().collect();
        let base = 0x1000usize;
        assert_eq!(string_in_units(&units, base, base, 8).as_deref(), Some("ab"));
        assert_eq!(string_in_units(&units, base, base + 6, 8).as_deref(), Some("cd"));
        assert_eq!(string_in_units(&units, base, base + 2, 8).as_deref(), Some("b"));
        // Unterminated tail, odd offset, before or after the buffer.
        assert_eq!(string_in_units(&units, base, base + 12, 8), None);
        assert_eq!(string_in_units(&units, base, base + 1, 8), None);
        assert_eq!(string_in_units(&units, base, base - 2, 8), None);
        assert_eq!(string_in_units(&units, base, base + 2 * units.len(), 8), None);
        assert_eq!(string_in_units(&units, base, 0, 8), None);
        // Longer than allowed, and exactly at the cap.
        assert_eq!(string_in_units(&units, base, base, 1), None);
        assert_eq!(string_in_units(&units, base, base, 2).as_deref(), Some("ab"));
        // Unpaired surrogates are refused, not replaced.
        assert_eq!(string_in_units(&[0xD800, 0], base, base, 8), None);
    }

    #[test]
    fn error_classification() {
        assert_eq!(
            EventLogError::from_code("ReportEventW", 5, true),
            EventLogError::AccessDenied { api: "ReportEventW" }
        );
        assert_eq!(EventLogError::from_code("EvtQuery", 15007, false), EventLogError::ChannelNotFound);
        assert_eq!(EventLogError::from_code("EvtNext", 1460, false), EventLogError::TimedOut);
        assert_eq!(
            EventLogError::from_code("RegisterEventSourceW", 1722, true),
            EventLogError::Unavailable { api: "RegisterEventSourceW", code: 1722 }
        );
        assert_eq!(
            EventLogError::from_code("EvtQuery", 1753, false),
            EventLogError::Unavailable { api: "EvtQuery", code: 1753 }
        );
        assert_eq!(
            EventLogError::from_code("ReportEventW", 87, true),
            EventLogError::WriteFailed { api: "ReportEventW", code: 87 }
        );
        assert_eq!(
            EventLogError::from_code("EvtQuery", 15001, false),
            EventLogError::QueryFailed { api: "EvtQuery", code: 15001 }
        );
        let all = [
            EventLogError::InvalidSource,
            EventLogError::InvalidStrings { what: "x" },
            EventLogError::AccessDenied { api: "x" },
            EventLogError::ChannelNotFound,
            EventLogError::Unavailable { api: "x", code: 1 },
            EventLogError::WriteFailed { api: "x", code: 1 },
            EventLogError::QueryFailed { api: "x", code: 1 },
            EventLogError::TimedOut,
        ];
        let words: Vec<&str> = all.iter().map(EventLogError::word).collect();
        assert_eq!(
            words,
            [
                "invalid_source",
                "invalid_strings",
                "access_denied",
                "channel_not_found",
                "unavailable",
                "write_failed",
                "query_failed",
                "timed_out"
            ]
        );
        assert!(all.iter().all(|e| !e.to_string().is_empty()));
    }

    #[test]
    fn malformed_words_are_stable() {
        let words: Vec<&str> = [
            Malformed::Unrenderable,
            Malformed::StringCount { found: 1 },
            Malformed::NotText,
            Malformed::Seq,
            Malformed::Hash,
            Malformed::UtcMs,
        ]
        .iter()
        .map(Malformed::word)
        .collect();
        assert_eq!(words, ["unrenderable", "string_count", "not_text", "seq", "hash", "utc_ms"]);
    }

    #[test]
    fn system_value_paths_match_the_render_context() {
        // The literals in Contexts::new must be these paths, in this order.
        let literals = [
            w!("Event/System/Provider/@Name"),
            w!("Event/System/EventID"),
            w!("Event/System/EventID/@Qualifiers"),
            w!("Event/System/EventRecordID"),
            w!("Event/System/TimeCreated/@SystemTime"),
        ];
        for (literal, path) in literals.iter().zip(SYSTEM_VALUE_PATHS) {
            // SAFETY: `w!` literals are static and NUL-terminated.
            assert_eq!(unsafe { literal.to_string() }.unwrap(), path);
        }
    }
}

/// Read-only tests against the live Event Log of this computer. They never
/// write an event.
#[cfg(test)]
mod live_tests {
    use super::*;

    #[test]
    #[ignore = "reads the live Application log (read-only)"]
    fn lab_source_read_is_bounded_and_newest_first() {
        let read = read_checkpoints(LAB_SOURCE, MAX_WITNESS_EVENTS).unwrap();
        assert!(read.events.len() <= MAX_WITNESS_EVENTS);
        assert_eq!(read.examined, read.events.len() as u64 + read.other_events);
        let ids: Vec<u64> = read.events.iter().filter_map(|e| e.record_id).collect();
        assert!(ids.windows(2).all(|pair| pair[0] > pair[1]), "newest first");
        println!(
            "lab events: listed={} well_formed={} other={} more={}",
            read.events.len(),
            read.events.iter().filter(|e| e.content.is_ok()).count(),
            read.other_events,
            read.more
        );
    }

    #[test]
    #[ignore = "reads the live Application log (read-only)"]
    fn a_source_without_events_reads_empty_and_max_zero_reads_nothing() {
        let read = read_checkpoints("RADAR-13-No-Such-Source", MAX_WITNESS_EVENTS).unwrap();
        assert_eq!(read, CheckpointRead::default());
        let none = read_checkpoints(LAB_SOURCE, 0).unwrap();
        assert!(none.events.is_empty());
        assert_eq!(none.examined, 0);
    }

    /// What Event Viewer shows for a checkpoint event once the installer has
    /// registered [`GENERIC_MESSAGE_FILE`]: the message of the event id,
    /// formatted with the event's strings, is insertion string 1 alone. The
    /// file is mapped as data; nothing is registered or written.
    #[test]
    #[ignore = "reads a file of the .NET Framework of this computer (read-only)"]
    fn the_generic_message_file_renders_insertion_string_one() {
        use windows::Win32::Foundation::FreeLibrary;
        use windows::Win32::System::Diagnostics::Debug::{
            FORMAT_MESSAGE_ARGUMENT_ARRAY, FORMAT_MESSAGE_FROM_HMODULE, FormatMessageW,
        };
        use windows::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LoadLibraryExW,
        };
        use windows::core::{PCWSTR, PWSTR};

        let root = std::env::var("SystemRoot").unwrap();
        let path = GENERIC_MESSAGE_FILE.replace("%SystemRoot%", &root);
        let wide_path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        // SAFETY: the path is NUL-terminated and outlives the call.
        let module = unsafe {
            LoadLibraryExW(PCWSTR(wide_path.as_ptr()), None, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)
        }
        .unwrap();
        let strings = checkpoint_event_strings(7, HASH_FOR_LIVE_TEST, 1_796_515_200_123).unwrap();
        let wide: Vec<Vec<u16>> = strings.iter().map(|text| text.encode_utf16().chain(Some(0)).collect()).collect();
        let arguments: Vec<usize> = wide.iter().map(|text| text.as_ptr() as usize).collect();
        for id in [CHECKPOINT_EVENT_ID, 1, 65_535] {
            let mut buffer = vec![0u16; 1024];
            // SAFETY: `module` is a loaded data file; the buffer holds
            // `buffer.len()` units; `arguments` is an array of pointers to
            // NUL-terminated strings that outlive the call, one per string.
            let written = unsafe {
                FormatMessageW(
                    FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                    Some(module.0.cast_const()),
                    id,
                    0,
                    PWSTR(buffer.as_mut_ptr()),
                    u32::try_from(buffer.len()).unwrap(),
                    Some(arguments.as_ptr().cast::<*const i8>()),
                )
            };
            let text = String::from_utf16_lossy(&buffer[..usize::try_from(written).unwrap()]);
            assert_eq!(text.trim_end(), strings[0], "event id {id}");
        }
        // SAFETY: loaded above, freed once.
        unsafe { FreeLibrary(module) }.unwrap();
        println!("{} renders: {}", path.rsplit('\\').next().unwrap_or_default(), strings[0]);
    }

    const HASH_FOR_LIVE_TEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    #[ignore = "reads the live Event Log configuration (read-only)"]
    fn a_missing_channel_is_reported_as_such() {
        let missing = read_channel("RADAR-13-No-Such-Channel", "*", LAB_SOURCE, 1);
        assert_eq!(missing, Err(EventLogError::ChannelNotFound));
        assert_eq!(channel_facts("RADAR-13-No-Such-Channel"), Err(EventLogError::ChannelNotFound));
    }

    #[test]
    #[ignore = "reads the live Event Log configuration (read-only)"]
    fn application_channel_facts_are_readable() {
        let facts = channel_facts(APPLICATION_CHANNEL).unwrap();
        assert!(facts.max_size_bytes.is_some_and(|size| size > 0), "{facts:?}");
        assert!(facts.retain_when_full.is_some());
        assert!(facts.auto_backup.is_some());
        assert!(facts.access_sddl.as_deref().is_some_and(|sddl| sddl.contains("D:")));
        println!(
            "application: max_size_bytes={:?} retain_when_full={:?} auto_backup={:?}",
            facts.max_size_bytes, facts.retain_when_full, facts.auto_backup
        );
    }

    #[test]
    #[ignore = "reads events of a built-in source of the live Application log (read-only; counts only)"]
    fn events_of_another_source_are_classified_without_trusting_them() {
        // A built-in Windows source whose events are not checkpoints: every
        // event is either another id or a listed event that is malformed.
        // Nothing of their content is printed.
        for source in ["Microsoft-Windows-Security-SPP", "Windows Error Reporting", "Microsoft-Windows-RestartManager"]
        {
            let read = read_checkpoints(source, 256).unwrap();
            assert_eq!(read.examined, read.events.len() as u64 + read.other_events);
            assert!(read.events.iter().all(|e| e.content.is_err()), "{source}");
            let mut reasons = std::collections::BTreeMap::new();
            for event in &read.events {
                if let Err(reason) = event.content {
                    let key = match reason {
                        Malformed::StringCount { found } => format!("string_count_{found}"),
                        other => other.word().to_string(),
                    };
                    *reasons.entry(key).or_insert(0u32) += 1;
                }
            }
            println!(
                "{source}: examined={} listed={} other={} more={} with_record_id={} with_time={} reasons={reasons:?}",
                read.examined,
                read.events.len(),
                read.other_events,
                read.more,
                read.events.iter().filter(|e| e.record_id.is_some()).count(),
                read.events.iter().filter(|e| e.logged_utc_ms.is_some()).count(),
            );
        }
    }
}
