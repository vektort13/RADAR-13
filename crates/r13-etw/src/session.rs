//! Real-time ETW trace sessions.
//!
//! # What a session is
//!
//! A [`TraceSession`] is a named kernel object that collects events from the
//! providers enabled on it into in-memory buffers and hands them to a
//! real-time consumer (see [`crate::consumer`]). Nothing is written to disk.
//!
//! # Algorithm
//!
//! * **Start** ([`TraceSession::start`]). The name and configuration are
//!   validated first, then `StartTraceW` is called with
//!   `EVENT_TRACE_REAL_TIME_MODE`, QPC timestamps (`Wnode.ClientContext = 1`)
//!   and the configured buffer size / buffer counts / flush timer. If Windows
//!   answers `ERROR_ALREADY_EXISTS`, a session with that name is still alive
//!   (typically left behind by a run that crashed): with
//!   [`OnExisting::Replace`] it is stopped by name (`ControlTraceW` STOP) and
//!   `StartTraceW` is tried exactly once more; with [`OnExisting::Fail`] the
//!   call returns [`SessionError::AlreadyExists`]. `ERROR_ACCESS_DENIED` at any
//!   step becomes [`SessionError::ElevationRequired`].
//! * **Instance identity.** `start` creates a fresh GUID (`UuidCreate`) and
//!   passes it to `StartTraceW` as the session GUID (`Wnode.Guid`). ETW reports
//!   that GUID back on every QUERY. This matters because the numeric session
//!   handle is *not* unique over time: when another process stops this session
//!   and starts one with the same name, the new session usually gets the same
//!   handle value (observed on Windows 11 build 26200), and the old handle
//!   would silently control the stranger's session. Therefore every operation
//!   below first runs a QUERY by handle and compares the reported GUID with
//!   its own; a mismatch, like a missing session, is
//!   [`SessionError::SessionGone`] and nothing further is done.
//! * **Enable a provider** ([`TraceSession::enable_provider`]).
//!   `EnableTraceEx2(EVENT_CONTROL_CODE_ENABLE_PROVIDER)` with the given level
//!   and match-any keyword mask. When event ids are given, an
//!   `EVENT_FILTER_TYPE_EVENT_ID` filter (filter-in list) is attached. If the
//!   call with the filter fails for any reason other than missing privileges
//!   or a vanished session, the provider is enabled again *without* the filter
//!   and a [`SessionWarning`] is recorded: the session then receives every
//!   event the level/keywords select.
//! * **Capture state** ([`TraceSession::capture_state`]).
//!   `EnableTraceEx2(EVENT_CONTROL_CODE_CAPTURE_STATE)`: asks an enabled
//!   provider to log its current state ("rundown"). Kernel-Process answers
//!   with one `ProcessRundown` event per running process.
//! * **Statistics** ([`TraceSession::stats`]). `ControlTraceW` QUERY; the four
//!   loss/throughput counters are copied out.
//! * **Flush** ([`TraceSession::flush`]). `ControlTraceW` FLUSH: delivers
//!   partially filled buffers to the consumer now instead of at the next
//!   flush-timer tick.
//! * **Stop** ([`TraceSession::stop`], also on drop). The identity check, then
//!   `ControlTraceW` STOP by handle. A session that is already gone, or was
//!   replaced by someone else's, counts as stopped and is left alone. After
//!   any other failure the session is still running and the stop can be
//!   repeated.
//!
//! # Listing and stopping by prefix
//!
//! A real-time session outlives a process that is killed (`taskkill /F`):
//! the next run has to find and stop what an earlier run left behind. Two
//! functions do that, so that no other crate needs its own `QueryAllTracesW`.
//!
//! 1. [`sessions_with_prefix`] checks the prefix (not empty, no NUL, at most
//!    [`MAX_SESSION_NAME_UNITS`] units; otherwise
//!    [`SessionError::InvalidName`]), then calls `QueryAllTracesW` once with
//!    [`MAX_LISTED_SESSIONS`] property blocks. Windows fills one block per
//!    running session the caller may query: name, session GUID, session
//!    handle (`Wnode.HistoricalContext`) and counters.
//! 2. `ERROR_MORE_DATA` means there were more sessions than blocks: the
//!    listing is marked [`SessionListing::truncated`] and only the sessions
//!    in the blocks are examined. `ERROR_ACCESS_DENIED` is
//!    [`SessionError::ElevationRequired`]; any other failure
//!    [`SessionError::Os`].
//! 3. Every listed session whose name starts with the prefix becomes a
//!    [`ListedSession`]: name (as ETW reports it), instance GUID, counters,
//!    and the handle kept for step 4. The case of ASCII letters is ignored,
//!    because ETW treats names that differ only in case as the same session
//!    (measured on build 26200.9974: a QUERY by the lower-case form of a
//!    running session's name found that session); every other character
//!    must match exactly.
//! 4. [`stop_listed_session`] stops exactly the listed instance: QUERY by
//!    the listed handle (by name if none was reported), the identity check
//!    against the listed GUID, then STOP. A session that is gone, or whose
//!    name now belongs to another instance, is reported as `Ok(false)` and
//!    left alone. Whether a listed session is an orphan (its owner is dead)
//!    is the caller's decision; this module knows nothing about owners.
//!
//! [`stop_session_by_name`] stops whatever runs under a name, without the
//! identity check; it is for names the caller owns.
//!
//! # Limits
//!
//! * Every call here needs the right to control ETW sessions. Windows grants
//!   it to Administrators (which for a UAC account means an *elevated*
//!   process), to members of *Performance Log Users* and to the system service
//!   accounts. Observed live: with a token in which both groups were disabled
//!   every call failed with [`SessionError::ElevationRequired`]; with a token
//!   in which only Administrators was disabled but Performance Log Users was
//!   still enabled, a session could be started and delivered Win32k event
//!   1001. So the error means "no ETW rights", and elevation is the usual but
//!   not the only cure.
//! * Delivery is not immediate. With the default one-second flush timer an
//!   event reached the consumer about 2 s after it was logged, and about 1 s
//!   after it when [`TraceSession::flush`] was called right away (measured on
//!   an idle session; the flush itself returns at once).
//! * The event-id filter is applied by ETW on a best-effort basis; consumers
//!   must still check the event id themselves.
//! * A session is a system-wide named object: a second `start` with the same
//!   name and [`OnExisting::Replace`] stops the first one, whoever owns it.
//!   The first owner then gets [`SessionError::SessionGone`] from every
//!   operation.
//! * The identity check and the operation that follows it are two system
//!   calls. A replacement that happens exactly between them is not detected;
//!   it needs another elevated process that uses the same session name.
//! * Loss counters are whatever ETW reports; `events_lost` counts events that
//!   never reached a buffer, `real_time_buffers_lost` buffers that could not
//!   be delivered to the consumer. A lost buffer holds an unknown number of
//!   events. What the product does with a loss is the rule in the crate
//!   documentation, *Lost events*.
//! * The listing sees only the sessions the caller may query. Measured on
//!   26200.9974 with a token that has the administrative groups deny-only
//!   and no privileges: `QueryAllTracesW` succeeded and listed **no**
//!   session, not even one that existed under the prefix, while every
//!   `ControlTraceW` against that session failed with
//!   [`SessionError::ElevationRequired`]. An empty listing from an
//!   unprivileged caller therefore proves nothing.
//! * A listing is a snapshot: sessions can start and stop right after it.
//!   [`stop_listed_session`] re-checks the instance, but its check and its
//!   stop are two calls (as for [`TraceSession`]). A session listed with the
//!   zero GUID (started elsewhere without one) cannot be told from another
//!   zero-GUID session under the same handle.
//! * Only the case of ASCII letters is ignored in the prefix comparison.
//!   How ETW compares the case of other letters was not measured; a name
//!   that differs from the prefix only in the case of a non-ASCII letter is
//!   not listed.

use std::fmt;

use r13_model::reason;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INVALID_HANDLE, ERROR_MORE_DATA, ERROR_SUCCESS,
    ERROR_WMI_INSTANCE_NOT_FOUND,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    ENABLECALLBACK_ENABLED_STATE, EVENT_CONTROL_CODE_CAPTURE_STATE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EnableTraceEx2, QueryAllTracesW, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows::core::PCWSTR;

use crate::Guid;

/// Longest accepted session name, in UTF-16 units.
pub const MAX_SESSION_NAME_UNITS: usize = 200;

/// Largest number of event ids in one event-id filter (`MAX_EVENT_FILTER_EVENT_ID_COUNT`).
pub const MAX_FILTER_EVENT_IDS: usize = 64;

/// Largest number of warnings a session keeps; later ones are counted, not stored.
pub const MAX_SESSION_WARNINGS: usize = 32;

/// Largest number of sessions [`sessions_with_prefix`] asks ETW about in one
/// call. Twice the 64 sessions Windows allows at once by default; a machine
/// configured for more can have sessions beyond the cap, which the listing
/// then reports as [`SessionListing::truncated`]. Each slot is a block of
/// about 4 KiB (the two name buffers), so one listing allocates about 530 KiB
/// for the duration of the call.
pub const MAX_LISTED_SESSIONS: usize = 128;

/// Capacity, in UTF-16 units including the terminator, reserved after
/// `EVENT_TRACE_PROPERTIES` for each of the two names ETW may write back.
const NAME_CAPACITY_UNITS: usize = 1024;

/// What to do when a session with the requested name already exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnExisting {
    /// Stop the existing session and start a fresh one. Right for a service
    /// that owns its session name and may have crashed.
    Replace,
    /// Leave the existing session alone and fail with [`SessionError::AlreadyExists`].
    Fail,
}

/// Buffering parameters of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    /// Size of one buffer in KiB. Accepted: 4..=1024. Default 64.
    pub buffer_size_kib: u32,
    /// Buffers allocated up front. Accepted: 2..=`max_buffers`. Default 16.
    pub min_buffers: u32,
    /// Upper bound on buffers. Accepted: `min_buffers`..=1024. Default 64.
    pub max_buffers: u32,
    /// Seconds after which a partially filled buffer is delivered. Accepted: 1..=60. Default 1.
    pub flush_timer_secs: u32,
    /// Behaviour when the name is taken. Default [`OnExisting::Replace`].
    pub on_existing: OnExisting,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            buffer_size_kib: 64,
            min_buffers: 16,
            max_buffers: 64,
            flush_timer_secs: 1,
            on_existing: OnExisting::Replace,
        }
    }
}

impl SessionConfig {
    /// Checks the documented ranges.
    pub fn validate(&self) -> Result<(), SessionError> {
        let reason = if !(4..=1024).contains(&self.buffer_size_kib) {
            "buffer_size_kib must be 4..=1024"
        } else if self.max_buffers > 1024 {
            "max_buffers must be at most 1024"
        } else if self.min_buffers < 2 {
            "min_buffers must be at least 2"
        } else if self.min_buffers > self.max_buffers {
            "min_buffers must not exceed max_buffers"
        } else if !(1..=60).contains(&self.flush_timer_secs) {
            "flush_timer_secs must be 1..=60"
        } else {
            return Ok(());
        };
        Err(SessionError::InvalidConfig { reason })
    }
}

/// Counters of a session, as reported by ETW.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Events that could not be written to a buffer.
    pub events_lost: u32,
    /// Buffers that could not be delivered to the real-time consumer.
    pub real_time_buffers_lost: u32,
    /// Buffers lost on the way to a log file (always 0 for a pure real-time session).
    pub log_buffers_lost: u32,
    /// Buffers handed over so far.
    pub buffers_written: u32,
}

impl SessionStats {
    /// Whether any of the three loss counters is non-zero.
    pub const fn any_loss(&self) -> bool {
        self.events_lost != 0 || self.real_time_buffers_lost != 0 || self.log_buffers_lost != 0
    }
}

/// Something that went less well than asked but did not fail the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionWarning {
    /// The provider refused the event-id filter and was enabled without it.
    EventIdFilterRefused {
        /// Provider that was being enabled.
        provider: Guid,
        /// Win32 error code of the refused call.
        code: u32,
    },
}

impl fmt::Display for SessionWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionWarning::EventIdFilterRefused { provider, code } => write!(
                f,
                "provider {provider} refused the event-id filter (Win32 error {code}); enabled without a filter"
            ),
        }
    }
}

/// How an event-id filter request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterOutcome {
    /// No event ids were given; none was asked for.
    NotRequested,
    /// The filter was accepted by `EnableTraceEx2`.
    Applied,
    /// The filter was refused with this Win32 error; the provider is enabled unfiltered.
    Refused {
        /// Win32 error code of the refused call.
        code: u32,
    },
}

/// A failed session operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// Windows answered `ERROR_ACCESS_DENIED`: the process lacks the right to
    /// control ETW sessions. In practice it is not elevated (module
    /// documentation, *Limits*, has the exact rule).
    ElevationRequired {
        /// The API that was refused.
        operation: &'static str,
    },
    /// A session with this name exists and the configuration said not to replace it.
    AlreadyExists {
        /// The session name.
        name: String,
    },
    /// The session no longer exists (stopped by someone else, or replaced).
    SessionGone {
        /// The session name.
        name: String,
    },
    /// The session was already stopped through this handle.
    Stopped,
    /// The session name is empty, too long or contains a NUL.
    InvalidName {
        /// What was wrong.
        reason: &'static str,
    },
    /// A configuration value is outside its accepted range.
    InvalidConfig {
        /// What was wrong.
        reason: &'static str,
    },
    /// The event-id list is empty or longer than [`MAX_FILTER_EVENT_IDS`].
    InvalidEventIds {
        /// What was wrong.
        reason: &'static str,
    },
    /// Any other Win32 failure.
    Os {
        /// The API that failed.
        operation: &'static str,
        /// The Win32 error code.
        code: u32,
    },
}

impl SessionError {
    /// A stable machine-readable reason, suitable for `SourceHealth::reason`.
    pub const fn reason_code(&self) -> &'static str {
        match self {
            SessionError::ElevationRequired { .. } => reason::ETW_ACCESS_DENIED,
            SessionError::AlreadyExists { .. } => reason::ETW_SESSION_EXISTS,
            SessionError::SessionGone { .. } => reason::ETW_SESSION_STOPPED,
            SessionError::Stopped => reason::ETW_SESSION_STOPPED,
            SessionError::InvalidName { .. }
            | SessionError::InvalidConfig { .. }
            | SessionError::InvalidEventIds { .. } => reason::ETW_INVALID_ARGUMENT,
            SessionError::Os { .. } => reason::ETW_OS_ERROR,
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::ElevationRequired { operation } => {
                write!(f, "{operation} was denied: controlling ETW sessions requires elevation (run as administrator)")
            }
            SessionError::AlreadyExists { name } => write!(f, "an ETW session named {name} already exists"),
            SessionError::SessionGone { name } => write!(f, "the ETW session {name} no longer exists"),
            SessionError::Stopped => f.write_str("the ETW session was already stopped"),
            SessionError::InvalidName { reason } => write!(f, "invalid session name: {reason}"),
            SessionError::InvalidConfig { reason } => write!(f, "invalid session configuration: {reason}"),
            SessionError::InvalidEventIds { reason } => write!(f, "invalid event-id filter: {reason}"),
            SessionError::Os { operation, code } => write!(f, "{operation} failed with Win32 error {code}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// Maps a non-success Win32 status of a session API.
fn map_status(operation: &'static str, code: u32, name: &str) -> SessionError {
    if code == ERROR_ACCESS_DENIED.0 {
        SessionError::ElevationRequired { operation }
    } else if code == ERROR_WMI_INSTANCE_NOT_FOUND.0 || code == ERROR_INVALID_HANDLE.0 {
        SessionError::SessionGone { name: name.to_string() }
    } else {
        SessionError::Os { operation, code }
    }
}

/// Validates a session name and returns it as NUL-terminated UTF-16.
fn encode_name(name: &str) -> Result<Vec<u16>, SessionError> {
    if name.is_empty() {
        return Err(SessionError::InvalidName { reason: "the name is empty" });
    }
    if name.contains('\0') {
        return Err(SessionError::InvalidName { reason: "the name contains a NUL character" });
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    if wide.len() > MAX_SESSION_NAME_UNITS {
        return Err(SessionError::InvalidName { reason: "the name is longer than 200 UTF-16 units" });
    }
    wide.push(0);
    Ok(wide)
}

/// `EVENT_TRACE_PROPERTIES` followed by the space ETW needs for the logger
/// name and the (unused) log file name.
#[repr(C)]
struct Properties {
    base: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; NAME_CAPACITY_UNITS],
    log_file_name: [u16; NAME_CAPACITY_UNITS],
}

impl Properties {
    /// A zeroed block with only the sizes and offsets every control call needs.
    fn empty() -> Box<Self> {
        let mut props = Box::new(Self {
            base: EVENT_TRACE_PROPERTIES::default(),
            logger_name: [0; NAME_CAPACITY_UNITS],
            log_file_name: [0; NAME_CAPACITY_UNITS],
        });
        props.base.Wnode.BufferSize = size_of::<Self>() as u32;
        props.base.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.base.LoggerNameOffset = std::mem::offset_of!(Self, logger_name) as u32;
        props.base.LogFileNameOffset = std::mem::offset_of!(Self, log_file_name) as u32;
        props
    }

    /// The block for `StartTraceW`. `instance` becomes the session GUID.
    fn for_start(config: &SessionConfig, instance: Guid) -> Box<Self> {
        let mut props = Self::empty();
        props.base.Wnode.Guid = instance.into();
        // 1 = timestamps from the performance counter (QPC).
        props.base.Wnode.ClientContext = 1;
        props.base.BufferSize = config.buffer_size_kib;
        props.base.MinimumBuffers = config.min_buffers;
        props.base.MaximumBuffers = config.max_buffers;
        props.base.FlushTimer = config.flush_timer_secs;
        props.base.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props
    }

    fn stats(&self) -> SessionStats {
        SessionStats {
            events_lost: self.base.EventsLost,
            real_time_buffers_lost: self.base.RealTimeBuffersLost,
            log_buffers_lost: self.base.LogBuffersLost,
            buffers_written: self.base.BuffersWritten,
        }
    }

    /// The session GUID ETW wrote into the block.
    fn instance(&self) -> Guid {
        Guid::from(self.base.Wnode.Guid)
    }

    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        std::ptr::from_mut(self).cast()
    }

    /// The session name ETW wrote into the block, up to its first NUL
    /// (unpaired surrogates become U+FFFD).
    fn logger_name(&self) -> String {
        let end = self.logger_name.iter().position(|unit| *unit == 0).unwrap_or(NAME_CAPACITY_UNITS);
        String::from_utf16_lossy(self.logger_name.get(..end).unwrap_or_default())
    }

    /// The session handle ETW wrote into the block (`Wnode.HistoricalContext`;
    /// 0 when it wrote none).
    fn handle(&self) -> u64 {
        // SAFETY: both members of this union are plain integers of the same
        // size or smaller; every bit pattern is a valid `u64`.
        unsafe { self.base.Wnode.Anonymous1.HistoricalContext }
    }
}

/// What a control call addressed by handle or name reported: the counters
/// and the GUID of the session that answered.
type Answer = Result<(SessionStats, Guid), u32>;

/// The identity check: accepts `answer` only when it came from the session
/// instance `expected`. A different instance behind the same handle value
/// means our session was replaced, which is reported exactly like a session
/// that no longer exists.
fn check_instance(
    operation: &'static str,
    name: &str,
    expected: Guid,
    answer: Answer,
) -> Result<SessionStats, SessionError> {
    match answer {
        Ok((stats, actual)) if actual == expected => Ok(stats),
        Ok(_) => Err(SessionError::SessionGone { name: name.to_string() }),
        Err(code) => Err(map_status(operation, code, name)),
    }
}

/// A fresh GUID for a new session instance.
fn new_instance_id() -> Result<Guid, SessionError> {
    match windows::core::GUID::new() {
        Ok(guid) => Ok(Guid::from(guid)),
        // The HRESULT is reported as-is (bit pattern); it is not a plain Win32 code.
        Err(error) => Err(SessionError::Os { operation: "UuidCreate", code: error.code().0.cast_unsigned() }),
    }
}

/// Builds the `EVENT_FILTER_EVENT_ID` structure for a filter-in list, as
/// `u16` words: `[FilterIn = 1 | Reserved = 0, Count, id0, id1, …]`.
fn build_event_id_filter(ids: &[u16]) -> Result<Vec<u16>, SessionError> {
    if ids.is_empty() {
        return Err(SessionError::InvalidEventIds { reason: "the list is empty" });
    }
    if ids.len() > MAX_FILTER_EVENT_IDS {
        return Err(SessionError::InvalidEventIds { reason: "more than 64 event ids" });
    }
    let mut words = Vec::with_capacity(2 + ids.len());
    // Little-endian: low byte FilterIn (BOOLEAN TRUE), high byte Reserved.
    words.push(0x0001);
    words.push(ids.len() as u16);
    words.extend_from_slice(ids);
    Ok(words)
}

/// The filter-then-fallback decision of [`TraceSession::enable_provider`],
/// with the OS call abstracted: `enable(filter)` returns a Win32 status.
///
/// Returns the outcome and, on failure, the status of the call that decided it.
fn enable_with_fallback(
    filter: Option<&[u16]>,
    mut enable: impl FnMut(Option<&[u16]>) -> u32,
) -> Result<FilterOutcome, u32> {
    let Some(filter) = filter else {
        return match enable(None) {
            0 => Ok(FilterOutcome::NotRequested),
            code => Err(code),
        };
    };
    let code = enable(Some(filter));
    if code == ERROR_SUCCESS.0 {
        return Ok(FilterOutcome::Applied);
    }
    if code == ERROR_ACCESS_DENIED.0 || code == ERROR_WMI_INSTANCE_NOT_FOUND.0 || code == ERROR_INVALID_HANDLE.0 {
        // Not a refusal of the filter: retrying without it cannot help.
        return Err(code);
    }
    match enable(None) {
        0 => Ok(FilterOutcome::Refused { code }),
        second => Err(second),
    }
}

/// Result of enabling a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderEnabled {
    /// What happened to the event-id filter.
    pub filter: FilterOutcome,
}

/// A running real-time trace session. Stops the session when dropped.
#[derive(Debug)]
pub struct TraceSession {
    name: String,
    handle: u64,
    instance: Guid,
    stopped: bool,
    replaced_existing: bool,
    warnings: Vec<SessionWarning>,
    warnings_dropped: u64,
}

impl TraceSession {
    /// Starts a session (module documentation, *Start*).
    ///
    /// `name` should start with a product prefix (`RADAR13-…`) because session
    /// names are global to the machine.
    pub fn start(name: &str, config: &SessionConfig) -> Result<Self, SessionError> {
        let wide = encode_name(name)?;
        config.validate()?;
        let instance = new_instance_id()?;
        let mut replaced_existing = false;
        let handle = match start_trace(&wide, config, instance) {
            Ok(handle) => handle,
            Err(code) if code == ERROR_ALREADY_EXISTS.0 => match config.on_existing {
                OnExisting::Fail => return Err(SessionError::AlreadyExists { name: name.to_string() }),
                OnExisting::Replace => {
                    match control_by_name(&wide, EVENT_TRACE_CONTROL_STOP) {
                        // Gone between the two calls: nothing left to stop.
                        Ok(_) => {}
                        Err(code) if code == ERROR_WMI_INSTANCE_NOT_FOUND.0 => {}
                        Err(code) => return Err(map_status("ControlTraceW(STOP)", code, name)),
                    }
                    replaced_existing = true;
                    start_trace(&wide, config, instance).map_err(|code| {
                        if code == ERROR_ALREADY_EXISTS.0 {
                            SessionError::AlreadyExists { name: name.to_string() }
                        } else {
                            map_status("StartTraceW", code, name)
                        }
                    })?
                }
            },
            Err(code) => return Err(map_status("StartTraceW", code, name)),
        };
        Ok(Self {
            name: name.to_string(),
            handle,
            instance,
            stopped: false,
            replaced_existing,
            warnings: Vec::new(),
            warnings_dropped: 0,
        })
    }

    /// The session name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The GUID that identifies this session instance (module documentation,
    /// *Instance identity*). A later session with the same name has another one.
    pub fn instance_id(&self) -> Guid {
        self.instance
    }

    /// Whether `start` found and stopped an older session with the same name.
    pub fn replaced_existing(&self) -> bool {
        self.replaced_existing
    }

    /// Warnings recorded so far (at most [`MAX_SESSION_WARNINGS`]).
    pub fn warnings(&self) -> &[SessionWarning] {
        &self.warnings
    }

    /// Number of warnings that were not stored because the list was full.
    pub fn warnings_dropped(&self) -> u64 {
        self.warnings_dropped
    }

    fn warn(&mut self, warning: SessionWarning) {
        if self.warnings.len() < MAX_SESSION_WARNINGS {
            self.warnings.push(warning);
        } else {
            self.warnings_dropped += 1;
        }
    }

    fn ensure_running(&self) -> Result<(), SessionError> {
        if self.stopped { Err(SessionError::Stopped) } else { Ok(()) }
    }

    /// QUERY by handle plus the identity check: the counters of *this*
    /// session instance, or `SessionGone` when the handle no longer leads to it.
    fn query_own(&self) -> Result<SessionStats, SessionError> {
        check_instance(
            "ControlTraceW(QUERY)",
            &self.name,
            self.instance,
            control_by_handle(self.handle, EVENT_TRACE_CONTROL_QUERY),
        )
    }

    /// Enables a provider on this session (module documentation, *Enable a provider*).
    ///
    /// * `level`: highest severity level to receive (4 = informational, 5 = verbose).
    /// * `match_any_keyword`: an event is delivered when it has at least one of these keyword bits (0 = all).
    /// * `event_ids`: `Some(ids)` asks ETW to deliver only these ids (1..=[`MAX_FILTER_EVENT_IDS`] ids).
    ///
    /// Calling it again for the same provider replaces the previous level,
    /// keywords and filter.
    pub fn enable_provider(
        &mut self,
        provider: Guid,
        level: u8,
        match_any_keyword: u64,
        event_ids: Option<&[u16]>,
    ) -> Result<ProviderEnabled, SessionError> {
        self.ensure_running()?;
        let filter = event_ids.map(build_event_id_filter).transpose()?;
        self.query_own()?;
        let handle = self.handle;
        let outcome = enable_with_fallback(filter.as_deref(), |filter| {
            enable_trace(handle, provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, level, match_any_keyword, filter)
        });
        match outcome {
            Ok(filter) => {
                if let FilterOutcome::Refused { code } = filter {
                    self.warn(SessionWarning::EventIdFilterRefused { provider, code });
                }
                Ok(ProviderEnabled { filter })
            }
            Err(code) => Err(map_status("EnableTraceEx2", code, &self.name)),
        }
    }

    /// Asks a provider that is enabled on this session to log its current
    /// state now (module documentation, *Capture state*).
    ///
    /// `level` and `match_any_keyword` should be the values the provider was
    /// enabled with. What a provider logs in response, if anything, is its
    /// own business; success only means the request was delivered.
    pub fn capture_state(&self, provider: Guid, level: u8, match_any_keyword: u64) -> Result<(), SessionError> {
        self.ensure_running()?;
        self.query_own()?;
        match enable_trace(self.handle, provider, EVENT_CONTROL_CODE_CAPTURE_STATE, level, match_any_keyword, None) {
            0 => Ok(()),
            code => Err(map_status("EnableTraceEx2(CAPTURE_STATE)", code, &self.name)),
        }
    }

    /// Current counters of the session.
    ///
    /// This doubles as the liveness check of the session:
    /// [`SessionError::SessionGone`] means it was stopped or replaced by
    /// someone else and no longer collects anything for this owner.
    pub fn stats(&self) -> Result<SessionStats, SessionError> {
        self.ensure_running()?;
        self.query_own()
    }

    /// Delivers partially filled buffers to the consumer now. Returns the
    /// counters as of the flush.
    pub fn flush(&self) -> Result<SessionStats, SessionError> {
        self.ensure_running()?;
        self.query_own()?;
        control_by_handle(self.handle, EVENT_TRACE_CONTROL_FLUSH)
            .map(|(stats, _)| stats)
            .map_err(|code| map_status("ControlTraceW(FLUSH)", code, &self.name))
    }

    /// Stops the session and returns its final counters.
    ///
    /// A consumer attached to the session sees the end of the stream and its
    /// `ProcessTrace` returns. Calling `stop` again after a success returns
    /// [`SessionError::Stopped`]; a session that had already disappeared or
    /// been replaced is reported as [`SessionError::SessionGone`], counts as
    /// stopped, and whatever now runs under that name is not touched.
    ///
    /// Any other error (for example [`SessionError::ElevationRequired`])
    /// means the session is still running: `stop` may be called again, and
    /// dropping the value tries once more.
    pub fn stop(&mut self) -> Result<SessionStats, SessionError> {
        self.ensure_running()?;
        let result = self.query_own().and_then(|_| {
            control_by_handle(self.handle, EVENT_TRACE_CONTROL_STOP)
                .map(|(stats, _)| stats)
                .map_err(|code| map_status("ControlTraceW(STOP)", code, &self.name))
        });
        if stop_is_final(&result) {
            self.stopped = true;
        }
        result
    }
}

/// Whether a stop attempt with this result leaves nothing more to stop: the
/// session was stopped, or it is gone or no longer ours.
fn stop_is_final<T>(result: &Result<T, SessionError>) -> bool {
    matches!(result, Ok(_) | Err(SessionError::SessionGone { .. }))
}

impl Drop for TraceSession {
    fn drop(&mut self) {
        if !self.stopped {
            // Nothing useful can be done with a failure here: the session is
            // stopped now, was already gone, or cannot be stopped by this
            // process at all (then it stays behind under its name and the
            // next `start` with `OnExisting::Replace` removes it).
            let _ = self.stop();
        }
    }
}

/// Stops a session by name, whoever started it.
///
/// Returns `Ok(true)` when a session was stopped and `Ok(false)` when no
/// session with that name existed. Use it to clean up after a crashed run;
/// it will just as readily stop a session that is still in use.
pub fn stop_session_by_name(name: &str) -> Result<bool, SessionError> {
    let wide = encode_name(name)?;
    match control_by_name(&wide, EVENT_TRACE_CONTROL_STOP) {
        Ok(_) => Ok(true),
        Err(code) if code == ERROR_WMI_INSTANCE_NOT_FOUND.0 => Ok(false),
        Err(code) => Err(map_status("ControlTraceW(STOP)", code, name)),
    }
}

/// Whether a session with this name is running right now (`ControlTraceW`
/// QUERY by name), whoever started it.
///
/// The answer can be stale as soon as it is returned. Needs the same
/// privileges as starting a session.
pub fn session_exists(name: &str) -> Result<bool, SessionError> {
    let wide = encode_name(name)?;
    match query_by_name(&wide) {
        Ok(()) => Ok(true),
        Err(code) if code == ERROR_WMI_INSTANCE_NOT_FOUND.0 => Ok(false),
        Err(code) => Err(map_status("ControlTraceW(QUERY)", code, name)),
    }
}

/// One running session as [`sessions_with_prefix`] found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedSession {
    /// The session name as ETW reports it.
    pub name: String,
    /// The GUID of the session instance (module documentation, *Instance
    /// identity*). Sessions started by this crate always have a non-zero
    /// one; a session started elsewhere without a GUID is listed with
    /// [`Guid::ZERO`].
    pub instance: Guid,
    /// The session's counters at the moment it was listed.
    pub stats: SessionStats,
    /// The session handle ETW reported with the listing (0: none reported).
    handle: u64,
}

/// What [`sessions_with_prefix`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionListing {
    /// The sessions whose name starts with the prefix, in the order ETW listed them.
    pub sessions: Vec<ListedSession>,
    /// Number of sessions ETW listed, matching or not (at most
    /// [`MAX_LISTED_SESSIONS`]).
    pub listed: usize,
    /// ETW had more sessions than [`MAX_LISTED_SESSIONS`]: the sessions
    /// beyond the cap were not examined, so a matching one can be missing
    /// from [`SessionListing::sessions`].
    pub truncated: bool,
}

/// Lists the running sessions whose name starts with `prefix`, whoever
/// started them (module documentation, *Listing and stopping by prefix*).
///
/// `prefix` is compared ignoring the case of ASCII letters, because ETW
/// itself treats two names that differ only in case as one session; every
/// other character must match exactly. It must not be empty (an empty prefix would list
/// every session of the machine and invite stopping them), must not contain
/// NUL and must not be longer than [`MAX_SESSION_NAME_UNITS`]; otherwise
/// [`SessionError::InvalidName`].
///
/// Errors: [`SessionError::ElevationRequired`] when ETW refuses the query,
/// [`SessionError::Os`] for any other failure of `QueryAllTracesW`. A caller
/// without the rights was observed to get an empty listing, not an error
/// (module limits).
pub fn sessions_with_prefix(prefix: &str) -> Result<SessionListing, SessionError> {
    validate_prefix(prefix)?;
    let mut blocks: Vec<Box<Properties>> = (0..MAX_LISTED_SESSIONS).map(|_| Properties::empty()).collect();
    let mut pointers: Vec<*mut EVENT_TRACE_PROPERTIES> = blocks.iter_mut().map(|block| block.as_mut_ptr()).collect();
    let mut count = 0u32;
    // SAFETY: every pointer refers to a distinct boxed `Properties` block
    // whose header states its full size and the offsets of its two name
    // buffers (1024 units each), so ETW writes only inside the block; the
    // blocks outlive the call and nothing else touches them during it;
    // `count` is a valid out-pointer. The array length is passed by the binding.
    let status = unsafe { QueryAllTracesW(&mut pointers, &mut count) };
    drop(pointers);
    listing_from(status.0, count, &blocks, prefix)
}

/// Stops a session found by [`sessions_with_prefix`], but only the very
/// instance that was listed.
///
/// Returns `Ok(true)` when it was stopped, and `Ok(false)` when it is no
/// longer running or the name now belongs to another instance (stopped and
/// started again by somebody): that instance is left alone. Errors:
/// [`SessionError::ElevationRequired`] (nothing was stopped; may be
/// repeated), [`SessionError::Os`].
///
/// Steps: a QUERY addressed by the handle ETW reported with the listing (by
/// name when it reported none), the identity check against
/// [`ListedSession::instance`], then STOP addressed the same way. The check
/// and the stop are two calls; see the module limits.
pub fn stop_listed_session(session: &ListedSession) -> Result<bool, SessionError> {
    if session.handle != 0 {
        let handle = session.handle;
        stop_instance(session, |control| control_by_handle(handle, control))
    } else {
        let wide = encode_name(&session.name)?;
        stop_instance(session, |control| control_by_name(&wide, control))
    }
}

/// The decision of [`stop_listed_session`], with the control call
/// (addressed by handle or by name) abstracted.
fn stop_instance(
    session: &ListedSession,
    mut control: impl FnMut(EVENT_TRACE_CONTROL) -> Answer,
) -> Result<bool, SessionError> {
    let operation = "ControlTraceW(QUERY)";
    match check_instance(operation, &session.name, session.instance, control(EVENT_TRACE_CONTROL_QUERY)) {
        Ok(_) => {}
        // Gone, or another instance runs under the name now: nothing of ours to stop.
        Err(SessionError::SessionGone { .. }) => return Ok(false),
        Err(error) => return Err(error),
    }
    match control(EVENT_TRACE_CONTROL_STOP) {
        Ok(_) => Ok(true),
        Err(code) => match map_status("ControlTraceW(STOP)", code, &session.name) {
            // Stopped by somebody else between the two calls.
            SessionError::SessionGone { .. } => Ok(false),
            error => Err(error),
        },
    }
}

/// Whether `name` starts with `prefix`, ignoring the case of ASCII letters
/// (module documentation, *Listing and stopping by prefix*, step 3). Every
/// other character must match exactly.
fn has_prefix(name: &str, prefix: &str) -> bool {
    name.as_bytes().get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Checks a prefix for [`sessions_with_prefix`].
fn validate_prefix(prefix: &str) -> Result<(), SessionError> {
    if prefix.is_empty() {
        return Err(SessionError::InvalidName { reason: "the prefix is empty" });
    }
    if prefix.contains('\0') {
        return Err(SessionError::InvalidName { reason: "the prefix contains a NUL character" });
    }
    if prefix.encode_utf16().count() > MAX_SESSION_NAME_UNITS {
        return Err(SessionError::InvalidName { reason: "the prefix is longer than 200 UTF-16 units" });
    }
    Ok(())
}

/// Turns the answer of `QueryAllTracesW` (its status, the count it reported
/// and the blocks it filled) into a listing.
fn listing_from(
    status: u32,
    count: u32,
    blocks: &[Box<Properties>],
    prefix: &str,
) -> Result<SessionListing, SessionError> {
    let more = if status == ERROR_SUCCESS.0 {
        false
    } else if status == ERROR_MORE_DATA.0 {
        true
    } else if status == ERROR_ACCESS_DENIED.0 {
        return Err(SessionError::ElevationRequired { operation: "QueryAllTracesW" });
    } else {
        return Err(SessionError::Os { operation: "QueryAllTracesW", code: status });
    };
    let reported = usize::try_from(count).unwrap_or(usize::MAX);
    let listed = reported.min(blocks.len());
    let sessions = blocks
        .iter()
        .take(listed)
        .filter_map(|block| {
            let name = block.logger_name();
            has_prefix(&name, prefix).then(|| ListedSession {
                name,
                instance: block.instance(),
                stats: block.stats(),
                handle: block.handle(),
            })
        })
        .collect();
    Ok(SessionListing { sessions, listed, truncated: more || reported > blocks.len() })
}

/// `ControlTraceW` QUERY by name, reduced to its Win32 status.
/// `name` must be NUL-terminated.
pub(crate) fn query_by_name(name: &[u16]) -> Result<(), u32> {
    control_by_name(name, EVENT_TRACE_CONTROL_QUERY).map(|_| ())
}

/// `StartTraceW`. `name` must be NUL-terminated. Returns the session handle or the Win32 status.
fn start_trace(name: &[u16], config: &SessionConfig, instance: Guid) -> Result<u64, u32> {
    debug_assert_eq!(name.last(), Some(&0));
    let mut props = Properties::for_start(config, instance);
    let mut handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: `handle` is a valid out-pointer; `name` is a NUL-terminated
    // UTF-16 string that outlives the call (checked by `encode_name`);
    // `props` is a writable block whose `Wnode.BufferSize` states its real
    // size and whose name offsets point inside it with room for 1024 units each.
    let status = unsafe { StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props.as_mut_ptr()) };
    if status == ERROR_SUCCESS { Ok(handle.Value) } else { Err(status.0) }
}

/// `ControlTraceW` addressed by session handle.
fn control_by_handle(handle: u64, control: EVENT_TRACE_CONTROL) -> Answer {
    let mut props = Properties::empty();
    // SAFETY: a null instance name is allowed when a handle is given; `props`
    // is a writable, correctly sized block (see `start_trace`). An invalid or
    // stale handle value is reported by the API as an error status.
    let status =
        unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: handle }, PCWSTR::null(), props.as_mut_ptr(), control) };
    if status == ERROR_SUCCESS { Ok((props.stats(), props.instance())) } else { Err(status.0) }
}

/// `ControlTraceW` addressed by session name. `name` must be NUL-terminated.
fn control_by_name(name: &[u16], control: EVENT_TRACE_CONTROL) -> Answer {
    debug_assert_eq!(name.last(), Some(&0));
    let mut props = Properties::empty();
    // SAFETY: a zero handle with a valid NUL-terminated name addresses the
    // session by name; `props` is a writable, correctly sized block.
    let status =
        unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, PCWSTR(name.as_ptr()), props.as_mut_ptr(), control) };
    if status == ERROR_SUCCESS { Ok((props.stats(), props.instance())) } else { Err(status.0) }
}

/// `EnableTraceEx2` with the given control code, optionally with an event-id
/// filter built by [`build_event_id_filter`]. Returns the Win32 status.
fn enable_trace(
    handle: u64,
    provider: Guid,
    control: ENABLECALLBACK_ENABLED_STATE,
    level: u8,
    match_any_keyword: u64,
    filter: Option<&[u16]>,
) -> u32 {
    let provider: windows::core::GUID = provider.into();
    let mut descriptor = EVENT_FILTER_DESCRIPTOR::default();
    let mut parameters = ENABLE_TRACE_PARAMETERS {
        Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
        EnableProperty: 0,
        ControlFlags: 0,
        SourceId: windows::core::GUID::zeroed(),
        EnableFilterDesc: std::ptr::null_mut(),
        FilterDescCount: 0,
    };
    if let Some(words) = filter {
        descriptor.Ptr = words.as_ptr() as u64;
        descriptor.Size = size_of_val(words) as u32;
        descriptor.Type = EVENT_FILTER_TYPE_EVENT_ID;
        parameters.EnableFilterDesc = &mut descriptor;
        parameters.FilterDescCount = 1;
    }
    // SAFETY: `provider` and `parameters` are valid for the call; when a
    // filter is present, `descriptor` points to `words`, a live slice laid
    // out as EVENT_FILTER_EVENT_ID (u16-aligned, `Size` = its byte length),
    // and both outlive the call. ETW copies the filter before returning.
    let status = unsafe {
        EnableTraceEx2(
            CONTROLTRACE_HANDLE { Value: handle },
            &provider,
            control.0,
            level,
            match_any_keyword,
            0,
            0,
            Some(&parameters),
        )
    };
    status.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use windows::Win32::System::Diagnostics::Etw::{EVENT_FILTER_EVENT_ID, MAX_EVENT_FILTER_EVENT_ID_COUNT};

    #[test]
    fn default_config_matches_the_documented_values() {
        let c = SessionConfig::default();
        assert_eq!((c.buffer_size_kib, c.min_buffers, c.max_buffers, c.flush_timer_secs), (64, 16, 64, 1));
        assert_eq!(c.on_existing, OnExisting::Replace);
        assert_eq!(c.validate(), Ok(()));
    }

    #[test]
    fn config_ranges_are_enforced_at_the_boundaries() {
        let base = SessionConfig::default();
        let check = |c: SessionConfig| c.validate().map_err(|e| e.to_string());
        assert!(check(SessionConfig { buffer_size_kib: 4, ..base }).is_ok());
        assert!(check(SessionConfig { buffer_size_kib: 1024, ..base }).is_ok());
        assert!(check(SessionConfig { buffer_size_kib: 3, ..base }).is_err());
        assert!(check(SessionConfig { buffer_size_kib: 1025, ..base }).is_err());
        assert!(check(SessionConfig { min_buffers: 2, ..base }).is_ok());
        assert!(check(SessionConfig { min_buffers: 1, ..base }).is_err());
        assert!(check(SessionConfig { min_buffers: 64, max_buffers: 64, ..base }).is_ok());
        assert!(check(SessionConfig { min_buffers: 65, max_buffers: 64, ..base }).is_err());
        assert!(check(SessionConfig { max_buffers: 1024, ..base }).is_ok());
        assert!(check(SessionConfig { max_buffers: 1025, ..base }).is_err());
        assert!(check(SessionConfig { flush_timer_secs: 60, ..base }).is_ok());
        assert!(check(SessionConfig { flush_timer_secs: 0, ..base }).is_err());
        assert!(check(SessionConfig { flush_timer_secs: 61, ..base }).is_err());
        assert_eq!(
            SessionConfig { flush_timer_secs: 0, ..base }.validate(),
            Err(SessionError::InvalidConfig { reason: "flush_timer_secs must be 1..=60" })
        );
    }

    #[test]
    fn names_are_validated_and_terminated() {
        assert_eq!(encode_name("RADAR13-x").unwrap(), "RADAR13-x\0".encode_utf16().collect::<Vec<_>>());
        assert_eq!(encode_name(""), Err(SessionError::InvalidName { reason: "the name is empty" }));
        assert_eq!(encode_name("a\0b"), Err(SessionError::InvalidName { reason: "the name contains a NUL character" }));
        let longest = "n".repeat(MAX_SESSION_NAME_UNITS);
        assert_eq!(encode_name(&longest).unwrap().len(), MAX_SESSION_NAME_UNITS + 1);
        let too_long = "n".repeat(MAX_SESSION_NAME_UNITS + 1);
        assert!(matches!(encode_name(&too_long), Err(SessionError::InvalidName { .. })));
        // The limit is in UTF-16 units: an astral character counts twice.
        let astral = "\u{1F600}".repeat(MAX_SESSION_NAME_UNITS / 2);
        assert!(encode_name(&astral).is_ok());
        let astral_too_long = "\u{1F600}".repeat(MAX_SESSION_NAME_UNITS / 2 + 1);
        assert!(encode_name(&astral_too_long).is_err());
    }

    #[test]
    fn invalid_arguments_fail_before_any_system_call() {
        // These return before StartTraceW, so they behave the same with or without elevation.
        assert!(matches!(TraceSession::start("", &SessionConfig::default()), Err(SessionError::InvalidName { .. })));
        let bad = SessionConfig { min_buffers: 0, ..SessionConfig::default() };
        assert!(matches!(TraceSession::start("RADAR13-dev-etw-unit", &bad), Err(SessionError::InvalidConfig { .. })));
        assert!(matches!(stop_session_by_name(""), Err(SessionError::InvalidName { .. })));
        assert!(matches!(session_exists("a\0b"), Err(SessionError::InvalidName { .. })));
    }

    #[test]
    fn start_properties_describe_a_realtime_session() {
        let config = SessionConfig {
            buffer_size_kib: 32,
            min_buffers: 4,
            max_buffers: 8,
            flush_timer_secs: 2,
            ..Default::default()
        };
        let instance = Guid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let props = Properties::for_start(&config, instance);
        assert_eq!(props.instance(), instance, "the instance id travels as the session GUID");
        assert_eq!(Properties::empty().instance(), Guid::ZERO);
        assert_eq!(props.base.Wnode.BufferSize as usize, size_of::<Properties>());
        assert_eq!(
            props.base.Wnode.BufferSize as usize,
            size_of::<EVENT_TRACE_PROPERTIES>() + 2 * 2 * NAME_CAPACITY_UNITS
        );
        assert_eq!(props.base.Wnode.Flags, WNODE_FLAG_TRACED_GUID);
        assert_eq!(props.base.Wnode.ClientContext, 1);
        assert_eq!(props.base.LogFileMode, EVENT_TRACE_REAL_TIME_MODE);
        assert_eq!((props.base.BufferSize, props.base.MinimumBuffers, props.base.MaximumBuffers), (32, 4, 8));
        assert_eq!(props.base.FlushTimer, 2);
        assert_eq!(props.base.LoggerNameOffset as usize, size_of::<EVENT_TRACE_PROPERTIES>());
        assert_eq!(
            props.base.LogFileNameOffset as usize,
            size_of::<EVENT_TRACE_PROPERTIES>() + 2 * NAME_CAPACITY_UNITS
        );
        assert_eq!(offset_of!(Properties, base), 0);
    }

    #[test]
    fn stats_are_copied_from_the_properties_block() {
        let mut props = Properties::empty();
        props.base.EventsLost = 1;
        props.base.RealTimeBuffersLost = 2;
        props.base.LogBuffersLost = 3;
        props.base.BuffersWritten = 4;
        let stats = props.stats();
        assert_eq!(
            stats,
            SessionStats { events_lost: 1, real_time_buffers_lost: 2, log_buffers_lost: 3, buffers_written: 4 }
        );
        assert!(stats.any_loss());
        assert!(!SessionStats { buffers_written: 9, ..Default::default() }.any_loss());
    }

    #[test]
    fn event_id_filter_layout() {
        let words = build_event_id_filter(&[1001, 463]).unwrap();
        assert_eq!(words, [1, 2, 1001, 463]);
        // Same bytes as the C structure: BOOLEAN FilterIn, UCHAR Reserved, USHORT Count, USHORT Events[].
        assert_eq!(offset_of!(EVENT_FILTER_EVENT_ID, FilterIn), 0);
        assert_eq!(offset_of!(EVENT_FILTER_EVENT_ID, Count), 2);
        assert_eq!(offset_of!(EVENT_FILTER_EVENT_ID, Events), 4);
        assert_eq!(size_of_val(words.as_slice()), 4 + 2 * 2);
        assert_eq!(MAX_EVENT_FILTER_EVENT_ID_COUNT as usize, MAX_FILTER_EVENT_IDS);
    }

    #[test]
    fn event_id_filter_bounds() {
        assert_eq!(build_event_id_filter(&[]), Err(SessionError::InvalidEventIds { reason: "the list is empty" }));
        let max: Vec<u16> = (0..MAX_FILTER_EVENT_IDS as u16).collect();
        assert_eq!(build_event_id_filter(&max).unwrap().len(), 2 + MAX_FILTER_EVENT_IDS);
        let over: Vec<u16> = (0..=MAX_FILTER_EVENT_IDS as u16).collect();
        assert_eq!(
            build_event_id_filter(&over),
            Err(SessionError::InvalidEventIds { reason: "more than 64 event ids" })
        );
    }

    #[test]
    fn enable_without_filter_is_one_call() {
        let mut calls = Vec::new();
        let outcome = enable_with_fallback(None, |f| {
            calls.push(f.is_some());
            0
        });
        assert_eq!(outcome, Ok(FilterOutcome::NotRequested));
        assert_eq!(calls, [false]);
        assert_eq!(enable_with_fallback(None, |_| 87), Err(87));
    }

    #[test]
    fn accepted_filter_is_one_call() {
        let mut calls = Vec::new();
        let outcome = enable_with_fallback(Some(&[1, 1, 463]), |f| {
            calls.push(f.map(<[u16]>::to_vec));
            0
        });
        assert_eq!(outcome, Ok(FilterOutcome::Applied));
        assert_eq!(calls, [Some(vec![1, 1, 463])]);
    }

    #[test]
    fn refused_filter_falls_back_to_unfiltered() {
        let mut calls = Vec::new();
        let outcome = enable_with_fallback(Some(&[1, 1, 463]), |f| {
            calls.push(f.is_some());
            if f.is_some() { 87 } else { 0 }
        });
        assert_eq!(outcome, Ok(FilterOutcome::Refused { code: 87 }));
        assert_eq!(calls, [true, false]);
    }

    #[test]
    fn refused_filter_and_failed_fallback_reports_the_second_error() {
        let outcome = enable_with_fallback(Some(&[1, 1, 463]), |f| if f.is_some() { 87 } else { 1450 });
        assert_eq!(outcome, Err(1450));
    }

    #[test]
    fn privilege_and_gone_errors_do_not_trigger_the_fallback() {
        for code in [ERROR_ACCESS_DENIED.0, ERROR_WMI_INSTANCE_NOT_FOUND.0, ERROR_INVALID_HANDLE.0] {
            let mut calls = 0;
            let outcome = enable_with_fallback(Some(&[1, 1, 463]), |_| {
                calls += 1;
                code
            });
            assert_eq!(outcome, Err(code));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn status_mapping() {
        assert_eq!(map_status("StartTraceW", 5, "s"), SessionError::ElevationRequired { operation: "StartTraceW" });
        assert_eq!(map_status("ControlTraceW(QUERY)", 4201, "s"), SessionError::SessionGone { name: "s".into() });
        assert_eq!(map_status("ControlTraceW(QUERY)", 6, "s"), SessionError::SessionGone { name: "s".into() });
        assert_eq!(map_status("StartTraceW", 1450, "s"), SessionError::Os { operation: "StartTraceW", code: 1450 });
    }

    #[test]
    fn error_text_and_reason_codes() {
        let denied = SessionError::ElevationRequired { operation: "StartTraceW" };
        assert_eq!(
            denied.to_string(),
            "StartTraceW was denied: controlling ETW sessions requires elevation (run as administrator)"
        );
        assert_eq!(denied.reason_code(), reason::ETW_ACCESS_DENIED);
        assert_eq!(SessionError::SessionGone { name: "x".into() }.reason_code(), reason::ETW_SESSION_STOPPED);
        assert_eq!(
            SessionError::AlreadyExists { name: "x".into() }.to_string(),
            "an ETW session named x already exists"
        );
        assert_eq!(
            SessionError::Os { operation: "EnableTraceEx2", code: 87 }.to_string(),
            "EnableTraceEx2 failed with Win32 error 87"
        );
        let warning = SessionWarning::EventIdFilterRefused { provider: Guid::from_u128(1), code: 87 };
        assert!(warning.to_string().contains("refused the event-id filter (Win32 error 87)"));
    }

    #[test]
    fn identity_check_accepts_only_the_own_instance() {
        let own = Guid::from_u128(0xAAAA);
        let other = Guid::from_u128(0xBBBB);
        let stats = SessionStats { buffers_written: 3, ..Default::default() };
        let gone = SessionError::SessionGone { name: "s".into() };
        // The session that answered is ours.
        assert_eq!(check_instance("ControlTraceW(QUERY)", "s", own, Ok((stats, own))), Ok(stats));
        // Same handle value, another session behind it: ours was replaced.
        assert_eq!(check_instance("ControlTraceW(QUERY)", "s", own, Ok((stats, other))), Err(gone.clone()));
        // A block ETW did not fill in is not ours either.
        assert_eq!(check_instance("ControlTraceW(QUERY)", "s", own, Ok((stats, Guid::ZERO))), Err(gone.clone()));
        // Failures keep their usual mapping.
        assert_eq!(check_instance("ControlTraceW(QUERY)", "s", own, Err(4201)), Err(gone));
        assert_eq!(
            check_instance("ControlTraceW(QUERY)", "s", own, Err(5)),
            Err(SessionError::ElevationRequired { operation: "ControlTraceW(QUERY)" })
        );
        assert_eq!(
            check_instance("ControlTraceW(QUERY)", "s", own, Err(1450)),
            Err(SessionError::Os { operation: "ControlTraceW(QUERY)", code: 1450 })
        );
    }

    #[test]
    fn only_a_stopped_or_vanished_session_counts_as_stopped() {
        assert!(stop_is_final(&Ok::<_, SessionError>(SessionStats::default())));
        assert!(stop_is_final::<SessionStats>(&Err(SessionError::SessionGone { name: "s".into() })));
        // The session is still running after these: a retry must stay possible.
        assert!(!stop_is_final::<SessionStats>(&Err(SessionError::ElevationRequired {
            operation: "ControlTraceW(QUERY)"
        })));
        assert!(!stop_is_final::<SessionStats>(&Err(SessionError::Os {
            operation: "ControlTraceW(STOP)",
            code: 1450
        })));
    }

    #[test]
    fn instance_ids_are_distinct_and_non_zero() {
        let a = new_instance_id().unwrap();
        let b = new_instance_id().unwrap();
        assert_ne!(a, Guid::ZERO);
        assert_ne!(a, b);
    }

    fn detached(name: &str) -> TraceSession {
        // A session object that is marked stopped, so that dropping it makes no system call.
        TraceSession {
            name: name.into(),
            handle: 0,
            instance: Guid::from_u128(7),
            stopped: true,
            replaced_existing: false,
            warnings: Vec::new(),
            warnings_dropped: 0,
        }
    }

    #[test]
    fn stopped_session_refuses_every_operation_without_a_system_call() {
        let mut session = detached("RADAR13-dev-etw-unit");
        assert_eq!(session.stats(), Err(SessionError::Stopped));
        assert_eq!(session.flush(), Err(SessionError::Stopped));
        assert_eq!(session.stop(), Err(SessionError::Stopped));
        assert_eq!(session.enable_provider(Guid::from_u128(1), 4, 0, None), Err(SessionError::Stopped));
        assert_eq!(session.capture_state(Guid::from_u128(1), 4, 0), Err(SessionError::Stopped));
        assert_eq!(session.name(), "RADAR13-dev-etw-unit");
        assert_eq!(session.instance_id(), Guid::from_u128(7));
        assert!(!session.replaced_existing());
    }

    #[test]
    fn warning_list_is_bounded() {
        let mut session = detached("RADAR13-dev-etw-unit");
        for code in 0..(MAX_SESSION_WARNINGS as u32 + 5) {
            session.warn(SessionWarning::EventIdFilterRefused { provider: Guid::ZERO, code });
        }
        assert_eq!(session.warnings().len(), MAX_SESSION_WARNINGS);
        assert_eq!(session.warnings_dropped(), 5);
        // The first warnings are the ones kept.
        assert_eq!(session.warnings()[0], SessionWarning::EventIdFilterRefused { provider: Guid::ZERO, code: 0 });
    }

    /// A block as `QueryAllTracesW` fills it for one session.
    fn listed_block(name: &str, instance: Guid, handle: u64) -> Box<Properties> {
        let mut block = Properties::empty();
        for (slot, unit) in block.logger_name.iter_mut().zip(name.encode_utf16()) {
            *slot = unit;
        }
        block.base.Wnode.Guid = instance.into();
        block.base.Wnode.Anonymous1.HistoricalContext = handle;
        block.base.EventsLost = 3;
        block
    }

    #[test]
    fn prefixes_are_validated() {
        assert_eq!(validate_prefix("RADAR13-"), Ok(()));
        assert_eq!(validate_prefix(""), Err(SessionError::InvalidName { reason: "the prefix is empty" }));
        assert_eq!(
            validate_prefix("RADAR13-\0"),
            Err(SessionError::InvalidName { reason: "the prefix contains a NUL character" })
        );
        assert_eq!(validate_prefix(&"p".repeat(MAX_SESSION_NAME_UNITS)), Ok(()));
        assert!(matches!(
            validate_prefix(&"p".repeat(MAX_SESSION_NAME_UNITS + 1)),
            Err(SessionError::InvalidName { .. })
        ));
        // Refused before any system call, with or without elevation.
        assert_eq!(sessions_with_prefix(""), Err(SessionError::InvalidName { reason: "the prefix is empty" }));
    }

    #[test]
    fn a_listing_keeps_the_sessions_with_the_prefix_in_etw_order() {
        let blocks = [
            listed_block("RADAR13-clipboard-40", Guid::from_u128(1), 11),
            listed_block("EventLog-System", Guid::from_u128(2), 12),
            listed_block("radar13-lower-41", Guid::from_u128(3), 13),
            listed_block("RADAR13-process-42", Guid::from_u128(4), 14),
            listed_block("RADAR13-not-reported", Guid::from_u128(5), 15),
        ];
        // ETW said it filled four blocks: the fifth is not examined.
        let listing = listing_from(ERROR_SUCCESS.0, 4, &blocks, "RADAR13-").unwrap();
        assert_eq!((listing.listed, listing.truncated), (4, false));
        let names: Vec<&str> = listing.sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["RADAR13-clipboard-40", "radar13-lower-41", "RADAR13-process-42"],
            "ASCII case is ignored, as ETW ignores it; names are kept as reported"
        );
        let first = &listing.sessions[0];
        assert_eq!((first.instance, first.handle, first.stats.events_lost), (Guid::from_u128(1), 11, 3));
        // A whole name is a prefix of itself.
        let exact = listing_from(ERROR_SUCCESS.0, 4, &blocks, "RADAR13-process-42").unwrap();
        assert_eq!(exact.sessions.len(), 1);
        assert!(listing_from(ERROR_SUCCESS.0, 4, &blocks, "RADAR13-process-420").unwrap().sessions.is_empty());
        // Nothing listed at all.
        assert_eq!(listing_from(ERROR_SUCCESS.0, 0, &blocks, "RADAR13-").unwrap(), SessionListing::default());
    }

    #[test]
    fn the_prefix_ignores_ascii_case_only() {
        assert!(has_prefix("RADAR13-clipboard-1", "RADAR13-"));
        assert!(has_prefix("radar13-clipboard-1", "RADAR13-"));
        assert!(has_prefix("Radar13-x", "rAdAr13-"));
        assert!(has_prefix("RADAR13-", "RADAR13-"));
        assert!(!has_prefix("RADAR13", "RADAR13-"), "shorter than the prefix");
        assert!(!has_prefix("RADAR14-x", "RADAR13-"));
        assert!(!has_prefix("XRADAR13-x", "RADAR13-"));
        // Non-ASCII letters must match exactly; a cut inside a character never matches.
        assert!(has_prefix("Ärger-1", "Ärger-"));
        assert!(!has_prefix("ärger-1", "Ärger-"));
        assert!(!has_prefix("Ä", "\u{00C4}x"));
        assert!(!has_prefix("\u{00C4}", "\u{00C5}"));
    }

    #[test]
    fn a_listing_at_the_cap_is_marked_truncated() {
        let blocks: Vec<Box<Properties>> = (0..MAX_LISTED_SESSIONS)
            .map(|index| listed_block(&format!("RADAR13-s-{index}"), Guid::from_u128(index as u128 + 1), 1))
            .collect();
        // Windows had more sessions than blocks.
        let listing = listing_from(ERROR_MORE_DATA.0, MAX_LISTED_SESSIONS as u32, &blocks, "RADAR13-").unwrap();
        assert_eq!(
            (listing.listed, listing.sessions.len(), listing.truncated),
            (MAX_LISTED_SESSIONS, MAX_LISTED_SESSIONS, true)
        );
        // A count above the number of blocks is clamped and counts as truncated too.
        let listing = listing_from(ERROR_SUCCESS.0, u32::MAX, &blocks, "RADAR13-").unwrap();
        assert_eq!((listing.listed, listing.truncated), (MAX_LISTED_SESSIONS, true));
        // Exactly full without ERROR_MORE_DATA: complete.
        let listing = listing_from(ERROR_SUCCESS.0, MAX_LISTED_SESSIONS as u32, &blocks, "RADAR13-").unwrap();
        assert!(!listing.truncated);
    }

    #[test]
    fn a_failed_listing_is_a_typed_error() {
        let blocks = [listed_block("RADAR13-x", Guid::from_u128(1), 1)];
        assert_eq!(
            listing_from(ERROR_ACCESS_DENIED.0, 0, &blocks, "RADAR13-"),
            Err(SessionError::ElevationRequired { operation: "QueryAllTracesW" })
        );
        assert_eq!(
            listing_from(87, 1, &blocks, "RADAR13-"),
            Err(SessionError::Os { operation: "QueryAllTracesW", code: 87 })
        );
        // 4201 is not "session gone" here: the listing names no session.
        assert_eq!(
            listing_from(ERROR_WMI_INSTANCE_NOT_FOUND.0, 1, &blocks, "RADAR13-"),
            Err(SessionError::Os { operation: "QueryAllTracesW", code: ERROR_WMI_INSTANCE_NOT_FOUND.0 })
        );
    }

    #[test]
    fn names_are_read_up_to_the_first_nul_and_lossily() {
        let mut block = listed_block("RADAR13-a", Guid::ZERO, 0);
        assert_eq!(block.logger_name(), "RADAR13-a");
        assert_eq!(block.handle(), 0);
        block.logger_name[3] = 0xD800; // an unpaired surrogate in place of the 'A'
        assert_eq!(block.logger_name(), "RAD\u{FFFD}R13-a");
        // A name that fills the whole buffer without a terminator is read to its end.
        block.logger_name = [u16::from(b'n'); NAME_CAPACITY_UNITS];
        assert_eq!(block.logger_name().len(), NAME_CAPACITY_UNITS);
    }

    fn listed(instance: Guid) -> ListedSession {
        ListedSession { name: "RADAR13-x".into(), instance, stats: SessionStats::default(), handle: 9 }
    }

    /// Runs `stop_instance` against scripted answers; returns the result and the controls asked for.
    fn scripted_stop(session: &ListedSession, answers: &[Answer]) -> (Result<bool, SessionError>, Vec<u32>) {
        let mut asked = Vec::new();
        let mut answers = answers.iter();
        let result = stop_instance(session, |control| {
            asked.push(control.0);
            answers.next().cloned().unwrap_or(Err(1450))
        });
        (result, asked)
    }

    #[test]
    fn stopping_a_listed_session_stops_only_that_instance() {
        let own = Guid::from_u128(0xAAAA);
        let stats = SessionStats::default();
        let (query, stop) = (EVENT_TRACE_CONTROL_QUERY.0, EVENT_TRACE_CONTROL_STOP.0);
        // Still the listed instance: queried, then stopped.
        assert_eq!(scripted_stop(&listed(own), &[Ok((stats, own)), Ok((stats, own))]), (Ok(true), vec![query, stop]));
        // Another instance under the name now: not touched.
        assert_eq!(scripted_stop(&listed(own), &[Ok((stats, Guid::from_u128(0xBBBB)))]), (Ok(false), vec![query]));
        // Gone already.
        assert_eq!(scripted_stop(&listed(own), &[Err(4201)]), (Ok(false), vec![query]));
        assert_eq!(scripted_stop(&listed(own), &[Err(6)]), (Ok(false), vec![query]));
        // Gone between the query and the stop.
        assert_eq!(scripted_stop(&listed(own), &[Ok((stats, own)), Err(4201)]), (Ok(false), vec![query, stop]));
        // No rights: typed, nothing stopped, may be repeated.
        assert_eq!(
            scripted_stop(&listed(own), &[Err(5)]),
            (Err(SessionError::ElevationRequired { operation: "ControlTraceW(QUERY)" }), vec![query])
        );
        assert_eq!(
            scripted_stop(&listed(own), &[Ok((stats, own)), Err(5)]),
            (Err(SessionError::ElevationRequired { operation: "ControlTraceW(STOP)" }), vec![query, stop])
        );
        assert_eq!(
            scripted_stop(&listed(own), &[Ok((stats, own)), Err(1450)]),
            (Err(SessionError::Os { operation: "ControlTraceW(STOP)", code: 1450 }), vec![query, stop])
        );
    }

    #[test]
    fn a_listed_session_without_a_handle_is_addressed_by_name() {
        // A name that cannot be encoded fails before any system call, which shows the name path is taken.
        let session = ListedSession {
            name: String::new(),
            instance: Guid::from_u128(1),
            stats: SessionStats::default(),
            handle: 0,
        };
        assert_eq!(stop_listed_session(&session), Err(SessionError::InvalidName { reason: "the name is empty" }));
    }

    /// Needs an elevated process: starts a session, finds it by prefix,
    /// stops it through the listing, and shows that a listed instance that
    /// was replaced is left alone. Leaves no session behind.
    #[test]
    #[ignore = "needs elevation: starts real ETW sessions"]
    fn live_list_by_prefix_and_stop() {
        let name = format!("RADAR13-test-{}", std::process::id());
        assert_eq!(session_exists(&name), Ok(false));
        let session = TraceSession::start(&name, &SessionConfig::default()).unwrap();

        let listing = sessions_with_prefix("RADAR13-test-").unwrap();
        println!("listed {} sessions, truncated {}", listing.listed, listing.truncated);
        assert!(!listing.truncated);
        let found: Vec<&ListedSession> = listing.sessions.iter().filter(|s| s.name == name).collect();
        assert_eq!(found.len(), 1, "{listing:?}");
        let listed = found[0].clone();
        assert_eq!(listed.instance, session.instance_id(), "the listing reports the instance GUID");
        assert_eq!(listed.handle, session.handle, "the listing reports the session handle");
        assert!(listing.sessions.iter().all(|s| s.name.starts_with("RADAR13-test-")));
        // The whole name is a prefix; one more character matches nothing.
        assert_eq!(sessions_with_prefix(&name).unwrap().sessions.len(), 1);
        assert!(sessions_with_prefix(&format!("{name}x")).unwrap().sessions.is_empty());
        // ETW itself compares names without regard to ASCII case, and so does the listing.
        let lower = name.to_ascii_lowercase();
        assert_eq!(session_exists(&lower), Ok(true), "measured on 26200.9974: the lower-case name finds the session");
        assert_eq!(
            sessions_with_prefix(&lower).unwrap().sessions.first().map(|s| s.name.as_str()),
            Some(name.as_str())
        );

        assert_eq!(stop_listed_session(&listed), Ok(true));
        assert_eq!(session_exists(&name), Ok(false));
        assert_eq!(stop_listed_session(&listed), Ok(false), "a second stop finds nothing");
        // The owner learns that its session is gone; dropping it touches nothing.
        assert_eq!(session.stats(), Err(SessionError::SessionGone { name: name.clone() }));
        drop(session);

        // A listed instance that was replaced in the meantime is left alone.
        let first = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        let listed_first = sessions_with_prefix(&name).unwrap().sessions.remove(0);
        assert_eq!(listed_first.instance, first.instance_id());
        let mut second = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        assert!(second.replaced_existing());
        assert_eq!(stop_listed_session(&listed_first), Ok(false));
        assert_eq!(session_exists(&name), Ok(true), "the replacement must still run");
        second.stop().unwrap();
        drop(first);

        assert!(sessions_with_prefix(&name).unwrap().sessions.is_empty(), "nothing left behind");
        assert_eq!(session_exists(&name), Ok(false));
    }

    /// Needs an elevated process: starts and stops a real session.
    #[test]
    #[ignore = "needs elevation: starts a real ETW session"]
    fn live_start_query_flush_stop() {
        let name = format!("RADAR13-dev-etw-test-session-{}", std::process::id());
        assert_eq!(session_exists(&name), Ok(false));
        let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        assert!(!session.replaced_existing());
        assert_eq!(session_exists(&name), Ok(true));
        assert_ne!(session.instance_id(), Guid::ZERO);
        // ETW reports the GUID given at start back, by handle and by name.
        let wide = encode_name(&name).unwrap();
        let by_handle = control_by_handle(session.handle, EVENT_TRACE_CONTROL_QUERY).unwrap();
        let by_name = control_by_name(&wide, EVENT_TRACE_CONTROL_QUERY).unwrap();
        assert_eq!(by_handle.1, session.instance_id());
        assert_eq!(by_name.1, session.instance_id());
        let stats = session.stats().unwrap();
        assert!(!stats.any_loss());
        session.flush().unwrap();
        let outcome = session
            .enable_provider(crate::win32k::PROVIDER, 4, crate::win32k::KEYWORD_AUDIT_API_CALLS, Some(&[1001]))
            .unwrap();
        assert_eq!(outcome.filter, FilterOutcome::Applied);
        assert!(session.warnings().is_empty());
        session.stop().unwrap();
        assert_eq!(session.stop(), Err(SessionError::Stopped));
        assert_eq!(session_exists(&name), Ok(false));
        assert_eq!(stop_session_by_name(&name), Ok(false));
    }

    /// Needs an elevated process: checks both behaviours for a name that is taken.
    #[test]
    #[ignore = "needs elevation: starts real ETW sessions"]
    fn live_existing_session_is_replaced_or_refused() {
        let name = format!("RADAR13-dev-etw-test-dup-{}", std::process::id());
        let mut first = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        assert!(!first.replaced_existing());

        let refuse = SessionConfig { on_existing: OnExisting::Fail, ..Default::default() };
        assert_eq!(TraceSession::start(&name, &refuse).err(), Some(SessionError::AlreadyExists { name: name.clone() }));
        // The refused start left the first session alone.
        first.stats().unwrap();

        let second = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        assert!(second.replaced_existing());
        assert_ne!(first.instance_id(), second.instance_id());
        // Recorded for the report: on build 26200 the replacement got the very
        // same handle value, which is why the identity check exists.
        println!("handle reused by the replacement: {}", first.handle == second.handle);
        // The first owner is told that its session is gone, for every operation ...
        let gone = SessionError::SessionGone { name: name.clone() };
        assert_eq!(first.stats(), Err(gone.clone()));
        assert_eq!(first.flush(), Err(gone.clone()));
        assert_eq!(
            first.enable_provider(crate::win32k::PROVIDER, 4, crate::win32k::KEYWORD_AUDIT_API_CALLS, None),
            Err(gone.clone())
        );
        assert_eq!(first.stop(), Err(gone));
        // ... and its stop did not stop the replacement.
        assert_eq!(session_exists(&name), Ok(true));
        second.stats().unwrap();

        // The same through Drop: `second` is replaced and dropped without an
        // explicit stop; its destructor must leave the replacement alone.
        let mut third = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        assert!(third.replaced_existing());
        drop(second);
        assert_eq!(session_exists(&name), Ok(true), "dropping a replaced owner must leave the new session alone");
        third.stats().unwrap();
        third.stop().unwrap();
        assert_eq!(stop_session_by_name(&name), Ok(false));
    }

    /// Runs `body` on this thread while it impersonates a copy of the process
    /// token in which Administrators and Performance Log Users (the two groups
    /// the default ETW security descriptor grants session control to) are
    /// deny-only and all privileges are removed.
    fn without_etw_rights<T>(body: impl FnOnce() -> T) -> T {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, PSID,
            RevertToSelf, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
            TOKEN_IMPERSONATE, TOKEN_QUERY, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
            WinBuiltinPerfLoggingUsersSid,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        struct Token(HANDLE);
        impl Drop for Token {
            fn drop(&mut self) {
                // SAFETY: the handle came from a successful token API call and is closed once.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: ends the impersonation started below on this same thread.
                unsafe { RevertToSelf() }.expect("RevertToSelf");
            }
        }
        // u32 storage keeps the SID aligned.
        type SidBuffer = [u32; SECURITY_MAX_SID_SIZE as usize / 4];
        fn well_known(kind: WELL_KNOWN_SID_TYPE) -> SidBuffer {
            let mut buffer: SidBuffer = [0; SECURITY_MAX_SID_SIZE as usize / 4];
            let mut size = SECURITY_MAX_SID_SIZE;
            // SAFETY: `buffer` is writable for `size` bytes, the largest size a SID can have.
            unsafe { CreateWellKnownSid(kind, None, Some(PSID(buffer.as_mut_ptr().cast())), &mut size) }
                .expect("CreateWellKnownSid");
            buffer
        }

        let mut administrators = well_known(WinBuiltinAdministratorsSid);
        let mut performance_log_users = well_known(WinBuiltinPerfLoggingUsersSid);
        let deny_only = [
            SID_AND_ATTRIBUTES { Sid: PSID(administrators.as_mut_ptr().cast()), Attributes: 0 },
            SID_AND_ATTRIBUTES { Sid: PSID(performance_log_users.as_mut_ptr().cast()), Attributes: 0 },
        ];

        let mut process_token = HANDLE::default();
        let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_IMPERSONATE;
        // SAFETY: the pseudo handle of the current process is always valid; `process_token` is a valid out-pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut process_token) }.expect("OpenProcessToken");
        let process_token = Token(process_token);

        let mut restricted = HANDLE::default();
        // SAFETY: `process_token` is an open token with TOKEN_DUPLICATE; the SID
        // pointers in `deny_only` refer to live buffers; `restricted` is a valid out-pointer.
        unsafe {
            CreateRestrictedToken(process_token.0, DISABLE_MAX_PRIVILEGE, Some(&deny_only), None, None, &mut restricted)
        }
        .expect("CreateRestrictedToken");
        let restricted = Token(restricted);

        // SAFETY: `restricted` is an open token derived from this process's own token.
        unsafe { ImpersonateLoggedOnUser(restricted.0) }.expect("ImpersonateLoggedOnUser");
        let _revert = Revert;
        body()
    }

    /// Needs an elevated process (to have rights that can be taken away, and
    /// to start the session the restricted calls are aimed at). No setting of
    /// the machine is touched: the restriction is a thread token that is
    /// reverted before the test ends.
    #[test]
    #[ignore = "needs elevation: starts a real ETW session and impersonates a restricted token"]
    fn live_missing_rights_are_the_typed_elevation_error() {
        let name = format!("RADAR13-dev-etw-test-denied-{}", std::process::id());

        let denied = without_etw_rights(|| TraceSession::start(&name, &SessionConfig::default()));
        assert_eq!(denied.err(), Some(SessionError::ElevationRequired { operation: "StartTraceW" }));
        assert_eq!(session_exists(&name), Ok(false), "the refused start must not have created a session");

        // Against a session that exists: control and consumption are refused the same way.
        let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        let listed = sessions_with_prefix(&name).unwrap().sessions.remove(0);
        let (exists, stopped, stats, enabled, own_stop, consumer, listing, listed_stop) = without_etw_rights(|| {
            (
                session_exists(&name),
                stop_session_by_name(&name),
                session.stats(),
                session.enable_provider(crate::win32k::PROVIDER, 4, crate::win32k::KEYWORD_AUDIT_API_CALLS, None),
                session.stop(),
                crate::consumer::Consumer::spawn(&name, |_| {}).err(),
                sessions_with_prefix(&name),
                stop_listed_session(&listed),
            )
        });
        println!(
            "restricted: exists={exists:?} stop={stopped:?} stats={stats:?} enable={enabled:?} consumer={consumer:?} \
             listing={listing:?} listed_stop={listed_stop:?}"
        );
        // Measured on 26200.9974: the listing does not fail; it answers with
        // no session at all, not even the one that exists under this name.
        assert_eq!(listing, Ok(SessionListing { sessions: Vec::new(), listed: 0, truncated: false }));
        assert_eq!(listed_stop, Err(SessionError::ElevationRequired { operation: "ControlTraceW(QUERY)" }));
        let denied_query = SessionError::ElevationRequired { operation: "ControlTraceW(QUERY)" };
        assert_eq!(exists, Err(denied_query.clone()));
        assert_eq!(stopped, Err(SessionError::ElevationRequired { operation: "ControlTraceW(STOP)" }));
        assert_eq!(stats, Err(denied_query.clone()));
        assert_eq!(enabled.err(), Some(denied_query.clone()));
        assert_eq!(own_stop, Err(denied_query));
        assert_eq!(consumer, Some(crate::consumer::ConsumerError::ElevationRequired));

        // Back with full rights the session is untouched, and the stop that
        // was refused can be repeated.
        session.stats().unwrap();
        session.stop().unwrap();
        assert_eq!(session.stop(), Err(SessionError::Stopped));
        assert_eq!(session_exists(&name), Ok(false));
    }
}
