use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{Capability, ProcessKey, SourceState, Timestamp};

/// A sensor: one independently monitored origin of facts.
///
/// The two Win32k entries share one ETW provider but are enabled by different
/// keywords, were verified separately and can fail separately, so their
/// health is tracked separately. The same holds for the two WFP entries: they
/// share one net-event subscription, but what [`SourceId::WfpInbound`]
/// reports also depends on a system-wide engine option.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceId {
    /// Microsoft-Windows-Win32k, ReadClipboard / WriteClipboard keywords.
    Win32kClipboard,
    /// Microsoft-Windows-Win32k, AuditApiCalls keyword (hooks, Raw Input, key polling).
    Win32kKeyboard,
    /// Microsoft-Windows-Kernel-Process.
    KernelProcess,
    /// Terminal Services session enumeration (polling). No session
    /// notifications are used: a change is seen at the next snapshot.
    Wts,
    /// Windows Filtering Platform: RADAR-13's own filters and the net events
    /// about traffic those filters dropped ([`ObservationKind::NetworkAttempt`]).
    Wfp,
    /// Windows Filtering Platform net events about inbound packets dropped by
    /// filters that are **not** RADAR-13's own: Windows Firewall rules and
    /// the built-in port-scanning prevention filter. Feeds port-scan
    /// detection ([`ObservationKind::PortScan`]) and the per-minute
    /// [`ObservationKind::InboundSummary`]. Since model v4.
    ///
    /// The engine reports drops by the port-scanning prevention filter only
    /// when bit `FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP` (`0x20`) of the
    /// engine option `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` is set. That
    /// option is a setting of the whole computer: RADAR-13 changes it only on
    /// an explicit request of an administrator and journals every change
    /// ([`crate::RecordBody::SystemSettingChanged`]); the service never
    /// changes it by itself. States:
    ///
    /// 1. `working` (reason `ok`): the net-event subscription is live and the
    ///    bit is set;
    /// 2. `partial` with reason `wfp.scan_events_off`
    ///    ([`crate::reason::WFP_SCAN_EVENTS_OFF`]): the bit is not set, so
    ///    drops by the port-scanning prevention filter are not reported and
    ///    only drops by firewall rules arrive. If the lab shows that firewall
    ///    drops do not arrive without the bit either, the state is
    ///    `unavailable` with the same reason instead; the service documents
    ///    which of the two it implements for the measured Windows build;
    /// 3. `unavailable` with the reason of the WFP source (for example
    ///    `wfp.engine_unavailable`): the filtering engine or the net-event
    ///    subscription is down.
    ///
    /// What it does NOT see: accepted inbound connections (the platform
    /// reports drops only), and drops whose packets never reached this
    /// computer (a router or another firewall in between).
    WfpInbound,
    /// The audit journal itself (integrity and writability).
    Journal,
    /// Read-only inspection of operating-system protection settings.
    OsProtection,
    /// Startup registry, service, task and WMI snapshot changes.
    Persistence,
    /// Windows security, Defender and system audit records.
    WindowsSecurity,
    /// Optional existing Sysmon records; never installed implicitly.
    SystemMonitor,
    /// Sampled access grants to credential-bearing processes.
    ProcessAccess,
    /// Directory mutation notifications in user document folders.
    FileActivity,
    /// Bounded asynchronous inspection of newly started script/admin tools.
    ProcessExecution,
}

impl SourceId {
    /// Every source, in declaration order: `ALL[s.index()] == s`.
    pub const ALL: [SourceId; 14] = [
        SourceId::Win32kClipboard,
        SourceId::Win32kKeyboard,
        SourceId::KernelProcess,
        SourceId::Wts,
        SourceId::Wfp,
        SourceId::WfpInbound,
        SourceId::Journal,
        SourceId::OsProtection,
        SourceId::Persistence,
        SourceId::WindowsSecurity,
        SourceId::SystemMonitor,
        SourceId::ProcessAccess,
        SourceId::FileActivity,
        SourceId::ProcessExecution,
    ];

    /// Position of the source in [`SourceId::ALL`], for per-source arrays.
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// What a clipboard write event turned out to be once the service looked at
/// its neighbours. The provider reports every `SetClipboardData` call the
/// same way, with no format, no result and no sequence number; the lab showed
/// several different situations behind it. The exact rules are in the
/// clipboard normaliser of `r13-etw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardWriteClass {
    /// The program put data, or a promise to render data later, on the
    /// clipboard on its own initiative.
    Write,
    /// The clipboard owner supplied data it had promised earlier, because
    /// another program asked for it. Part of the earlier copy, not a new one.
    Render,
    /// The call came right after the same program's own read of somebody
    /// else's data. That is what Windows does when a reader asks for a text
    /// format that has to be converted: the converted copy is stored under
    /// the reader's identity. Presumed not to be a write by that program;
    /// never worded or scored as one. A program that reads and at once
    /// replaces the clipboard looks the same at this moment: see
    /// `SuspectedRewrite`.
    SynthesizedByRead,
    /// A later read showed that the clipboard had changed after a call first
    /// classed as `SynthesizedByRead`, and no visible `Write` by any process
    /// that may share the clipboard with the candidate, its own included,
    /// was seen in between (`r13-etw` clipboard normaliser, rule C step 3).
    /// A hypothesis: clearing the clipboard is invisible to the sensor, so
    /// another program may have changed it. The record carries its
    /// [`RewriteBasis`].
    SuspectedRewrite,
    /// The call was refused by a job object's user-interface restriction.
    Denied,
}

impl ClipboardWriteClass {
    /// Every class, in declaration order.
    pub const ALL: [ClipboardWriteClass; 5] = [
        ClipboardWriteClass::Write,
        ClipboardWriteClass::Render,
        ClipboardWriteClass::SynthesizedByRead,
        ClipboardWriteClass::SuspectedRewrite,
        ClipboardWriteClass::Denied,
    ];
}

/// Why a clipboard write was judged a [`ClipboardWriteClass::SuspectedRewrite`]:
/// the two reads whose sequence numbers differ. It lets the UI explain the
/// hypothesis without the raw calls.
///
/// It proves that the clipboard's sequence number moved from
/// `sequence_before` to `sequence_after` between the candidate's read and
/// the judging read. It does not prove that the candidate made the change:
/// clearing the clipboard is invisible to the sensor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RewriteBasis {
    /// The process whose later read showed the change (the candidate itself
    /// or a process that may share the clipboard with it).
    pub judged_by: ProcessKey,
    /// The sequence number the candidate read just before its call.
    pub sequence_before: u32,
    /// The sequence number seen at the judging read (greater than
    /// `sequence_before`).
    pub sequence_after: u32,
}

/// How a statement was obtained. The UI renders the three differently and the
/// wording rules differ: only `Observed` may be phrased as a plain fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Reported directly by an operating system source.
    Observed,
    /// Computed from observed facts by a deterministic rule (for example a coverage gap).
    Derived,
    /// A suspicion: consistent with the facts but with other explanations.
    Hypothesis,
}

/// State of a Terminal Services session, as reported by WTS, plus `Ended`,
/// which the service infers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Active,
    Connected,
    Disconnected,
    Listening,
    Idle,
    Other,
    /// No longer present in the session enumeration (logged off or reset).
    /// Not a WTS state: the service infers it from two consecutive
    /// snapshots, and journals it.
    Ended,
}

impl SessionState {
    /// Every state, in declaration order.
    pub const ALL: [SessionState; 7] = [
        SessionState::Active,
        SessionState::Connected,
        SessionState::Disconnected,
        SessionState::Listening,
        SessionState::Idle,
        SessionState::Other,
        SessionState::Ended,
    ];
}

/// Direction of a network attempt relative to this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetDirection {
    Outbound,
    Inbound,
}

/// Where a remote address is, as far as its number tells: in a private or
/// link-local range (`lan`) or anywhere else (`internet`). Since model v4.
///
/// The classifier is [`NetScope::of`]. The ranges are fixed by the number
/// alone; no routing table, interface or subnet mask is consulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetScope {
    /// A private or link-local address: IPv4 `10.0.0.0/8`, `172.16.0.0/12`,
    /// `192.168.0.0/16`, `169.254.0.0/16`; IPv6 `fe80::/10` (link-local) and
    /// `fc00::/7` (unique local).
    Lan,
    /// Every other address, including the shared address space of internet
    /// providers `100.64.0.0/10` (carrier-grade NAT), global IPv6 addresses
    /// and addresses that cannot be the source of a real attempt (loopback,
    /// unspecified, multicast, broadcast; the port-scan detector ignores
    /// those before any classification).
    Internet,
}

impl NetScope {
    /// Every scope, in declaration order.
    pub const ALL: [NetScope; 2] = [NetScope::Lan, NetScope::Internet];

    /// The scope of an address.
    ///
    /// 1. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is classified as
    ///    its IPv4 address `a.b.c.d`.
    /// 2. IPv4: `lan` for `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and
    ///    `169.254.0.0/16`; `internet` otherwise.
    /// 3. IPv6: `lan` for `fe80::/10` and `fc00::/7`; `internet` otherwise.
    ///
    /// What the result does NOT say: `lan` is not "on this computer's
    /// network segment" (a private address can be routed from another site,
    /// for example through a VPN), and `internet` is not "far away" (a
    /// provider's carrier-grade NAT range `100.64.0.0/10` is classified
    /// `internet`). A source address can also be forged.
    pub fn of(address: IpAddr) -> NetScope {
        match address.to_canonical() {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                let lan =
                    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || (a == 169 && b == 254);
                if lan { NetScope::Lan } else { NetScope::Internet }
            }
            IpAddr::V6(v6) => {
                let [first, ..] = v6.segments();
                // fe80::/10: the first 10 bits are 1111 1110 10.
                let link_local = first & 0xffc0 == 0xfe80;
                // fc00::/7: the first 7 bits are 1111 110.
                let unique_local = first & 0xfe00 == 0xfc00;
                if link_local || unique_local { NetScope::Lan } else { NetScope::Internet }
            }
        }
    }
}

/// Largest number of local ports a [`ObservationKind::PortScan`] lists: the
/// lowest 32 distinct ports of the detector's memory for the remote. The
/// findings carry the counts; the list only names examples. Since model v4.
pub const MAX_SCAN_PORTS_LISTED: usize = 32;

/// Largest number of protocols a [`ObservationKind::PortScan`] lists: the
/// four lowest distinct IANA protocol numbers of the detector's memory for
/// the remote (in practice TCP 6 and UDP 17). Since model v4.
pub const MAX_SCAN_PROTOCOLS_LISTED: usize = 4;

/// Length of the interval one [`ObservationKind::InboundSummary`] covers:
/// one whole wall-clock minute. Since model v4.
pub const INBOUND_SUMMARY_MS: i64 = 60_000;

/// Largest value of [`ObservationKind::InboundSummary`]`.remotes`: the
/// distinct remote addresses of one minute are counted up to this number,
/// and a minute with more says 65 535. Bounds the memory the count needs.
/// Since model v4.
pub const MAX_SUMMARY_REMOTES: u32 = 65_535;

/// Finding of the sliding-window port-scan detector, as journaled in a
/// [`ObservationKind::PortScan`]. Since model v4.
///
/// It proves that refused attempts from one address reached `ports` distinct
/// (protocol, local port) pairs within `window_ms`. It does not prove intent:
/// see [`ObservationKind::PortScan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortSweepFinding {
    /// Distinct (protocol, local port) pairs contacted within the window.
    pub ports: u32,
    /// Age of the oldest counted attempt when the finding was made, in
    /// milliseconds (at most the detector's window of 60 000 ms).
    pub window_ms: u64,
}

/// Finding of the sequential-hypothesis (Threshold Random Walk) port-scan
/// detector, as journaled in a [`ObservationKind::PortScan`]. Since model v4.
///
/// The likelihood ratio the detector computed is not stored: journal
/// records carry no floating-point numbers, and the counts below determine
/// it. See the `scan` module of `r13-analytics` for the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScannerFinding {
    /// Refused first contacts counted by the walk.
    pub failed: u32,
    /// Accepted first contacts counted by the walk. Zero when the source
    /// reports only refused attempts (as WFP drop events do).
    pub succeeded: u32,
    /// Time from the first counted attempt of the walk to the verdict, in
    /// milliseconds. The walk has no time limit: seconds and weeks are both
    /// possible, and this is what tells them apart.
    pub span_ms: u64,
}

/// `SetWindowsHookEx` hook type constants that matter for keyboard capture.
pub mod hook {
    /// Journal record hook: receives every input message of the session.
    /// Microsoft documents journaling hooks as unsupported from Windows 11
    /// on; an attempt is still reported, and [`sees_keystrokes`] counts it.
    pub const WH_JOURNALRECORD: i32 = 0;
    pub const WH_MSGFILTER: i32 = -1;
    pub const WH_KEYBOARD: i32 = 2;
    pub const WH_GETMESSAGE: i32 = 3;
    pub const WH_CBT: i32 = 5;
    pub const WH_SYSMSGFILTER: i32 = 6;
    pub const WH_DEBUG: i32 = 9;
    pub const WH_KEYBOARD_LL: i32 = 13;
    pub const WH_MOUSE_LL: i32 = 14;

    /// Symbolic name of a hook type, or `None` for an unknown value.
    pub const fn name(hook_type: i32) -> Option<&'static str> {
        Some(match hook_type {
            -1 => "WH_MSGFILTER",
            WH_JOURNALRECORD => "WH_JOURNALRECORD",
            1 => "WH_JOURNALPLAYBACK",
            2 => "WH_KEYBOARD",
            3 => "WH_GETMESSAGE",
            4 => "WH_CALLWNDPROC",
            5 => "WH_CBT",
            6 => "WH_SYSMSGFILTER",
            7 => "WH_MOUSE",
            9 => "WH_DEBUG",
            10 => "WH_SHELL",
            11 => "WH_FOREGROUNDIDLE",
            12 => "WH_CALLWNDPROCRET",
            13 => "WH_KEYBOARD_LL",
            14 => "WH_MOUSE_LL",
            _ => return None,
        })
    }

    /// Whether a hook of this type always sees keystrokes: the two keyboard
    /// hooks, the message hook (it sees posted key messages) and the journal
    /// record hook. Whether one call can see them is [`call_sees_keystrokes`].
    pub const fn sees_keystrokes(hook_type: i32) -> bool {
        matches!(hook_type, WH_KEYBOARD | WH_KEYBOARD_LL | WH_GETMESSAGE | WH_JOURNALRECORD)
    }

    /// Whether a hook of this type is handed keyboard input on its way,
    /// without being a keyboard hook: `WH_CBT` (`HCBT_KEYSKIPPED` passes the
    /// virtual-key code of every key message removed from the queue),
    /// `WH_MSGFILTER` and `WH_SYSMSGFILTER` (the messages of dialog boxes,
    /// menus and message boxes, key messages included) and `WH_DEBUG` (the
    /// parameters of the keyboard hook about to be called).
    pub const fn filters_messages(hook_type: i32) -> bool {
        matches!(hook_type, WH_CBT | WH_MSGFILTER | WH_SYSMSGFILTER | WH_DEBUG)
    }

    /// Whether `module` is a file directly in `C:\Windows\System32` or
    /// `C:\Windows\SysWOW64` (compared without case, `/` read as `\`, an
    /// optional `\\?\` prefix ignored): a module of Windows itself, which
    /// only an administrator can replace. A subdirectory does not count
    /// (some of them are writable by users), and neither does another drive
    /// (a user may create `D:\Windows\System32` on a data drive): on a
    /// computer whose Windows is not on `C:` no module counts as a system
    /// module, which asks more, never less.
    pub fn is_system_module(module: &str) -> bool {
        let path = module.strip_prefix(r"\\?\").unwrap_or(module).replace('/', "\\").to_ascii_lowercase();
        [r"c:\windows\system32\", r"c:\windows\syswow64\"]
            .iter()
            .any(|dir| path.strip_prefix(dir).is_some_and(|file| !file.is_empty() && !file.contains('\\')))
    }

    /// Whether one `SetWindowsHookEx` call can see keystrokes of other
    /// programs: a type that always sees them ([`sees_keystrokes`]), or a
    /// type that is handed keyboard input on its way ([`filters_messages`])
    /// whose hook procedure lives in a module (`pstrLib`) other than a
    /// system module ([`is_system_module`]). Such a module is loaded into
    /// every hooked thread of other programs; without a module the hook can
    /// only reach the caller's own threads (Windows refuses a hook of
    /// another program's threads without one), and a system module carries
    /// the code of Windows itself. Every other call is recorded but is not
    /// a keyboard capability: the service journals it as information only
    /// (risk level `info`, no prompt) and folds its repeats
    /// ([`super::HookRepeats`]).
    pub fn call_sees_keystrokes(hook_type: i32, module: Option<&str>) -> bool {
        sees_keystrokes(hook_type) || (filters_messages(hook_type) && module.is_some_and(|m| !is_system_module(m)))
    }
}

/// The repeats of one hook call that a summary record of
/// [`ObservationKind::WindowsHook`] stands for. Since model v5.
///
/// The service journals the first call that cannot see keystrokes
/// ([`hook::call_sees_keystrokes`] is `false`) by one process instance
/// at once, and folds the calls that repeat it (same instance, hook type,
/// module and result) into one later record that carries this field: the
/// rules are in the `core::hooks` module of `r13-service`. A user-interface
/// automation client (a screen reader, for example) installs such hooks into
/// every thread it watches, hundreds a minute.
///
/// It proves that the sensor reported `calls` more such calls between
/// `first_utc_ms` and `last_utc_ms` (both included). It does not say what
/// the hooks did, nor that the calls stopped after `last_utc_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HookRepeats {
    /// Calls folded into the record, the first call (journaled on its own)
    /// not counted. At least 1.
    pub calls: u32,
    /// Wall clock of the earliest folded call, Unix milliseconds.
    pub first_utc_ms: i64,
    /// Wall clock of the latest folded call, Unix milliseconds.
    pub last_utc_ms: i64,
}

/// `RegisterRawInputDevices` constants.
pub mod raw_input {
    pub const USAGE_PAGE_GENERIC: u16 = 1;
    pub const USAGE_KEYBOARD: u16 = 6;
    pub const USAGE_KEYPAD: u16 = 7;
    pub const RIDEV_REMOVE: u32 = 0x0000_0001;
    /// Mode: excludes the named usage from an earlier page-wide registration.
    pub const RIDEV_EXCLUDE: u32 = 0x0000_0010;
    /// Mode: the registration covers every usage of the page.
    pub const RIDEV_PAGEONLY: u32 = 0x0000_0020;
    /// Mode: a normal registration that also suppresses legacy key messages.
    pub const RIDEV_NOLEGACY: u32 = 0x0000_0030;
    /// The bits of `flags` that hold the mode (one of the three above, or 0).
    pub const RIDEV_MODE_MASK: u32 = 0x0000_00F0;
    pub const RIDEV_INPUTSINK: u32 = 0x0000_0100;
    pub const RIDEV_EXINPUTSINK: u32 = 0x0000_1000;

    /// Whether a registration with these parameters makes the caller receive
    /// keyboard input: the generic page with the keyboard or keypad usage, or
    /// the whole generic page; not a removal and not an exclusion.
    /// Sensors and analytics classify a registration with this one function.
    pub const fn covers_keyboard(usage_page: u16, usage: u16, flags: u32) -> bool {
        if usage_page != USAGE_PAGE_GENERIC || flags & RIDEV_REMOVE != 0 {
            return false;
        }
        match flags & RIDEV_MODE_MASK {
            RIDEV_PAGEONLY => true,
            RIDEV_EXCLUDE => false,
            _ => matches!(usage, USAGE_KEYBOARD | USAGE_KEYPAD),
        }
    }

    /// Whether the registration asks for input while the caller is not in the
    /// foreground.
    pub const fn in_background(flags: u32) -> bool {
        flags & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK) != 0
    }
}

/// One fact reported by a sensor, already normalised and attributed to a
/// process instance. Never contains clipboard content, keystrokes, screen
/// pixels or audio.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ObservationKind {
    /// A process asked for clipboard data. The request is reported when it is
    /// made, whatever the format and whether or not data came back; the
    /// product cannot stop it and does not learn what was requested.
    ClipboardRead {
        caller: ProcessKey,
        /// The process whose window owned the clipboard at that moment.
        /// Absent when there was no owner window (the owner exited, or wrote
        /// without a window). Not necessarily the process that put every
        /// format there.
        owner: Option<ProcessKey>,
        /// Clipboard sequence number at the time of the read. It counts
        /// changes of one window station's clipboard.
        sequence: u32,
        /// How many requests by this process for this sequence number were
        /// folded into the record (at least 1). One paste is several requests.
        calls: u32,
    },
    /// A process called `SetClipboardData`. See [`ClipboardWriteClass`] for
    /// what that means.
    ClipboardWrite {
        writer: ProcessKey,
        class: ClipboardWriteClass,
        /// How many calls were folded into the record (at least 1). One copy
        /// is several calls, one per format.
        calls: u32,
        /// Present exactly when `class` is
        /// [`ClipboardWriteClass::SuspectedRewrite`]: the reads the
        /// hypothesis rests on.
        rewrite: Option<RewriteBasis>,
    },
    /// A process called `SetWindowsHookEx`, with any hook type. Only the
    /// calls for which [`hook::call_sees_keystrokes`] holds concern the
    /// keyboard.
    WindowsHook {
        process: ProcessKey,
        /// Raw hook type (see [`hook`]).
        hook_type: i32,
        /// Module that hosts the hook procedure, when reported.
        module: Option<String>,
        /// The call returned a hook handle. Failed calls are reported only
        /// partly: one refused early (an invalid hook type) leaves no event.
        succeeded: bool,
        /// Present only on a summary record: the repeats of this call that
        /// the record stands for ([`HookRepeats`]). Since model v5.
        ///
        /// Absent in the record means "one call": it is not written when it
        /// is `None`, so every other hook record has exactly the stored form
        /// it had before model v5, and records written before it stay valid.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeats: Option<HookRepeats>,
    },
    /// A process called `RegisterRawInputDevices`. Only a registration that
    /// makes the caller receive keyboard input
    /// ([`raw_input::covers_keyboard`]) is a use of [`Capability::KbdRaw`];
    /// a removal and a registration for another device (a mouse, a gamepad)
    /// are recorded with no capability.
    RawInputRegistration {
        process: ProcessKey,
        usage_page: u16,
        usage: u16,
        /// Raw `RIDEV_*` flags (see [`raw_input`]).
        flags: u32,
        /// Number of windows of the calling thread, as reported by the provider.
        windows: u32,
        /// Number of visible windows of the calling thread.
        visible_windows: u32,
        succeeded: bool,
    },
    /// A process polls key state in the background. The provider aggregates
    /// calls and reports at the next key event: the counters are the
    /// provider's, not a count of keystrokes, and the report can arrive after
    /// the process has exited. The provider names the process by id only.
    KeyStatePolling {
        process: ProcessKey,
        background_calls: u32,
        /// Milliseconds between the previous key event and the key event
        /// that triggered the report: the polling happened in that interval,
        /// which ends at the observation's time. The service attributes the
        /// process id over it. `None` when the event did not carry the field
        /// (then the observation's time alone is used); not written when
        /// `None`, so a record with the field has exactly the stored form it
        /// had before model v5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ms_since_last_key: Option<u32>,
    },
    /// A network connection attempt that the filtering platform reported.
    /// `blocked` says what the platform did with this attempt; it says
    /// nothing about earlier or later attempts. Attempts that no RADAR-13
    /// filter matched are never reported as a `NetworkAttempt`: inbound
    /// drops by other filters (source [`SourceId::WfpInbound`]) are counted
    /// in [`ObservationKind::InboundSummary`] and feed
    /// [`ObservationKind::PortScan`], never one record per packet. Every drop
    /// event of a RADAR-13 filter that the platform delivers becomes one
    /// record, also when some of its fields are missing: an `Option` field
    /// that is `None` means "the platform did not report it", never a value.
    NetworkAttempt {
        /// The process instance, when one could be named. The filtering
        /// platform itself names only the program file.
        process: Option<ProcessKey>,
        /// Image path as reported by the source (may be an NT device path).
        image: Option<String>,
        /// `None`: the platform did not report the direction. Not outbound.
        direction: Option<NetDirection>,
        /// IANA protocol number (6 = TCP, 17 = UDP); `None`: not reported.
        protocol: Option<u8>,
        /// Remote address in text form (IPv4 or IPv6); `None`: not reported.
        remote_address: Option<String>,
        /// `None`: not reported.
        remote_port: Option<u16>,
        local_port: Option<u16>,
        blocked: bool,
        /// The platform cut a connection that already existed when the
        /// restriction was installed, instead of refusing a new one.
        existing_connection: bool,
    },
    /// One network address was refused on several ports of this computer:
    /// the port-scan detector of `r13-analytics` raised an alert on inbound
    /// packets that filters other than RADAR-13's own dropped (source
    /// [`SourceId::WfpInbound`]). Only refused packets are reported, so the
    /// finding counts refused ports; ports the address reached are not
    /// seen. Since model v4.
    ///
    /// * Not about a process: [`ObservationKind::subject`] is `None`, the
    ///   journal record carries no application and `session: None`.
    /// * Evidence: [`Evidence::Derived`] (computed from counts of reported
    ///   drops by a deterministic rule).
    /// * Capability: [`Capability::Net`].
    /// * At least one of `port_sweep` and `scanner` is present.
    /// * Risk: `lan` scope is level `suspicious` (code `net.scan_lan`),
    ///   `internet` scope is level `info` (code `net.scan_internet`):
    ///   background scanning of public addresses never stops, so it is kept
    ///   in the history only. Only a `lan` scan may raise a notification.
    ///
    /// What it does NOT prove: the address identifies a network source, not
    /// a person or a device (NAT, IPv6 privacy addresses; a source address
    /// can be forged); being refused on several ports is not proof of hostile intent
    /// (discovery protocols, monitoring tools and misconfigured clients do
    /// it too); and RADAR-13 blocked nothing: the packets were dropped by
    /// Windows' own filters before the finding was made.
    PortScan {
        /// The source address in canonical text form: an IPv4-mapped IPv6
        /// address is written as its IPv4 address.
        remote_address: String,
        /// [`NetScope::of`] the remote address.
        scope: NetScope,
        /// Distinct IANA protocol numbers seen from this remote in the
        /// detector's memory, ascending; at most
        /// [`MAX_SCAN_PROTOCOLS_LISTED`] (the lowest).
        protocols: Vec<u8>,
        /// Distinct local ports seen from this remote in the detector's
        /// memory (all protocols together), ascending; at most
        /// [`MAX_SCAN_PORTS_LISTED`] (the lowest). An example list, not a
        /// count: the counts are in the findings.
        local_ports: Vec<u16>,
        /// Present when the sliding-window detector fired.
        port_sweep: Option<PortSweepFinding>,
        /// Present when the sequential-hypothesis detector fired.
        scanner: Option<ScannerFinding>,
    },
    /// Counts of the inbound packets that filters other than RADAR-13's own
    /// dropped during one whole wall-clock minute (source
    /// [`SourceId::WfpInbound`]). Since model v4.
    ///
    /// One record per minute in which at least one unicast inbound drop from
    /// a remote that is not a loopback address was seen; a minute without
    /// such a drop has no record. `from_utc_ms` is the start of the minute
    /// (a multiple of [`INBOUND_SUMMARY_MS`]) and
    /// `to_utc_ms = from_utc_ms + INBOUND_SUMMARY_MS`. Multicast, broadcast
    /// and loopback drops are not counted at all.
    ///
    /// * Not about a process: [`ObservationKind::subject`] is `None`,
    ///   `session: None` in the journal record.
    /// * Evidence: [`Evidence::Observed`] (counts of what the platform
    ///   reported). Capability: [`Capability::Net`]. Risk: level `info`.
    ///
    /// What it does NOT say: accepted connections are not counted (the
    /// platform reports drops only); a zero is not "nothing arrived" while
    /// the source is not `working` (see the coverage of
    /// [`SourceId::WfpInbound`]); and the counters say nothing about who sent
    /// the packets.
    InboundSummary {
        /// Start of the minute, Unix milliseconds.
        from_utc_ms: i64,
        /// End of the minute (exclusive): `from_utc_ms + 60 000`.
        to_utc_ms: i64,
        /// Counted drops. Each drop is counted once by scope and once by
        /// filter: `drops = lan_drops + internet_drops = scan_prevention_drops
        /// + firewall_drops`. Every counter of this record saturates at
        /// `u32::MAX`; a saturated minute no longer satisfies the sums.
        drops: u32,
        /// Distinct remote addresses of the counted drops, at most
        /// [`MAX_SUMMARY_REMOTES`] (saturating).
        remotes: u32,
        /// Drops from a [`NetScope::Lan`] address.
        lan_drops: u32,
        /// Drops from a [`NetScope::Internet`] address.
        internet_drops: u32,
        /// Drops by the built-in port-scanning prevention filter.
        scan_prevention_drops: u32,
        /// Drops by any other filter that is not RADAR-13's own: in practice
        /// a Windows Firewall rule or its default inbound block.
        firewall_drops: u32,
        /// `PortScan` alerts of this minute that were not journaled because
        /// the service's rate cap of their scope was reached (the `internet`
        /// cap or the separate `lan` cap).
        suppressed_alerts: u32,
        /// Of `drops`, those with the shape of a late reply to a conversation
        /// this computer started, which the service did **not** feed to
        /// port-scan detection (since model v4b): TCP or UDP from a remote
        /// port on the rule's list (1 to 1023, 3478, 5349 or 19302) to a local
        /// port from 49152 to 65535. The rule and its constants are
        /// `r13_analytics::scan::is_reply_shaped`. A subset: the other
        /// counters still count every drop, so `reply_shaped_drops <= drops`.
        ///
        /// Absent in the record means 0: it is not written when it is 0, so
        /// a summary without such drops has exactly the stored form it had
        /// before model v4b, and records written before it stay valid.
        ///
        /// What it does NOT say: that these packets were replies. A scanner
        /// can set its source port to 53 and probe only ports from 49152 up;
        /// such probes are counted here and raise no `PortScan`. Probes of
        /// ports below 49152 are fed to detection whatever their source port.
        /// Nor is it every late reply: one from a server port not on the list,
        /// or to a local port below 49152, is not counted here and is fed.
        #[serde(default, skip_serializing_if = "is_zero")]
        reply_shaped_drops: u32,
    },
    /// A structured operating-system security action.
    Security {
        /// Bounded metadata and explicit observation origin.
        event: crate::SecurityEvent,
    },
    ProcessStarted {
        process: ProcessKey,
        /// The parent the new process was declared with.
        parent: Option<ProcessKey>,
        /// The process that actually made the call, when the source reports
        /// it. It differs from `parent` when the parent was chosen explicitly.
        creator: Option<ProcessKey>,
        /// Image path as reported by the source (may be an NT device path).
        image: String,
        session: u32,
    },
    /// A process that was already running when observation began. It fills
    /// the process table; it is not an event in the life of the process.
    ProcessSeen {
        process: ProcessKey,
        parent: Option<ProcessKey>,
        image: String,
        session: u32,
    },
    ProcessExited {
        process: ProcessKey,
        exit_code: Option<u32>,
    },
    /// A Terminal Services session appeared, changed state or ended
    /// ([`SessionState::Ended`]).
    ///
    /// Evidence: [`Evidence::Observed`] for what a snapshot reported,
    /// [`Evidence::Derived`] for [`SessionState::Ended`] (inferred from two
    /// snapshots). The three flags below are written only when `true`, so a
    /// record without them has exactly the stored form it had before model
    /// v5. Names are never journaled: a change of the user or of the client
    /// computer is recorded as a flag only.
    SessionChanged {
        session: u32,
        state: SessionState,
        /// The session uses a remote protocol (RDP), not the physical console.
        remote: bool,
        client_address: Option<String>,
        /// The session was in the first snapshot after the service started:
        /// it already existed then. When it began is unknown: a logon or
        /// connection made while the service was not running (stopped,
        /// crashed, or not started yet) is flagged too, so the flag does not
        /// prove that the session is old. Since model v5.
        #[serde(default, skip_serializing_if = "is_false")]
        seen_at_start: bool,
        /// The user name of the session differs from the previous snapshot
        /// (another user, or a user logged on to a session that had none, or
        /// logged off). Since model v5.
        #[serde(default, skip_serializing_if = "is_false")]
        user_changed: bool,
        /// The name of the client computer differs from the previous
        /// snapshot. Since model v5.
        #[serde(default, skip_serializing_if = "is_false")]
        client_name_changed: bool,
    },
    /// A sensor changed health state.
    SourceStateChanged {
        source: SourceId,
        from: SourceState,
        to: SourceState,
        /// Stable machine-readable reason code, e.g. `etw.session_stopped`.
        reason: String,
    },
    /// An interval during which a sensor did not observe. Recorded instead of
    /// pretending the interval was quiet.
    CoverageGap {
        source: SourceId,
        from_utc_ms: i64,
        to_utc_ms: i64,
        /// Number of events the source reported as lost, when it reports one.
        lost_events: Option<u64>,
        reason: String,
    },
    /// Result of a harmless end-to-end control operation performed by the
    /// service itself. Never contributes to risk.
    SelfTest {
        source: SourceId,
        passed: bool,
    },
}

impl ObservationKind {
    /// The process instance the observation is about, if any.
    pub fn subject(&self) -> Option<ProcessKey> {
        match self {
            ObservationKind::ClipboardRead { caller, .. } => Some(*caller),
            ObservationKind::ClipboardWrite { writer, .. } => Some(*writer),
            ObservationKind::WindowsHook { process, .. }
            | ObservationKind::RawInputRegistration { process, .. }
            | ObservationKind::KeyStatePolling { process, .. }
            | ObservationKind::ProcessStarted { process, .. }
            | ObservationKind::ProcessSeen { process, .. }
            | ObservationKind::ProcessExited { process, .. } => Some(*process),
            ObservationKind::NetworkAttempt { process, .. } => *process,
            ObservationKind::Security { event } => event.process,
            ObservationKind::PortScan { .. }
            | ObservationKind::InboundSummary { .. }
            | ObservationKind::SessionChanged { .. }
            | ObservationKind::SourceStateChanged { .. }
            | ObservationKind::CoverageGap { .. }
            | ObservationKind::SelfTest { .. } => None,
        }
    }

    /// The capability a rule about this observation would concern, if any.
    ///
    /// A write that Windows synthesised for a reader is not a use of the
    /// clipboard-write capability, a hook call that cannot see keystrokes
    /// ([`hook::call_sees_keystrokes`] is `false`) is not a use of the
    /// keyboard-hook capability, and a raw-input registration that does not
    /// make the caller receive keyboard input (a removal, a mouse or a
    /// gamepad: [`raw_input::covers_keyboard`] is `false`) is not a use of
    /// the raw-keyboard capability: all three return `None`.
    /// [`ObservationKind::PortScan`] and [`ObservationKind::InboundSummary`]
    /// are filed under [`Capability::Net`] although no program of this
    /// computer acted: they are network observations, and an event filter
    /// or chart on `net` lists them.
    pub fn capability(&self) -> Option<Capability> {
        match self {
            ObservationKind::ClipboardRead { .. } => Some(Capability::ClipRead),
            ObservationKind::ClipboardWrite { class: ClipboardWriteClass::SynthesizedByRead, .. } => None,
            ObservationKind::ClipboardWrite { .. } => Some(Capability::ClipWrite),
            ObservationKind::WindowsHook { hook_type, module, .. }
                if hook::call_sees_keystrokes(*hook_type, module.as_deref()) =>
            {
                Some(Capability::KbdHook)
            }
            ObservationKind::WindowsHook { .. } => None,
            ObservationKind::RawInputRegistration { usage_page, usage, flags, .. }
                if raw_input::covers_keyboard(*usage_page, *usage, *flags) =>
            {
                Some(Capability::KbdRaw)
            }
            ObservationKind::RawInputRegistration { .. } => None,
            ObservationKind::KeyStatePolling { .. } => Some(Capability::KbdPoll),
            ObservationKind::NetworkAttempt { .. }
            | ObservationKind::PortScan { .. }
            | ObservationKind::InboundSummary { .. } => Some(Capability::Net),
            ObservationKind::SessionChanged { remote: true, .. } => Some(Capability::Remote),
            ObservationKind::Security { event } if event.family == crate::SecurityFamily::Persistence => {
                Some(Capability::Autorun)
            }
            _ => None,
        }
    }
}

/// Serde helper: a counter that is not written when it is 0.
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Serde helper: a flag that is not written when it is `false`.
fn is_false(value: &bool) -> bool {
    !*value
}

/// An [`ObservationKind`] with its time, origin and evidence level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub at: Timestamp,
    pub source: SourceId,
    pub evidence: Evidence,
    pub kind: ObservationKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_json_shape() {
        let o = Observation {
            at: Timestamp::new(1_796_515_200_000, 42),
            source: SourceId::Win32kClipboard,
            evidence: Evidence::Observed,
            kind: ObservationKind::ClipboardRead {
                caller: ProcessKey::new(29116, 134_000_000_000_000_000),
                owner: Some(ProcessKey::new(26140, 133_999_999_000_000_000)),
                sequence: 7174,
                calls: 2,
            },
        };
        let json = serde_json::to_value(&o).unwrap();
        assert_eq!(json["source"], "win32k_clipboard");
        assert_eq!(json["evidence"], "observed");
        assert_eq!(json["kind"]["type"], "clipboard_read");
        assert_eq!(json["kind"]["caller"]["pid"], 29116);
        assert_eq!(json["kind"]["caller"]["created"], "134000000000000000");
        assert_eq!(json["kind"]["calls"], 2);
        assert_eq!(json["at"]["mono_ns"], "42");
        let back: Observation = serde_json::from_value(json).unwrap();
        assert_eq!(back, o);
        assert_eq!(o.kind.capability(), Some(Capability::ClipRead));
        assert_eq!(o.kind.subject().unwrap().pid, 29116);
    }

    #[test]
    fn capability_follows_what_the_call_really_was() {
        let p = ProcessKey::new(1, 1);
        let write = |class| ObservationKind::ClipboardWrite { writer: p, class, calls: 1, rewrite: None };
        assert_eq!(write(ClipboardWriteClass::Write).capability(), Some(Capability::ClipWrite));
        assert_eq!(write(ClipboardWriteClass::Denied).capability(), Some(Capability::ClipWrite));
        assert_eq!(write(ClipboardWriteClass::Render).capability(), Some(Capability::ClipWrite));
        assert_eq!(write(ClipboardWriteClass::SuspectedRewrite).capability(), Some(Capability::ClipWrite));
        assert_eq!(write(ClipboardWriteClass::SynthesizedByRead).capability(), None);
        assert_eq!(serde_json::to_value(ClipboardWriteClass::SuspectedRewrite).unwrap(), "suspected_rewrite");

        let hook = |hook_type| ObservationKind::WindowsHook {
            process: p,
            hook_type,
            module: None,
            succeeded: true,
            repeats: None,
        };
        assert_eq!(hook(hook::WH_KEYBOARD_LL).capability(), Some(Capability::KbdHook));
        assert_eq!(hook(hook::WH_GETMESSAGE).capability(), Some(Capability::KbdHook));
        assert_eq!(hook(hook::WH_MOUSE_LL).capability(), None);
        assert_eq!(hook(4).capability(), None);

        // Only a registration that adds keyboard input is a raw-keyboard use.
        use raw_input::*;
        let raw = |usage_page, usage, flags| ObservationKind::RawInputRegistration {
            process: p,
            usage_page,
            usage,
            flags,
            windows: 1,
            visible_windows: 1,
            succeeded: true,
        };
        assert_eq!(raw(1, USAGE_KEYBOARD, 0).capability(), Some(Capability::KbdRaw));
        assert_eq!(raw(1, USAGE_KEYPAD, RIDEV_INPUTSINK).capability(), Some(Capability::KbdRaw));
        assert_eq!(raw(1, 0, RIDEV_PAGEONLY).capability(), Some(Capability::KbdRaw), "the whole generic page");
        assert_eq!(raw(1, USAGE_KEYBOARD, RIDEV_REMOVE).capability(), None, "a removal");
        assert_eq!(raw(1, USAGE_KEYBOARD, RIDEV_EXCLUDE).capability(), None, "an exclusion");
        assert_eq!(raw(1, 2, RIDEV_INPUTSINK).capability(), None, "a mouse");
        assert_eq!(raw(1, 5, 0).capability(), None, "a gamepad");
        assert_eq!(raw(12, USAGE_KEYBOARD, 0).capability(), None, "another usage page");
        for usage_page in [0u16, 1, 12] {
            for usage in [0u16, 2, 5, 6, 7] {
                for flags in [0, RIDEV_REMOVE, RIDEV_EXCLUDE, RIDEV_PAGEONLY, RIDEV_NOLEGACY | RIDEV_INPUTSINK] {
                    assert_eq!(
                        raw(usage_page, usage, flags).capability() == Some(Capability::KbdRaw),
                        covers_keyboard(usage_page, usage, flags),
                        "page {usage_page} usage {usage} flags {flags:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn hook_repeats_are_written_only_on_a_summary() {
        let p = ProcessKey::new(7, 9);
        let single = ObservationKind::WindowsHook {
            process: p,
            hook_type: 4,
            module: Some("uiautomationcore.dll".to_string()),
            succeeded: true,
            repeats: None,
        };
        // Exactly the stored form of a hook record before the field existed.
        const SINGLE: &str = r#"{"type":"windows_hook","process":{"pid":7,"created":"9"},"hook_type":4,"module":"uiautomationcore.dll","succeeded":true}"#;
        assert_eq!(serde_json::to_string(&single).unwrap(), SINGLE);
        assert_eq!(serde_json::from_str::<ObservationKind>(SINGLE).unwrap(), single);

        let summary = ObservationKind::WindowsHook {
            process: p,
            hook_type: 4,
            module: Some("uiautomationcore.dll".to_string()),
            succeeded: true,
            repeats: Some(HookRepeats { calls: 286, first_utc_ms: 1_796_515_200_010, last_utc_ms: 1_796_515_259_990 }),
        };
        let text = serde_json::to_string(&summary).unwrap();
        assert_eq!(
            text,
            r#"{"type":"windows_hook","process":{"pid":7,"created":"9"},"hook_type":4,"module":"uiautomationcore.dll","succeeded":true,"repeats":{"calls":286,"first_utc_ms":1796515200010,"last_utc_ms":1796515259990}}"#
        );
        assert_eq!(serde_json::from_str::<ObservationKind>(&text).unwrap(), summary);
        assert_eq!(summary.capability(), None, "a summary of a non-keyboard hook is no capability use either");
    }

    #[test]
    fn key_polling_interval_is_optional_and_keeps_the_old_form() {
        let p = ProcessKey::weak(31);
        let with = ObservationKind::KeyStatePolling { process: p, background_calls: 12, ms_since_last_key: Some(47) };
        const WITH: &str = r#"{"type":"key_state_polling","process":{"pid":31,"created":"0"},"background_calls":12,"ms_since_last_key":47}"#;
        assert_eq!(serde_json::to_string(&with).unwrap(), WITH);
        assert_eq!(serde_json::from_str::<ObservationKind>(WITH).unwrap(), with);
        let without = ObservationKind::KeyStatePolling { process: p, background_calls: 12, ms_since_last_key: None };
        let text = serde_json::to_string(&without).unwrap();
        assert!(!text.contains("ms_since_last_key"));
        assert_eq!(serde_json::from_str::<ObservationKind>(&text).unwrap(), without);
        assert_eq!(without.capability(), Some(Capability::KbdPoll));
    }

    #[test]
    fn network_attempt_without_a_process_has_no_subject() {
        let kind = ObservationKind::NetworkAttempt {
            process: None,
            image: Some(r"\device\harddiskvolume4\tools\x.exe".to_string()),
            direction: Some(NetDirection::Outbound),
            protocol: Some(6),
            remote_address: Some("203.0.113.7".to_string()),
            remote_port: Some(443),
            local_port: None,
            blocked: true,
            existing_connection: false,
        };
        assert_eq!(kind.subject(), None);
        assert_eq!(kind.capability(), Some(Capability::Net));
        let json = serde_json::to_value(&kind).unwrap();
        assert_eq!(json["type"], "network_attempt");
        assert!(json["process"].is_null());
        assert_eq!(json["direction"], "outbound");
        assert_eq!(json["protocol"], 6);
        assert_eq!(json["remote_address"], "203.0.113.7");
        assert_eq!(json["remote_port"], 443);
    }

    #[test]
    fn network_attempt_with_unreported_fields() {
        let kind = ObservationKind::NetworkAttempt {
            process: None,
            image: None,
            direction: None,
            protocol: None,
            remote_address: None,
            remote_port: None,
            local_port: None,
            blocked: true,
            existing_connection: false,
        };
        // Still a network observation: the platform reported a drop.
        assert_eq!(kind.capability(), Some(Capability::Net));
        assert_eq!(kind.subject(), None);
        let text = serde_json::to_string(&kind).unwrap();
        assert_eq!(
            text,
            r#"{"type":"network_attempt","process":null,"image":null,"direction":null,"protocol":null,"remote_address":null,"remote_port":null,"local_port":null,"blocked":true,"existing_connection":false}"#
        );
        let back: ObservationKind = serde_json::from_str(&text).unwrap();
        assert_eq!(back, kind);
        // The fields are written as null, never omitted. On input serde
        // reads a missing `Option` field as `None` (here: `direction`).
        assert!(
            serde_json::from_str::<ObservationKind>(
                r#"{"type":"network_attempt","process":null,"image":null,"protocol":null,"remote_address":null,"remote_port":null,"local_port":null,"blocked":true,"existing_connection":false}"#
            )
            .is_ok(),
            "serde treats a missing Option field as None"
        );
    }

    #[test]
    fn suspected_rewrite_carries_its_basis() {
        let kind = ObservationKind::ClipboardWrite {
            writer: ProcessKey::new(4242, 134_000_000_000_000_001),
            class: ClipboardWriteClass::SuspectedRewrite,
            calls: 1,
            rewrite: Some(RewriteBasis {
                judged_by: ProcessKey::new(4243, 134_000_000_000_000_002),
                sequence_before: 7174,
                sequence_after: 7176,
            }),
        };
        let json = serde_json::to_value(&kind).unwrap();
        assert_eq!(json["type"], "clipboard_write");
        assert_eq!(json["class"], "suspected_rewrite");
        assert_eq!(json["rewrite"]["judged_by"]["pid"], 4243);
        assert_eq!(json["rewrite"]["judged_by"]["created"], "134000000000000002");
        assert_eq!(json["rewrite"]["sequence_before"], 7174);
        assert_eq!(json["rewrite"]["sequence_after"], 7176);
        let back: ObservationKind = serde_json::from_value(json).unwrap();
        assert_eq!(back, kind);

        let plain = ObservationKind::ClipboardWrite {
            writer: ProcessKey::new(1, 1),
            class: ClipboardWriteClass::Write,
            calls: 3,
            rewrite: None,
        };
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"type":"clipboard_write","writer":{"pid":1,"created":"1"},"class":"write","calls":3,"rewrite":null}"#
        );
    }

    #[test]
    fn ended_session_state() {
        assert_eq!(serde_json::to_value(SessionState::Ended).unwrap(), "ended");
        let kind = ObservationKind::SessionChanged {
            session: 2,
            state: SessionState::Ended,
            remote: true,
            client_address: None,
            seen_at_start: false,
            user_changed: false,
            client_name_changed: false,
        };
        let json = serde_json::to_value(&kind).unwrap();
        assert_eq!(json["state"], "ended");
        assert_eq!(kind.capability(), Some(Capability::Remote));
        let back: ObservationKind = serde_json::from_value(json).unwrap();
        assert_eq!(back, kind);
        for (i, state) in SessionState::ALL.iter().enumerate() {
            assert_eq!(*state as usize, i, "ALL is in declaration order");
        }
    }

    #[test]
    fn session_flags_are_written_only_when_set() {
        let plain = ObservationKind::SessionChanged {
            session: 3,
            state: SessionState::Active,
            remote: true,
            client_address: Some("192.0.2.4".to_string()),
            seen_at_start: false,
            user_changed: false,
            client_name_changed: false,
        };
        // Exactly the stored form of a session record before the flags existed.
        const PLAIN: &str =
            r#"{"type":"session_changed","session":3,"state":"active","remote":true,"client_address":"192.0.2.4"}"#;
        assert_eq!(serde_json::to_string(&plain).unwrap(), PLAIN);
        assert_eq!(serde_json::from_str::<ObservationKind>(PLAIN).unwrap(), plain);

        let flagged = ObservationKind::SessionChanged {
            session: 3,
            state: SessionState::Active,
            remote: true,
            client_address: Some("192.0.2.4".to_string()),
            seen_at_start: true,
            user_changed: true,
            client_name_changed: true,
        };
        let text = serde_json::to_string(&flagged).unwrap();
        assert_eq!(
            text,
            r#"{"type":"session_changed","session":3,"state":"active","remote":true,"client_address":"192.0.2.4","seen_at_start":true,"user_changed":true,"client_name_changed":true}"#
        );
        assert_eq!(serde_json::from_str::<ObservationKind>(&text).unwrap(), flagged);
        // An explicit false is read and dropped again.
        let explicit = PLAIN.replace('}', r#","user_changed":false}"#);
        assert_eq!(serde_json::from_str::<ObservationKind>(&explicit).unwrap(), plain);
    }

    #[test]
    fn raw_input_keyboard_coverage() {
        use raw_input::*;
        assert!(covers_keyboard(1, USAGE_KEYBOARD, 0));
        assert!(covers_keyboard(1, USAGE_KEYPAD, RIDEV_INPUTSINK));
        assert!(covers_keyboard(1, USAGE_KEYBOARD, RIDEV_NOLEGACY | RIDEV_INPUTSINK));
        assert!(covers_keyboard(1, 0, RIDEV_PAGEONLY));
        assert!(!covers_keyboard(1, USAGE_KEYBOARD, RIDEV_REMOVE));
        assert!(!covers_keyboard(1, USAGE_KEYBOARD, RIDEV_EXCLUDE));
        assert!(!covers_keyboard(1, 2, 0), "a mouse registration is not a keyboard one");
        assert!(!covers_keyboard(12, USAGE_KEYBOARD, 0), "another usage page");
        assert!(in_background(RIDEV_EXINPUTSINK));
        assert!(!in_background(RIDEV_NOLEGACY));
    }

    #[test]
    fn source_index_matches_all() {
        for (i, source) in SourceId::ALL.iter().enumerate() {
            assert_eq!(source.index(), i);
        }
    }

    #[test]
    fn wfp_inbound_source_wire_name() {
        assert_eq!(serde_json::to_value(SourceId::WfpInbound).unwrap(), "wfp_inbound");
        let back: SourceId = serde_json::from_str(r#""wfp_inbound""#).unwrap();
        assert_eq!(back, SourceId::WfpInbound);
        assert_eq!(SourceId::ALL[SourceId::WfpInbound.index()], SourceId::WfpInbound);
        assert_eq!(SourceId::WfpInbound.index(), SourceId::Wfp.index() + 1);
    }

    fn v4(text: &str) -> IpAddr {
        IpAddr::V4(text.parse().unwrap())
    }

    fn v6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse().unwrap())
    }

    #[test]
    fn net_scope_ipv4_range_edges() {
        let cases = [
            // 10.0.0.0/8
            ("9.255.255.255", NetScope::Internet),
            ("10.0.0.0", NetScope::Lan),
            ("10.255.255.255", NetScope::Lan),
            ("11.0.0.0", NetScope::Internet),
            // 172.16.0.0/12
            ("172.15.255.255", NetScope::Internet),
            ("172.16.0.0", NetScope::Lan),
            ("172.31.255.255", NetScope::Lan),
            ("172.32.0.0", NetScope::Internet),
            // 192.168.0.0/16
            ("192.167.255.255", NetScope::Internet),
            ("192.168.0.0", NetScope::Lan),
            ("192.168.255.255", NetScope::Lan),
            ("192.169.0.0", NetScope::Internet),
            // 169.254.0.0/16
            ("169.253.255.255", NetScope::Internet),
            ("169.254.0.0", NetScope::Lan),
            ("169.254.255.255", NetScope::Lan),
            ("169.255.0.0", NetScope::Internet),
            // 100.64.0.0/10, the providers' shared space, is not a LAN range.
            ("100.63.255.255", NetScope::Internet),
            ("100.64.0.0", NetScope::Internet),
            ("100.127.255.255", NetScope::Internet),
            ("100.128.0.0", NetScope::Internet),
            // Documentation and other public addresses.
            ("203.0.113.7", NetScope::Internet),
            ("198.51.100.1", NetScope::Internet),
            // Addresses the detector never feeds: no exception is made for them.
            ("127.0.0.1", NetScope::Internet),
            ("0.0.0.0", NetScope::Internet),
            ("255.255.255.255", NetScope::Internet),
            ("224.0.0.251", NetScope::Internet),
        ];
        for (text, expected) in cases {
            assert_eq!(NetScope::of(v4(text)), expected, "{text}");
        }
    }

    #[test]
    fn net_scope_ipv6_range_edges() {
        let cases = [
            // fe80::/10
            ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", NetScope::Internet),
            ("fe80::", NetScope::Lan),
            ("fe80::1", NetScope::Lan),
            ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", NetScope::Lan),
            ("fec0::", NetScope::Internet),
            // fc00::/7
            ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", NetScope::Internet),
            ("fc00::", NetScope::Lan),
            ("fd00::", NetScope::Lan),
            ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", NetScope::Lan),
            ("fe00::", NetScope::Internet),
            // Global, documentation, multicast, loopback, unspecified.
            ("2001:db8::17", NetScope::Internet),
            ("ff02::fb", NetScope::Internet),
            ("::1", NetScope::Internet),
            ("::", NetScope::Internet),
        ];
        for (text, expected) in cases {
            assert_eq!(NetScope::of(v6(text)), expected, "{text}");
        }
    }

    #[test]
    fn net_scope_of_an_ipv4_mapped_address_is_that_of_the_ipv4_address() {
        for (text, expected) in [
            ("::ffff:10.0.0.0", NetScope::Lan),
            ("::ffff:10.255.255.255", NetScope::Lan),
            ("::ffff:172.16.0.0", NetScope::Lan),
            ("::ffff:172.32.0.0", NetScope::Internet),
            ("::ffff:192.168.255.255", NetScope::Lan),
            ("::ffff:169.254.0.0", NetScope::Lan),
            ("::ffff:100.64.0.0", NetScope::Internet),
            ("::ffff:203.0.113.7", NetScope::Internet),
        ] {
            let mapped = v6(text);
            assert_eq!(NetScope::of(mapped), expected, "{text}");
            assert_eq!(NetScope::of(mapped), NetScope::of(mapped.to_canonical()), "{text}");
        }
        // An IPv4-compatible address (deprecated, ::a.b.c.d) is not mapped: it is an IPv6 address.
        assert_eq!(NetScope::of(v6("::10.0.0.0")), NetScope::Internet);
    }

    #[test]
    fn net_scope_wire_names() {
        assert_eq!(serde_json::to_value(NetScope::Lan).unwrap(), "lan");
        assert_eq!(serde_json::to_value(NetScope::Internet).unwrap(), "internet");
        for (i, scope) in NetScope::ALL.iter().enumerate() {
            assert_eq!(*scope as usize, i, "ALL is in declaration order");
            let back: NetScope = serde_json::from_value(serde_json::to_value(scope).unwrap()).unwrap();
            assert_eq!(back, *scope);
        }
        assert!(serde_json::from_str::<NetScope>(r#""wan""#).is_err());
    }

    fn port_scan() -> ObservationKind {
        ObservationKind::PortScan {
            remote_address: "203.0.113.7".to_string(),
            scope: NetScope::Internet,
            protocols: vec![6, 17],
            local_ports: vec![22, 445, 3389],
            port_sweep: Some(PortSweepFinding { ports: 15, window_ms: 14_000 }),
            scanner: Some(ScannerFinding { failed: 4, succeeded: 0, span_ms: 499 }),
        }
    }

    #[test]
    fn port_scan_json_shape() {
        let kind = port_scan();
        assert_eq!(kind.subject(), None, "not about a process");
        assert_eq!(kind.capability(), Some(Capability::Net));
        assert_eq!(
            serde_json::to_string(&kind).unwrap(),
            r#"{"type":"port_scan","remote_address":"203.0.113.7","scope":"internet","protocols":[6,17],"local_ports":[22,445,3389],"port_sweep":{"ports":15,"window_ms":14000},"scanner":{"failed":4,"succeeded":0,"span_ms":499}}"#
        );
        let back: ObservationKind = serde_json::from_value(serde_json::to_value(&kind).unwrap()).unwrap();
        assert_eq!(back, kind);

        // One finding only, written as null, never omitted.
        let sweep_only = ObservationKind::PortScan {
            remote_address: "fe80::1".to_string(),
            scope: NetScope::Lan,
            protocols: vec![6],
            local_ports: vec![],
            port_sweep: None,
            scanner: Some(ScannerFinding { failed: 4, succeeded: 1, span_ms: 3 * 86_400_000 }),
        };
        let json = serde_json::to_value(&sweep_only).unwrap();
        assert_eq!(json["scope"], "lan");
        assert!(json["port_sweep"].is_null());
        assert_eq!(json["scanner"]["span_ms"], 259_200_000);
        assert_eq!(json["local_ports"], serde_json::json!([]));
        let back: ObservationKind = serde_json::from_value(json).unwrap();
        assert_eq!(back, sweep_only);
    }

    #[test]
    fn findings_json_shape() {
        let sweep = PortSweepFinding { ports: 15, window_ms: 60_000 };
        assert_eq!(serde_json::to_string(&sweep).unwrap(), r#"{"ports":15,"window_ms":60000}"#);
        let scanner = ScannerFinding { failed: 11, succeeded: 7, span_ms: 3_600_020 };
        assert_eq!(serde_json::to_string(&scanner).unwrap(), r#"{"failed":11,"succeeded":7,"span_ms":3600020}"#);
        assert_eq!(serde_json::from_str::<PortSweepFinding>(r#"{"ports":15,"window_ms":60000}"#).unwrap(), sweep);
        assert_eq!(
            serde_json::from_str::<ScannerFinding>(r#"{"failed":11,"succeeded":7,"span_ms":3600020}"#).unwrap(),
            scanner
        );
        // No floating-point field: a likelihood ratio is not part of the record.
        assert!(serde_json::from_str::<ScannerFinding>(r#"{"failed":1,"succeeded":0,"span_ms":0.5}"#).is_err());
        assert_eq!(MAX_SCAN_PORTS_LISTED, 32);
        assert_eq!(MAX_SCAN_PROTOCOLS_LISTED, 4);
    }

    #[test]
    fn inbound_summary_json_shape() {
        let kind = ObservationKind::InboundSummary {
            from_utc_ms: 1_796_515_200_000,
            to_utc_ms: 1_796_515_200_000 + INBOUND_SUMMARY_MS,
            drops: 12,
            remotes: 3,
            lan_drops: 2,
            internet_drops: 10,
            scan_prevention_drops: 9,
            firewall_drops: 3,
            suppressed_alerts: 1,
            reply_shaped_drops: 0,
        };
        assert_eq!(kind.subject(), None, "not about a process");
        assert_eq!(kind.capability(), Some(Capability::Net));
        // Without reply-shaped drops: exactly the stored form of model v4.
        const WITHOUT: &str = r#"{"type":"inbound_summary","from_utc_ms":1796515200000,"to_utc_ms":1796515260000,"drops":12,"remotes":3,"lan_drops":2,"internet_drops":10,"scan_prevention_drops":9,"firewall_drops":3,"suppressed_alerts":1}"#;
        assert_eq!(serde_json::to_string(&kind).unwrap(), WITHOUT);
        let back: ObservationKind = serde_json::from_value(serde_json::to_value(&kind).unwrap()).unwrap();
        assert_eq!(back, kind);
        assert_eq!(INBOUND_SUMMARY_MS, 60_000);
        assert_eq!(MAX_SUMMARY_REMOTES, u32::from(u16::MAX));
    }

    #[test]
    fn reply_shaped_drops_are_written_last_and_only_when_not_zero() {
        let with = |reply_shaped_drops: u32| ObservationKind::InboundSummary {
            from_utc_ms: 1_796_515_200_000,
            to_utc_ms: 1_796_515_260_000,
            drops: 12,
            remotes: 3,
            lan_drops: 2,
            internet_drops: 10,
            scan_prevention_drops: 9,
            firewall_drops: 3,
            suppressed_alerts: 1,
            reply_shaped_drops,
        };
        let text = serde_json::to_string(&with(7)).unwrap();
        assert_eq!(
            text,
            r#"{"type":"inbound_summary","from_utc_ms":1796515200000,"to_utc_ms":1796515260000,"drops":12,"remotes":3,"lan_drops":2,"internet_drops":10,"scan_prevention_drops":9,"firewall_drops":3,"suppressed_alerts":1,"reply_shaped_drops":7}"#
        );
        assert_eq!(serde_json::from_str::<ObservationKind>(&text).unwrap(), with(7));
        assert_eq!(serde_json::to_value(with(u32::MAX)).unwrap()["reply_shaped_drops"], u32::MAX);

        // A record written before model v4b has no such field: it reads as 0
        // and is written back byte for byte, so its hash still verifies.
        let old = serde_json::to_string(&with(0)).unwrap();
        assert!(!old.contains("reply_shaped_drops"));
        let back: ObservationKind = serde_json::from_str(&old).unwrap();
        assert_eq!(back, with(0));
        assert_eq!(serde_json::to_string(&back).unwrap(), old);
        // An explicit 0 is accepted on input and dropped on output.
        let explicit = old.replace(r#""suppressed_alerts":1}"#, r#""suppressed_alerts":1,"reply_shaped_drops":0}"#);
        assert_ne!(explicit, old);
        assert_eq!(serde_json::from_str::<ObservationKind>(&explicit).unwrap(), with(0));
        // Not a float, not negative.
        assert!(serde_json::from_str::<ObservationKind>(&old.replace("1}", r#"1,"reply_shaped_drops":-1}"#)).is_err());
        assert!(serde_json::from_str::<ObservationKind>(&old.replace("1}", r#"1,"reply_shaped_drops":0.5}"#)).is_err());
    }

    #[test]
    fn hook_names() {
        assert_eq!(hook::name(13), Some("WH_KEYBOARD_LL"));
        assert!(hook::sees_keystrokes(hook::WH_KEYBOARD_LL));
        assert!(!hook::sees_keystrokes(hook::WH_MOUSE_LL));
        assert_eq!(hook::name(99), None);
        assert_eq!(hook::WH_JOURNALRECORD, 0);
        assert_eq!(hook::name(hook::WH_JOURNALRECORD), Some("WH_JOURNALRECORD"));
        assert!(hook::sees_keystrokes(hook::WH_JOURNALRECORD));
        let keyboard: Vec<i32> = (-1..=14).filter(|t| hook::sees_keystrokes(*t)).collect();
        assert_eq!(keyboard, [hook::WH_JOURNALRECORD, hook::WH_KEYBOARD, hook::WH_GETMESSAGE, hook::WH_KEYBOARD_LL]);
        let filters: Vec<i32> = (-1..=14).filter(|t| hook::filters_messages(*t)).collect();
        assert_eq!(filters, [hook::WH_MSGFILTER, hook::WH_CBT, hook::WH_SYSMSGFILTER, hook::WH_DEBUG]);
        for hook_type in filters {
            assert!(hook::name(hook_type).is_some());
        }
    }

    #[test]
    fn a_message_filtering_hook_sees_keystrokes_only_from_a_module_outside_windows() {
        use hook::{call_sees_keystrokes as sees, is_system_module};
        const WNDPROC: i32 = 4;
        let temp = Some(r"C:\Users\u\AppData\Local\Temp\k.dll");
        let user32 = Some(r"C:\WINDOWS\System32\USER32.dll");
        for hook_type in [hook::WH_CBT, hook::WH_MSGFILTER, hook::WH_SYSMSGFILTER, hook::WH_DEBUG] {
            assert!(sees(hook_type, temp), "{hook_type} from a foreign module");
            assert!(!sees(hook_type, None), "{hook_type} without a module reaches only the caller's own threads");
            assert!(!sees(hook_type, user32), "{hook_type} from a module of Windows");
        }
        // The keyboard types see keystrokes whatever the module; the others never do.
        assert!(sees(hook::WH_KEYBOARD_LL, None) && sees(hook::WH_KEYBOARD, user32));
        assert!(!sees(WNDPROC, temp) && !sees(hook::WH_MOUSE_LL, temp) && !sees(12, temp));
        // What counts as a module of Windows.
        assert!(is_system_module(r"c:\windows\syswow64\imm32.dll"));
        assert!(is_system_module(r"\\?\C:\Windows\System32\msctf.dll"));
        assert!(is_system_module("C:/Windows/System32/user32.dll"));
        assert!(!is_system_module(r"C:\Windows\System32\spool\drivers\color\k.dll"), "a subdirectory");
        assert!(!is_system_module(r"D:\Windows\System32\k.dll"), "another drive");
        assert!(!is_system_module(r"C:\Users\x\Windows\System32\k.dll"));
        assert!(!is_system_module(r"C:\Windows\System32\"), "no file");
        assert!(!is_system_module(r"C:\Windows\k.dll"));
        // The capability follows the call.
        let call = |hook_type: i32, module: Option<&str>| ObservationKind::WindowsHook {
            process: ProcessKey::new(4, 1),
            hook_type,
            module: module.map(str::to_string),
            succeeded: true,
            repeats: None,
        };
        assert_eq!(call(hook::WH_CBT, temp).capability(), Some(Capability::KbdHook));
        assert_eq!(call(hook::WH_CBT, user32).capability(), None);
        assert_eq!(call(hook::WH_CBT, None).capability(), None);
    }
}
