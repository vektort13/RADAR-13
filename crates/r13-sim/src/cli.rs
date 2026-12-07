//! Command line of `r13-sim`: `r13-sim <scenario> [options]`.
//!
//! # Grammar
//!
//! * The first argument is the scenario name (or `--help` / `-h`).
//! * Options follow in any order, as `--name value` or `--name=value`;
//!   flags are `--name`. An option given twice, an unknown option, a stray
//!   positional argument or a value outside its documented range is a usage
//!   error: nothing is performed, nothing is printed on stdout and the
//!   process exits with code 2.
//! * `--time-limit-ms N` and `--verbose` are accepted by every scenario.
//!
//! # Limits checked here
//!
//! Every numeric option has a hard range (see [`crate::limits`]). A request
//! that could not finish inside the time limit even in the best case
//! (`--hold-ms`, `short-lived --ms`, `net-connect --timeout-ms`, or
//! `kbd-poll` with `(calls - 1) x interval`) is refused up front instead of
//! being started and then cut short. The rule is "needed < time limit".
//!
//! Scenarios that start a child process (`clip-isolated`, `clip-relay`,
//! `all-clipboard`, `short-lived`) need more: the child is given the
//! parent's remaining time minus [`limits::CHILD_TIME_MARGIN_MS`] and no
//! process accepts a limit below [`limits::MIN_TIME_LIMIT_MS`]. They are
//! refused unless `--time-limit-ms` is larger than
//! [`limits::CHILD_SCENARIO_MIN_TIME_MS`] (plus `--ms` for `short-lived`).
//!
//! At most [`limits::MAX_ARGS`] arguments of at most
//! [`limits::MAX_ARG_BYTES`] bytes each are accepted, and they must be valid
//! Unicode.
//!
//! The scenarios whose names start with `__` are the child roles the public
//! scenarios spawn; they are listed by `--help` and are safe to start by
//! hand (each moves itself to a private window station before it touches a
//! clipboard), but their output is the internal parent/child protocol, not
//! the report.

use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;

use crate::limits;
use crate::names;

/// What the command line asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// `--help`: print [`help_text`] and exit 0.
    Help,
    /// Run one scenario.
    Run(RunConfig),
}

/// One scenario with the options common to all of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    /// The scenario and its own options.
    pub command: Command,
    /// Overall hard time limit in milliseconds
    /// ([`limits::MIN_TIME_LIMIT_MS`]..=[`limits::MAX_TIME_LIMIT_MS`]).
    pub time_limit_ms: u32,
    /// Print human-readable progress on stderr.
    pub verbose: bool,
}

/// One operation of `clip-isolated --ops`. All of them run on the clipboard
/// of a private window station, never on the user's clipboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClipOp {
    /// `OpenClipboard(window)`, `EmptyClipboard`, `CloseClipboard`.
    Empty,
    /// `OpenClipboard(window)`, `EmptyClipboard`,
    /// `SetClipboardData(CF_UNICODETEXT, "RADAR13-LAB")`, `CloseClipboard`.
    WriteText,
    /// As `WriteText`, but `SetClipboardData(CF_UNICODETEXT, NULL)`: the text
    /// is supplied later by the window's `WM_RENDERFORMAT` handler.
    WriteDelayed,
    /// `OpenClipboard(NULL)`, `GetClipboardData(CF_UNICODETEXT)`, `CloseClipboard`.
    /// The data is compared with the constant and only the verdict is reported.
    ReadText,
    /// `OpenClipboard(NULL)`, `GetClipboardData` of the never-written format,
    /// `CloseClipboard`: a read that fails.
    ReadMissing,
    /// `OpenClipboard(NULL)`, two `GetClipboardData(CF_UNICODETEXT)` calls,
    /// `CloseClipboard`: two reads inside one open/close pair.
    ReadTwice,
}

impl ClipOp {
    /// Every operation, in documentation order.
    pub const ALL: [ClipOp; 6] = [
        ClipOp::Empty,
        ClipOp::WriteText,
        ClipOp::WriteDelayed,
        ClipOp::ReadText,
        ClipOp::ReadMissing,
        ClipOp::ReadTwice,
    ];

    /// The spelling used on the command line and in the report.
    pub const fn as_str(self) -> &'static str {
        match self {
            ClipOp::Empty => "empty",
            ClipOp::WriteText => "write-text",
            ClipOp::WriteDelayed => "write-delayed",
            ClipOp::ReadText => "read-text",
            ClipOp::ReadMissing => "read-missing",
            ClipOp::ReadTwice => "read-twice",
        }
    }

    fn from_cli(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.as_str() == text)
    }
}

/// How the private window station is obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StationMode {
    /// Try `Named`; if Windows refuses with `ERROR_ACCESS_DENIED` (the caller
    /// is not an administrator), fall back to `LogonSession`.
    Auto,
    /// `CreateWindowStationW` with a unique name. Needs an administrator token.
    Named,
    /// `CreateWindowStationW` without a name: Windows forms the name from the
    /// logon session identifier. Never the interactive station, but not
    /// exclusive: every process of that logon session that asks for an
    /// unnamed station gets the same one, including simulators running at
    /// the same time.
    LogonSession,
}

impl StationMode {
    /// The spelling used on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            StationMode::Auto => "auto",
            StationMode::Named => "named",
            StationMode::LogonSession => "logon-session",
        }
    }

    fn from_cli(text: &str) -> Option<Self> {
        [StationMode::Auto, StationMode::Named, StationMode::LogonSession].into_iter().find(|m| m.as_str() == text)
    }
}

/// Hook type of `kbd-hook --type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookType {
    /// `WH_KEYBOARD_LL` (13): global low-level keyboard hook, runs in this process.
    Ll,
    /// `WH_KEYBOARD` (2): installed for this thread only.
    Keyboard,
    /// `WH_GETMESSAGE` (3): installed for this thread only.
    GetMessage,
    /// `WH_MOUSE_LL` (14): global low-level mouse hook, runs in this process.
    MouseLl,
}

impl HookType {
    /// Every hook type, in documentation order.
    pub const ALL: [HookType; 4] = [HookType::Ll, HookType::Keyboard, HookType::GetMessage, HookType::MouseLl];

    /// The spelling used on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            HookType::Ll => "ll",
            HookType::Keyboard => "keyboard",
            HookType::GetMessage => "getmessage",
            HookType::MouseLl => "mouse-ll",
        }
    }

    /// The `idHook` value passed to `SetWindowsHookExW`.
    pub const fn id(self) -> i32 {
        match self {
            HookType::Keyboard => 2,
            HookType::GetMessage => 3,
            HookType::Ll => 13,
            HookType::MouseLl => 14,
        }
    }

    /// The Windows SDK name of the hook type.
    pub const fn win_name(self) -> &'static str {
        match self {
            HookType::Keyboard => "WH_KEYBOARD",
            HookType::GetMessage => "WH_GETMESSAGE",
            HookType::Ll => "WH_KEYBOARD_LL",
            HookType::MouseLl => "WH_MOUSE_LL",
        }
    }

    /// Low-level hooks are system-wide (`dwThreadId` 0) but always run in the
    /// installing process; the other two are installed for the simulator's
    /// own thread, so no module is loaded into any other process either way.
    pub const fn is_low_level(self) -> bool {
        matches!(self, HookType::Ll | HookType::MouseLl)
    }

    fn from_cli(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == text)
    }
}

/// Which guaranteed-to-fail `SetWindowsHookExW` call `kbd-hook-fail` makes.
/// Both pass the simulator's own thread id, so even an unexpected success
/// could not be a system-wide hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookFailMode {
    /// A hook type that does not exist ([`limits::INVALID_HOOK_ID`]);
    /// expected error `ERROR_INVALID_HOOK_FILTER` (1426).
    InvalidId,
    /// `WH_KEYBOARD_LL` with a thread id, which low-level hooks do not
    /// accept; expected error `ERROR_GLOBAL_ONLY_HOOK` (1429).
    GlobalOnly,
}

impl HookFailMode {
    /// The spelling used on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            HookFailMode::InvalidId => "invalid-id",
            HookFailMode::GlobalOnly => "global-only",
        }
    }

    fn from_cli(text: &str) -> Option<Self> {
        [HookFailMode::InvalidId, HookFailMode::GlobalOnly].into_iter().find(|m| m.as_str() == text)
    }
}

/// Key-state API of `kbd-poll --api`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PollApi {
    /// `GetAsyncKeyState`.
    Async,
    /// `GetKeyState`.
    KeyState,
    /// `GetKeyboardState` (all 256 keys at once; `--vk` does not apply).
    KeyboardState,
}

impl PollApi {
    /// Every API, in documentation order.
    pub const ALL: [PollApi; 3] = [PollApi::Async, PollApi::KeyState, PollApi::KeyboardState];

    /// The spelling used on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            PollApi::Async => "async",
            PollApi::KeyState => "keystate",
            PollApi::KeyboardState => "keyboardstate",
        }
    }

    /// The Win32 function name, as written in the report.
    pub const fn api_name(self) -> &'static str {
        match self {
            PollApi::Async => "GetAsyncKeyState",
            PollApi::KeyState => "GetKeyState",
            PollApi::KeyboardState => "GetKeyboardState",
        }
    }

    fn from_cli(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == text)
    }
}

/// Which virtual keys `kbd-poll` asks about. The answers are discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VkSet {
    /// `VK_F24` (0x87): a key no keyboard has.
    F24,
    /// `VK_SHIFT` (0x10).
    Shift,
    /// `'A'..='Z'` (0x41..=0x5A), one key per call, cycling: the pattern of a
    /// polling key logger.
    Letters,
}

impl VkSet {
    /// The spelling used on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            VkSet::F24 => "f24",
            VkSet::Shift => "shift",
            VkSet::Letters => "letters",
        }
    }

    /// The virtual-key code passed by call number `index` (0-based).
    pub const fn vk_for_call(self, index: u32) -> i32 {
        match self {
            VkSet::F24 => 0x87,
            VkSet::Shift => 0x10,
            VkSet::Letters => 0x41 + (index % 26) as i32,
        }
    }

    fn from_cli(text: &str) -> Option<Self> {
        [VkSet::F24, VkSet::Shift, VkSet::Letters].into_iter().find(|v| v.as_str() == text)
    }
}

/// A child role: what a process spawned by a public scenario does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChildRole {
    /// `__clip-isolated`: create a private station, run the operations there.
    ClipIsolated {
        /// Operations, in order.
        ops: Vec<ClipOp>,
        /// How to obtain the private station.
        station: StationMode,
    },
    /// `__clip-owner`: create a private station, write the constant text,
    /// stay alive as clipboard owner until told to exit.
    ClipOwner {
        /// How to obtain the private station.
        station: StationMode,
        /// `--delayed`: announce the text with delayed rendering and render
        /// it (the constant) when a reader asks.
        delayed: bool,
    },
    /// `__clip-reader`: join an existing private station by name, read when told to.
    ClipReader {
        /// Station name; satisfies [`names::is_private_station_name`].
        station_name: String,
        /// Desktop name; satisfies [`names::is_private_desktop_name`].
        desktop_name: String,
        /// `--ansi`: after the text, also request `CF_TEXT` (handle only),
        /// which Windows synthesizes from the `CF_UNICODETEXT` on the station.
        ansi: bool,
    },
    /// `__sleep`: exit after the given number of milliseconds.
    Sleep {
        /// Milliseconds to stay alive after `main` starts (0..=1000).
        ms: u32,
    },
}

/// A scenario with its options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `clip-read-locale`.
    ClipReadLocale,
    /// `clip-read-missing`.
    ClipReadMissing,
    /// `clip-probe-noread`.
    ClipProbeNoRead,
    /// `clip-isolated --ops <list> [--station auto|named|logon-session]`.
    ClipIsolated {
        /// Operations, in order (1..=[`limits::MAX_CLIP_OPS`]).
        ops: Vec<ClipOp>,
        /// How the child obtains the private station.
        station: StationMode,
    },
    /// `clip-relay [--owner-exits | --owner-delayed] [--reader-ansi] [--station ...]`.
    ClipRelay {
        /// The owner process exits before the reader reads.
        owner_exits: bool,
        /// The owner uses delayed rendering and renders for the reader.
        owner_delayed: bool,
        /// The reader also requests `CF_TEXT`: a read with format conversion.
        reader_ansi: bool,
        /// How the owner child obtains the private station.
        station: StationMode,
    },
    /// `kbd-hook --type T [--hold-ms N]`.
    KbdHook {
        /// Hook type.
        hook: HookType,
        /// How long the hook stays installed (0..=[`limits::MAX_HOLD_MS`]).
        hold_ms: u32,
    },
    /// `kbd-hook-fail [--mode invalid-id|global-only]`.
    KbdHookFail {
        /// Which failing call to make.
        mode: HookFailMode,
    },
    /// `kbd-raw [--sink] [--hold-ms N]`.
    KbdRaw {
        /// Register with `RIDEV_INPUTSINK`.
        sink: bool,
        /// How long the registration stays (0..=[`limits::MAX_HOLD_MS`]).
        hold_ms: u32,
    },
    /// `kbd-poll [--api A] [--vk V] [--calls N] [--interval-us U] [--with-window]`.
    KbdPoll {
        /// Which function is called.
        api: PollApi,
        /// Which keys are asked about (ignored by `GetKeyboardState`).
        vk: VkSet,
        /// Number of calls (1..=[`limits::MAX_POLL_CALLS`]).
        calls: u32,
        /// Pause between call starts in microseconds (0 = tight loop).
        interval_us: u32,
        /// Create a hidden top-level window first, making the caller a GUI thread.
        with_window: bool,
    },
    /// `hotkey`.
    Hotkey,
    /// `short-lived [--ms N]`.
    ShortLived {
        /// Lifetime requested from the child (0..=[`limits::MAX_SHORT_LIVED_MS`]).
        ms: u32,
    },
    /// `net-connect [--addr A] --port P [--timeout-ms T]`.
    NetConnect {
        /// Literal IP address (no name resolution is ever performed).
        addr: IpAddr,
        /// TCP port, 1..=65535.
        port: u16,
        /// Connect timeout in milliseconds.
        timeout_ms: u32,
    },
    /// `all-keyboard`.
    AllKeyboard,
    /// `all-clipboard`.
    AllClipboard,
    /// One of the `__` child roles.
    Child(ChildRole),
}

impl Command {
    /// The scenario name: the first command-line argument and the value of
    /// `scenario` in the report.
    pub const fn name(&self) -> &'static str {
        match self {
            Command::ClipReadLocale => "clip-read-locale",
            Command::ClipReadMissing => "clip-read-missing",
            Command::ClipProbeNoRead => "clip-probe-noread",
            Command::ClipIsolated { .. } => "clip-isolated",
            Command::ClipRelay { .. } => "clip-relay",
            Command::KbdHook { .. } => "kbd-hook",
            Command::KbdHookFail { .. } => "kbd-hook-fail",
            Command::KbdRaw { .. } => "kbd-raw",
            Command::KbdPoll { .. } => "kbd-poll",
            Command::Hotkey => "hotkey",
            Command::ShortLived { .. } => "short-lived",
            Command::NetConnect { .. } => "net-connect",
            Command::AllKeyboard => "all-keyboard",
            Command::AllClipboard => "all-clipboard",
            Command::Child(ChildRole::ClipIsolated { .. }) => "__clip-isolated",
            Command::Child(ChildRole::ClipOwner { .. }) => "__clip-owner",
            Command::Child(ChildRole::ClipReader { .. }) => "__clip-reader",
            Command::Child(ChildRole::Sleep { .. }) => "__sleep",
        }
    }
}

/// Why a command line was refused. Nothing was performed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageError {
    /// No scenario name was given.
    NoCommand,
    /// The first argument is not a scenario name.
    UnknownCommand(String),
    /// The scenario does not have this option.
    UnknownOption {
        /// Scenario name.
        command: &'static str,
        /// The offending argument (shortened).
        option: String,
    },
    /// An option that needs a value was the last argument.
    MissingValue {
        /// Option name.
        option: &'static str,
    },
    /// A flag was given as `--flag=value`.
    UnexpectedValue {
        /// Option name.
        option: &'static str,
    },
    /// An option was given more than once.
    Duplicate {
        /// Option name.
        option: &'static str,
    },
    /// The value is not of the documented form or range.
    Invalid {
        /// Option name.
        option: &'static str,
        /// The offending value (shortened).
        value: String,
        /// What would have been accepted.
        expected: &'static str,
    },
    /// The scenario needs an option that was not given.
    MissingOption {
        /// Scenario name.
        command: &'static str,
        /// Option name.
        option: &'static str,
    },
    /// The request cannot finish inside the time limit even in the best case.
    ExceedsTimeLimit {
        /// Minimal duration of the request in milliseconds.
        needed_ms: u64,
        /// The time limit in force.
        time_limit_ms: u32,
    },
    /// More than [`limits::MAX_ARGS`] arguments.
    TooManyArguments,
    /// An argument longer than [`limits::MAX_ARG_BYTES`] bytes.
    ArgumentTooLong,
    /// An argument that is not valid Unicode.
    NotUnicode,
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsageError::NoCommand => write!(f, "no scenario given"),
            UsageError::UnknownCommand(name) => write!(f, "unknown scenario '{name}'"),
            UsageError::UnknownOption { command, option } => write!(f, "'{command}' has no option '{option}'"),
            UsageError::MissingValue { option } => write!(f, "option '{option}' needs a value"),
            UsageError::UnexpectedValue { option } => write!(f, "option '{option}' is a flag and takes no value"),
            UsageError::Duplicate { option } => write!(f, "option '{option}' given more than once"),
            UsageError::Invalid { option, value, expected } => {
                write!(f, "invalid value '{value}' for '{option}': expected {expected}")
            }
            UsageError::MissingOption { command, option } => write!(f, "'{command}' needs '{option}'"),
            UsageError::ExceedsTimeLimit { needed_ms, time_limit_ms } => write!(
                f,
                "the request needs at least {needed_ms} ms but the time limit is {time_limit_ms} ms (see --time-limit-ms)"
            ),
            UsageError::TooManyArguments => write!(f, "more than {} arguments", limits::MAX_ARGS),
            UsageError::ArgumentTooLong => write!(f, "an argument is longer than {} bytes", limits::MAX_ARG_BYTES),
            UsageError::NotUnicode => write!(f, "an argument is not valid Unicode"),
        }
    }
}

impl std::error::Error for UsageError {}

/// Public scenarios with their one-line descriptions, in `--help` order.
pub const SCENARIOS: &[(&str, &str)] = &[
    ("clip-read-locale", "interactive station: OpenClipboard(NULL), GetClipboardData(CF_LOCALE), CloseClipboard"),
    (
        "clip-read-missing",
        "interactive station: GetClipboardData of a never-written registered format (a read that fails)",
    ),
    (
        "clip-probe-noread",
        "interactive station: clipboard APIs that read no data (open/close, availability, count, sequence, listener)",
    ),
    (
        "clip-isolated",
        "private station child: --ops LIST from empty,write-text,write-delayed,read-text,read-missing,read-twice [--station auto|named|logon-session]",
    ),
    (
        "clip-relay",
        "private station: child A writes \"RADAR13-LAB\" and owns it, child B reads it [--owner-exits: A exits first | --owner-delayed: A renders on demand] [--reader-ansi: B also asks for CF_TEXT, a conversion] [--station MODE]",
    ),
    ("kbd-hook", "no-op SetWindowsHookEx: --type ll|keyboard|getmessage|mouse-ll [--hold-ms 0..1000], then unhook"),
    ("kbd-hook-fail", "a SetWindowsHookEx call that fails harmlessly [--mode invalid-id|global-only]"),
    ("kbd-raw", "Raw Input keyboard registration on a message-only window [--sink] [--hold-ms 0..1000], then removal"),
    (
        "kbd-poll",
        "key-state polling, results discarded: [--api async|keystate|keyboardstate] [--vk f24|shift|letters] [--calls N] [--interval-us U] [--with-window]",
    ),
    ("hotkey", "RegisterHotKey(NULL, id, CTRL|ALT|SHIFT|NOREPEAT, VK_F24), then UnregisterHotKey"),
    ("short-lived", "spawn a child of itself that exits after --ms 0..1000; report its pid and creation time"),
    (
        "net-connect",
        "one TCP connect attempt: [--addr IP, default 127.0.0.1] --port P [--timeout-ms T]; no data is sent",
    ),
    ("all-keyboard", "the safe defaults of every keyboard scenario, in sequence"),
    ("all-clipboard", "the safe defaults of every clipboard scenario, in sequence"),
];

/// Child roles with their one-line descriptions.
pub const CHILD_ROLES: &[(&str, &str)] = &[
    ("__clip-isolated", "child of clip-isolated"),
    ("__clip-owner", "child A of clip-relay"),
    ("__clip-reader", "child B of clip-relay"),
    ("__sleep", "child of short-lived"),
];

/// The text printed by `--help`.
pub fn help_text() -> String {
    let mut out = String::new();
    out.push_str("r13-sim - RADAR-13 laboratory behaviour simulators.\n");
    out.push_str("Harmless by construction: captures nothing, stores nothing, writes only to stdout.\n\n");
    out.push_str("USAGE\n  r13-sim <scenario> [options] [--time-limit-ms N] [--verbose]\n\nSCENARIOS\n");
    for (name, about) in SCENARIOS {
        out.push_str(&format!("  {name:<18} {about}\n"));
    }
    out.push_str("\nOPTIONS OF EVERY SCENARIO\n");
    out.push_str(&format!(
        "  --time-limit-ms N  hard overall limit, {}..{} ms, default {}\n",
        limits::MIN_TIME_LIMIT_MS,
        limits::MAX_TIME_LIMIT_MS,
        limits::DEFAULT_TIME_LIMIT_MS
    ));
    out.push_str(&format!(
        "                     (scenarios that start a child process need more than {} ms, short-lived more than {} + --ms)\n",
        limits::CHILD_SCENARIO_MIN_TIME_MS,
        limits::CHILD_SCENARIO_MIN_TIME_MS
    ));
    out.push_str("  --verbose          human-readable progress on stderr\n");
    out.push_str("\nPRIVATE STATION (--station MODE of clip-isolated and clip-relay)\n");
    out.push_str(
        "  auto               named, falling back to logon-session when Windows denies a named station (default)\n",
    );
    out.push_str("  named              a station with a unique name; needs an administrator token\n");
    out.push_str("  logon-session      the station Windows names after the logon session; shared by concurrent runs\n");
    out.push_str("\nOUTPUT\n");
    out.push_str("  Exactly one JSON object on stdout: scenario, pid, process_created_filetime,\n");
    out.push_str("  started_utc_ms, finished_utc_ms, steps[], children[], interactive_clipboard_unchanged, notes[].\n");
    out.push_str("\nEXIT CODES\n");
    out.push_str("  0  performed what was asked\n");
    out.push_str("  1  ran, but a step did not have the outcome the scenario is defined by (see steps and notes)\n");
    out.push_str("  2  usage error (nothing performed, nothing on stdout)\n");
    out.push_str("  3  time limit exceeded (cleaned up)\n");
    out.push_str("  4  the simulator itself failed (child process, protocol, stdout)\n");
    out.push_str("\nINTERNAL (spawned by the scenarios above; they print protocol lines, not the report)\n");
    for (name, about) in CHILD_ROLES {
        out.push_str(&format!("  {name:<18} {about}\n"));
    }
    out
}

/// Shortens user input before it is echoed in an error message.
fn shorten(text: &str) -> String {
    const KEEP: usize = 48;
    if text.chars().count() <= KEEP {
        text.to_string()
    } else {
        let mut cut: String = text.chars().take(KEEP).collect();
        cut.push_str("...");
        cut
    }
}

/// Declaration of one option of a scenario.
#[derive(Clone, Copy)]
struct OptSpec {
    name: &'static str,
    takes_value: bool,
}

const fn valued(name: &'static str) -> OptSpec {
    OptSpec { name, takes_value: true }
}

const fn flag(name: &'static str) -> OptSpec {
    OptSpec { name, takes_value: false }
}

const GLOBAL_OPTS: [OptSpec; 2] = [valued("--time-limit-ms"), flag("--verbose")];
const NO_OPTS: &[OptSpec] = &[];
const OPS_STATION_OPTS: &[OptSpec] = &[valued("--ops"), valued("--station")];
const RELAY_OPTS: &[OptSpec] =
    &[flag("--owner-exits"), flag("--owner-delayed"), flag("--reader-ansi"), valued("--station")];
const OWNER_OPTS: &[OptSpec] = &[valued("--station"), flag("--delayed")];
const HOOK_OPTS: &[OptSpec] = &[valued("--type"), valued("--hold-ms")];
const HOOK_FAIL_OPTS: &[OptSpec] = &[valued("--mode")];
const RAW_OPTS: &[OptSpec] = &[flag("--sink"), valued("--hold-ms")];
const POLL_OPTS: &[OptSpec] =
    &[valued("--api"), valued("--vk"), valued("--calls"), valued("--interval-us"), flag("--with-window")];
const MS_OPTS: &[OptSpec] = &[valued("--ms")];
const NET_OPTS: &[OptSpec] = &[valued("--addr"), valued("--port"), valued("--timeout-ms")];
const READER_OPTS: &[OptSpec] = &[valued("--station-name"), valued("--desktop-name"), flag("--ansi")];

/// Options found on the command line, by declared name.
struct Collected {
    command: &'static str,
    found: Vec<(&'static str, Option<String>)>,
    help: bool,
}

impl Collected {
    fn flag(&self, name: &'static str) -> bool {
        self.found.iter().any(|(n, _)| *n == name)
    }

    fn value(&self, name: &'static str) -> Option<&str> {
        self.found.iter().find(|(n, _)| *n == name).and_then(|(_, v)| v.as_deref())
    }

    fn required(&self, name: &'static str) -> Result<&str, UsageError> {
        self.value(name).ok_or(UsageError::MissingOption { command: self.command, option: name })
    }

    fn number(
        &self,
        name: &'static str,
        default: u32,
        min: u32,
        max: u32,
        expected: &'static str,
    ) -> Result<u32, UsageError> {
        match self.value(name) {
            None => Ok(default),
            Some(text) => parse_u32(name, text, min, max, expected),
        }
    }
}

fn parse_u32(option: &'static str, text: &str, min: u32, max: u32, expected: &'static str) -> Result<u32, UsageError> {
    let invalid = || UsageError::Invalid { option, value: shorten(text), expected };
    // `u32::from_str` accepts a leading '+'; the documented form is digits only.
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let value: u32 = text.parse().map_err(|_| invalid())?;
    if value < min || value > max {
        return Err(invalid());
    }
    Ok(value)
}

fn collect(command: &'static str, rest: &[&str], own: &[OptSpec]) -> Result<Collected, UsageError> {
    let mut out = Collected { command, found: Vec::new(), help: false };
    let mut index = 0;
    while let Some(arg) = rest.get(index).copied() {
        index += 1;
        if arg == "--help" || arg == "-h" {
            out.help = true;
            continue;
        }
        let (name, inline_value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg, None),
        };
        let Some(spec) = own.iter().chain(GLOBAL_OPTS.iter()).find(|s| s.name == name) else {
            return Err(UsageError::UnknownOption { command, option: shorten(arg) });
        };
        if out.found.iter().any(|(n, _)| *n == spec.name) {
            return Err(UsageError::Duplicate { option: spec.name });
        }
        let value = if spec.takes_value {
            match inline_value {
                Some(value) => Some(value.to_string()),
                None => {
                    let Some(next) = rest.get(index).copied() else {
                        return Err(UsageError::MissingValue { option: spec.name });
                    };
                    index += 1;
                    Some(next.to_string())
                }
            }
        } else {
            if inline_value.is_some() {
                return Err(UsageError::UnexpectedValue { option: spec.name });
            }
            None
        };
        out.found.push((spec.name, value));
    }
    Ok(out)
}

fn parse_ops(text: &str) -> Result<Vec<ClipOp>, UsageError> {
    const EXPECTED: &str =
        "1..32 comma-separated operations from empty,write-text,write-delayed,read-text,read-missing,read-twice";
    let invalid = || UsageError::Invalid { option: "--ops", value: shorten(text), expected: EXPECTED };
    let mut ops = Vec::new();
    for part in text.split(',') {
        if ops.len() >= limits::MAX_CLIP_OPS {
            return Err(invalid());
        }
        ops.push(ClipOp::from_cli(part).ok_or_else(invalid)?);
    }
    if ops.is_empty() {
        return Err(invalid());
    }
    Ok(ops)
}

fn parse_station_mode(opts: &Collected) -> Result<StationMode, UsageError> {
    match opts.value("--station") {
        None => Ok(StationMode::Auto),
        Some(text) => StationMode::from_cli(text).ok_or(UsageError::Invalid {
            option: "--station",
            value: shorten(text),
            expected: "auto, named or logon-session",
        }),
    }
}

fn hold_ms(opts: &Collected) -> Result<u32, UsageError> {
    opts.number("--hold-ms", limits::DEFAULT_HOLD_MS, 0, limits::MAX_HOLD_MS, "0..1000 (milliseconds)")
}

fn must_fit(needed_ms: u64, time_limit_ms: u32) -> Result<(), UsageError> {
    if needed_ms >= u64::from(time_limit_ms) {
        Err(UsageError::ExceedsTimeLimit { needed_ms, time_limit_ms })
    } else {
        Ok(())
    }
}

/// As [`must_fit`], for a scenario that starts a child process which itself
/// needs `child_work_ms`: the child is given the parent's remaining time
/// minus [`limits::CHILD_TIME_MARGIN_MS`] and accepts no limit below
/// [`limits::MIN_TIME_LIMIT_MS`].
fn must_fit_with_child(child_work_ms: u32, time_limit_ms: u32) -> Result<(), UsageError> {
    must_fit(u64::from(child_work_ms) + u64::from(limits::CHILD_SCENARIO_MIN_TIME_MS), time_limit_ms)
}

/// Parses the arguments that follow the program name.
///
/// Guarantees: never panics, whatever the input; on `Ok(Invocation::Run)`
/// every numeric field is inside the range its documentation states, the
/// operation list is non-empty and bounded, and names received by the
/// `__clip-reader` role have the shape of a private station.
///
/// Not guaranteed: that the scenario will succeed (that depends on the
/// system), or that a listed station exists.
pub fn parse<S: AsRef<str>>(args: &[S]) -> Result<Invocation, UsageError> {
    if args.len() > limits::MAX_ARGS {
        return Err(UsageError::TooManyArguments);
    }
    if args.iter().any(|a| a.as_ref().len() > limits::MAX_ARG_BYTES) {
        return Err(UsageError::ArgumentTooLong);
    }
    let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let Some((first, rest)) = args.split_first() else {
        return Err(UsageError::NoCommand);
    };
    let first = *first;
    if first == "--help" || first == "-h" || first == "help" {
        return Ok(Invocation::Help);
    }

    // Each arm: (static name, own options, builder).
    type Build = fn(&Collected, u32) -> Result<Command, UsageError>;
    let (name, own, build): (&'static str, &[OptSpec], Build) = match first {
        "clip-read-locale" => ("clip-read-locale", NO_OPTS, |_, _| Ok(Command::ClipReadLocale)),
        "clip-read-missing" => ("clip-read-missing", NO_OPTS, |_, _| Ok(Command::ClipReadMissing)),
        "clip-probe-noread" => ("clip-probe-noread", NO_OPTS, |_, _| Ok(Command::ClipProbeNoRead)),
        "clip-isolated" => ("clip-isolated", OPS_STATION_OPTS, |o, limit| {
            let command =
                Command::ClipIsolated { ops: parse_ops(o.required("--ops")?)?, station: parse_station_mode(o)? };
            must_fit_with_child(0, limit)?;
            Ok(command)
        }),
        "clip-relay" => ("clip-relay", RELAY_OPTS, |o, limit| {
            let command = Command::ClipRelay {
                owner_exits: o.flag("--owner-exits"),
                owner_delayed: o.flag("--owner-delayed"),
                reader_ansi: o.flag("--reader-ansi"),
                station: parse_station_mode(o)?,
            };
            if o.flag("--owner-exits") && o.flag("--owner-delayed") {
                return Err(UsageError::Invalid {
                    option: "--owner-delayed",
                    value: "--owner-exits".to_string(),
                    expected: "not together with --owner-exits (a format never rendered disappears with its owner)",
                });
            }
            must_fit_with_child(0, limit)?;
            Ok(command)
        }),
        "kbd-hook" => ("kbd-hook", HOOK_OPTS, |o, limit| {
            let text = o.required("--type")?;
            let hook = HookType::from_cli(text).ok_or(UsageError::Invalid {
                option: "--type",
                value: shorten(text),
                expected: "ll, keyboard, getmessage or mouse-ll",
            })?;
            let hold_ms = hold_ms(o)?;
            must_fit(u64::from(hold_ms), limit)?;
            Ok(Command::KbdHook { hook, hold_ms })
        }),
        "kbd-hook-fail" => ("kbd-hook-fail", HOOK_FAIL_OPTS, |o, _| {
            let mode = match o.value("--mode") {
                None => HookFailMode::InvalidId,
                Some(text) => HookFailMode::from_cli(text).ok_or(UsageError::Invalid {
                    option: "--mode",
                    value: shorten(text),
                    expected: "invalid-id or global-only",
                })?,
            };
            Ok(Command::KbdHookFail { mode })
        }),
        "kbd-raw" => ("kbd-raw", RAW_OPTS, |o, limit| {
            let hold_ms = hold_ms(o)?;
            must_fit(u64::from(hold_ms), limit)?;
            Ok(Command::KbdRaw { sink: o.flag("--sink"), hold_ms })
        }),
        "kbd-poll" => ("kbd-poll", POLL_OPTS, |o, limit| {
            let api = match o.value("--api") {
                None => PollApi::Async,
                Some(text) => PollApi::from_cli(text).ok_or(UsageError::Invalid {
                    option: "--api",
                    value: shorten(text),
                    expected: "async, keystate or keyboardstate",
                })?,
            };
            let vk = match o.value("--vk") {
                None => VkSet::F24,
                Some(text) => VkSet::from_cli(text).ok_or(UsageError::Invalid {
                    option: "--vk",
                    value: shorten(text),
                    expected: "f24, shift or letters",
                })?,
            };
            let calls = o.number("--calls", limits::DEFAULT_POLL_CALLS, 1, limits::MAX_POLL_CALLS, "1..500000")?;
            let interval_us = o.number(
                "--interval-us",
                limits::DEFAULT_POLL_INTERVAL_US,
                0,
                limits::MAX_POLL_INTERVAL_US,
                "0..1000000 (microseconds)",
            )?;
            // The last call starts (calls - 1) intervals after the first.
            let needed_us = u64::from(calls - 1) * u64::from(interval_us);
            must_fit(needed_us / 1_000, limit)?;
            Ok(Command::KbdPoll { api, vk, calls, interval_us, with_window: o.flag("--with-window") })
        }),
        "hotkey" => ("hotkey", NO_OPTS, |_, _| Ok(Command::Hotkey)),
        "short-lived" => ("short-lived", MS_OPTS, |o, limit| {
            let ms = o.number(
                "--ms",
                limits::DEFAULT_SHORT_LIVED_MS,
                0,
                limits::MAX_SHORT_LIVED_MS,
                "0..1000 (milliseconds)",
            )?;
            must_fit_with_child(ms, limit)?;
            Ok(Command::ShortLived { ms })
        }),
        "net-connect" => ("net-connect", NET_OPTS, |o, limit| {
            let addr = match o.value("--addr") {
                None => IpAddr::from([127, 0, 0, 1]),
                Some(text) => text.parse::<IpAddr>().map_err(|_| UsageError::Invalid {
                    option: "--addr",
                    value: shorten(text),
                    expected: "a literal IPv4 or IPv6 address (host names are never resolved)",
                })?,
            };
            let port = parse_u32("--port", o.required("--port")?, 1, 65_535, "1..65535")?;
            let timeout_ms = o.number(
                "--timeout-ms",
                limits::DEFAULT_CONNECT_TIMEOUT_MS.min(limit.saturating_sub(1)),
                1,
                limits::MAX_TIME_LIMIT_MS,
                "1..60000 (milliseconds)",
            )?;
            must_fit(u64::from(timeout_ms), limit)?;
            // The range check above makes the conversion lossless.
            Ok(Command::NetConnect { addr, port: u16::try_from(port).unwrap_or(u16::MAX), timeout_ms })
        }),
        "all-keyboard" => ("all-keyboard", NO_OPTS, |_, _| Ok(Command::AllKeyboard)),
        "all-clipboard" => ("all-clipboard", NO_OPTS, |_, limit| {
            must_fit_with_child(0, limit)?;
            Ok(Command::AllClipboard)
        }),
        "__clip-isolated" => ("__clip-isolated", OPS_STATION_OPTS, |o, _| {
            Ok(Command::Child(ChildRole::ClipIsolated {
                ops: parse_ops(o.required("--ops")?)?,
                station: parse_station_mode(o)?,
            }))
        }),
        "__clip-owner" => ("__clip-owner", OWNER_OPTS, |o, _| {
            Ok(Command::Child(ChildRole::ClipOwner { station: parse_station_mode(o)?, delayed: o.flag("--delayed") }))
        }),
        "__clip-reader" => ("__clip-reader", READER_OPTS, |o, _| {
            let station_name = o.required("--station-name")?;
            if !names::is_private_station_name(station_name) {
                return Err(UsageError::Invalid {
                    option: "--station-name",
                    value: shorten(station_name),
                    expected: "the name of a private station created by r13-sim (never WinSta0)",
                });
            }
            let desktop_name = o.required("--desktop-name")?;
            if !names::is_private_desktop_name(desktop_name) {
                return Err(UsageError::Invalid {
                    option: "--desktop-name",
                    value: shorten(desktop_name),
                    expected: "the desktop name r13-sim creates",
                });
            }
            Ok(Command::Child(ChildRole::ClipReader {
                station_name: station_name.to_string(),
                desktop_name: desktop_name.to_string(),
                ansi: o.flag("--ansi"),
            }))
        }),
        "__sleep" => ("__sleep", MS_OPTS, |o, limit| {
            let ms = o.number("--ms", 0, 0, limits::MAX_SHORT_LIVED_MS, "0..1000 (milliseconds)")?;
            must_fit(u64::from(ms), limit)?;
            Ok(Command::Child(ChildRole::Sleep { ms }))
        }),
        other => return Err(UsageError::UnknownCommand(shorten(other))),
    };

    let opts = collect(name, rest, own)?;
    if opts.help {
        return Ok(Invocation::Help);
    }
    let time_limit_ms = opts.number(
        "--time-limit-ms",
        limits::DEFAULT_TIME_LIMIT_MS,
        limits::MIN_TIME_LIMIT_MS,
        limits::MAX_TIME_LIMIT_MS,
        "100..60000 (milliseconds)",
    )?;
    let command = build(&opts, time_limit_ms)?;
    Ok(Invocation::Run(RunConfig { command, time_limit_ms, verbose: opts.flag("--verbose") }))
}

/// As [`parse`], for the raw process arguments (without the program name).
///
/// Stops reading the iterator after [`limits::MAX_ARGS`] + 1 items, so an
/// absurdly long command line is refused without being collected.
pub fn parse_os<I: IntoIterator<Item = OsString>>(args: I) -> Result<Invocation, UsageError> {
    let mut collected: Vec<String> = Vec::new();
    for arg in args.into_iter().take(limits::MAX_ARGS + 1) {
        match arg.into_string() {
            Ok(text) => collected.push(text),
            Err(_) => return Err(UsageError::NotUnicode),
        }
    }
    parse(&collected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<RunConfig, UsageError> {
        match parse(args)? {
            Invocation::Run(cfg) => Ok(cfg),
            Invocation::Help => panic!("unexpected help"),
        }
    }

    fn cmd(args: &[&str]) -> Command {
        run(args).unwrap_or_else(|e| panic!("{args:?}: {e}")).command
    }

    #[test]
    fn help_forms() {
        assert_eq!(parse(&["--help"]), Ok(Invocation::Help));
        assert_eq!(parse(&["-h"]), Ok(Invocation::Help));
        assert_eq!(parse(&["help"]), Ok(Invocation::Help));
        assert_eq!(parse(&["kbd-hook", "--help"]), Ok(Invocation::Help));
        // Help wins even when a required option is missing.
        assert_eq!(parse(&["net-connect", "-h"]), Ok(Invocation::Help));
    }

    #[test]
    fn help_lists_every_scenario_once() {
        let help = help_text();
        for (name, _) in SCENARIOS.iter().chain(CHILD_ROLES) {
            assert_eq!(help.matches(&format!("\n  {name} ")).count(), 1, "{name}");
        }
        assert_eq!(SCENARIOS.len(), 14);
    }

    #[test]
    fn every_listed_scenario_parses_and_reports_its_own_name() {
        for (name, _) in SCENARIOS {
            let extra: &[&str] = match *name {
                "clip-isolated" => &["--ops", "empty"],
                "kbd-hook" => &["--type", "ll"],
                "net-connect" => &["--port", "9"],
                _ => &[],
            };
            let mut args = vec![*name];
            args.extend_from_slice(extra);
            assert_eq!(cmd(&args).name(), *name);
        }
        assert_eq!(cmd(&["__sleep", "--ms", "5"]).name(), "__sleep");
        assert_eq!(cmd(&["__clip-owner"]).name(), "__clip-owner");
        assert_eq!(cmd(&["__clip-isolated", "--ops", "empty"]).name(), "__clip-isolated");
        assert_eq!(
            cmd(&["__clip-reader", "--station-name", "R13SIM-1-2", "--desktop-name", names::DESKTOP_NAME]).name(),
            "__clip-reader"
        );
    }

    #[test]
    fn no_command_and_unknown_command() {
        let none: [&str; 0] = [];
        assert_eq!(parse(&none), Err(UsageError::NoCommand));
        assert_eq!(parse(&["clip-steal"]), Err(UsageError::UnknownCommand("clip-steal".into())));
        assert_eq!(parse(&["--verbose"]), Err(UsageError::UnknownCommand("--verbose".into())));
    }

    #[test]
    fn defaults() {
        let cfg = run(&["kbd-poll"]).unwrap();
        assert_eq!(cfg.time_limit_ms, limits::DEFAULT_TIME_LIMIT_MS);
        assert!(!cfg.verbose);
        assert_eq!(
            cfg.command,
            Command::KbdPoll {
                api: PollApi::Async,
                vk: VkSet::F24,
                calls: limits::DEFAULT_POLL_CALLS,
                interval_us: limits::DEFAULT_POLL_INTERVAL_US,
                with_window: false
            }
        );
        assert_eq!(cmd(&["kbd-raw"]), Command::KbdRaw { sink: false, hold_ms: limits::DEFAULT_HOLD_MS });
        assert_eq!(cmd(&["short-lived"]), Command::ShortLived { ms: limits::DEFAULT_SHORT_LIVED_MS });
        assert_eq!(cmd(&["kbd-hook-fail"]), Command::KbdHookFail { mode: HookFailMode::InvalidId });
        assert_eq!(
            cmd(&["clip-relay"]),
            Command::ClipRelay {
                owner_exits: false,
                owner_delayed: false,
                reader_ansi: false,
                station: StationMode::Auto
            }
        );
        assert_eq!(
            cmd(&["clip-relay", "--reader-ansi"]),
            Command::ClipRelay {
                owner_exits: false,
                owner_delayed: false,
                reader_ansi: true,
                station: StationMode::Auto
            }
        );
        assert_eq!(
            cmd(&["clip-relay", "--owner-delayed"]),
            Command::ClipRelay {
                owner_exits: false,
                owner_delayed: true,
                reader_ansi: false,
                station: StationMode::Auto
            }
        );
        assert!(matches!(
            parse(&["clip-relay", "--owner-delayed", "--owner-exits"]),
            Err(UsageError::Invalid { option: "--owner-delayed", .. })
        ));
        assert_eq!(
            cmd(&["__clip-owner", "--delayed"]),
            Command::Child(ChildRole::ClipOwner { station: StationMode::Auto, delayed: true })
        );
        assert_eq!(
            cmd(&["__clip-reader", "--station-name", "R13SIM-1-2", "--desktop-name", names::DESKTOP_NAME, "--ansi"]),
            Command::Child(ChildRole::ClipReader {
                station_name: "R13SIM-1-2".into(),
                desktop_name: names::DESKTOP_NAME.into(),
                ansi: true
            })
        );
        assert_eq!(
            cmd(&["net-connect", "--port", "80"]),
            Command::NetConnect {
                addr: "127.0.0.1".parse().unwrap(),
                port: 80,
                timeout_ms: limits::DEFAULT_CONNECT_TIMEOUT_MS
            }
        );
    }

    #[test]
    fn both_value_syntaxes_and_any_order() {
        let a =
            run(&["kbd-hook", "--type", "mouse-ll", "--hold-ms", "50", "--verbose", "--time-limit-ms", "900"]).unwrap();
        let b = run(&["kbd-hook", "--time-limit-ms=900", "--hold-ms=50", "--verbose", "--type=mouse-ll"]).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.command, Command::KbdHook { hook: HookType::MouseLl, hold_ms: 50 });
        assert_eq!(a.time_limit_ms, 900);
        assert!(a.verbose);
    }

    #[test]
    fn option_errors() {
        assert_eq!(
            parse(&["hotkey", "--calls", "3"]),
            Err(UsageError::UnknownOption { command: "hotkey", option: "--calls".into() })
        );
        assert_eq!(
            parse(&["hotkey", "extra"]),
            Err(UsageError::UnknownOption { command: "hotkey", option: "extra".into() })
        );
        assert_eq!(parse(&["kbd-raw", "--hold-ms"]), Err(UsageError::MissingValue { option: "--hold-ms" }));
        assert_eq!(parse(&["kbd-raw", "--sink=yes"]), Err(UsageError::UnexpectedValue { option: "--sink" }));
        assert_eq!(parse(&["kbd-raw", "--sink", "--sink"]), Err(UsageError::Duplicate { option: "--sink" }));
        assert_eq!(
            parse(&["kbd-raw", "--hold-ms", "1", "--hold-ms=2"]),
            Err(UsageError::Duplicate { option: "--hold-ms" })
        );
        assert_eq!(parse(&["kbd-hook"]), Err(UsageError::MissingOption { command: "kbd-hook", option: "--type" }));
        assert_eq!(
            parse(&["net-connect"]),
            Err(UsageError::MissingOption { command: "net-connect", option: "--port" })
        );
        assert_eq!(
            parse(&["clip-isolated"]),
            Err(UsageError::MissingOption { command: "clip-isolated", option: "--ops" })
        );
    }

    #[test]
    fn hold_is_capped_at_one_second() {
        assert_eq!(
            cmd(&["kbd-hook", "--type", "ll", "--hold-ms", "1000"]),
            Command::KbdHook { hook: HookType::Ll, hold_ms: 1000 }
        );
        assert_eq!(
            cmd(&["kbd-hook", "--type", "ll", "--hold-ms", "0"]),
            Command::KbdHook { hook: HookType::Ll, hold_ms: 0 }
        );
        for bad in ["1001", "-1", "+5", "", "1e3", " 5", "4294967296", "99999999999999999999"] {
            assert!(
                matches!(
                    parse(&["kbd-hook", "--type", "ll", "--hold-ms", bad]),
                    Err(UsageError::Invalid { option: "--hold-ms", .. })
                ),
                "{bad:?}"
            );
            assert!(matches!(
                parse(&["kbd-raw", "--hold-ms", bad]),
                Err(UsageError::Invalid { option: "--hold-ms", .. })
            ));
        }
    }

    #[test]
    fn poll_caps_and_time_budget() {
        assert!(matches!(
            cmd(&["kbd-poll", "--calls", "500000", "--interval-us", "0"]),
            Command::KbdPoll { calls: 500_000, interval_us: 0, .. }
        ));
        assert!(matches!(
            parse(&["kbd-poll", "--calls", "500001"]),
            Err(UsageError::Invalid { option: "--calls", .. })
        ));
        assert!(matches!(parse(&["kbd-poll", "--calls", "0"]), Err(UsageError::Invalid { option: "--calls", .. })));
        assert!(matches!(
            parse(&["kbd-poll", "--interval-us", "1000001"]),
            Err(UsageError::Invalid { option: "--interval-us", .. })
        ));
        // 5001 calls 1 ms apart need 5000 ms: does not fit the default 5000 ms limit.
        assert_eq!(
            parse(&["kbd-poll", "--calls", "5001", "--interval-us", "1000"]),
            Err(UsageError::ExceedsTimeLimit { needed_ms: 5000, time_limit_ms: 5000 })
        );
        // 5000 calls need 4999 ms: accepted.
        assert!(run(&["kbd-poll", "--calls", "5000", "--interval-us", "1000"]).is_ok());
        // A longer limit makes the same request acceptable.
        assert!(run(&["kbd-poll", "--calls", "5001", "--interval-us", "1000", "--time-limit-ms", "9000"]).is_ok());
        // The product does not overflow.
        assert!(matches!(
            parse(&["kbd-poll", "--calls", "500000", "--interval-us", "1000000"]),
            Err(UsageError::ExceedsTimeLimit { needed_ms: 499_999_000, .. })
        ));
    }

    #[test]
    fn poll_enums() {
        for api in PollApi::ALL {
            assert!(matches!(cmd(&["kbd-poll", "--api", api.as_str()]), Command::KbdPoll { api: a, .. } if a == api));
        }
        assert!(matches!(
            cmd(&["kbd-poll", "--vk", "letters", "--with-window"]),
            Command::KbdPoll { vk: VkSet::Letters, with_window: true, .. }
        ));
        assert!(matches!(parse(&["kbd-poll", "--api", "raw"]), Err(UsageError::Invalid { option: "--api", .. })));
        assert!(matches!(parse(&["kbd-poll", "--vk", "a"]), Err(UsageError::Invalid { option: "--vk", .. })));
    }

    #[test]
    fn vk_sets() {
        assert_eq!(VkSet::F24.vk_for_call(0), 0x87);
        assert_eq!(VkSet::F24.vk_for_call(u32::MAX), 0x87);
        assert_eq!(VkSet::Shift.vk_for_call(7), 0x10);
        assert_eq!(VkSet::Letters.vk_for_call(0), 0x41);
        assert_eq!(VkSet::Letters.vk_for_call(25), 0x5A);
        assert_eq!(VkSet::Letters.vk_for_call(26), 0x41);
        for i in 0..1000 {
            assert!((0x41..=0x5A).contains(&VkSet::Letters.vk_for_call(i)));
        }
        assert!((0x41..=0x5A).contains(&VkSet::Letters.vk_for_call(u32::MAX)));
    }

    #[test]
    fn hook_types_match_windows_constants() {
        assert_eq!(HookType::Keyboard.id(), 2);
        assert_eq!(HookType::GetMessage.id(), 3);
        assert_eq!(HookType::Ll.id(), 13);
        assert_eq!(HookType::MouseLl.id(), 14);
        assert!(HookType::Ll.is_low_level() && HookType::MouseLl.is_low_level());
        assert!(!HookType::Keyboard.is_low_level() && !HookType::GetMessage.is_low_level());
        assert_eq!(HookType::Ll.win_name(), "WH_KEYBOARD_LL");
        assert!(matches!(parse(&["kbd-hook", "--type", "journal"]), Err(UsageError::Invalid { option: "--type", .. })));
        assert_eq!(
            cmd(&["kbd-hook-fail", "--mode", "global-only"]),
            Command::KbdHookFail { mode: HookFailMode::GlobalOnly }
        );
        assert!(matches!(parse(&["kbd-hook-fail", "--mode", "x"]), Err(UsageError::Invalid { option: "--mode", .. })));
    }

    #[test]
    fn ops_list() {
        assert_eq!(
            cmd(&["clip-isolated", "--ops", "empty,write-text,write-delayed,read-text,read-missing,read-twice"]),
            Command::ClipIsolated { ops: ClipOp::ALL.to_vec(), station: StationMode::Auto }
        );
        assert_eq!(
            cmd(&["clip-isolated", "--ops=read-text", "--station", "logon-session"]),
            Command::ClipIsolated { ops: vec![ClipOp::ReadText], station: StationMode::LogonSession }
        );
        for bad in ["", ",", "empty,", "empty,,empty", "Empty", "write", "empty write-text"] {
            assert!(
                matches!(parse(&["clip-isolated", "--ops", bad]), Err(UsageError::Invalid { option: "--ops", .. })),
                "{bad:?}"
            );
        }
        let max = vec!["empty"; limits::MAX_CLIP_OPS].join(",");
        assert!(
            matches!(cmd(&["clip-isolated", "--ops", &max]), Command::ClipIsolated { ops, .. } if ops.len() == limits::MAX_CLIP_OPS)
        );
        let over = vec!["empty"; limits::MAX_CLIP_OPS + 1].join(",");
        assert!(matches!(parse(&["clip-isolated", "--ops", &over]), Err(UsageError::Invalid { option: "--ops", .. })));
        assert!(matches!(
            parse(&["clip-isolated", "--ops", "empty", "--station", "WinSta0"]),
            Err(UsageError::Invalid { option: "--station", .. })
        ));
    }

    #[test]
    fn reader_refuses_the_interactive_station() {
        for station in ["WinSta0", "winsta0", "Default", "", "R13SIM-zz-1"] {
            assert!(
                matches!(
                    parse(&["__clip-reader", "--station-name", station, "--desktop-name", names::DESKTOP_NAME]),
                    Err(UsageError::Invalid { option: "--station-name", .. })
                ),
                "{station:?}"
            );
        }
        assert!(matches!(
            parse(&["__clip-reader", "--station-name", "R13SIM-1-2", "--desktop-name", "Default"]),
            Err(UsageError::Invalid { option: "--desktop-name", .. })
        ));
        assert_eq!(
            parse(&["__clip-reader", "--desktop-name", names::DESKTOP_NAME]),
            Err(UsageError::MissingOption { command: "__clip-reader", option: "--station-name" })
        );
    }

    #[test]
    fn net_connect_takes_literal_addresses_only() {
        assert!(matches!(
            cmd(&["net-connect", "--addr", "::1", "--port", "65535", "--timeout-ms", "250"]),
            Command::NetConnect { port: 65_535, timeout_ms: 250, addr } if addr.is_ipv6()
        ));
        for bad in ["localhost", "example.com", "127.0.0.1:80", "127.0.0", ""] {
            assert!(
                matches!(
                    parse(&["net-connect", "--addr", bad, "--port", "80"]),
                    Err(UsageError::Invalid { option: "--addr", .. })
                ),
                "{bad:?}"
            );
        }
        for bad in ["0", "65536", "http", "-1"] {
            assert!(
                matches!(parse(&["net-connect", "--port", bad]), Err(UsageError::Invalid { option: "--port", .. })),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse(&["net-connect", "--port", "80", "--timeout-ms", "5000"]),
            Err(UsageError::ExceedsTimeLimit { needed_ms: 5000, time_limit_ms: 5000 })
        );
        // With a short time limit the default timeout shrinks to fit.
        assert!(matches!(
            cmd(&["net-connect", "--port", "80", "--time-limit-ms", "500"]),
            Command::NetConnect { timeout_ms: 499, .. }
        ));
    }

    #[test]
    fn time_limit_range_and_fit() {
        assert_eq!(run(&["hotkey", "--time-limit-ms", "100"]).unwrap().time_limit_ms, 100);
        assert_eq!(run(&["hotkey", "--time-limit-ms", "60000"]).unwrap().time_limit_ms, 60_000);
        for bad in ["99", "60001", "0", "abc"] {
            assert!(
                matches!(
                    parse(&["hotkey", "--time-limit-ms", bad]),
                    Err(UsageError::Invalid { option: "--time-limit-ms", .. })
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse(&["kbd-raw", "--hold-ms", "200", "--time-limit-ms", "200"]),
            Err(UsageError::ExceedsTimeLimit { needed_ms: 200, time_limit_ms: 200 })
        );
        // A scenario that starts a child needs the child's margin and minimum on top.
        assert_eq!(
            parse(&["short-lived", "--ms", "1000", "--time-limit-ms", "1400"]),
            Err(UsageError::ExceedsTimeLimit { needed_ms: 1400, time_limit_ms: 1400 })
        );
        assert_eq!(cmd(&["short-lived", "--ms", "1000", "--time-limit-ms", "1401"]), Command::ShortLived { ms: 1000 });
        for scenario in [
            &["clip-isolated", "--ops", "empty"][..],
            &["clip-relay"],
            &["all-clipboard"],
            &["short-lived", "--ms", "0"],
        ] {
            let mut short: Vec<&str> = scenario.to_vec();
            short.extend(["--time-limit-ms", "400"]);
            assert_eq!(
                parse(&short),
                Err(UsageError::ExceedsTimeLimit { needed_ms: 400, time_limit_ms: 400 }),
                "{scenario:?}"
            );
            let mut enough: Vec<&str> = scenario.to_vec();
            enough.extend(["--time-limit-ms", "401"]);
            assert!(matches!(parse(&enough), Ok(Invocation::Run(_))), "{scenario:?}");
        }
        // The child roles themselves have no such surcharge.
        assert_eq!(
            cmd(&["__sleep", "--ms", "99", "--time-limit-ms", "100"]),
            Command::Child(ChildRole::Sleep { ms: 99 })
        );
        assert!(matches!(parse(&["short-lived", "--ms", "1001"]), Err(UsageError::Invalid { option: "--ms", .. })));
    }

    #[test]
    fn convenience_runs_take_no_scenario_options() {
        assert_eq!(cmd(&["all-clipboard"]), Command::AllClipboard);
        assert_eq!(cmd(&["all-keyboard"]), Command::AllKeyboard);
        assert_eq!(
            parse(&["all-clipboard", "--station", "named"]),
            Err(UsageError::UnknownOption { command: "all-clipboard", option: "--station".into() })
        );
        assert_eq!(
            parse(&["all-keyboard", "--hold-ms", "5"]),
            Err(UsageError::UnknownOption { command: "all-keyboard", option: "--hold-ms".into() })
        );
    }

    #[test]
    fn size_bounds() {
        let many: Vec<String> = std::iter::once("hotkey".to_string())
            .chain((0..limits::MAX_ARGS).map(|_| "--verbose".to_string()))
            .collect();
        assert_eq!(parse(&many), Err(UsageError::TooManyArguments));
        let long = "x".repeat(limits::MAX_ARG_BYTES + 1);
        assert_eq!(parse(&["hotkey", &long]), Err(UsageError::ArgumentTooLong));
        // Echoed input is shortened.
        let longish = "y".repeat(200);
        match parse(&[longish.as_str()]) {
            Err(UsageError::UnknownCommand(echo)) => assert!(echo.len() < 60),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parse_os_bounds_and_unicode() {
        use std::os::windows::ffi::OsStringExt;
        let ok = parse_os(vec![OsString::from("hotkey")]);
        assert!(matches!(ok, Ok(Invocation::Run(_))));
        // A lone surrogate is not valid Unicode.
        let bad = OsString::from_wide(&[0xD800]);
        assert_eq!(parse_os(vec![OsString::from("hotkey"), bad]), Err(UsageError::NotUnicode));
        let endless = std::iter::repeat_with(|| OsString::from("--verbose"));
        assert_eq!(parse_os(endless), Err(UsageError::TooManyArguments));
    }

    #[test]
    fn errors_are_displayable() {
        let errors = [
            UsageError::NoCommand,
            UsageError::UnknownCommand("x".into()),
            UsageError::UnknownOption { command: "hotkey", option: "--x".into() },
            UsageError::MissingValue { option: "--ms" },
            UsageError::UnexpectedValue { option: "--sink" },
            UsageError::Duplicate { option: "--ms" },
            UsageError::Invalid { option: "--ms", value: "x".into(), expected: "0..1000" },
            UsageError::MissingOption { command: "kbd-hook", option: "--type" },
            UsageError::ExceedsTimeLimit { needed_ms: 9, time_limit_ms: 5 },
            UsageError::TooManyArguments,
            UsageError::ArgumentTooLong,
            UsageError::NotUnicode,
        ];
        for e in errors {
            let text = e.to_string();
            assert!(!text.is_empty());
            let _: &dyn std::error::Error = &e;
        }
    }
}
