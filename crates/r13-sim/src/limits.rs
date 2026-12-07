//! Every hard cap and default of the simulator, in one place.
//!
//! The caps are enforced twice: the command-line parser refuses values above
//! them (so the caller learns about it instead of being silently clamped),
//! and the code that performs the action clamps again (so a future caller
//! that bypasses the parser still cannot exceed them).

/// Default overall time limit of one scenario, in milliseconds.
pub const DEFAULT_TIME_LIMIT_MS: u32 = 5_000;
/// Smallest accepted `--time-limit-ms`.
pub const MIN_TIME_LIMIT_MS: u32 = 100;
/// Largest accepted `--time-limit-ms`.
pub const MAX_TIME_LIMIT_MS: u32 = 60_000;
/// How long after the time limit the watchdog thread waits for the
/// cooperative cleanup before it ends the process itself.
pub const WATCHDOG_GRACE_MS: u32 = 1_000;
/// How much earlier than its parent a child process must give up, so that
/// the child's own report still reaches the parent.
pub const CHILD_TIME_MARGIN_MS: u32 = 300;
/// What a scenario that starts a child process needs on top of the child's
/// own work: the margin above plus the smallest time limit a child accepts.
/// The parser refuses such a scenario unless `--time-limit-ms` is larger
/// than this (for `short-lived`: larger than this plus `--ms`).
pub const CHILD_SCENARIO_MIN_TIME_MS: u32 = CHILD_TIME_MARGIN_MS + MIN_TIME_LIMIT_MS;

/// Hard cap of `--hold-ms`: no hook and no Raw Input registration made by
/// this crate stays installed longer than this.
pub const MAX_HOLD_MS: u32 = 1_000;
/// Default `--hold-ms`.
pub const DEFAULT_HOLD_MS: u32 = 200;

/// Hard cap of `kbd-poll --calls`.
pub const MAX_POLL_CALLS: u32 = 500_000;
/// Default `kbd-poll --calls`.
pub const DEFAULT_POLL_CALLS: u32 = 200;
/// Default `kbd-poll --interval-us`.
pub const DEFAULT_POLL_INTERVAL_US: u32 = 1_000;
/// Largest accepted `kbd-poll --interval-us` (one second).
pub const MAX_POLL_INTERVAL_US: u32 = 1_000_000;
/// With `--interval-us 0` and a window, the message queue is drained once
/// per this many calls.
pub const POLL_PUMP_EVERY_CALLS: u32 = 256;

/// Hard cap of `short-lived --ms`.
pub const MAX_SHORT_LIVED_MS: u32 = 1_000;
/// Default `short-lived --ms`.
pub const DEFAULT_SHORT_LIVED_MS: u32 = 100;

/// Default `net-connect --timeout-ms`.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u32 = 1_000;

/// Largest number of operations in `clip-isolated --ops`.
pub const MAX_CLIP_OPS: usize = 32;
/// How many times `OpenClipboard` is attempted before the scenario gives up
/// (another program may hold the clipboard open for a moment).
pub const OPEN_CLIPBOARD_ATTEMPTS: u32 = 5;
/// Pause between two `OpenClipboard` attempts, in milliseconds.
pub const OPEN_CLIPBOARD_RETRY_MS: u64 = 20;
/// Largest number of `WM_RENDERFORMAT` requests remembered between two
/// drains of the render log; further requests are still served but only counted.
pub const MAX_RENDER_EVENTS: usize = 8;

/// Largest number of steps in one report. Further steps are counted, not stored.
pub const MAX_STEPS: usize = 2_048;
/// Largest number of notes in one report. Further notes are counted, not stored.
pub const MAX_NOTES: usize = 64;
/// Longest note, in characters. Longer notes are cut.
pub const MAX_NOTE_CHARS: usize = 512;
/// Largest number of child processes in one report.
pub const MAX_CHILDREN: usize = 16;

/// Largest number of command-line arguments accepted.
pub const MAX_ARGS: usize = 64;
/// Longest accepted command-line argument, in bytes.
pub const MAX_ARG_BYTES: usize = 1_024;

/// Longest line a parent accepts from a child process, in bytes.
pub const MAX_CHILD_LINE_BYTES: usize = 1 << 20;
/// Largest number of protocol messages a parent accepts from one child.
pub const MAX_CHILD_MESSAGES: usize = 4;
/// Longest command line a child accepts on its standard input, in bytes.
pub const MAX_PARENT_LINE_BYTES: usize = 64;

/// The only text this crate ever puts on a clipboard (and only on the
/// clipboard of a private window station).
pub const LAB_TEXT: &str = "RADAR13-LAB";
/// Name of the registered clipboard format that this crate never writes
/// anywhere, used for reads that are guaranteed to fail.
///
/// The name is a constant on purpose: registered clipboard formats are atoms
/// that live until logoff and cannot be unregistered, so a fresh name per run
/// would slowly exhaust the session's atom table.
pub const ABSENT_FORMAT_NAME: &str = "RADAR13-LAB-ABSENT-FORMAT";

/// Identifier used by the `hotkey` scenario for `RegisterHotKey`.
pub const HOTKEY_ID: i32 = 0x0D13;
/// A `SetWindowsHookEx` hook type that does not exist; used by `kbd-hook-fail`.
pub const INVALID_HOOK_ID: i32 = 99;
