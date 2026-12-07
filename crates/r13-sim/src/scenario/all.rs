//! `all-keyboard` and `all-clipboard`: fixed plans of the other scenarios
//! with their safest settings, run one after another in one process.
//!
//! Each part's steps carry the part's label in `step.part`. A part that
//! fails does not stop the following parts, except for the time limit,
//! which ends the run. The first failure decides the exit code.
//!
//! The plans are data ([`keyboard_plan`], [`clipboard_plan`]) so that what
//! "safe defaults" means is written down and tested: holds of at most
//! 200 ms, polling of `VK_F24` only, no hidden top-level window, private
//! stations in `auto` mode, and no network.

use super::Ctx;
use crate::cli::{ClipOp, Command, HookFailMode, HookType, PollApi, StationMode, VkSet};
use crate::error::SimError;

/// One part of a plan: the label stamped on its steps, and the scenario.
pub(crate) type Part = (&'static str, Command);

/// The parts of `all-keyboard`, in order.
pub(crate) fn keyboard_plan() -> Vec<Part> {
    let poll = |api| Command::KbdPoll { api, vk: VkSet::F24, calls: 100, interval_us: 1_000, with_window: false };
    vec![
        ("kbd-hook ll", Command::KbdHook { hook: HookType::Ll, hold_ms: 200 }),
        ("kbd-hook keyboard", Command::KbdHook { hook: HookType::Keyboard, hold_ms: 100 }),
        ("kbd-hook getmessage", Command::KbdHook { hook: HookType::GetMessage, hold_ms: 100 }),
        ("kbd-hook mouse-ll", Command::KbdHook { hook: HookType::MouseLl, hold_ms: 100 }),
        ("kbd-hook-fail invalid-id", Command::KbdHookFail { mode: HookFailMode::InvalidId }),
        ("kbd-hook-fail global-only", Command::KbdHookFail { mode: HookFailMode::GlobalOnly }),
        ("kbd-raw", Command::KbdRaw { sink: false, hold_ms: 200 }),
        ("kbd-raw sink", Command::KbdRaw { sink: true, hold_ms: 200 }),
        ("kbd-poll async", poll(PollApi::Async)),
        ("kbd-poll keystate", poll(PollApi::KeyState)),
        ("kbd-poll keyboardstate", poll(PollApi::KeyboardState)),
        ("hotkey", Command::Hotkey),
    ]
}

/// The parts of `all-clipboard`, in order.
pub(crate) fn clipboard_plan() -> Vec<Part> {
    vec![
        ("clip-read-locale", Command::ClipReadLocale),
        ("clip-read-missing", Command::ClipReadMissing),
        ("clip-probe-noread", Command::ClipProbeNoRead),
        (
            "clip-isolated",
            Command::ClipIsolated {
                ops: vec![
                    ClipOp::Empty,
                    ClipOp::WriteText,
                    ClipOp::ReadText,
                    ClipOp::ReadTwice,
                    ClipOp::WriteDelayed,
                    ClipOp::ReadText,
                    ClipOp::ReadMissing,
                ],
                station: StationMode::Auto,
            },
        ),
        (
            "clip-relay",
            Command::ClipRelay {
                owner_exits: false,
                owner_delayed: false,
                reader_ansi: false,
                station: StationMode::Auto,
            },
        ),
        (
            "clip-relay owner-exits",
            Command::ClipRelay {
                owner_exits: true,
                owner_delayed: false,
                reader_ansi: false,
                station: StationMode::Auto,
            },
        ),
    ]
}

/// Runs the parts in order. See the module documentation.
pub(crate) fn run_plan(ctx: &Ctx, plan: &[Part]) -> Result<(), SimError> {
    let mut first_error: Option<SimError> = None;
    for (label, command) in plan {
        if let Err(e) = ctx.deadline.check() {
            first_error.get_or_insert(e);
            break;
        }
        ctx.rec.set_part(Some(label));
        let outcome = super::run(ctx, command);
        ctx.rec.set_part(None);
        match outcome {
            Ok(()) => {}
            Err(SimError::TimeLimit) => {
                ctx.rec.note(format!("part '{label}' was cut short by the time limit; later parts did not run"));
                first_error.get_or_insert(SimError::TimeLimit);
                break;
            }
            Err(e) => {
                ctx.rec.note(format!("part '{label}' stopped: {e}"));
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        None => Ok(()),
        Some(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits;
    use crate::scenario::testing::ctx;
    use std::time::Duration;

    /// The longest time a part needs when everything goes well, in milliseconds.
    fn nominal_ms(command: &Command) -> u64 {
        match command {
            Command::KbdHook { hold_ms, .. } | Command::KbdRaw { hold_ms, .. } => u64::from(*hold_ms),
            Command::KbdPoll { calls, interval_us, .. } => u64::from(*calls) * u64::from(*interval_us) / 1_000,
            _ => 0,
        }
    }

    #[test]
    fn keyboard_plan_is_the_safe_one() {
        let plan = keyboard_plan();
        for (label, command) in &plan {
            match command {
                Command::KbdHook { hold_ms, .. } | Command::KbdRaw { hold_ms, .. } => {
                    assert!(*hold_ms <= 200, "{label}")
                }
                Command::KbdPoll { vk, with_window, calls, .. } => {
                    assert_eq!(*vk, VkSet::F24, "{label}: only the key nobody has");
                    assert!(!with_window, "{label}");
                    assert!(*calls <= 200, "{label}");
                }
                Command::KbdHookFail { .. } | Command::Hotkey => {}
                other => panic!("{label}: {other:?} does not belong in the keyboard plan"),
            }
        }
        // Every hook type, both failure modes, both raw modes and every polling API are covered.
        for hook in HookType::ALL {
            assert!(plan.iter().any(|(_, c)| matches!(c, Command::KbdHook { hook: h, .. } if *h == hook)));
        }
        for api in PollApi::ALL {
            assert!(plan.iter().any(|(_, c)| matches!(c, Command::KbdPoll { api: a, .. } if *a == api)));
        }
        assert!(plan.iter().any(|(_, c)| matches!(c, Command::KbdRaw { sink: true, .. })));
        assert!(plan.iter().any(|(_, c)| matches!(c, Command::KbdRaw { sink: false, .. })));
        // The whole plan fits the default time limit with a wide margin.
        let total: u64 = plan.iter().map(|(_, c)| nominal_ms(c)).sum();
        assert!(total <= u64::from(limits::DEFAULT_TIME_LIMIT_MS) / 3, "{total} ms");
    }

    #[test]
    fn clipboard_plan_is_the_safe_one() {
        let plan = clipboard_plan();
        for (label, command) in &plan {
            match command {
                Command::ClipReadLocale | Command::ClipReadMissing | Command::ClipProbeNoRead => {}
                Command::ClipIsolated { station, ops } => {
                    assert_eq!(*station, StationMode::Auto, "{label}");
                    for op in ClipOp::ALL {
                        assert!(ops.contains(&op), "{label}: {op:?} missing");
                    }
                }
                Command::ClipRelay { station, .. } => assert_eq!(*station, StationMode::Auto, "{label}"),
                other => panic!("{label}: {other:?} does not belong in the clipboard plan"),
            }
        }
        assert!(plan.iter().any(|(_, c)| matches!(c, Command::ClipRelay { owner_exits: true, .. })));
        assert!(plan.iter().any(|(_, c)| matches!(c, Command::ClipRelay { owner_exits: false, .. })));
    }

    #[test]
    fn labels_are_unique_and_nothing_touches_the_network() {
        for plan in [keyboard_plan(), clipboard_plan()] {
            let mut labels: Vec<&str> = plan.iter().map(|(label, _)| *label).collect();
            labels.sort_unstable();
            let before = labels.len();
            labels.dedup();
            assert_eq!(labels.len(), before);
            assert!(!plan.iter().any(|(_, c)| matches!(c, Command::NetConnect { .. } | Command::Child(_))));
        }
    }

    #[test]
    fn a_failing_part_does_not_stop_the_next_and_parts_are_labelled() {
        let c = ctx(Duration::from_secs(30));
        let plan: Vec<Part> = vec![
            ("first", Command::KbdHookFail { mode: HookFailMode::InvalidId }),
            (
                "second",
                Command::KbdPoll { api: PollApi::Async, vk: VkSet::F24, calls: 3, interval_us: 0, with_window: false },
            ),
        ];
        assert_eq!(run_plan(&c, &plan), Ok(()));
        let report = c.rec.snapshot();
        let parts: Vec<Option<&str>> = report.steps.iter().map(|s| s.part.as_deref()).collect();
        assert_eq!(parts, [Some("first"), Some("second")]);
    }

    #[test]
    fn the_time_limit_ends_the_plan() {
        let c = ctx(Duration::from_millis(50));
        let plan: Vec<Part> = vec![
            ("slow", Command::KbdHook { hook: HookType::GetMessage, hold_ms: 1_000 }),
            ("never", Command::KbdHookFail { mode: HookFailMode::InvalidId }),
        ];
        assert_eq!(run_plan(&c, &plan), Err(SimError::TimeLimit));
        let report = c.rec.snapshot();
        assert!(report.steps.iter().all(|s| s.part.as_deref() == Some("slow")), "{report:?}");
        assert!(report.notes.iter().any(|n| n.contains("later parts did not run")));
    }

    #[test]
    fn an_expired_deadline_runs_nothing() {
        let c = ctx(Duration::ZERO);
        assert_eq!(run_plan(&c, &keyboard_plan()), Err(SimError::TimeLimit));
        assert!(c.rec.snapshot().steps.is_empty());
    }
}
