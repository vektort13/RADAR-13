//! Keyboard scenarios. All of them run in the simulator process itself, on
//! the window station it was started on, and none of them learns anything
//! about what the user types.
//!
//! # `kbd-hook --type T --hold-ms N`
//!
//! 1. `SetWindowsHookExW(T, no-op procedure, module, thread)`:
//!    * `ll` → `WH_KEYBOARD_LL` (13), module = the executable, thread 0;
//!    * `mouse-ll` → `WH_MOUSE_LL` (14), module = the executable, thread 0;
//!    * `keyboard` → `WH_KEYBOARD` (2), module null, thread = own thread;
//!    * `getmessage` → `WH_GETMESSAGE` (3), module null, thread = own thread.
//! 2. Pump messages for `min(N, 1000)` ms, or until the deadline.
//! 3. `UnhookWindowsHookEx`. `result.held_ms` is the measured time between
//!    the return of step 1 and the start of step 3.
//!
//! If the deadline cut step 2 short, step 3 still runs and is recorded, and
//! only then the time-limit error is returned.
//!
//! # `kbd-hook-fail --mode M`
//!
//! One `SetWindowsHookExW` call that Windows must refuse:
//! `invalid-id` → hook type 99 (expected error 1426); `global-only` →
//! `WH_KEYBOARD_LL` with the own thread id (expected error 1429). Should the
//! call succeed against expectation, the hook is removed at once and the run
//! is marked as deviated.
//!
//! # `kbd-raw [--sink] --hold-ms N`
//!
//! `CreateWindowExW` (message-only), `RegisterRawInputDevices({page 1,
//! usage 6, flags 0 or RIDEV_INPUTSINK, target = the window})`, pump for
//! `min(N, 1000)` ms, `RegisterRawInputDevices({page 1, usage 6,
//! RIDEV_REMOVE, target null})`, `DestroyWindow`.
//!
//! # `kbd-poll`
//!
//! Optionally `CreateWindowExW` (hidden top-level) first. Then `calls`
//! calls of the chosen function following the absolute schedule of
//! [`crate::pacing`]; each result is discarded. With a window, the thread's
//! queue is drained after every sleep (or every
//! [`limits::POLL_PUMP_EVERY_CALLS`] calls in a tight loop) so the window
//! never blocks a broadcast. The whole series is ONE step: `args` carry the
//! request, `result` carries `calls_made`, `calls_failed`, `elapsed_us` and
//! `last_call_utc_ms`; `ok` is true only if every requested call was made
//! and none failed. When `ok` is false, `last_error` is 0: the step is an
//! aggregate, the reason is in `result` (fewer `calls_made` than requested
//! means the time limit ended the series) and in the notes.
//!
//! # `hotkey`
//!
//! `RegisterHotKey(NULL, 0x0D13, MOD_CONTROL|MOD_ALT|MOD_SHIFT|MOD_NOREPEAT,
//! VK_F24)`, then `UnregisterHotKey(NULL, 0x0D13)`.

use std::time::Instant;

use serde_json::{Value, json};

use super::Ctx;
use crate::cli::{HookFailMode, HookType, PollApi, VkSet};
use crate::error::SimError;
use crate::limits;
use crate::pacing::{delay_before_call, hold_duration, poll_calls};
use crate::win::current_thread_id;
use crate::win::input::{
    HOTKEY_MODIFIERS, HOTKEY_VK, HookCall, NoopHook, USAGE_KEYBOARD, USAGE_PAGE_GENERIC, install_noop_hook,
    poll_key_state, raw_input_flags, register_hotkey, register_raw_keyboard,
};
use crate::win::window::{WindowKind, drain_messages};

const ERROR_HOTKEY_ALREADY_REGISTERED: u32 = 1409;
const ERROR_INVALID_HOOK_FILTER: u32 = 1426;
const ERROR_GLOBAL_ONLY_HOOK: u32 = 1429;

fn hook_args(call: HookCall, hook_name: &str) -> Value {
    json!({
        "id_hook": call.id_hook,
        "hook_name": hook_name,
        "thread_id": if call.own_thread { current_thread_id() } else { 0 },
        "scope": if call.own_thread { "own thread" } else { "system-wide, runs in this process" },
        "module": if call.exe_module { "executable" } else { "null" },
        "procedure": "no-op (CallNextHookEx only)",
    })
}

/// `kbd-hook`. See the module documentation.
pub(crate) fn hook(ctx: &Ctx, hook: HookType, hold_ms: u32) -> Result<(), SimError> {
    let which = NoopHook::Real(hook);
    let installed =
        ctx.rec.call("SetWindowsHookExW", hook_args(which.call(), hook.win_name()), || install_noop_hook(which));
    let guard = match installed {
        Ok(guard) => guard,
        Err(code) => {
            ctx.rec.deviation(format!(
                "SetWindowsHookExW({}) failed with error {code}: no hook was installed",
                hook.win_name()
            ));
            return Ok(());
        }
    };
    let installed_at = Instant::now();
    let pumped = ctx.pump_for(hold_duration(hold_ms));
    let held_ms = u64::try_from(installed_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let removed =
        ctx.rec.call_with("UnhookWindowsHookEx", json!({}), || guard.remove(), |()| Some(json!({"held_ms": held_ms})));
    if let Err(code) = removed {
        ctx.rec.deviation(format!(
            "UnhookWindowsHookEx failed with error {code} (Windows may have removed the hook itself; it ends with this process in any case)"
        ));
    }
    pumped
}

/// `kbd-hook-fail`. See the module documentation.
pub(crate) fn hook_fail(ctx: &Ctx, mode: HookFailMode) -> Result<(), SimError> {
    let (which, hook_name, expected) = match mode {
        HookFailMode::InvalidId => {
            (NoopHook::InvalidIdOwnThread, "(none: invalid hook type)", ERROR_INVALID_HOOK_FILTER)
        }
        HookFailMode::GlobalOnly => (NoopHook::LowLevelOwnThread, "WH_KEYBOARD_LL", ERROR_GLOBAL_ONLY_HOOK),
    };
    match ctx.rec.call("SetWindowsHookExW", hook_args(which.call(), hook_name), || install_noop_hook(which)) {
        Err(code) if code == expected => {}
        Err(code) => {
            ctx.rec.note(format!("the call failed as intended, with error {code} instead of the usual {expected}"))
        }
        Ok(guard) => {
            let _ = ctx.rec.call("UnhookWindowsHookEx", json!({}), || guard.remove());
            ctx.rec.deviation("the SetWindowsHookExW call that must fail succeeded; the hook was removed at once");
        }
    }
    Ok(())
}

fn raw_args(flags: u32, flag_names: &str, target: &str) -> Value {
    json!({"usage_page": USAGE_PAGE_GENERIC, "usage": USAGE_KEYBOARD, "flags": flags, "flag_names": flag_names, "target": target})
}

/// `kbd-raw`. See the module documentation.
pub(crate) fn raw(ctx: &Ctx, sink: bool, hold_ms: u32) -> Result<(), SimError> {
    let window = ctx.create_window(WindowKind::MessageOnly)?;
    let hwnd = window.hwnd();
    let args = raw_args(raw_input_flags(sink), if sink { "RIDEV_INPUTSINK" } else { "0" }, "message_window");
    let mut pumped = Ok(());
    match ctx.rec.call("RegisterRawInputDevices", args, || register_raw_keyboard(hwnd, sink)) {
        Ok(registration) => {
            let registered_at = Instant::now();
            pumped = ctx.pump_for(hold_duration(hold_ms));
            let held_ms = u64::try_from(registered_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            let removed = ctx.rec.call_with(
                "RegisterRawInputDevices",
                raw_args(1, "RIDEV_REMOVE", "null"),
                || registration.remove(),
                |()| Some(json!({"held_ms": held_ms})),
            );
            if let Err(code) = removed {
                ctx.rec.deviation(format!(
                    "removing the Raw Input registration failed with error {code} (it ends with this process in any case)"
                ));
            }
        }
        Err(code) => {
            ctx.rec.deviation(format!("RegisterRawInputDevices failed with error {code}: nothing was registered"))
        }
    }
    ctx.destroy_window(window);
    pumped
}

fn vk_description(api: PollApi, vk: VkSet) -> Value {
    if api == PollApi::KeyboardState {
        return json!("all 256 (the function takes no key)");
    }
    match vk {
        VkSet::F24 => json!("0x87 VK_F24"),
        VkSet::Shift => json!("0x10 VK_SHIFT"),
        VkSet::Letters => json!("0x41..0x5A, one per call, cycling"),
    }
}

/// `kbd-poll`. See the module documentation.
pub(crate) fn poll(
    ctx: &Ctx,
    api: PollApi,
    vk: VkSet,
    calls: u32,
    interval_us: u32,
    with_window: bool,
) -> Result<(), SimError> {
    let window = if with_window { Some(ctx.create_window(WindowKind::HiddenTopLevel)?) } else { None };
    let calls = poll_calls(calls);
    let args = json!({
        "vk_set": if api == PollApi::KeyboardState { Value::Null } else { json!(vk.as_str()) },
        "vk": vk_description(api, vk),
        "calls_requested": calls,
        "interval_us": interval_us,
        "with_window": with_window,
        "results": "discarded",
    });

    let at = ctx.rec.now_utc_ms();
    let start = Instant::now();
    let mut made = 0u32;
    let mut failed = 0u32;
    let mut out_of_time = false;
    for index in 0..calls {
        let now = Instant::now();
        let left = ctx.deadline.remaining_at(now);
        let delay = delay_before_call(now.saturating_duration_since(start), index, interval_us);
        if left.is_zero() || delay >= left {
            out_of_time = true;
            break;
        }
        if !delay.is_zero() {
            std::thread::sleep(delay);
            if window.is_some() {
                drain_messages();
            }
        } else if window.is_some() && index % limits::POLL_PUMP_EVERY_CALLS == 0 {
            drain_messages();
        }
        if !poll_key_state(api, vk.vk_for_call(index)) {
            failed += 1;
        }
        made += 1;
    }
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let result = json!({
        "calls_made": made,
        "calls_failed": failed,
        "elapsed_us": elapsed_us,
        "last_call_utc_ms": ctx.rec.now_utc_ms(),
    });
    let ok = made == calls && failed == 0;
    ctx.rec.step(at, api.api_name(), args, ok, None, Some(result));
    if failed > 0 {
        ctx.rec.deviation(format!("{failed} of {made} {} calls failed", api.api_name()));
    }
    if let Some(window) = window {
        ctx.destroy_window(window);
    }
    if out_of_time { Err(SimError::TimeLimit) } else { Ok(()) }
}

/// `hotkey`. See the module documentation.
pub(crate) fn hotkey(ctx: &Ctx) -> Result<(), SimError> {
    let args = json!({
        "hwnd": "null",
        "id": limits::HOTKEY_ID,
        "modifiers": HOTKEY_MODIFIERS,
        "modifier_names": "MOD_CONTROL|MOD_ALT|MOD_SHIFT|MOD_NOREPEAT",
        "vk": HOTKEY_VK,
        "vk_name": "VK_F24",
    });
    match ctx.rec.call("RegisterHotKey", args, || register_hotkey(limits::HOTKEY_ID)) {
        Ok(guard) => {
            let removed =
                ctx.rec.call("UnregisterHotKey", json!({"hwnd": "null", "id": limits::HOTKEY_ID}), || guard.remove());
            if let Err(code) = removed {
                ctx.rec.deviation(format!(
                    "UnregisterHotKey failed with error {code} (the hot key ends with this process in any case)"
                ));
            }
        }
        Err(code) => {
            let hint = if code == ERROR_HOTKEY_ALREADY_REGISTERED {
                " (ERROR_HOTKEY_ALREADY_REGISTERED: another program holds Ctrl+Alt+Shift+F24)"
            } else {
                ""
            };
            ctx.rec.deviation(format!("RegisterHotKey failed with error {code}{hint}: nothing was registered"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::testing::ctx;
    use std::time::Duration;

    // In-process tests use only what stays inside this thread: thread hooks,
    // the failing hook calls, polling of F24 and a message-only window.
    // Low-level hooks and the hot key are exercised through the binary.

    #[test]
    fn thread_hook_is_installed_held_and_removed() {
        let c = ctx(Duration::from_secs(30));
        let start = Instant::now();
        assert_eq!(hook(&c, HookType::GetMessage, 40), Ok(()));
        assert!(start.elapsed() >= Duration::from_millis(40));
        let report = c.rec.snapshot();
        let apis: Vec<&str> = report.steps.iter().map(|s| s.api.as_str()).collect();
        assert_eq!(apis, ["SetWindowsHookExW", "UnhookWindowsHookEx"]);
        assert!(report.steps.iter().all(|s| s.ok && s.last_error.is_none()));
        assert_eq!(report.steps[0].args["id_hook"], 3);
        assert_eq!(report.steps[0].args["thread_id"], current_thread_id());
        assert!(report.steps[1].result.as_ref().unwrap()["held_ms"].as_u64().unwrap() >= 40);
        assert!(!c.rec.deviated());
    }

    #[test]
    fn hook_is_removed_and_recorded_when_the_time_limit_cuts_the_hold() {
        let c = ctx(Duration::from_millis(50));
        let start = Instant::now();
        assert_eq!(hook(&c, HookType::Keyboard, 1_000), Err(SimError::TimeLimit));
        assert!(start.elapsed() < Duration::from_millis(900), "the hold must end at the deadline, not after hold-ms");
        let report = c.rec.snapshot();
        assert_eq!(report.steps.len(), 2);
        assert_eq!(report.steps[1].api, "UnhookWindowsHookEx");
        assert!(report.steps[1].ok, "the hook must be removed before the error is returned");
    }

    #[test]
    fn failing_hook_calls_are_recorded_as_failures_not_deviations() {
        for (mode, code) in [(HookFailMode::InvalidId, 1426), (HookFailMode::GlobalOnly, 1429)] {
            let c = ctx(Duration::from_secs(30));
            assert_eq!(hook_fail(&c, mode), Ok(()));
            let report = c.rec.snapshot();
            assert_eq!(report.steps.len(), 1, "{mode:?}");
            assert!(!report.steps[0].ok);
            assert_eq!(report.steps[0].last_error, Some(code));
            assert_ne!(report.steps[0].args["thread_id"], 0, "a failing call still names the own thread");
            assert!(!c.rec.deviated());
            assert!(report.notes.is_empty());
        }
    }

    #[test]
    fn poll_is_one_step_with_truthful_counts() {
        for api in PollApi::ALL {
            let c = ctx(Duration::from_secs(30));
            assert_eq!(poll(&c, api, VkSet::F24, 50, 0, false), Ok(()));
            let report = c.rec.snapshot();
            assert_eq!(report.steps.len(), 1);
            let step = &report.steps[0];
            assert_eq!(step.api, api.api_name());
            assert!(step.ok);
            assert_eq!(step.args["calls_requested"], 50);
            assert_eq!(step.args["results"], "discarded");
            let result = step.result.as_ref().unwrap();
            assert_eq!(result["calls_made"], 50);
            assert_eq!(result["calls_failed"], 0);
            let keys: Vec<&String> = result.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                ["calls_failed", "calls_made", "elapsed_us", "last_call_utc_ms"],
                "no key state may leak into the result"
            );
        }
    }

    #[test]
    fn poll_keeps_the_requested_pace() {
        let c = ctx(Duration::from_secs(30));
        let start = Instant::now();
        assert_eq!(poll(&c, PollApi::Async, VkSet::F24, 21, 2_000, false), Ok(()));
        // 21 calls 2 ms apart: the last one is due 40 ms after the first.
        assert!(start.elapsed() >= Duration::from_millis(40));
        let result = c.rec.snapshot().steps[0].result.clone().unwrap();
        assert!(result["elapsed_us"].as_u64().unwrap() >= 40_000);
    }

    #[test]
    fn poll_stops_at_the_time_limit_and_says_how_far_it_got() {
        let c = ctx(Duration::from_millis(60));
        let start = Instant::now();
        assert_eq!(poll(&c, PollApi::Async, VkSet::F24, 1_000, 10_000, false), Err(SimError::TimeLimit));
        assert!(start.elapsed() < Duration::from_secs(5));
        let report = c.rec.snapshot();
        let step = &report.steps[0];
        assert!(!step.ok, "an incomplete series is not ok");
        let made = step.result.as_ref().unwrap()["calls_made"].as_u64().unwrap();
        assert!((1..1_000).contains(&made), "{made}");
    }

    #[test]
    fn poll_with_window_creates_and_destroys_it() {
        let c = ctx(Duration::from_secs(30));
        assert_eq!(poll(&c, PollApi::KeyState, VkSet::F24, 600, 0, true), Ok(()));
        let report = c.rec.snapshot();
        let apis: Vec<&str> = report.steps.iter().map(|s| s.api.as_str()).collect();
        assert_eq!(apis, ["CreateWindowExW", "GetKeyState", "DestroyWindow"]);
        assert_eq!(report.steps[0].args["kind"], "hidden top-level");
        assert_eq!(report.steps[0].args["visible"], false);
        assert!(report.steps.iter().all(|s| s.ok));
    }

    #[test]
    fn poll_call_count_is_capped_in_code() {
        // Bypass the parser: the loop itself must clamp.
        let c = ctx(Duration::from_secs(60));
        assert_eq!(poll(&c, PollApi::Async, VkSet::F24, u32::MAX, 0, false), Ok(()));
        let step = c.rec.snapshot().steps[0].clone();
        assert_eq!(step.args["calls_requested"], limits::MAX_POLL_CALLS);
        assert_eq!(step.result.unwrap()["calls_made"], limits::MAX_POLL_CALLS);
    }

    #[test]
    fn keyboardstate_reports_no_vk_set() {
        assert_eq!(
            vk_description(PollApi::KeyboardState, VkSet::Letters),
            json!("all 256 (the function takes no key)")
        );
        assert_eq!(vk_description(PollApi::Async, VkSet::Letters), json!("0x41..0x5A, one per call, cycling"));
        assert_eq!(vk_description(PollApi::KeyState, VkSet::Shift), json!("0x10 VK_SHIFT"));
    }

    #[test]
    fn raw_input_registers_holds_and_removes() {
        let _one_at_a_time = crate::win::input::raw_input_test_lock();
        let c = ctx(Duration::from_secs(30));
        assert_eq!(raw(&c, false, 30), Ok(()));
        let report = c.rec.snapshot();
        let apis: Vec<&str> = report.steps.iter().map(|s| s.api.as_str()).collect();
        assert_eq!(apis, ["CreateWindowExW", "RegisterRawInputDevices", "RegisterRawInputDevices", "DestroyWindow"]);
        assert!(report.steps.iter().all(|s| s.ok), "{report:?}");
        assert_eq!(
            report.steps[1].args,
            json!({"usage_page": 1, "usage": 6, "flags": 0, "flag_names": "0", "target": "message_window"})
        );
        assert_eq!(report.steps[2].args["flags"], 1);
        assert_eq!(report.steps[2].args["target"], "null");
        assert!(!c.rec.deviated());
    }
}
