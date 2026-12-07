//! Keyboard-related calls: no-op hooks, Raw Input registration, key-state
//! polling and the hot key. Nothing here observes input.
//!
//! # Hooks
//!
//! The only hook procedure in the crate is `noop_hook_proc`: one statement,
//! `CallNextHookEx` with the arguments it received. It keeps no state and
//! counts nothing — not even how often it was called.
//!
//! Which hooks can be requested is fixed by [`NoopHook`]; there is no
//! function that takes a free hook id and thread id. For every variant
//! either the hook type is a low-level one (`WH_KEYBOARD_LL`, `WH_MOUSE_LL`:
//! system-wide, but Windows always runs them in the installing process), or
//! `dwThreadId` is the simulator's own thread. No variant can make Windows
//! load a module into another process.
//!
//! [`HookGuard`] removes the hook on drop, so it is removed on every exit
//! path, including errors and the time limit. If the process is ended by the
//! watchdog instead, Windows removes the hook together with its thread.
//!
//! # Raw Input
//!
//! [`register_raw_keyboard`] registers usage page 1, usage 6 (keyboard) with
//! a message-only window as target, optionally with `RIDEV_INPUTSINK`.
//! [`RawKeyboardRegistration`] removes it on drop (`RIDEV_REMOVE`, null
//! target). `WM_INPUT` messages that arrive meanwhile go to `DefWindowProcW`
//! unopened (see [`super::window`]).
//!
//! # Key state
//!
//! [`poll_key_state`] makes one call and returns only whether the call
//! itself worked. `GetAsyncKeyState` and `GetKeyState` results are dropped
//! without being bound to a variable. `GetKeyboardState` needs an output
//! buffer; it lives inside one private function, is never read and is
//! zeroed before that function returns.

use std::marker::PhantomData;

use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, GetKeyboardState, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey,
    UnregisterHotKey, VK_F24,
};
use windows::Win32::UI::Input::{
    RAWINPUTDEVICE, RAWINPUTDEVICE_FLAGS, RIDEV_INPUTSINK, RIDEV_REMOVE, RegisterRawInputDevices,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, HHOOK, SetWindowsHookExW, UnhookWindowsHookEx, WINDOWS_HOOK_ID,
};

use super::window::exe_instance;
use super::{WinResult, current_thread_id, win};
use crate::cli::{HookType, PollApi};
use crate::limits;

const WH_KEYBOARD_LL: i32 = 13;
const WH_MOUSE_LL: i32 = 14;
/// HID usage page "generic desktop".
pub(crate) const USAGE_PAGE_GENERIC: u16 = 1;
/// HID usage "keyboard".
pub(crate) const USAGE_KEYBOARD: u16 = 6;

/// The hook procedure: forwards and returns. See the module documentation.
unsafe extern "system" fn noop_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: the arguments are exactly what Windows passed to this hook
    // procedure; they are forwarded unchanged and never dereferenced here.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// Every `SetWindowsHookExW` call this crate can make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoopHook {
    /// One of the four real hook types of `kbd-hook`.
    Real(HookType),
    /// A hook type that does not exist, for the calling thread: must fail.
    InvalidIdOwnThread,
    /// `WH_KEYBOARD_LL` with the calling thread's id: must fail, because
    /// low-level hooks cannot be thread-specific.
    LowLevelOwnThread,
}

/// The arguments of one `SetWindowsHookExW` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HookCall {
    /// `idHook`.
    pub(crate) id_hook: i32,
    /// `dwThreadId` is the calling thread (true) or 0 (false).
    pub(crate) own_thread: bool,
    /// `hmod` is the executable (true) or null (false).
    pub(crate) exe_module: bool,
}

impl NoopHook {
    /// The call this variant stands for.
    ///
    /// Invariant (tested): `own_thread` is false only for the two low-level
    /// hook types.
    pub(crate) const fn call(self) -> HookCall {
        match self {
            NoopHook::Real(hook) => {
                HookCall { id_hook: hook.id(), own_thread: !hook.is_low_level(), exe_module: hook.is_low_level() }
            }
            NoopHook::InvalidIdOwnThread => {
                HookCall { id_hook: limits::INVALID_HOOK_ID, own_thread: true, exe_module: false }
            }
            NoopHook::LowLevelOwnThread => HookCall { id_hook: WH_KEYBOARD_LL, own_thread: true, exe_module: true },
        }
    }
}

/// An installed hook, removed on drop. Not `Send`: a hook belongs to the
/// thread that installed it.
#[derive(Debug)]
pub(crate) struct HookGuard {
    hook: HHOOK,
    removed: bool,
    _not_send: PhantomData<*const ()>,
}

/// `SetWindowsHookExW` with the no-op procedure.
pub(crate) fn install_noop_hook(which: NoopHook) -> WinResult<HookGuard> {
    let call = which.call();
    // Defence in depth: whatever `NoopHook::call` says, a hook that is not
    // low-level is never installed system-wide.
    let own_thread = call.own_thread || !matches!(call.id_hook, WH_KEYBOARD_LL | WH_MOUSE_LL);
    let module: Option<HINSTANCE> = if call.exe_module { Some(exe_instance()?) } else { None };
    let thread = if own_thread { current_thread_id() } else { 0 };
    // SAFETY: `noop_hook_proc` has the HOOKPROC signature and lives as long
    // as the executable; `module` is the executable itself or null.
    let hook = win(unsafe { SetWindowsHookExW(WINDOWS_HOOK_ID(call.id_hook), Some(noop_hook_proc), module, thread) })?;
    Ok(HookGuard { hook, removed: false, _not_send: PhantomData })
}

impl HookGuard {
    /// `UnhookWindowsHookEx`, reporting its result.
    pub(crate) fn remove(mut self) -> WinResult<()> {
        self.removed = true;
        // SAFETY: `hook` came from SetWindowsHookExW on this thread and has not been removed.
        win(unsafe { UnhookWindowsHookEx(self.hook) })
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        if !self.removed {
            // SAFETY: as in `remove`; guarded by `removed` so it runs once.
            let _ = unsafe { UnhookWindowsHookEx(self.hook) };
        }
    }
}

/// The `dwFlags` value used for a registration.
pub(crate) const fn raw_input_flags(sink: bool) -> u32 {
    if sink { RIDEV_INPUTSINK.0 } else { 0 }
}

fn raw_keyboard_call(flags: u32, target: HWND) -> WinResult<()> {
    let device = RAWINPUTDEVICE {
        usUsagePage: USAGE_PAGE_GENERIC,
        usUsage: USAGE_KEYBOARD,
        dwFlags: RAWINPUTDEVICE_FLAGS(flags),
        hwndTarget: target,
    };
    let size = u32::try_from(std::mem::size_of::<RAWINPUTDEVICE>()).unwrap_or(0);
    // SAFETY: the slice holds one fully initialised RAWINPUTDEVICE and
    // `size` is the size of that structure for this target architecture.
    win(unsafe { RegisterRawInputDevices(&[device], size) })
}

/// A Raw Input keyboard registration, removed on drop.
#[derive(Debug)]
pub(crate) struct RawKeyboardRegistration {
    removed: bool,
    _not_send: PhantomData<*const ()>,
}

/// `RegisterRawInputDevices` for the keyboard with `target` as the window
/// that receives `WM_INPUT`.
pub(crate) fn register_raw_keyboard(target: HWND, sink: bool) -> WinResult<RawKeyboardRegistration> {
    raw_keyboard_call(raw_input_flags(sink), target)?;
    Ok(RawKeyboardRegistration { removed: false, _not_send: PhantomData })
}

impl RawKeyboardRegistration {
    /// `RegisterRawInputDevices` with `RIDEV_REMOVE` and a null target, reporting its result.
    pub(crate) fn remove(mut self) -> WinResult<()> {
        self.removed = true;
        raw_keyboard_call(RIDEV_REMOVE.0, HWND(std::ptr::null_mut()))
    }
}

impl Drop for RawKeyboardRegistration {
    fn drop(&mut self) {
        if !self.removed {
            let _ = raw_keyboard_call(RIDEV_REMOVE.0, HWND(std::ptr::null_mut()));
        }
    }
}

/// `GetKeyboardState` into a buffer nobody reads. Returns whether the call succeeded.
fn keyboard_state_discarded() -> bool {
    let mut scratch = [0u8; 256];
    // SAFETY: `scratch` is exactly the 256-byte buffer the API fills.
    let ok = unsafe { GetKeyboardState(&mut scratch) }.is_ok();
    scratch.fill(0);
    ok
}

/// Makes one key-state call and discards what it returned. The return value
/// says only whether the call itself worked (always true for the two
/// functions that cannot report failure).
pub(crate) fn poll_key_state(api: PollApi, vk: i32) -> bool {
    match api {
        PollApi::Async => {
            // SAFETY: no preconditions. The key state is dropped unseen.
            let _ = unsafe { GetAsyncKeyState(vk) };
            true
        }
        PollApi::KeyState => {
            // SAFETY: no preconditions. The key state is dropped unseen.
            let _ = unsafe { GetKeyState(vk) };
            true
        }
        PollApi::KeyboardState => keyboard_state_discarded(),
    }
}

/// A registered hot key, unregistered on drop.
#[derive(Debug)]
pub(crate) struct HotKeyGuard {
    id: i32,
    removed: bool,
    _not_send: PhantomData<*const ()>,
}

/// Modifier bits used by the hot key: `MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT`.
pub(crate) const HOTKEY_MODIFIERS: u32 = MOD_CONTROL.0 | MOD_ALT.0 | MOD_SHIFT.0 | MOD_NOREPEAT.0;
/// Virtual key used by the hot key: `VK_F24`.
pub(crate) const HOTKEY_VK: u32 = VK_F24.0 as u32;

/// `RegisterHotKey(NULL, id, CTRL|ALT|SHIFT|NOREPEAT, VK_F24)` for the calling thread.
pub(crate) fn register_hotkey(id: i32) -> WinResult<HotKeyGuard> {
    let modifiers = MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
    // SAFETY: a null window ties the hot key to the calling thread; no pointers are passed.
    win(unsafe { RegisterHotKey(None, id, modifiers, HOTKEY_VK) })?;
    Ok(HotKeyGuard { id, removed: false, _not_send: PhantomData })
}

impl HotKeyGuard {
    /// `UnregisterHotKey(NULL, id)`, reporting its result.
    pub(crate) fn remove(mut self) -> WinResult<()> {
        self.removed = true;
        // SAFETY: the hot key was registered by this thread with this id.
        win(unsafe { UnregisterHotKey(None, self.id) })
    }
}

impl Drop for HotKeyGuard {
    fn drop(&mut self) {
        if !self.removed {
            // SAFETY: as in `remove`; guarded by `removed` so it runs once.
            let _ = unsafe { UnregisterHotKey(None, self.id) };
        }
    }
}

/// Raw Input registrations are per process, and the test harness runs tests
/// of one process on several threads: tests that register hold this lock so
/// that one test's removal cannot hit another test's registration.
#[cfg(test)]
pub(crate) fn raw_input_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::window::{Window, WindowKind};

    #[test]
    fn only_low_level_hooks_are_ever_system_wide() {
        let all = HookType::ALL
            .into_iter()
            .map(NoopHook::Real)
            .chain([NoopHook::InvalidIdOwnThread, NoopHook::LowLevelOwnThread]);
        for which in all {
            let call = which.call();
            if !call.own_thread {
                assert!(
                    matches!(call.id_hook, WH_KEYBOARD_LL | WH_MOUSE_LL),
                    "{which:?} would be a system-wide non-low-level hook"
                );
            }
        }
        assert_eq!(
            NoopHook::Real(HookType::Keyboard).call(),
            HookCall { id_hook: 2, own_thread: true, exe_module: false }
        );
        assert_eq!(
            NoopHook::Real(HookType::GetMessage).call(),
            HookCall { id_hook: 3, own_thread: true, exe_module: false }
        );
        assert_eq!(NoopHook::Real(HookType::Ll).call(), HookCall { id_hook: 13, own_thread: false, exe_module: true });
        assert_eq!(
            NoopHook::Real(HookType::MouseLl).call(),
            HookCall { id_hook: 14, own_thread: false, exe_module: true }
        );
        assert_eq!(NoopHook::InvalidIdOwnThread.call().id_hook, 99);
    }

    #[test]
    fn thread_hooks_install_and_remove() {
        for hook in [HookType::Keyboard, HookType::GetMessage] {
            let guard = install_noop_hook(NoopHook::Real(hook)).unwrap_or_else(|code| panic!("{hook:?}: error {code}"));
            assert_eq!(guard.remove(), Ok(()));
        }
        // Dropping removes as well: a second removal of the same handle must then fail.
        let guard = install_noop_hook(NoopHook::Real(HookType::GetMessage)).expect("hook");
        let handle = guard.hook;
        drop(guard);
        // SAFETY: the handle is stale; Windows rejects it.
        assert!(unsafe { UnhookWindowsHookEx(handle) }.is_err(), "drop must already have removed the hook");
    }

    #[test]
    fn the_failing_calls_fail_with_the_documented_codes() {
        assert_eq!(install_noop_hook(NoopHook::InvalidIdOwnThread).err(), Some(1426)); // ERROR_INVALID_HOOK_FILTER
        assert_eq!(install_noop_hook(NoopHook::LowLevelOwnThread).err(), Some(1429)); // ERROR_GLOBAL_ONLY_HOOK
    }

    #[test]
    fn raw_input_flags_values() {
        assert_eq!(raw_input_flags(false), 0);
        assert_eq!(raw_input_flags(true), 0x100);
        assert_eq!(RIDEV_REMOVE.0, 1);
    }

    #[test]
    fn raw_keyboard_registers_and_is_removed() {
        let _one_at_a_time = raw_input_test_lock();
        let window = Window::create(WindowKind::MessageOnly).expect("window");
        let registration = register_raw_keyboard(window.hwnd(), false).expect("register");
        assert_eq!(registration.remove(), Ok(()));
        // INPUTSINK without a target window is refused by Windows.
        assert!(register_raw_keyboard(HWND(std::ptr::null_mut()), true).is_err());
    }

    #[test]
    fn polling_f24_works_for_every_api() {
        for api in PollApi::ALL {
            assert!(poll_key_state(api, 0x87), "{api:?}");
        }
    }

    #[test]
    fn hotkey_constants() {
        assert_eq!(HOTKEY_MODIFIERS, 0x4007);
        assert_eq!(HOTKEY_VK, 0x87);
    }
}
