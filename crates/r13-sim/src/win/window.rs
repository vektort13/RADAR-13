//! Hidden windows and the message pump.
//!
//! # Windows
//!
//! One window class, registered once per process, with one window procedure.
//! Two kinds of window are made from it, both never shown:
//!
//! * message-only (`HWND_MESSAGE` parent): target of Raw Input, clipboard
//!   format listener, clipboard owner on the private station;
//! * hidden top-level (`WS_POPUP`, no `WS_VISIBLE`, `WS_EX_TOOLWINDOW |
//!   WS_EX_NOACTIVATE`, size 0): only for `kbd-poll --with-window`, to make
//!   the polling thread a GUI thread that owns a real (invisible) window.
//!
//! # Window procedure
//!
//! Every message goes to `DefWindowProcW` untouched, with one exception:
//! `WM_RENDERFORMAT` for `CF_UNICODETEXT`, and only on a thread where
//! delayed rendering was armed (which requires a private window station).
//! In particular `WM_INPUT` is never opened: `GetRawInputData` does not
//! appear anywhere in this crate, and `WM_CLIPBOARDUPDATE`, `WM_HOTKEY` and
//! `WM_RENDERALLFORMATS` are ignored (a delayed format that was never
//! requested simply disappears when its owner window is destroyed).
//!
//! # Pump
//!
//! [`pump_until`] alternates between draining the thread's queue
//! (`PeekMessageW(PM_REMOVE)` + `DispatchMessageW`, at most
//! [`MAX_MESSAGES_PER_DRAIN`] messages per round so that a flood cannot keep
//! it past its end time) and `MsgWaitForMultipleObjectsEx(QS_ALLINPUT,
//! MWMO_INPUTAVAILABLE)` with the time left as timeout. While a low-level
//! hook is installed this is what lets Windows call the (no-op) hook
//! procedure promptly, so the user's input is not delayed. Messages are not
//! translated and never inspected beyond the `WM_QUIT` check.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::sync::OnceLock;
use std::time::Instant;

use windows::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WAIT_FAILED, WAIT_OBJECT_0, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, HWND_MESSAGE, MSG, MWMO_INPUTAVAILABLE,
    MsgWaitForMultipleObjectsEx, PM_REMOVE, PeekMessageW, QS_ALLINPUT, RegisterClassExW, WINDOW_EX_STYLE, WINDOW_STYLE,
    WM_QUIT, WM_RENDERFORMAT, WNDCLASSEXW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::PCWSTR;

use super::clipboard::{self, RenderOutcome};
use super::station::PrivateStation;
use super::{OwnedHandle, WinResult, last_error, now_utc_ms, wide, win};
use crate::limits;
use crate::pacing::wait_millis;

const CLASS_NAME: &str = "R13SimWindow";
/// Most messages dispatched before the pump looks at the clock again.
pub(crate) const MAX_MESSAGES_PER_DRAIN: u32 = 1_024;

/// One `WM_RENDERFORMAT` request served (or refused) by the window procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RenderEvent {
    /// Wall clock when the request arrived, Unix milliseconds.
    pub(crate) at_utc_ms: i64,
    /// What the handler did.
    pub(crate) outcome: RenderOutcome,
}

struct RenderLog {
    events: [Option<RenderEvent>; limits::MAX_RENDER_EVENTS],
    len: usize,
    overflow: u32,
}

thread_local! {
    static RENDER_ARMED: Cell<bool> = const { Cell::new(false) };
    static RENDER_LOG: RefCell<RenderLog> =
        const { RefCell::new(RenderLog { events: [None; limits::MAX_RENDER_EVENTS], len: 0, overflow: 0 }) };
}

/// Allows the window procedure of this thread to answer `WM_RENDERFORMAT`.
/// Requires proof of a private window station; the handler re-verifies the
/// station on every request anyway.
pub(crate) fn arm_delayed_render(_station: &PrivateStation) {
    RENDER_ARMED.with(|armed| armed.set(true));
}

/// Stops answering `WM_RENDERFORMAT` on this thread.
pub(crate) fn disarm_delayed_render() {
    // `try_with`: this may run from a destructor during thread teardown.
    let _ = RENDER_ARMED.try_with(|armed| armed.set(false));
}

/// Takes the render requests logged on this thread since the last call, and
/// how many more were served but not logged (cap [`limits::MAX_RENDER_EVENTS`]).
pub(crate) fn take_render_events() -> (Vec<RenderEvent>, u32) {
    RENDER_LOG
        .try_with(|log| match log.try_borrow_mut() {
            Ok(mut log) => {
                let events: Vec<RenderEvent> = log.events.iter().take(log.len).flatten().copied().collect();
                let overflow = log.overflow;
                log.len = 0;
                log.overflow = 0;
                (events, overflow)
            }
            Err(_) => (Vec::new(), 0),
        })
        .unwrap_or_default()
}

/// Handles `WM_RENDERFORMAT`. Runs inside the window procedure: it must not
/// panic and must not allocate through anything that can.
fn on_render_format(format: usize) {
    let armed = RENDER_ARMED.try_with(Cell::get).unwrap_or(false);
    if !armed || format != clipboard::CF_UNICODETEXT_ID as usize {
        return;
    }
    let at_utc_ms = now_utc_ms();
    let outcome = clipboard::render_lab_text();
    let _ = RENDER_LOG.try_with(|log| {
        if let Ok(mut log) = log.try_borrow_mut() {
            let index = log.len;
            match log.events.get_mut(index) {
                Some(slot) => {
                    *slot = Some(RenderEvent { at_utc_ms, outcome });
                    log.len = index + 1;
                }
                None => log.overflow = log.overflow.saturating_add(1),
            }
        }
    });
}

/// The one window procedure of the crate. See the module documentation.
unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if message == WM_RENDERFORMAT {
        on_render_format(wparam.0);
        return LRESULT(0);
    }
    // SAFETY: the arguments are exactly the ones Windows passed to this
    // window procedure for a window of this thread; they are forwarded
    // unchanged and never interpreted here.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

fn module_instance() -> WinResult<HINSTANCE> {
    // SAFETY: a null name asks for the handle of the executable itself.
    let module = win(unsafe { GetModuleHandleW(PCWSTR::null()) })?;
    Ok(module.into())
}

/// Handle of the executable, for APIs that want an `HINSTANCE`.
pub(crate) fn exe_instance() -> WinResult<HINSTANCE> {
    module_instance()
}

/// Registers the window class once per process; later calls return the first result.
fn ensure_class() -> WinResult<()> {
    static REGISTERED: OnceLock<WinResult<()>> = OnceLock::new();
    *REGISTERED.get_or_init(|| {
        let instance = module_instance()?;
        let name = wide(CLASS_NAME);
        let class = WNDCLASSEXW {
            cbSize: u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0),
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: PCWSTR(name.as_ptr()),
            ..Default::default()
        };
        // SAFETY: `class` is fully initialised, `name` outlives the call
        // (the system copies the class name), and `window_proc` has the
        // required signature and lives as long as the executable.
        let atom = unsafe { RegisterClassExW(&class) };
        if atom == 0 { Err(last_error()) } else { Ok(()) }
    })
}

/// Which kind of hidden window to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowKind {
    /// Child of `HWND_MESSAGE`: cannot be shown, enumerated or receive broadcasts.
    MessageOnly,
    /// A top-level window that is never made visible.
    HiddenTopLevel,
}

impl WindowKind {
    /// Label for the report.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            WindowKind::MessageOnly => "message-only",
            WindowKind::HiddenTopLevel => "hidden top-level",
        }
    }
}

/// A hidden window, destroyed on drop. Not `Send`: a window belongs to its thread.
#[derive(Debug)]
pub(crate) struct Window {
    hwnd: HWND,
    destroyed: bool,
    _not_send: PhantomData<*const ()>,
}

impl Window {
    /// Creates a hidden window of the given kind on the calling thread.
    pub(crate) fn create(kind: WindowKind) -> WinResult<Self> {
        ensure_class()?;
        let instance = module_instance()?;
        let class = wide(CLASS_NAME);
        let title = wide("");
        let (ex_style, style, parent) = match kind {
            WindowKind::MessageOnly => (WINDOW_EX_STYLE(0), WINDOW_STYLE(0), Some(HWND_MESSAGE)),
            WindowKind::HiddenTopLevel => (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, WS_POPUP, None),
        };
        // SAFETY: `class` and `title` are NUL-terminated UTF-16 strings that
        // outlive the call; the class was registered above; no creation
        // parameter is passed.
        let hwnd = win(unsafe {
            CreateWindowExW(
                ex_style,
                PCWSTR(class.as_ptr()),
                PCWSTR(title.as_ptr()),
                style,
                0,
                0,
                0,
                0,
                parent,
                None,
                Some(instance),
                None,
            )
        })?;
        Ok(Self { hwnd, destroyed: false, _not_send: PhantomData })
    }

    /// The window handle, valid until the guard is destroyed or dropped.
    pub(crate) fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Destroys the window now and reports the result.
    pub(crate) fn destroy(mut self) -> WinResult<()> {
        self.destroyed = true;
        // SAFETY: `hwnd` was created by this thread (the guard is not Send)
        // and has not been destroyed yet.
        win(unsafe { DestroyWindow(self.hwnd) })
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        if !self.destroyed {
            // SAFETY: as in `destroy`; this is the only other place the
            // window is destroyed, guarded by `destroyed`.
            let _ = unsafe { DestroyWindow(self.hwnd) };
        }
    }
}

/// Dispatches queued messages of the calling thread, at most
/// [`MAX_MESSAGES_PER_DRAIN`]. Returns `true` if `WM_QUIT` was seen.
pub(crate) fn drain_messages() -> bool {
    let mut message = MSG::default();
    for _ in 0..MAX_MESSAGES_PER_DRAIN {
        // SAFETY: `message` is a live, writable MSG; a null window filter
        // means "any message of this thread".
        if !unsafe { PeekMessageW(&mut message, None, 0, 0, PM_REMOVE) }.as_bool() {
            return false;
        }
        if message.message == WM_QUIT {
            return true;
        }
        // SAFETY: `message` was just filled in by PeekMessageW.
        unsafe { DispatchMessageW(&message) };
    }
    false
}

/// Why [`pump_until`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PumpEnd {
    /// The end time was reached.
    TimeUp,
    /// The signal handle became signalled.
    Signaled,
    /// `WM_QUIT` was received.
    Quit,
    /// The wait itself failed with this error code.
    Failed(u32),
}

/// Pumps the calling thread's messages until `end`, or until `signal`
/// becomes signalled, whichever is first. Never returns `TimeUp` early.
pub(crate) fn pump_until(end: Instant, signal: Option<&OwnedHandle>) -> PumpEnd {
    let handles: Vec<HANDLE> = signal.map(|handle| vec![handle.raw()]).unwrap_or_default();
    loop {
        if drain_messages() {
            return PumpEnd::Quit;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return PumpEnd::TimeUp;
        }
        let wait_handles = if handles.is_empty() { None } else { Some(handles.as_slice()) };
        // SAFETY: `wait_handles` (if any) points to live handles owned by
        // the caller for the duration of the call.
        let woke =
            unsafe { MsgWaitForMultipleObjectsEx(wait_handles, wait_millis(left), QS_ALLINPUT, MWMO_INPUTAVAILABLE) };
        if woke == WAIT_FAILED {
            return PumpEnd::Failed(last_error());
        }
        if !handles.is_empty() && woke == WAIT_OBJECT_0 {
            return PumpEnd::Signaled;
        }
        // Otherwise: messages arrived or the timeout elapsed; the loop decides which.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows::Win32::System::Threading::{CreateEventW, SetEvent};
    use windows::Win32::UI::WindowsAndMessaging::{
        IsWindow, IsWindowVisible, PostMessageW, PostQuitMessage, WM_APP, WM_INPUT,
    };

    fn event() -> OwnedHandle {
        // SAFETY: no name, no security attributes; the handle is owned by the wrapper.
        OwnedHandle::new(unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.expect("event"))
    }

    #[test]
    fn windows_are_hidden_and_destroyed() {
        for kind in [WindowKind::MessageOnly, WindowKind::HiddenTopLevel] {
            let window = Window::create(kind).expect("window");
            let hwnd = window.hwnd();
            // SAFETY: plain queries on a window handle.
            unsafe {
                assert!(IsWindow(Some(hwnd)).as_bool());
                assert!(!IsWindowVisible(hwnd).as_bool(), "{kind:?} must never be visible");
            }
            assert_eq!(window.destroy(), Ok(()));
            // SAFETY: plain query; a destroyed handle is simply "not a window".
            assert!(!unsafe { IsWindow(Some(hwnd)) }.as_bool());
        }
        let hwnd = {
            let window = Window::create(WindowKind::MessageOnly).expect("window");
            window.hwnd()
        };
        // SAFETY: plain query.
        assert!(!unsafe { IsWindow(Some(hwnd)) }.as_bool(), "drop must destroy the window");
    }

    #[test]
    fn pump_waits_for_the_full_time() {
        let start = Instant::now();
        let end = start + Duration::from_millis(60);
        assert_eq!(pump_until(end, None), PumpEnd::TimeUp);
        assert!(Instant::now() >= end);
    }

    #[test]
    fn pump_returns_at_once_when_time_is_already_up() {
        let start = Instant::now();
        assert_eq!(pump_until(start, None), PumpEnd::TimeUp);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn pump_ends_on_signal() {
        let signal = event();
        // SAFETY: the handle is a live event.
        unsafe { SetEvent(signal.raw()) }.expect("set");
        let far = Instant::now() + Duration::from_secs(30);
        assert_eq!(pump_until(far, Some(&signal)), PumpEnd::Signaled);
    }

    #[test]
    fn pump_ends_on_quit() {
        // SAFETY: posts WM_QUIT to this thread's own queue.
        unsafe { PostQuitMessage(0) };
        let far = Instant::now() + Duration::from_secs(30);
        assert_eq!(pump_until(far, None), PumpEnd::Quit);
    }

    #[test]
    fn drain_dispatches_everything_and_never_reads_wm_input() {
        let window = Window::create(WindowKind::MessageOnly).expect("window");
        // Unknown messages and WM_INPUT (with a null handle) go to DefWindowProc and vanish.
        for message in [WM_APP + 1, WM_INPUT, WM_APP + 2] {
            // SAFETY: posting to a window of this thread; the parameters are plain integers.
            unsafe { PostMessageW(Some(window.hwnd()), message, WPARAM(0), LPARAM(0)) }.expect("post");
        }
        assert!(!drain_messages());
        let mut probe = MSG::default();
        // SAFETY: `probe` is a live MSG.
        let left = unsafe { PeekMessageW(&mut probe, None, 0, 0, PM_REMOVE) }.as_bool();
        assert!(!left, "queue must be empty after a drain");
    }

    #[test]
    fn drain_is_bounded() {
        let window = Window::create(WindowKind::MessageOnly).expect("window");
        let total = MAX_MESSAGES_PER_DRAIN + 10;
        for _ in 0..total {
            // SAFETY: posting to a window of this thread.
            unsafe { PostMessageW(Some(window.hwnd()), WM_APP + 3, WPARAM(0), LPARAM(0)) }.expect("post");
        }
        assert!(!drain_messages());
        let mut left = 0;
        let mut probe = MSG::default();
        // SAFETY: `probe` is a live MSG.
        while unsafe { PeekMessageW(&mut probe, Some(window.hwnd()), WM_APP + 3, WM_APP + 3, PM_REMOVE) }.as_bool() {
            left += 1;
        }
        assert_eq!(left, 10, "one drain handles at most MAX_MESSAGES_PER_DRAIN messages");
    }

    #[test]
    fn render_requests_are_ignored_unless_armed() {
        // Not armed (and this test process is on no private station): the
        // handler must do nothing at all.
        let window = Window::create(WindowKind::MessageOnly).expect("window");
        // SAFETY: calling our own window procedure on our own window with plain integers.
        let result = unsafe {
            window_proc(window.hwnd(), WM_RENDERFORMAT, WPARAM(clipboard::CF_UNICODETEXT_ID as usize), LPARAM(0))
        };
        assert_eq!(result, LRESULT(0));
        assert_eq!(take_render_events(), (Vec::new(), 0));
    }

    #[test]
    fn armed_render_is_refused_outside_a_private_station() {
        // Arm the flag directly (production code needs a PrivateStation to do
        // so) and check that the handler's own verification still refuses.
        RENDER_ARMED.with(|armed| armed.set(true));
        let window = Window::create(WindowKind::MessageOnly).expect("window");
        for _ in 0..(limits::MAX_RENDER_EVENTS + 2) {
            // SAFETY: as above.
            unsafe {
                window_proc(window.hwnd(), WM_RENDERFORMAT, WPARAM(clipboard::CF_UNICODETEXT_ID as usize), LPARAM(0))
            };
        }
        // A different format is not even considered.
        // SAFETY: as above.
        unsafe { window_proc(window.hwnd(), WM_RENDERFORMAT, WPARAM(1), LPARAM(0)) };
        disarm_delayed_render();
        let (events, overflow) = take_render_events();
        assert_eq!(events.len(), limits::MAX_RENDER_EVENTS);
        assert_eq!(overflow, 2);
        assert!(events.iter().all(|e| e.outcome == RenderOutcome::Refused), "{events:?}");
        assert_eq!(take_render_events(), (Vec::new(), 0), "the log is emptied by taking it");
    }
}
