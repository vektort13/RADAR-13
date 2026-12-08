//! The window side: windows, browsers, tray, and the routing between the
//! pages, the pipe worker and the user. Runs on the main (STA) thread.
//!
//! # Event flow
//!
//! Window messages, WebView2 callbacks and the worker's wake-ups are turned
//! into [`Event`]s and queued; the queue is drained with the [`App`]
//! borrowed mutably, one event at a time. A call into Win32 or WebView2
//! that re-enters the window procedure (`ShowWindow` sends `WM_SIZE`, for
//! example) only queues; the outer drain handles it next.
//!
//! Window messages drain at once ([`post`]). WebView2 callbacks never act
//! inside the callback ([`post_deferred`]): they queue and post
//! `WM_APP_DRAIN` to the main window, so, for example, the controller is
//! never closed from inside one of its own completion handlers (doing so
//! crashed the browser host at the end of a self-check).
//! The queue holds at most [`MAX_QUEUED_EVENTS`] (4096) events; beyond that
//! events are dropped and counted (window messages come again; the worker's
//! wake-up is re-armed by [`LinkHandle::drain`]).
//!
//! The tray menu has a message loop of its own (`TrackPopupMenu`). It never
//! runs inside [`App::handle`]: the tray event posts `WM_APP_MENU`, the
//! window procedure shows the menu with nothing borrowed, and the choice
//! comes back as [`Event::MenuChosen`]. So the worker's events and the
//! pages' messages are handled while the menu is open (the page's watchdog
//! would otherwise call the status stale after 3.5 s, and a prompt would
//! wait for the menu to close).
//!
//! # Windows
//!
//! Sizes are logical pixels of the client area, scaled by the DPI of the
//! window's monitor and clamped to its work area ([`crate::geometry`]); a
//! change of scale (`WM_DPICHANGED`) takes the rectangle Windows suggests.
//!
//! * **Main** (`index.html`): shown at start, except with `--background`
//!   when the tray icon could be added (then it starts hidden; without the
//!   icon it starts minimised and inactive). Closing it hides it to the
//!   notification area when the tray icon exists, otherwise the host exits.
//!   A second start of the host (`WM_APP_ACTIVATE`), the tray's "Open" or a
//!   click on the tray icon shows it again. The installer's registered
//!   message [`EXIT_MESSAGE_NAME`] ends the host like the tray's "Exit".
//! * **Prompt** (`popup.html`): created (or shown again) when a `prompt`
//!   arrives while the main window is hidden or minimised — also a prompt
//!   the service sends again after a reconnect, and one that replaces an
//!   open prompt with the same `seq`; hidden again when its page sends
//!   `hide_window` or the user closes it. Created at the bottom right of
//!   the primary monitor's work area; the user may resize it (down to
//!   [`geometry::POPUP_MIN_CLIENT`]) and move it, and it is shown again
//!   where it was.
//! * **Self-check**: one off-screen window with the requested page.
//!
//! Window capture is allowed by default. With `--exclude-from-capture`,
//! every window asks for its own exclusion right after it is created,
//! and its page's `hello` reports that window's affinity as read back
//! ([`PageFeed::set_capture_excluded`]): the prompt window's result is not
//! taken from the main window. A read-back of `WDA_EXCLUDEFROMCAPTURE` says
//! what Windows stored, not that a capture of the window comes out blank
//! (not measured).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use r13_model::ServerMessage;
use serde_json::{Value, json};
use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, GetSystemMetrics,
    IsIconic, IsWindowVisible, KillTimer, MB_ICONERROR, MB_OK, MINMAXINFO, MSG, MessageBoxW, PostMessageW,
    PostQuitMessage, SHOW_WINDOW_CMD, SM_CXICON, SM_CXSMICON, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_HIDE,
    SW_RESTORE, SW_SHOW, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOZORDER, SetTimer, SetWindowPos, ShowWindow,
    TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_DPICHANGED,
    WM_GETMINMAXINFO, WM_LBUTTONUP, WM_MOVE, WM_NCDESTROY, WM_SETTINGCHANGE, WM_SHOWWINDOW, WM_SIZE, WM_TIMER, WM_USER,
    WS_CAPTION, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_OVERLAPPEDWINDOW, WS_POPUP, WS_SYSMENU,
    WS_THICKFRAME,
};
use windows::core::{PCWSTR, w};

use crate::args::Options;
use crate::bridge::{self, HelloInfo, PageEnvelope, Refusal, UiAction};
use crate::feed::PageFeed;
use crate::geometry::{self, Placement};
use crate::layout::Layout;
use crate::link::worker::{LinkHandle, WorkerConfig, system_challenges};
use crate::link::{HostEvent, PageId};
use crate::origin::{MAIN_PAGE_URL, POPUP_PAGE_URL};
use crate::recovery::{FailureAction, ProcessFailure, Recovery, Tick as RecoveryTick};
use crate::selfcheck::{self, Run, Step};
use crate::settings::{self, Locale, Settings};
use crate::sound::AlertSounds;
use crate::webview::{self, Blocked, Browser, BrowserEvent, BrowserOptions};
use crate::win::{self, Icon, Tray};

/// The worker has events.
pub const WM_APP_LINK: u32 = WM_APP + 1;
/// Notification-area icon callback.
pub const WM_APP_TRAY: u32 = WM_APP + 2;
/// A second start asks this host to show its window.
pub const WM_APP_ACTIVATE: u32 = WM_APP + 3;
/// Shows the tray menu, outside the event queue's borrow (wParam: 1 = English labels).
const WM_APP_MENU: u32 = WM_APP + 5;
/// The self-check timer.
const TIMER_SELF_CHECK: usize = 1;
/// A bounded, asynchronous content exit before hiding a window to the tray.
const TIMER_WINDOW_HIDE: usize = 2;
/// Polls recovery deadlines without blocking service messages or input.
const TIMER_BROWSER_RECOVERY: usize = 3;
const WINDOW_HIDE_MS: u32 = 120;
// Fixed scripts only: no service data or page input enters script source.
const WINDOW_SHOW_SCRIPT: &str = "window.dispatchEvent(new CustomEvent('r13:window-show',{detail:{durationMs:180}}));";
const WINDOW_HIDE_SCRIPT: &str = "(()=>{const animate=!window.matchMedia('(prefers-reduced-motion: reduce)').matches&&!document.body.classList.contains('reduce-motion');window.dispatchEvent(new CustomEvent('r13:window-hide',{detail:{durationMs:120}}));return animate;})()";
const MOTION_ENABLED_SCRIPT: &str =
    "window.dispatchEvent(new CustomEvent('r13:motion-policy',{detail:{enabled:true}}));";
const MOTION_DISABLED_SCRIPT: &str =
    "window.dispatchEvent(new CustomEvent('r13:motion-policy',{detail:{enabled:false}}));";
/// Largest number of queued events.
pub const MAX_QUEUED_EVENTS: usize = 4096;
/// Style of the prompt window: a caption and a resizable frame, no
/// minimise or maximise box.
const POPUP_STYLE: WINDOW_STYLE = WINDOW_STYLE(WS_POPUP.0 | WS_CAPTION.0 | WS_SYSMENU.0 | WS_THICKFRAME.0);
/// Tray notifications (NOTIFYICON_VERSION_4): a click or Enter/Space on the icon.
const NIN_SELECT: u32 = WM_USER;
const NIN_KEYSELECT: u32 = WM_USER | 0x1;

fn utc_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_millis()).ok())
        .unwrap_or(0)
}

/// The message Explorer broadcasts when the taskbar is recreated.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

/// Name of the registered message with which the installer asks a window
/// host to exit (`r13-setup`, `layout::WINDOW_EXIT_MESSAGE`; a test there
/// holds the two names together). It is handled exactly like the tray
/// menu's Exit: an orderly exit without a question. A process that can
/// post it to this window can end this process anyway.
pub const EXIT_MESSAGE_NAME: &str = "RADAR13.Exit.v1";

/// [`EXIT_MESSAGE_NAME`] as registered (0 until [`run`] registers it).
static EXIT_MESSAGE: AtomicU32 = AtomicU32::new(0);

/// Registers [`EXIT_MESSAGE_NAME`] (the same number in every process of
/// the session) and keeps it for [`window_proc`].
fn register_exit_message() {
    let name = windows::core::HSTRING::from(EXIT_MESSAGE_NAME);
    // SAFETY: plain call; `name` lives across it.
    let message = unsafe { windows::Win32::UI::WindowsAndMessaging::RegisterWindowMessageW(&name) };
    EXIT_MESSAGE.store(message, Ordering::Relaxed);
}

/// What the window side reacts to.
#[derive(Debug)]
pub enum Event {
    EnvironmentReady(u64, Result<ICoreWebView2Environment, String>),
    BrowserReady(PageId, u64, Result<Browser, String>),
    Browser(PageId, u64, BrowserEvent),
    Resized(HWND),
    VisibilityChanged(HWND),
    Moved(HWND),
    CloseRequested(HWND),
    Destroyed(HWND),
    Tray(u32),
    /// The command chosen in the tray menu (0: none).
    MenuChosen(u32),
    TaskbarCreated,
    LinkWake,
    Activate,
    Timer {
        hwnd: HWND,
        id: usize,
    },
    MotionPolicyChanged,
    HideMotionResult {
        page: PageId,
        deadline: Instant,
        result: Result<String, String>,
    },
    DomReady(Result<String, String>),
    PageReport(Result<String, String>),
    Captured(Result<(), String>),
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    static QUEUE: RefCell<VecDeque<Event>> = const { RefCell::new(VecDeque::new()) };
    static DROPPED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The main window, which receives `WM_APP_DRAIN`.
    static DRAIN_WINDOW: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    static DRAIN_POSTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Handle the queued events (posted to the main window).
const WM_APP_DRAIN: u32 = WM_APP + 4;

/// Queues an event from a window procedure and handles the queue at once
/// (unless it is already being handled further up the stack).
pub fn post(event: Event) {
    enqueue(event);
    drain();
}

/// Queues an event from a WebView2 callback. It is handled later from the
/// main window's procedure: acting inside the callback (closing the
/// controller that is calling us, for example) is not safe.
pub fn post_deferred(event: Event) {
    enqueue(event);
    if !DRAIN_POSTED.with(std::cell::Cell::get) {
        let hwnd = HWND(DRAIN_WINDOW.with(std::cell::Cell::get) as *mut core::ffi::c_void);
        // SAFETY: posting a private message without pointers to our own window.
        if unsafe { PostMessageW(Some(hwnd), WM_APP_DRAIN, WPARAM(0), LPARAM(0)) }.is_ok() {
            DRAIN_POSTED.with(|posted| posted.set(true));
        }
    }
}

fn enqueue(event: Event) {
    let queued = QUEUE.with(|queue| {
        let mut queue = queue.borrow_mut();
        if queue.len() >= MAX_QUEUED_EVENTS {
            false
        } else {
            queue.push_back(event);
            true
        }
    });
    if !queued {
        DROPPED.with(|dropped| dropped.set(dropped.get().saturating_add(1)));
    }
}

fn drain() {
    loop {
        let Some(event) = QUEUE.with(|queue| queue.borrow_mut().pop_front()) else {
            return;
        };
        let handled = APP.with(|app| match app.try_borrow_mut() {
            Ok(mut guard) => {
                if let Some(app) = guard.as_mut() {
                    app.handle(event);
                }
                true
            }
            Err(_) => {
                QUEUE.with(|queue| queue.borrow_mut().push_front(event));
                false
            }
        });
        if !handled {
            return;
        }
    }
}

fn loword(value: isize) -> u32 {
    (value as usize & 0xFFFF) as u32
}

extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_SIZE => post(Event::Resized(hwnd)),
        WM_SHOWWINDOW => post(Event::VisibilityChanged(hwnd)),
        WM_MOVE => post(Event::Moved(hwnd)),
        WM_CLOSE => post(Event::CloseRequested(hwnd)),
        WM_DESTROY => post(Event::Destroyed(hwnd)),
        WM_TIMER => post(Event::Timer { hwnd, id: wparam.0 }),
        WM_SETTINGCHANGE => post(Event::MotionPolicyChanged),
        WM_APP_LINK => post(Event::LinkWake),
        WM_APP_TRAY => post(Event::Tray(loword(lparam.0))),
        WM_APP_ACTIVATE => post(Event::Activate),
        WM_APP_DRAIN => {
            DRAIN_POSTED.with(|posted| posted.set(false));
            drain();
        }
        WM_APP_MENU => {
            // Runs here, not inside `App::handle`: the menu's own message loop
            // must not find the window side borrowed, or every event (the
            // worker's wake-ups, the pages' messages) would wait for the menu.
            let labels = if wparam.0 == 1 {
                ["Open", "Documentation", "Exit"]
            } else {
                ["Открыть", "Документация", "Выход"]
            };
            post(Event::MenuChosen(win::tray_menu(hwnd, labels)));
        }
        WM_GETMINMAXINFO => {
            let min_client = if win::is_class(hwnd, win::MAIN_CLASS) {
                Some(geometry::MAIN_MIN_CLIENT)
            } else if win::is_class(hwnd, win::POPUP_CLASS) {
                Some(geometry::POPUP_MIN_CLIENT)
            } else {
                None
            };
            let info = lparam.0 as *mut MINMAXINFO;
            if let Some(min_client) = min_client
                && !info.is_null()
            {
                // Logical pixels at the window's own DPI, never more than its work area.
                let dpi = win::dpi_of(hwnd);
                let (x, y) = geometry::min_track(min_client, dpi, win::frame_of(hwnd, dpi), win::work_area_of(hwnd));
                // SAFETY: for WM_GETMINMAXINFO, lParam points to a MINMAXINFO owned by the system.
                unsafe {
                    (*info).ptMinTrackSize.x = x;
                    (*info).ptMinTrackSize.y = y;
                }
            }
            return LRESULT(0);
        }
        WM_DPICHANGED => {
            // The monitor's scale changed, or the window moved to a monitor with
            // another one: take the rectangle Windows suggests, which keeps the
            // logical size. WM_SIZE follows and fits the browser.
            let suggested = lparam.0 as *const RECT;
            if !suggested.is_null() {
                // SAFETY: for WM_DPICHANGED, lParam points to a RECT owned by the system.
                let rect = unsafe { *suggested };
                win::set_placement(
                    hwnd,
                    Placement {
                        x: rect.left,
                        y: rect.top,
                        width: rect.right - rect.left,
                        height: rect.bottom - rect.top,
                    },
                );
            }
            return LRESULT(0);
        }
        other if other != 0 && other == TASKBAR_CREATED.load(Ordering::Relaxed) => post(Event::TaskbarCreated),
        other if other != 0 && other == EXIT_MESSAGE.load(Ordering::Relaxed) => {
            post(Event::MenuChosen(win::CMD_EXIT));
        }
        WM_NCDESTROY => {
            win::unmark_instance(hwnd);
            // SAFETY: default processing of a message of our own window.
            return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
        }
        // SAFETY: default processing of a message of our own window.
        _ => return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
    match message {
        // Moving still needs the default processing.
        // SAFETY: as above.
        WM_MOVE | WM_SIZE => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
        _ => LRESULT(0),
    }
}

/// Counters of what was refused or dropped.
#[derive(Clone, Copy, Debug, Default)]
struct Counters {
    navigations: u64,
    frame_navigations: u64,
    new_windows: u64,
    requests: u64,
    permissions: u64,
    downloads: u64,
    external_schemes: u64,
    screen_captures: u64,
    basic_auth: u64,
    messages_dropped: u64,
    page_messages_ignored: u64,
    page_refusals: u64,
    process_failures: u64,
    browser_restarts: u64,
    docs_opened: u64,
}

impl Counters {
    fn count(&mut self, blocked: Blocked) {
        let slot = match blocked {
            Blocked::Navigation => &mut self.navigations,
            Blocked::FrameNavigation => &mut self.frame_navigations,
            Blocked::NewWindow => &mut self.new_windows,
            Blocked::Request => &mut self.requests,
            Blocked::Permission => &mut self.permissions,
            Blocked::Download => &mut self.downloads,
            Blocked::ExternalScheme => &mut self.external_schemes,
            Blocked::ScreenCapture => &mut self.screen_captures,
            Blocked::BasicAuth => &mut self.basic_auth,
            Blocked::Message => &mut self.messages_dropped,
        };
        *slot = slot.saturating_add(1);
    }

    fn to_json(self) -> Value {
        json!({
            "navigations": self.navigations,
            "frame_navigations": self.frame_navigations,
            "new_windows": self.new_windows,
            "requests": self.requests,
            "permissions": self.permissions,
            "downloads": self.downloads,
            "external_schemes": self.external_schemes,
            "screen_captures": self.screen_captures,
            "basic_auth": self.basic_auth,
            "web_messages_dropped": self.messages_dropped,
            "page_messages_ignored": self.page_messages_ignored,
            "page_refusals": self.page_refusals,
            "process_failures": self.process_failures,
            "browser_restarts": self.browser_restarts,
        })
    }
}

#[derive(Debug)]
struct Surface {
    hwnd: HWND,
    page: PageId,
    browser: Option<Browser>,
    creating: bool,
    loading: bool,
    unresponsive_since: Option<Instant>,
    /// Reopening cancels this deadline. No sleeps or animation callbacks
    /// hold up the STA, service messages, or a security decision.
    hide: HideTransition,
}

/// The timer and script completion can arrive after a reopen, or even
/// after another close. Only the active exit may finish hiding a surface.
#[derive(Debug, Default)]
struct HideTransition {
    deadline: Option<Instant>,
}

impl HideTransition {
    fn begin(&mut self, now: Instant) -> Option<Instant> {
        if self.deadline.is_some() {
            return None;
        }
        let deadline = now + Duration::from_millis(u64::from(WINDOW_HIDE_MS));
        self.deadline = Some(deadline);
        Some(deadline)
    }

    fn cancel(&mut self) -> bool {
        self.deadline.take().is_some()
    }

    fn finish(&mut self, deadline: Instant) -> bool {
        if self.deadline != Some(deadline) {
            return false;
        }
        self.deadline = None;
        true
    }

    fn finish_due(&mut self, now: Instant) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline && self.finish(deadline))
    }
}

/// What `main` decided before the window side starts.
#[derive(Debug)]
pub struct Setup {
    pub options: Options,
    pub layout: Layout,
    pub settings_path: Option<PathBuf>,
    pub user_data: PathBuf,
}

/// The outcome of a run.
#[derive(Debug)]
pub struct Outcome {
    pub exit_code: i32,
    pub report: Option<Value>,
}

/// See the [module documentation](self).
#[derive(Debug)]
pub struct App {
    options: Options,
    layout: Layout,
    settings_path: Option<PathBuf>,
    settings: Settings,
    sounds: AlertSounds,
    security_alerts: crate::sound::AlertGate,
    security_record: Option<u64>,
    security_mutes: crate::security_mutes::NativeMuteStore,
    feed: PageFeed,
    link: Option<LinkHandle>,
    environment: Option<ICoreWebView2Environment>,
    user_data: PathBuf,
    recovery: Recovery,
    main: Surface,
    popup: Option<Surface>,
    tray: Option<Tray>,
    /// Kept alive: the window classes use it.
    _icon_big: Option<Icon>,
    icon_small: Option<Icon>,
    counters: Counters,
    /// The display affinity of the first window (main, or the page under
    /// self-check), read back.
    capture_affinity: u32,
    started: Instant,
    run: Option<Run>,
    outcome: Option<Outcome>,
    quitting: bool,
}

/// The `link` worker's waker: posts `WM_APP_LINK` to the main window.
fn waker_for(hwnd: HWND) -> crate::link::worker::Waker {
    let raw = hwnd.0 as isize;
    Box::new(move || {
        let hwnd = HWND(raw as *mut core::ffi::c_void);
        // SAFETY: posting a private message without pointers; a window that
        // no longer exists makes the call fail harmlessly.
        let _ = unsafe { PostMessageW(Some(hwnd), WM_APP_LINK, WPARAM(0), LPARAM(0)) };
    })
}

fn create_window(
    class: PCWSTR,
    title: PCWSTR,
    ex_style: WINDOW_EX_STYLE,
    style: windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE,
    rect: (i32, i32, i32, i32),
) -> Result<HWND, String> {
    // SAFETY: the class was registered with `window_proc`; strings are static literals.
    unsafe {
        CreateWindowExW(
            ex_style,
            class,
            title,
            style,
            rect.0,
            rect.1,
            rect.2,
            rect.3,
            None,
            None,
            Some(win::instance()),
            None,
        )
    }
    .map_err(|error| format!("window: {error}"))
}

/// The first ShowWindow may obey STARTUPINFO's SW_HIDE instead of our command
/// when a task or shell starts the host hidden. An explicit user open must win.
fn show_window_reliably(hwnd: HWND, command: SHOW_WINDOW_CMD) {
    // SAFETY: both calls concern our own window on its creating thread.
    unsafe {
        let _ = ShowWindow(hwnd, command);
        if !IsWindowVisible(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, command);
        }
    }
}

/// Runs the host until it exits. `setup` decides the mode.
pub fn run(setup: Setup) -> Result<Outcome, String> {
    let self_check = setup.options.self_check.clone();
    // SAFETY: plain call; the name is a static literal.
    TASKBAR_CREATED.store(
        unsafe { windows::Win32::UI::WindowsAndMessaging::RegisterWindowMessageW(w!("TaskbarCreated")) },
        Ordering::Relaxed,
    );
    register_exit_message();
    // SAFETY: plain metric queries.
    let (big_px, small_px) = unsafe { (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CXSMICON)) };
    let icon_big = Icon::from_mark(u32::try_from(big_px).unwrap_or(32));
    let icon_small = Icon::from_mark(u32::try_from(small_px).unwrap_or(16));
    let (Some(big), Some(small)) = (icon_big.as_ref(), icon_small.as_ref()) else {
        return Err("the icon could not be created".to_string());
    };

    let settings = setup.settings_path.as_deref().map(settings::load).unwrap_or_default();
    let (main_hwnd, page) = match &self_check {
        Some(check) => {
            win::register_class(win::SELF_CHECK_CLASS, Some(window_proc), big, small);
            // Off-screen: left of the whole virtual screen.
            // SAFETY: plain metric queries.
            let (left, top) = unsafe { (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN)) };
            // The client size the page gets in the product, in logical pixels (not clamped to a screen).
            let client = match check.page {
                PageId::Main => geometry::MAIN_CLIENT,
                PageId::Popup => geometry::POPUP_CLIENT,
            };
            let (style, ex_style) = (WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
            let dpi = win::system_dpi();
            let size = geometry::outer(client, dpi, win::frame_for(style, ex_style, dpi));
            let hwnd = create_window(
                win::SELF_CHECK_CLASS,
                w!("RADAR-13 self-check"),
                ex_style,
                style,
                (left - size.0 - 64, top, size.0, size.1),
            )?;
            // Off-screen the window takes the DPI of the nearest monitor: size it for that one.
            let dpi = win::dpi_of(hwnd);
            let (width, height) = geometry::outer(client, dpi, win::frame_of(hwnd, dpi));
            win::set_placement(hwnd, Placement { x: left - width - 64, y: top, width, height });
            (hwnd, check.page)
        }
        None => {
            win::register_class(win::MAIN_CLASS, Some(window_proc), big, small);
            win::register_class(win::POPUP_CLASS, Some(window_proc), big, small);
            let dpi = win::system_dpi();
            let size = geometry::outer(
                geometry::MAIN_CLIENT,
                dpi,
                win::frame_for(WS_OVERLAPPEDWINDOW, WINDOW_EX_STYLE(0), dpi),
            );
            let hwnd = create_window(
                win::MAIN_CLASS,
                w!("RADAR-13"),
                WINDOW_EX_STYLE(0),
                WS_OVERLAPPEDWINDOW,
                (CW_USEDEFAULT, CW_USEDEFAULT, size.0, size.1),
            )?;
            // A second start of this instance finds this window by the mark (`main.rs`).
            win::mark_instance(hwnd, &setup.options.instance_name());
            // Still hidden: the logical size at the DPI of the monitor Windows chose, inside its work area.
            let dpi = win::dpi_of(hwnd);
            win::set_placement(
                hwnd,
                geometry::keep_inside(
                    geometry::MAIN_CLIENT,
                    dpi,
                    win::frame_of(hwnd, dpi),
                    win::origin_of(hwnd),
                    win::work_area_of(hwnd),
                ),
            );
            (hwnd, PageId::Main)
        }
    };
    DRAIN_WINDOW.with(|cell| cell.set(main_hwnd.0 as isize));
    win::light_title_bar(main_hwnd);
    let capture_affinity = win::set_capture_exclusion(main_hwnd, setup.options.exclude_from_capture);
    let hello = HelloInfo {
        host_version: env!("CARGO_PKG_VERSION"),
        locale: settings.locale,
        dev_mode: setup.options.dev,
        // Replaced per page by its own window's read-back (`PageFeed::set_capture_excluded`).
        capture_excluded: false,
        sound_enabled: settings.sound_enabled,
    };
    let mut feed = PageFeed::new(hello);
    feed.set_capture_excluded(page, capture_affinity == win::AFFINITY_EXCLUDED);

    let link = if setup.options.demo {
        None
    } else {
        // The installed service's pipe, or the developer one with `--dev`.
        let config = WorkerConfig::for_pipe(setup.options.pipe_name());
        Some(
            LinkHandle::spawn(config, system_challenges(), waker_for(main_hwnd))
                .map_err(|error| format!("worker thread: {error}"))?,
        )
    };

    let mut tray = None;
    if self_check.is_none() {
        let mut icon_tray = Tray::new(main_hwnd, WM_APP_TRAY);
        icon_tray.add(small);
        // `--background`: only the icon; without an icon (no taskbar yet) the
        // window starts minimised and inactive, so it can still be reached.
        let show = match (setup.options.background, icon_tray.is_added()) {
            (false, _) => Some(SW_SHOW),
            (true, true) => None,
            (true, false) => Some(windows::Win32::UI::WindowsAndMessaging::SW_SHOWMINNOACTIVE),
        };
        tray = Some(icon_tray);
        if let Some(show) = show {
            // SAFETY: showing our own window.
            let _ = unsafe { ShowWindow(main_hwnd, show) };
        }
    } else {
        // SAFETY: showing our own window without activating it.
        let _ = unsafe { ShowWindow(main_hwnd, SW_SHOWNOACTIVATE) };
        // SAFETY: a timer on our own window.
        unsafe { SetTimer(Some(main_hwnd), TIMER_SELF_CHECK, 100, None) };
    }

    let run_state = self_check.as_ref().map(|check| Run::new(check.wait_ms, setup.options.demo));
    let app = App {
        settings,
        security_alerts: crate::sound::AlertGate::new(true),
        security_record: None,
        security_mutes: crate::security_mutes::NativeMuteStore::new(
            self_check.is_none() && !setup.options.demo && !setup.options.dev,
        ),
        // Capture/self-check/demo/developer runs never produce machine audio.
        sounds: AlertSounds::new(
            settings.sound_enabled,
            self_check.is_none() && !setup.options.demo && !setup.options.dev,
        ),
        feed,
        link,
        environment: None,
        main: Surface {
            hwnd: main_hwnd,
            page,
            browser: None,
            creating: true,
            loading: true,
            unresponsive_since: None,
            hide: HideTransition::default(),
        },
        user_data: setup.user_data.clone(),
        recovery: Recovery::new(Instant::now()),
        popup: None,
        tray,
        _icon_big: icon_big,
        icon_small,
        counters: Counters::default(),
        capture_affinity,
        started: Instant::now(),
        run: run_state,
        outcome: None,
        quitting: false,
        options: setup.options,
        layout: setup.layout,
        settings_path: setup.settings_path,
    };
    APP.with(|slot| *slot.borrow_mut() = Some(app));

    // SAFETY: a timer on our own window; recovery deadlines run only on this UI thread.
    if unsafe { SetTimer(Some(main_hwnd), TIMER_BROWSER_RECOVERY, 250, None) } == 0 {
        APP.with(|slot| slot.borrow_mut().take());
        return Err("browser recovery timer could not be created".to_string());
    }
    let started = webview::create_environment(&setup.user_data, self_check.is_some(), |result| {
        post_deferred(Event::EnvironmentReady(1, result));
    });
    if let Err(error) = started {
        post_deferred(Event::EnvironmentReady(1, Err(error)));
    }

    let mut message = MSG::default();
    // SAFETY: the standard message loop of this thread.
    loop {
        // GetMessage returns -1 on failure, not a message to dispatch.
        // Treating every nonzero BOOL as success can replay an old MSG.
        // SAFETY: message is valid for writes; this is the UI thread's message loop.
        let received = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if received.0 == -1 {
            APP.with(|slot| {
                if let Some(app) = slot.borrow_mut().as_mut() {
                    app.fatal("the window message loop failed");
                }
            });
            break;
        }
        if received.0 == 0 {
            break;
        }
        // SAFETY: as above.
        unsafe {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    let app = APP.with(|slot| slot.borrow_mut().take());
    let outcome = app.and_then(|mut app| {
        app.shut_down();
        app.outcome.take()
    });
    Ok(outcome.unwrap_or(Outcome { exit_code: i32::try_from(message.wParam.0).unwrap_or(0), report: None }))
}

impl App {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn surface(&self, page: PageId) -> Option<&Surface> {
        if self.main.page == page { Some(&self.main) } else { self.popup.as_ref().filter(|popup| popup.page == page) }
    }

    fn surface_mut(&mut self, page: PageId) -> Option<&mut Surface> {
        if self.main.page == page {
            Some(&mut self.main)
        } else {
            self.popup.as_mut().filter(|popup| popup.page == page)
        }
    }

    fn surface_by_hwnd(&self, hwnd: HWND) -> Option<&Surface> {
        if self.main.hwnd == hwnd { Some(&self.main) } else { self.popup.as_ref().filter(|popup| popup.hwnd == hwnd) }
    }

    fn handle(&mut self, event: Event) {
        // COM completions may arrive while the windows are being destroyed.
        // A late controller must be closed, never installed into a closing host.
        if self.quitting && !matches!(&event, Event::Destroyed(_)) {
            if let Event::BrowserReady(_, _, Ok(browser)) = event {
                browser.close();
            }
            return;
        }
        match event {
            Event::EnvironmentReady(generation, result) => {
                if !self.recovery.accepts(generation) {
                    return;
                }
                let environment = match result {
                    Ok(environment) => environment,
                    Err(error) => {
                        self.recover_browser(&error);
                        return;
                    }
                };
                self.environment = Some(environment);
                self.create_browser(self.main.page);
                if self.popup.is_some() {
                    self.create_browser(PageId::Popup);
                }
            }
            Event::BrowserReady(page, generation, result) => self.browser_ready(page, generation, result),
            Event::Browser(page, generation, event) => {
                if self.recovery.accepts(generation) {
                    self.browser_event(page, event);
                }
            }
            Event::Resized(hwnd) | Event::VisibilityChanged(hwnd) => {
                if let Some(browser) = self.surface_by_hwnd(hwnd).and_then(|s| s.browser.as_ref()) {
                    browser.sync_parent(hwnd);
                }
            }
            Event::Moved(hwnd) => {
                if let Some(browser) = self.surface_by_hwnd(hwnd).and_then(|s| s.browser.as_ref()) {
                    browser.moved();
                }
            }
            Event::CloseRequested(hwnd) => self.close_requested(hwnd),
            Event::Destroyed(hwnd) => {
                if hwnd == self.main.hwnd {
                    let code = self.outcome.as_ref().map_or(0, |outcome| outcome.exit_code);
                    // SAFETY: ends this thread's message loop.
                    unsafe { PostQuitMessage(code) };
                }
            }
            Event::Tray(notification) => self.tray_event(notification),
            Event::MenuChosen(command) => match command {
                win::CMD_OPEN => self.show_main(),
                win::CMD_DOCS => self.ui_action(PageId::Main, UiAction::OpenDocs(None)),
                win::CMD_EXIT => self.quit(0),
                _ => {}
            },
            Event::TaskbarCreated => {
                if let (Some(tray), Some(icon)) = (self.tray.as_mut(), self.icon_small.as_ref()) {
                    tray.add(icon);
                }
            }
            Event::LinkWake => self.link_events(),
            Event::Activate => self.show_main(),
            Event::Timer { hwnd, id } => match id {
                TIMER_SELF_CHECK if hwnd == self.main.hwnd => self.self_check_tick(),
                TIMER_WINDOW_HIDE => self.hide_tick(hwnd),
                TIMER_BROWSER_RECOVERY if hwnd == self.main.hwnd => self.browser_recovery_tick(),
                _ => {}
            },
            Event::MotionPolicyChanged => {
                for page in [PageId::Main, PageId::Popup] {
                    self.motion_policy(page);
                }
                if !win::client_area_animations_enabled() {
                    for surface in [Some(&mut self.main), self.popup.as_mut()].into_iter().flatten() {
                        if surface.hide.cancel() {
                            // SAFETY: timer and visibility changes concern our own window.
                            unsafe {
                                let _ = KillTimer(Some(surface.hwnd), TIMER_WINDOW_HIDE);
                                let _ = ShowWindow(surface.hwnd, SW_HIDE);
                            }
                        }
                    }
                }
            }
            Event::HideMotionResult { page, deadline, result } => {
                if result.as_deref() != Ok("true")
                    && let Some(surface) = self.surface_mut(page)
                    && surface.hide.finish(deadline)
                {
                    // Reduced motion and script failures do not wait for a
                    // decorative transition. A stale completion is ignored.
                    // SAFETY: timer and visibility changes concern our own window.
                    unsafe {
                        let _ = KillTimer(Some(surface.hwnd), TIMER_WINDOW_HIDE);
                        let _ = ShowWindow(surface.hwnd, SW_HIDE);
                    }
                }
            }
            Event::DomReady(result) => {
                let now = self.now_ms();
                if let Some(run) = self.run.as_mut() {
                    run.on_dom_result(now, result);
                }
            }
            Event::PageReport(result) => {
                let step = self.run.as_mut().and_then(|run| run.on_report(result));
                self.self_check_step(step);
            }
            Event::Captured(result) => {
                let step = self.run.as_mut().and_then(|run| run.on_capture(result));
                self.self_check_step(step);
            }
        }
    }

    fn create_browser(&mut self, page: PageId) {
        let Some(environment) = self.environment.clone() else {
            return;
        };
        let Some(surface) = self.surface_mut(page) else {
            return;
        };
        surface.creating = true;
        let hwnd = surface.hwnd;
        surface.loading = true;
        let generation = self.recovery.generation();
        self.recovery.loading(Instant::now());
        let base = match page {
            PageId::Main => MAIN_PAGE_URL,
            PageId::Popup => POPUP_PAGE_URL,
        };
        let url = if self.options.demo { format!("{base}?demo=1") } else { base.to_string() };
        let options = BrowserOptions {
            page,
            url,
            ui_dir: self.layout.ui_dir.clone(),
            demo: self.options.demo,
            dev: self.options.dev,
            listen_console: self.run.is_some(),
        };
        let sink: webview::Sink = Rc::new(move |page, event| post_deferred(Event::Browser(page, generation, event)));
        let started = webview::create_browser(&environment, hwnd, options, sink, move |result| {
            post_deferred(Event::BrowserReady(page, generation, result));
        });
        if let Err(error) = started {
            self.recover_browser(&error);
        }
    }

    fn browser_ready(&mut self, page: PageId, generation: u64, result: Result<Browser, String>) {
        if !self.recovery.accepts(generation) || self.quitting {
            if let Ok(browser) = result {
                browser.close();
            }
            return;
        }
        match result {
            Ok(browser) => {
                if let Some(surface) = self.surface_mut(page) {
                    browser.sync_parent(surface.hwnd);
                    surface.browser = Some(browser);
                    surface.creating = false;
                }
                self.browser_healthy();
            }
            Err(error) => self.recover_browser(&error),
        }
    }

    fn browser_event(&mut self, page: PageId, event: BrowserEvent) {
        match event {
            BrowserEvent::Loading => {
                self.feed.page_loading(page);
                self.recovery.loading(Instant::now());
                if let Some(surface) = self.surface_mut(page) {
                    surface.loading = true;
                    surface.unresponsive_since = None;
                }
            }
            BrowserEvent::NavigationCompleted { success } => {
                if let Some(run) = self.run.as_mut() {
                    run.on_navigation_completed(success);
                }
                let was_loading = self.surface(page).is_some_and(|surface| surface.loading);
                if success {
                    if let Some(surface) = self.surface_mut(page) {
                        surface.loading = false;
                        surface.unresponsive_since = None;
                    }
                    self.browser_healthy();
                } else if was_loading {
                    self.recover_browser("the local interface could not be loaded");
                }
            }
            BrowserEvent::Blocked(blocked) => self.counters.count(blocked),
            BrowserEvent::WebMessage(json) => {
                if let Some(surface) = self.surface_mut(page) {
                    surface.unresponsive_since = None;
                }
                self.page_message(page, &json);
            }
            BrowserEvent::ProcessFailed(kind) => {
                self.counters.process_failures = self.counters.process_failures.saturating_add(1);
                if let Some(run) = self.run.as_mut() {
                    run.fail("a browser process failed");
                }
                let now = Instant::now();
                match kind {
                    ProcessFailure::BrowserExited | ProcessFailure::RendererExited => {
                        self.recover_browser("the interface browser process stopped");
                    }
                    ProcessFailure::RendererUnresponsive => {
                        if let Some(surface) = self.surface_mut(page) {
                            let first = *surface.unresponsive_since.get_or_insert(now);
                            if now.saturating_duration_since(first) >= Duration::from_secs(10) {
                                self.recover_browser("the interface renderer stopped responding");
                            }
                        }
                    }
                    ProcessFailure::Auxiliary => {}
                }
            }
            BrowserEvent::Console(line) => {
                if let Some(run) = self.run.as_mut() {
                    run.on_console(line);
                }
            }
        }
    }

    fn browser_healthy(&mut self) {
        if [Some(&self.main), self.popup.as_ref()].into_iter().flatten().all(|surface| {
            surface.browser.is_some()
                && !surface.creating
                && !surface.loading
                && (self.options.demo || self.feed.is_ready(surface.page))
        }) {
            self.recovery.healthy(Instant::now());
        }
    }

    /// Retires the entire process group once: a main-browser failure is
    /// delivered to both windows, and they must not race to replace it.
    fn recover_browser(&mut self, reason: &str) {
        match self.recovery.failed(Instant::now()) {
            FailureAction::AlreadyWaiting => return,
            FailureAction::Exhausted => {
                self.fatal(&format!("the interface could not recover after three attempts: {reason}"));
                if self.run.is_none() {
                    let message = match self.settings.locale {
                        Some(Locale::En) => w!("The RADAR-13 interface could not recover. Restart RADAR-13."),
                        _ => w!("Не удалось восстановить интерфейс RADAR-13. Перезапустите RADAR-13."),
                    };
                    // The worker and controllers are already stopped. Only a
                    // terminal failure needs acknowledgement; retries stay silent.
                    // SAFETY: fixed text and no parent window (already destroyed).
                    let _ = unsafe { MessageBoxW(None, message, w!("RADAR-13"), MB_OK | MB_ICONERROR) };
                }
                return;
            }
            FailureAction::Scheduled => {}
        }
        for page in [PageId::Main, PageId::Popup] {
            // Invalidates replies to requests from the retired document before
            // any controller is closed. Decisions are never sent a second time.
            self.feed.page_loading(page);
        }
        for surface in [Some(&mut self.main), self.popup.as_mut()].into_iter().flatten() {
            surface.creating = false;
            surface.loading = true;
            surface.unresponsive_since = None;
            if surface.hide.cancel() {
                // A user's pending Close still takes effect if its renderer died.
                // SAFETY: timer and visibility changes concern our own window.
                unsafe {
                    let _ = KillTimer(Some(surface.hwnd), TIMER_WINDOW_HIDE);
                    let _ = ShowWindow(surface.hwnd, SW_HIDE);
                }
            }
            if let Some(browser) = surface.browser.take() {
                browser.close();
            }
        }
        self.environment = None;
    }

    fn browser_recovery_tick(&mut self) {
        match self.recovery.tick(Instant::now()) {
            RecoveryTick::None => {}
            RecoveryTick::TimedOut => self.recover_browser("interface initialization timed out"),
            RecoveryTick::Restart => {
                self.counters.browser_restarts = self.counters.browser_restarts.saturating_add(1);
                let generation = self.recovery.generation();
                if let Err(error) = webview::create_environment(&self.user_data, self.run.is_some(), move |result| {
                    post_deferred(Event::EnvironmentReady(generation, result));
                }) {
                    self.recover_browser(&error);
                }
            }
        }
    }

    fn post_to(&mut self, page: PageId, json: &str) {
        let now = self.now_ms();
        let posted = self.surface(page).and_then(|s| s.browser.as_ref()).is_some_and(|browser| browser.post_json(json));
        if posted && let Some(run) = self.run.as_mut() {
            run.record_post(now, json);
        }
    }

    fn page_message(&mut self, page: PageId, json: &str) {
        match bridge::parse_page_message(json) {
            PageEnvelope::Ready { .. } => {
                self.motion_policy(page);
                let replay = self.feed.on_ready(page);
                for envelope in replay {
                    self.post_to(page, &envelope);
                }
                if page == PageId::Main {
                    self.post_security_mutes(None);
                }
                if let Some(link) = &self.link {
                    link.status_now();
                }
                let now = self.now_ms();
                if let Some(run) = self.run.as_mut() {
                    run.on_bridge_ready(now);
                }
                self.browser_healthy();
            }
            PageEnvelope::Send { page_request, message } => {
                let addr = self.feed.addr(page);
                // Both refusals are `unavailable` (bridge, "Refusals by the host").
                let refusal = match &self.link {
                    Some(link) => {
                        link.page_request(addr, page_request, message).err().map(|_| Refusal::busy(page_request))
                    }
                    None => Some(Refusal::not_connected(page_request)),
                };
                if let Some(refusal) = refusal {
                    self.refuse(page, refusal.to_message());
                }
            }
            PageEnvelope::Refused(refusal) => self.refuse(page, refusal.to_message()),
            PageEnvelope::Ui(action) => self.ui_action(page, action),
            PageEnvelope::Ignored(_) => {
                self.counters.page_messages_ignored = self.counters.page_messages_ignored.saturating_add(1);
            }
        }
    }

    fn refuse(&mut self, page: PageId, message: ServerMessage) {
        self.counters.page_refusals = self.counters.page_refusals.saturating_add(1);
        if self.feed.is_ready(page)
            && let Some(json) = bridge::msg_json(&message)
        {
            self.post_to(page, &json);
        }
    }

    fn ui_action(&mut self, page: PageId, action: UiAction) {
        match action {
            UiAction::OpenWindowsSecurity => {
                if page == PageId::Main && self.run.is_none() && !self.options.demo {
                    let _ = win::open_windows_security(Some(self.main.hwnd));
                }
            }
            UiAction::MuteSecurity(seq) => {
                if page != PageId::Main {
                    return;
                }
                let result = if self.security_alerts.is_fresh(self.now_ms()) {
                    self.security_mutes.add(seq, utc_ms())
                } else {
                    Err("stale")
                };
                self.post_security_mutes(result.err());
            }
            UiAction::UnmuteSecurity(key) => {
                if page != PageId::Main {
                    return;
                }
                let result = self.security_mutes.remove(&key, utc_ms());
                self.post_security_mutes(result.err());
            }
            UiAction::OpenDocs(target) => {
                if self.run.is_some() {
                    // The self-check never starts other programs.
                    return;
                }
                if let Some(path) = self.layout.docs_target(target.as_deref())
                    && win::open_file(Some(self.main.hwnd), &path)
                {
                    self.counters.docs_opened = self.counters.docs_opened.saturating_add(1);
                }
            }
            UiAction::OpenWebsite(website) => {
                if self.run.is_some() || page != PageId::Main {
                    // Self-checks never start other programs. Developer links
                    // belong to the main window's About page, not a prompt.
                    return;
                }
                let _ = win::open_website(Some(self.main.hwnd), website);
            }
            UiAction::SetLocale(locale) => {
                self.settings.locale = Some(locale);
                let hello = HelloInfo { locale: Some(locale), ..self.feed.hello() };
                for post in self.feed.set_hello(hello) {
                    self.post_to(post.page, &post.json);
                }
                if let (Some(path), None) = (&self.settings_path, &self.run) {
                    let _ = settings::save(path, &self.settings);
                }
            }
            UiAction::SetSound(enabled) => {
                if !enabled {
                    // Mute ongoing audio before any disk I/O or WebView calls.
                    self.sounds.set_enabled(false);
                }
                let candidate = Settings { sound_enabled: enabled, ..self.settings };
                let saved = match (&self.settings_path, &self.run) {
                    (Some(path), None) => settings::save(path, &candidate),
                    _ => Ok(()),
                };
                if let Err(error) = saved {
                    eprintln!("sound setting: {error}");
                } else {
                    self.settings = candidate;
                }
                self.sounds.set_enabled(self.settings.sound_enabled);
                let hello = HelloInfo { sound_enabled: self.settings.sound_enabled, ..self.feed.hello() };
                for post in self.feed.set_hello(hello) {
                    self.post_to(post.page, &post.json);
                }
            }
            UiAction::PreviewSound => {
                if page == PageId::Main {
                    self.sounds.preview(self.now_ms());
                }
            }
            UiAction::HideWindow => {
                if self.run.is_some() {
                    return;
                }
                match page {
                    PageId::Main => self.hide_main(),
                    PageId::Popup => self.hide_surface(PageId::Popup),
                }
            }
        }
    }

    fn link_events(&mut self) {
        let Some(link) = &self.link else {
            return;
        };
        let events = link.drain();
        for event in events {
            self.security_mutes.remember(&event);
            let muted = self.security_mutes.is_muted(&event, utc_ms());
            if muted {
                self.sounds.observe_muted(&event, self.now_ms(), true);
            } else {
                self.sounds.observe(&event, self.now_ms());
            }
            let announce = self.security_alerts.observe_muted(&event, self.now_ms(), muted);
            if announce
                && !muted
                && self.run.is_none()
                && !self.options.demo
                && !self.options.dev
                && !self.main_is_shown()
                && let HostEvent::Message { message: ServerMessage::Event { record }, .. } = &event
                && let r13_model::RecordBody::Observation { observation, .. } = &record.body
                && let r13_model::ObservationKind::Security { event } = &observation.kind
            {
                let title = if self.settings.locale == Some(Locale::En) {
                    "RADAR-13 · Security finding"
                } else {
                    "RADAR-13 · Событие безопасности"
                };
                let text = if self.settings.locale == Some(Locale::En) {
                    "Open RADAR-13 to inspect the event."
                } else {
                    "Откройте RADAR-13, чтобы посмотреть событие."
                };
                if self.tray.as_ref().is_some_and(|tray| tray.finding(title, &format!("{} · {}", event.object, text)))
                {
                    self.security_record = Some(record.seq);
                }
            }
            let prompt = matches!(&event, HostEvent::Message { message: ServerMessage::Prompt { .. }, .. });
            for post in self.feed.on_event(&event) {
                self.post_to(post.page, &post.json);
            }
            if prompt && self.run.is_none() && !self.main_is_shown() {
                self.show_popup();
            }
        }
    }

    fn post_security_mutes(&mut self, error: Option<&str>) {
        let error = error.or_else(|| (!self.security_mutes.available()).then_some("not_available"));
        let items: Vec<_> = self
            .security_mutes
            .items(utc_ms())
            .into_iter()
            .map(|item| {
                json!({
                    "key": item.key(), "kind": item.kind, "sha256": item.sha256,
                    "path": item.path, "expires_utc_ms": item.expires_utc_ms,
                })
            })
            .collect();
        if self.feed.is_ready(PageId::Main) {
            self.post_to(PageId::Main, &json!({"t":"security_mutes","items":items,"error":error}).to_string());
        }
    }

    fn main_is_shown(&self) -> bool {
        // SAFETY: plain queries on our own window.
        unsafe { IsWindowVisible(self.main.hwnd).as_bool() && !IsIconic(self.main.hwnd).as_bool() }
    }

    fn show_main(&mut self) {
        if self.run.is_some() {
            return;
        }
        let animate = self.prepare_show(PageId::Main);
        show_window_reliably(self.main.hwnd, SW_SHOW);
        // SAFETY: plain calls on our own window.
        unsafe {
            if IsIconic(self.main.hwnd).as_bool() {
                let _ = ShowWindow(self.main.hwnd, SW_RESTORE);
            }
        }
        self.show_content(PageId::Main, animate);
        win::bring_to_front(self.main.hwnd);
    }

    fn hide_main(&mut self) {
        let has_tray = self.tray.as_ref().is_some_and(Tray::is_added);
        if has_tray {
            self.hide_surface(PageId::Main);
            return;
        }
        // SAFETY: plain calls on our own window.
        unsafe {
            let _ = ShowWindow(self.main.hwnd, windows::Win32::UI::WindowsAndMessaging::SW_MINIMIZE);
        }
    }

    fn motion_policy(&self, page: PageId) {
        if let Some(browser) = self.surface(page).and_then(|surface| surface.browser.as_ref()) {
            let script = if self.run.is_none() && win::client_area_animations_enabled() {
                MOTION_ENABLED_SCRIPT
            } else {
                MOTION_DISABLED_SCRIPT
            };
            browser.execute_script(script, |_| {});
        }
    }

    /// DWM owns the frame's minimize/maximize/restore transitions. Only the
    /// WebView content is animated: changing opacity on the host HWND would
    /// require a layered window and can break WebView2 composition.
    fn prepare_show(&mut self, page: PageId) -> bool {
        let Some(surface) = self.surface_mut(page) else {
            return false;
        };
        let was_hiding = surface.hide.cancel();
        // SAFETY: timer and visibility queries concern our own window.
        unsafe {
            let _ = KillTimer(Some(surface.hwnd), TIMER_WINDOW_HIDE);
            was_hiding || !IsWindowVisible(surface.hwnd).as_bool() || IsIconic(surface.hwnd).as_bool()
        }
    }

    /// Resume the controller after its parent is visible, then start the
    /// content animation. Hidden WebViews throttle animation work.
    fn show_content(&self, page: PageId, animate: bool) {
        if let Some(surface) = self.surface(page)
            && let Some(browser) = &surface.browser
        {
            browser.sync_parent(surface.hwnd);
            if animate {
                browser.execute_script(WINDOW_SHOW_SCRIPT, |_| {});
            }
        }
    }

    fn hide_surface(&mut self, page: PageId) {
        let animate =
            self.run.is_none() && !self.quitting && self.feed.is_ready(page) && win::client_area_animations_enabled();
        let Some(surface) = self.surface_mut(page) else {
            return;
        };
        if surface.hide.deadline.is_some() {
            return;
        }
        // A hidden/minimized or unready page needs no visual transition.
        if animate
            // SAFETY: plain queries on our own window.
            && unsafe { IsWindowVisible(surface.hwnd).as_bool() && !IsIconic(surface.hwnd).as_bool() }
            && let Some(browser) = &surface.browser
            && let Some(deadline) = surface.hide.begin(Instant::now())
        {
            browser.execute_script(WINDOW_HIDE_SCRIPT, move |result| {
                post_deferred(Event::HideMotionResult { page, deadline, result });
            });
            // SAFETY: a timer on our own window. Failure falls back to an immediate hide.
            if unsafe { SetTimer(Some(surface.hwnd), TIMER_WINDOW_HIDE, WINDOW_HIDE_MS, None) } != 0 {
                return;
            }
            surface.hide.cancel();
        }
        // SAFETY: hiding our own window without changing focus or activation.
        let _ = unsafe { ShowWindow(surface.hwnd, SW_HIDE) };
    }

    fn hide_tick(&mut self, hwnd: HWND) {
        let page = self.surface_by_hwnd(hwnd).map(|surface| surface.page);
        let Some(surface) = page.and_then(|page| self.surface_mut(page)) else {
            return;
        };
        // An old WM_TIMER may already have been queued before reopening.
        // Its old deadline cannot hide a reopened window or shorten a new exit.
        if !surface.hide.finish_due(Instant::now()) {
            return;
        }
        // SAFETY: timer and visibility changes concern our own window.
        unsafe {
            let _ = KillTimer(Some(hwnd), TIMER_WINDOW_HIDE);
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
    }

    fn show_popup(&mut self) {
        if self.popup.is_none() {
            // First at the primary monitor's bottom right with the system DPI, then
            // (still hidden) sized at the DPI of the monitor it is really on.
            let area = win::work_area();
            let dpi = win::system_dpi();
            let first = geometry::bottom_right(
                geometry::POPUP_CLIENT,
                dpi,
                win::frame_for(POPUP_STYLE, WS_EX_TOPMOST, dpi),
                geometry::POPUP_MARGIN,
                geometry::Area { left: area.left, top: area.top, right: area.right, bottom: area.bottom },
            );
            match create_window(
                win::POPUP_CLASS,
                w!("RADAR-13"),
                WS_EX_TOPMOST,
                POPUP_STYLE,
                (first.x, first.y, first.width, first.height),
            ) {
                Ok(hwnd) => {
                    let dpi = win::dpi_of(hwnd);
                    win::set_placement(
                        hwnd,
                        geometry::bottom_right(
                            geometry::POPUP_CLIENT,
                            dpi,
                            win::frame_of(hwnd, dpi),
                            geometry::POPUP_MARGIN,
                            win::work_area_of(hwnd),
                        ),
                    );
                    win::light_title_bar(hwnd);
                    let affinity = win::set_capture_exclusion(hwnd, self.options.exclude_from_capture);
                    // Before the page exists: its first `hello` carries this window's value.
                    self.feed.set_capture_excluded(PageId::Popup, affinity == win::AFFINITY_EXCLUDED);
                    self.popup = Some(Surface {
                        hwnd,
                        page: PageId::Popup,
                        browser: None,
                        creating: false,
                        loading: true,
                        unresponsive_since: None,
                        hide: HideTransition::default(),
                    });
                    self.create_browser(PageId::Popup);
                }
                Err(_) => return,
            }
        }
        let animate = self.prepare_show(PageId::Popup);
        if let Some(popup) = &self.popup {
            // SAFETY: plain calls on our own window.
            unsafe {
                let _ = SetWindowPos(
                    popup.hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOZORDER
                        | SWP_NOACTIVATE
                        | windows::Win32::UI::WindowsAndMessaging::SWP_NOMOVE
                        | windows::Win32::UI::WindowsAndMessaging::SWP_NOSIZE,
                );
            }
            show_window_reliably(popup.hwnd, SW_SHOWNOACTIVATE);
        }
        self.show_content(PageId::Popup, animate);
    }

    fn close_requested(&mut self, hwnd: HWND) {
        if self.popup.as_ref().is_some_and(|popup| popup.hwnd == hwnd) {
            self.hide_surface(PageId::Popup);
            return;
        }
        if hwnd != self.main.hwnd {
            return;
        }
        if self.run.is_none() && !self.quitting && self.tray.as_ref().is_some_and(Tray::is_added) {
            self.hide_surface(PageId::Main);
        } else {
            self.quit(0);
        }
    }

    fn tray_event(&mut self, notification: u32) {
        match notification {
            // NIN_BALLOONUSERCLICK: only a numeric, host-owned journal sequence
            // enters this script. No executable path or service text is evaluated.
            n if n == WM_USER + 5 => {
                self.show_main();
                if let Some(seq) = self.security_record.take()
                    && let Some(browser) = self.main.browser.as_ref()
                {
                    browser.execute_script(
                        &format!(
                            "window.dispatchEvent(new CustomEvent('r13:open-record',{{detail:{{seq:'{seq}'}}}}));"
                        ),
                        |_| {},
                    );
                }
            }
            WM_LBUTTONUP | NIN_SELECT | NIN_KEYSELECT => {
                self.show_main();
            }
            WM_CONTEXTMENU => {
                if self.tray.is_none() {
                    return;
                }
                // The menu runs in the window procedure after this event (WM_APP_MENU),
                // so events keep being handled while it is open; the choice comes back
                // as `Event::MenuChosen`.
                let english = usize::from(matches!(self.settings.locale, Some(Locale::En)));
                // SAFETY: posting a private message without pointers to our own window.
                let _ = unsafe { PostMessageW(Some(self.main.hwnd), WM_APP_MENU, WPARAM(english), LPARAM(0)) };
            }
            _ => {}
        }
    }

    /// Ends the host: stops the worker, removes the tray icon, destroys the windows.
    fn quit(&mut self, exit_code: i32) {
        if self.quitting {
            return;
        }
        self.quitting = true;
        if self.outcome.is_none() {
            self.outcome = Some(Outcome { exit_code, report: None });
        }
        self.shut_down();
        if let Some(popup) = self.popup.take() {
            // SAFETY: destroying our own window.
            let _ = unsafe { DestroyWindow(popup.hwnd) };
        }
        // SAFETY: destroying our own window; WM_DESTROY ends the loop.
        if unsafe { DestroyWindow(self.main.hwnd) }.is_err() {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(exit_code) };
        }
    }

    /// Releases what holds threads, processes or the tray. Idempotent.
    fn shut_down(&mut self) {
        // SAFETY: the timer belongs to this host window. Late queued ticks are
        // also ignored by handle once quitting is set.
        let _ = unsafe { KillTimer(Some(self.main.hwnd), TIMER_BROWSER_RECOVERY) };
        self.sounds.stop();
        if let Some(mut link) = self.link.take() {
            link.shutdown(Duration::from_secs(3));
        }
        if let Some(mut tray) = self.tray.take() {
            tray.remove();
        }
        for browser in
            [self.main.browser.take(), self.popup.as_mut().and_then(|p| p.browser.take())].into_iter().flatten()
        {
            browser.close();
        }
        self.environment = None;
    }

    fn fatal(&mut self, error: &str) {
        if let Some(run) = self.run.as_mut() {
            run.fail(error.to_string());
            let report = self.self_check_report();
            self.outcome = Some(Outcome { exit_code: 1, report: Some(report) });
            self.quit(1);
        } else {
            self.outcome = Some(Outcome { exit_code: 3, report: Some(json!({ "error": error })) });
            self.quit(3);
        }
    }

    fn self_check_tick(&mut self) {
        let now = self.now_ms();
        let step = self.run.as_mut().and_then(|run| run.on_tick(now));
        self.self_check_step(step);
    }

    fn self_check_step(&mut self, step: Option<Step>) {
        let Some(step) = step else {
            return;
        };
        let browser = self.main.browser.as_ref();
        match step {
            Step::PollDom => match browser {
                Some(browser) => {
                    browser.execute_script(selfcheck::DOM_READY_SCRIPT, |r| post_deferred(Event::DomReady(r)))
                }
                None => post_deferred(Event::DomReady(Err("no browser".to_string()))),
            },
            Step::CollectReport => match browser {
                Some(browser) => {
                    browser.execute_script(selfcheck::PAGE_REPORT_SCRIPT, |r| post_deferred(Event::PageReport(r)))
                }
                None => post_deferred(Event::PageReport(Err("no browser".to_string()))),
            },
            Step::Capture => {
                let out = self.options.self_check.as_ref().map(|check| check.out.clone());
                match (browser, out) {
                    (Some(browser), Some(out)) => match win::png_stream(&out) {
                        Ok(stream) => browser.capture_png(stream, |r| post_deferred(Event::Captured(r))),
                        Err(error) => post_deferred(Event::Captured(Err(format!("output file: {error}")))),
                    },
                    _ => post_deferred(Event::Captured(Err("no browser".to_string()))),
                }
            }
            Step::Finish => {
                // SAFETY: stopping our own timer.
                let _ = unsafe { KillTimer(Some(self.main.hwnd), TIMER_SELF_CHECK) };
                let report = self.self_check_report();
                let ok = report.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let code = if ok { 0 } else { 1 };
                self.outcome = Some(Outcome { exit_code: code, report: Some(report) });
                self.quit(code);
            }
        }
    }

    fn self_check_report(&self) -> Value {
        let hardening: serde_json::Map<String, Value> = self
            .main
            .browser
            .as_ref()
            .map(|browser| browser.hardening.iter().map(|(name, ok)| ((*name).to_string(), Value::Bool(*ok))).collect())
            .unwrap_or_default();
        let link_stats = self.link.as_ref().map(|link| {
            let stats = link.stats();
            json!({ "connections": stats.connections, "events_queued": stats.events_queued,
                    "verdicts_skipped": stats.verdicts_skipped, "undecodable_frames": stats.undecodable_frames })
        });
        let facts = json!({
            "mode": if self.options.demo { "demo" } else { "service" },
            "page": match self.main.page { PageId::Main => "main", PageId::Popup => "popup" },
            "png": self.options.self_check.as_ref().map(|check| check.out.display().to_string()),
            "blocked": self.counters.to_json(),
            // Read back from the window of the page under check (the self-check
            // never opens a second window); not measured against a capture.
            "capture_excluded": self.capture_affinity == win::AFFINITY_EXCLUDED,
            "display_affinity": self.capture_affinity,
            "hardening": hardening,
            // The demo never touches the pipe: no link to report.
            "link": (!self.options.demo).then(|| self.feed.link().state.as_str()),
            "link_detail": self.feed.link().detail,
            "fresh": (!self.options.demo).then(|| self.feed.fresh()),
            "link_stats": link_stats,
            "open_prompts": self.feed.open_prompts(),
            "ui_layout": match self.layout.kind { crate::layout::LayoutKind::Release => "release", crate::layout::LayoutKind::Development => "development" },
            "events_dropped": DROPPED.with(std::cell::Cell::get),
            "sound": self.sounds.report(),
            "elapsed_ms": self.now_ms(),
        });
        match &self.run {
            Some(run) => run.report(facts),
            None => facts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reopening_ignores_both_late_timer_and_script_completion() {
        let now = Instant::now();
        let mut hide = HideTransition::default();
        let old = hide.begin(now).expect("first close");
        assert!(hide.cancel(), "reopen cancels the exit");
        assert!(!hide.finish(old), "late script completion must not hide the reopened window");
        assert!(!hide.finish_due(old), "a queued timer must not hide the reopened window");

        let later = now + Duration::from_millis(50);
        let new = hide.begin(later).expect("a second close after reopening");
        assert!(!hide.finish(old), "an old completion must not finish the next exit");
        assert!(!hide.finish_due(old), "an old timer must not shorten the next exit");
        assert!(hide.finish_due(new), "the next exit finishes at its own deadline");
        assert!(!hide.finish_due(new), "repeated WM_TIMER is harmless after hiding");
    }

    #[test]
    fn repeated_close_does_not_restart_or_extend_the_exit() {
        let now = Instant::now();
        let mut hide = HideTransition::default();
        let deadline = hide.begin(now).expect("first close");
        assert!(hide.begin(now + Duration::from_millis(80)).is_none());
        assert!(hide.finish_due(deadline), "repeated close cannot keep the window alive");
    }

    /// The installer's exit message ends the host like the tray menu's
    /// Exit: the window procedure turns it into that very event.
    #[test]
    fn the_installers_exit_message_is_the_tray_exit() {
        register_exit_message();
        let message = EXIT_MESSAGE.load(Ordering::Relaxed);
        assert!(message >= 0xC000, "a registered message: {message:#x}");
        let queued = APP.with(|app| {
            // Held borrowed, the handler is busy: the event stays queued where the test can see it.
            let _busy = app.borrow_mut();
            let _ = window_proc(HWND::default(), message, WPARAM(0), LPARAM(0));
            QUEUE.with(|queue| queue.borrow_mut().drain(..).collect::<Vec<_>>())
        });
        assert!(matches!(queued.as_slice(), [Event::MenuChosen(command)] if *command == win::CMD_EXIT), "{queued:?}");
    }
}
