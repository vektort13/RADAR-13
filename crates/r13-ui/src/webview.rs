//! One WebView2 browser per window, hardened before anything is loaded.
//!
//! The order is fixed: environment → controller → every setting and every
//! handler below → (demo: the script that hides the bridge) → (self-check:
//! the console listeners) → `Navigate`. Whether each step's call succeeded
//! is recorded in [`Browser::hardening`] and reported by the self-check. A
//! `true` there is the return value of the API call (for example a setter
//! that returned `S_OK`, or a handler that was registered); the browser's
//! behaviour after it is not tested by the host.
//!
//! The list of measures, with the API used for each, is in the crate
//! documentation ([`crate`], "Hardening").

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;

use webview2_com::Microsoft::Web::WebView2::Win32::{
    COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG, COREWEBVIEW2_COLOR, COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_DENY,
    COREWEBVIEW2_PERMISSION_STATE_DENY, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT, COREWEBVIEW2_PROCESS_FAILED_KIND,
    COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED, COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
    COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
    COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL, CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2,
    ICoreWebView2_3, ICoreWebView2_4, ICoreWebView2_10, ICoreWebView2_13, ICoreWebView2_18, ICoreWebView2_22,
    ICoreWebView2_27, ICoreWebView2Controller, ICoreWebView2Controller2, ICoreWebView2Environment,
    ICoreWebView2EnvironmentOptions, ICoreWebView2Settings3, ICoreWebView2Settings4, ICoreWebView2Settings5,
    ICoreWebView2Settings6, ICoreWebView2Settings8,
};
use webview2_com::{
    AddScriptToExecuteOnDocumentCreatedCompletedHandler, BasicAuthenticationRequestedEventHandler,
    CallDevToolsProtocolMethodCompletedHandler, CapturePreviewCompletedHandler, CoreWebView2EnvironmentOptions,
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
    DevToolsProtocolEventReceivedEventHandler, DownloadStartingEventHandler, ExecuteScriptCompletedHandler,
    LaunchingExternalUriSchemeEventHandler, NavigationCompletedEventHandler, NavigationStartingEventHandler,
    NewWindowRequestedEventHandler, PermissionRequestedEventHandler, ProcessFailedEventHandler,
    ScreenCaptureStartingEventHandler, WebMessageReceivedEventHandler, WebResourceRequestedEventHandler, take_pwstr,
};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::System::Com::{CoTaskMemFree, IStream};
use windows::Win32::UI::WindowsAndMessaging::{GetClientRect, IsIconic, IsWindowVisible};
use windows::core::{BOOL, HSTRING, Interface, PCWSTR, PWSTR, w};

use crate::bridge::MAX_WEB_MESSAGE_BYTES;
use crate::link::PageId;
use crate::origin::{VIRTUAL_HOST, is_allowed_message_source, is_allowed_url};
use crate::recovery::ProcessFailure;

/// Extra Chromium switches: no background traffic of the browser engine,
/// and every host name resolves to "not found", so nothing in the browser
/// (a WebSocket, which the request filter does not see, included) can reach
/// a named host. The virtual host is served without name resolution.
pub const BROWSER_ARGUMENTS: &str = "--disable-background-networking --disable-component-update --no-pings \
     --disable-domain-reliability --disable-sync --host-resolver-rules=\"MAP * ~NOTFOUND\"";

/// Added in self-check mode: render although the window is off-screen.
pub const SELF_CHECK_ARGUMENTS: &str = "--disable-features=CalculateNativeWinOcclusion";

/// Longest console line kept by the self-check.
pub const MAX_CONSOLE_CHARS: usize = 300;

/// Runs before every document in demo mode: removes the bridge, so the page
/// honours `?demo=1` (it does so only without `window.chrome.webview`).
const HIDE_BRIDGE_SCRIPT: &str = "(() => { try { if (window.chrome && window.chrome.webview) { \
     try { delete window.chrome.webview; } catch (_) {} \
     if (window.chrome.webview) { Object.defineProperty(window.chrome, 'webview', { value: undefined, configurable: false }); } \
     } } catch (_) {} })();";

/// What was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    Navigation,
    FrameNavigation,
    NewWindow,
    Request,
    Permission,
    Download,
    ExternalScheme,
    ScreenCapture,
    BasicAuth,
    /// A web message from a source other than the virtual host, or too large.
    Message,
}

/// Something the browser reported.
#[derive(Clone, Debug)]
pub enum BrowserEvent {
    /// A top-level navigation to an allowed URL starts (a new page load).
    Loading,
    NavigationCompleted {
        success: bool,
    },
    Blocked(Blocked),
    /// A web message from the virtual host's top-level document, as JSON text.
    WebMessage(String),
    ProcessFailed(ProcessFailure),
    /// A console error (self-check only).
    Console(String),
}

/// Where browser events go.
pub type Sink = Rc<dyn Fn(PageId, BrowserEvent)>;

fn process_failure(kind: COREWEBVIEW2_PROCESS_FAILED_KIND) -> ProcessFailure {
    match kind {
        COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED => ProcessFailure::BrowserExited,
        COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED => ProcessFailure::RendererExited,
        COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE => ProcessFailure::RendererUnresponsive,
        _ => ProcessFailure::Auxiliary,
    }
}

/// How to set up one browser.
#[derive(Clone, Debug)]
pub struct BrowserOptions {
    pub page: PageId,
    pub url: String,
    pub ui_dir: std::path::PathBuf,
    pub demo: bool,
    pub dev: bool,
    pub listen_console: bool,
}

/// A configured browser.
#[derive(Debug)]
pub struct Browser {
    pub page: PageId,
    pub controller: ICoreWebView2Controller,
    pub webview: ICoreWebView2,
    /// Each hardening step and whether its API call succeeded (not whether
    /// the browser then behaves as intended).
    pub hardening: Vec<(&'static str, bool)>,
}

fn options_object(self_check: bool) -> ICoreWebView2EnvironmentOptions {
    let options = CoreWebView2EnvironmentOptions::default();
    let mut arguments = BROWSER_ARGUMENTS.to_string();
    if self_check {
        arguments.push(' ');
        arguments.push_str(SELF_CHECK_ARGUMENTS);
    }
    // SAFETY: the setters only store values in the options object.
    unsafe {
        options.set_additional_browser_arguments(arguments);
        options.set_exclusive_user_data_folder_access(true);
        options.set_are_browser_extensions_enabled(false);
        options.set_enable_tracking_prevention(true);
    }
    options.into()
}

/// Starts creating the environment; `done` runs on this thread's message loop.
pub fn create_environment(
    user_data: &Path,
    self_check: bool,
    done: impl FnOnce(Result<ICoreWebView2Environment, String>) + 'static,
) -> Result<(), String> {
    let folder = HSTRING::from(user_data.as_os_str());
    let options = options_object(self_check);
    let handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |result, environment| {
        done(match (result, environment) {
            (Ok(()), Some(environment)) => Ok(environment),
            (Err(error), _) => Err(format!("environment: {error}")),
            (Ok(()), None) => Err("environment: none returned".to_string()),
        });
        Ok(())
    }));
    // SAFETY: the strings and the options live across the call; a null
    // browser folder selects the installed Evergreen runtime.
    unsafe { CreateCoreWebView2EnvironmentWithOptions(PCWSTR::null(), &folder, &options, &handler) }
        .map_err(|error| format!("WebView2 runtime: {error}"))
}

/// Starts creating a browser in `hwnd`; `done` runs once it is configured
/// and the navigation was started.
pub fn create_browser(
    environment: &ICoreWebView2Environment,
    hwnd: HWND,
    options: BrowserOptions,
    sink: Sink,
    done: impl FnOnce(Result<Browser, String>) + 'static,
) -> Result<(), String> {
    let env = environment.clone();
    let handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |result, controller| {
        let outcome = match (result, controller) {
            (Ok(()), Some(controller)) => configure(&env, hwnd, controller, &options, &sink),
            (Err(error), _) => Err(format!("controller: {error}")),
            (Ok(()), None) => Err("controller: none returned".to_string()),
        };
        match outcome {
            Ok(browser) => start(browser, options, sink, done),
            Err(error) => done(Err(error)),
        }
        Ok(())
    }));
    // SAFETY: `hwnd` is a window of this thread; the handler is a COM object.
    unsafe { environment.CreateCoreWebView2Controller(hwnd, &handler) }.map_err(|error| format!("controller: {error}"))
}

/// Reads an out-string of WebView2.
fn out_string(read: impl FnOnce(*mut PWSTR) -> windows::core::Result<()>) -> Option<String> {
    let mut raw = PWSTR::null();
    read(&mut raw).ok()?;
    Some(take_pwstr(raw))
}

/// Every `unsafe` block of [`configure`] and of its handlers is a WebView2
/// COM call made on the thread that created the controller, on an interface
/// of that controller, with arguments that live across the call; handler
/// objects are reference counted by WebView2. The comments below say
/// "COM call" for that.
fn configure(
    env: &ICoreWebView2Environment,
    hwnd: HWND,
    controller: ICoreWebView2Controller,
    options: &BrowserOptions,
    sink: &Sink,
) -> Result<Browser, String> {
    // SAFETY: COM call.
    let webview = unsafe { controller.CoreWebView2() }.map_err(|error| format!("webview: {error}"))?;
    // SAFETY: COM call.
    let settings = unsafe { webview.Settings() }.map_err(|error| format!("settings: {error}"))?;
    let page = options.page;
    let paper = COREWEBVIEW2_COLOR { A: 255, R: 0xFD, G: 0xFD, B: 0xFF };

    // SAFETY: COM calls with plain values; the closures run inside this block.
    let mut steps: Vec<(&'static str, bool)> = unsafe {
        vec![
            (
                "background_paper",
                controller.cast::<ICoreWebView2Controller2>().and_then(|c| c.SetDefaultBackgroundColor(paper)).is_ok(),
            ),
            ("script_enabled", settings.SetIsScriptEnabled(true).is_ok()),
            ("web_messages", settings.SetIsWebMessageEnabled(!options.demo).is_ok()),
            ("script_dialogs_off", settings.SetAreDefaultScriptDialogsEnabled(false).is_ok()),
            ("status_bar_off", settings.SetIsStatusBarEnabled(false).is_ok()),
            ("devtools", settings.SetAreDevToolsEnabled(options.dev).is_ok()),
            ("context_menus", settings.SetAreDefaultContextMenusEnabled(options.dev).is_ok()),
            ("host_objects_off", settings.SetAreHostObjectsAllowed(false).is_ok()),
            ("zoom_control_off", settings.SetIsZoomControlEnabled(false).is_ok()),
            (
                "accelerator_keys",
                settings
                    .cast::<ICoreWebView2Settings3>()
                    .and_then(|s| s.SetAreBrowserAcceleratorKeysEnabled(options.dev))
                    .is_ok(),
            ),
            (
                "autofill_off",
                settings.cast::<ICoreWebView2Settings4>().and_then(|s| s.SetIsGeneralAutofillEnabled(false)).is_ok(),
            ),
            (
                "password_save_off",
                settings.cast::<ICoreWebView2Settings4>().and_then(|s| s.SetIsPasswordAutosaveEnabled(false)).is_ok(),
            ),
            (
                "pinch_zoom_off",
                settings.cast::<ICoreWebView2Settings5>().and_then(|s| s.SetIsPinchZoomEnabled(false)).is_ok(),
            ),
            (
                "swipe_navigation_off",
                settings.cast::<ICoreWebView2Settings6>().and_then(|s| s.SetIsSwipeNavigationEnabled(false)).is_ok(),
            ),
            (
                "reputation_checking_off",
                settings
                    .cast::<ICoreWebView2Settings8>()
                    .and_then(|s| s.SetIsReputationCheckingRequired(false))
                    .is_ok(),
            ),
            (
                "color_scheme_light",
                webview
                    .cast::<ICoreWebView2_13>()
                    .and_then(|w| w.Profile())
                    .and_then(|profile| profile.SetPreferredColorScheme(COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT))
                    .is_ok(),
            ),
        ]
    };
    let mut step = |name: &'static str, ok: bool| steps.push((name, ok));

    // The folder mapping: without it nothing loads, so it is not optional.
    let folder = HSTRING::from(options.ui_dir.as_os_str());
    let host = HSTRING::from(VIRTUAL_HOST);
    let webview3 = webview.cast::<ICoreWebView2_3>().map_err(|error| format!("ICoreWebView2_3: {error}"))?;
    // SAFETY: COM call; both strings live across it.
    unsafe { webview3.SetVirtualHostNameToFolderMapping(&host, &folder, COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_DENY) }
        .map_err(|error| format!("folder mapping: {error}"))?;
    step("virtual_host_mapping", true);

    // Every request of every frame and worker goes through the filter.
    let filtered = match webview.cast::<ICoreWebView2_22>() {
        // SAFETY: COM call with a static pattern.
        Ok(webview22) => unsafe {
            webview22.AddWebResourceRequestedFilterWithRequestSourceKinds(
                w!("*"),
                COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
            )
        }
        .is_ok(),
        Err(_) => {
            // SAFETY: COM call with a static pattern.
            unsafe { webview.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL) }.is_ok()
        }
    };
    if !filtered {
        return Err("the request filter could not be installed".to_string());
    }
    step("request_filter_all", true);

    let mut token = 0i64;
    let sink_for = |sink: &Sink| Rc::clone(sink);

    // Top-level navigations: only the virtual host.
    let s = sink_for(sink);
    let handler = NavigationStartingEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let uri = out_string(|out| unsafe { args.Uri(out) }).unwrap_or_default();
            if is_allowed_url(&uri) {
                s(page, BrowserEvent::Loading);
            } else {
                // SAFETY: COM call on the event's arguments.
                let _ = unsafe { args.SetCancel(true) };
                s(page, BrowserEvent::Blocked(Blocked::Navigation));
            }
        }
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("navigation_guard", unsafe { webview.add_NavigationStarting(&handler, &mut token) }.is_ok());

    let s = sink_for(sink);
    let handler = NavigationStartingEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let uri = out_string(|out| unsafe { args.Uri(out) }).unwrap_or_default();
            if !is_allowed_url(&uri) {
                // SAFETY: COM call on the event's arguments.
                let _ = unsafe { args.SetCancel(true) };
                s(page, BrowserEvent::Blocked(Blocked::FrameNavigation));
            }
        }
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("frame_navigation_guard", unsafe { webview.add_FrameNavigationStarting(&handler, &mut token) }.is_ok());

    // New windows: never.
    let s = sink_for(sink);
    let handler = NewWindowRequestedEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let _ = unsafe { args.SetHandled(true) };
            s(page, BrowserEvent::Blocked(Blocked::NewWindow));
        }
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("new_window_guard", unsafe { webview.add_NewWindowRequested(&handler, &mut token) }.is_ok());

    // Requests: anything not on the virtual host gets a local 403.
    let s = sink_for(sink);
    let factory = env.clone();
    let handler = WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let request = unsafe { args.Request() }.ok();
            // SAFETY: COM call on the request object.
            let uri = request.and_then(|request| out_string(|out| unsafe { request.Uri(out) }));
            if !uri.as_deref().is_some_and(is_allowed_url) {
                // SAFETY: COM call; no content stream, static strings.
                let response =
                    unsafe { factory.CreateWebResourceResponse(None::<&IStream>, 403, w!("Forbidden"), w!("")) };
                if let Ok(response) = response {
                    // SAFETY: COM call on the event's arguments.
                    let _ = unsafe { args.SetResponse(&response) };
                }
                s(page, BrowserEvent::Blocked(Blocked::Request));
            }
        }
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("request_guard", unsafe { webview.add_WebResourceRequested(&handler, &mut token) }.is_ok());

    // Permissions (camera, microphone, location, notifications, clipboard …): denied.
    let s = sink_for(sink);
    let handler = PermissionRequestedEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let _ = unsafe { args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY) };
            s(page, BrowserEvent::Blocked(Blocked::Permission));
        }
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("permissions_denied", unsafe { webview.add_PermissionRequested(&handler, &mut token) }.is_ok());

    // Web messages: only from the top-level document of the virtual host.
    let s = sink_for(sink);
    let handler = WebMessageReceivedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        // SAFETY: COM call on the event's arguments.
        let source = out_string(|out| unsafe { args.Source(out) }).unwrap_or_default();
        if !is_allowed_message_source(&source) {
            s(page, BrowserEvent::Blocked(Blocked::Message));
            return Ok(());
        }
        let mut raw = PWSTR::null();
        // SAFETY: COM call on the event's arguments; `raw` receives an owned string.
        if unsafe { args.WebMessageAsJson(&mut raw) }.is_err() {
            return Ok(());
        }
        // SAFETY: `raw` is a NUL-terminated string from WebView2.
        let units = if raw.is_null() { 0 } else { unsafe { raw.len() } };
        if units > MAX_WEB_MESSAGE_BYTES {
            // SAFETY: WebView2 allocated `raw` with CoTaskMemAlloc; freed once.
            unsafe { CoTaskMemFree(Some(raw.0 as *const core::ffi::c_void)) };
            s(page, BrowserEvent::Blocked(Blocked::Message));
            return Ok(());
        }
        s(page, BrowserEvent::WebMessage(take_pwstr(raw)));
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("message_source_check", unsafe { webview.add_WebMessageReceived(&handler, &mut token) }.is_ok());

    let s = sink_for(sink);
    let handler = NavigationCompletedEventHandler::create(Box::new(move |_, args| {
        let mut success = BOOL(0);
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let _ = unsafe { args.IsSuccess(&mut success) };
        }
        s(page, BrowserEvent::NavigationCompleted { success: success.as_bool() });
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("navigation_completed", unsafe { webview.add_NavigationCompleted(&handler, &mut token) }.is_ok());

    let s = sink_for(sink);
    let handler = ProcessFailedEventHandler::create(Box::new(move |_, args| {
        let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND(-1);
        if let Some(args) = args {
            // SAFETY: event arguments belong to this callback on the UI thread.
            let _ = unsafe { args.ProcessFailedKind(&mut kind) };
        }
        s(page, BrowserEvent::ProcessFailed(process_failure(kind)));
        Ok(())
    }));
    // SAFETY: COM call registering the handler.
    step("process_failed", unsafe { webview.add_ProcessFailed(&handler, &mut token) }.is_ok());

    // Downloads: cancelled.
    let s = sink_for(sink);
    let handler = DownloadStartingEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM calls on the event's arguments.
            let _ = unsafe { (args.SetCancel(true), args.SetHandled(true)) };
            s(page, BrowserEvent::Blocked(Blocked::Download));
        }
        Ok(())
    }));
    let registered = webview.cast::<ICoreWebView2_4>().and_then(|w| {
        // SAFETY: COM call registering the handler.
        unsafe { w.add_DownloadStarting(&handler, &mut token) }
    });
    step("downloads_cancelled", registered.is_ok());

    // HTTP authentication prompts: cancelled.
    let s = sink_for(sink);
    let handler = BasicAuthenticationRequestedEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let _ = unsafe { args.SetCancel(true) };
            s(page, BrowserEvent::Blocked(Blocked::BasicAuth));
        }
        Ok(())
    }));
    let registered = webview.cast::<ICoreWebView2_10>().and_then(|w| {
        // SAFETY: COM call registering the handler.
        unsafe { w.add_BasicAuthenticationRequested(&handler, &mut token) }
    });
    step("basic_auth_cancelled", registered.is_ok());

    // Other programs through URI schemes (mailto:, ms-settings: …): cancelled.
    let s = sink_for(sink);
    let handler = LaunchingExternalUriSchemeEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let _ = unsafe { args.SetCancel(true) };
            s(page, BrowserEvent::Blocked(Blocked::ExternalScheme));
        }
        Ok(())
    }));
    let registered = webview.cast::<ICoreWebView2_18>().and_then(|w| {
        // SAFETY: COM call registering the handler.
        unsafe { w.add_LaunchingExternalUriScheme(&handler, &mut token) }
    });
    step("external_schemes_cancelled", registered.is_ok());

    // Screen capture through getDisplayMedia: cancelled (newer runtimes only).
    let s = sink_for(sink);
    let handler = ScreenCaptureStartingEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            // SAFETY: COM call on the event's arguments.
            let _ = unsafe { args.SetCancel(true) };
            s(page, BrowserEvent::Blocked(Blocked::ScreenCapture));
        }
        Ok(())
    }));
    let registered = webview.cast::<ICoreWebView2_27>().and_then(|w| {
        // SAFETY: COM call registering the handler.
        unsafe { w.add_ScreenCaptureStarting(&handler, &mut token) }
    });
    step("screen_capture_cancelled", registered.is_ok());

    let browser = Browser { page, controller, webview, hardening: steps };
    browser.sync_parent(hwnd);
    Ok(browser)
}

/// After configuration: the demo script, the console listeners, then the navigation.
fn start(browser: Browser, options: BrowserOptions, sink: Sink, done: impl FnOnce(Result<Browser, String>) + 'static) {
    let webview = browser.webview.clone();
    let url = options.url.clone();
    let options_demo = options.demo;
    let navigate = move |browser: Browser| {
        let target = HSTRING::from(url.as_str());
        // SAFETY: COM call on the UI thread with a string that lives across it.
        match unsafe { webview.Navigate(&target) } {
            Ok(()) => done(Ok(browser)),
            Err(error) => done(Err(format!("navigate: {error}"))),
        }
    };
    let after_console = move |browser: Browser| {
        if options.listen_console {
            listen_console(&browser, &sink);
            enable_console(browser, navigate);
        } else {
            navigate(browser);
        }
    };
    if !options_demo {
        after_console(browser);
        return;
    }
    let script = HSTRING::from(HIDE_BRIDGE_SCRIPT);
    let webview = browser.webview.clone();
    let pending = Rc::new(Cell::new(Some((browser, after_console))));
    let later = Rc::clone(&pending);
    let handler = AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(move |result, _| {
        if let Some((mut browser, next)) = later.take() {
            browser.hardening.push(("demo_bridge_hidden", result.is_ok()));
            next(browser);
        }
        Ok(())
    }));
    // SAFETY: COM call on the UI thread; the handler continues the sequence.
    if unsafe { webview.AddScriptToExecuteOnDocumentCreated(&script, &handler) }.is_err() {
        // The handler will never run. The bridge stays visible, so the page
        // will not show demo data; the self-check reports it.
        if let Some((mut browser, next)) = pending.take() {
            browser.hardening.push(("demo_bridge_hidden", false));
            next(browser);
        }
    }
}

/// Console errors for the self-check, through the DevTools protocol (the
/// DevTools window itself stays disabled).
fn listen_console(browser: &Browser, sink: &Sink) {
    let page = browser.page;
    for event in ["Runtime.exceptionThrown", "Runtime.consoleAPICalled", "Log.entryAdded"] {
        let name = HSTRING::from(event);
        // SAFETY: COM calls on the UI thread.
        let Ok(receiver) = (unsafe { browser.webview.GetDevToolsProtocolEventReceiver(&name) }) else {
            continue;
        };
        let s = Rc::clone(sink);
        let handler = DevToolsProtocolEventReceivedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else {
                return Ok(());
            };
            // SAFETY: COM call on the event's arguments, on the UI thread.
            let Some(json) = out_string(|out| unsafe { args.ParameterObjectAsJson(out) }) else {
                return Ok(());
            };
            if let Some(line) = console_error_line(event, &json) {
                s(page, BrowserEvent::Console(line));
            }
            Ok(())
        }));
        let mut token = 0i64;
        // SAFETY: as above.
        let _ = unsafe { receiver.add_DevToolsProtocolEventReceived(&handler, &mut token) };
    }
}

/// The error line of a DevTools console event, if it is an error.
pub fn console_error_line(event: &str, json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let text = match event {
        "Runtime.exceptionThrown" => {
            let details = value.get("exceptionDetails")?;
            let description = details.pointer("/exception/description").and_then(|v| v.as_str());
            let text = details.get("text").and_then(|v| v.as_str()).unwrap_or("exception");
            description.unwrap_or(text).to_string()
        }
        "Runtime.consoleAPICalled" => {
            if value.get("type").and_then(|v| v.as_str()) != Some("error") {
                return None;
            }
            let args = value.get("args").and_then(|v| v.as_array())?;
            args.iter()
                .map(|arg| {
                    arg.get("value")
                        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                        .or_else(|| arg.get("description").and_then(|v| v.as_str()).map(str::to_string))
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>()
                .join(" ")
        }
        "Log.entryAdded" => {
            let entry = value.get("entry")?;
            if entry.get("level").and_then(|v| v.as_str()) != Some("error") {
                return None;
            }
            let text = entry.get("text").and_then(|v| v.as_str()).unwrap_or_default();
            let url = entry.get("url").and_then(|v| v.as_str()).unwrap_or_default();
            if url.is_empty() { text.to_string() } else { format!("{text} ({url})") }
        }
        _ => return None,
    };
    Some(text.chars().take(MAX_CONSOLE_CHARS).collect())
}

fn enable_console(browser: Browser, then: impl FnOnce(Browser) + 'static) {
    let webview = browser.webview.clone();
    let pending = Rc::new(Cell::new(Some((browser, then))));
    let after_log = Rc::clone(&pending);
    let log_handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |result, _| {
        if let Some((mut browser, then)) = after_log.take() {
            browser.hardening.push(("console_listener", result.is_ok()));
            then(browser);
        }
        Ok(())
    }));
    let runtime_handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
    // SAFETY: COM calls on the UI thread; the strings are static literals.
    let issued = unsafe {
        let _ = webview.CallDevToolsProtocolMethod(w!("Runtime.enable"), w!("{}"), &runtime_handler);
        webview.CallDevToolsProtocolMethod(w!("Log.enable"), w!("{}"), &log_handler)
    };
    if issued.is_err()
        && let Some((mut browser, then)) = pending.take()
    {
        browser.hardening.push(("console_listener", false));
        then(browser);
    }
}

impl Browser {
    /// A WebView child does not receive its parent's minimize/restore messages.
    /// Keep both visibility states together, and refresh geometry before showing
    /// a controller again. Creation in a hidden tray window stays hidden.
    pub fn sync_parent(&self, hwnd: HWND) {
        let visible = parent_is_renderable(hwnd);
        if visible {
            self.fit(hwnd);
            self.moved();
        }
        // SAFETY: COM call on the controller's UI thread.
        let _ = unsafe { self.controller.SetIsVisible(visible) };
    }

    /// Fits the browser to the client area of `hwnd`.
    pub fn fit(&self, hwnd: HWND) {
        let mut rect = RECT::default();
        // SAFETY: `rect` is valid for writes; `hwnd` is a window of this thread.
        if unsafe { GetClientRect(hwnd, &mut rect) }.is_ok() {
            // SAFETY: COM call on the UI thread.
            let _ = unsafe { self.controller.SetBounds(rect) };
        }
    }

    /// Tells the browser that its window moved (popups, IME position).
    pub fn moved(&self) {
        // SAFETY: COM call on the UI thread.
        let _ = unsafe { self.controller.NotifyParentWindowPositionChanged() };
    }

    pub fn post_json(&self, json: &str) -> bool {
        let text = HSTRING::from(json);
        // SAFETY: COM call on the UI thread with a string that lives across it.
        unsafe { self.webview.PostWebMessageAsJson(&text) }.is_ok()
    }

    /// Runs `script` in the page; `done` gets the JSON result.
    pub fn execute_script(&self, script: &str, done: impl FnOnce(Result<String, String>) + 'static) {
        let text = HSTRING::from(script);
        let pending = Rc::new(Cell::new(Some(done)));
        let later = Rc::clone(&pending);
        let handler = ExecuteScriptCompletedHandler::create(Box::new(move |result, json| {
            if let Some(done) = later.take() {
                done(result.map(|()| json).map_err(|error| error.to_string()));
            }
            Ok(())
        }));
        // SAFETY: COM call on the UI thread.
        let issued = unsafe { self.webview.ExecuteScript(&text, &handler) };
        if let Err(error) = issued
            && let Some(done) = pending.take()
        {
            done(Err(error.to_string()));
        }
    }

    /// Writes a PNG of what the browser shows into `stream`; the stream is
    /// released when the capture is done.
    pub fn capture_png(&self, stream: IStream, done: impl FnOnce(Result<(), String>) + 'static) {
        let pending = Rc::new(Cell::new(Some((done, stream.clone()))));
        let later = Rc::clone(&pending);
        let handler = CapturePreviewCompletedHandler::create(Box::new(move |result| {
            if let Some((done, stream)) = later.take() {
                drop(stream);
                done(result.map_err(|error| error.to_string()));
            }
            Ok(())
        }));
        // SAFETY: COM call on the UI thread; the stream stays alive until the handler runs.
        let issued =
            unsafe { self.webview.CapturePreview(COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG, &stream, &handler) };
        if let Err(error) = issued
            && let Some((done, stream)) = pending.take()
        {
            drop(stream);
            done(Err(error.to_string()));
        }
    }

    pub fn close(&self) {
        // SAFETY: COM call on the UI thread.
        let _ = unsafe { self.controller.Close() };
    }
}

fn parent_is_renderable(hwnd: HWND) -> bool {
    // SAFETY: plain visibility queries; invalid/destroyed windows return false.
    unsafe { IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_main_process_failures_require_host_recreation() {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_GPU_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_UTILITY_PROCESS_EXITED,
        };
        assert_eq!(
            process_failure(COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED),
            ProcessFailure::BrowserExited
        );
        assert_eq!(
            process_failure(COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED),
            ProcessFailure::RendererExited
        );
        assert_eq!(
            process_failure(COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE),
            ProcessFailure::RendererUnresponsive
        );
        for kind in [
            COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_GPU_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_UTILITY_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND(-1),
        ] {
            assert_eq!(process_failure(kind), ProcessFailure::Auxiliary);
        }
    }

    #[test]
    fn parent_rendering_follows_hidden_minimized_and_restored_window() {
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, SW_HIDE, SW_MINIMIZE, SW_RESTORE, SW_SHOWNOACTIVATE, ShowWindow,
            WINDOW_STYLE, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_OVERLAPPEDWINDOW,
        };

        // SAFETY: a standard window on this test thread, off-screen and without
        // activation or a taskbar button; no application window is touched.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                w!("STATIC"),
                w!("RADAR-13 visibility test"),
                WINDOW_STYLE(WS_OVERLAPPEDWINDOW.0),
                -20_000,
                -20_000,
                100,
                80,
                None,
                None,
                None,
                None,
            )
        }
        .expect("test window");
        assert!(!parent_is_renderable(hwnd), "a background-created parent does not render");
        // SAFETY: visibility changes concern only this thread's test window.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            assert!(parent_is_renderable(hwnd), "opening from the tray resumes rendering");
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
            assert!(!parent_is_renderable(hwnd), "a visible but minimized parent does not render");
            let _ = ShowWindow(hwnd, SW_RESTORE);
            assert!(parent_is_renderable(hwnd), "restoring resumes rendering");
            let _ = ShowWindow(hwnd, SW_HIDE);
            assert!(!parent_is_renderable(hwnd), "hiding to the tray stops rendering");
            let _ = DestroyWindow(hwnd);
        }
        assert!(!parent_is_renderable(hwnd), "a destroyed parent cannot resume its controller");
    }

    #[test]
    fn console_errors_are_extracted() {
        let exception =
            r#"{"exceptionDetails":{"text":"Uncaught","exception":{"description":"TypeError: x is not a function"}}}"#;
        assert_eq!(
            console_error_line("Runtime.exceptionThrown", exception).as_deref(),
            Some("TypeError: x is not a function")
        );
        let console = r#"{"type":"error","args":[{"type":"string","value":"bad"},{"type":"number","value":3}]}"#;
        assert_eq!(console_error_line("Runtime.consoleAPICalled", console).as_deref(), Some("bad 3"));
        let log = r#"{"type":"log","args":[{"type":"string","value":"fine"}]}"#;
        assert_eq!(console_error_line("Runtime.consoleAPICalled", log), None);
        let entry = r#"{"entry":{"level":"error","text":"Failed to load resource","url":"https://example.invalid/x"}}"#;
        assert_eq!(
            console_error_line("Log.entryAdded", entry).as_deref(),
            Some("Failed to load resource (https://example.invalid/x)")
        );
        assert_eq!(console_error_line("Log.entryAdded", r#"{"entry":{"level":"warning","text":"w"}}"#), None);
        assert_eq!(console_error_line("Other.event", "{}"), None);
        assert_eq!(console_error_line("Log.entryAdded", "not json"), None);
        let long = format!(r#"{{"entry":{{"level":"error","text":"{}"}}}}"#, "x".repeat(1000));
        assert_eq!(console_error_line("Log.entryAdded", &long).unwrap().chars().count(), MAX_CONSOLE_CHARS);
    }

    #[test]
    fn browser_arguments_never_open_a_debugging_port() {
        for args in [BROWSER_ARGUMENTS, SELF_CHECK_ARGUMENTS] {
            assert!(!args.contains("remote-debugging"), "{args}");
        }
    }
}
