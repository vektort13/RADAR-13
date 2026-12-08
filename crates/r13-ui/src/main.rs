#![cfg_attr(not(test), windows_subsystem = "windows")]
//! `radar13.exe`: the per-session interface host of RADAR-13.
//!
//! One host runs per logon session. It shows the interface (`ui/`) in a
//! WebView2 window, keeps an icon in the notification area, and is the only
//! party that talks to the service: it connects to the service's named pipe,
//! checks who answers and whether the answers are fresh, and relays what it
//! believes to the page (HOST BRIDGE v1: the host side in [`bridge`], the
//! page side in `ui/js/transport/bridge.js`).
//!
//! # Trust boundary
//!
//! ```text
//!   service (LocalSystem)  ==pipe==>  HOST (elevated administrator)  ==web messages==>  PAGE (WebView2)
//!   believed after checks             trusted                                      untrusted input
//! ```
//!
//! * **The service** is believed only after the pipe owner check, the
//!   handshake challenge and the freshness rules ([`link`]). A failed check
//!   is shown, loudly, as `untrusted_service`; nothing from that connection
//!   reaches the page after it.
//! * **The page** draws. It cannot open the pipe, cannot choose a challenge
//!   (`hello` and `get_status` from the page are refused, [`bridge`]),
//!   cannot name a file or an arbitrary URL for the host to open ([`layout`],
//!   [`bridge::Website`]), cannot
//!   load anything outside `https://radar13.ui/` ([`origin`]) and gets no
//!   host objects. Every message from it is parsed with fixed limits and
//!   every relayed request is decoded again with the service's own decoder.
//! * **The host** chooses everything that matters from its own location and
//!   its command line: the interface folder, the documentation file, the
//!   pipe name, the user data folder.
//!
//! # Hardening of the browser, and the API used for each item
//!
//! | measure | API |
//! |---|---|
//! | the interface comes from a local folder under a private host name; other origins may not read it | `ICoreWebView2_3::SetVirtualHostNameToFolderMapping("radar13.ui", ui, COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_DENY)` |
//! | top-level navigations outside `https://radar13.ui/` are cancelled | `add_NavigationStarting` → `SetCancel(TRUE)` ([`origin::is_allowed_url`]) |
//! | frame navigations outside it are cancelled | `add_FrameNavigationStarting` → `SetCancel(TRUE)` |
//! | new windows are never opened | `add_NewWindowRequested` → `SetHandled(TRUE)` without a window |
//! | every other web resource request gets a local 403 | `AddWebResourceRequestedFilterWithRequestSourceKinds("*", ALL, ALL)` (`ICoreWebView2_22`; older runtimes `AddWebResourceRequestedFilter`) + `add_WebResourceRequested` → `CreateWebResourceResponse(403)` / `SetResponse` |
//! | web messages only from the top-level document of `https://radar13.ui/`, at most 1 MiB | `add_WebMessageReceived`, `Source`, `WebMessageAsJson` (length checked before conversion) |
//! | no host objects | `ICoreWebView2Settings::SetAreHostObjectsAllowed(FALSE)`; `AddHostObjectToScript` is never called |
//! | no remote debugging | no `--remote-debugging-port`; every `WEBVIEW2_*` environment variable (which can add browser arguments or a debugger pipe) is removed at start |
//! | DevTools, default context menus, browser accelerator keys only with `--dev` | `SetAreDevToolsEnabled`, `SetAreDefaultContextMenusEnabled`, `ICoreWebView2Settings3::SetAreBrowserAcceleratorKeysEnabled` |
//! | no script dialogs, no status bar, no zoom, no pinch zoom, no swipe navigation | `SetAreDefaultScriptDialogsEnabled(FALSE)`, `SetIsStatusBarEnabled(FALSE)`, `SetIsZoomControlEnabled(FALSE)`, `Settings5::SetIsPinchZoomEnabled(FALSE)`, `Settings6::SetIsSwipeNavigationEnabled(FALSE)` |
//! | no autofill, no password saving | `ICoreWebView2Settings4::SetIsGeneralAutofillEnabled(FALSE)`, `SetIsPasswordAutosaveEnabled(FALSE)` |
//! | no reputation lookups over the network | `ICoreWebView2Settings8::SetIsReputationCheckingRequired(FALSE)` |
//! | permissions (camera, microphone, location, notifications, clipboard …) denied | `add_PermissionRequested` → `SetState(COREWEBVIEW2_PERMISSION_STATE_DENY)` |
//! | downloads cancelled | `ICoreWebView2_4::add_DownloadStarting` → `SetCancel(TRUE)` |
//! | HTTP authentication prompts cancelled | `ICoreWebView2_10::add_BasicAuthenticationRequested` → `SetCancel(TRUE)` |
//! | other programs through URI schemes not launched | `ICoreWebView2_18::add_LaunchingExternalUriScheme` → `SetCancel(TRUE)` |
//! | screen capture by the page cancelled | `ICoreWebView2_27::add_ScreenCaptureStarting` → `SetCancel(TRUE)` (newer runtimes) |
//! | no background traffic of the engine | browser arguments `--disable-background-networking --disable-component-update --no-pings --disable-domain-reliability --disable-sync` (`CoreWebView2EnvironmentOptions::set_additional_browser_arguments`) |
//! | nothing the request filter does not see (WebSockets) reaches a host: every host name and address resolves to "not found"; the virtual host needs no resolution | browser argument `--host-resolver-rules="MAP * ~NOTFOUND"` |
//! | a profile of its own | user data folder `%LOCALAPPDATA%\RADAR-13\WebView2` (`SHGetKnownFolderPath(FOLDERID_LocalAppData)`), `set_exclusive_user_data_folder_access(TRUE)`, extensions off |
//! | light appearance | `ICoreWebView2_13::Profile` → `SetPreferredColorScheme(LIGHT)`; `ICoreWebView2Controller2::SetDefaultBackgroundColor(#FDFDFF)`; title bar `DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE = FALSE, DWMWA_CAPTION_COLOR = #FDFDFF, DWMWA_TEXT_COLOR = #16184A)`; class brush #FDFDFF |
//! | window capture is allowed by default; `--exclude-from-capture` explicitly excludes the main and prompt windows; each page's `hello` reports its own window's value read back (`0x11` = excluded) | `SetWindowDisplayAffinity(WDA_NONE)` by default, optional `WDA_EXCLUDEFROMCAPTURE`, read back with `GetWindowDisplayAffinity` |
//! | demo mode cannot be entered by the page: `?demo=1` is honoured by the page only without the bridge, and only `--demo` removes it | `SetIsWebMessageEnabled(FALSE)` + `AddScriptToExecuteOnDocumentCreated` deleting `window.chrome.webview` |
//!
//! # Parts
//!
//! | module | what |
//! |---|---|
//! | [`args`] | command line |
//! | [`layout`] | where `ui/` and the documentation are |
//! | [`origin`] | the URL predicate |
//! | [`bridge`] | the envelopes, page message checks |
//! | [`feed`] | what each page gets, the replay on `ready` |
//! | [`link`] | the pipe side: state machine, failures, worker |
//! | [`settings`] | the remembered language |
//! | [`icon`] | the brand mark drawn in code |
//! | [`geometry`] | window sizes in logical pixels, placement on a monitor |
//! | [`win`], [`webview`], [`app`] | Win32, WebView2, the window side |
//! | [`selfcheck`] | `--self-check` |
//!
//! The program links the C runtime statically and the WebView2 loader from
//! `WebView2LoaderStatic.lib` (`build.rs`): it imports no `vcruntime*.dll`,
//! `msvcp*.dll` or `WebView2Loader.dll`, so it starts on a Windows without
//! the Visual C++ Redistributable (`tests/executable.rs` checks the import
//! table; a release build passed `--demo --self-check` this way).
//!
//! # Exit codes
//!
//! 0 normal end (also: a host of the same instance was already running and
//! was asked to show itself, or, with `--background`, left as it was);
//! 1 self-check failed; 2 usage error; 3 start failed (no interface folder,
//! no WebView2 runtime, no window); 5 privileged process token required.
//!
//! # One host per session and instance
//!
//! 1. The instance is the product, a developer host of one pipe, or a demo
//!    host (`args::Options::instance_name`); each has its own mutex in the
//!    session's `Local\` namespace, so a developer or demo host never keeps
//!    the product host from starting, or the reverse.
//! 2. A start whose instance is already running ends with 0. Without
//!    `--background` it first asks that host to show its window: the main
//!    window marked with the instance's tag (`win::mark_instance`), never a
//!    window of another instance. With `--background` (the logon start) it
//!    changes nothing.
//! 3. The mutex is not a security boundary: any program of the user can
//!    create the name first and so keep the host from starting; such a
//!    program can end the host anyway.
//!
//! # Limits
//!
//! * The pipe owner check authenticates "LocalSystem or an elevated
//!   administrator", not the RADAR-13 binary ([`link`]).
//! * Group policy can configure WebView2 (registry policies under
//!   `Software\Policies\Microsoft\Edge\WebView2`), including a different
//!   runtime; the host does not read or override policy.
//! * Whoever can write the interface folder controls the page. The host
//!   does not check who can write it ([`layout`]): it is protected only
//!   when the program is installed in a folder that only administrators can
//!   write, such as Program Files. A copy unpacked into the user's own
//!   folders, the repository in development, or a folder given with
//!   `--ui-dir` (accepted only with `--dev`) can be changed by any program
//!   of the user.
//! * The host is a user process: another process of the same user can
//!   inject into it, read its window, or start its own copy of the page.
//!   Capture exclusion is meant to stop screen capture APIs, not a
//!   debugger; no test captures the windows to check that the result is
//!   blank.
//! * A crash of the browser process is counted (self-check) but the page is
//!   not reloaded automatically.
//! * WebRTC is not switched off (WebView2 has no setting for it). It cannot
//!   resolve a STUN or TURN host name (resolver rule), but a script could
//!   still aim it at a literal address; the Content-Security-Policy does not
//!   govern WebRTC connections. The pages' policy (`script-src 'self'`, no
//!   inline code) only limits which scripts run: the interface's own files.
//!   So nothing but the write protection of the interface folder (see
//!   above, not checked by the host) keeps such a script out.
//! * WebView2 refuses `file:` navigations and plain `http:` requests from
//!   the page itself, before the host's handlers see them; those are not
//!   counted as blocked.

mod app;
mod args;
mod bridge;
mod feed;
mod geometry;
mod icon;
mod layout;
mod link;
mod origin;
mod recovery;
mod security_mutes;
mod selfcheck;
mod settings;
mod sound;
#[cfg(test)]
mod testing;
mod webview;
mod win;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::json;
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};

/// Longest wait for the browser processes to release a self-check profile.
const PROFILE_REMOVAL_TIMEOUT: Duration = Duration::from_secs(10);

fn main() {
    std::process::exit(run());
}

/// Removes every `WEBVIEW2_*` environment variable: they can add browser
/// arguments (a debugging port), choose another runtime or user data
/// folder, or wait for a script debugger.
fn remove_webview2_overrides() {
    let names: Vec<std::ffi::OsString> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| name.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_"))
        .collect();
    for name in names {
        // SAFETY: called at the start of `main`, before any other thread of
        // this process exists, so no thread can read the environment meanwhile.
        unsafe { std::env::remove_var(&name) };
    }
}

fn temp_profile() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    std::env::temp_dir().join(format!("radar13-selfcheck-{}-{nanos}", std::process::id()))
}

/// Deletes the self-check profile, retrying while the browser processes end.
fn remove_profile(dir: &std::path::Path) -> bool {
    let deadline = Instant::now() + PROFILE_REMOVAL_TIMEOUT;
    loop {
        if !dir.exists() || std::fs::remove_dir_all(dir).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn run() -> i32 {
    match r13_winsec::token::is_privileged_process() {
        Ok(true) => {}
        result => {
            eprintln!("radar13: administrator elevation or LocalSystem is required");
            if let Err(error) = result {
                eprintln!("radar13: {error}");
            }
            return 5;
        }
    }
    let options = match args::parse(std::env::args_os().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("radar13: {error}\n{}", args::USAGE);
            return 2;
        }
    };
    remove_webview2_overrides();
    let self_check = options.self_check.is_some();
    let fail_start = |error: String| {
        if self_check {
            println!("{}", json!({ "ok": false, "failures": [error] }));
        } else {
            eprintln!("radar13: {error}");
        }
        3
    };

    let protection = match r13_winsec::self_protection::apply_current(r13_winsec::self_protection::Profile::Ui) {
        Ok(report) => report,
        Err(error) => return fail_start(format!("self-protection: {error}")),
    };
    if !protection.fully_verified() {
        eprintln!("radar13: self-protection: {}", json!(protection));
    }

    // SAFETY: initialises COM for this (the UI) thread once, as WebView2 requires an STA.
    if let Err(error) = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok() {
        return fail_start(format!("COM: {error}"));
    }
    // SAFETY: plain call before any window exists; failure leaves the default awareness.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => return fail_start(format!("program path: {error}")),
    };
    let layout = match layout::detect(&exe, options.ui_dir.as_deref()) {
        Ok(layout) => layout,
        Err(error) => return fail_start(error),
    };

    let instance = options.instance_name();
    let _instance = if self_check {
        None
    } else {
        match win::acquire_instance(&instance) {
            Some(lock) => Some(lock),
            // `--background` (the logon start) leaves a running host as it is:
            // showing its window at logon is not what anybody asked for.
            None if options.background => return 0,
            None => {
                win::activate_existing(&instance, app::WM_APP_ACTIVATE);
                return 0;
            }
        }
    };

    let product_dir = win::local_app_data().map(|dir| dir.join(settings::PRODUCT_DIR));
    let settings_path = product_dir.as_ref().map(|dir| dir.join(settings::SETTINGS_FILE));
    let (user_data, temporary) = if self_check {
        let dir = temp_profile();
        (dir.clone(), Some(dir))
    } else {
        match &product_dir {
            Some(dir) => (dir.join("WebView2"), None),
            None => return fail_start("the per-user data folder is unknown".to_string()),
        }
    };

    let result = app::run(app::Setup { options, layout, settings_path, user_data });
    let removed = temporary.as_deref().map(remove_profile);
    match result {
        Ok(outcome) => {
            if self_check {
                let mut report = outcome.report.unwrap_or_else(|| json!({ "ok": false, "failures": ["no report"] }));
                if let Some(object) = report.as_object_mut() {
                    object.insert("profile_removed".to_string(), json!(removed));
                    object.insert("self_protection".to_string(), json!(protection));
                }
                println!("{report}");
            } else if let Some(report) = outcome.report {
                eprintln!("radar13: {report}");
            }
            outcome.exit_code
        }
        Err(error) => fail_start(error),
    }
}
