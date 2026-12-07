//! Linker settings of `radar13.exe` (MSVC targets only).
//!
//! The window host starts at administrator logon from the program folder. With the
//! default (dynamic) C runtime the program imports `vcruntime140.dll`,
//! which is not part of Windows: on a computer without the Visual C++
//! redistributable the window would not start at all. So, as for
//! `radar13-service.exe` and `radar13-setup.exe`, the Visual C++ runtime is
//! linked statically (`libcmt.lib`, `libvcruntime.lib`) and the universal C
//! runtime through its import library (`ucrt.lib`, which names only
//! `api-ms-win-crt-*` API sets, resolved by Windows to its own copy).
//!
//! The WebView2 loader is linked from `WebView2LoaderStatic.lib`
//! (`webview2-com-sys`); that library names no C runtime of its own, so it
//! links with the static selection unchanged. `tests/executable.rs` checks
//! the import table of the built program (no `vcruntime*`, `msvcp*` or
//! `WebView2Loader.dll`), and `radar13.exe --demo --self-check` shows that
//! the window, WebView2 included, runs that way.
//!
//! Only the binary target gets these arguments.

/// The binary target that gets the arguments.
const BIN: &str = "radar13";

/// Linker arguments in the order they are passed (the same C runtime
/// selection as `radar13-service.exe` and `radar13-setup.exe`).
const LINK_ARGS: &[&str] = &[
    "/MANIFEST:EMBED",
    "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'",
    "/NODEFAULTLIB:msvcrt.lib",
    "/NODEFAULTLIB:msvcrtd.lib",
    "/NODEFAULTLIB:vcruntime.lib",
    "/NODEFAULTLIB:vcruntimed.lib",
    "/NODEFAULTLIB:libvcruntimed.lib",
    "/NODEFAULTLIB:libcmtd.lib",
    "/NODEFAULTLIB:libucrt.lib",
    "/NODEFAULTLIB:libucrtd.lib",
    "/DEFAULTLIB:libcmt.lib",
    "/DEFAULTLIB:libvcruntime.lib",
    "/DEFAULTLIB:ucrt.lib",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    if !msvc {
        return;
    }
    for arg in LINK_ARGS {
        println!("cargo:rustc-link-arg-bin={BIN}={arg}");
    }
}
