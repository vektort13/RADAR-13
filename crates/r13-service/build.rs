//! Linker settings of `radar13-service.exe` (MSVC targets only).
//!
//! The service runs as `LocalSystem`. With the default (dynamic) C runtime
//! the program imports `vcruntime140.dll`, which is not a known DLL and is
//! not part of Windows: the loader looks for it in the program's folder and
//! then in System32, and a computer without the Visual C++ redistributable
//! cannot start the service at all. So the Visual C++ runtime is linked
//! statically (`libcmt.lib`, `libvcruntime.lib`) and the universal C runtime
//! through its import library (`ucrt.lib`, which names only
//! `api-ms-win-crt-*` API sets, resolved by Windows to its own copy).
//! `tests/executable.rs` checks the import table of the built program.
//!
//! Only the binary target gets these arguments: the library and its tests
//! link normally.

/// The binary target that gets the arguments.
const BIN: &str = "radar13-service";

/// Linker arguments in the order they are passed (the same C runtime
/// selection as `radar13-setup.exe`).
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
