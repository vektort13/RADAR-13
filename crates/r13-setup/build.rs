//! Linker settings of `radar13-setup.exe` (MSVC targets only).
//!
//! The crate documentation, section *The executable*, is the specification;
//! `tests/executable.rs` checks the result in the built file. Only the binary
//! target gets these arguments: the library and its tests link normally.
//!
//! 1. `/MANIFEST:EMBED` and `/MANIFESTUAC:level='requireAdministrator'`: the
//!    linker writes an application manifest into the executable (resource
//!    `RT_MANIFEST`, id 1) that asks Windows to start the program elevated.
//!    No resource compiler is involved.
//! 2. The Visual C++ runtime is linked statically (`libcmt.lib`,
//!    `libvcruntime.lib`) and the universal C runtime through its import
//!    library (`ucrt.lib`, which names only `api-ms-win-crt-*` API sets).
//!    So the program needs no `vcruntime140.dll`: that file is not a known
//!    DLL, and Windows would look for it first in the folder of the program
//!    (a Downloads folder) before the program's first instruction runs.
//! 3. Every DLL the program imports other than `kernel32.dll`, `ntdll.dll`
//!    and API sets is delay-loaded (`/DELAYLOAD`, helper from
//!    `delayimp.lib`): it is loaded at its first call, after `main` has
//!    restricted the DLL search to System32 (see `real::harden_process`).
//!    [`DELAY_LOADED`] must name exactly the DLLs the program imports: a
//!    name that is not imported makes the linker warn (LNK4199), and an
//!    import that is not listed is caught by `tests/executable.rs`.

/// The binary target that gets the arguments.
const BIN: &str = "radar13-setup";

/// The DLLs the program imports other than `kernel32.dll`, `ntdll.dll` and
/// API sets (measured with the import table of the built program, debug and
/// release). `combase.dll` and `oleaut32.dll` come from the error type of
/// the `windows` crate; `CoTaskMemFree` is imported from `combase.dll`;
/// `fwpuclnt.dll` comes from the purge of the installed filtering-platform
/// objects (`r13-wfp`, uninstall only).
const DELAY_LOADED: &[&str] =
    &["advapi32.dll", "combase.dll", "fwpuclnt.dll", "ole32.dll", "oleaut32.dll", "shell32.dll", "user32.dll"];

/// Linker arguments in the order they are passed.
const LINK_ARGS: &[&str] = &[
    "/MANIFEST:EMBED",
    "/MANIFESTUAC:level='requireAdministrator'",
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
    "/DEFAULTLIB:delayimp.lib",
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
    for dll in DELAY_LOADED {
        println!("cargo:rustc-link-arg-bin={BIN}=/DELAYLOAD:{dll}");
    }
}
