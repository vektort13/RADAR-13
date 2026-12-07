//! `radar13-setup.exe`, the RADAR-13 installer. The crate documentation of
//! `r13_setup` is the specification. `main` restricts the DLL search before
//! anything else ([`r13_setup::real::harden_process`]) and then hands the
//! command line to [`r13_setup::app::run`] with the real computer and the
//! console.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    if let Err(error) = r13_setup::real::harden_process() {
        eprintln!("radar13-setup: the DLL search could not be restricted ({error}); nothing was done");
        return std::process::ExitCode::from(r13_setup::app::EXIT_FAILED);
    }
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let ops = r13_setup::real::WindowsOps::new();
    let code = r13_setup::app::run(&ops, &args, &mut std::io::stdout().lock(), &mut std::io::stderr().lock());
    std::process::ExitCode::from(code)
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("radar13-setup runs on Windows only");
    std::process::ExitCode::from(1)
}
