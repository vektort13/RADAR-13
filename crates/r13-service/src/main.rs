//! The service executable `radar13-service`. See [`r13_service::runtime`]
//! for the runtime and [`r13_service::runtime::cli`] for the command line.

use r13_service::runtime::cli::{self, Command};
use r13_service::runtime::{coordinator, ctl, scm, verify};

/// Exit code of a usage error.
const EXIT_USAGE: i32 = 2;

/// Harden the service before the SCM dispatcher or any runtime worker starts.
fn run_protected(profile: r13_winsec::self_protection::Profile, start: impl FnOnce() -> i32) -> i32 {
    match r13_winsec::self_protection::apply_current(profile) {
        Ok(report) => {
            if !report.fully_verified() {
                eprintln!("radar13-service: self-protection: {}", serde_json::json!(report));
            }
            start()
        }
        Err(error) => {
            eprintln!("radar13-service: self-protection failed: {error}");
            6
        }
    }
}

fn main() {
    match r13_winsec::token::is_privileged_process() {
        Ok(true) => {}
        result => {
            eprintln!("radar13-service: administrator elevation or LocalSystem is required");
            if let Err(error) = result {
                eprintln!("radar13-service: {error}");
            }
            std::process::exit(5);
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match cli::parse(&args) {
        Ok(Command::Help) => {
            print!("{}", cli::usage());
            0
        }
        Ok(Command::Run(options)) => {
            run_protected(r13_winsec::self_protection::Profile::DeveloperService, || coordinator::run_dev(&options))
        }
        Ok(Command::RunService) => run_protected(r13_winsec::self_protection::Profile::Service, scm::run_service),
        Ok(Command::VerifyJournal(options)) => verify::run(&options),
        Ok(Command::Ctl { pipe, action }) => ctl::run(&pipe, &action),
        Ok(Command::CanaryChild) => r13_etw::canary::clipboard_canary_child(),
        Err(error) => {
            eprintln!("radar13-service: {error}\n\n{}", cli::usage());
            EXIT_USAGE
        }
    };
    std::process::exit(code);
}
