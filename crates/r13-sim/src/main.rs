//! `r13-sim`: the command-line entry point. All behaviour lives in the
//! `r13_sim` library; see its documentation.

use std::io::Write;
use std::process::ExitCode;

use r13_sim::cli::{self, Invocation};
use r13_sim::report::Outcome;

fn main() -> ExitCode {
    match cli::parse_os(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            // A closed stdout must not turn `--help` into a panic.
            let _ = std::io::stdout().lock().write_all(cli::help_text().as_bytes());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Run(config)) => ExitCode::from(r13_sim::run(&config).exit_code()),
        Err(error) => {
            let _ = writeln!(std::io::stderr().lock(), "r13-sim: {error}\nTry 'r13-sim --help'.");
            ExitCode::from(Outcome::Usage.exit_code())
        }
    }
}
