//! One run of the program: command line in, text and exit code out.
//!
//! 1. Parse the command line ([`crate::cli`]); a usage error prints the
//!    usage text and exits with 2.
//! 2. `help` prints the usage text and the licence notice.
//! 3. `status` reads the facts and prints them.
//! 4. `install` and `uninstall` read the facts (and the package) and build
//!    the plan through a `&dyn SystemRead` only, then print the plan. A dry
//!    run, and a plan that is a refusal, end here: exit code 0, or 1 for a
//!    refusal, and nothing was changed.
//! 5. Otherwise the printed plan is executed through `&dyn SystemOps`
//!    ([`crate::exec::execute`]); every step line is printed as it happens,
//!    then the summary; the exit code is the run status's.
//!
//! Output goes to the writers the caller passes (the console in the
//! program, a buffer in the tests); a write error is ignored, as a closed
//! console must not change what the installer does.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use crate::cli::{self, Command};
use crate::exec::{self, RunStatus};
use crate::facts::{self, Facts};
use crate::ops::{PathKind, SystemOps, SystemRead};
use crate::plan::{self, InstallOptions, Plan, UninstallOptions};
use crate::text;

/// Exit code of a usage error.
pub const EXIT_USAGE: u8 = 2;
/// Exit code when the computer could not be read at all.
pub const EXIT_FAILED: u8 = 1;

fn exit(status: RunStatus) -> u8 {
    u8::try_from(status.exit_code()).unwrap_or(EXIT_FAILED)
}

/// Facts and the install plan, through questions only.
pub fn prepare_install(
    read: &dyn SystemRead,
    source: Option<PathBuf>,
    scan_events: Option<bool>,
) -> Result<(Facts, Plan), String> {
    let facts = facts::gather(read).map_err(|error| format!("the computer could not be read: {error}"))?;
    let source = match source {
        Some(source) => source,
        None => facts
            .own_exe
            .parent()
            .map(PathBuf::from)
            .ok_or_else(|| "the folder of this program is unknown; give --source".to_string())?,
    };
    let payload = facts::check_payload(read, &source);
    let plan = plan::plan_install(&facts, &payload, &InstallOptions { source, scan_events });
    Ok((facts, plan))
}

/// Facts and the uninstall plan, through questions only.
pub fn prepare_uninstall(read: &dyn SystemRead, remove_data: bool) -> Result<(Facts, Plan), String> {
    let facts = facts::gather(read).map_err(|error| format!("the computer could not be read: {error}"))?;
    let plan = plan::plan_uninstall(&facts, &UninstallOptions { remove_data });
    Ok((facts, plan))
}

/// Runs one command line (the arguments after the program name) and
/// returns the exit code.
pub fn run(ops: &dyn SystemOps, args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let command = match cli::parse(args) {
        Ok(command) => command,
        Err(error) => {
            let _ = writeln!(err, "radar13-setup: {error}\n\n{}", text::USAGE);
            return EXIT_USAGE;
        }
    };
    let read: &dyn SystemRead = ops;
    let (prepared, dry_run) = match command {
        Command::Help => {
            let _ = write!(out, "{}", text::render_help());
            return 0;
        }
        Command::Status => {
            return match facts::gather(read) {
                Ok(facts) => {
                    let modules = read.modules_outside_system().map_err(|error| error.to_string());
                    let _ = write!(out, "{}", text::render_status(&facts, &modules));
                    0
                }
                Err(error) => {
                    let _ = writeln!(err, "radar13-setup: the computer could not be read: {error}");
                    EXIT_FAILED
                }
            };
        }
        Command::Install { source, scan_events, dry_run } => (prepare_install(read, source, scan_events), dry_run),
        Command::Uninstall { remove_data, dry_run } => (prepare_uninstall(read, remove_data), dry_run),
    };
    let (facts, plan) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = writeln!(err, "radar13-setup: {error}");
            return EXIT_FAILED;
        }
    };
    let _ = write!(out, "{}", text::render_plan(&plan, dry_run));
    if plan.refusal.is_some() {
        return exit(RunStatus::Refused);
    }
    if dry_run {
        return 0;
    }
    let data_root_exists = facts.data_root().kind == PathKind::Dir;
    let outcome = {
        let mut emit = |line: &str| {
            let _ = writeln!(out, "{line}");
        };
        exec::execute(ops, &plan, &facts.layout.setup_log, data_root_exists, &mut emit)
    };
    let _ = write!(out, "{}", text::render_outcome(&outcome, &facts));
    exit(outcome.status)
}
