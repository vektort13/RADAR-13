//! Command-line parsing of `r13-probe`. Pure: no system calls, fully tested.
//!
//! ```text
//! r13-probe env
//! r13-probe schema
//! r13-probe run (--scenario NAME | --all) [--repeat N] [--sim PATH] [--json] [--verbose]
//! r13-probe matrix [--repeat N] [--sim PATH] [--results-dir DIR] [--verbose]
//! r13-probe --help
//! ```
//!
//! * `--repeat N`: repetitions per scenario, 1..=[`MAX_REPEAT`]. Default 1
//!   for `run`, [`DEFAULT_MATRIX_REPEAT`] for `matrix`.
//! * `--sim PATH`: the simulator executable. Default: `r13-sim.exe` next to
//!   the probe's own executable (both are built into the same target directory).
//! * `--results-dir DIR`: root of the result tree. Default `lab/results`
//!   (relative to the current directory); the matrix goes to `DIR/<build>/`.
//! * `--json`: `run` prints the row document as JSON instead of a table.
//! * `--verbose`: per-repetition diagnostics on standard error. They may name
//!   process ids; they are never written to a file.
//!
//! Every option may be given at most once; an option that does not belong to
//! the command is a usage error.

use std::fmt;
use std::path::PathBuf;

use crate::scenarios;

/// Largest accepted `--repeat`. Ten repetitions of the full scenario list
/// take about ten minutes, the most a single foreground run should take.
pub const MAX_REPEAT: u32 = 10;

/// Repetitions per scenario in `matrix` when `--repeat` is not given: three
/// is the smallest number that can show a flaky row (one of three missing)
/// without the run taking more than a few minutes.
pub const DEFAULT_MATRIX_REPEAT: u32 = 3;

/// Default root of the result tree, relative to the current directory.
pub const DEFAULT_RESULTS_DIR: &str = "lab/results";

/// Longest accepted command line, in arguments. Far above any valid one; a
/// longer line is refused instead of being walked.
pub const MAX_ARGS: usize = 32;

/// Which scenarios `run` performs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// One scenario by its probe name (see [`scenarios::SCENARIOS`]).
    One(&'static str),
    /// Every scenario, in catalogue order.
    All,
}

/// Options shared by `run` and `matrix`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveOptions {
    /// Repetitions per scenario.
    pub repeat: u32,
    /// Explicit simulator path, if given.
    pub sim: Option<PathBuf>,
    /// Print per-repetition diagnostics on standard error.
    pub verbose: bool,
}

/// A parsed command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `env`.
    Env,
    /// `schema`.
    Schema,
    /// `run`.
    Run {
        /// Which scenarios.
        selection: Selection,
        /// Shared options.
        live: LiveOptions,
        /// Print JSON instead of the table.
        json: bool,
    },
    /// `matrix`.
    Matrix {
        /// Shared options.
        live: LiveOptions,
        /// Root of the result tree.
        results_dir: PathBuf,
    },
    /// `--help` or `-h`.
    Help,
}

/// Why a command line was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageError {
    /// No command was given.
    NoCommand,
    /// The command is not one of `env`, `schema`, `run`, `matrix`.
    UnknownCommand(String),
    /// An option the command does not accept.
    UnknownOption(String),
    /// An option was given twice.
    Repeated(&'static str),
    /// An option needs a value and none followed.
    MissingValue(&'static str),
    /// A value was outside its range or malformed.
    BadValue {
        /// The option.
        option: &'static str,
        /// What was wrong.
        reason: String,
    },
    /// `run` needs exactly one of `--scenario` and `--all`.
    RunSelection,
    /// More than [`MAX_ARGS`] arguments.
    TooManyArguments,
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsageError::NoCommand => f.write_str("no command given"),
            UsageError::UnknownCommand(c) => write!(f, "unknown command {c:?}"),
            UsageError::UnknownOption(o) => write!(f, "unknown option {o:?} for this command"),
            UsageError::Repeated(o) => write!(f, "option {o} given more than once"),
            UsageError::MissingValue(o) => write!(f, "option {o} needs a value"),
            UsageError::BadValue { option, reason } => write!(f, "bad value for {option}: {reason}"),
            UsageError::RunSelection => f.write_str("run needs exactly one of --scenario NAME and --all"),
            UsageError::TooManyArguments => write!(f, "more than {MAX_ARGS} arguments"),
        }
    }
}

impl std::error::Error for UsageError {}

/// The usage text printed by `--help` and after a usage error.
pub fn help_text() -> String {
    let mut text = String::from(
        "r13-probe: RADAR-13 laboratory probe (run elevated, in an interactive session)\n\n\
         usage:\n  \
         r13-probe env\n  \
         r13-probe schema\n  \
         r13-probe run (--scenario NAME | --all) [--repeat N] [--sim PATH] [--json] [--verbose]\n  \
         r13-probe matrix [--repeat N] [--sim PATH] [--results-dir DIR] [--verbose]\n\n\
         exit codes: 0 every expected row verified, 1 some row not verified, 2 usage, 3 environment not suitable\n\n\
         scenarios:\n",
    );
    for s in scenarios::SCENARIOS {
        text.push_str("  ");
        text.push_str(s.name);
        text.push_str(" -> r13-sim ");
        text.push_str(&s.sim_args.join(" "));
        text.push('\n');
    }
    text
}

fn take_value<'a, S: AsRef<str>>(
    it: &mut std::slice::Iter<'a, S>,
    option: &'static str,
    seen: &mut Option<&'a str>,
) -> Result<&'a str, UsageError> {
    if seen.is_some() {
        return Err(UsageError::Repeated(option));
    }
    let value = it.next().map(AsRef::as_ref).ok_or(UsageError::MissingValue(option))?;
    if value.starts_with("--") {
        return Err(UsageError::MissingValue(option));
    }
    *seen = Some(value);
    Ok(value)
}

fn parse_repeat(text: &str) -> Result<u32, UsageError> {
    match text.parse::<u32>() {
        Ok(n) if (1..=MAX_REPEAT).contains(&n) => Ok(n),
        _ => {
            Err(UsageError::BadValue { option: "--repeat", reason: format!("expected 1..={MAX_REPEAT}, got {text:?}") })
        }
    }
}

fn flag(seen: &mut bool, option: &'static str) -> Result<(), UsageError> {
    if *seen {
        return Err(UsageError::Repeated(option));
    }
    *seen = true;
    Ok(())
}

/// Parses the arguments after the program name.
pub fn parse<S: AsRef<str>>(args: &[S]) -> Result<Command, UsageError> {
    if args.len() > MAX_ARGS {
        return Err(UsageError::TooManyArguments);
    }
    let mut it = args.iter();
    let command = it.next().map(AsRef::as_ref).ok_or(UsageError::NoCommand)?;
    match command {
        "--help" | "-h" | "help" => return Ok(Command::Help),
        "env" | "schema" => {
            if let Some(extra) = it.next() {
                return Err(UsageError::UnknownOption(extra.as_ref().to_string()));
            }
            return Ok(if command == "env" { Command::Env } else { Command::Schema });
        }
        "run" | "matrix" => {}
        other => return Err(UsageError::UnknownCommand(other.to_string())),
    }
    let is_run = command == "run";
    let (mut scenario, mut repeat, mut sim, mut results) = (None, None, None, None);
    let (mut all, mut json, mut verbose) = (false, false, false);
    while let Some(arg) = it.next() {
        match arg.as_ref() {
            "--scenario" if is_run => {
                take_value(&mut it, "--scenario", &mut scenario)?;
            }
            "--all" if is_run => flag(&mut all, "--all")?,
            "--json" if is_run => flag(&mut json, "--json")?,
            "--results-dir" if !is_run => {
                take_value(&mut it, "--results-dir", &mut results)?;
            }
            "--repeat" => {
                take_value(&mut it, "--repeat", &mut repeat)?;
            }
            "--sim" => {
                take_value(&mut it, "--sim", &mut sim)?;
            }
            "--verbose" => flag(&mut verbose, "--verbose")?,
            other => return Err(UsageError::UnknownOption(other.to_string())),
        }
    }
    let default_repeat = if is_run { 1 } else { DEFAULT_MATRIX_REPEAT };
    let live = LiveOptions {
        repeat: repeat.map(parse_repeat).transpose()?.unwrap_or(default_repeat),
        sim: sim.map(PathBuf::from),
        verbose,
    };
    if !is_run {
        let results_dir = PathBuf::from(results.unwrap_or(DEFAULT_RESULTS_DIR));
        return Ok(Command::Matrix { live, results_dir });
    }
    let selection = match (scenario, all) {
        (Some(name), false) => Selection::One(scenarios::find(name).map(|s| s.name).ok_or_else(|| {
            UsageError::BadValue { option: "--scenario", reason: format!("unknown scenario {name:?}") }
        })?),
        (None, true) => Selection::All,
        _ => return Err(UsageError::RunSelection),
    };
    Ok(Command::Run { selection, live, json })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(repeat: u32) -> LiveOptions {
        LiveOptions { repeat, sim: None, verbose: false }
    }

    #[test]
    fn simple_commands() {
        assert_eq!(parse(&["env"]), Ok(Command::Env));
        assert_eq!(parse(&["schema"]), Ok(Command::Schema));
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["-h"]), Ok(Command::Help));
        assert_eq!(parse::<&str>(&[]), Err(UsageError::NoCommand));
        assert_eq!(parse(&["env", "--all"]), Err(UsageError::UnknownOption("--all".into())));
        assert_eq!(parse(&["probe"]), Err(UsageError::UnknownCommand("probe".into())));
    }

    #[test]
    fn run_needs_exactly_one_selection() {
        assert_eq!(
            parse(&["run", "--all"]),
            Ok(Command::Run { selection: Selection::All, live: live(1), json: false })
        );
        assert_eq!(
            parse(&["run", "--scenario", "kbd-raw", "--repeat", "4", "--json"]),
            Ok(Command::Run { selection: Selection::One("kbd-raw"), live: live(4), json: true })
        );
        assert_eq!(parse(&["run"]), Err(UsageError::RunSelection));
        assert_eq!(parse(&["run", "--all", "--scenario", "kbd-raw"]), Err(UsageError::RunSelection));
        assert!(matches!(parse(&["run", "--scenario", "nope"]), Err(UsageError::BadValue { .. })));
        assert_eq!(parse(&["run", "--scenario"]), Err(UsageError::MissingValue("--scenario")));
        assert_eq!(parse(&["run", "--scenario", "--all"]), Err(UsageError::MissingValue("--scenario")));
        assert_eq!(parse(&["run", "--all", "--all"]), Err(UsageError::Repeated("--all")));
    }

    #[test]
    fn matrix_defaults_and_options() {
        assert_eq!(
            parse(&["matrix"]),
            Ok(Command::Matrix { live: live(DEFAULT_MATRIX_REPEAT), results_dir: PathBuf::from(DEFAULT_RESULTS_DIR) })
        );
        let parsed = parse(&["matrix", "--repeat", "1", "--sim", "x.exe", "--results-dir", "out", "--verbose"]);
        assert_eq!(
            parsed,
            Ok(Command::Matrix {
                live: LiveOptions { repeat: 1, sim: Some(PathBuf::from("x.exe")), verbose: true },
                results_dir: PathBuf::from("out"),
            })
        );
        assert_eq!(parse(&["matrix", "--json"]), Err(UsageError::UnknownOption("--json".into())));
        assert_eq!(
            parse(&["run", "--all", "--results-dir", "x"]),
            Err(UsageError::UnknownOption("--results-dir".into()))
        );
    }

    #[test]
    fn repeat_range_is_enforced() {
        for bad in ["0", "11", "-1", "x", ""] {
            assert!(matches!(parse(&["matrix", "--repeat", bad]), Err(UsageError::BadValue { .. })), "{bad}");
        }
        assert!(parse(&["matrix", "--repeat", "10"]).is_ok());
        assert_eq!(parse(&["matrix", "--repeat", "2", "--repeat", "3"]), Err(UsageError::Repeated("--repeat")));
    }

    #[test]
    fn too_many_arguments_are_refused_before_walking() {
        let args: Vec<&str> = std::iter::repeat_n("--verbose", MAX_ARGS + 1).collect();
        assert_eq!(parse(&args), Err(UsageError::TooManyArguments));
    }

    #[test]
    fn help_lists_every_scenario() {
        let help = help_text();
        for s in scenarios::SCENARIOS {
            assert!(help.contains(s.name), "{}", s.name);
        }
    }
}
