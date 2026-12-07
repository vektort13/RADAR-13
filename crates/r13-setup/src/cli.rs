//! The command line of `radar13-setup`.
//!
//! ```text
//! radar13-setup install [--source DIR] [--scan-events on|off] [--dry-run]
//! radar13-setup uninstall [--remove-data] [--dry-run]
//! radar13-setup status
//! radar13-setup help | --help | -h
//! ```
//!
//! # Rules
//!
//! 1. The first argument is the command; no argument at all means `help`.
//! 2. Options are `--name value` or `--name=value`; flags are `--name`.
//!    Every option at most once; an unknown option, a missing value, a value
//!    outside its set, a flag with a value or a stray word is a usage error
//!    (exit code 2). Nothing is guessed.
//! 3. `--source` must be an absolute path: the installer never resolves
//!    anything against the current directory (it may be a Downloads folder
//!    that anyone can write).
//! 4. At most [`MAX_ARGS`] arguments of at most [`MAX_ARG_CHARS`]
//!    characters; an argument that is not valid Unicode is refused.
//!
//! The parser is pure: it reads no environment and touches no file.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// Most arguments accepted.
pub const MAX_ARGS: usize = 16;
/// Longest argument accepted, in characters.
pub const MAX_ARG_CHARS: usize = 1_024;

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Print the usage text.
    Help,
    /// Show what is installed.
    Status,
    /// Install or upgrade.
    Install {
        /// `--source`; `None` = the folder of the running installer.
        source: Option<PathBuf>,
        /// `--scan-events on|off`.
        scan_events: Option<bool>,
        /// `--dry-run`.
        dry_run: bool,
    },
    /// Remove.
    Uninstall {
        /// `--remove-data`.
        remove_data: bool,
        /// `--dry-run`.
        dry_run: bool,
    },
}

/// A refused command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn usage(text: impl Into<String>) -> UsageError {
    UsageError(text.into())
}

/// Options after the command: `(name, value)` pairs.
fn options(rest: &[String], valued: &[&str], flags: &[&str]) -> Result<Vec<(String, Option<String>)>, UsageError> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut index = 0;
    while let Some(arg) = rest.get(index) {
        index += 1;
        let Some(stripped) = arg.strip_prefix("--") else {
            return Err(usage(format!("unexpected argument {arg:?}")));
        };
        let (name, inline) = match stripped.split_once('=') {
            Some((name, value)) => (format!("--{name}"), Some(value.to_string())),
            None => (arg.clone(), None),
        };
        if out.iter().any(|(known, _)| *known == name) {
            return Err(usage(format!("{name} was given twice")));
        }
        if valued.contains(&name.as_str()) {
            let value = match inline {
                Some(value) => value,
                None => {
                    let value = rest.get(index).ok_or_else(|| usage(format!("{name} needs a value")))?.clone();
                    index += 1;
                    value
                }
            };
            out.push((name, Some(value)));
        } else if flags.contains(&name.as_str()) {
            if inline.is_some() {
                return Err(usage(format!("{name} is a flag and takes no value")));
            }
            out.push((name, None));
        } else {
            return Err(usage(format!("unknown option {name}")));
        }
    }
    Ok(out)
}

fn value<'a>(pairs: &'a [(String, Option<String>)], name: &str) -> Option<&'a str> {
    pairs.iter().find(|(known, _)| known == name).and_then(|(_, value)| value.as_deref())
}

fn flag(pairs: &[(String, Option<String>)], name: &str) -> bool {
    pairs.iter().any(|(known, _)| known == name)
}

/// Parses the arguments after the program name.
pub fn parse(args: &[OsString]) -> Result<Command, UsageError> {
    if args.len() > MAX_ARGS {
        return Err(usage(format!("more than {MAX_ARGS} arguments")));
    }
    let mut words = Vec::with_capacity(args.len());
    for arg in args {
        let text = arg.to_str().ok_or_else(|| usage("an argument is not valid Unicode text"))?;
        if text.chars().count() > MAX_ARG_CHARS {
            return Err(usage(format!("an argument is longer than {MAX_ARG_CHARS} characters")));
        }
        words.push(text.to_string());
    }
    let Some((command, rest)) = words.split_first() else { return Ok(Command::Help) };
    match command.as_str() {
        "help" | "--help" | "-h" | "/?" if rest.is_empty() => Ok(Command::Help),
        "status" => {
            options(rest, &[], &[])?;
            Ok(Command::Status)
        }
        "install" => {
            let pairs = options(rest, &["--source", "--scan-events"], &["--dry-run"])?;
            let source = match value(&pairs, "--source") {
                Some(text) => {
                    let path = PathBuf::from(text);
                    if !path.is_absolute() {
                        return Err(usage(format!(
                            "--source must be an absolute path (the current directory is never used): {text:?}"
                        )));
                    }
                    Some(path)
                }
                None => None,
            };
            let scan_events = match value(&pairs, "--scan-events") {
                None => None,
                Some("on") => Some(true),
                Some("off") => Some(false),
                Some(other) => return Err(usage(format!("--scan-events is on or off, not {other:?}"))),
            };
            Ok(Command::Install { source, scan_events, dry_run: flag(&pairs, "--dry-run") })
        }
        "uninstall" => {
            let pairs = options(rest, &[], &["--remove-data", "--dry-run"])?;
            Ok(Command::Uninstall { remove_data: flag(&pairs, "--remove-data"), dry_run: flag(&pairs, "--dry-run") })
        }
        other => Err(usage(format!("unknown command {other:?}; see radar13-setup help"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &[&str]) -> Result<Command, UsageError> {
        parse(&text.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn commands_and_defaults() {
        assert_eq!(run(&[]), Ok(Command::Help));
        assert_eq!(run(&["--help"]), Ok(Command::Help));
        assert_eq!(run(&["status"]), Ok(Command::Status));
        assert_eq!(run(&["install"]), Ok(Command::Install { source: None, scan_events: None, dry_run: false }));
        assert_eq!(run(&["uninstall"]), Ok(Command::Uninstall { remove_data: false, dry_run: false }));
    }

    #[test]
    fn install_options() {
        assert_eq!(
            run(&["install", "--source", r"C:\pkg\RADAR-13-0.1.0", "--scan-events", "on", "--dry-run"]),
            Ok(Command::Install {
                source: Some(PathBuf::from(r"C:\pkg\RADAR-13-0.1.0")),
                scan_events: Some(true),
                dry_run: true
            })
        );
        assert_eq!(
            run(&["install", "--scan-events=off"]),
            Ok(Command::Install { source: None, scan_events: Some(false), dry_run: false })
        );
        assert!(run(&["install", "--scan-events", "yes"]).is_err());
        assert!(run(&["install", "--scan-events"]).is_err());
        assert!(run(&["install", "--source"]).is_err());
        assert!(run(&["install", "--dry-run=1"]).is_err());
        assert!(run(&["install", "--remove-data"]).is_err(), "an uninstall option");
        assert!(run(&["install", "--dry-run", "--dry-run"]).is_err());
        assert!(run(&["install", "stray"]).is_err());
    }

    #[test]
    fn the_source_must_be_absolute() {
        for relative in [".", r"pkg\RADAR-13", r"\pkg", "C:pkg"] {
            assert!(run(&["install", "--source", relative]).is_err(), "{relative}");
        }
        assert!(run(&["install", "--source", r"\\server\share\pkg"]).is_ok(), "UNC paths are absolute");
    }

    #[test]
    fn uninstall_options() {
        assert_eq!(
            run(&["uninstall", "--remove-data", "--dry-run"]),
            Ok(Command::Uninstall { remove_data: true, dry_run: true })
        );
        assert!(run(&["uninstall", "--source", r"C:\x"]).is_err());
        assert!(run(&["status", "--dry-run"]).is_err());
        assert!(run(&["help", "status"]).is_err());
        assert!(run(&["remove"]).is_err());
    }

    #[test]
    fn argument_count_and_length_are_capped() {
        let many: Vec<&str> = std::iter::once("status").chain(std::iter::repeat_n("x", MAX_ARGS)).collect();
        assert!(run(&many).unwrap_err().0.contains("more than"));
        let long = format!(r"C:\{}", "x".repeat(MAX_ARG_CHARS));
        assert!(run(&["install", "--source", &long]).unwrap_err().0.contains("longer"));
        let fits = format!(r"C:\{}", "x".repeat(MAX_ARG_CHARS - 3));
        assert!(run(&["install", "--source", &fits]).is_ok());
    }
}
