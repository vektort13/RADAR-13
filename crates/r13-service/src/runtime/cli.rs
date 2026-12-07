//! The command line of `radar13-service`.
//!
//! ```text
//! radar13-service run --dev [--data-dir DIR] [--pipe NAME] [--no-etw] [--no-wfp] [--selftest-interval-s N]
//! radar13-service run --service
//! radar13-service verify-journal --data-dir DIR [--anchor-dir DIR]
//! radar13-service verify-journal --installed [--event-log]
//! radar13-service ctl [--pipe NAME | --installed] status
//! radar13-service ctl [--pipe NAME | --installed] events [--limit N]
//! radar13-service ctl [--pipe NAME | --installed] activity [--minutes N]
//! radar13-service ctl [--pipe NAME | --installed] rules [--limit N]
//! radar13-service ctl [--pipe NAME | --installed] apps | sessions
//! radar13-service ctl [--pipe NAME | --installed] watch --seconds N
//! radar13-service ctl [--pipe NAME | --installed] decide --seq N --offer K
//! radar13-service ctl [--pipe NAME | --installed] revoke --rule ID
//! radar13-service ctl [--pipe NAME | --installed] shutdown
//! radar13-service ctl [--pipe NAME | --installed] scan-events status|enable|disable
//! radar13-service ctl [--pipe NAME | --installed] wfp purge
//! ```
//!
//! # Rules of the parser
//!
//! 1. The first argument is the command (`run`, `verify-journal`, `ctl`,
//!    `help`, `--help`, `-h`). The hidden command [`CANARY_CHILD_COMMAND`]
//!    is the clipboard canary's child process (see [`super::canary`]).
//! 2. Options are `--name value` or `--name=value`; flags are `--name`. An
//!    unknown option, an option given twice, a missing value or a value out
//!    of range is a usage error: nothing is guessed.
//! 3. `run` requires exactly one of `--dev` (the developer console process)
//!    and `--service` (the installed service, for the service control
//!    manager only; see [`super::scm`]). `--service` takes no other option:
//!    the installed service's directories and pipes are fixed
//!    ([`super::installed`]).
//! 4. Every pipe name is checked with `r13_winsec::pipe::validate_pipe_name`
//!    (`\\.\pipe\` and a conservative leaf), so a name can never address
//!    another machine. The default is [`DEV_PIPE_NAME`], which differs from
//!    the installed service's `r13_model::PIPE_NAME`; `ctl --installed`
//!    selects the latter and cannot be combined with `--pipe`.
//! 5. `verify-journal` takes either `--data-dir` (with an optional
//!    `--anchor-dir` where `anchor.json` lies; default the data directory)
//!    or `--installed` (both directories of the installed service, located
//!    when the command runs), never both. `--event-log` only with
//!    `--installed`: the product's checkpoint events in the Application log
//!    witness the installed journal and no other, so for a developer journal
//!    or a copy they could only mislead.
//! 6. At most [`MAX_ARGS`] arguments of at most [`MAX_ARG_CHARS`] characters
//!    are accepted.
//!
//! The parser is pure: it reads no environment and touches no file.

use std::fmt;
use std::path::PathBuf;

use crate::core::ScanEventsAction;

/// Pipe of the developer console service ([`r13_model::DEV_PIPE_NAME`]).
/// Distinct from the installed service's `\\.\pipe\radar13-v1`, so both can
/// never be confused.
pub const DEV_PIPE_NAME: &str = r13_model::DEV_PIPE_NAME;
/// Suffix of the control pipe (`<pipe>-control`; see [`super::pipe`] for
/// who may use it).
pub const CONTROL_SUFFIX: &str = "-control";
/// The hidden command the clipboard canary child runs.
pub const CANARY_CHILD_COMMAND: &str = "__canary-clipboard";
/// Default `ctl events --limit`.
pub const DEFAULT_EVENTS_LIMIT: u32 = 50;
/// Largest `ctl events --limit` (the protocol's own cap).
pub const MAX_EVENTS_LIMIT: u32 = r13_model::MAX_EVENTS_PER_REPLY;
/// Default `ctl activity --minutes`.
pub const DEFAULT_ACTIVITY_MINUTES: u32 = 60;
/// Largest `ctl activity --minutes` (1 440 one-minute buckets is the protocol's cap).
pub const MAX_ACTIVITY_MINUTES: u32 = r13_model::MAX_ACTIVITY_BUCKETS;
/// Default and largest `ctl rules --limit`: rules per page (the protocol's cap, 500).
pub const MAX_RULES_LIMIT: u32 = r13_model::MAX_RULES_PER_REPLY;
/// Largest `ctl watch --seconds`.
pub const MAX_WATCH_SECONDS: u64 = 3_600;
/// Smallest `--selftest-interval-s`. Self-tests never overlap whatever the
/// interval: each sensor runs one test at a time, and its next test starts
/// only after the previous one reported or reached its timeout. The floor only
/// keeps a test loop from occupying the sensors without a pause (a choice,
/// not a measurement).
pub const MIN_SELFTEST_INTERVAL_S: u64 = 10;
/// Largest `--selftest-interval-s`.
pub const MAX_SELFTEST_INTERVAL_S: u64 = 3_600;
/// Largest `--test-panic-after-s` (hidden, developer verification only).
pub const MAX_TEST_PANIC_AFTER_S: u64 = 3_600;
/// Most arguments accepted.
pub const MAX_ARGS: usize = 32;
/// Longest argument accepted, in characters.
pub const MAX_ARG_CHARS: usize = 1_024;

/// Options of `run --dev`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOptions {
    /// `--data-dir`; `None` selects `%LOCALAPPDATA%\Radar13Dev\data`.
    pub data_dir: Option<PathBuf>,
    /// `--pipe`.
    pub pipe: String,
    /// `--no-etw`: the three ETW sensors are not started.
    pub no_etw: bool,
    /// `--no-wfp`: the filtering platform is not used.
    pub no_wfp: bool,
    /// `--selftest-interval-s`; `None` keeps the core's 60 s.
    pub selftest_interval_s: Option<u64>,
    /// Hidden `--test-panic-after-s`: the coordinator panics on purpose after
    /// this many seconds, to verify that every ETW session is stopped on
    /// that path too.
    pub test_panic_after_s: Option<u64>,
}

/// What `ctl` asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtlAction {
    /// `GetStatus`.
    Status,
    /// `GetEvents` (newest first).
    Events {
        /// Records asked for.
        limit: u32,
    },
    /// `GetActivity` over the last minutes, one-minute buckets.
    Activity {
        /// Minutes back from now.
        minutes: u32,
    },
    /// `GetApps`.
    Apps,
    /// `GetRules`, page after page until the service says no `more`.
    Rules {
        /// Rules asked for per page.
        limit: u32,
    },
    /// `GetSessions`.
    Sessions,
    /// Prints every pushed message for a while.
    Watch {
        /// How long.
        seconds: u64,
    },
    /// Answers the open prompt about record `seq` with offer `offer` (0-based).
    Decide {
        /// The record of the prompt.
        seq: u64,
        /// Index into the prompt's offers.
        offer: usize,
    },
    /// Removes a rule.
    Revoke {
        /// The rule id.
        rule: u64,
    },
    /// Asks the service to stop (control pipe).
    Shutdown,
    /// `scan-events status|enable|disable` (control pipe): reads or changes
    /// bit `0x20` of the engine's net-event keywords.
    ScanEvents(ScanEventsAction),
    /// `wfp purge` (control pipe, installed service only): deletes every
    /// filtering-platform object of the installed set.
    WfpPurge,
}

/// Where `verify-journal` finds the journal and its anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalPlace {
    /// `--data-dir DIR [--anchor-dir DIR]`.
    Dir {
        /// The data directory (holds `journal\`).
        data_dir: PathBuf,
        /// Where `anchor.json` lies; `None`: in the data directory.
        anchor_dir: Option<PathBuf>,
    },
    /// `--installed`: the installed service's directories.
    Installed,
}

/// Options of `verify-journal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Where the journal is.
    pub place: JournalPlace,
    /// `--event-log`: also compare the journal with the checkpoint events of
    /// the Application log (source `RADAR-13`).
    pub event_log: bool,
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Print the usage text.
    Help,
    /// `run --dev`.
    Run(RunOptions),
    /// `run --service`.
    RunService,
    /// `verify-journal`.
    VerifyJournal(VerifyOptions),
    /// `ctl`.
    Ctl {
        /// The service pipe.
        pipe: String,
        /// What to do.
        action: CtlAction,
    },
    /// The clipboard canary child.
    CanaryChild,
}

/// A command line that was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

/// The usage text.
pub fn usage() -> String {
    format!(
        "radar13-service - RADAR-13 service\n\
         \n\
         USAGE\n\
         \x20 radar13-service run --dev [--data-dir DIR] [--pipe NAME] [--no-etw] [--no-wfp] [--selftest-interval-s N]\n\
         \x20 radar13-service run --service\n\
         \x20 radar13-service verify-journal --data-dir DIR [--anchor-dir DIR]\n\
         \x20 radar13-service verify-journal --installed [--event-log]\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] status | events [--limit N] | activity [--minutes N]\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] apps | sessions\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] rules [--limit N]   (N rules per page, 1..=500)\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] watch --seconds N\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] decide --seq N --offer K\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] revoke --rule ID\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] shutdown\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] scan-events status|enable|disable\n\
         \x20 radar13-service ctl [--pipe NAME | --installed] wfp purge\n\
         \n\
         run --dev is the developer console process; it needs an elevated administrator. Its default pipe is\n\
         {DEV_PIPE_NAME} and its default data directory %LOCALAPPDATA%\\Radar13Dev\\data.\n\
         run --service is the installed service ({INSTALLED_PIPE_NAME}, data under %ProgramData%\\RADAR-13);\n\
         only the service control manager starts it (radar13-setup installs it).\n\
         ctl prints every message it receives as one JSON line; --installed talks to the installed service.\n\
         shutdown, scan-events and wfp purge need an elevated administrator.\n\
         scan-events enable changes a setting of the whole computer (the filtering engine's port-scanning drop\n\
         events); the value found is saved in the data directory, and disable clears only what RADAR-13 set.\n\
         wfp purge deletes every network restriction of the installed service and suspends enforcement until\n\
         the service starts again; its rules stay in the policy.\n\
         verify-journal --installed --event-log also compares the installed journal with the checkpoint events the\n\
         installed service writes to the Application log (source RADAR-13); a journal with checkpoints but no\n\
         readable event that matches one fails, and so does an event logged more than 60 s from the time it states.\n"
    )
}

/// The installed service's pipe (`r13_model::PIPE_NAME`).
pub const INSTALLED_PIPE_NAME: &str = r13_model::PIPE_NAME;

/// Option values collected from the arguments after the command.
#[derive(Debug, Default)]
struct Options {
    pairs: Vec<(String, Option<String>)>,
    positional: Vec<String>,
}

impl Options {
    /// Splits `args` into `--name[=value]`/`--name value` pairs and
    /// positional words. `valued` lists the options that take a value.
    fn parse(args: &[String], valued: &[&str], flags: &[&str]) -> Result<Self, UsageError> {
        let mut out = Options::default();
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            index += 1;
            if let Some(stripped) = arg.strip_prefix("--") {
                let (name, inline) = match stripped.split_once('=') {
                    Some((name, value)) => (format!("--{name}"), Some(value.to_string())),
                    None => (arg.clone(), None),
                };
                if out.pairs.iter().any(|(known, _)| *known == name) {
                    return Err(UsageError(format!("{name} was given twice")));
                }
                if valued.contains(&name.as_str()) {
                    let value = match inline {
                        Some(value) => value,
                        None => {
                            let value =
                                args.get(index).ok_or_else(|| UsageError(format!("{name} needs a value")))?.clone();
                            index += 1;
                            value
                        }
                    };
                    out.pairs.push((name, Some(value)));
                } else if flags.contains(&name.as_str()) {
                    if inline.is_some() {
                        return Err(UsageError(format!("{name} is a flag and takes no value")));
                    }
                    out.pairs.push((name, None));
                } else {
                    return Err(UsageError(format!("unknown option {name}")));
                }
            } else {
                out.positional.push(arg.clone());
            }
        }
        Ok(out)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.pairs.iter().find(|(known, _)| known == name).and_then(|(_, value)| value.as_deref())
    }

    fn flag(&self, name: &str) -> bool {
        self.pairs.iter().any(|(known, _)| known == name)
    }

    fn number(&self, name: &str, min: u64, max: u64) -> Result<Option<u64>, UsageError> {
        let Some(text) = self.value(name) else { return Ok(None) };
        let value: u64 =
            text.parse().map_err(|_| UsageError(format!("{name} must be a whole number, not {text:?}")))?;
        if !(min..=max).contains(&value) {
            return Err(UsageError(format!("{name} must be within {min}..={max}")));
        }
        Ok(Some(value))
    }

    fn pipe(&self) -> Result<String, UsageError> {
        if self.flag("--installed") {
            if self.value("--pipe").is_some() {
                return Err(UsageError("--installed and --pipe cannot be combined".to_string()));
            }
            return Ok(INSTALLED_PIPE_NAME.to_string());
        }
        let pipe = self.value("--pipe").unwrap_or(DEV_PIPE_NAME).to_string();
        check_pipe_name(&pipe)?;
        Ok(pipe)
    }
}

/// Checks a pipe name with the same rule the pipe crate applies, and leaves
/// room for the control suffix.
pub fn check_pipe_name(pipe: &str) -> Result<(), UsageError> {
    r13_winsec::pipe::validate_pipe_name(pipe).map_err(|error| UsageError(format!("--pipe: {error}")))?;
    r13_winsec::pipe::validate_pipe_name(&control_pipe_name(pipe))
        .map_err(|_| UsageError("--pipe: the name is too long to add the control suffix".to_string()))
}

/// The control pipe of a service pipe.
pub fn control_pipe_name(pipe: &str) -> String {
    format!("{pipe}{CONTROL_SUFFIX}")
}

/// Parses the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Command, UsageError> {
    if args.len() > MAX_ARGS {
        return Err(UsageError(format!("more than {MAX_ARGS} arguments")));
    }
    if let Some(long) = args.iter().find(|arg| arg.chars().count() > MAX_ARG_CHARS) {
        let shown: String = long.chars().take(32).collect();
        return Err(UsageError(format!("argument {shown:?}... is longer than {MAX_ARG_CHARS} characters")));
    }
    let Some((command, rest)) = args.split_first() else { return Ok(Command::Help) };
    match command.as_str() {
        "help" | "--help" | "-h" => Ok(Command::Help),
        CANARY_CHILD_COMMAND if rest.is_empty() => Ok(Command::CanaryChild),
        "run" => parse_run(rest),
        "verify-journal" => parse_verify(rest),
        "ctl" => parse_ctl(rest),
        other => Err(UsageError(format!("unknown command {other:?}; see --help"))),
    }
}

fn reject_positional(options: &Options) -> Result<(), UsageError> {
    match options.positional.first() {
        Some(word) => Err(UsageError(format!("unexpected argument {word:?}"))),
        None => Ok(()),
    }
}

fn parse_verify(rest: &[String]) -> Result<Command, UsageError> {
    let options = Options::parse(rest, &["--data-dir", "--anchor-dir"], &["--installed", "--event-log"])?;
    reject_positional(&options)?;
    let event_log = options.flag("--event-log");
    let data_dir = options.value("--data-dir").map(PathBuf::from);
    let anchor_dir = options.value("--anchor-dir").map(PathBuf::from);
    let place = match (options.flag("--installed"), data_dir) {
        (true, None) if anchor_dir.is_none() => JournalPlace::Installed,
        (true, _) => {
            return Err(UsageError("--installed cannot be combined with --data-dir or --anchor-dir".to_string()));
        }
        (false, Some(data_dir)) => JournalPlace::Dir { data_dir, anchor_dir },
        (false, None) => return Err(UsageError("verify-journal needs --data-dir DIR or --installed".to_string())),
    };
    if event_log && place != JournalPlace::Installed {
        return Err(UsageError(
            "--event-log needs --installed: the Application log's checkpoint events witness the installed service's \
             journal only, and compared with any other journal they would contradict it or be missing"
                .to_string(),
        ));
    }
    Ok(Command::VerifyJournal(VerifyOptions { place, event_log }))
}

fn parse_run(rest: &[String]) -> Result<Command, UsageError> {
    let options = Options::parse(
        rest,
        &["--data-dir", "--pipe", "--selftest-interval-s", "--test-panic-after-s"],
        &["--dev", "--service", "--no-etw", "--no-wfp"],
    )?;
    reject_positional(&options)?;
    match (options.flag("--dev"), options.flag("--service")) {
        (true, false) => {}
        (false, true) => {
            if let Some((name, _)) = options.pairs.iter().find(|(name, _)| name != "--service") {
                return Err(UsageError(format!(
                    "{name} does not apply to run --service: the installed service's places and pipes are fixed"
                )));
            }
            return Ok(Command::RunService);
        }
        (true, true) => return Err(UsageError("run takes --dev or --service, not both".to_string())),
        (false, false) => {
            return Err(UsageError(
                "run needs --dev (developer console process) or --service (installed service, started by the \
                 service control manager)"
                    .to_string(),
            ));
        }
    }
    Ok(Command::Run(RunOptions {
        data_dir: options.value("--data-dir").map(PathBuf::from),
        pipe: options.pipe()?,
        no_etw: options.flag("--no-etw"),
        no_wfp: options.flag("--no-wfp"),
        selftest_interval_s: options.number(
            "--selftest-interval-s",
            MIN_SELFTEST_INTERVAL_S,
            MAX_SELFTEST_INTERVAL_S,
        )?,
        test_panic_after_s: options.number("--test-panic-after-s", 1, MAX_TEST_PANIC_AFTER_S)?,
    }))
}

/// Options every `ctl` action takes.
const CTL_PIPE_OPTIONS: [&str; 2] = ["--pipe", "--installed"];

fn parse_ctl(rest: &[String]) -> Result<Command, UsageError> {
    let options = Options::parse(
        rest,
        &["--pipe", "--limit", "--minutes", "--seconds", "--seq", "--offer", "--rule"],
        &["--installed"],
    )?;
    let pipe = options.pipe()?;
    let only_pipe_options =
        |action: &str| match options.pairs.iter().find(|(name, _)| !CTL_PIPE_OPTIONS.contains(&name.as_str())) {
            Some((name, _)) => Err(UsageError(format!("{name} does not apply to ctl {action}"))),
            None => Ok(()),
        };
    if options.positional.first().map(String::as_str) == Some("wfp") {
        only_pipe_options("wfp")?;
        return match options.positional.get(1..).unwrap_or_default() {
            [word] if word == "purge" => Ok(Command::Ctl { pipe, action: CtlAction::WfpPurge }),
            _ => Err(UsageError("ctl wfp needs exactly: purge".to_string())),
        };
    }
    if options.positional.first().map(String::as_str) == Some("scan-events") {
        only_pipe_options("scan-events")?;
        let action = match options.positional.get(1..).unwrap_or_default() {
            [word] if word == "status" => ScanEventsAction::Status,
            [word] if word == "enable" => ScanEventsAction::Enable,
            [word] if word == "disable" => ScanEventsAction::Disable,
            _ => return Err(UsageError("ctl scan-events needs exactly one of status, enable, disable".to_string())),
        };
        return Ok(Command::Ctl { pipe, action: CtlAction::ScanEvents(action) });
    }
    let [action] = options.positional.as_slice() else {
        return Err(UsageError("ctl needs exactly one action; see --help".to_string()));
    };
    let allowed: &[&str] = match action.as_str() {
        "events" | "rules" => &["--limit"],
        "activity" => &["--minutes"],
        "watch" => &["--seconds"],
        "decide" => &["--seq", "--offer"],
        "revoke" => &["--rule"],
        _ => &[],
    };
    if let Some((name, _)) = options
        .pairs
        .iter()
        .find(|(name, _)| !allowed.contains(&name.as_str()) && !CTL_PIPE_OPTIONS.contains(&name.as_str()))
    {
        return Err(UsageError(format!("{name} does not apply to ctl {action}")));
    }
    let required = |name: &str, min: u64, max: u64| -> Result<u64, UsageError> {
        options.number(name, min, max)?.ok_or_else(|| UsageError(format!("ctl {action} needs {name}")))
    };
    let action = match action.as_str() {
        "status" => CtlAction::Status,
        "events" => CtlAction::Events {
            limit: options
                .number("--limit", 1, u64::from(MAX_EVENTS_LIMIT))?
                .map_or(DEFAULT_EVENTS_LIMIT, |n| u32::try_from(n).unwrap_or(MAX_EVENTS_LIMIT)),
        },
        "activity" => CtlAction::Activity {
            minutes: options
                .number("--minutes", 1, u64::from(MAX_ACTIVITY_MINUTES))?
                .map_or(DEFAULT_ACTIVITY_MINUTES, |n| u32::try_from(n).unwrap_or(MAX_ACTIVITY_MINUTES)),
        },
        "apps" => CtlAction::Apps,
        "rules" => CtlAction::Rules {
            limit: options
                .number("--limit", 1, u64::from(MAX_RULES_LIMIT))?
                .map_or(MAX_RULES_LIMIT, |n| u32::try_from(n).unwrap_or(MAX_RULES_LIMIT)),
        },
        "sessions" => CtlAction::Sessions,
        "watch" => CtlAction::Watch { seconds: required("--seconds", 1, MAX_WATCH_SECONDS)? },
        "decide" => CtlAction::Decide {
            seq: required("--seq", 1, r13_model::wire::MAX_SAFE_JSON_INT)?,
            offer: usize::try_from(required("--offer", 0, 15)?).unwrap_or(usize::MAX),
        },
        "revoke" => CtlAction::Revoke { rule: required("--rule", 1, r13_model::wire::MAX_SAFE_JSON_INT)? },
        "shutdown" => CtlAction::Shutdown,
        other => return Err(UsageError(format!("unknown ctl action {other:?}"))),
    };
    Ok(Command::Ctl { pipe, action })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    fn run(text: &str) -> RunOptions {
        match parse(&args(text)) {
            Ok(Command::Run(options)) => options,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn run_needs_dev_and_has_defaults() {
        assert!(parse(&args("run")).is_err());
        let options = run("run --dev");
        assert_eq!(options.pipe, DEV_PIPE_NAME);
        assert_eq!(options.data_dir, None);
        assert!(!options.no_etw && !options.no_wfp);
        assert_eq!(options.selftest_interval_s, None);
        let options =
            run(r"run --dev --data-dir C:\x --pipe=\\.\pipe\r13-test-1 --no-etw --no-wfp --selftest-interval-s 30");
        assert_eq!(options.pipe, r"\\.\pipe\r13-test-1");
        assert_eq!(options.data_dir, Some(PathBuf::from(r"C:\x")));
        assert!(options.no_etw && options.no_wfp);
        assert_eq!(options.selftest_interval_s, Some(30));
    }

    #[test]
    fn run_service_takes_no_other_option_and_excludes_dev() {
        assert_eq!(parse(&args("run --service")), Ok(Command::RunService));
        assert!(parse(&args("run --service --dev")).is_err());
        assert!(parse(&args("run --dev --service")).is_err());
        assert!(parse(&args("run --service --no-etw")).is_err());
        assert!(parse(&args(r"run --service --data-dir C:\x")).is_err());
        assert!(parse(&args(r"run --service --pipe \\.\pipe\x")).is_err());
        assert!(parse(&args("run --service --service")).is_err());
        assert!(parse(&args("run --service stray")).is_err());
        let refused = parse(&args("run")).expect_err("needs a mode");
        assert!(refused.0.contains("--dev") && refused.0.contains("--service"), "{refused}");
    }

    #[test]
    fn verify_journal_places() {
        let verify = |text: &str| match parse(&args(text)) {
            Ok(Command::VerifyJournal(options)) => options,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            verify(r"verify-journal --data-dir C:\d"),
            VerifyOptions {
                place: JournalPlace::Dir { data_dir: PathBuf::from(r"C:\d"), anchor_dir: None },
                event_log: false
            }
        );
        assert_eq!(
            verify(r"verify-journal --data-dir C:\d --anchor-dir C:\a"),
            VerifyOptions {
                place: JournalPlace::Dir { data_dir: PathBuf::from(r"C:\d"), anchor_dir: Some(PathBuf::from(r"C:\a")) },
                event_log: false
            }
        );
        // The product's checkpoint events witness the installed journal only.
        let refused = parse(&args(r"verify-journal --data-dir C:\d --event-log")).expect_err("not the installed one");
        assert!(refused.0.contains("--event-log needs --installed"), "{refused}");
        assert!(parse(&args(r"verify-journal --data-dir C:\d --anchor-dir C:\a --event-log")).is_err());
        assert_eq!(
            verify("verify-journal --installed --event-log"),
            VerifyOptions { place: JournalPlace::Installed, event_log: true }
        );
        assert!(parse(&args("verify-journal")).is_err());
        assert!(parse(&args("verify-journal --event-log")).is_err());
        assert!(parse(&args(r"verify-journal --anchor-dir C:\a")).is_err(), "an anchor needs its journal");
        assert!(parse(&args(r"verify-journal --installed --data-dir C:\d")).is_err());
        assert!(parse(&args(r"verify-journal --installed --anchor-dir C:\a")).is_err());
        assert!(parse(&args("verify-journal --installed --event-log=yes")).is_err());
    }

    #[test]
    fn ctl_installed_and_wfp_purge() {
        assert_eq!(
            parse(&args("ctl --installed wfp purge")),
            Ok(Command::Ctl { pipe: INSTALLED_PIPE_NAME.to_string(), action: CtlAction::WfpPurge })
        );
        assert_eq!(
            parse(&args("ctl wfp purge")),
            Ok(Command::Ctl { pipe: DEV_PIPE_NAME.to_string(), action: CtlAction::WfpPurge })
        );
        assert_eq!(
            parse(&args("ctl --installed status")),
            Ok(Command::Ctl { pipe: INSTALLED_PIPE_NAME.to_string(), action: CtlAction::Status })
        );
        assert_eq!(
            parse(&args("ctl --installed events --limit 5")),
            Ok(Command::Ctl { pipe: INSTALLED_PIPE_NAME.to_string(), action: CtlAction::Events { limit: 5 } })
        );
        assert!(parse(&args(r"ctl --installed --pipe \\.\pipe\x status")).is_err());
        assert!(parse(&args("ctl wfp")).is_err());
        assert!(parse(&args("ctl wfp purge now")).is_err());
        assert!(parse(&args("ctl wfp flush")).is_err());
        assert!(parse(&args("ctl wfp purge --limit 3")).is_err());
        assert_eq!(control_pipe_name(INSTALLED_PIPE_NAME), r"\\.\pipe\radar13-v1-control");
        assert!(check_pipe_name(INSTALLED_PIPE_NAME).is_ok());
    }

    #[test]
    fn values_out_of_range_and_duplicates_are_refused() {
        assert!(parse(&args("run --dev --selftest-interval-s 9")).is_err());
        assert!(parse(&args("run --dev --selftest-interval-s 3601")).is_err());
        assert!(parse(&args("run --dev --dev")).is_err());
        assert!(parse(&args("run --dev --bogus")).is_err());
        assert!(parse(&args("run --dev --no-etw=1")).is_err());
        assert!(parse(&args("run --dev --pipe")).is_err());
        assert!(parse(&args(r"run --dev --pipe \\server\pipe\x")).is_err(), "remote names never");
        assert!(parse(&args("run --dev stray")).is_err());
    }

    #[test]
    fn ctl_actions() {
        let ctl = |text: &str| match parse(&args(text)) {
            Ok(Command::Ctl { action, .. }) => action,
            other => panic!("{other:?}"),
        };
        assert_eq!(ctl("ctl status"), CtlAction::Status);
        assert_eq!(ctl("ctl events"), CtlAction::Events { limit: DEFAULT_EVENTS_LIMIT });
        assert_eq!(ctl("ctl events --limit 500"), CtlAction::Events { limit: 500 });
        assert!(parse(&args("ctl events --limit 501")).is_err());
        assert_eq!(ctl("ctl rules"), CtlAction::Rules { limit: MAX_RULES_LIMIT });
        assert_eq!(ctl("ctl rules --limit 1"), CtlAction::Rules { limit: 1 });
        assert_eq!(ctl("ctl rules --limit 500"), CtlAction::Rules { limit: 500 });
        assert!(parse(&args("ctl rules --limit 0")).is_err());
        assert!(parse(&args("ctl rules --limit 501")).is_err());
        assert!(parse(&args("ctl apps --limit 5")).is_err(), "apps has no limit");
        assert_eq!(ctl("ctl watch --seconds 3"), CtlAction::Watch { seconds: 3 });
        assert!(parse(&args("ctl watch")).is_err());
        assert_eq!(ctl("ctl decide --seq 12 --offer 2"), CtlAction::Decide { seq: 12, offer: 2 });
        assert!(parse(&args("ctl decide --seq 12")).is_err());
        assert_eq!(ctl("ctl revoke --rule 4"), CtlAction::Revoke { rule: 4 });
        assert_eq!(ctl("ctl shutdown"), CtlAction::Shutdown);
        assert_eq!(ctl("ctl scan-events status"), CtlAction::ScanEvents(ScanEventsAction::Status));
        assert_eq!(ctl("ctl scan-events enable"), CtlAction::ScanEvents(ScanEventsAction::Enable));
        assert_eq!(
            ctl(r"ctl --pipe \\.\pipe\r13-test-2 scan-events disable"),
            CtlAction::ScanEvents(ScanEventsAction::Disable)
        );
        assert!(parse(&args("ctl scan-events")).is_err(), "needs an action");
        assert!(parse(&args("ctl scan-events toggle")).is_err());
        assert!(parse(&args("ctl scan-events enable disable")).is_err());
        assert!(parse(&args("ctl scan-events status --limit 3")).is_err());
        assert!(parse(&args("ctl status --limit 3")).is_err(), "option of another action");
        assert!(parse(&args("ctl status events")).is_err());
        assert!(parse(&args("ctl")).is_err());
    }

    #[test]
    fn argument_count_and_length_are_capped() {
        let many: Vec<String> = (0..=MAX_ARGS).map(|_| "x".to_string()).collect();
        assert!(parse(&many).is_err());
        let long =
            vec!["run".to_string(), "--dev".to_string(), "--data-dir".to_string(), "x".repeat(MAX_ARG_CHARS + 1)];
        assert!(parse(&long).is_err());
        let fits = vec!["run".to_string(), "--dev".to_string(), "--data-dir".to_string(), "x".repeat(MAX_ARG_CHARS)];
        assert!(parse(&fits).is_ok());
    }

    #[test]
    fn hidden_and_help_commands() {
        assert_eq!(parse(&[]), Ok(Command::Help));
        assert_eq!(parse(&args("--help")), Ok(Command::Help));
        assert_eq!(parse(&args(CANARY_CHILD_COMMAND)), Ok(Command::CanaryChild));
        assert!(parse(&args("__canary-clipboard extra")).is_err());
        assert_eq!(control_pipe_name(DEV_PIPE_NAME), r"\\.\pipe\radar13-dev-v1-control");
    }
}
