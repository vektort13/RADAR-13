//! The plan: the exact list of steps an `install` or `uninstall` carries
//! out, computed from the [`Facts`] before anything changes.
//!
//! `--dry-run` prints this list and stops; a real run executes the same
//! list, step by step, in this order ([`crate::exec`]). The list starts
//! with the checks that were made while planning; when one failed, the plan
//! ends there with a refusal and a real run changes nothing.
//!
//! # install
//!
//! | # | step | when | critical | undone by a rollback |
//! |---|---|---|---|---|
//! | 1 | check: elevated administrator | always | yes | – |
//! | 2 | check: package matches `payload.sha256`, version = installer | always | yes | – |
//! | 3 | check: no link where a folder goes; existing data folders, and everything below the data root, owned by SYSTEM or Administrators and no link; nothing at or below the program, staging or previous folder on the restart list (and the restart list readable) | always | yes | – |
//! | 4 | check: a service named `RADAR13` is absent or runs this layout's `radar13-service.exe` (and, when the package carries no `radar13-setup.exe`, the running installer could be read) | always | yes | – |
//! | 5 | data root, `data`, `anchor`, `logs`: create, or re-apply owner and protected DACL | always | yes | no: data folders are kept |
//! | 6 | ask the window hosts started from the program folder to exit | some run | no | no |
//! | 7 | stop the service (a stopped one too: the service manager may restart the old program at any time) | it exists | yes | start it again, if it ran (also after a failure of this step) |
//! | 8 | remove a leftover staging folder | it exists | yes | no |
//! | 9 | copy the package and the installer into the staging folder, then check every copy | always | yes | remove the staging folder (also after a failure of this step) |
//! | 10 | remove a leftover previous folder | it exists | yes | no |
//! | 11 | rename the program folder to `RADAR-13.previous` | it exists | yes | rename it back |
//! | 12 | rename the staging folder to the program folder | always | yes | rename it back to staging |
//! | 13 | create the service, or update it to the full configuration | always | yes | delete it / restore the previous configuration |
//! | 14 | replace the whole service-object DACL, protect it and verify by readback | always | yes | restore the previous DACL on upgrade, including after partial failure; fresh service is deleted |
//! | 15 | register the event source: `TypesSupported`, and `EventMessageFile` when the .NET Framework's message file exists (otherwise a note; [`crate::layout`], "The event source's message file") | always | yes | restore the previous values / delete the key |
//! | 16 | Elevated administrator logon task; migrate legacy Run values | always | yes | restore complete snapshot |
//! | 17 | Apps & Features entry | always | yes | restore / delete |
//! | 18 | start the service, check that the running program is the new `radar13-service.exe` (else stop and start it once more), wait for its pipe `\\.\pipe\radar13-v1` | always | yes | stop it (also after a failure of this step) |
//! | 19 | ask the service to enable or disable port-scanning drop events | `--scan-events` given | no | no |
//! | 20 | remove the previous version's folder (in-use files at restart) | upgrade | no | no |
//!
//! Step 5 comes before the copy (the order of the decision lists it after)
//! so that the setup log can be written from the first change on, also when
//! a later step fails. A failed **critical** step stops the run and undoes
//! the steps already done, newest first; a failed non-critical step is a
//! warning and the run goes on.
//!
//! # uninstall
//!
//! | # | step | when |
//! |---|---|---|
//! | 1 | check: elevated administrator | always |
//! | 2 | check: a service named `RADAR13` is absent or this layout's | always |
//! | 3 | ask the service to disable port-scanning drop events (it clears only what RADAR-13 set) | the service runs |
//! | 4 | stop the service | it runs |
//! | 5 | delete the service | it exists |
//! | 6 | purge the filtering-platform objects of the installed provider key | always |
//! | 7 | delete the event source key (with its `EventMessageFile`), the logon task and legacy Run values, the Apps & Features key | each when present; the Apps & Features key only when step 4 did not fail |
//! | 8 | remove the Start-menu link | it exists and the Start-menu folder lies below `%ProgramData%` and is owned by SYSTEM or Administrators (otherwise a note) |
//! | 9 | ask the window hosts to exit | some run |
//! | 10 | remove the program folder (and leftover staging/previous folders) | each when present; the program folder only when step 4 did not fail |
//! | 11 | remove the data root (`--remove-data`) or keep it | the data root exists; kept, with a note, when the service does not run and `data\system-settings.json` records that RADAR-13 set bit `0x20` |
//!
//! No uninstall step is critical: a failure is reported, the remaining
//! steps still run, and the summary says what is left and where. The one
//! dependency: when the stop (step 4) fails, the service may still run from
//! the program folder, so the program folder and the Apps & Features entry
//! are kept (reported as skipped) and the uninstall can be run again from
//! there once the service has stopped.
//!
//! Files in use (a window host of another session, the running installed
//! copy of `radar13-setup.exe`) are moved into a tombstone folder
//! `<folder>.removed-<n>` next to their folder and deleted from there at the
//! next restart ([`crate::ops::SystemOps::remove_tree`]): the program folder's own
//! name is free at once, and an install before the restart is not undone
//! by the restart.
//!
//! # What the plan does NOT do
//!
//! * It never starts a stopped service to ask it something: when the
//!   service does not run, port-scanning drop events are left as they are
//!   and the summary says so.
//! * It never touches a service named `RADAR13` that runs another program,
//!   nor a folder that is a link or was created by another account.
//! * It cannot ask a window host in another logon session to exit; such a
//!   host keeps running from the renamed folder until its user logs off,
//!   and its files are removed at the next restart.

use std::path::PathBuf;

use crate::facts::{Facts, Payload, PayloadFile, PayloadProblem, RegSnapshot};
use crate::layout::{self, Layout, SERVICE_NAME, SETUP_EXE};
use crate::ops::{FileDigest, PathKind, RegValue, ServiceAsk, ServiceConfig, ServiceRun, SidType, StartType};

/// The installed service's user pipe, waited for after the start.
pub const SERVICE_PIPE: &str = r13_model::PIPE_NAME;
/// Longest wait for the service to stop: 90 s. The service reports
/// `STOP_PENDING` for at most 60 s (`r13-service`, `STOP_PENDING_LIMIT`;
/// then the service control manager treats it as hung); 30 s more cover the
/// time before the stop is taken (a service still starting cannot take a
/// stop until it runs) and the process exit.
pub const STOP_TIMEOUT_MS: u32 = 90_000;
/// Longest wait for the service to run: 150 s. The service reports
/// `START_PENDING` for at most 120 s (`START_PENDING_LIMIT`), plus 30 s.
pub const START_TIMEOUT_MS: u32 = 150_000;
/// Longest wait for the service's pipe after it runs.
pub const PIPE_TIMEOUT_MS: u32 = 30_000;
/// Longest wait for an answer of the service (`ctl` has 5 s to connect and
/// 10 s to get the answer; this covers both and the process start).
pub const ASK_TIMEOUT_MS: u32 = 30_000;
/// Longest wait for window hosts to exit after they were asked.
pub const HOSTS_TIMEOUT_MS: u32 = 5_000;

/// What kind of run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    /// Nothing of RADAR-13 was installed.
    Install,
    /// The service or the program folder exists.
    Upgrade,
    /// `uninstall`.
    Uninstall,
}

impl PlanKind {
    /// The word used in output and in the log.
    pub fn word(self) -> &'static str {
        match self {
            PlanKind::Install => "install",
            PlanKind::Upgrade => "upgrade",
            PlanKind::Uninstall => "uninstall",
        }
    }
}

/// Options of `install`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallOptions {
    /// The package folder (absolute).
    pub source: PathBuf,
    /// `--scan-events on|off`; `None` leaves the setting alone.
    pub scan_events: Option<bool>,
}

/// Options of `uninstall`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UninstallOptions {
    /// `--remove-data`.
    pub remove_data: bool,
}

/// What step 9 copies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staging {
    /// `<package>\payload`.
    pub payload_dir: PathBuf,
    /// The staging folder.
    pub staging_dir: PathBuf,
    /// The files, as verified.
    pub files: Vec<PayloadFile>,
    /// Their total size.
    pub bytes: u64,
    /// The running installer and its digest as read when planning, copied
    /// as `radar13-setup.exe` (only while its content is still that) unless
    /// the package carries one itself.
    pub setup_exe: Option<(PathBuf, FileDigest)>,
}

/// A registry write and what it replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegWrite {
    /// What the key is for (output only).
    pub what: &'static str,
    /// Key below `HKLM`.
    pub key: String,
    /// Values written.
    pub values: Vec<(String, RegValue)>,
    /// Their previous state.
    pub previous: Vec<(String, Option<RegValue>)>,
    /// Whether the key existed before.
    pub key_existed: bool,
}

/// One action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// A check made while planning.
    Check {
        /// What was checked.
        what: &'static str,
        /// Whether it passed.
        passed: bool,
        /// The finding.
        detail: String,
    },
    /// Create a folder with a descriptor, or re-apply it.
    SecureDir {
        /// The folder.
        path: PathBuf,
        /// Its descriptor.
        sddl: &'static str,
        /// Whether it existed when planned.
        existed: bool,
    },
    /// Ask window hosts to exit.
    CloseWindowHosts {
        /// The program folder they were started from.
        install_dir: PathBuf,
        /// How many ran when planned.
        running: u32,
    },
    /// Stop the service (a stopped one: nothing to do).
    StopService {
        /// Whether it ran when planned: only then does a rollback start it
        /// again.
        was_running: bool,
    },
    /// Start the service.
    StartService {
        /// The pipe to wait for afterwards.
        wait_pipe: Option<&'static str>,
        /// The program the running service must be: when another one runs
        /// (an old program started again by the service manager's failure
        /// actions, which the start then finds running), the service is
        /// stopped and started once more; a second mismatch fails the step.
        expect_image: Option<PathBuf>,
    },
    /// Remove a folder tree.
    RemoveTree {
        /// The folder.
        path: PathBuf,
        /// What it is (output only).
        what: &'static str,
    },
    /// Copy the package into the staging folder and check the copies.
    StageFiles(Box<Staging>),
    /// Rename a folder.
    Rename {
        /// From.
        from: PathBuf,
        /// To.
        to: PathBuf,
        /// Why (output only).
        what: &'static str,
    },
    /// Create the service.
    CreateService(Box<ServiceConfig>),
    /// Change the service to a configuration.
    UpdateService {
        /// The new configuration.
        config: Box<ServiceConfig>,
        /// The one it replaces.
        previous: Box<ServiceConfig>,
    },
    /// Replace the whole service DACL, including protection, and verify it.
    SetServiceSecurity {
        /// Desired DACL.
        sddl: String,
        /// Existing service's DACL; a fresh service is deleted by rollback.
        previous: Option<String>,
    },
    /// Delete the service.
    DeleteService,
    /// Write registry values.
    WriteRegistry(Box<RegWrite>),
    /// Put registry values back to what they were (rollback).
    RestoreRegistry(Box<RegWrite>),
    /// Elevated logon task and legacy Run values, with a complete rollback snapshot.
    SetStartup {
        /// Desired startup state.
        state: Box<crate::startup::State>,
        /// State before this action.
        previous: Box<crate::startup::State>,
    },
    /// Delete a registry value (`name`) or key (`name` = `None`).
    RemoveRegistry {
        /// What it is (output only).
        what: &'static str,
        /// Key below `HKLM`.
        key: String,
        /// The value, or the whole key.
        name: Option<String>,
    },
    /// Ask the running service.
    AskService {
        /// The question.
        ask: ServiceAsk,
        /// The installed service executable whose `ctl` asks.
        service_exe: PathBuf,
    },
    /// Delete the installed provider's filtering-platform objects.
    PurgeWfp,
    /// Remove one file.
    RemoveFile {
        /// The file.
        path: PathBuf,
        /// What it is (output only).
        what: &'static str,
    },
    /// Remove the data root (`--remove-data`).
    RemoveData {
        /// The data root.
        path: PathBuf,
    },
    /// Keep the data root (reported).
    KeepData {
        /// The data root.
        path: PathBuf,
    },
}

/// One step of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// What to do.
    pub action: Action,
    /// Whether a failure stops the run and rolls it back.
    pub critical: bool,
    /// Carried out only when no earlier `StopService` step of the run failed
    /// (uninstall: the program folder and the Apps & Features entry stay
    /// while the service may still run, so it can be stopped and uninstalled
    /// again); otherwise reported as skipped, a warning.
    pub after_stop: bool,
}

/// A plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Install, upgrade or uninstall.
    pub kind: PlanKind,
    /// The steps in order.
    pub steps: Vec<Step>,
    /// Set when a check failed: why nothing will be changed.
    pub refusal: Option<String>,
    /// What the plan deliberately leaves alone.
    pub notes: Vec<String>,
}

/// Seconds as text: `5 s`, `1 day`.
fn seconds_text(seconds: u64) -> String {
    match seconds {
        86_400 => "1 day".to_string(),
        s if s % 86_400 == 0 => format!("{} days", s / 86_400),
        s => format!("{s} s"),
    }
}

/// One line describing a service configuration.
pub fn describe_config(config: &ServiceConfig) -> String {
    let start = match (config.start, config.delayed_auto_start) {
        (StartType::Auto, true) => "automatic start (delayed)",
        (StartType::Auto, false) => "automatic start",
        (StartType::Demand, _) => "manual start",
        (StartType::Disabled, _) => "disabled",
        (StartType::Boot | StartType::System, _) => "driver start",
    };
    let sid = match config.sid_type {
        SidType::None => "none",
        SidType::Unrestricted => "unrestricted",
        SidType::Restricted => "restricted",
    };
    let delays: Vec<String> =
        config.failure.restart_delays_ms.iter().map(|ms| seconds_text(u64::from(*ms) / 1000)).collect();
    format!(
        "command line {}, {}, account {}, {start}, SID type {sid}, on failure restart after {}, count reset after {}{}, \
         display name {:?}",
        config.binary_path,
        if config.own_process { "own process" } else { "shared process" },
        config.account,
        if delays.is_empty() { "never".to_string() } else { delays.join(" / ") },
        seconds_text(u64::from(config.failure.reset_s)),
        if config.failure.on_non_crash_failure { " (also when it stops with an error)" } else { "" },
        config.display_name,
    )
}

fn describe_values(values: &[(String, RegValue)]) -> String {
    values.iter().map(|(name, value)| format!("{name} = {value}")).collect::<Vec<_>>().join("; ")
}

impl Action {
    /// One line of text: what the step does, with every path and value.
    pub fn describe(&self) -> String {
        match self {
            Action::Check { what, detail, .. } => format!("check {what}: {detail}"),
            Action::SecureDir { path, sddl, existed: false } => {
                format!("create {} with owner Administrators and the protected DACL {sddl}", path.display())
            }
            Action::SecureDir { path, sddl, existed: true } => {
                format!("re-apply owner Administrators and the protected DACL {sddl} to {}", path.display())
            }
            Action::CloseWindowHosts { install_dir, running } => format!(
                "ask the window hosts started from {} to exit ({running} running; only those of this session can be asked)",
                install_dir.display()
            ),
            Action::StopService { was_running: true } => {
                format!("stop the service {SERVICE_NAME} and wait up to {} s", STOP_TIMEOUT_MS / 1000)
            }
            Action::StopService { was_running: false } => format!(
                "make sure the service {SERVICE_NAME} is stopped (it was; the service manager may have restarted \
                 it) and wait up to {} s",
                STOP_TIMEOUT_MS / 1000
            ),
            Action::StartService { wait_pipe, expect_image } => format!(
                "start the service {SERVICE_NAME} and wait up to {} s for it to run{}{}",
                START_TIMEOUT_MS / 1000,
                match wait_pipe {
                    Some(pipe) => format!(" and {} s for its pipe {pipe}", PIPE_TIMEOUT_MS / 1000),
                    None => String::new(),
                },
                match expect_image {
                    Some(image) => format!("; the running program must be {}", image.display()),
                    None => String::new(),
                }
            ),
            Action::RemoveTree { path, what } => format!("remove {what} {}", path.display()),
            Action::StageFiles(staging) => format!(
                "copy {} files ({}) from {}{} into {}, then check every copy against payload.sha256",
                staging.files.len(),
                crate::text::size_text(staging.bytes),
                staging.payload_dir.display(),
                if staging.setup_exe.is_some() { format!(" and the installer as {SETUP_EXE}") } else { String::new() },
                staging.staging_dir.display()
            ),
            Action::Rename { from, to, what } => format!("rename {} to {} ({what})", from.display(), to.display()),
            Action::CreateService(config) => format!("create the service {SERVICE_NAME}: {}", describe_config(config)),
            Action::UpdateService { config, .. } => {
                format!("update the service {SERVICE_NAME} to: {}", describe_config(config))
            }
            Action::SetServiceSecurity { .. } => {
                format!("replace and verify the service {SERVICE_NAME} security descriptor")
            }
            Action::DeleteService => format!("delete the service {SERVICE_NAME}"),
            Action::SetStartup { state, .. } => match &state.task {
                Some(task) => format!(
                    "register elevated administrator logon task {} ({}); remove legacy RADAR-13 Run values",
                    crate::startup::TASK_NAME,
                    if task.enabled { "enabled" } else { "disabled" }
                ),
                None => "remove the RADAR-13 logon task and legacy Run values".to_string(),
            },
            Action::WriteRegistry(write) => {
                format!("write {} HKLM\\{}: {}", write.what, write.key, describe_values(&write.values))
            }
            Action::RestoreRegistry(write) => format!(
                "restore {} HKLM\\{} to its previous state{}",
                write.what,
                write.key,
                if write.key_existed { "" } else { " (delete the key)" }
            ),
            Action::RemoveRegistry { what, key, name: Some(name) } => {
                format!("delete {what}: the value {name} of HKLM\\{key}")
            }
            Action::RemoveRegistry { what, key, name: None } => format!("delete {what}: HKLM\\{key}"),
            Action::AskService { ask, service_exe } => format!(
                "ask the service to {} port-scanning drop events ({} ctl --pipe {SERVICE_PIPE} {})",
                match ask {
                    ServiceAsk::ScanEventsEnable => "enable",
                    ServiceAsk::ScanEventsDisable => "disable (it clears only what RADAR-13 set)",
                },
                service_exe.display(),
                ask.ctl_words().join(" ")
            ),
            Action::PurgeWfp => "delete every filtering-platform filter, the sublayer and the provider of the \
                                 installed service's provider key (RADAR-13's own objects only)"
                .to_string(),
            Action::RemoveFile { path, what } => format!("remove {what} {}", path.display()),
            Action::RemoveData { path } => {
                format!("remove {} with the journal, its anchors and the logs (--remove-data)", path.display())
            }
            Action::KeepData { path } => {
                format!("keep {}: the journal is evidence (uninstall --remove-data deletes it)", path.display())
            }
        }
    }

    /// The action that undoes this one in a rollback, if there is one.
    pub fn undo(&self) -> Option<Action> {
        match self {
            Action::StopService { was_running: true } => {
                Some(Action::StartService { wait_pipe: None, expect_image: None })
            }
            Action::StageFiles(staging) => {
                Some(Action::RemoveTree { path: staging.staging_dir.clone(), what: "the staging folder" })
            }
            Action::Rename { from, to, .. } => {
                Some(Action::Rename { from: to.clone(), to: from.clone(), what: "rollback: put back" })
            }
            Action::CreateService(_) => Some(Action::DeleteService),
            Action::UpdateService { config, previous } => {
                Some(Action::UpdateService { config: previous.clone(), previous: config.clone() })
            }
            Action::SetServiceSecurity { sddl, previous: Some(previous) } => {
                Some(Action::SetServiceSecurity { sddl: previous.clone(), previous: Some(sddl.clone()) })
            }
            Action::WriteRegistry(write) => Some(Action::RestoreRegistry(write.clone())),
            Action::SetStartup { state, previous } => {
                Some(Action::SetStartup { state: previous.clone(), previous: state.clone() })
            }
            Action::StartService { .. } => Some(Action::StopService { was_running: true }),
            _ => None,
        }
    }

    /// Whether the undo also runs when this step itself failed (it may have
    /// done part of its work: a stop that timed out may have left the
    /// service stopping, a start may have left it running).
    pub fn undo_when_failed(&self) -> bool {
        matches!(
            self,
            Action::StageFiles(_)
                | Action::SetStartup { .. }
                | Action::WriteRegistry(_)
                | Action::UpdateService { .. }
                | Action::SetServiceSecurity { .. }
                | Action::StartService { .. }
                | Action::StopService { .. }
        )
    }
}

fn check(what: &'static str, passed: bool, detail: String) -> Step {
    Step { action: Action::Check { what, passed, detail }, critical: true, after_stop: false }
}

fn critical(action: Action) -> Step {
    Step { action, critical: true, after_stop: false }
}

fn optional(action: Action) -> Step {
    Step { action, critical: false, after_stop: false }
}

/// An optional step carried out only when the service was stopped
/// ([`Step::after_stop`]).
fn after_stop(action: Action) -> Step {
    Step { action, critical: false, after_stop: true }
}

/// The folder problems of an install: links, files where folders go, data
/// folders of another owner.
fn folder_problems(facts: &Facts) -> Vec<String> {
    let mut problems = Vec::new();
    let layout = &facts.layout;
    for (path, dir) in [
        (&layout.install_dir, facts.install_dir),
        (&layout.staging_dir, facts.staging_dir),
        (&layout.previous_dir, facts.previous_dir),
    ] {
        match dir.kind {
            PathKind::Link => problems.push(format!("{} is a link", path.display())),
            PathKind::File => problems.push(format!("{} is a file", path.display())),
            PathKind::Dir | PathKind::Missing => {}
        }
    }
    for ((path, _), dir) in layout.secured_dirs().iter().zip(facts.data_dirs.iter()) {
        match (dir.kind, dir.owner) {
            (PathKind::Missing, _) => {}
            (PathKind::Link, _) => problems.push(format!("{} is a link", path.display())),
            (PathKind::File, _) => problems.push(format!("{} is a file", path.display())),
            (PathKind::Dir, Some(owner)) if owner.is_trusted() => {}
            (PathKind::Dir, _) => problems.push(format!(
                "{} exists and is not owned by SYSTEM or Administrators (another account created it); inspect and \
                 remove it, then run the installer again",
                path.display()
            )),
        }
    }
    match &facts.data_untrusted {
        Ok(found) if found.is_empty() => {}
        Ok(found) => problems.push(format!(
            "{} holds {} entr{} that are links or belong to another account, e.g. {}; their owner could change \
             them after the installer secured the folders: inspect and remove them, then run the installer again",
            layout.data_root.display(),
            found.len(),
            if found.len() == 1 { "y" } else { "ies" },
            found
                .iter()
                .take(crate::facts::MAX_NAMED_PROBLEMS)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
        Err(error) => problems.push(format!("{} could not be checked: {error}", layout.data_root.display())),
    }
    if !facts.pending_in_program.is_empty() {
        problems.push(format!(
            "Windows will delete or replace {} at the next restart (left by an earlier removal of files in use); \
             restart the computer, then run the installer again",
            facts.pending_in_program.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
        ));
    } else if facts.pending_incomplete {
        problems.push(
            "the list of files Windows deletes or renames at the next restart is too long to read, so it cannot be \
             told whether it touches the program folder; restart the computer, then run the installer again"
                .to_string(),
        );
    }
    problems
}

fn service_check(facts: &Facts) -> Step {
    match &facts.service {
        None => check("the service name", true, format!("no service named {SERVICE_NAME} exists")),
        Some(service) if facts.layout.is_own_service(&service.config) => check(
            "the service name",
            true,
            format!("the service {SERVICE_NAME} exists and runs {}", facts.layout.service_exe().display()),
        ),
        Some(service) => check(
            "the service name",
            false,
            format!(
                "a service named {SERVICE_NAME} exists and runs {}, not {}; it is not touched",
                service.config.binary_path,
                facts.layout.service_exe().display()
            ),
        ),
    }
}

fn elevation_check(facts: &Facts) -> Step {
    check(
        "elevated administrator",
        facts.elevated,
        if facts.elevated { "yes".to_string() } else { "no: run it as administrator".to_string() },
    )
}

fn registry_write(what: &'static str, snapshot: &RegSnapshot, values: Vec<(String, RegValue)>) -> Step {
    let previous = values
        .iter()
        .map(|(name, _)| {
            let before = snapshot.values.iter().find(|(known, _)| known == name).and_then(|(_, value)| value.clone());
            (name.clone(), before)
        })
        .collect();
    critical(Action::WriteRegistry(Box::new(RegWrite {
        what,
        key: snapshot.key.clone(),
        values,
        previous,
        key_existed: snapshot.key_exists,
    })))
}

fn refuse(kind: PlanKind, steps: Vec<Step>) -> Plan {
    let refusal = steps.iter().find_map(|step| match &step.action {
        Action::Check { passed: false, what, detail } => Some(format!("{what}: {detail}")),
        _ => None,
    });
    Plan { kind, steps, refusal, notes: Vec::new() }
}

fn failed(steps: &[Step]) -> bool {
    steps.iter().any(|step| matches!(step.action, Action::Check { passed: false, .. }))
}

fn check_startup(facts: &Facts, steps: &mut Vec<Step>) {
    if facts.startup.task.as_ref().is_some_and(|task| !task.is_ours()) {
        steps.push(check(
            "the logon task",
            false,
            format!("{} belongs to another application", crate::startup::TASK_NAME),
        ));
    }
}

/// The plan of `install` (see the module documentation).
pub fn plan_install(facts: &Facts, payload: &Result<Payload, PayloadProblem>, options: &InstallOptions) -> Plan {
    let layout: &Layout = &facts.layout;
    let upgrade = facts.service.is_some() || facts.install_dir.exists();
    let kind = if upgrade { PlanKind::Upgrade } else { PlanKind::Install };
    let mut steps = vec![elevation_check(facts)];
    check_startup(facts, &mut steps);
    steps.push(match payload {
        Ok(payload) => check(
            "the package",
            true,
            format!(
                "{} files, {}, version {}: every file matches payload.sha256 and no file is unlisted",
                payload.files.len(),
                crate::text::size_text(payload.bytes),
                payload.version
            ),
        ),
        Err(problem) => check("the package", false, problem.to_string()),
    });
    let problems = folder_problems(facts);
    steps.push(check(
        "the folders",
        problems.is_empty(),
        if problems.is_empty() {
            "no link where a folder goes; existing data folders and everything below them belong to SYSTEM or \
             Administrators; nothing of the program folders is due for deletion at the next restart"
                .to_string()
        } else {
            problems.join("; ")
        },
    ));
    steps.push(service_check(facts));
    let Ok(payload) = payload else { return refuse(kind, steps) };
    let carries_setup = payload.files.iter().any(|file| file.relative.eq_ignore_ascii_case(SETUP_EXE));
    let setup_exe = match (&facts.own_exe_digest, carries_setup) {
        (_, true) => None,
        (Some(digest), false) => Some((facts.own_exe.clone(), *digest)),
        (None, false) => {
            steps.push(check(
                "the installer",
                false,
                format!("{} could not be read, so it cannot be copied as {SETUP_EXE}", facts.own_exe.display()),
            ));
            None
        }
    };
    if failed(&steps) {
        return refuse(kind, steps);
    }
    for ((path, sddl), dir) in layout.secured_dirs().into_iter().zip(facts.data_dirs.iter()) {
        steps.push(critical(Action::SecureDir { path, sddl, existed: dir.exists() }));
    }
    if facts.window_hosts > 0 {
        steps.push(optional(Action::CloseWindowHosts {
            install_dir: layout.install_dir.clone(),
            running: facts.window_hosts,
        }));
    }
    if let Some(service) = &facts.service {
        // Also a stopped service: the service manager's failure actions may
        // start the old program again at any moment.
        steps.push(critical(Action::StopService { was_running: service.run != ServiceRun::Stopped }));
    }
    if facts.staging_dir.exists() {
        steps.push(critical(Action::RemoveTree {
            path: layout.staging_dir.clone(),
            what: "the staging folder left by an earlier run",
        }));
    }
    let setup_size = setup_exe.as_ref().map_or(0, |(_, digest)| digest.size);
    steps.push(critical(Action::StageFiles(Box::new(Staging {
        payload_dir: payload.payload_dir.clone(),
        staging_dir: layout.staging_dir.clone(),
        files: payload.files.clone(),
        bytes: payload.bytes,
        setup_exe,
    }))));
    if facts.previous_dir.exists() {
        steps.push(critical(Action::RemoveTree {
            path: layout.previous_dir.clone(),
            what: "the previous version's folder left by an earlier upgrade",
        }));
    }
    if facts.install_dir.exists() {
        steps.push(critical(Action::Rename {
            from: layout.install_dir.clone(),
            to: layout.previous_dir.clone(),
            what: "the previous version, kept until the new one runs",
        }));
    }
    steps.push(critical(Action::Rename {
        from: layout.staging_dir.clone(),
        to: layout.install_dir.clone(),
        what: "the new version into place",
    }));
    let config = Box::new(layout.service_config());
    steps.push(critical(match &facts.service {
        Some(service) => Action::UpdateService { config, previous: Box::new(service.config.clone()) },
        None => Action::CreateService(config),
    }));
    steps.push(critical(Action::SetServiceSecurity {
        sddl: layout::SERVICE_SDDL.to_string(),
        previous: facts.service.as_ref().map(|service| service.security_sddl.clone()),
    }));
    steps.push(registry_write(
        "the event source",
        &facts.event_source,
        Layout::event_source_values(facts.event_message_file),
    ));
    steps.push(critical(Action::SetStartup {
        state: Box::new(crate::startup::installed(layout, facts.startup.task.as_ref().is_none_or(|task| task.enabled))),
        previous: Box::new(facts.startup.clone()),
    }));
    let size = payload.bytes.saturating_add(setup_size);
    steps.push(registry_write(
        "the Apps & Features entry",
        &facts.uninstall,
        layout.uninstall_values(layout::kib(size)),
    ));
    steps.push(critical(Action::StartService {
        wait_pipe: Some(SERVICE_PIPE),
        expect_image: Some(layout.service_exe()),
    }));
    let mut notes = Vec::new();
    match options.scan_events {
        Some(on) => steps.push(optional(Action::AskService {
            ask: if on { ServiceAsk::ScanEventsEnable } else { ServiceAsk::ScanEventsDisable },
            service_exe: layout.service_exe(),
        })),
        None => notes.push(
            "port-scanning drop events are not changed (no --scan-events): a setting of the whole computer is \
             changed only on request"
                .to_string(),
        ),
    }
    if facts.install_dir.exists() {
        steps.push(optional(Action::RemoveTree {
            path: layout.previous_dir.clone(),
            what: "the previous version's folder (files in use are removed at the next restart)",
        }));
    }
    if facts.window_hosts > 0 {
        notes.push(
            "a window host in another logon session keeps running the previous version until its user logs off"
                .to_string(),
        );
    }
    if !facts.event_message_file {
        notes.push(format!(
            "the event source gets no message file ({} is missing): Event Viewer shows RADAR-13's events after its \
             \"description cannot be found\" text",
            layout.event_message_file.display()
        ));
    }
    Plan { kind, steps, refusal: None, notes }
}

/// The plan of `uninstall` (see the module documentation).
pub fn plan_uninstall(facts: &Facts, options: &UninstallOptions) -> Plan {
    let layout = &facts.layout;
    let kind = PlanKind::Uninstall;
    let mut steps = vec![elevation_check(facts), service_check(facts)];
    check_startup(facts, &mut steps);
    if failed(&steps) {
        return refuse(kind, steps);
    }
    let mut notes = Vec::new();
    let service_runs = facts.service.as_ref().is_some_and(|service| service.run != ServiceRun::Stopped);
    match &facts.service {
        Some(_) if service_runs => {
            steps.push(optional(Action::AskService {
                ask: ServiceAsk::ScanEventsDisable,
                service_exe: layout.service_exe(),
            }));
            steps.push(optional(Action::StopService { was_running: true }));
        }
        Some(_) => notes.push(
            "the service is not running, so it was not asked to clear port-scanning drop events: bit 0x20 of the \
             filtering engine's net-event keywords stays as it is"
                .to_string(),
        ),
        None => {}
    }
    if facts.service.is_some() {
        steps.push(optional(Action::DeleteService));
    }
    steps.push(optional(Action::PurgeWfp));
    if facts.event_source.key_exists {
        steps.push(optional(Action::RemoveRegistry {
            what: "the event source",
            key: facts.event_source.key.clone(),
            name: None,
        }));
    }
    if facts.startup != crate::startup::State::default() {
        steps.push(optional(Action::SetStartup { state: Box::default(), previous: Box::new(facts.startup.clone()) }));
    }
    if facts.uninstall.key_exists {
        steps.push(after_stop(Action::RemoveRegistry {
            what: "the Apps & Features entry",
            key: facts.uninstall.key.clone(),
            name: None,
        }));
    }
    if facts.start_menu_link.exists() {
        if facts.start_menu_trusted {
            steps.push(optional(Action::RemoveFile {
                path: layout.start_menu_link.clone(),
                what: "the Start-menu link",
            }));
        } else {
            notes.push(format!(
                "{} is not removed: the Start-menu folder resolved to a place outside the data folder of all users \
                 or not owned by SYSTEM or Administrators",
                layout.start_menu_link.display()
            ));
        }
    }
    if facts.window_hosts > 0 {
        steps.push(optional(Action::CloseWindowHosts {
            install_dir: layout.install_dir.clone(),
            running: facts.window_hosts,
        }));
    }
    for (path, dir, what, needs_stop) in [
        (&layout.install_dir, facts.install_dir, "the program folder", true),
        (&layout.staging_dir, facts.staging_dir, "the staging folder left by an earlier run", false),
        (&layout.previous_dir, facts.previous_dir, "the previous version's folder", false),
    ] {
        if dir.exists() {
            let action = Action::RemoveTree { path: path.clone(), what };
            steps.push(if needs_stop { after_stop(action) } else { optional(action) });
        }
    }
    if facts.data_root().exists() {
        let path = layout.data_root.clone();
        let keep_provenance = options.remove_data && !service_runs && facts.saved_scan_original.is_some();
        if keep_provenance {
            notes.push(format!(
                "{} is kept although --remove-data was given: {} records that RADAR-13 set bit 0x20 of the filtering \
                 engine's net-event keywords (original value {}), and the service is not running to restore it. \
                 Deleting the record would leave nobody able to tell the bit was RADAR-13's. To remove the data \
                 too: install RADAR-13 again and run uninstall --remove-data while its service runs; the service \
                 then restores the original first",
                path.display(),
                layout.data_dir.join(layout::SYSTEM_SETTINGS_FILE).display(),
                facts.saved_scan_original.as_deref().unwrap_or("unreadable"),
            ));
        }
        steps.push(optional(if options.remove_data && !keep_provenance {
            Action::RemoveData { path }
        } else {
            Action::KeepData { path }
        }));
    }
    Plan { kind, steps, refusal: None, notes }
}
