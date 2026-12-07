//! Carrying out a [`Plan`]: steps in order, the setup log, the rollback.
//!
//! # Steps
//!
//! 1. A plan with a refusal changes nothing: the refusal is reported and
//!    nothing is written, not even the log.
//! 2. Each step is announced (`begin i/N`), carried out through
//!    [`SystemOps`], and its result reported (`done i/N`, `warning i/N` for
//!    a non-critical failure, `FAILED i/N` for a critical one). Every line
//!    goes to the caller (the console) and to the setup log.
//! 3. A failed **critical** step stops the run. The rollback then undoes,
//!    newest first, every completed step that has an undo
//!    ([`Action::undo`]), starting with the failed step itself when it may
//!    have done part of its work ([`Action::undo_when_failed`]). Each undo
//!    is reported like a step (`rollback k: ...`). A failed undo does not
//!    stop the rollback; the run then ends as
//!    [`RunStatus::RollbackIncomplete`] and the summary names what to fix by
//!    hand.
//! 4. A failed non-critical step is a warning; the run goes on and ends as
//!    [`RunStatus::DoneWithWarnings`].
//! 5. A step marked [`Step::after_stop`](crate::plan::Step::after_stop) is
//!    skipped (a warning, `skipped: the service did not stop ...`) once a
//!    `StopService` step of this run has failed.
//! 6. `StartService` with an expected program (the last start of an
//!    install): a service that is not stopped at that point was started
//!    again after this run stopped it (by its failure actions or by someone
//!    else), so it runs the old program and is stopped first. The image path
//!    alone cannot tell: Windows keeps the path a process was started from,
//!    so an old program started before its folder was renamed reads like the
//!    new one. After the start the image of the service's process is read;
//!    another program is stopped and the service started once more; a
//!    second mismatch fails the step.
//!
//! # The setup log
//!
//! `%ProgramData%\RADAR-13\setup.log`, UTF-8, one line per event:
//! `<UTC time> <install|upgrade|uninstall> <event>`. Lines are kept in
//! memory until the data root exists (it may be created by step 5 of an
//! install) and appended after every step from then on. The file is renamed
//! to `setup.log.1` when it reaches 1 MiB. After `uninstall
//! --remove-data` removed the data root, the last lines go to the console
//! only. The log holds what the console shows: paths, service and registry
//! names, values the installer writes, error codes. It holds no user name
//! other than what a Windows path itself contains.
//!
//! # Special results
//!
//! * Removing a leftover folder before the copy (a critical step) fails
//!   when anything had to stay at its own path until the restart
//!   ([`Removed::left_in_place`](crate::ops::Removed::left_in_place)): the
//!   folder is still there, and the rename that follows would fail. Files
//!   moved aside into a tombstone folder do not count: the folder is gone.
//! * `AskService` with `disable`: the service's refusals
//!   `no_saved_original` and `not_set_by_radar13` mean there is nothing
//!   RADAR-13 set, so the step is done ("nothing to clear").
//! * Files in use that were scheduled for deletion at restart are collected
//!   in [`Outcome::at_reboot`] and listed by the summary: by their tombstone
//!   path when they were moved aside, by their own path otherwise.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::facts::{self, PayloadFile};
use crate::layout::{SERVICE_NAME, SETUP_EXE, SETUP_LOG_CAP};
use crate::ops::{FileDigest, OpsError, ServiceAsk, SystemOps};
use crate::plan::{
    ASK_TIMEOUT_MS, Action, HOSTS_TIMEOUT_MS, PIPE_TIMEOUT_MS, Plan, PlanKind, START_TIMEOUT_MS, STOP_TIMEOUT_MS,
    Staging,
};

/// Reasons of a `scan-events disable` refusal that mean "nothing to clear".
pub const NOTHING_TO_CLEAR: [&str; 2] = ["no_saved_original", "not_set_by_radar13"];

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    /// Every step done.
    Done,
    /// Done; some non-critical steps failed.
    DoneWithWarnings,
    /// A check failed; nothing was changed.
    Refused,
    /// A critical step failed; everything undoable was undone.
    RolledBack,
    /// A critical step failed and some undo failed too.
    RollbackIncomplete,
}

impl RunStatus {
    /// Exit code of the program: 0 done, 1 refused or rolled back, 3 done
    /// with warnings, 4 rollback incomplete (2 is a usage error, set by the
    /// command line).
    pub fn exit_code(self) -> i32 {
        match self {
            RunStatus::Done => 0,
            RunStatus::Refused | RunStatus::RolledBack => 1,
            RunStatus::DoneWithWarnings => 3,
            RunStatus::RollbackIncomplete => 4,
        }
    }

    /// The word in the log.
    pub fn word(self) -> &'static str {
        match self {
            RunStatus::Done => "done",
            RunStatus::DoneWithWarnings => "done with warnings",
            RunStatus::Refused => "refused, nothing changed",
            RunStatus::RolledBack => "failed and rolled back",
            RunStatus::RollbackIncomplete => "failed, rollback incomplete",
        }
    }
}

/// The result of one step or undo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepReport {
    /// 1-based step number (for an undo: the number of the step it undoes).
    pub number: usize,
    /// The action's description.
    pub text: String,
    /// Whether the step was critical.
    pub critical: bool,
    /// What happened.
    pub result: Result<String, OpsError>,
}

/// The result of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// What kind of run.
    pub kind: PlanKind,
    /// How it ended.
    pub status: RunStatus,
    /// The steps carried out (up to and including a failed critical one).
    pub steps: Vec<StepReport>,
    /// The undos of a rollback, in the order they ran.
    pub rollback: Vec<StepReport>,
    /// Files and folders scheduled for deletion at the next restart.
    pub at_reboot: Vec<PathBuf>,
    /// Folders deliberately kept (the data root on `uninstall` without
    /// `--remove-data`).
    pub kept: Vec<PathBuf>,
    /// Why the setup log could not be written, if it could not.
    pub log_problem: Option<String>,
}

/// What one action did.
#[derive(Debug, Default)]
struct Done {
    text: String,
    at_reboot: Vec<PathBuf>,
}

impl Done {
    fn text(text: impl Into<String>) -> Self {
        Done { text: text.into(), at_reboot: Vec::new() }
    }
}

/// The setup log: lines kept until the file can be written.
struct SetupLog<'a> {
    ops: &'a dyn SystemOps,
    path: PathBuf,
    word: &'static str,
    pending: Vec<String>,
    ready: bool,
    problem: Option<String>,
    emit: &'a mut dyn FnMut(&str),
}

impl SetupLog<'_> {
    fn line(&mut self, event: &str) {
        let line = format!("{} {} {event}", crate::text::utc_text(self.ops.now_utc_ms()), self.word);
        (self.emit)(&line);
        self.pending.push(line);
    }

    fn flush(&mut self) {
        if !self.ready || self.pending.is_empty() || self.problem.is_some() {
            return;
        }
        let mut text = self.pending.join("\n");
        text.push('\n');
        match self.ops.append_log(&self.path, &text, SETUP_LOG_CAP) {
            Ok(()) => self.pending.clear(),
            Err(error) => self.problem = Some(error.to_string()),
        }
    }
}

/// The folders a list of `/`-separated relative paths needs, parents first.
fn parent_dirs(files: &[PayloadFile]) -> Vec<String> {
    let mut dirs = BTreeSet::new();
    for file in files {
        let mut parts: Vec<&str> = file.relative.split('/').collect();
        parts.pop();
        for end in 1..=parts.len() {
            if let Some(prefix) = parts.get(..end) {
                dirs.insert(prefix.join("/"));
            }
        }
    }
    // A parent sorts before its children ("a" < "a/b").
    dirs.into_iter().collect()
}

fn stage(ops: &dyn SystemOps, staging: &Staging) -> Result<Done, OpsError> {
    ops.create_dir(&staging.staging_dir)?;
    for dir in parent_dirs(&staging.files) {
        ops.create_dir(&facts::path_below(&staging.staging_dir, &dir))?;
    }
    for file in &staging.files {
        ops.copy_file(
            &facts::path_below(&staging.payload_dir, &file.relative),
            &facts::path_below(&staging.staging_dir, &file.relative),
            &FileDigest { size: file.size, sha256: file.sha256 },
        )?;
    }
    let mut expected: Vec<PayloadFile> = staging.files.clone();
    if let Some((setup, digest)) = &staging.setup_exe {
        // The digest read when planning, not now: a program swapped in
        // between is refused by the copy, never installed.
        ops.copy_file(setup, &staging.staging_dir.join(SETUP_EXE), digest)?;
        expected.push(PayloadFile { relative: SETUP_EXE.to_string(), size: digest.size, sha256: digest.sha256 });
    }
    facts::verify_copy(ops, &staging.staging_dir, &expected)
        .map_err(|problem| OpsError::Refused(format!("the copy does not match: {problem}")))?;
    Ok(Done::text(format!("{} files copied and checked", expected.len())))
}

fn removed_text(removed: &crate::ops::Removed) -> String {
    let mut text = format!("{} removed", removed.removed);
    if let Some(tomb) = &removed.tombstone {
        text.push_str(&format!(", files in use moved into {} and deleted at the next restart", tomb.display()));
    }
    if removed.left_in_place > 0 {
        text.push_str(&format!(
            ", {} in use and scheduled for deletion at the next restart where they are",
            removed.left_in_place
        ));
    }
    text
}

/// Whether the service exists and is not stopped (running, paused or in a
/// pending state).
fn service_is_up(ops: &dyn SystemOps) -> Result<bool, OpsError> {
    Ok(ops.query_service(SERVICE_NAME)?.is_some_and(|service| service.run != crate::ops::ServiceRun::Stopped))
}

/// Whether the running service's program is `expected` (letter case
/// ignored). A running service whose process cannot be opened is an error.
fn runs_image(ops: &dyn SystemOps, expected: &Path) -> Result<bool, OpsError> {
    match ops.service_image(SERVICE_NAME)? {
        Some(image) => Ok(crate::ops::is_at_or_below(&image, expected) && crate::ops::is_at_or_below(expected, &image)),
        None => Err(OpsError::Refused(format!("the service {SERVICE_NAME} does not run after its start"))),
    }
}

fn ask(ops: &dyn SystemOps, ask: ServiceAsk, exe: &Path) -> Result<Done, OpsError> {
    let answer = ops.ask_service(exe, ask, ASK_TIMEOUT_MS)?;
    let reason = answer.reason.clone().unwrap_or_default();
    if answer.ok {
        Ok(Done::text("the service did it"))
    } else if ask == ServiceAsk::ScanEventsDisable && NOTHING_TO_CLEAR.contains(&reason.as_str()) {
        Ok(Done::text(format!("nothing to clear ({reason})")))
    } else {
        Err(OpsError::Refused(format!("the service answered {reason}")))
    }
}

/// Carries out one action.
fn run_action(ops: &dyn SystemOps, action: &Action, critical: bool) -> Result<Done, OpsError> {
    match action {
        Action::Check { passed: true, .. } => Ok(Done::text("passed")),
        Action::Check { passed: false, detail, .. } => Err(OpsError::Refused(detail.clone())),
        Action::SecureDir { path, sddl, .. } => ops.secure_dir(path, sddl).map(|()| Done::text("done")),
        Action::CloseWindowHosts { install_dir, .. } => {
            let closed = ops.close_window_hosts(install_dir, HOSTS_TIMEOUT_MS)?;
            Ok(Done::text(format!("{} asked, {} still running", closed.asked, closed.remaining)))
        }
        Action::StopService { .. } => ops.stop_service(SERVICE_NAME, STOP_TIMEOUT_MS).map(|()| Done::text("stopped")),
        Action::StartService { wait_pipe, expect_image } => {
            let mut restarted = false;
            if expect_image.is_some() && service_is_up(ops)? {
                // Something started the service again after this run stopped
                // it: that is the old program (its image path may even read
                // like the new one), so it is stopped before the start.
                ops.stop_service(SERVICE_NAME, STOP_TIMEOUT_MS)?;
                restarted = true;
            }
            ops.start_service(SERVICE_NAME, START_TIMEOUT_MS)?;
            if let Some(expected) = expect_image
                && !runs_image(ops, expected)?
            {
                // Another program was running already (the start found it
                // running): stop it and start the configured one.
                ops.stop_service(SERVICE_NAME, STOP_TIMEOUT_MS)?;
                ops.start_service(SERVICE_NAME, START_TIMEOUT_MS)?;
                restarted = true;
                if !runs_image(ops, expected)? {
                    return Err(OpsError::Refused(format!(
                        "the service runs another program than {} after a second start",
                        expected.display()
                    )));
                }
            }
            let state =
                if restarted { "running (an old program was running; stopped and started again)" } else { "running" };
            match wait_pipe {
                Some(pipe) => ops.wait_pipe(pipe, PIPE_TIMEOUT_MS).map(|()| Done::text(format!("{state}, pipe ready"))),
                None => Ok(Done::text(state)),
            }
        }
        Action::RemoveTree { path, .. } => {
            let removed = ops.remove_tree(path)?;
            if critical && removed.left_in_place > 0 {
                return Err(OpsError::Refused(format!(
                    "{} is in use ({}); restart the computer and run the installer again",
                    path.display(),
                    removed_text(&removed)
                )));
            }
            Ok(Done { text: removed_text(&removed), at_reboot: removed.at_reboot })
        }
        Action::StageFiles(staging) => stage(ops, staging),
        Action::Rename { from, to, .. } => ops.rename(from, to).map(|()| Done::text("renamed")),
        Action::CreateService(config) => ops.create_service(SERVICE_NAME, config).map(|()| Done::text("created")),
        Action::UpdateService { config, .. } => {
            ops.update_service(SERVICE_NAME, config).map(|()| Done::text("updated"))
        }
        Action::SetServiceSecurity { sddl, .. } => {
            ops.set_service_security(SERVICE_NAME, sddl).map(|()| Done::text("replaced and verified"))
        }
        Action::DeleteService => ops.delete_service(SERVICE_NAME).map(|()| Done::text("deleted")),
        Action::SetStartup { state, .. } => ops.set_startup(state).map(|()| Done::text("done")),
        Action::WriteRegistry(write) => {
            for (name, value) in &write.values {
                ops.set_reg_value(&write.key, name, value)?;
            }
            Ok(Done::text(format!("{} value(s) written", write.values.len())))
        }
        Action::RestoreRegistry(write) => {
            for (name, previous) in &write.previous {
                match previous {
                    Some(value) => ops.set_reg_value(&write.key, name, value)?,
                    None => ops.delete_reg_value(&write.key, name)?,
                }
            }
            if !write.key_existed {
                ops.delete_reg_key(&write.key)?;
            }
            Ok(Done::text("restored"))
        }
        Action::RemoveRegistry { key, name: Some(name), .. } => {
            ops.delete_reg_value(key, name).map(|()| Done::text("deleted"))
        }
        Action::RemoveRegistry { key, name: None, .. } => ops.delete_reg_key(key).map(|()| Done::text("deleted")),
        Action::AskService { ask: question, service_exe } => ask(ops, *question, service_exe),
        Action::PurgeWfp => {
            let purged = ops.purge_wfp()?;
            Ok(Done::text(format!(
                "{} filter(s), {} sublayer(s), {} provider(s) deleted",
                purged.filters, purged.sublayers, purged.providers
            )))
        }
        Action::RemoveFile { path, .. } => {
            let removed = ops.remove_file(path)?;
            Ok(Done { text: removed_text(&removed), at_reboot: removed.at_reboot })
        }
        Action::RemoveData { path } => {
            ops.take_tree(path)?;
            let removed = ops.remove_tree(path)?;
            Ok(Done { text: removed_text(&removed), at_reboot: removed.at_reboot })
        }
        Action::KeepData { .. } => Ok(Done::text("kept")),
    }
}

/// Carries out `plan` (module documentation). `data_root_exists` says
/// whether the data root (and so the setup log's folder) exists already;
/// `emit` receives every log line as it happens.
pub fn execute(
    ops: &dyn SystemOps,
    plan: &Plan,
    setup_log: &Path,
    data_root_exists: bool,
    emit: &mut dyn FnMut(&str),
) -> Outcome {
    let data_root = setup_log.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut log = SetupLog {
        ops,
        path: setup_log.to_path_buf(),
        word: plan.kind.word(),
        pending: Vec::new(),
        ready: data_root_exists,
        problem: None,
        emit,
    };
    let mut outcome = Outcome {
        kind: plan.kind,
        status: RunStatus::Done,
        steps: Vec::new(),
        rollback: Vec::new(),
        at_reboot: Vec::new(),
        kept: Vec::new(),
        log_problem: None,
    };
    if let Some(refusal) = &plan.refusal {
        log.line(&format!("refused: {refusal}; nothing was changed"));
        outcome.status = RunStatus::Refused;
        return outcome;
    }
    let total = plan.steps.len();
    log.line(&format!("start: radar13-setup {}, {total} steps", crate::layout::VERSION));
    log.flush();
    let mut failed_at: Option<usize> = None;
    let mut stop_failed = false;
    for (index, step) in plan.steps.iter().enumerate() {
        let number = index + 1;
        let text = step.action.describe();
        log.line(&format!("begin {number}/{total}: {text}"));
        let result = if step.after_stop && stop_failed {
            Err(OpsError::Refused(
                "skipped: the service did not stop, so it may still run from here; run the uninstall again once it \
                 has stopped"
                    .to_string(),
            ))
        } else {
            run_action(ops, &step.action, step.critical)
        };
        if matches!(step.action, Action::StopService { .. }) && result.is_err() {
            stop_failed = true;
        }
        match &result {
            Ok(done) => {
                log.line(&format!("done {number}/{total}: {}", done.text));
                outcome.at_reboot.extend(done.at_reboot.iter().cloned());
                match &step.action {
                    Action::SecureDir { path, .. } if *path == data_root => log.ready = true,
                    Action::RemoveData { path } if *path == data_root => log.ready = false,
                    Action::KeepData { path } => outcome.kept.push(path.clone()),
                    _ => {}
                }
            }
            Err(error) if step.critical => log.line(&format!("FAILED {number}/{total}: {error}")),
            Err(error) => {
                log.line(&format!("warning {number}/{total}: {error}"));
                outcome.status = RunStatus::DoneWithWarnings;
            }
        }
        let critical_failure = result.is_err() && step.critical;
        outcome.steps.push(StepReport { number, text, critical: step.critical, result: result.map(|done| done.text) });
        log.flush();
        if critical_failure {
            failed_at = Some(index);
            break;
        }
    }
    if let Some(failed) = failed_at {
        outcome.status = RunStatus::RolledBack;
        let mut undos: Vec<(usize, Action)> = Vec::new();
        if let Some(step) = plan.steps.get(failed)
            && step.action.undo_when_failed()
            && let Some(undo) = step.action.undo()
        {
            undos.push((failed + 1, undo));
        }
        for index in (0..failed).rev() {
            if let Some(undo) = plan.steps.get(index).and_then(|step| step.action.undo()) {
                undos.push((index + 1, undo));
            }
        }
        log.line(&format!("rollback: {} step(s) to undo", undos.len()));
        for (number, undo) in undos {
            let text = undo.describe();
            let result = run_action(ops, &undo, false);
            match &result {
                Ok(done) => {
                    log.line(&format!("rollback {number}: {text}: {}", done.text));
                    outcome.at_reboot.extend(done.at_reboot.iter().cloned());
                }
                Err(error) => {
                    log.line(&format!("rollback {number} FAILED: {text}: {error}"));
                    outcome.status = RunStatus::RollbackIncomplete;
                }
            }
            outcome.rollback.push(StepReport { number, text, critical: true, result: result.map(|done| done.text) });
            log.flush();
        }
    }
    log.line(&format!("end: {}", outcome.status.word()));
    log.flush();
    // After a successful flush nothing is pending, so lines are pending only
    // when the folder is missing (or removed) or the file refused a write.
    outcome.log_problem = match (&log.problem, log.pending.is_empty()) {
        (Some(problem), _) => Some(problem.clone()),
        (None, true) => None,
        (None, false) => Some(format!(
            "{} does not exist (or no longer exists): {} line(s) were shown here only",
            data_root.display(),
            log.pending.len()
        )),
    };
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(relative: &str) -> PayloadFile {
        PayloadFile { relative: relative.to_string(), size: 1, sha256: [0; 32] }
    }

    #[test]
    fn parents_come_before_children_and_once() {
        let files = [
            file("LICENSE"),
            file("ui/js/a.js"),
            file("ui/index.html"),
            file("ui/js/views/b.js"),
            file("docs/site/x.html"),
        ];
        assert_eq!(parent_dirs(&files), vec!["docs", "docs/site", "ui", "ui/js", "ui/js/views"]);
        assert!(parent_dirs(&[file("LICENSE")]).is_empty());
    }

    #[test]
    fn exit_codes_are_distinct_per_meaning() {
        assert_eq!(RunStatus::Done.exit_code(), 0);
        assert_eq!(RunStatus::Refused.exit_code(), 1);
        assert_eq!(RunStatus::RolledBack.exit_code(), 1);
        assert_eq!(RunStatus::DoneWithWarnings.exit_code(), 3);
        assert_eq!(RunStatus::RollbackIncomplete.exit_code(), 4);
    }
}
