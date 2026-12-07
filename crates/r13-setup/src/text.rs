//! What the installer prints: the plan, the summary of a run, `status`, the
//! usage text, and the small formats they share (UTC time, sizes).
//!
//! Everything is plain English text for the console; the same step lines go
//! to the setup log. Nothing here reads or changes the computer.

use std::fmt::Write as _;

use crate::exec::{Outcome, RunStatus};
use crate::facts::Facts;
use crate::layout::{self, LICENCE_NOTICE, SERVICE_NAME, VERSION};
use crate::ops::{PathKind, RegValue, ServiceRun};
use crate::plan::{Plan, PlanKind, describe_config};

/// The usage text.
pub const USAGE: &str = "\
USAGE
  radar13-setup install [--source DIR] [--scan-events on|off] [--dry-run]
  radar13-setup uninstall [--remove-data] [--dry-run]
  radar13-setup status
  radar13-setup help

install     installs or upgrades RADAR-13 from the package folder DIR (default: the folder of this program,
            which holds payload.sha256 and payload\\). Every file is checked against payload.sha256 first.
            --scan-events on asks the service to switch on the filtering engine's port-scanning drop events
            (a setting of the whole computer); off asks it to clear what RADAR-13 set; without the option the
            setting is not touched.
uninstall   removes the service, the program folder, the registry entries and RADAR-13's filtering-platform
            objects. The data folder with the journal is kept unless --remove-data is given.
status      shows what is installed; changes nothing.
--dry-run   prints the exact plan and changes nothing.

Exit codes: 0 done, 1 refused or failed and rolled back, 2 usage error, 3 done with warnings,
4 failed and the rollback is incomplete.";

/// `x.y MiB`, `x.y KiB` or `N bytes`, rounded down.
pub fn size_text(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{}.{} MiB", bytes / MIB, (bytes % MIB) * 10 / MIB)
    } else if bytes >= KIB {
        format!("{}.{} KiB", bytes / KIB, (bytes % KIB) * 10 / KIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian
/// (H. Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, u32::try_from(month).unwrap_or(1), u32::try_from(day).unwrap_or(1))
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn utc_text(utc_ms: i64) -> String {
    let days = utc_ms.div_euclid(86_400_000);
    let ms_of_day = utc_ms.rem_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        ms_of_day / 3_600_000,
        ms_of_day / 60_000 % 60,
        ms_of_day / 1_000 % 60,
        ms_of_day % 1_000
    )
}

/// The first line of every output.
pub fn banner(what: &str) -> String {
    format!("RADAR-13 setup {VERSION} ({}) - {what}", layout::LICENCE_SPDX)
}

/// The plan as printed by `--dry-run` and before a real run.
pub fn render_plan(plan: &Plan, dry_run: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        banner(&format!("{}{}", plan.kind.word(), if dry_run { " (dry run: nothing is changed)" } else { "" }))
    );
    let _ = writeln!(out, "Plan, {} step(s):", plan.steps.len());
    for (index, step) in plan.steps.iter().enumerate() {
        let mark = if step.critical { "" } else { " [may fail without rollback]" };
        let _ = writeln!(out, "{:>3}. {}{mark}", index + 1, step.action.describe());
    }
    if let Some(refusal) = &plan.refusal {
        let _ =
            writeln!(out, "Refused: {refusal}. Nothing {}.", if dry_run { "would be changed" } else { "was changed" });
    }
    for note in &plan.notes {
        let _ = writeln!(out, "Note: {note}.");
    }
    out
}

fn reg_text(value: Option<&RegValue>) -> String {
    value.map_or("absent".to_string(), RegValue::to_string)
}

fn dir_text(kind: PathKind) -> &'static str {
    match kind {
        PathKind::Missing => "absent",
        PathKind::File => "a file (unexpected)",
        PathKind::Dir => "present",
        PathKind::Link => "a link (unexpected)",
    }
}

/// The summary after a run.
pub fn render_outcome(outcome: &Outcome, facts: &Facts) -> String {
    let layout = &facts.layout;
    let mut out = String::new();
    let _ = writeln!(out, "Result: {} {}.", outcome.kind.word(), outcome.status.word());
    let warnings: Vec<_> = outcome.steps.iter().filter(|step| step.result.is_err()).collect();
    for step in &warnings {
        if let Err(error) = &step.result {
            let _ = writeln!(out, "  step {} ({}) failed: {error}", step.number, step.text);
        }
    }
    let failed_undos: Vec<_> = outcome.rollback.iter().filter(|undo| undo.result.is_err()).collect();
    if !outcome.rollback.is_empty() {
        let _ = writeln!(out, "  rollback: {} undo step(s), {} failed", outcome.rollback.len(), failed_undos.len());
        for undo in failed_undos {
            if let Err(error) = &undo.result {
                let _ = writeln!(out, "  NOT undone (fix by hand): {}: {error}", undo.text);
            }
        }
    }
    match (outcome.kind, outcome.status) {
        (PlanKind::Install | PlanKind::Upgrade, RunStatus::Done | RunStatus::DoneWithWarnings) => {
            let _ = writeln!(out, "  program folder: {}", layout.install_dir.display());
            let _ = writeln!(out, "  service {SERVICE_NAME}: {}", layout.service_config().binary_path);
            let _ = writeln!(out, "  data: {}", layout.data_root.display());
            let _ = writeln!(
                out,
                "  administrator logon task: {} (elevated, notification area)",
                crate::startup::TASK_NAME
            );
        }
        (PlanKind::Uninstall, _) => {
            for path in &outcome.kept {
                let _ = writeln!(out, "  kept: {} (journal, anchors, logs, setup.log)", path.display());
            }
        }
        _ => {}
    }
    if !outcome.at_reboot.is_empty() {
        let _ = writeln!(out, "  {} item(s) in use are deleted at the next restart:", outcome.at_reboot.len());
        for path in outcome.at_reboot.iter().take(crate::facts::MAX_NAMED_PROBLEMS) {
            let _ = writeln!(out, "    {}", path.display());
        }
    }
    match &outcome.log_problem {
        None => {
            let _ = writeln!(out, "  setup log: {}", layout.setup_log.display());
        }
        Some(problem) => {
            let _ = writeln!(out, "  setup log: not written ({problem})");
        }
    }
    out
}

/// `status`: what is installed, and the process's own DLL check.
pub fn render_status(facts: &Facts, modules_outside: &Result<Vec<String>, String>) -> String {
    let layout = &facts.layout;
    let mut out = String::new();
    let _ = writeln!(out, "{}", banner("status (changes nothing)"));
    let _ = writeln!(out, "{LICENCE_NOTICE}");
    let _ = writeln!(out);
    match &facts.service {
        None => {
            let _ = writeln!(out, "service {SERVICE_NAME}: not installed");
        }
        Some(service) => {
            let run = match service.run {
                ServiceRun::Running => "running".to_string(),
                ServiceRun::Stopped => "stopped".to_string(),
                ServiceRun::Other(state) => format!("state {state}"),
            };
            let own = if layout.is_own_service(&service.config) { "RADAR-13's" } else { "NOT RADAR-13's" };
            let matches = if service.config == layout.service_config() { "matches" } else { "differs from" };
            let _ = writeln!(out, "service {SERVICE_NAME}: {run}, {own}; configuration {matches} this installer's");
            let _ = writeln!(out, "  {}", describe_config(&service.config));
        }
    }
    let _ = writeln!(out, "program folder {}: {}", layout.install_dir.display(), dir_text(facts.install_dir.kind));
    for (path, kind) in [(&layout.staging_dir, facts.staging_dir.kind), (&layout.previous_dir, facts.previous_dir.kind)]
    {
        if kind != PathKind::Missing {
            let _ = writeln!(out, "leftover {}: {}", path.display(), dir_text(kind));
        }
    }
    for ((path, _), dir) in layout.secured_dirs().iter().zip(facts.data_dirs.iter()) {
        let owner = match dir.owner {
            Some(owner) if owner.is_trusted() => ", owner SYSTEM or Administrators",
            Some(_) => ", owner NOT SYSTEM or Administrators",
            None => "",
        };
        let _ = writeln!(out, "data folder {}: {}{owner}", path.display(), dir_text(dir.kind));
    }
    let message_file = facts
        .event_source
        .values
        .iter()
        .find(|(name, _)| name == "EventMessageFile")
        .and_then(|(_, value)| value.as_ref());
    let _ = writeln!(
        out,
        "event source {}: {}",
        layout::EVENT_SOURCE,
        if facts.event_source.key_exists {
            format!("registered, EventMessageFile {}", reg_text(message_file))
        } else {
            "not registered".to_string()
        }
    );
    let _ = writeln!(
        out,
        "event message file {}: {}",
        layout.event_message_file.display(),
        if facts.event_message_file { "present" } else { "absent (the event source would get none)" }
    );
    let _ = writeln!(
        out,
        "administrator logon task {}: {}",
        crate::startup::TASK_NAME,
        match &facts.startup.task {
            Some(task) if task.enabled => "enabled",
            Some(_) => "disabled",
            None => "absent",
        }
    );
    let _ = writeln!(
        out,
        "legacy Run values (64/32 bit): {} / {}",
        reg_text(facts.startup.run.as_ref()),
        reg_text(facts.startup.run32.as_ref())
    );
    let version =
        facts.uninstall.values.iter().find(|(name, _)| name == "DisplayVersion").and_then(|(_, value)| value.as_ref());
    let _ = writeln!(
        out,
        "Apps & Features entry: {}",
        if facts.uninstall.key_exists {
            format!("present, version {}", reg_text(version))
        } else {
            "absent".to_string()
        }
    );
    let _ =
        writeln!(out, "Start-menu link {}: {}", layout.start_menu_link.display(), dir_text(facts.start_menu_link.kind));
    let _ = writeln!(out, "window hosts running from the program folder (all sessions): {}", facts.window_hosts);
    let _ = writeln!(out, "this process: elevated {}", if facts.elevated { "yes" } else { "no" });
    match modules_outside {
        Ok(list) if list.is_empty() => {
            let _ = writeln!(out, "this process: every loaded DLL comes from System32 or WinSxS");
        }
        Ok(list) => {
            let _ = writeln!(out, "this process: DLLs loaded from elsewhere: {}", list.join(", "));
        }
        Err(error) => {
            let _ = writeln!(out, "this process: loaded DLLs could not be listed: {error}");
        }
    }
    out
}

/// `--help`.
pub fn render_help() -> String {
    format!("{}\n{LICENCE_NOTICE}\n\n{USAGE}\n", banner("installer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_round_down_with_one_decimal() {
        assert_eq!(size_text(0), "0 bytes");
        assert_eq!(size_text(1023), "1023 bytes");
        assert_eq!(size_text(1024), "1.0 KiB");
        assert_eq!(size_text(1536), "1.5 KiB");
        assert_eq!(size_text(10 * 1024 * 1024 - 1), "9.9 MiB");
        assert_eq!(size_text(u64::MAX), "17592186044415.9 MiB");
    }

    #[test]
    fn utc_text_matches_known_instants() {
        assert_eq!(utc_text(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_text(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc_text(1_796_558_400_123), "2026-12-06T12:00:00.123Z");
        assert_eq!(utc_text(-1), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn help_carries_the_licence_and_every_command() {
        let help = render_help();
        assert!(help.contains("GPL-3.0-or-later") && help.contains("NO WARRANTY"));
        for word in ["install", "uninstall", "status", "--dry-run", "--scan-events", "--remove-data", "--source"] {
            assert!(help.contains(word), "{word}");
        }
    }
}
