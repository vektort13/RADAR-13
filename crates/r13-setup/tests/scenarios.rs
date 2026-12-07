//! Install, upgrade and uninstall scenarios on the recording fake.
//!
//! Each scenario builds a fake computer, computes the plan through
//! `app::prepare_*` and compares it step by step with the expected list,
//! then runs the program (`app::run`) and checks the state of the fake
//! computer afterwards, what was reported, and, for failures, what was
//! rolled back. Nothing here touches the real computer.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use r13_setup::app;
use r13_setup::fake::{PACKAGE_DIR, RecordingOps, World};
use r13_setup::layout::{self, EVENT_SOURCE_KEY, RUN_KEY, RUN_VALUE, UNINSTALL_KEY};
use r13_setup::ops::{Owner, RegValue, ServiceAnswer, ServiceRun, SystemRead};
use r13_setup::plan::{Action, Plan};

const PROGRAM: &str = r"C:\Program Files\RADAR-13";
const STAGING: &str = r"C:\Program Files\RADAR-13.staging";
const PREVIOUS: &str = r"C:\Program Files\RADAR-13.previous";
const DATA: &str = r"C:\ProgramData\RADAR-13";
const START_LABEL: &str =
    r"start the service, wait for \\.\pipe\radar13-v1, expect C:\Program Files\RADAR-13\radar13-service.exe";

/// Runs the program; returns (exit code, stdout, stderr).
fn run(ops: &RecordingOps, args: &[&str]) -> (u8, String, String) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = app::run(ops, &args, &mut out, &mut err);
    (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
}

/// A short, exact label of a step: what it does and to what.
fn label(action: &Action, critical: bool) -> String {
    let text = match action {
        Action::Check { what, passed, .. } => format!("check {what}: {}", if *passed { "passed" } else { "FAILED" }),
        Action::SecureDir { path, existed, .. } => {
            format!("secure {} ({})", path.display(), if *existed { "re-apply" } else { "create" })
        }
        Action::CloseWindowHosts { running, .. } => format!("ask {running} window host(s) to exit"),
        Action::StopService { was_running: true } => "stop the service".to_string(),
        Action::StopService { was_running: false } => "stop the service (not running)".to_string(),
        Action::StartService { wait_pipe, expect_image } => format!(
            "start the service{}{}",
            wait_pipe.as_ref().map(|pipe| format!(", wait for {pipe}")).unwrap_or_default(),
            expect_image.as_ref().map(|image| format!(", expect {}", image.display())).unwrap_or_default()
        ),
        Action::RemoveTree { path, .. } => format!("remove {}", path.display()),
        Action::StageFiles(staging) => format!(
            "stage {} files{} into {}",
            staging.files.len(),
            if staging.setup_exe.is_some() { " + the installer" } else { "" },
            staging.staging_dir.display()
        ),
        Action::Rename { from, to, .. } => format!("rename {} -> {}", from.display(), to.display()),
        Action::CreateService(_) => "create the service".to_string(),
        Action::UpdateService { .. } => "update the service".to_string(),
        Action::SetServiceSecurity { .. } => "replace and verify service security".to_string(),
        Action::DeleteService => "delete the service".to_string(),
        Action::SetStartup { state, .. } => {
            if state.task.is_some() {
                "set elevated administrator logon task".to_string()
            } else {
                "remove logon startup".to_string()
            }
        }
        Action::WriteRegistry(write) => format!(r"write HKLM\{} ({} values)", write.key, write.values.len()),
        Action::RestoreRegistry(write) => format!(r"restore HKLM\{}", write.key),
        Action::RemoveRegistry { key, name: Some(name), .. } => format!(r"delete HKLM\{key} value {name}"),
        Action::RemoveRegistry { key, name: None, .. } => format!(r"delete HKLM\{key}"),
        Action::AskService { ask, .. } => format!("ask the service: {}", ask.ctl_words().join(" ")),
        Action::PurgeWfp => "purge the filtering-platform objects".to_string(),
        Action::RemoveFile { path, .. } => format!("remove file {}", path.display()),
        Action::RemoveData { path } => format!("remove data {}", path.display()),
        Action::KeepData { path } => format!("keep data {}", path.display()),
    };
    if critical { text } else { format!("{text} [optional]") }
}

fn labels(plan: &Plan) -> Vec<String> {
    plan.steps.iter().map(|step| label(&step.action, step.critical)).collect()
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|text| (*text).to_string()).collect()
}

fn install_plan(ops: &RecordingOps, scan_events: Option<bool>) -> Plan {
    let (_, plan) = app::prepare_install(ops, Some(PathBuf::from(PACKAGE_DIR)), scan_events).expect("facts");
    plan
}

fn uninstall_plan(ops: &RecordingOps, remove_data: bool) -> Plan {
    let (_, plan) = app::prepare_uninstall(ops, remove_data).expect("facts");
    plan
}

/// The numbered plan lines of the output, without the optional mark.
fn printed_plan(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let (number, rest) = line.split_once(". ")?;
            number.parse::<usize>().ok()?;
            Some(rest.trim_end_matches(" [may fail without rollback]").to_string())
        })
        .collect()
}

/// The step texts of the `begin i/N:` lines of a real run.
fn executed(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once(" begin ")?;
            let (_, text) = rest.split_once(": ")?;
            Some(text.to_string())
        })
        .collect()
}

/// A computer with the package in [`PACKAGE_DIR`] and nothing installed.
fn fresh() -> RecordingOps {
    let mut world = World::fresh();
    world.standard_package("v1");
    RecordingOps::new(world)
}

/// A computer where `install` of the v1 package ran; the package folder
/// now holds `flavour`.
fn installed(flavour: &str) -> RecordingOps {
    let ops = fresh();
    let (code, out, err) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}{err}");
    ops.edit(|world| world.standard_package(flavour));
    ops.clear_calls();
    ops
}

fn path(text: &str) -> PathBuf {
    PathBuf::from(text)
}

fn log_text(world: &World) -> String {
    String::from_utf8_lossy(world.content(&path(DATA).join("setup.log")).unwrap_or_default()).into_owned()
}

#[test]
fn upgrading_legacy_startup_migrates_both_registry_views() {
    let ops = installed("v2");
    ops.edit(|world| world.startup_task = None);
    use r13_setup::ops::SystemOps;
    let old = RegValue::Sz("old radar startup".to_string());
    ops.set_reg_value(RUN_KEY, RUN_VALUE, &old).unwrap();
    ops.set_reg_value(r13_setup::startup::RUN32_KEY, RUN_VALUE, &old).unwrap();
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    let state = ops.startup().unwrap();
    assert!(state.task.is_some_and(|task| task.enabled && task.is_ours()));
    assert_eq!((state.run, state.run32), (None, None));
}

#[test]
fn upgrade_replaces_extra_service_grants_instead_of_merging_them() {
    let ops = installed("v2");
    ops.edit(|world| {
        world.service.as_mut().unwrap().security_sddl = "D:AI(A;ID;GA;;;WD)(A;;GA;;;BA)".to_string();
    });
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ops.world().service.unwrap().security_sddl, layout::SERVICE_SDDL);
    let calls = ops.calls();
    let security = calls.iter().position(|call| call.op == "set_service_security").unwrap();
    let start = calls.iter().position(|call| call.op == "start_service").unwrap();
    assert!(security < start, "protect the service before starting it");
    assert!(calls.iter().any(|call| call.op == "verify_service_security"));
}

#[test]
fn later_upgrade_failure_restores_the_complete_previous_service_dacl() {
    let ops = installed("v2");
    let previous = "D:AI(A;ID;0x85;;;AU)(A;;0xf01ff;;;BA)";
    ops.edit(|world| world.service.as_mut().unwrap().security_sddl = previous.to_string());
    ops.fail_once("set_startup", r13_setup::startup::TASK_NAME);
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    let service = ops.world().service.unwrap();
    assert_eq!(service.security_sddl, previous, "restore original ACEs and protection state");
    assert_eq!(service.run, ServiceRun::Running);
}

#[test]
fn failed_security_readback_after_write_restores_the_upgrade_snapshot() {
    let ops = installed("v2");
    let previous = "D:(A;;0xf01ff;;;SY)(A;;0xf01ff;;;BA)(A;;0x184;;;AU)";
    ops.edit(|world| world.service.as_mut().unwrap().security_sddl = previous.to_string());
    ops.fail_once("verify_service_security", "RADAR13");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(ops.world().service.unwrap().security_sddl, previous);
    assert_eq!(ops.world().content(&path(PROGRAM).join("radar13.exe")), Some(&b"window v1"[..]));
    let writes = ops.calls().iter().filter(|call| call.op == "set_service_security").count();
    assert_eq!(writes, 2, "failed write/readback is undone too");
}

#[test]
fn fresh_install_security_failure_removes_the_new_service() {
    for operation in ["set_service_security", "verify_service_security"] {
        let ops = fresh();
        ops.fail_once(operation, "RADAR13");
        let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
        assert_eq!(code, 1, "{operation}: {out}");
        assert!(ops.world().service.is_none());
        assert!(!ops.world().exists(&path(PROGRAM)));
        assert!(ops.calls().iter().all(|call| call.op != "start_service"));
    }
}

#[test]
fn failed_startup_migration_restores_task_and_both_legacy_values() {
    use r13_setup::ops::SystemOps;
    let ops = installed("v2");
    for key in [RUN_KEY, r13_setup::startup::RUN32_KEY] {
        ops.set_reg_value(key, RUN_VALUE, &RegValue::Sz(format!("old {key}"))).unwrap();
    }
    let previous = ops.startup().unwrap();
    // Failure after the task was replaced and one registry value deleted.
    ops.fail_once("delete_reg_value", "WOW6432Node");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("failed and rolled back"), "{out}");
    assert_eq!(ops.startup().unwrap(), previous);
    assert_eq!(ops.world().content(&path(PROGRAM).join("radar13.exe")), Some(&b"window v1"[..]));
}

#[test]
fn failed_task_registration_rolls_back_the_upgrade() {
    let ops = installed("v2");
    let previous = ops.startup().unwrap();
    ops.fail_once("set_startup", r13_setup::startup::TASK_NAME);
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(ops.startup().unwrap(), previous);
    assert_eq!(ops.world().service.as_ref().unwrap().run, ServiceRun::Running);
}

#[test]
fn upgrade_preserves_a_disabled_logon_task_and_uninstall_removes_it() {
    let ops = installed("v2");
    ops.edit(|world| world.startup_task = r13_setup::startup::installed(&world.layout(), false).task);
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    assert!(!ops.startup().unwrap().task.unwrap().enabled);
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ops.startup().unwrap(), r13_setup::startup::State::default());
}

#[test]
fn a_foreign_logon_task_is_never_replaced_or_removed() {
    let ops = installed("v2");
    ops.edit(|world| world.startup_task.as_mut().unwrap().xml = "foreign application".to_string());
    for args in [&["install", "--source", PACKAGE_DIR][..], &["uninstall"][..]] {
        ops.clear_calls();
        let (code, out, _) = run(&ops, args);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("belongs to another application"), "{out}");
        assert!(ops.changes().is_empty());
    }
}

#[test]
fn fresh_install_plan_and_result() {
    let ops = fresh();
    let plan = install_plan(&ops, None);
    assert_eq!(plan.refusal, None);
    assert_eq!(
        labels(&plan),
        strings(&[
            "check elevated administrator: passed",
            "check the package: passed",
            "check the folders: passed",
            "check the service name: passed",
            r"secure C:\ProgramData\RADAR-13 (create)",
            r"secure C:\ProgramData\RADAR-13\data (create)",
            r"secure C:\ProgramData\RADAR-13\anchor (create)",
            r"secure C:\ProgramData\RADAR-13\logs (create)",
            r"stage 7 files + the installer into C:\Program Files\RADAR-13.staging",
            r"rename C:\Program Files\RADAR-13.staging -> C:\Program Files\RADAR-13",
            "create the service",
            "replace and verify service security",
            r"write HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13 (2 values)",
            "set elevated administrator logon task",
            r"write HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13 (12 values)",
            START_LABEL,
        ])
    );
    assert!(plan.notes.iter().any(|note| note.contains("--scan-events")), "the setting is left alone");

    ops.clear_calls();
    let (code, out, err) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("Result: install done."), "{out}");
    assert_eq!(executed(&out), printed_plan(&out), "the run executes the printed plan");
    assert_eq!(executed(&out).len(), 16);

    let world = ops.world();
    let service = world.service.clone().expect("service");
    assert_eq!(service.run, ServiceRun::Running);
    assert_eq!(service.config, world.layout().service_config());
    assert_eq!(service.config.binary_path, r#""C:\Program Files\RADAR-13\radar13-service.exe" run --service"#);
    assert_eq!(world.content(&path(PROGRAM).join("radar13-service.exe")), Some(&b"service v1"[..]));
    assert_eq!(world.content(&path(PROGRAM).join("ui").join("js").join("app.js")), Some(&b"app"[..]));
    assert_eq!(world.content(&path(PROGRAM).join("radar13-setup.exe")), Some(&b"installer program"[..]));
    assert!(!world.exists(&path(STAGING)) && !world.exists(&path(PREVIOUS)));
    for (dir, sddl) in world.layout().secured_dirs() {
        let fake = world.dirs.get(&r13_setup::fake::key(&dir)).expect("data folder");
        assert_eq!((fake.owner, fake.sddl.as_deref()), (Owner::Administrators, Some(sddl)), "{}", dir.display());
    }
    assert_eq!(world.reg(EVENT_SOURCE_KEY, "TypesSupported"), Some(&RegValue::Dword(7)));
    assert_eq!(
        world.reg(EVENT_SOURCE_KEY, "EventMessageFile"),
        Some(&RegValue::ExpandSz(
            r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll".to_string()
        ))
    );
    assert!(plan.notes.iter().all(|note| !note.contains("message file")), "the message file exists");
    assert_eq!(world.reg(RUN_KEY, RUN_VALUE), None);
    let task = world.startup_task.as_ref().expect("elevated logon task");
    assert!(task.enabled && task.is_ours());
    assert!(task.xml.contains("S-1-5-32-544") && task.xml.contains("HighestAvailable"));

    assert_eq!(
        world.reg(UNINSTALL_KEY, "UninstallString"),
        Some(&RegValue::Sz(r#""C:\Program Files\RADAR-13\radar13-setup.exe" uninstall"#.to_string()))
    );
    let log = log_text(&world);
    assert!(log.contains("install start: radar13-setup") && log.contains("install end: done"), "{log}");
    assert_eq!(log.lines().filter(|line| line.contains(" begin ")).count(), 16, "every step is in the log");
    assert!(!ops.changes().iter().any(|change| change.starts_with("ask_service")), "no --scan-events, no question");
}

const EVENT_SOURCE_WRITE_1: &str =
    r"write HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13 (1 values)";
const MESSAGE_FILE: &str = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";

/// Without the .NET Framework's message file the event source gets
/// `TypesSupported` alone; the plan says why and `status` names the file.
#[test]
fn without_the_message_file_the_event_source_gets_only_its_types() {
    let ops = fresh();
    let (code, out, _) = run(&ops, &["status"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&format!("event message file {MESSAGE_FILE}: present")), "{out}");
    assert!(out.contains("event source RADAR-13: not registered"), "{out}");
    ops.edit(|world| {
        let file = world.layout().event_message_file;
        world.files.remove(&r13_setup::fake::key(&file));
    });
    let plan = install_plan(&ops, None);
    assert!(labels(&plan).contains(&EVENT_SOURCE_WRITE_1.to_string()), "{:?}", labels(&plan));
    assert!(
        plan.notes.iter().any(|note| note.contains("no message file") && note.contains(MESSAGE_FILE)),
        "{:?}",
        plan.notes
    );
    let (code, out, _) = run(&ops, &["status"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&format!("event message file {MESSAGE_FILE}: absent")), "{out}");

    let (code, out, err) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("no message file"), "the note is printed: {out}");
    let world = ops.world();
    assert_eq!(world.reg(EVENT_SOURCE_KEY, "TypesSupported"), Some(&RegValue::Dword(7)));
    assert_eq!(world.reg(EVENT_SOURCE_KEY, "EventMessageFile"), None);
    let (_, out, _) = run(&ops, &["status"]);
    assert!(out.contains("event source RADAR-13: registered, EventMessageFile absent"), "{out}");
}

/// An event source left by an installation without a message file: the
/// install adds `EventMessageFile`, and its rollback deletes that value again
/// and keeps the key and `TypesSupported` as they were.
#[test]
fn a_rolled_back_install_removes_the_message_file_value_it_added() {
    let ops = fresh();
    ops.edit(|world| {
        let mut values = std::collections::BTreeMap::new();
        values.insert("typessupported".to_string(), ("TypesSupported".to_string(), RegValue::Dword(7)));
        world.registry.insert(EVENT_SOURCE_KEY.to_lowercase(), values);
    });
    let (code, out, _) = run(&ops, &["status"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("event source RADAR-13: registered, EventMessageFile absent"), "{out}");
    ops.fail_once("set_reg_value", r"Uninstall\RADAR-13");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Result: install failed and rolled back."), "{out}");
    let world = ops.world();
    assert!(world.registry.contains_key(&EVENT_SOURCE_KEY.to_lowercase()), "the key existed before and stays");
    assert_eq!(world.reg(EVENT_SOURCE_KEY, "TypesSupported"), Some(&RegValue::Dword(7)));
    assert_eq!(world.reg(EVENT_SOURCE_KEY, "EventMessageFile"), None, "the value it added is deleted again");
}

#[test]
fn install_with_scan_events_on_asks_the_service_after_the_start() {
    let ops = fresh();
    let plan = install_plan(&ops, Some(true));
    let labels = labels(&plan);
    assert_eq!(labels.len(), 17);
    assert_eq!(labels.get(15).map(String::as_str), Some(START_LABEL));
    assert_eq!(labels.get(16).map(String::as_str), Some("ask the service: scan-events enable [optional]"));
    assert!(plan.notes.iter().all(|note| !note.contains("--scan-events")));

    ops.clear_calls();
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR, "--scan-events", "on"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("done 17/17: the service did it"), "{out}");
    let changes = ops.changes();
    let start = changes.iter().position(|change| change.starts_with("start_service")).expect("start");
    let ask = changes.iter().position(|change| change.starts_with("ask_service")).expect("ask");
    assert!(start < ask, "the service is asked only once it runs");
    assert_eq!(
        changes.get(ask).map(String::as_str),
        Some(r"ask_service C:\Program Files\RADAR-13\radar13-service.exe scan-events enable")
    );
}

#[test]
fn a_refused_scan_events_request_is_a_warning() {
    let ops = fresh();
    ops.edit(|world| world.answer = ServiceAnswer { ok: false, reason: Some("engine_refused".to_string()) });
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR, "--scan-events", "on"]);
    assert_eq!(code, 3, "done with warnings: {out}");
    assert!(out.contains("warning 17/17") && out.contains("engine_refused"), "{out}");
    assert_eq!(ops.world().service.map(|service| service.run), Some(ServiceRun::Running));
}

#[test]
fn upgrade_plan_and_result() {
    let ops = installed("v2");
    let plan = install_plan(&ops, None);
    assert_eq!(
        labels(&plan),
        strings(&[
            "check elevated administrator: passed",
            "check the package: passed",
            "check the folders: passed",
            "check the service name: passed",
            r"secure C:\ProgramData\RADAR-13 (re-apply)",
            r"secure C:\ProgramData\RADAR-13\data (re-apply)",
            r"secure C:\ProgramData\RADAR-13\anchor (re-apply)",
            r"secure C:\ProgramData\RADAR-13\logs (re-apply)",
            "stop the service",
            r"stage 7 files + the installer into C:\Program Files\RADAR-13.staging",
            r"rename C:\Program Files\RADAR-13 -> C:\Program Files\RADAR-13.previous",
            r"rename C:\Program Files\RADAR-13.staging -> C:\Program Files\RADAR-13",
            "update the service",
            "replace and verify service security",
            r"write HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13 (2 values)",
            "set elevated administrator logon task",
            r"write HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13 (12 values)",
            START_LABEL,
            r"remove C:\Program Files\RADAR-13.previous [optional]",
        ])
    );
    ops.clear_calls();
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Result: upgrade done."), "{out}");
    assert_eq!(executed(&out), printed_plan(&out));
    let world = ops.world();
    assert_eq!(world.content(&path(PROGRAM).join("radar13-service.exe")), Some(&b"service v2"[..]));
    assert!(!world.exists(&path(PREVIOUS)) && !world.exists(&path(STAGING)));
    assert_eq!(world.service.map(|service| service.run), Some(ServiceRun::Running));
    let changes = ops.changes();
    let stop = changes.iter().position(|change| change.starts_with("stop_service")).expect("stop");
    let rename = changes.iter().position(|change| change.starts_with("rename")).expect("rename");
    assert!(stop < rename, "the service is stopped before its folder moves");
}

#[test]
fn upgrade_with_a_window_host_of_another_session_removes_its_files_at_restart() {
    let ops = installed("v2");
    ops.edit(|world| {
        world.hosts_running = 2;
        world.hosts_in_this_session = 1;
        world.in_use.insert(r13_setup::fake::key(&path(PROGRAM).join("radar13.exe")));
    });
    let plan = install_plan(&ops, None);
    assert_eq!(labels(&plan).get(8).map(String::as_str), Some("ask 2 window host(s) to exit [optional]"));
    assert!(plan.notes.iter().any(|note| note.contains("another logon session")));
    ops.clear_calls();
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 asked, 1 still running"), "{out}");
    assert!(out.contains("in use are deleted at the next restart"), "{out}");
    let world = ops.world();
    let tomb = path(&format!("{PREVIOUS}.removed-1"));
    assert_eq!(world.at_reboot, vec![tomb.join("1-radar13.exe"), tomb.clone()], "moved aside, then scheduled");
    assert!(!world.exists(&path(PREVIOUS)), "the folder itself is free at once");
    assert_eq!(world.content(&path(PROGRAM).join("radar13.exe")), Some(&b"window v2"[..]));
}

#[test]
fn a_failure_in_the_middle_of_an_install_is_rolled_back_and_reported() {
    let ops = fresh();
    ops.fail_once("set_reg_value", r"Uninstall\RADAR-13");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FAILED 15/16"), "{out}");
    assert!(out.contains("Result: install failed and rolled back."), "{out}");
    assert!(out.contains("rollback: 6 undo step(s), 0 failed"), "{out}");
    let rollback: Vec<&str> =
        out.lines().filter_map(|line| line.split_once(" rollback ").map(|(_, rest)| rest)).collect();
    let numbers: Vec<&str> = rollback.iter().filter_map(|line| line.split(':').next()).collect();
    assert_eq!(numbers, vec!["15", "14", "13", "11", "10", "9"], "the failed step first, then newest first");
    assert!(rollback.first().is_some_and(|line| line.contains(r"restore the Apps & Features entry")), "{rollback:?}");
    assert!(rollback.get(3).is_some_and(|line| line.contains("delete the service")), "{rollback:?}");
    assert!(rollback.get(4).is_some_and(|line| line.contains(r"rename C:\Program Files\RADAR-13 to C:\Program Files\RADAR-13.staging")));
    assert!(
        rollback
            .get(5)
            .is_some_and(|line| line.contains(r"remove the staging folder C:\Program Files\RADAR-13.staging"))
    );

    let world = ops.world();
    assert_eq!(world.service, None, "the new service is deleted");
    assert!(!world.exists(&path(PROGRAM)) && !world.exists(&path(STAGING)), "no program files are left");
    assert!(!world.registry.contains_key(&EVENT_SOURCE_KEY.to_lowercase()), "the event source key it created is gone");
    assert!(!world.registry.contains_key(&UNINSTALL_KEY.to_lowercase()));
    assert!(world.registry.contains_key(&RUN_KEY.to_lowercase()), "the Run key itself existed before and stays");
    assert_eq!(world.reg(RUN_KEY, RUN_VALUE), None, "only the value it wrote is removed");
    assert!(world.exists(&path(DATA)), "the data folders are kept: they hold the log of this run");
    let log = log_text(&world);
    assert!(log.contains("FAILED 15/16") && log.contains("rollback 9:") && log.contains("end: failed and rolled back"));
    assert!(world.exists(&path(PACKAGE_DIR).join("payload").join("radar13.exe")), "the package is untouched");
}

#[test]
fn an_upgrade_whose_new_service_does_not_start_brings_the_old_version_back() {
    let ops = installed("v2");
    ops.fail_once("start_service", "RADAR13");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FAILED 18/19"), "{out}");
    let numbers: Vec<&str> = out
        .lines()
        .filter_map(|line| line.split_once(" rollback ").map(|(_, rest)| rest))
        .filter_map(|rest| rest.split(':').next())
        .collect();
    assert_eq!(numbers, vec!["18", "17", "16", "15", "14", "13", "12", "11", "10", "9"]);
    let world = ops.world();
    assert_eq!(world.content(&path(PROGRAM).join("radar13-service.exe")), Some(&b"service v1"[..]), "v1 is back");
    assert!(!world.exists(&path(PREVIOUS)) && !world.exists(&path(STAGING)));
    assert_eq!(world.service.map(|service| service.run), Some(ServiceRun::Running), "the old service runs again");
}

#[test]
fn a_failed_undo_is_named_and_ends_with_exit_code_4() {
    let ops = fresh();
    ops.fail_once("create_service", "RADAR13");
    ops.fail_once("remove_tree", "staging");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("Result: install failed, rollback incomplete."), "{out}");
    assert!(out.contains(r"NOT undone (fix by hand): remove the staging folder C:\Program Files\RADAR-13.staging"));
    assert!(ops.world().exists(&path(STAGING)), "what could not be undone is still there, and said so");
}

#[test]
fn uninstall_keeps_the_data_by_default() {
    let ops = installed("v1");
    let plan = uninstall_plan(&ops, false);
    assert_eq!(
        labels(&plan),
        strings(&[
            "check elevated administrator: passed",
            "check the service name: passed",
            "ask the service: scan-events disable [optional]",
            "stop the service [optional]",
            "delete the service [optional]",
            "purge the filtering-platform objects [optional]",
            r"delete HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13 [optional]",
            "remove logon startup [optional]",
            r"delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13 [optional]",
            r"remove C:\Program Files\RADAR-13 [optional]",
            r"keep data C:\ProgramData\RADAR-13 [optional]",
        ])
    );
    ops.clear_calls();
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(executed(&out), printed_plan(&out));
    assert!(out.contains(r"kept: C:\ProgramData\RADAR-13"), "{out}");
    let world = ops.world();
    assert_eq!(world.service, None);
    assert!(!world.exists(&path(PROGRAM)));
    assert!(world.exists(&path(DATA).join("data")) && world.exists(&path(DATA).join("anchor")));
    assert_eq!(world.reg(RUN_KEY, RUN_VALUE), None);
    assert!(!world.registry.contains_key(&UNINSTALL_KEY.to_lowercase()));
    assert!(!world.registry.contains_key(&EVENT_SOURCE_KEY.to_lowercase()));
    let changes = ops.changes();
    let ask = changes.iter().position(|change| change.contains("scan-events disable")).expect("asked");
    let stop = changes.iter().position(|change| change.starts_with("stop_service")).expect("stopped");
    assert!(ask < stop, "the running service clears its setting before it stops");
    assert!(log_text(&world).contains("uninstall end: done"));
}

#[test]
fn uninstall_remove_data_deletes_the_data_root() {
    let ops = installed("v1");
    let plan = uninstall_plan(&ops, true);
    assert_eq!(labels(&plan).last().map(String::as_str), Some(r"remove data C:\ProgramData\RADAR-13 [optional]"));
    ops.clear_calls();
    let (code, out, _) = run(&ops, &["uninstall", "--remove-data"]);
    assert_eq!(code, 0, "{out}");
    let world = ops.world();
    assert!(!world.exists(&path(DATA)), "the data root and the log are gone");
    let changes = ops.changes();
    let take = changes.iter().position(|change| change == &format!("take_tree {DATA}")).expect("take");
    let remove = changes.iter().position(|change| change == &format!("remove_tree {DATA}")).expect("remove");
    assert!(take < remove, "the service's files are taken over before the removal");
    assert!(out.contains("setup log: not written") && out.contains("shown here only"), "{out}");
}

#[test]
fn uninstall_with_the_service_stopped_does_not_start_it() {
    let ops = installed("v1");
    ops.edit(|world| {
        if let Some(service) = world.service.as_mut() {
            service.run = ServiceRun::Stopped;
        }
    });
    let plan = uninstall_plan(&ops, false);
    assert_eq!(
        labels(&plan),
        strings(&[
            "check elevated administrator: passed",
            "check the service name: passed",
            "delete the service [optional]",
            "purge the filtering-platform objects [optional]",
            r"delete HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13 [optional]",
            "remove logon startup [optional]",
            r"delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13 [optional]",
            r"remove C:\Program Files\RADAR-13 [optional]",
            r"keep data C:\ProgramData\RADAR-13 [optional]",
        ])
    );
    assert!(plan.notes.iter().any(|note| note.contains("0x20")), "{:?}", plan.notes);
    ops.clear_calls();
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 0, "{out}");
    let changes = ops.changes();
    assert!(!changes.iter().any(|change| change.starts_with("start_service") || change.starts_with("ask_service")));
    assert_eq!(ops.world().service, None);
}

#[test]
fn uninstall_from_the_installed_copy_removes_the_running_installer_at_restart() {
    let ops = installed("v1");
    ops.edit(|world| {
        world.own_exe = path(PROGRAM).join("radar13-setup.exe");
        world.in_use.insert(r13_setup::fake::key(&world.own_exe.clone()));
    });
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 0, "an optional step that leaves files for the restart is still done: {out}");
    assert!(out.contains("2 item(s) in use are deleted at the next restart"), "{out}");
    let world = ops.world();
    let tomb = path(&format!("{PROGRAM}.removed-1"));
    assert_eq!(world.at_reboot, vec![tomb.join("1-radar13-setup.exe"), tomb]);
    assert!(!world.exists(&path(PROGRAM)), "the program folder is free at once");
}

/// A reinstall before the restart: the restart deletes only the moved-aside
/// files, never the new program folder (the paths in the restart list are
/// not the program folder's).
#[test]
fn a_reinstall_before_the_restart_is_not_deleted_by_it() {
    let ops = installed("v1");
    ops.edit(|world| {
        world.own_exe = path(PROGRAM).join("radar13-setup.exe");
        world.in_use.insert(r13_setup::fake::key(&world.own_exe.clone()));
    });
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 0, "{out}");
    ops.edit(|world| {
        world.own_exe = path(PACKAGE_DIR).join("radar13-setup.exe");
        world.in_use.clear();
    });
    let (code, out, err) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}{err}");
    let world = ops.world();
    assert!(
        world.at_reboot.iter().all(|pending| !r13_setup::ops::is_at_or_below(pending, &path(PROGRAM))),
        "{:?}",
        world.at_reboot
    );
    // The restart: everything in the list goes.
    ops.edit(|world| {
        for pending in std::mem::take(&mut world.at_reboot) {
            world.files.remove(&r13_setup::fake::key(&pending));
            world.dirs.remove(&r13_setup::fake::key(&pending));
        }
    });
    let world = ops.world();
    assert_eq!(world.content(&path(PROGRAM).join("radar13-service.exe")), Some(&b"service v1"[..]));
    assert_eq!(world.content(&path(PROGRAM).join("radar13-setup.exe")), Some(&b"installer program"[..]));
}

/// Entries of the restart list below the program folder (left by an older
/// uninstall or by a file that could not be moved) would delete the new
/// files at the restart: the install refuses until the computer restarted.
#[test]
fn an_install_over_pending_restart_deletions_is_refused() {
    let ops = fresh();
    ops.edit(|world| world.at_reboot.push(path(PROGRAM).join("radar13-service.exe")));
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "restart");

    let ops = fresh();
    ops.edit(|world| world.pending_incomplete = true);
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "restart");
}

/// A file that cannot even be moved aside stays at its path until the
/// restart; the uninstall says so and the next install is refused.
#[test]
fn a_file_that_cannot_be_moved_keeps_its_folder_until_the_restart() {
    let ops = installed("v1");
    ops.edit(|world| {
        let held = r13_setup::fake::key(&path(PROGRAM).join("radar13.exe"));
        world.in_use.insert(held.clone());
        world.unmovable.insert(held);
    });
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 0, "{out}");
    let world = ops.world();
    assert!(world.at_reboot.contains(&path(PROGRAM).join("radar13.exe")), "{:?}", world.at_reboot);
    assert!(world.at_reboot.contains(&path(PROGRAM)), "{:?}", world.at_reboot);
    ops.edit(|world| {
        world.in_use.clear();
        world.unmovable.clear();
    });
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "restart");
}

/// A window host that ignores the exit message keeps its file in use; the
/// upgrade still finishes and the old file goes at the restart.
#[test]
fn a_window_host_that_does_not_exit_is_reported() {
    let ops = installed("v2");
    ops.edit(|world| {
        world.hosts_running = 1;
        world.hosts_in_this_session = 1;
        world.hosts_cooperate = false;
        world.in_use.insert(r13_setup::fake::key(&path(PROGRAM).join("radar13.exe")));
    });
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 asked, 1 still running"), "{out}");
    assert!(ops.world().at_reboot.iter().any(|pending| pending.ends_with("1-radar13.exe")));
}

/// The service manager starts the old program again right after the stop
/// (its image path still reads like the new one): the final start stops it
/// first, so the new program runs.
#[test]
fn an_old_program_started_again_after_the_stop_is_replaced_at_the_final_start() {
    let ops = installed("v2");
    ops.edit(|world| world.restart_old_after_stop = Some(path(PROGRAM).join("radar13-service.exe")));
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("an old program was running"), "{out}");
    let stops = ops.changes().iter().filter(|change| change.starts_with("stop_service")).count();
    assert_eq!(stops, 2, "the upgrade's stop and the stop before the final start");
    let world = ops.world();
    assert_eq!(world.service.map(|service| service.run), Some(ServiceRun::Running));
    assert_eq!(world.service_image, Some(path(PROGRAM).join("radar13-service.exe")));
}

/// A failed stop during an uninstall: the program folder and the Apps &
/// Features entry stay (the service still runs the program), everything
/// else that does not depend on it goes on.
#[test]
fn an_uninstall_whose_stop_fails_keeps_the_program_folder() {
    let ops = installed("v1");
    ops.fail_once("stop_service", "RADAR13");
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("skipped: the service did not stop"), "{out}");
    let world = ops.world();
    assert!(world.exists(&path(PROGRAM).join("radar13-service.exe")), "the program folder is kept");
    assert!(world.registry.contains_key(&UNINSTALL_KEY.to_lowercase()), "the entry to uninstall again is kept");
    let changes = ops.changes();
    assert!(!changes.iter().any(|change| change == &format!("remove_tree {PROGRAM}")), "{changes:?}");
}

/// The rollback of an upgrade whose stop failed starts the service again:
/// a stop that timed out may have stopped it after all.
#[test]
fn a_failed_stop_of_an_upgrade_is_undone_by_a_start() {
    let ops = installed("v2");
    ops.fail_once("stop_service", "RADAR13");
    let (code, out, _) = run(&ops, &["install", "--source", PACKAGE_DIR]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FAILED 9/19"), "{out}");
    assert!(out.contains("rollback 9:") && out.contains("start the service"), "{out}");
    assert_eq!(ops.world().service.map(|service| service.run), Some(ServiceRun::Running));
}

/// `--remove-data` with the service stopped and a saved original of the
/// event-scan setting: the data that proves what RADAR-13 changed is kept.
#[test]
fn remove_data_keeps_the_saved_original_when_the_service_cannot_restore_it() {
    let ops = installed("v1");
    ops.edit(|world| {
        if let Some(service) = world.service.as_mut() {
            service.run = ServiceRun::Stopped;
        }
        world.add_file(&path(DATA).join("data").join(layout::SYSTEM_SETTINGS_FILE), br#"{"original":"0x0000000f"}"#);
    });
    let plan = uninstall_plan(&ops, true);
    assert_eq!(labels(&plan).last().map(String::as_str), Some(r"keep data C:\ProgramData\RADAR-13 [optional]"));
    assert!(plan.notes.iter().any(|note| note.contains("original value 0x0000000f")), "{:?}", plan.notes);
    assert!(plan.notes.iter().any(|note| note.contains("--remove-data while its service runs")), "{:?}", plan.notes);
    let (code, out, _) = run(&ops, &["uninstall", "--remove-data"]);
    assert_eq!(code, 0, "{out}");
    assert!(ops.world().exists(&path(DATA).join("data").join(layout::SYSTEM_SETTINGS_FILE)));
}

/// A user-owned entry or a link below the data root is refused before
/// anything is changed: the service would otherwise trust it.
#[test]
fn an_untrusted_entry_below_the_data_root_is_refused() {
    let ops = fresh();
    ops.edit(|world| {
        world.add_dir(&path(DATA), Owner::Administrators);
        world.add_dir(&path(DATA).join("data"), Owner::Administrators);
        let planted = path(DATA).join("data").join("planted.json");
        world.add_file(&planted, b"{}");
        world.untrusted.insert(r13_setup::fake::key(&planted));
    });
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "planted.json");
}

/// A start-menu folder that is not the trusted machine-wide one: the link
/// is not removed by the uninstall (a note says so).
#[test]
fn an_untrusted_start_menu_folder_is_left_alone() {
    let ops = installed("v1");
    ops.edit(|world| {
        let link = world.folders.common_programs.join(layout::START_MENU_LINK);
        world.add_file(&link, b"link");
    });
    let plan = uninstall_plan(&ops, false);
    assert!(labels(&plan).iter().any(|label| label.contains("RADAR-13.lnk")), "the trusted folder's link goes");

    ops.edit(|world| {
        let elsewhere = path(r"D:\elsewhere\Programs");
        world.add_dir(&path(r"D:\elsewhere"), Owner::Other);
        world.add_dir(&elsewhere, Owner::Other);
        world.add_file(&elsewhere.join(layout::START_MENU_LINK), b"link");
        world.folders.common_programs = elsewhere;
    });
    let plan = uninstall_plan(&ops, false);
    assert!(!labels(&plan).iter().any(|label| label.contains(".lnk")), "{:?}", labels(&plan));
    assert!(plan.notes.iter().any(|note| note.contains("Start-menu folder resolved")), "{:?}", plan.notes);
}

/// The package changed between the plan and the copy: the copy refuses and
/// the install is rolled back.
#[test]
fn a_file_changed_after_the_check_is_not_copied() {
    for swapped in [path(PACKAGE_DIR).join("payload").join("radar13.exe"), path(PACKAGE_DIR).join("radar13-setup.exe")]
    {
        let ops = fresh();
        let (facts, plan) = app::prepare_install(&ops, Some(PathBuf::from(PACKAGE_DIR)), None).expect("facts");
        assert_eq!(plan.refusal, None);
        assert_eq!(ops.world().own_exe, path(PACKAGE_DIR).join("radar13-setup.exe"), "the installer runs from there");
        ops.edit(|world| world.add_file(&swapped, b"swapped after the check"));
        let mut lines = Vec::new();
        let outcome = r13_setup::exec::execute(&ops, &plan, &facts.layout.setup_log, false, &mut |line| {
            lines.push(line.to_string())
        });
        let text = lines.join("\n");
        assert!(text.contains("changed after it was checked"), "{}: {text}", swapped.display());
        assert_eq!(outcome.status, r13_setup::exec::RunStatus::RolledBack, "{text}");
        let world = ops.world();
        assert!(!world.exists(&path(PROGRAM)) && !world.exists(&path(STAGING)), "nothing of the package is installed");
    }
}

/// The window host's exit message and window class are the ones the
/// installer posts to: both sides name the same strings.
#[test]
fn the_exit_message_is_shared_with_the_window_host() {
    let host = include_str!("../../r13-ui/src/app.rs");
    assert!(
        host.contains(&format!("pub const EXIT_MESSAGE_NAME: &str = \"{}\";", layout::WINDOW_EXIT_MESSAGE)),
        "r13-ui names another exit message"
    );
    let window = include_str!("../../r13-ui/src/win.rs");
    assert!(window.contains(&format!("w!(\"{}\")", layout::WINDOW_CLASS)), "r13-ui registers another window class");
}

#[test]
fn uninstall_without_a_purge_finishes_with_a_warning() {
    let ops = installed("v1");
    ops.edit(|world| world.wfp = None);
    let (code, out, _) = run(&ops, &["uninstall"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("warning 6/11: not available"), "{out}");
    assert!(out.contains("Result: uninstall done with warnings."), "{out}");
    assert!(!ops.world().exists(&path(PROGRAM)), "the steps after the warning ran");
}

#[test]
fn dry_runs_print_the_plan_of_the_real_run_and_change_nothing() {
    for args in
        [&["install", "--source", PACKAGE_DIR, "--scan-events", "on"][..], &["install", "--source", PACKAGE_DIR][..]]
    {
        let dry = fresh();
        let before = dry.world();
        let mut dry_args = args.to_vec();
        dry_args.push("--dry-run");
        let (code, dry_out, _) = run(&dry, &dry_args);
        assert_eq!(code, 0, "{dry_out}");
        assert!(dry_out.contains("(dry run: nothing is changed)"));
        assert!(dry.changes().is_empty(), "a dry run calls no change: {:?}", dry.changes());
        assert_eq!(dry.world(), before);
        let real = fresh();
        let (_, real_out, _) = run(&real, args);
        assert_eq!(printed_plan(&dry_out), executed(&real_out), "{args:?}");
    }
    for remove_data in [false, true] {
        let dry = installed("v1");
        let before = dry.world();
        let mut args = vec!["uninstall", "--dry-run"];
        if remove_data {
            args.push("--remove-data");
        }
        let (code, dry_out, _) = run(&dry, &args);
        assert_eq!(code, 0, "{dry_out}");
        assert!(dry.changes().is_empty());
        assert_eq!(dry.world(), before);
        let real = installed("v1");
        let real_args: Vec<&str> = args.iter().copied().filter(|arg| *arg != "--dry-run").collect();
        let (_, real_out, _) = run(&real, &real_args);
        assert_eq!(printed_plan(&dry_out), executed(&real_out));
    }
}

#[test]
fn status_changes_nothing() {
    let ops = installed("v1");
    let before = ops.world();
    let (code, out, _) = run(&ops, &["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("service RADAR13: running, RADAR-13's; configuration matches this installer's"), "{out}");
    assert!(out.contains("GPL-3.0-or-later") && out.contains("NO WARRANTY"));
    assert!(ops.changes().is_empty());
    assert_eq!(ops.world(), before);
}

/// Refusals: the plan ends after the checks and nothing at all is changed,
/// not even the setup log.
fn assert_refused(ops: &RecordingOps, args: &[&str], reason: &str) {
    let before = ops.world();
    ops.clear_calls();
    let (code, out, _) = run(ops, args);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Refused:") && out.contains(reason), "{reason}: {out}");
    assert!(out.contains("Nothing was changed."), "{out}");
    assert!(ops.changes().is_empty(), "{:?}", ops.changes());
    assert_eq!(ops.world(), before);
}

#[test]
fn refusals_change_nothing() {
    let ops = fresh();
    ops.edit(|world| world.elevated = false);
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "run it as administrator");
    assert_refused(&ops, &["uninstall"], "run it as administrator");

    let ops = fresh();
    ops.edit(|world| world.add_file(&path(PACKAGE_DIR).join("payload").join("version.dll"), b"planted"));
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "not in payload.sha256: version.dll");

    let ops = fresh();
    ops.edit(|world| world.add_file(&path(PACKAGE_DIR).join("payload").join("radar13.exe"), b"changed"));
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "differ from payload.sha256: radar13.exe");

    let ops = fresh();
    ops.edit(|world| world.add_dir(&path(DATA), Owner::Other));
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "not owned by SYSTEM or Administrators");

    let ops = fresh();
    ops.edit(|world| {
        world.add_dir(&path(PROGRAM), Owner::Administrators);
        if let Some(dir) = world.dirs.get_mut(&r13_setup::fake::key(&path(PROGRAM))) {
            dir.link = true;
        }
    });
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], r"C:\Program Files\RADAR-13 is a link");

    let ops = installed("v1");
    ops.edit(|world| {
        if let Some(service) = world.service.as_mut() {
            service.config.binary_path = r#""C:\Tools\other.exe" run"#.to_string();
        }
    });
    assert_refused(&ops, &["install", "--source", PACKAGE_DIR], "it is not touched");
    assert_refused(&ops, &["uninstall"], "it is not touched");

    let ops = fresh();
    assert_refused(&ops, &["install", "--source", r"D:\elsewhere"], "payload.sha256 could not be read");
}

#[test]
fn the_default_source_is_the_installers_folder() {
    let ops = fresh();
    let (code, out, _) = run(&ops, &["install", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(r"from D:\pkg\RADAR-13\payload"), "{out}");
    assert!(ops.read_file(Path::new(r"D:\pkg\RADAR-13\payload.sha256"), 1 << 20).is_ok());
}

#[test]
fn usage_errors_exit_with_2_and_change_nothing() {
    let ops = fresh();
    for args in [&["install", "--source", "relative"][..], &["remove"][..], &["install", "--scan-events", "yes"][..]] {
        let (code, out, err) = run(&ops, args);
        assert_eq!(code, 2, "{args:?}");
        assert!(out.is_empty() && err.contains("USAGE"), "{err}");
    }
    assert!(ops.calls().is_empty(), "the computer is not even asked");
    let (code, out, _) = run(&ops, &["help"]);
    assert_eq!(code, 0);
    assert!(out.contains(layout::LICENCE_SPDX));
}
