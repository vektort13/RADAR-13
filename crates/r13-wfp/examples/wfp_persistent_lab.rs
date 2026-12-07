//! Lab experiment: persistent filters of the Lab object set outlive the
//! process that added them, keep blocking, coexist with a Dev session, and are
//! removed completely by a purge.
//!
//! One binary, four roles:
//!
//! * no arguments (optionally `--out <file>`, `--sim <r13-sim.exe>`): the
//!   **parent**. Runs the phases below in one foreground run with a timeout
//!   on every child, then purges the Lab set again whatever happened, and
//!   prints one JSON document. Needs an elevated administrator.
//! * `hold-lab-block <exe>`: the **owner**. Opens a session of the Lab set,
//!   blocks `<exe>` with `Engine::set_blocked_apps`, prints the filter ids as
//!   one JSON line and waits until it is killed (or its stdin closes).
//! * `count`: prints the number of objects of each RADAR-13 object set (Dev,
//!   Installed, Lab), seen from a fresh session. Changes nothing.
//! * `purge-lab`: purges the Lab set from a fresh session and prints the
//!   result and the Lab count afterwards. Exit code 0 only when nothing of the
//!   Lab set is left.
//!
//! The blocked program is the simulator `r13-sim` (`net-connect`), built into
//! the same target directory as this example (or given with `--sim`). The
//! parent copies it twice into `<target>/tmp/wfp-persistent-lab/`: one copy is
//! blocked by the Lab set, the other by a Dev session, so each block has its
//! own application identifier. The Lab set refuses any executable outside a
//! `target` directory, so nothing else can be restricted.
//!
//! Phases:
//!
//! * A  counts per object set before anything is added; a Lab session refuses
//!   to block an executable outside `target` (before any engine change).
//! * B  baseline: both copies connect to a listener of the parent on
//!   127.0.0.1.
//! * C  the owner blocks the Lab copy: 4 persistent filters, a persistent
//!   provider and sublayer; the Lab copy's connect is refused (`WSAEACCES`).
//! * D  the owner is **killed** (no clean-up code runs). A fresh session
//!   finds the same 4 filters, still persistent; the Lab copy's connect is
//!   still refused, at once and again a second later.
//! * E  a Dev (dynamic) session blocks the Dev copy while the Lab objects
//!   exist: both sets are in force side by side; the Dev session cannot
//!   delete a Lab filter and cannot purge; when it ends, its objects vanish
//!   and the Lab objects stay. Skipped when Dev objects existed before the
//!   run (a developer service is running; its session is never disturbed).
//! * F  a new Lab session adopts the objects: the same request changes
//!   nothing. Another Lab session deletes one filter behind its back; the
//!   next request reports the drift and repairs it. The identifier rebuilt
//!   from the NT path of the set's filters in the store
//!   (`AppId::from_nt_path`, what the service uses to keep the filter of a
//!   path that does not resolve for a while) equals the resolver's: that
//!   request changes nothing.
//! * U  (between F and G) a user scope (`Engine::set_blocked` with
//!   `BlockTarget::for_user`). A new Lab session scopes the Lab copy's block
//!   to the running user: the 4 machine-wide filters are replaced by 4
//!   persistent filters that carry the user condition too, and the first
//!   call's drift says so (the store against the request); the Lab copy,
//!   started by the running user, is refused. A further new session with the
//!   same target adopts them unchanged, so (application, user) is the
//!   identity of a stored filter. Scoped to `S-1-5-19` (Local Service, an
//!   account no process of this run has; no account is created) the Lab copy
//!   connects; scoped to the running user again it is refused, and phase G
//!   purges those 4 filters.
//! * G  `purge(Lab)`: every filter, then the sublayer, then the provider; a
//!   fresh session counts zero Lab objects; the Lab copy connects again; a
//!   second purge does nothing.
//! * H  counts per object set after the run: Installed unchanged (0), Lab 0,
//!   Dev as before.
//!
//! What it changes on the machine: only objects of the Lab set (provider,
//! sublayer, filters for the Lab copy) and, in phase E, dynamic objects of a
//! Dev session that end with it. No engine option, no other object. The only
//! traffic is the simulator copies connecting to the parent on 127.0.0.1.
//!
//! The report is meant to be stored in the repository: every path in it is
//! relative to the repository root, it holds no process id and no account
//! SID of this computer (the running user's appears as `this-user`), and a
//! guard refuses to print or write it otherwise (see the privacy section
//! below).

use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use r13_wfp::{
    AppId, BlockTarget, BlockTargetName, Engine, FilterId, ObjectFate, OwnObjects, UserSid, WfpError, WfpMode, purge,
};
use serde_json::{Map, Value, json};

/// Timeout of one simulated connect, and the simulator's own time limit.
const SIM_CONNECT_TIMEOUT_MS: u32 = 2_000;
const SIM_TIME_LIMIT_MS: u32 = 3_000;
/// Upper bound for one child process (a simulator run, the owner's start-up).
const CHILD_TIMEOUT: Duration = Duration::from_secs(15);
/// Wait before the second connect after the owner was killed.
const SETTLE: Duration = Duration::from_millis(1_000);
const WSAEACCES: u64 = 10013;
const EXPERIMENT: &str = "wfp-persistent-lab";
/// Phase U's "another user": NT AUTHORITY\LOCAL SERVICE. No process of this
/// run has it; no account is created.
const OTHER_USER: &str = "S-1-5-19";
/// What the running user's SID becomes in the report.
const THIS_USER: &str = "this-user";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    let code = match args.first().map(String::as_str) {
        Some("hold-lab-block") => role_hold_lab_block(rest),
        Some("count") => role_count(),
        Some("purge-lab") => role_purge_lab(),
        _ => role_parent(&args),
    };
    std::process::exit(code);
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

// ----------------------------------------------------------------- counts --

/// The objects of one set, as numbers.
fn summary(objects: &OwnObjects) -> Value {
    json!({
        "total": objects.count(),
        "provider": objects.provider_present,
        "provider_persistent": objects.provider_persistent,
        "sublayer": objects.sublayer_present,
        "sublayer_persistent": objects.sublayer_persistent,
        "filters": objects.filters.len(),
        "persistent_filters": objects.filters.iter().filter(|filter| filter.persistent).count(),
    })
}

/// Objects of every set, seen from a fresh session (of the Lab set, which
/// adds nothing by being opened).
fn counts() -> Result<Value, String> {
    let engine = Engine::open(WfpMode::Lab).map_err(text)?;
    let mut out = Map::new();
    for mode in WfpMode::ALL {
        out.insert(mode.as_str().into(), summary(&engine.objects_of(mode).map_err(text)?));
    }
    Ok(Value::Object(out))
}

fn total(counts: &Value, mode: WfpMode) -> u64 {
    counts[mode.as_str()]["total"].as_u64().unwrap_or(u64::MAX)
}

fn role_count() -> i32 {
    match counts() {
        Ok(counts) => {
            println!("{}", json!({ "counts": counts }));
            0
        }
        Err(error) => {
            println!("{}", json!({ "error": error }));
            1
        }
    }
}

fn role_purge_lab() -> i32 {
    let run = || -> Result<(Value, bool), String> {
        let purged = purge(WfpMode::Lab).map_err(text)?;
        let after = counts()?;
        let clean = purged.nothing_left() && total(&after, WfpMode::Lab) == 0;
        Ok((json!({ "purged": purged, "counts_after": after }), clean))
    };
    match run() {
        Ok((report, clean)) => {
            println!("{report}");
            if clean { 0 } else { 2 }
        }
        Err(error) => {
            println!("{}", json!({ "error": error }));
            1
        }
    }
}

// ------------------------------------------------------------------ owner --

fn role_hold_lab_block(args: &[String]) -> i32 {
    let Some(path) = args.first() else {
        eprintln!("usage: hold-lab-block <exe>");
        return 64;
    };
    let run = || -> Result<(Engine, Value), String> {
        let app = AppId::from_file(path).map_err(text)?;
        let engine = Engine::open(WfpMode::Lab).map_err(text)?;
        let started = Instant::now();
        let change = engine.set_blocked_apps(std::slice::from_ref(&app)).map_err(text)?;
        let took = micros(started.elapsed());
        let ids: Vec<FilterId> =
            change.blocked.apps().first().map(|app| app.filters.all().to_vec()).unwrap_or_default();
        let reply = json!({
            "outcome": "ok",
            "filter_ids": ids,
            "filters_added": change.filters_added,
            "drift": change.drift,
            "set_blocked_apps_us": took,
        });
        Ok((engine, reply))
    };
    match run() {
        Ok((_engine, reply)) => {
            // No process id: the reply ends up in a repository file.
            println!("{reply}");
            // Hold the session until the parent kills this process (or closes
            // our stdin: then the session closes normally, which for the Lab
            // set deletes nothing either).
            let mut sink = String::new();
            let _ = std::io::stdin().read_line(&mut sink);
            0
        }
        Err(error) => {
            println!("{}", json!({ "outcome": "error", "error": error }));
            1
        }
    }
}

// ----------------------------------------------------------------- parent --

/// Kills and reaps a child process when dropped, so no role outlives the run.
struct ChildGuard(Child);

impl ChildGuard {
    /// Kills the process (`TerminateProcess`: no clean-up code runs in it)
    /// and waits for it to end.
    fn kill_now(&mut self) -> std::io::Result<ExitStatus> {
        self.0.kill()?;
        self.0.wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The owner role, running.
struct Owner {
    child: ChildGuard,
    /// Kept open: closing it would end the owner normally.
    _stdin: ChildStdin,
}

fn spawn_owner(exe: &Path, blocked: &Path) -> Result<(Owner, Value), String> {
    let mut child = Command::new(exe)
        .arg("hold-lab-block")
        .arg(blocked)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(text)?;
    let stdin = child.stdin.take().ok_or("owner without stdin")?;
    let stdout = child.stdout.take().ok_or("owner without stdout")?;
    let child = ChildGuard(child);
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = sender.send(line);
    });
    let line = receiver.recv_timeout(CHILD_TIMEOUT).map_err(|_| "the owner did not answer in time".to_string())?;
    let reply: Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("owner reply is not JSON ({e}): {line}"))?;
    Ok((Owner { child, _stdin: stdin }, reply))
}

/// One `r13-sim net-connect` run against `target`, with a timeout. Only the
/// outcome is kept: the simulator's report also holds its process id.
fn sim_connect(sim: &Path, target: SocketAddr) -> Result<Value, String> {
    let started = Instant::now();
    let mut child = Command::new(sim)
        .args(["net-connect", "--addr", &target.ip().to_string(), "--port", &target.port().to_string()])
        .args(["--timeout-ms", &SIM_CONNECT_TIMEOUT_MS.to_string()])
        .args(["--time-limit-ms", &SIM_TIME_LIMIT_MS.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(text)?;
    let stdout = child.stdout.take().ok_or("simulator without stdout")?;
    let mut child = ChildGuard(child);
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut output = String::new();
        let _ = BufReader::new(stdout).read_to_string(&mut output);
        let _ = sender.send(output);
    });
    let output =
        receiver.recv_timeout(CHILD_TIMEOUT).map_err(|_| "the simulator did not finish in time".to_string())?;
    let exit_code = child.0.wait().map_err(text)?.code();
    let wall = started.elapsed();
    let report: Value =
        serde_json::from_str(output.trim()).map_err(|e| format!("simulator output is not JSON ({e})"))?;
    let step = &report["steps"][0];
    let ok = step["ok"].as_bool();
    let last_error = step["last_error"].as_u64();
    let outcome = match (ok, last_error) {
        (Some(true), _) => "connected",
        (Some(false), Some(WSAEACCES)) => "refused_wsaeacces",
        (Some(false), _) => "failed_otherwise",
        (None, _) => "no_step",
    };
    Ok(json!({
        "outcome": outcome,
        "last_error": last_error,
        "connect_elapsed_ms": step["result"]["elapsed_ms"],
        "process_wall_ms": u64::try_from(wall.as_millis()).unwrap_or(u64::MAX),
        "exit_code": exit_code,
    }))
}

fn connected(result: &Value) -> bool {
    result["outcome"] == "connected"
}

fn refused(result: &Value) -> bool {
    result["outcome"] == "refused_wsaeacces"
}

/// A copy of the simulator under the target directory, deleted when dropped.
struct SimCopy(PathBuf);

impl SimCopy {
    fn new(sim: &Path, directory: &Path, name: &str) -> Result<SimCopy, String> {
        std::fs::create_dir_all(directory).map_err(text)?;
        let path = directory.join(name);
        std::fs::copy(sim, &path).map_err(|e| format!("could not copy the simulator to {}: {e}", path.display()))?;
        Ok(SimCopy(path))
    }

    fn app(&self) -> Result<AppId, String> {
        AppId::from_file(&self.0).map_err(text)
    }
}

impl Drop for SimCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Checks(Vec<Value>);

impl Checks {
    fn add(&mut self, name: &str, pass: bool, detail: Value) -> bool {
        self.0.push(json!({ "check": name, "pass": pass, "detail": detail }));
        pass
    }

    fn all_pass(&self) -> bool {
        !self.0.is_empty() && self.0.iter().all(|check| check["pass"] == true)
    }
}

/// Everything the run has found so far; survives a phase that fails.
struct Run {
    checks: Checks,
    timings_us: Map<String, Value>,
    phases: Map<String, Value>,
    objects_added: Vec<Value>,
    notes: Vec<String>,
}

impl Run {
    fn time(&mut self, name: &str, duration: Duration) {
        self.timings_us.insert(name.into(), json!(micros(duration)));
    }
}

/// `<target>/debug` (or `release`) of this executable, and `<target>`.
fn target_dirs() -> Result<(PathBuf, PathBuf), String> {
    let exe = std::env::current_exe().map_err(text)?;
    let profile = exe
        .ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "debug" || name == "release"))
        .ok_or("this example does not run from a cargo target directory")?;
    let target = profile.parent().ok_or("no target directory")?;
    Ok((profile.to_path_buf(), target.to_path_buf()))
}

fn role_parent(args: &[String]) -> i32 {
    let value_of = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).map(PathBuf::from);
    let out = value_of("--out");
    let sim = value_of("--sim");
    let mut run = Run {
        checks: Checks(Vec::new()),
        timings_us: Map::new(),
        phases: Map::new(),
        objects_added: Vec::new(),
        notes: Vec::new(),
    };
    let os = Command::new("cmd")
        .args(["/c", "ver"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default();
    let started = Instant::now();
    let outcome = run_phases(&mut run, sim);
    let total_run = started.elapsed();

    // Whatever happened above (every guard of the phases is dropped by now):
    // purge the Lab set once more and count from a fresh session.
    let cleanup = match purge(WfpMode::Lab).map_err(text).and_then(|purged| Ok((purged, counts()?))) {
        Ok((purged, after)) => {
            let lab = total(&after, WfpMode::Lab);
            run.checks.add(
                "final_purge_leaves_zero_lab_objects",
                lab == 0,
                json!({ "final_purge": purged, "lab_objects_after": lab }),
            );
            json!({ "purged": purged, "counts_after": after })
        }
        Err(error) => {
            run.checks.add("final_purge_leaves_zero_lab_objects", false, json!({ "error": error }));
            json!({ "error": error })
        }
    };

    let pass = outcome.is_ok() && run.checks.all_pass();
    let mut report = json!({
        "experiment": EXPERIMENT,
        "os": os,
        "verdict": if pass { "pass" } else { "fail" },
        "error": outcome.err(),
        "checks": run.checks.0,
        "timings_us": run.timings_us,
        "total_run_ms": u64::try_from(total_run.as_millis()).unwrap_or(u64::MAX),
        "phases": run.phases,
        "objects_added": run.objects_added,
        "final_cleanup": cleanup,
        "notes": run.notes,
        "not_measured": [
            "a restart of the Base Filtering Engine or of Windows with Lab objects present (documented to keep persistent objects; not performed on this computer)",
            "the interval during boot before the engine has loaded its store (no boot-time filters are used)",
            "the Installed object set (never written by this experiment)",
            "UDP and non-loopback traffic",
        ],
    });

    let Some(tail) = repository_tail() else {
        eprintln!("the repository root has no drive letter; refusing to write a report that may hold absolute paths");
        return 4;
    };
    let me = UserSid::of_current_process().ok();
    if let Some(me) = &me {
        replace_text(&mut report, me.as_str(), THIS_USER);
    }
    make_paths_relative(&mut report, &tail);
    let leaks = private_report(&report, &tail, me.as_ref());
    if !leaks.is_empty() {
        // Only where, never what: the values are what must not be shown.
        eprintln!("privacy guard: the report still holds private data at {leaks:?}; nothing was written");
        return 4;
    }
    let rendered = serde_json::to_string_pretty(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
    println!("{rendered}");
    if let Some(path) = out
        && let Err(error) = std::fs::write(&path, format!("{rendered}\n"))
    {
        eprintln!("could not write {}: {error}", path.display());
        return 3;
    }
    if pass { 0 } else { 2 }
}

/// Phases A to H. Every guard (copies, owner, sessions) is local, so all of
/// them are dropped when this returns, also on an early error.
fn run_phases(run: &mut Run, sim: Option<PathBuf>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(text)?;
    let (profile, target) = target_dirs()?;
    let sim = sim.unwrap_or_else(|| profile.join("r13-sim.exe"));
    if !sim.is_file() {
        return Err(format!(
            "simulator not found at {}; build it into this target directory first (cargo build -p r13-sim)",
            sim.display()
        ));
    }

    // ---- A: counts before; the Lab guard.
    let before = counts()?;
    run.phases.insert("counts_before".into(), before.clone());
    let lab_before = total(&before, WfpMode::Lab);
    let dev_before = total(&before, WfpMode::Dev);
    run.checks.add(
        "installed_set_is_empty_before",
        total(&before, WfpMode::Installed) == 0,
        before[WfpMode::Installed.as_str()].clone(),
    );
    if !run.checks.add("lab_set_is_empty_before", lab_before == 0, before[WfpMode::Lab.as_str()].clone()) {
        let purged = purge(WfpMode::Lab).map_err(text)?;
        run.notes.push("Lab objects were found before the run (an interrupted earlier run) and purged first".into());
        run.phases.insert("leftovers_purged".into(), json!(purged));
    }

    let directory = target.join("tmp").join(EXPERIMENT);
    let lab_copy = SimCopy::new(&sim, &directory, "r13-sim-lab.exe")?;
    let dev_copy = SimCopy::new(&sim, &directory, "r13-sim-dev.exe")?;
    let lab_app = lab_copy.app()?;
    let dev_app = dev_copy.app()?;
    run.phases.insert(
        "programs".into(),
        json!({ "lab_blocked": lab_app.nt_path(), "dev_blocked": dev_app.nt_path(), "simulator": sim.display().to_string() }),
    );

    if let Ok(outside) = std::env::var("ComSpec").map_err(text).and_then(|path| AppId::from_file(path).map_err(text)) {
        let engine = Engine::open(WfpMode::Lab).map_err(text)?;
        let refused = engine.set_blocked_apps(&[lab_app.clone(), outside]);
        let lab_after = engine.objects_of(WfpMode::Lab).map_err(text)?.count();
        run.checks.add(
            "lab_set_refuses_an_executable_outside_target",
            matches!(refused, Err(WfpError::LabAppRefused { .. })) && lab_after == 0,
            json!({ "result": refused.as_ref().map(|_| "accepted").map_err(text), "lab_objects_after": lab_after }),
        );
    } else {
        run.notes.push("no executable outside the target directory was found to test the Lab guard live".into());
    }

    // ---- B: baseline.
    let listener = TcpListener::bind("127.0.0.1:0").map_err(text)?;
    let address = listener.local_addr().map_err(text)?;
    let baseline_lab = sim_connect(&lab_copy.0, address)?;
    let baseline_dev = sim_connect(&dev_copy.0, address)?;
    run.checks.add(
        "baseline_both_copies_connect",
        connected(&baseline_lab) && connected(&baseline_dev),
        json!({ "lab_copy": baseline_lab, "dev_copy": baseline_dev }),
    );

    // ---- C: the owner blocks the Lab copy.
    let spawned = Instant::now();
    let (mut owner, reply) = spawn_owner(&exe, &lab_copy.0)?;
    run.time("owner_start_to_reply", spawned.elapsed());
    run.phases.insert("owner_reply".into(), reply.clone());
    let owner_ids: Vec<u64> =
        reply["filter_ids"].as_array().map(|ids| ids.iter().filter_map(Value::as_u64).collect()).unwrap_or_default();
    if !run.checks.add(
        "owner_added_four_lab_filters",
        reply["outcome"] == "ok" && owner_ids.len() == 4 && reply["filters_added"] == 4,
        reply.clone(),
    ) {
        return Err("the owner could not block the Lab copy".into());
    }
    run.objects_added.push(json!({
        "set": "lab",
        "by": "owner process",
        "objects": "provider, sublayer and 4 block filters (ALE connect and receive/accept, IPv4 and IPv6), all persistent",
        "filter_ids": owner_ids,
        "blocked_program": lab_app.nt_path(),
        "removed_by": "the filters: the user scope of phase U (and one of them the drift test of phase F); the provider and the sublayer: purge(Lab) in phase G",
    }));
    let while_alive = sim_connect(&lab_copy.0, address)?;
    let during = counts()?;
    run.checks.add(
        "lab_copy_refused_while_the_owner_lives",
        refused(&while_alive),
        json!({ "connect": while_alive, "lab": during[WfpMode::Lab.as_str()] }),
    );

    // ---- D: kill the owner; the filters stay and keep blocking.
    let killed = Instant::now();
    let status = owner.child.kill_now().map_err(text)?;
    run.time("owner_kill_to_exit", killed.elapsed());
    drop(owner);
    let enumerated = Instant::now();
    let after_kill = Engine::open(WfpMode::Lab).map_err(text)?.own_objects().map_err(text)?;
    run.time("fresh_session_enumeration", enumerated.elapsed());
    run.time("owner_kill_to_enumerated", killed.elapsed());
    let mut found: Vec<u64> = after_kill.filters.iter().map(|filter| filter.id.0).collect();
    found.sort_unstable();
    let mut expected = owner_ids.clone();
    expected.sort_unstable();
    let shaped = after_kill.filters.iter().all(|filter| {
        filter.persistent
            && !filter.boot_time
            && filter.in_own_sublayer
            && filter.conditions == 1
            && filter.app_path.as_deref() == Some(lab_app.nt_path())
    });
    run.checks.add(
        "lab_objects_survive_the_killed_owner",
        found == expected && shaped && after_kill.provider_persistent && after_kill.sublayer_persistent,
        json!({
            "owner_exit_code": status.code(),
            "filter_ids_found": found,
            "all_filters_persistent_one_condition_lab_copy": shaped,
            "objects": summary(&after_kill),
        }),
    );
    let right_after = sim_connect(&lab_copy.0, address)?;
    run.checks.add("lab_copy_still_refused_after_the_kill", refused(&right_after), right_after);
    std::thread::sleep(SETTLE);
    let later = sim_connect(&lab_copy.0, address)?;
    run.checks.add(
        "lab_copy_still_refused_a_second_later",
        refused(&later),
        json!({ "waited_ms": SETTLE.as_millis() as u64, "connect": later }),
    );

    // ---- E: a Dev session beside the Lab objects.
    if dev_before == 0 {
        phase_dev_coexistence(run, &dev_app, &lab_copy, &dev_copy, address, &expected)?;
    } else {
        run.notes.push(
            "phase E skipped: Dev objects existed before the run (another RADAR-13 Dev session is alive); it was not disturbed"
                .into(),
        );
    }

    // ---- F: adoption and drift.
    phase_adoption_and_drift(run, &lab_app, &expected)?;

    // ---- U: a user scope.
    phase_user_scope(run, &lab_app, &lab_copy, address)?;

    // ---- G: purge.
    let purging = Instant::now();
    let purged = purge(WfpMode::Lab).map_err(text)?;
    run.time("purge", purging.elapsed());
    let purged_at = Instant::now();
    run.checks.add(
        "purge_deletes_filters_then_sublayer_then_provider",
        purged.filters_deleted == 4
            && purged.sublayer == ObjectFate::Deleted
            && purged.provider == ObjectFate::Deleted
            && purged.foreign_filters_in_sublayer == 0
            && purged.nothing_left(),
        json!(purged),
    );
    let lab_left = Engine::open(WfpMode::Lab).map_err(text)?.own_objects().map_err(text)?;
    run.checks.add("zero_lab_objects_after_the_purge", lab_left.count() == 0, summary(&lab_left));
    let released = sim_connect(&lab_copy.0, address)?;
    run.time("purge_end_to_connect_result", purged_at.elapsed());
    run.checks.add("lab_copy_connects_after_the_purge", connected(&released), released);
    let again = purge(WfpMode::Lab).map_err(text)?;
    run.checks.add("a_second_purge_does_nothing", again.is_noop() && again.nothing_left(), json!(again));

    // ---- H: counts after.
    let after = counts()?;
    run.checks.add(
        "installed_set_untouched",
        total(&after, WfpMode::Installed) == 0 && total(&before, WfpMode::Installed) == 0,
        json!({ "before": before[WfpMode::Installed.as_str()], "after": after[WfpMode::Installed.as_str()] }),
    );
    run.checks.add(
        "dev_set_as_before",
        total(&after, WfpMode::Dev) == dev_before,
        json!({ "before": before[WfpMode::Dev.as_str()], "after": after[WfpMode::Dev.as_str()] }),
    );
    run.checks.add("lab_set_empty_after", total(&after, WfpMode::Lab) == 0, after[WfpMode::Lab.as_str()].clone());
    run.phases.insert("counts_after".into(), after);
    drop(listener);
    Ok(())
}

/// Phase E.
fn phase_dev_coexistence(
    run: &mut Run,
    dev_app: &AppId,
    lab_copy: &SimCopy,
    dev_copy: &SimCopy,
    address: SocketAddr,
    lab_ids: &[u64],
) -> Result<(), String> {
    let dev = Engine::open_dynamic().map_err(text)?;
    let change = dev.set_blocked_apps(std::slice::from_ref(dev_app)).map_err(text)?;
    let dev_ids: Vec<u64> =
        change.blocked.apps().first().map(|app| app.filters.all().iter().map(|id| id.0).collect()).unwrap_or_default();
    run.objects_added.push(json!({
        "set": "dev",
        "by": "this process (dynamic session)",
        "objects": "provider, sublayer and 4 block filters, none persistent",
        "filter_ids": dev_ids,
        "blocked_program": dev_app.nt_path(),
        "removed_by": "the end of the Dev session in phase E",
    }));
    let side_by_side = counts()?;
    let dev_connect = sim_connect(&dev_copy.0, address)?;
    let lab_connect = sim_connect(&lab_copy.0, address)?;
    let dev_view = &side_by_side[WfpMode::Dev.as_str()];
    let lab_view = &side_by_side[WfpMode::Lab.as_str()];
    run.checks.add(
        "dev_and_lab_sets_in_force_side_by_side",
        change.drift.is_none()
            && dev_view["filters"] == 4
            && dev_view["persistent_filters"] == 0
            && dev_view["provider_persistent"] == false
            && lab_view["filters"] == 4
            && lab_view["persistent_filters"] == 4
            && refused(&dev_connect)
            && refused(&lab_connect),
        json!({ "counts": side_by_side, "dev_copy_connect": dev_connect, "lab_copy_connect": lab_connect }),
    );

    // The Dev session may neither delete a Lab filter nor purge.
    let lab_filter = FilterId(lab_ids.first().copied().unwrap_or_default());
    let transaction = dev.begin_transaction().map_err(text)?;
    let removal = transaction.remove_filter(lab_filter);
    drop(transaction);
    let dev_purge = dev.purge();
    run.checks.add(
        "dev_session_cannot_delete_lab_objects",
        removal == Err(WfpError::ForeignFilter { id: lab_filter.0 })
            && dev_purge == Err(WfpError::NotPersistent { mode: WfpMode::Dev }),
        json!({ "remove_lab_filter": removal.map_err(text), "purge_dev": dev_purge.map_err(text) }),
    );

    let ended = Instant::now();
    drop(dev);
    let after = counts()?;
    run.time("dev_session_end_to_counted", ended.elapsed());
    let dev_connect = sim_connect(&dev_copy.0, address)?;
    let lab_connect = sim_connect(&lab_copy.0, address)?;
    run.checks.add(
        "dev_objects_end_with_their_session_lab_objects_stay",
        total(&after, WfpMode::Dev) == 0
            && total(&after, WfpMode::Lab) == 6
            && connected(&dev_connect)
            && refused(&lab_connect),
        json!({ "counts": after, "dev_copy_connect": dev_connect, "lab_copy_connect": lab_connect }),
    );
    Ok(())
}

/// Phase F.
fn phase_adoption_and_drift(run: &mut Run, lab_app: &AppId, lab_ids: &[u64]) -> Result<(), String> {
    let service = Engine::open(WfpMode::Lab).map_err(text)?;
    let adopted = service.set_blocked_apps(std::slice::from_ref(lab_app)).map_err(text)?;
    let mut ids: Vec<u64> =
        adopted.blocked.apps().first().map(|app| app.filters.all().iter().map(|id| id.0).collect()).unwrap_or_default();
    ids.sort_unstable();
    run.checks.add(
        "a_new_lab_session_adopts_the_objects_unchanged",
        adopted.is_noop() && ids == lab_ids && adopted.drift.as_ref().is_some_and(|drift| drift.is_empty()),
        json!({ "filters_added": adopted.filters_added, "filters_removed": adopted.filters_removed, "drift": adopted.drift }),
    );

    // Another session of the set deletes one filter behind the first one's back.
    let lost = adopted.blocked.apps().first().map(|app| app.filters.recv_accept_v6).ok_or("no block set")?;
    {
        let other = Engine::open(WfpMode::Lab).map_err(text)?;
        let transaction = other.begin_transaction().map_err(text)?;
        transaction.remove_filter(lost).map_err(text)?;
        transaction.commit().map_err(text)?;
    }
    let repaired = service.set_blocked_apps(std::slice::from_ref(lab_app)).map_err(text)?;
    let replacement = repaired.blocked.apps().first().map(|app| app.filters.recv_accept_v6);
    let drift_ok = repaired.drift.as_ref().is_some_and(|drift| {
        drift.missing_filters == 1
            && drift.extra_filters == 0
            && drift.missing_apps.len() == 1
            && drift.baseline == r13_wfp::DriftBaseline::LastCommit
    });
    run.checks.add(
        "drift_is_reported_and_repaired",
        drift_ok && repaired.filters_added == 1 && repaired.filters_removed == 0 && replacement != Some(lost),
        json!({
            "deleted_by_another_session": lost,
            "drift": repaired.drift,
            "repaired": repaired.repaired,
            "replacement_filter": replacement,
        }),
    );
    if let Some(replacement) = replacement {
        run.objects_added.push(json!({
            "set": "lab",
            "by": "this process (repair after drift)",
            "objects": "1 persistent block filter replacing the one deleted by another session",
            "filter_ids": [replacement],
            "removed_by": "the user scope of phase U",
        }));
    }

    // The service keeps the filter of a path that does not resolve for a while
    // by rebuilding the identifier from the NT path its own filters carry in
    // the store. That identifier must be the very one the resolver made: the
    // same request built from the store changes nothing.
    let mut stored: Vec<String> =
        service.list_own_filters().map_err(text)?.into_iter().filter_map(|filter| filter.app_path).collect();
    stored.sort_unstable();
    stored.dedup();
    let rebuilt: Vec<AppId> = stored.iter().filter_map(|nt_path| AppId::from_nt_path(nt_path)).collect();
    let from_store = service.set_blocked_apps(&rebuilt).map_err(text)?;
    run.checks.add(
        "an_identifier_rebuilt_from_the_store_changes_nothing",
        stored.len() == 1 && rebuilt.as_slice() == std::slice::from_ref(lab_app) && from_store.is_noop(),
        json!({
            "stored_app_paths": stored.len(),
            "rebuilt": rebuilt.len(),
            "filters_added": from_store.filters_added,
            "filters_removed": from_store.filters_removed,
        }),
    );
    Ok(())
}

/// Whether the Lab set holds exactly four persistent filters for `app`, each
/// with the application and the user condition of `user`.
fn scoped_filters(engine: &Engine, app: &AppId, user: &UserSid) -> Result<(bool, Vec<u64>), String> {
    let filters = engine.list_own_filters().map_err(text)?;
    let shaped = filters.len() == 4
        && filters.iter().all(|filter| {
            filter.persistent
                && !filter.boot_time
                && filter.in_own_sublayer
                && filter.conditions == 2
                && filter.user.as_ref() == Some(user)
                && filter.app_path.as_deref() == Some(app.nt_path())
        });
    let mut ids: Vec<u64> = filters.iter().map(|filter| filter.id.0).collect();
    ids.sort_unstable();
    Ok((shaped, ids))
}

/// Phase U.
fn phase_user_scope(run: &mut Run, lab_app: &AppId, lab_copy: &SimCopy, address: SocketAddr) -> Result<(), String> {
    let me = UserSid::of_current_process().map_err(text)?;
    let other = UserSid::parse(OTHER_USER).map_err(text)?;
    let mine = [BlockTarget::for_user(lab_app.clone(), me.clone())];
    let theirs = [BlockTarget::for_user(lab_app.clone(), other.clone())];
    let name = |user: Option<&UserSid>| BlockTargetName { nt_path: lab_app.nt_path().to_string(), user: user.cloned() };

    // A new session scopes the machine-wide block of phase F to this user.
    let scoping = Engine::open(WfpMode::Lab).map_err(text)?;
    let scoped = scoping.set_blocked(&mine).map_err(text)?;
    let (shaped, ids) = scoped_filters(&scoping, lab_app, &me)?;
    let drift_ok = scoped.drift.as_ref().is_some_and(|drift| {
        drift.baseline == r13_wfp::DriftBaseline::RequestedSet
            && (drift.missing_filters, drift.extra_filters) == (4, 4)
            && drift.missing_apps == [lab_app.nt_path().to_string()]
            && drift.extra_apps == [lab_app.nt_path().to_string()]
    });
    let connect = sim_connect(&lab_copy.0, address)?;
    run.checks.add(
        "user_scope_replaces_the_machine_wide_filters_and_refuses_this_users_program",
        shaped
            && drift_ok
            && scoped.targets_added == [name(Some(&me))]
            && scoped.targets_removed == [name(None)]
            && scoped.removed.is_empty()
            && (scoped.filters_added, scoped.filters_removed) == (4, 4)
            && refused(&connect),
        json!({
            "four_persistent_filters_with_application_and_user_condition": shaped,
            "targets_added": scoped.targets_added,
            "targets_removed": scoped.targets_removed,
            "filters_added": scoped.filters_added,
            "filters_removed": scoped.filters_removed,
            "drift": scoped.drift,
            "lab_copy_connect": connect,
        }),
    );
    run.objects_added.push(json!({
        "set": "lab",
        "by": "this process (user scope)",
        "objects": "4 persistent block filters with the application and the running user's condition",
        "filter_ids": ids,
        "blocked_program": lab_app.nt_path(),
        "user": me.as_str(),
        "removed_by": "the scope change to S-1-5-19 in phase U",
    }));
    drop(scoping);

    // Another new session with the same target: (application, user) is the
    // identity of the stored filters, so nothing changes and nothing drifted.
    let service = Engine::open(WfpMode::Lab).map_err(text)?;
    let adopted = service.set_blocked(&mine).map_err(text)?;
    let (still_shaped, adopted_ids) = scoped_filters(&service, lab_app, &me)?;
    run.checks.add(
        "a_new_lab_session_adopts_the_scoped_filters_unchanged",
        adopted.is_noop() && adopted.drift.as_ref().is_some_and(|drift| drift.is_empty()) && still_shaped && adopted_ids == ids,
        json!({ "filters_added": adopted.filters_added, "filters_removed": adopted.filters_removed, "drift": adopted.drift }),
    );

    // Scoped to another account: this user's program connects.
    let elsewhere = service.set_blocked(&theirs).map_err(text)?;
    let (other_shaped, other_ids) = scoped_filters(&service, lab_app, &other)?;
    let connect = sim_connect(&lab_copy.0, address)?;
    run.checks.add(
        "scoped_to_another_account_this_users_program_connects",
        other_shaped
            && elsewhere.targets_added == [name(Some(&other))]
            && elsewhere.targets_removed == [name(Some(&me))]
            && (elsewhere.filters_added, elsewhere.filters_removed) == (4, 4)
            && elsewhere.drift.as_ref().is_some_and(|drift| drift.is_empty())
            && connected(&connect),
        json!({
            "four_persistent_filters_for_s_1_5_19": other_shaped,
            "filters_added": elsewhere.filters_added,
            "filters_removed": elsewhere.filters_removed,
            "drift": elsewhere.drift,
            "lab_copy_connect": connect,
        }),
    );
    run.objects_added.push(json!({
        "set": "lab",
        "by": "this process (user scope)",
        "objects": "4 persistent block filters with the application and the condition of S-1-5-19",
        "filter_ids": other_ids,
        "blocked_program": lab_app.nt_path(),
        "user": OTHER_USER,
        "removed_by": "the scope change back to the running user in phase U",
    }));

    // Back to this user: refused again; phase G purges these four.
    let back = service.set_blocked(&mine).map_err(text)?;
    let (back_shaped, back_ids) = scoped_filters(&service, lab_app, &me)?;
    let connect = sim_connect(&lab_copy.0, address)?;
    run.checks.add(
        "scoped_to_this_user_again_the_program_is_refused",
        back_shaped && (back.filters_added, back.filters_removed) == (4, 4) && refused(&connect),
        json!({ "filters_added": back.filters_added, "filters_removed": back.filters_removed, "lab_copy_connect": connect }),
    );
    run.objects_added.push(json!({
        "set": "lab",
        "by": "this process (user scope)",
        "objects": "4 persistent block filters with the application and the running user's condition",
        "filter_ids": back_ids,
        "blocked_program": lab_app.nt_path(),
        "user": me.as_str(),
        "removed_by": "purge(Lab) in phase G",
    }));
    run.phases.insert(
        "user_scope".into(),
        json!({
            "other_user": "S-1-5-19 (Local Service): an account no process of this run has; no account was created",
            "not_shown": "a process of another person's account (no second interactive account was used)",
        }),
    );
    Ok(())
}

// --------------------------------------------------------------- privacy --
//
// The report is stored in the repository, so it must not carry where the
// repository lives on this computer (the directories above it name the
// owner), any other absolute path, the computer's name, an account SID of
// this computer or a process id.
//
// 0. The running user's SID (phase U scopes filters to it) is replaced by
//    `this-user` in every string.
// 1. Every string of the report is rewritten: each path into the repository
//    (DOS form `C:\…\<repo>\x` and NT form `\device\harddiskvolumeN\…\<repo>\x`,
//    the latter lower-case as the engine reports it) becomes relative to the
//    repository root (`x`); a path that is not in the repository is replaced,
//    from where it starts to the end of the string, by `outside-the-repository`.
// 2. A guard then walks the result. It refuses the report (nothing is written,
//    exit code 4, only the JSON pointers are printed) if any key or string
//    still holds the repository's absolute location, a drive-letter path,
//    an NT device path, the user profile directory, the computer name, the
//    running user's SID or any `S-1-5-21-` account SID, or if any key is
//    `pid`. The well-known `S-1-5-19` names no person and stays.

/// Step 0: every occurrence of `from` in the strings of the report becomes `to`.
fn replace_text(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::String(text) if text.contains(from) => *text = text.replace(from, to),
        Value::Array(items) => items.iter_mut().for_each(|item| replace_text(item, from, to)),
        Value::Object(map) => map.values_mut().for_each(|item| replace_text(item, from, to)),
        _ => {}
    }
}

/// What replaces an absolute path that is not inside the repository.
const OUTSIDE_REPOSITORY: &str = "outside-the-repository";

/// The repository root without its drive, lower-case ASCII, ending in `\`:
/// `\<dirs>\<repo>\`. It matches both the DOS and the NT form of a path into
/// the repository. `None` if the root has no drive letter.
fn repository_tail() -> Option<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?.parent()?;
    let text = root.to_str()?.replace('/', "\\");
    if text.as_bytes().get(1) != Some(&b':') {
        return None;
    }
    let without_drive = text.get(2..)?.trim_end_matches('\\');
    Some(format!("{}\\", without_drive.to_ascii_lowercase()))
}

/// Where the path that contains byte `at` of `text` starts: after the last
/// space, quote, bracket, `=` or `,` before it.
fn path_start(text: &str, at: usize) -> usize {
    text.get(..at)
        .and_then(|before| before.rfind(|c: char| c.is_whitespace() || "\"'([{=,".contains(c)))
        .map_or(0, |separator| separator + 1)
}

/// Step 1 for one string.
fn relative_text(text: &str, tail: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // `to_ascii_lowercase` keeps every byte offset, so offsets found in the
    // lower-case copy are valid in `rest`.
    while let Some(at) = rest.to_ascii_lowercase().find(tail) {
        let start = path_start(rest, at);
        out.push_str(rest.get(..start).unwrap_or_default());
        rest = rest.get(at + tail.len()..).unwrap_or_default();
    }
    let lower = rest.to_ascii_lowercase();
    let absolute = [lower.find(":\\"), lower.find("\\device\\"), lower.find("\\\\?\\")].into_iter().flatten().min();
    match absolute {
        Some(at) => {
            // A drive letter belongs to the path: start before it.
            let at = if lower.get(at..at + 2) == Some(":\\") { at.saturating_sub(1) } else { at };
            out.push_str(rest.get(..path_start(rest, at)).unwrap_or_default());
            out.push_str(OUTSIDE_REPOSITORY);
        }
        None => out.push_str(rest),
    }
    out
}

/// Step 1 for the whole report.
fn make_paths_relative(value: &mut Value, tail: &str) {
    match value {
        Value::String(text) => *text = relative_text(text, tail),
        Value::Array(items) => items.iter_mut().for_each(|item| make_paths_relative(item, tail)),
        Value::Object(map) => map.values_mut().for_each(|item| make_paths_relative(item, tail)),
        _ => {}
    }
}

/// Step 2: the JSON pointers of every key or string that must not be stored.
fn private_report(value: &Value, tail: &str, me: Option<&UserSid>) -> Vec<String> {
    let mut needles = vec![tail.to_owned(), ":\\".to_owned(), "\\device\\".to_owned(), "s-1-5-21-".to_owned()];
    needles.extend(me.map(|sid| sid.as_str().to_ascii_lowercase()));
    for name in ["USERPROFILE", "COMPUTERNAME"] {
        if let Ok(found) = std::env::var(name)
            && found.len() >= 4
        {
            needles.push(found.to_ascii_lowercase());
        }
    }
    let mut leaks = Vec::new();
    find_private(value, &needles, String::new(), &mut leaks);
    leaks
}

fn find_private(value: &Value, needles: &[String], pointer: String, leaks: &mut Vec<String>) {
    let private = |text: &str| {
        let lower = text.to_ascii_lowercase();
        needles.iter().any(|needle| lower.contains(needle.as_str()))
    };
    match value {
        Value::String(text) if private(text) => leaks.push(pointer),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                find_private(item, needles, format!("{pointer}/{index}"), leaks);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let here = format!("{pointer}/{key}");
                if key == "pid" || private(key) {
                    leaks.push(here.clone());
                }
                find_private(item, needles, here, leaks);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAIL: &str = "\\work\\lab\\radar-13\\";

    #[test]
    fn paths_into_the_repository_become_relative_in_both_forms() {
        assert_eq!(relative_text("C:\\Work\\Lab\\RADAR-13\\target\\x.exe", TAIL), "target\\x.exe");
        assert_eq!(
            relative_text("\\device\\harddiskvolume4\\work\\lab\\radar-13\\target\\tmp\\r13-sim-lab.exe", TAIL),
            "target\\tmp\\r13-sim-lab.exe"
        );
        assert_eq!(relative_text("no path here", TAIL), "no path here");
    }

    #[test]
    fn paths_outside_the_repository_are_replaced() {
        assert_eq!(
            relative_text("the lab object set only restricts ...: \\device\\harddiskvolume2\\windows\\x.exe", TAIL),
            "the lab object set only restricts ...: outside-the-repository"
        );
        assert_eq!(relative_text("\\\\?\\C:\\elsewhere\\x", TAIL), "outside-the-repository");
    }

    #[test]
    fn the_guard_names_where_private_data_is_and_never_what() {
        let mut report = json!({
            "a": "C:\\Work\\Lab\\RADAR-13\\target\\x.exe",
            "b": ["\\device\\harddiskvolume4\\work\\lab\\radar-13\\target\\x.exe", "D:\\other\\y"],
            "owner": { "pid": 1234 },
        });
        assert_eq!(private_report(&report, TAIL, None).len(), 4);
        make_paths_relative(&mut report, TAIL);
        assert_eq!(private_report(&report, TAIL, None), vec!["/owner/pid".to_owned()]);
        assert_eq!(report["b"][1], "outside-the-repository");
    }

    #[test]
    fn the_running_users_sid_becomes_this_user_and_account_sids_are_refused() {
        // A made-up account SID stands for the running user.
        let me = UserSid::parse("S-1-5-21-1-2-3-1001").unwrap();
        let mut report = json!({
            "objects": [{ "user": me.as_str() }, { "user": OTHER_USER }],
            "stranger": "S-1-5-21-9-9-9-500",
        });
        let mut leaks = private_report(&report, TAIL, Some(&me));
        leaks.sort();
        assert_eq!(leaks, vec!["/objects/0/user".to_owned(), "/stranger".to_owned()]);
        replace_text(&mut report, me.as_str(), THIS_USER);
        assert_eq!(report["objects"][0]["user"], "this-user");
        assert_eq!(private_report(&report, TAIL, Some(&me)), vec!["/stranger".to_owned()]);
    }

    #[test]
    fn simulator_outcomes_are_classified() {
        assert!(connected(&json!({ "outcome": "connected" })));
        assert!(refused(&json!({ "outcome": "refused_wsaeacces" })));
        assert!(!refused(&json!({ "outcome": "failed_otherwise" })));
        assert_eq!(total(&json!({ "lab": { "total": 6 } }), WfpMode::Lab), 6);
        assert_eq!(total(&json!({}), WfpMode::Lab), u64::MAX, "a missing count never reads as zero");
    }
}
