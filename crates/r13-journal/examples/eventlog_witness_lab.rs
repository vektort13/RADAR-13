//! Lab experiment: the Event Log witness of journal checkpoints on the live
//! Application log, end to end.
//!
//! # Commands
//!
//! * `write`: phase W. Writes **exactly three** events to the Application log
//!   under the unregistered source `RADAR-13-Lab` and leaves the journals and
//!   `state.json` in the work directory.
//! * `analyze [--out <file>]`: phase R. Reads the events back, judges four
//!   journals against them, deletes the work directory, prints one JSON report
//!   and, with `--out`, writes it.
//! * `dry-run`: both phases in one process with a `MemoryWitness` in place of
//!   the Event Log. Writes no event and no report file (the Event Log is only
//!   read: the count guard, the channel facts and the read-cost sample).
//!
//! The work directory is `<target dir>/tmp/eventlog-witness-lab` (with
//! `-dry` for the dry run) of the cargo target directory this example was
//! built into. The example refuses to run from anywhere else.
//!
//! # Phase W
//!
//! 1. Guards: the work directory must not exist, and the Application log must
//!    hold no event of the lab source (read-only query). Otherwise nothing is
//!    written: every run writes three events, and a second run is refused
//!    rather than adding three more.
//! 2. `reg query` (read-only) of the lab source's registration key and of the
//!    product source's: both expected absent.
//! 3. A journal in `work/journal` with its anchor directory `work/anchor`
//!    (created here, as the installer creates the real one), periodic
//!    checkpoints off, and the lab source's witness attached through a meter
//!    that times each call and refuses any event beyond the third.
//! 4. Records 1-3 and checkpoint 4 (event 1); records 5-7 and checkpoint 8
//!    (event 2). The witness is taken off; record 9 and the closing
//!    checkpoint 10 are written without an event.
//! 5. Event 3 directly through `report_checkpoint`: the strings of checkpoint
//!    8 with the hash in upper case, malformed on purpose.
//! 6. `state.json` keeps what phase R needs.
//!
//! # Phase R
//!
//! 1. Read the lab source through `EventLogWitness::lab().read` (timed) and
//!    check: exactly three events, newest first; the two checkpoints equal
//!    the anchors written; the third is unreadable for its hash; every logged
//!    time lies within `MAX_LOGGED_DELAY_MS` of the time it states.
//! 2. `verify_witness` against the intact journal (consistent), a copy cut
//!    after record 6 (checkpoint 8 beyond the end: contradicted), a journal of
//!    the same shape and other content (hash mismatch: contradicted), and the
//!    intact journal with no events at all (no witness events).
//! 3. Reopen the journal with its anchor directory: the local anchor matches.
//! 4. The Application channel: size, retention, backup, and which well-known
//!    groups its access list lets read, write and clear (aliases only; any
//!    other account is `other_sid`). A read of a built-in Windows source
//!    capped at `MAX_WITNESS_EVENTS` samples the cost of a full read.
//! 5. `reg query` again: neither source registered. The product source
//!    `RADAR-13` gained no event.
//! 6. Delete the work directory, print the report, write it with `--out`.
//!
//! # What it changes on the machine
//!
//! Phase W adds three events to the Application log under `RADAR-13-Lab`
//! (event id 1001, information level). They stay until the log overwrites
//! them or an administrator clears it. No registry value is written, and no
//! file outside the work directory and the report.
//!
//! # Privacy
//!
//! The report holds verdicts, counts, timings and the Windows version: no
//! event record id (an absolute record id tells how many events the log has
//! seen), no hash, no path outside the repository, and no account name or SID
//! except the aliases of well-known groups. A guard refuses to print or write
//! a report that contains a drive path, the user profile path or the
//! computer name.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use r13_journal::store::{CHECKPOINT_FILE, segment_file_name};
use r13_journal::witness::{MAX_LOGGED_DELAY_MS, UnreadableWitness, WitnessStatement};
use r13_journal::{
    Anchor, AnchorStatus, Config, EventLogWitness, Integrity, JournalWriter, MemoryWitness, Witness, WitnessError,
    WitnessErrorKind, WitnessOutcome, WitnessRead, WitnessReport, WitnessVerdict, WitnessWrite, verify_dir,
    verify_witness,
};
use r13_model::{BootId, RecordBody, Timestamp};
use r13_winsec::eventlog::{
    self, APPLICATION_CHANNEL, CHECKPOINT_EVENT_ID, LAB_SOURCE, MAX_WITNESS_EVENTS, PRODUCT_SOURCE,
};
use serde_json::{Map, Value, json};

const EXPERIMENT: &str = "eventlog-witness-lab";
const SCHEMA: &str = "radar13.lab.eventlog_witness/v1";
/// Events one run may write; the meter refuses any beyond.
const MAX_LAB_EVENTS: usize = 3;
/// Rounds of records plus one witnessed checkpoint.
const ROUNDS: u64 = 2;
const RECORDS_PER_ROUND: u64 = 3;
/// The cut copy keeps this many lines: records 1-6, so checkpoint 8 is gone.
const CUT_AFTER_LINE: usize = 6;
/// Largest number of ACEs read from the channel's access list.
const MAX_ACES: usize = 64;
/// A built-in Windows source of the Application log, read (capped) to sample
/// the cost of a read of `MAX_WITNESS_EVENTS` events. Only counts are kept.
const COST_SAMPLE_SOURCE: &str = "Microsoft-Windows-Security-SPP";
const LAB_SOURCE_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13-Lab";
const PRODUCT_SOURCE_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13";
const CHANNEL_READ: u32 = 0x1;
const CHANNEL_WRITE: u32 = 0x2;
const CHANNEL_CLEAR: u32 = 0x4;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("dry-run") => run_dry(),
        Some("write") => run_write(),
        Some("analyze") => match out_arg(&args) {
            Ok(out) => run_analyze(out),
            Err(error) => {
                eprintln!("{error}");
                64
            }
        },
        _ => {
            eprintln!("usage: eventlog_witness_lab dry-run | write | analyze [--out <file>]");
            64
        }
    };
    std::process::exit(code);
}

fn out_arg(args: &[String]) -> Result<Option<PathBuf>, String> {
    match args.get(1).map(String::as_str) {
        None => Ok(None),
        Some("--out") => args.get(2).map(|path| Some(PathBuf::from(path))).ok_or_else(|| "--out needs a file".into()),
        Some(other) => Err(format!("unknown argument {other}")),
    }
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn utc_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Timestamps for the journal: the wall clock and a monotonic count from
/// the start of the process.
#[derive(Debug)]
struct Clock {
    start: Instant,
}

impl Clock {
    fn new() -> Self {
        Self { start: Instant::now() }
    }

    fn now(&self) -> Timestamp {
        let mono = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX).saturating_add(1);
        Timestamp::new(utc_now_ms(), mono)
    }
}

/// `<target dir>/tmp/<name>` of the target directory this example runs from.
fn work_dir(name: &str) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(text)?;
    // <target>/<profile>/examples/<exe>
    let target = exe
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or("cannot find the target directory of this example")?;
    if !target.ancestors().any(|dir| dir.file_name().is_some_and(|component| component == "target")) {
        return Err("this example does not run from a cargo target directory; refusing to create files".into());
    }
    Ok(target.join("tmp").join(name))
}

/// The path as the report shows it: relative to the current directory (the
/// repository root under cargo), with forward slashes.
fn shown(path: &Path) -> String {
    let relative = std::env::current_dir().ok().and_then(|cwd| path.strip_prefix(cwd).ok().map(Path::to_path_buf));
    relative.map_or_else(|| "outside-the-repository".to_string(), |rel| rel.display().to_string().replace('\\', "/"))
}

// ------------------------------------------------------------------ witness --

/// Where the lab's statements go.
#[derive(Clone, Debug)]
enum Sink {
    EventLog,
    Memory(MemoryWitness),
}

impl Sink {
    fn read(&self) -> Result<WitnessRead, WitnessError> {
        match self {
            Self::EventLog => EventLogWitness::lab().read(MAX_WITNESS_EVENTS),
            Self::Memory(memory) => memory.clone().read(MAX_WITNESS_EVENTS),
        }
    }

    /// Events of `source` in the log, for the guards. The memory witness
    /// has one source only.
    fn count(&self, source: &str) -> Result<u64, String> {
        match self {
            Self::EventLog => {
                let read = eventlog::read_checkpoints(source, MAX_WITNESS_EVENTS).map_err(text)?;
                Ok(read.examined)
            }
            Self::Memory(memory) if source == LAB_SOURCE => Ok(memory.entries().len() as u64),
            Self::Memory(_) => Ok(0),
        }
    }

    fn mode(&self) -> &'static str {
        match self {
            Self::EventLog => "live",
            Self::Memory(_) => "dry_run_memory_witness",
        }
    }
}

/// Every event write of the run (attempts included), in order.
type Writes = Arc<Mutex<Vec<Value>>>;

/// Takes one slot of the run's event budget, or refuses.
fn take_slot(writes: &Writes) -> Result<std::sync::MutexGuard<'_, Vec<Value>>, String> {
    let guard = writes.lock().map_err(|_| "the lab meter is poisoned".to_string())?;
    if guard.len() >= MAX_LAB_EVENTS {
        return Err(format!("the lab's budget of {MAX_LAB_EVENTS} events is spent"));
    }
    Ok(guard)
}

/// The witness the journal writer gets: forwards to the sink, times every
/// call and keeps the budget.
#[derive(Debug)]
struct Metered {
    sink: Sink,
    writes: Writes,
}

impl Witness for Metered {
    fn kind(&self) -> &'static str {
        "lab_meter"
    }

    fn record(&mut self, anchor: &Anchor) -> Result<(), WitnessError> {
        let mut writes =
            take_slot(&self.writes).map_err(|e| WitnessError::new(WitnessErrorKind::InvalidArgument, e))?;
        let number = writes.len() + 1;
        let started = Instant::now();
        let result = match &self.sink {
            Sink::EventLog => EventLogWitness::lab().record(anchor),
            Sink::Memory(memory) => memory.clone().record(anchor),
        };
        writes.push(json!({
            "event": number,
            "what": "checkpoint",
            "seq": anchor.seq,
            "ok": result.is_ok(),
            "call_us": micros(started.elapsed()),
            "error": result.as_ref().err().map(ToString::to_string),
        }));
        result
    }

    fn read(&mut self, max: usize) -> Result<WitnessRead, WitnessError> {
        match &self.sink {
            Sink::EventLog => EventLogWitness::lab().read(max),
            Sink::Memory(memory) => memory.clone().read(max),
        }
    }
}

/// Event 3: the strings of `anchor` with the hash in upper case.
fn write_malformed(sink: &Sink, writes: &Writes, anchor: &Anchor) -> Result<i64, String> {
    let upper = anchor.hash.to_ascii_uppercase();
    if upper == anchor.hash {
        return Err("the hash has no letter to change; nothing was written".into());
    }
    let mut writes = take_slot(writes)?;
    let number = writes.len() + 1;
    let written_utc_ms = utc_now_ms();
    let started = Instant::now();
    let result = match sink {
        Sink::EventLog => {
            let (seq, utc_ms) = (anchor.seq.to_string(), anchor.utc_ms.to_string());
            eventlog::report_checkpoint(LAB_SOURCE, CHECKPOINT_EVENT_ID, &[&seq, &upper, &utc_ms]).map_err(text)
        }
        Sink::Memory(memory) => {
            memory.push(WitnessStatement::Unreadable(UnreadableWitness::Hash), Some(written_utc_ms));
            Ok(())
        }
    };
    writes.push(json!({
        "event": number,
        "what": "checkpoint_strings_with_upper_case_hash",
        "seq": anchor.seq,
        "ok": result.is_ok(),
        "call_us": micros(started.elapsed()),
        "error": result.as_ref().err(),
    }));
    result.map(|()| written_utc_ms)
}

// ------------------------------------------------------------------ journal --

fn lab_config() -> Config {
    let mut config = Config::new(BootId("lab".to_string()), 1);
    config.checkpoint_every_records = 0;
    config
}

fn body(tag: &str, n: u64) -> RecordBody {
    RecordBody::ServiceStop { reason: format!("lab-{tag}-{n}") }
}

fn witness_word(write: &WitnessWrite) -> String {
    match write {
        WitnessWrite::NotAttached => "not_attached".into(),
        WitnessWrite::Recorded => "recorded".into(),
        WitnessWrite::Failed(error) => format!("failed: {}", error.kind.word()),
    }
}

/// What `build_journal` wrote.
#[derive(Debug)]
struct Built {
    /// The witnessed checkpoints and what the witness did with each.
    checkpoints: Vec<(Anchor, String)>,
    closing: Anchor,
    witness_recorded: u64,
    witness_failed: u64,
    anchor_file_errors: usize,
}

/// `ROUNDS` rounds of `RECORDS_PER_ROUND` records and a checkpoint with
/// `witness` attached (if any); then, without a witness, one record and the
/// closing checkpoint.
fn build_journal(
    dir: &Path,
    anchor_dir: &Path,
    tag: &str,
    witness: Option<Box<dyn Witness>>,
    clock: &Clock,
) -> Result<Built, String> {
    let (mut writer, report) = JournalWriter::open(dir, lab_config().with_anchor_dir(anchor_dir)).map_err(text)?;
    if report.last_seq != 0 {
        return Err(format!("{tag}: the journal directory is not empty"));
    }
    if let Some(witness) = witness {
        writer.set_witness(witness);
    }
    let mut checkpoints = Vec::new();
    let mut anchor_file_errors = 0;
    let mut n = 0;
    for _ in 0..ROUNDS {
        for _ in 0..RECORDS_PER_ROUND {
            n += 1;
            writer.append(body(tag, n), clock.now(), 1).map_err(text)?;
        }
        let written = writer.checkpoint(clock.now(), 1).map_err(text)?;
        anchor_file_errors += usize::from(written.anchor_file_error.is_some());
        checkpoints.push((written.anchor, witness_word(&written.witness)));
    }
    let stats = writer.witness_stats();
    // Nothing after this point reaches the witness.
    drop(writer.take_witness());
    writer.append(body(tag, n + 1), clock.now(), 1).map_err(text)?;
    let closing = writer.close(clock.now(), 1).map_err(text)?;
    Ok(Built {
        checkpoints,
        closing,
        witness_recorded: stats.recorded,
        witness_failed: stats.failed,
        anchor_file_errors,
    })
}

/// Whether `reg query` finds `key` (read-only). `None` if `reg` could not run.
fn registry_key_present(key: &str) -> Option<bool> {
    let status = Command::new("reg")
        .args(["query", key])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    status.code().map(|code| code == 0)
}

// ------------------------------------------------------------------ phase W --

fn phase_write(work: &Path, sink: &Sink, clock: &Clock) -> Result<Value, String> {
    if work.exists() {
        return Err(format!("{} exists already: run `analyze` first", shown(work)));
    }
    let lab_before = sink.count(LAB_SOURCE)?;
    if lab_before != 0 {
        return Err(format!(
            "the Application log holds {lab_before} event(s) of {LAB_SOURCE} already; nothing was written"
        ));
    }
    let product_before = sink.count(PRODUCT_SOURCE)?;
    let registry_lab_before = registry_key_present(LAB_SOURCE_KEY);
    let registry_product_before = registry_key_present(PRODUCT_SOURCE_KEY);

    let journal = work.join("journal");
    let anchor_dir = work.join("anchor");
    fs::create_dir_all(&anchor_dir).map_err(text)?;
    let writes: Writes = Arc::default();
    let meter = Metered { sink: sink.clone(), writes: Arc::clone(&writes) };
    let built = build_journal(&journal, &anchor_dir, "original", Some(Box::new(meter)), clock)?;
    let last = built.checkpoints.last().map(|(anchor, _)| anchor.clone()).ok_or("no checkpoint was written")?;
    let malformed_written_utc_ms = write_malformed(sink, &writes, &last)?;

    let writes = writes.lock().map_err(|_| "the lab meter is poisoned".to_string())?.clone();
    let anchors: Vec<Value> =
        built.checkpoints.iter().map(|(anchor, _)| serde_json::to_value(anchor).unwrap_or(Value::Null)).collect();
    let state = json!({
        "mode": sink.mode(),
        "lab_events_before": lab_before,
        "product_events_before": product_before,
        "registry_lab_key_before": registry_lab_before,
        "registry_product_key_before": registry_product_before,
        "event_writes": writes,
        "events_written": writes.iter().filter(|write| write["ok"] == true).count(),
        "anchors": anchors,
        "checkpoint_witness": built.checkpoints.iter().map(|(_, word)| word.clone()).collect::<Vec<_>>(),
        "closing_seq": built.closing.seq,
        "witness_stats": { "recorded": built.witness_recorded, "failed": built.witness_failed },
        "anchor_file_errors": built.anchor_file_errors,
        "anchor_file": {
            "in_anchor_dir": anchor_dir.join(CHECKPOINT_FILE).is_file(),
            "in_journal_dir": journal.join(CHECKPOINT_FILE).exists(),
        },
        "malformed": { "seq": last.seq, "written_utc_ms": malformed_written_utc_ms },
    });
    let rendered = serde_json::to_string_pretty(&state).map_err(text)?;
    fs::write(work.join("state.json"), rendered).map_err(text)?;
    Ok(state)
}

// ------------------------------------------------------------------ phase R --

/// The run's checks, in order.
#[derive(Debug, Default)]
struct Checks(Vec<Value>);

impl Checks {
    fn add(&mut self, check: &str, pass: bool, detail: Value) {
        self.0.push(json!({ "check": check, "pass": pass, "detail": detail }));
    }

    fn all_pass(&self) -> bool {
        !self.0.is_empty() && self.0.iter().all(|check| check["pass"] == true)
    }
}

fn outcome_text(outcome: &WitnessOutcome) -> String {
    match outcome {
        WitnessOutcome::BeyondEnd { last_seq } => format!("beyond_end(last_seq={last_seq})"),
        WitnessOutcome::BeforeRetained { first_seq } => format!("before_retained(first_seq={first_seq})"),
        WitnessOutcome::Unreadable(reason) => format!("unreadable({})", reason.word()),
        other => other.word().to_string(),
    }
}

fn outcomes(report: &WitnessReport) -> Vec<String> {
    report.checks.iter().map(|check| outcome_text(&check.outcome)).collect()
}

fn summary(report: &WitnessReport, verify_us: u64) -> Value {
    let counts = &report.counts;
    json!({
        "verdict": report.verdict.word(),
        "confirms": report.verdict.confirms(),
        "alarms": report.verdict.alarms(),
        "outcomes_newest_first": outcomes(report),
        "checked_seqs": report.checks.iter().map(|check| check.seq).collect::<Vec<_>>(),
        "logged_delay_ms": report.checks.iter().map(|check| check.logged_delay_ms).collect::<Vec<_>>(),
        "counts": {
            "matches": counts.matches,
            "hash_mismatch": counts.hash_mismatch,
            "missing": counts.missing,
            "beyond_end": counts.beyond_end,
            "before_retained": counts.before_retained,
            "unreadable": counts.unreadable,
            "logged_out_of_window": counts.logged_out_of_window,
        },
        "journal_checkpoints": report.journal_checkpoints,
        "journal_checkpoints_witnessed": report.journal_checkpoints_witnessed,
        "newest_journal_checkpoint": report.newest_journal_checkpoint,
        "highest_stated_seq": report.highest_stated_seq,
        "journal_last_seq": report.journal_last_seq,
        "ignored_beyond_cap": report.ignored_beyond_cap,
        "other_events": report.other_events,
        "witness_more": report.witness_more,
        "verify_us": verify_us,
    })
}

fn timed_verify(dir: &Path, read: &WitnessRead) -> Result<(WitnessReport, u64), String> {
    let started = Instant::now();
    let report = verify_witness(dir, read).map_err(text)?;
    Ok((report, micros(started.elapsed())))
}

/// A copy of the single segment of `from` in `to`, cut after `keep` lines.
fn cut_copy(from: &Path, to: &Path, keep: usize) -> Result<Value, String> {
    let segments = fs::read_dir(from)
        .map_err(text)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("journal-"))
        .count();
    if segments != 1 {
        return Err(format!("expected one segment, found {segments}"));
    }
    let name = segment_file_name(1);
    let content = fs::read_to_string(from.join(&name)).map_err(text)?;
    let lines_before = content.lines().count();
    let kept: String = content.lines().take(keep).map(|line| format!("{line}\n")).collect();
    fs::create_dir_all(to).map_err(text)?;
    fs::write(to.join(&name), kept).map_err(text)?;
    let chain_intact = verify_dir(to, None).map_err(text)?.chain_intact();
    Ok(json!({ "lines_before": lines_before, "lines_kept": keep, "cut_copy_chain_intact": chain_intact }))
}

/// What the channel's access list lets each listed trustee do.
fn channel_grants(sddl: &str) -> Value {
    let dacl = sddl.find("D:").and_then(|at| sddl.get(at + 2..)).unwrap_or_default();
    let dacl = dacl.find("S:").and_then(|end| dacl.get(..end)).unwrap_or(dacl);
    let mut grants = Vec::new();
    let mut writers = Vec::new();
    let mut clearers = Vec::new();
    let mut unparsed = 0u32;
    for ace in dacl.split('(').skip(1).take(MAX_ACES) {
        let ace = ace.split(')').next().unwrap_or_default();
        let fields: Vec<&str> = ace.split(';').collect();
        let (Some(kind), Some(rights), Some(sid)) = (fields.first(), fields.get(2), fields.get(5)) else {
            unparsed += 1;
            continue;
        };
        let allow = *kind == "A";
        let mask = parse_rights(rights);
        let trustee = trustee(sid);
        if allow && mask.is_some_and(|mask| mask & CHANNEL_WRITE != 0) {
            writers.push(trustee);
        }
        if allow && mask.is_some_and(|mask| mask & CHANNEL_CLEAR != 0) {
            clearers.push(trustee);
        }
        grants.push(json!({
            "ace": match *kind { "A" => "allow", "D" => "deny", _ => "other" },
            "trustee": trustee,
            "read": mask.map(|mask| mask & CHANNEL_READ != 0),
            "write": mask.map(|mask| mask & CHANNEL_WRITE != 0),
            "clear": mask.map(|mask| mask & CHANNEL_CLEAR != 0),
        }));
    }
    json!({
        "grants": grants,
        "may_write": writers,
        "may_clear": clearers,
        "unparsed_aces": unparsed,
        "rights": "channel rights: 0x1 read, 0x2 write, 0x4 clear; GA = all three, GR = read, GW = write",
    })
}

/// The rights of one ACE: hexadecimal, decimal or two-letter codes.
fn parse_rights(rights: &str) -> Option<u32> {
    if let Some(hex) = rights.strip_prefix("0x").or_else(|| rights.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !rights.is_empty() && rights.bytes().all(|byte| byte.is_ascii_digit()) {
        return rights.parse().ok();
    }
    if rights.is_empty() || !rights.len().is_multiple_of(2) {
        return None;
    }
    let mut mask = 0;
    for pair in rights.as_bytes().chunks(2) {
        mask |= match pair {
            b"GA" => CHANNEL_READ | CHANNEL_WRITE | CHANNEL_CLEAR,
            b"GR" => CHANNEL_READ,
            b"GW" => CHANNEL_WRITE,
            b"GX" => 0,
            _ => return None,
        };
    }
    Some(mask)
}

/// A well-known trustee by name; every other account is `other_sid`, so no
/// machine or domain SID reaches the report.
fn trustee(sid: &str) -> &'static str {
    match sid {
        "SY" | "S-1-5-18" => "local_system",
        "BA" | "S-1-5-32-544" => "administrators",
        "SO" | "S-1-5-32-549" => "server_operators",
        "BO" | "S-1-5-32-551" => "backup_operators",
        "ER" | "S-1-5-32-573" => "event_log_readers",
        "BU" | "S-1-5-32-545" => "users",
        "BG" | "S-1-5-32-546" => "guests",
        "IU" | "S-1-5-4" => "interactive_users",
        "SU" | "S-1-5-6" => "service_logon_users",
        "AU" | "S-1-5-11" => "authenticated_users",
        "WD" | "S-1-1-0" => "everyone",
        "AN" | "S-1-5-7" => "anonymous",
        "LS" | "S-1-5-19" => "local_service",
        "NS" | "S-1-5-20" => "network_service",
        "WR" | "S-1-5-33" => "write_restricted_code",
        "S-1-5-3" => "batch_logon_users",
        "AC" | "S-1-15-2-1" => "all_application_packages",
        "S-1-15-2-2" => "all_restricted_application_packages",
        sid if sid.starts_with("S-1-15-3-") => "app_capability",
        _ => "other_sid",
    }
}

fn channel_section() -> Value {
    match eventlog::channel_facts(APPLICATION_CHANNEL) {
        Ok(facts) => json!({
            "max_size_bytes": facts.max_size_bytes,
            "retain_when_full": facts.retain_when_full,
            "auto_backup": facts.auto_backup,
            "access": facts.access_sddl.as_deref().map(channel_grants),
        }),
        Err(error) => json!({ "error": error.to_string() }),
    }
}

fn cost_sample() -> Value {
    let started = Instant::now();
    match eventlog::read_checkpoints(COST_SAMPLE_SOURCE, MAX_WITNESS_EVENTS) {
        Ok(read) => json!({
            "source": "a built-in Windows source",
            "max": MAX_WITNESS_EVENTS,
            "examined": read.examined,
            "more": read.more,
            "read_us": micros(started.elapsed()),
        }),
        Err(error) => json!({ "error": error.to_string() }),
    }
}

fn anchors_of(state: &Value) -> Vec<Anchor> {
    state["anchors"]
        .as_array()
        .map(|list| list.iter().filter_map(|value| serde_json::from_value(value.clone()).ok()).collect())
        .unwrap_or_default()
}

fn phase_analyze(work: &Path, state: &Value, sink: &Sink, clock: &Clock, checks: &mut Checks) -> Result<Value, String> {
    let mut sections = Map::new();
    let anchors = anchors_of(state);

    // Phase W, as recorded.
    let written = state["events_written"].as_u64().unwrap_or(u64::MAX);
    checks.add("w.no_lab_event_before_the_run", state["lab_events_before"] == 0, state["lab_events_before"].clone());
    checks.add(
        "w.three_events_written",
        written == MAX_LAB_EVENTS as u64,
        json!({ "events_written": written, "writes": state["event_writes"] }),
    );
    checks.add(
        "w.checkpoints_4_and_8_recorded_closing_10_not_witnessed",
        anchors.iter().map(|anchor| anchor.seq).collect::<Vec<_>>() == [4, 8]
            && state["checkpoint_witness"] == json!(["recorded", "recorded"])
            && state["closing_seq"] == 10
            && state["witness_stats"] == json!({ "recorded": 2, "failed": 0 }),
        json!({
            "witnessed_seqs": anchors.iter().map(|anchor| anchor.seq).collect::<Vec<_>>(),
            "checkpoint_witness": state["checkpoint_witness"],
            "closing_seq": state["closing_seq"],
            "witness_stats": state["witness_stats"],
        }),
    );
    checks.add(
        "w.checkpoint_json_in_the_anchor_directory_only",
        state["anchor_file"] == json!({ "in_anchor_dir": true, "in_journal_dir": false })
            && state["anchor_file_errors"] == 0,
        state["anchor_file"].clone(),
    );

    // R1: read back.
    let started = Instant::now();
    let read = sink.read().map_err(text)?;
    let read_us = micros(started.elapsed());
    let statements: Vec<&WitnessStatement> = read.entries.iter().map(|entry| &entry.statement).collect();
    checks.add(
        "r.exactly_three_lab_events_read_back",
        read.entries.len() == MAX_LAB_EVENTS && read.other_events == 0 && !read.more,
        json!({ "entries": read.entries.len(), "other_events": read.other_events, "more": read.more, "read_us": read_us }),
    );
    let ids: Vec<u64> = read.entries.iter().filter_map(|entry| entry.record_id).collect();
    let ordered = ids.windows(2).all(|pair| pair.first() > pair.get(1));
    checks.add(
        "r.newest_first",
        ordered && (ids.len() == read.entries.len() || ids.is_empty()),
        json!({ "with_record_id": ids.len(), "strictly_descending": ordered }),
    );
    let expected = match anchors.as_slice() {
        [first, second] => vec![
            WitnessStatement::Unreadable(UnreadableWitness::Hash),
            WitnessStatement::Checkpoint(second.clone()),
            WitnessStatement::Checkpoint(first.clone()),
        ],
        _ => Vec::new(),
    };
    let statements_match = !expected.is_empty() && statements.iter().copied().eq(expected.iter());
    checks.add(
        "r.events_state_the_anchors_and_the_malformed_one_is_unreadable_for_its_hash",
        statements_match,
        json!({
            "read": statements.iter().map(|statement| match statement {
                WitnessStatement::Checkpoint(anchor) => format!("checkpoint(seq={})", anchor.seq),
                WitnessStatement::Unreadable(reason) => format!("unreadable({})", reason.word()),
            }).collect::<Vec<_>>(),
        }),
    );
    let malformed_written = state["malformed"]["written_utc_ms"].as_i64();
    let delays: Vec<Option<i64>> = read
        .entries
        .iter()
        .map(|entry| {
            let stated = match &entry.statement {
                WitnessStatement::Checkpoint(anchor) => Some(anchor.utc_ms),
                WitnessStatement::Unreadable(_) => malformed_written,
            };
            entry.logged_utc_ms.zip(stated).map(|(logged, stated)| logged.saturating_sub(stated))
        })
        .collect();
    checks.add(
        "r.logged_times_within_the_window",
        !delays.is_empty() && delays.iter().all(|delay| delay.is_some_and(|delay| delay.abs() <= MAX_LOGGED_DELAY_MS)),
        json!({ "logged_minus_stated_ms_newest_first": delays, "window_ms": MAX_LOGGED_DELAY_MS }),
    );

    // R2: four journals.
    let journal = work.join("journal");
    let (intact, intact_us) = timed_verify(&journal, &read)?;
    checks.add(
        "r.intact_journal_consistent",
        intact.verdict == WitnessVerdict::Consistent
            && outcomes(&intact) == ["unreadable(hash)", "matches", "matches"]
            && intact.journal_checkpoints == 3
            && intact.journal_checkpoints_witnessed == 2,
        summary(&intact, intact_us),
    );
    sections.insert("intact".into(), summary(&intact, intact_us));

    let truncated = work.join("truncated");
    let cut = cut_copy(&journal, &truncated, CUT_AFTER_LINE)?;
    let (cut_report, cut_us) = timed_verify(&truncated, &read)?;
    let beyond = format!("beyond_end(last_seq={CUT_AFTER_LINE})");
    checks.add(
        "r.tail_cut_copy_contradicted_beyond_end",
        cut_report.verdict == WitnessVerdict::Contradicted
            && outcomes(&cut_report) == ["unreadable(hash)", beyond.as_str(), "matches"]
            && cut["cut_copy_chain_intact"] == true,
        json!({ "copy": cut, "report": summary(&cut_report, cut_us) }),
    );
    sections.insert("tail_cut".into(), json!({ "copy": cut, "report": summary(&cut_report, cut_us) }));

    let rewritten = work.join("rewritten");
    let rewritten_anchor = work.join("anchor-rewritten");
    fs::create_dir_all(&rewritten_anchor).map_err(text)?;
    build_journal(&rewritten, &rewritten_anchor, "rewritten", None, clock)?;
    let rewritten_intact = verify_dir(&rewritten, None).map_err(text)?.chain_intact();
    let (rewritten_report, rewritten_us) = timed_verify(&rewritten, &read)?;
    checks.add(
        "r.rewritten_journal_contradicted_hash_mismatch",
        rewritten_report.verdict == WitnessVerdict::Contradicted
            && outcomes(&rewritten_report) == ["unreadable(hash)", "hash_mismatch", "hash_mismatch"]
            && rewritten_intact,
        json!({ "rewritten_chain_intact": rewritten_intact, "report": summary(&rewritten_report, rewritten_us) }),
    );
    sections.insert("rewritten".into(), summary(&rewritten_report, rewritten_us));

    let (empty, empty_us) = timed_verify(&journal, &WitnessRead::default())?;
    checks.add(
        "r.no_events_while_the_journal_has_checkpoints_is_no_witness_events",
        empty.verdict == WitnessVerdict::NoWitnessEvents && empty.verdict.alarms() && !empty.verdict.confirms(),
        summary(&empty, empty_us),
    );
    sections.insert("no_events".into(), summary(&empty, empty_us));

    // R3: the anchor directory at open.
    let (writer, opened) =
        JournalWriter::open(&journal, lab_config().with_anchor_dir(work.join("anchor"))).map_err(text)?;
    drop(writer);
    checks.add(
        "r.reopen_with_the_anchor_directory_matches",
        opened.local_anchor == AnchorStatus::Matches && matches!(opened.integrity, Integrity::Verified),
        json!({ "local_anchor_matches": opened.local_anchor == AnchorStatus::Matches,
                "verified": matches!(opened.integrity, Integrity::Verified), "last_seq": opened.last_seq }),
    );

    // R4: channel facts and the cost of a full read.
    let channel = channel_section();
    checks.add("r.channel_facts_readable", channel.get("error").is_none(), channel.clone());
    sections.insert("channel".into(), channel);
    sections.insert("read_cost_sample".into(), cost_sample());
    sections.insert("read_lab_source_us".into(), json!(read_us));

    // R5: nothing registered, nothing written under the product name.
    let registry_lab_after = registry_key_present(LAB_SOURCE_KEY);
    let registry_product_after = registry_key_present(PRODUCT_SOURCE_KEY);
    checks.add(
        "r.no_event_source_registered",
        state["registry_lab_key_before"] == false
            && registry_lab_after == Some(false)
            && state["registry_product_key_before"] == false
            && registry_product_after == Some(false),
        json!({
            "lab_key_before": state["registry_lab_key_before"], "lab_key_after": registry_lab_after,
            "product_key_before": state["registry_product_key_before"], "product_key_after": registry_product_after,
        }),
    );
    let product_after = sink.count(PRODUCT_SOURCE)?;
    checks.add(
        "r.product_source_gained_no_event",
        state["product_events_before"].as_u64() == Some(product_after),
        json!({ "before": state["product_events_before"], "after": product_after }),
    );
    Ok(Value::Object(sections))
}

/// Phase R and the report. The work directory is removed whatever happened.
fn finish(work: &Path, state: &Value, sink: &Sink, clock: &Clock) -> (Value, bool) {
    let mut checks = Checks::default();
    let outcome = phase_analyze(work, state, sink, clock, &mut checks);
    let removed = fs::remove_dir_all(work).is_ok() && !work.exists();
    checks.add("r.work_directory_removed", removed, json!(shown(work)));
    let pass = outcome.is_ok() && checks.all_pass();
    let os = Command::new("cmd")
        .args(["/c", "ver"])
        .stdin(Stdio::null())
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default();
    let (sections, error) = match outcome {
        Ok(sections) => (sections, None),
        Err(error) => (Value::Null, Some(error)),
    };
    let report = json!({
        "experiment": EXPERIMENT,
        "schema": SCHEMA,
        "os": os,
        "mode": sink.mode(),
        "verdict": if pass { "pass" } else { "fail" },
        "error": error,
        "source": LAB_SOURCE,
        "event_id": CHECKPOINT_EVENT_ID,
        "events_written": state["events_written"],
        "event_writes": state["event_writes"],
        "checks": checks.0,
        "results": sections,
        "work_directory": shown(work),
        "generated_utc_ms": utc_now_ms(),
        "not_measured": [
            "clearing the Application log and the System event 104 it leaves (not done on this computer; RADAR-13 does not read the System log)",
            "overwriting of old events when the log is full (not provoked)",
            "a registered event source with a message file (the lab source stays unregistered)",
            "writing as another account than the one running the lab",
        ],
    });
    (report, pass)
}

/// The JSON pointers of strings or keys that must not be stored.
fn private_report(value: &Value) -> Vec<String> {
    let mut needles = vec![":\\".to_owned(), ":/".to_owned(), "\\device\\".to_owned()];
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
                if private(key) {
                    leaks.push(here.clone());
                }
                find_private(item, needles, here, leaks);
            }
        }
        _ => {}
    }
}

fn emit(report: &Value, out: Option<&Path>) -> i32 {
    let leaks = private_report(report);
    if !leaks.is_empty() {
        // Only where, never what.
        eprintln!("privacy guard: the report holds private data at {leaks:?}; nothing was printed or written");
        return 4;
    }
    let rendered = serde_json::to_string_pretty(report).unwrap_or_else(|error| format!("{{\"error\":\"{error}\"}}"));
    println!("{rendered}");
    if let Some(path) = out
        && let Err(error) = fs::write(path, format!("{rendered}\n"))
    {
        eprintln!("could not write the report: {error}");
        return 3;
    }
    0
}

// ----------------------------------------------------------------- commands --

fn run_dry() -> i32 {
    let clock = Clock::new();
    let work = match work_dir("eventlog-witness-lab-dry") {
        Ok(work) => work,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let sink = Sink::Memory(MemoryWitness::new());
    let state = match phase_write(&work, &sink, &clock) {
        Ok(state) => state,
        Err(error) => {
            eprintln!("phase W failed: {error}");
            let _ = fs::remove_dir_all(&work);
            return 1;
        }
    };
    let (report, pass) = finish(&work, &state, &sink, &clock);
    match emit(&report, None) {
        0 if pass => 0,
        0 => 2,
        code => code,
    }
}

fn run_write() -> i32 {
    let clock = Clock::new();
    let work = match work_dir(EXPERIMENT) {
        Ok(work) => work,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    match phase_write(&work, &Sink::EventLog, &clock) {
        Ok(state) => {
            let summary = json!({
                "events_written": state["events_written"],
                "event_writes": state["event_writes"],
                "next": "run `analyze --out <file>`",
            });
            emit(&summary, None)
        }
        Err(error) => {
            eprintln!("phase W failed: {error}");
            1
        }
    }
}

fn run_analyze(out: Option<PathBuf>) -> i32 {
    let clock = Clock::new();
    let work = match work_dir(EXPERIMENT) {
        Ok(work) => work,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let state: Value = match fs::read_to_string(work.join("state.json"))
        .map_err(text)
        .and_then(|content| serde_json::from_str(&content).map_err(text))
    {
        Ok(state) => state,
        Err(error) => {
            eprintln!("no state of phase W ({error}): run `write` first");
            return 1;
        }
    };
    if state["mode"] != "live" {
        eprintln!("the state was not written by `write`");
        return 1;
    }
    let (report, pass) = finish(&work, &state, &Sink::EventLog, &clock);
    match emit(&report, out.as_deref()) {
        0 if pass => 0,
        0 => 2,
        code => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_in_every_form() {
        assert_eq!(parse_rights("0x3"), Some(3));
        assert_eq!(parse_rights("0xf0007"), Some(0xf0007));
        assert_eq!(parse_rights("7"), Some(7));
        assert_eq!(parse_rights("GA"), Some(7));
        assert_eq!(parse_rights("GRGW"), Some(3));
        assert_eq!(parse_rights("XY"), None);
        assert_eq!(parse_rights(""), None);
        assert_eq!(parse_rights("0xzz"), None);
    }

    #[test]
    fn grants_name_well_known_groups_only() {
        let sddl = "O:BAG:SYD:(A;;0x2;;;S-1-15-2-1)(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;IU)\
                    (A;;0x1;;;S-1-5-32-573)(A;;0x3;;;S-1-5-21-1-2-3-1001)(D;;0x4;;;WD)S:(AU;FA;0x7;;;WD)";
        let grants = channel_grants(sddl);
        assert_eq!(
            grants["may_write"],
            json!(["all_application_packages", "local_system", "administrators", "interactive_users", "other_sid"])
        );
        assert_eq!(grants["may_clear"], json!(["local_system", "administrators"]));
        assert_eq!(grants["grants"].as_array().map(Vec::len), Some(7));
        assert_eq!(grants["grants"][6]["ace"], "deny");
        assert!(!grants.to_string().contains("S-1-5-21"), "no machine SID reaches the report");
        assert_eq!(channel_grants("no dacl")["grants"], json!([]));
    }

    #[test]
    fn the_guard_names_where_private_data_is() {
        let report = json!({ "a": "target/x", "b": ["C:\\elsewhere\\y"], "c": { "D:/z": 1 } });
        assert_eq!(private_report(&report), vec!["/b/0".to_owned(), "/c/D:/z".to_owned()]);
    }
}
