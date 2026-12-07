//! Running `r13-sim` as a child process and reading its report.
//!
//! # Algorithm
//!
//! 1. Locate the simulator: the `--sim` path, else `r13-sim.exe` next to the
//!    probe's own executable (both are built into the same target directory).
//! 2. Start it with the scenario's arguments, standard input closed and
//!    standard output and error piped. Two threads read the pipes, each up to
//!    its cap ([`MAX_REPORT_BYTES`], [`MAX_STDERR_BYTES`]); what lies beyond a
//!    cap is drained and discarded, so the child can never block on a full pipe.
//! 3. Wait for the child, polling every [`POLL_INTERVAL`], at most
//!    [`SIM_TIMEOUT`]. On timeout the child is killed and reaped; the
//!    simulator's own watchdog should have ended it long before.
//! 4. Wait at most [`PIPE_DRAIN_TIMEOUT`] for the reader threads. The
//!    simulator's children inherit its standard error; one that outlived it
//!    would keep the pipe open, and the reader is then abandoned (it ends when
//!    the pipe closes) instead of hanging the probe.
//! 5. Parse the first line of standard output as the simulator's [`Report`].
//!
//! `SIM_TIMEOUT` = the simulator's default time limit (5000 ms) + its watchdog
//! grace (1000 ms) + 2000 ms for process start and exit on a busy machine.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use r13_sim::report::Report;

/// Largest report read from standard output. The largest scenario report
/// is about 15 KiB; a megabyte is room for any future one.
pub const MAX_REPORT_BYTES: usize = 1 << 20;

/// Largest part of standard error kept for diagnostics.
pub const MAX_STDERR_BYTES: usize = 16 << 10;

/// Longest a simulator run may take (module documentation).
pub const SIM_TIMEOUT: Duration = Duration::from_millis(
    r13_sim::limits::DEFAULT_TIME_LIMIT_MS as u64 + r13_sim::limits::WATCHDOG_GRACE_MS as u64 + 2_000,
);

/// How often the child is polled.
pub const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Longest wait for the pipe readers after the child has exited.
pub const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// What one simulator run produced.
#[derive(Debug)]
pub struct SimRun {
    /// The exit code; `None` when it was killed or reported none.
    pub exit_code: Option<i32>,
    /// It ran into [`SIM_TIMEOUT`] and was killed.
    pub timed_out: bool,
    /// The parsed report, or why there is none.
    pub report: Result<Report, String>,
    /// The first part of standard error.
    pub stderr: String,
    /// Unix ms just before the start.
    pub spawned_utc_ms: i64,
    /// The child's PID (console diagnostics only).
    pub pid: u32,
}

/// Why the simulator could not be run at all.
#[derive(Debug)]
pub enum SimError {
    /// The executable does not exist.
    NotFound(PathBuf),
    /// Starting it failed.
    Spawn(std::io::Error),
}

impl std::fmt::Display for SimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SimError::NotFound(p) => write!(f, "simulator not found at {}", p.display()),
            SimError::Spawn(e) => write!(f, "could not start the simulator: {e}"),
        }
    }
}

impl std::error::Error for SimError {}

/// The simulator path: `explicit`, else `r13-sim.exe` next to the probe.
pub fn locate(explicit: Option<&Path>) -> Result<PathBuf, SimError> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().map_err(SimError::Spawn)?.with_file_name("r13-sim.exe"),
    };
    if path.is_file() { Ok(path) } else { Err(SimError::NotFound(path)) }
}

fn now_utc_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Reads `source` to the end, keeping at most `cap` bytes.
pub fn read_capped(mut source: impl Read, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match source.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(chunk.get(..n.min(room)).unwrap_or_default());
            }
        }
    }
    kept
}

fn spawn_reader(source: Option<impl Read + Send + 'static>, cap: usize) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    if let Some(source) = source {
        std::thread::spawn(move || {
            let _ = tx.send(read_capped(source, cap));
        });
    }
    rx
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> (Option<i32>, bool) {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (status.code(), false),
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(POLL_INTERVAL),
            _ => {
                let _ = child.kill();
                let code = child.wait().ok().and_then(|s| s.code());
                return (code, true);
            }
        }
    }
}

/// Parses the simulator's single output line.
pub fn parse_report(stdout: &[u8]) -> Result<Report, String> {
    let text = std::str::from_utf8(stdout).map_err(|_| "the report is not UTF-8".to_string())?;
    let line =
        text.lines().find(|l| !l.trim().is_empty()).ok_or_else(|| "the simulator printed nothing".to_string())?;
    serde_json::from_str(line).map_err(|e| format!("the report does not parse: {e}"))
}

/// Runs the simulator once (algorithm in the module documentation).
pub fn run(sim: &Path, args: &[&str]) -> Result<SimRun, SimError> {
    let spawned_utc_ms = now_utc_ms();
    let mut child = Command::new(sim)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(SimError::Spawn)?;
    let pid = child.id();
    let stdout = spawn_reader(child.stdout.take(), MAX_REPORT_BYTES);
    let stderr = spawn_reader(child.stderr.take(), MAX_STDERR_BYTES);
    let (exit_code, timed_out) = wait_with_timeout(&mut child, SIM_TIMEOUT);
    let out = stdout.recv_timeout(PIPE_DRAIN_TIMEOUT).ok();
    let err = stderr.recv_timeout(PIPE_DRAIN_TIMEOUT).ok().unwrap_or_default();
    let report = match out {
        Some(bytes) => parse_report(&bytes),
        None => Err("standard output stayed open after the simulator exited".to_string()),
    };
    Ok(SimRun {
        exit_code,
        timed_out,
        report,
        stderr: String::from_utf8_lossy(&err).trim().to_string(),
        spawned_utc_ms,
        pid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_capped_keeps_the_head_and_drains_the_rest() {
        let data = vec![7u8; 20_000];
        assert_eq!(read_capped(&data[..], 100).len(), 100);
        assert_eq!(read_capped(&data[..], 1 << 20).len(), 20_000);
        assert!(read_capped(&[][..], 10).is_empty());
    }

    #[test]
    fn report_parsing() {
        let line = br#"{"scenario":"hotkey","pid":5,"process_created_filetime":7,"started_utc_ms":1,"finished_utc_ms":2,"steps":[],"children":[],"interactive_clipboard_unchanged":null,"notes":[]}"#;
        let mut text = b"\n".to_vec();
        text.extend_from_slice(line);
        text.extend_from_slice(b"\n");
        let report = parse_report(&text);
        assert!(report.as_ref().is_ok_and(|r| r.scenario == "hotkey" && r.pid == 5), "{report:?}");
        assert!(parse_report(b"").is_err());
        assert!(parse_report(b"{").is_err());
        assert!(parse_report(&[0xFF, 0xFE]).is_err());
    }

    #[test]
    fn missing_simulator_is_reported() {
        let missing = Path::new("target/definitely/not/here/r13-sim.exe");
        assert!(matches!(locate(Some(missing)), Err(SimError::NotFound(_))));
    }

    #[test]
    fn timeout_covers_the_simulator_limits() {
        assert!(SIM_TIMEOUT > Duration::from_millis(u64::from(r13_sim::limits::DEFAULT_TIME_LIMIT_MS)));
    }
}
