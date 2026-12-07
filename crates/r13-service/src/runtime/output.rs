//! Where the service's output lines go: the console, or the installed
//! service's log file.
//!
//! The developer console prints machine-readable events on standard output
//! ([`super::emit`]) and human-readable diagnostics on standard error
//! ([`diagnostic`], through the `diag!` macro of the runtime). A Windows
//! service has no console: its standard handles are not set, and whatever it
//! printed would be lost. The installed service therefore calls
//! [`open_service_log`] first thing, and from then on every line goes to a
//! file in the logs directory instead.
//!
//! # The service log ([`ServiceLog`])
//!
//! 1. Opening: if `service.log` exists in the directory it is renamed to
//!    `service.log.1`, replacing an older one; then a new `service.log` is
//!    created. So every start of the service begins a new file and the
//!    previous run's file is kept.
//! 2. Every line is one JSON object: the event line exactly as the console
//!    would print it, with `"logged_utc_ms"` (the wall clock when it was
//!    written) added; a diagnostic becomes
//!    `{"event":"diagnostic","text":...,"logged_utc_ms":...}`.
//! 3. A line longer than [`MAX_LOG_LINE_BYTES`] = 64 KiB is replaced by
//!    `{"event":"log_line_too_long","bytes":N}` (no event of the service comes
//!    near that; the rule bounds what one line can cost).
//! 4. When a line (with its line end) would make a non-empty file larger
//!    than its cap ([`MAX_LOG_BYTES`] = 8 MiB in the service), the file is
//!    renamed to `service.log.1` (replacing it) and a new one is started;
//!    the line goes into the new file.
//! 5. A write, rename or open that fails is counted in
//!    [`LogStats::lines_lost`] and the line is lost; the service goes on. After
//!    a failed rotation the log stays closed until the next start.
//!
//! The two files together never hold more than twice the cap (16 MiB), plus
//! one line. What the log does NOT keep: lines older than the previous
//! rotation, and anything printed before [`open_service_log`] succeeded.
//! The file lies in the logs directory the installer creates (SYSTEM full
//! control, Administrators read); this module neither creates that directory
//! nor checks its access list.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Cap of one log file in the installed service.
pub const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;
/// Longest line written as it is (module documentation, step 3).
pub const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
/// Name of the current log file.
pub const LOG_FILE: &str = "service.log";
/// Name of the previous log file.
pub const PREVIOUS_LOG_FILE: &str = "service.log.1";

/// Counters of one service log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogStats {
    /// Lines written.
    pub lines_written: u64,
    /// Lines that could not be written.
    pub lines_lost: u64,
    /// Times the file was renamed to [`PREVIOUS_LOG_FILE`] because it was full.
    pub rotations: u64,
}

/// A log file with a size cap (module documentation).
#[derive(Debug)]
pub struct ServiceLog {
    dir: PathBuf,
    cap: u64,
    file: Option<File>,
    written: u64,
    stats: LogStats,
}

fn rotate_into_previous(dir: &Path) -> io::Result<()> {
    let current = dir.join(LOG_FILE);
    match fs::symlink_metadata(&current) {
        Ok(_) => fs::rename(&current, dir.join(PREVIOUS_LOG_FILE)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn create_log(dir: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(LOG_FILE))
}

impl ServiceLog {
    /// Opens the log in `dir` with a cap of `cap` bytes per file (module
    /// documentation, step 1). `dir` must exist.
    pub fn open(dir: &Path, cap: u64) -> io::Result<Self> {
        rotate_into_previous(dir)?;
        let file = create_log(dir)?;
        Ok(Self { dir: dir.to_path_buf(), cap, file: Some(file), written: 0, stats: LogStats::default() })
    }

    /// The counters.
    pub fn stats(&self) -> LogStats {
        self.stats
    }

    /// Writes one line (without its line end).
    pub fn write_line(&mut self, line: &str) {
        let replaced;
        let line = if line.len() > MAX_LOG_LINE_BYTES {
            replaced = format!(r#"{{"event":"log_line_too_long","bytes":{}}}"#, line.len());
            replaced.as_str()
        } else {
            line
        };
        let length = u64::try_from(line.len()).unwrap_or(u64::MAX).saturating_add(1);
        if self.written > 0 && self.written.saturating_add(length) > self.cap {
            self.file = None;
            match rotate_into_previous(&self.dir).and_then(|()| create_log(&self.dir)) {
                Ok(file) => {
                    self.file = Some(file);
                    self.written = 0;
                    self.stats.rotations = self.stats.rotations.saturating_add(1);
                }
                Err(_) => {
                    self.stats.lines_lost = self.stats.lines_lost.saturating_add(1);
                    return;
                }
            }
        }
        let Some(file) = self.file.as_mut() else {
            self.stats.lines_lost = self.stats.lines_lost.saturating_add(1);
            return;
        };
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        match file.write_all(&bytes) {
            Ok(()) => {
                self.written = self.written.saturating_add(length);
                self.stats.lines_written = self.stats.lines_written.saturating_add(1);
            }
            Err(_) => self.stats.lines_lost = self.stats.lines_lost.saturating_add(1),
        }
    }
}

/// The service log of this process, once [`open_service_log`] succeeded.
static LOG: Mutex<Option<ServiceLog>> = Mutex::new(None);

/// Sends every later line of this process to a [`ServiceLog`] in `dir` with
/// the cap [`MAX_LOG_BYTES`].
///
/// # Errors
///
/// The error of [`ServiceLog::open`]; output then stays on the (absent)
/// console.
pub fn open_service_log(dir: &Path) -> io::Result<()> {
    let log = ServiceLog::open(dir, MAX_LOG_BYTES)?;
    *LOG.lock().unwrap_or_else(PoisonError::into_inner) = Some(log);
    Ok(())
}

/// The counters of the service log; `None` while output goes to the console.
pub fn log_stats() -> Option<LogStats> {
    LOG.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(ServiceLog::stats)
}

fn logged_now() -> i64 {
    r13_winsec::clock::now().utc_ms
}

/// Adds `"logged_utc_ms"` to an object line.
fn with_logged_time(mut object: serde_json::Map<String, serde_json::Value>) -> String {
    object.insert("logged_utc_ms".into(), serde_json::Value::from(logged_now()));
    serde_json::Value::Object(object).to_string()
}

/// Writes one event object: to the service log when it is open, otherwise
/// as one line on standard output (a failed write is ignored).
pub fn event_line(object: serde_json::Map<String, serde_json::Value>) {
    let mut log = LOG.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(log) = log.as_mut() {
        log.write_line(&with_logged_time(object));
        return;
    }
    drop(log);
    let line = serde_json::Value::Object(object).to_string();
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Writes one diagnostic: to the service log when it is open (as a
/// `diagnostic` event), otherwise as one line on standard error (a failed
/// write is ignored).
pub fn diagnostic(text: &str) {
    let mut log = LOG.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(log) = log.as_mut() {
        let mut object = serde_json::Map::new();
        object.insert("event".into(), "diagnostic".into());
        object.insert("text".into(), text.into());
        log.write_line(&with_logged_time(object));
        return;
    }
    drop(log);
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{text}");
    let _ = err.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("r13-service-log-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn read(dir: &Path, name: &str) -> String {
        fs::read_to_string(dir.join(name)).unwrap_or_default()
    }

    #[test]
    fn a_start_keeps_the_previous_file_and_begins_a_new_one() {
        let dir = temp_dir("start");
        fs::write(dir.join(LOG_FILE), "old run\n").expect("seed");
        fs::write(dir.join(PREVIOUS_LOG_FILE), "older run\n").expect("seed");
        let mut log = ServiceLog::open(&dir, 1_000).expect("opens");
        log.write_line(r#"{"event":"started"}"#);
        assert_eq!(read(&dir, LOG_FILE), "{\"event\":\"started\"}\n");
        assert_eq!(read(&dir, PREVIOUS_LOG_FILE), "old run\n", "the older run is replaced");
        drop(log);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_file_is_rotated_and_never_exceeds_its_cap() {
        let dir = temp_dir("cap");
        let cap = 40;
        let mut log = ServiceLog::open(&dir, cap).expect("opens");
        let line = "x".repeat(19); // 20 bytes with its line end
        log.write_line(&line);
        log.write_line(&line);
        assert_eq!(read(&dir, LOG_FILE).len(), 40, "exactly at the cap");
        log.write_line("y");
        assert_eq!(read(&dir, LOG_FILE), "y\n", "the next line starts a new file");
        assert_eq!(read(&dir, PREVIOUS_LOG_FILE).len(), 40);
        assert_eq!(log.stats(), LogStats { lines_written: 3, lines_lost: 0, rotations: 1 });
        // A single line larger than the cap is written to an empty file.
        let mut fresh = ServiceLog::open(&dir, 4).expect("opens");
        fresh.write_line("longer than four");
        assert_eq!(read(&dir, LOG_FILE), "longer than four\n");
        drop((log, fresh));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_oversized_line_is_replaced_by_its_length() {
        let dir = temp_dir("long");
        let mut log = ServiceLog::open(&dir, MAX_LOG_BYTES).expect("opens");
        log.write_line(&"z".repeat(MAX_LOG_LINE_BYTES));
        log.write_line(&"z".repeat(MAX_LOG_LINE_BYTES + 1));
        let text = read(&dir, LOG_FILE);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LOG_LINE_BYTES, "at the cap the line is kept");
        assert_eq!(lines[1], format!(r#"{{"event":"log_line_too_long","bytes":{}}}"#, MAX_LOG_LINE_BYTES + 1));
        drop(log);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_directory_is_an_error() {
        let dir = std::env::temp_dir().join(format!("r13-service-log-missing-{}", std::process::id()));
        assert!(ServiceLog::open(&dir, 10).is_err());
    }
}
