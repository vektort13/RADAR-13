//! Self-test canaries: the runtime's side of `RunSelfTest`.
//!
//! One thread runs the canaries one after the other (a canary takes up to
//! [`CLIPBOARD_CHILD_TIMEOUT`]; tests of two sensors never overlap, so their
//! processes never mix). Requests wait in a queue of [`MAX_CANARY_JOBS`] = 8;
//! a request that does not fit is answered `ActionFailed` at once.
//!
//! | sensor | action | canaries reported |
//! |---|---|---|
//! | `win32k_keyboard` | `r13_etw::canary::keyboard_canary` in the service process: `RegisterRawInputDevices` with `RIDEV_REMOVE` for a registration the service does not have (event 1001) | the service process |
//! | `win32k_clipboard` | a child process of the service (`radar13-service __canary-clipboard`) creates a private window station `R13Canary-<pid>`, verifies it is on it, writes and reads the constant `RADAR13-CANARY` there (events 460, 463) | the child |
//! | any other | none: the core does not ask | `ActionFailed { not_implemented }` |
//!
//! The report is `Performed` when the action was carried out; the core then
//! waits up to 6 s for the sensor to deliver a matching event. A failed
//! action is `ActionFailed { reason }` (`failed` or the canary's own step).
//!
//! Safety: the clipboard canary never touches the interactive window
//! station's clipboard: the child changes its *process* window station to
//! a new one before it opens a clipboard, and verifies that first (see
//! `r13_etw::canary`). The keyboard canary captures nothing.

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use r13_model::{SourceId, reason};

use super::cli::CANARY_CHILD_COMMAND;
use crate::core::{Input, SelfTestReport, SensorSignal};

/// Longest wait for the clipboard canary child.
pub const CLIPBOARD_CHILD_TIMEOUT: Duration = Duration::from_secs(10);
/// Queued canary requests.
pub const MAX_CANARY_JOBS: usize = 8;

/// The canary thread.
#[derive(Debug)]
pub struct CanaryRunner {
    jobs: SyncSender<(SourceId, u64)>,
    thread: JoinHandle<()>,
}

/// The signal for a self-test whose canary could not be queued or run:
/// `ActionFailed { failed }`.
pub fn refused(test: u64) -> SensorSignal {
    SensorSignal::SelfTest {
        test,
        canaries: Vec::new(),
        report: SelfTestReport::ActionFailed { reason: reason::FAILED.into() },
    }
}

/// Runs one canary and returns the signal for the core.
pub fn run_canary(source: SourceId, test: u64) -> SensorSignal {
    let failed = |error: &dyn std::fmt::Display| {
        diag!("radar13-service: self-test {test} of {}: {error}", super::supervise::source_name(source));
        SensorSignal::SelfTest {
            test,
            canaries: Vec::new(),
            report: SelfTestReport::ActionFailed { reason: reason::FAILED.into() },
        }
    };
    match source {
        SourceId::Win32kKeyboard => match r13_etw::canary::keyboard_canary() {
            Ok(report) => {
                SensorSignal::SelfTest { test, canaries: vec![report.process], report: SelfTestReport::Performed }
            }
            Err(error) => failed(&error),
        },
        SourceId::Win32kClipboard => {
            let exe = match std::env::current_exe() {
                Ok(exe) => exe,
                Err(error) => return failed(&error),
            };
            let mut command = Command::new(exe);
            command.arg(CANARY_CHILD_COMMAND);
            match r13_etw::canary::run_clipboard_canary(&mut command, CLIPBOARD_CHILD_TIMEOUT) {
                Ok(report) => {
                    SensorSignal::SelfTest { test, canaries: vec![report.process], report: SelfTestReport::Performed }
                }
                Err(error) => failed(&error),
            }
        }
        _ => SensorSignal::SelfTest {
            test,
            canaries: Vec::new(),
            report: SelfTestReport::ActionFailed { reason: reason::NOT_IMPLEMENTED.into() },
        },
    }
}

impl CanaryRunner {
    /// Starts the canary thread; reports go to `tx`.
    pub fn start(tx: SyncSender<Input>, stop: Arc<AtomicBool>) -> std::io::Result<Self> {
        let (jobs, queue) = sync_channel::<(SourceId, u64)>(MAX_CANARY_JOBS);
        let thread = std::thread::Builder::new().name("r13-canary".into()).spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let (source, test) = match queue.recv_timeout(super::supervise::POLL) {
                    Ok(job) => job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                let signal = std::panic::catch_unwind(|| run_canary(source, test)).unwrap_or_else(|_| refused(test));
                if tx.send(Input::Sensor { source, signal }).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self { jobs, thread })
    }

    /// Queues a canary. `false` when the queue is full or the thread is
    /// gone: the caller then feeds the core [`refused`] at once.
    pub fn submit(&self, source: SourceId, test: u64) -> bool {
        match self.jobs.try_send((source, test)) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    /// Waits for the thread (after the stop flag was set).
    pub fn join(self) {
        drop(self.jobs);
        let _ = self.thread.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_without_a_canary_are_not_implemented() {
        match run_canary(SourceId::KernelProcess, 3) {
            SensorSignal::SelfTest { test: 3, canaries, report: SelfTestReport::ActionFailed { reason } } => {
                assert!(canaries.is_empty());
                assert_eq!(reason, reason::NOT_IMPLEMENTED);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_full_queue_answers_at_once() {
        let (tx, _rx) = sync_channel(1);
        let stop = Arc::new(AtomicBool::new(true));
        let runner = CanaryRunner::start(tx, Arc::clone(&stop)).expect("thread");
        runner.join();
        let (jobs, _queue) = sync_channel::<(SourceId, u64)>(0);
        let thread = std::thread::spawn(|| {});
        let runner = CanaryRunner { jobs, thread };
        assert!(!runner.submit(SourceId::Win32kKeyboard, 9));
        assert!(matches!(
            refused(9),
            SensorSignal::SelfTest { test: 9, report: SelfTestReport::ActionFailed { .. }, .. }
        ));
        runner.join();
    }
}
