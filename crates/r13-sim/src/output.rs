//! Standard output, the exactly-once rule and the watchdog.
//!
//! # Exactly one report
//!
//! Two threads can want to print the final output: the scenario thread when
//! it is done, and the watchdog when the time limit plus grace has passed.
//! [`OutputGate::claim`] is an atomic test-and-set; only the thread that
//! wins it prints. The loser never prints.
//!
//! # Watchdog
//!
//! The cooperative path (see [`crate::pacing`]) handles a time limit by
//! returning an error and letting guards clean up. It cannot help when one
//! Windows call blocks. [`Watchdog::arm`] therefore starts a thread that
//! waits `time limit + grace` on a channel:
//!
//! * if the scenario thread disarms it first, it ends silently;
//! * otherwise it runs its action. In the simulator the action claims the
//!   gate, prints the report as it stands (with a note saying the watchdog
//!   ended the run) and calls `std::process::exit(3)`. If the scenario
//!   thread already holds the gate (it is printing), the action waits one
//!   more grace period and then exits with the code the scenario thread
//!   announced.
//!
//! Ending the process this way skips destructors. What was installed still
//! goes away, by operating-system rules: hooks and hot keys die with their
//! thread, Raw Input registrations and windows with the process, an open
//! clipboard is closed, the private window station is destroyed with its
//! last handle, and child processes are killed by the job object.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::error::SimError;
use crate::report::Outcome;

/// Writes one line to standard output and flushes it. A closed or broken
/// stdout is an error, never a panic.
pub(crate) fn write_stdout_line(line: &str) -> Result<(), SimError> {
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| SimError::Output(e.to_string()))
}

/// Decides which thread prints the final output. See the module documentation.
#[derive(Debug, Default)]
pub(crate) struct OutputGate {
    claimed: AtomicBool,
    exit_code: AtomicU8,
}

impl OutputGate {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Returns `true` for exactly one caller, ever. That caller's outcome is
    /// remembered as the process exit code.
    pub(crate) fn claim(&self, outcome: Outcome) -> bool {
        let won = self.claimed.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok();
        if won {
            self.exit_code.store(outcome.exit_code(), Ordering::SeqCst);
        }
        won
    }

    /// The exit code announced by the winner of [`OutputGate::claim`] (0 before any claim).
    pub(crate) fn exit_code(&self) -> u8 {
        self.exit_code.load(Ordering::SeqCst)
    }

    /// Lets the winner correct the announced code (printing failed).
    pub(crate) fn set_exit_code(&self, outcome: Outcome) {
        self.exit_code.store(outcome.exit_code(), Ordering::SeqCst);
    }
}

/// A thread that runs an action unless disarmed in time.
#[derive(Debug)]
pub(crate) struct Watchdog {
    disarm: Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Starts the watchdog: `action` runs on the watchdog thread once
    /// `fire_after` has passed without [`Watchdog::disarm`].
    pub(crate) fn arm(fire_after: Duration, action: impl FnOnce() + Send + 'static) -> std::io::Result<Self> {
        let (disarm, armed) = channel::<()>();
        let thread = std::thread::Builder::new().name("r13-sim-watchdog".to_string()).spawn(move || {
            // A message or a dropped sender both mean "disarmed".
            if matches!(armed.recv_timeout(fire_after), Err(RecvTimeoutError::Timeout)) {
                action();
            }
        })?;
        Ok(Self { disarm, thread: Some(thread) })
    }

    /// Disarms the watchdog and waits for its thread to end. After this
    /// returns, the action either has completed or will never run.
    pub(crate) fn disarm(mut self) {
        let _ = self.disarm.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc::sync_channel;
    use std::time::Instant;

    #[test]
    fn gate_has_exactly_one_winner() {
        let gate = Arc::new(OutputGate::new());
        assert_eq!(gate.exit_code(), 0);
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || gate.claim(if i % 2 == 0 { Outcome::TimeLimit } else { Outcome::Deviated }))
            })
            .collect();
        let winners = threads.into_iter().map(|t| t.join().unwrap()).filter(|won| *won).count();
        assert_eq!(winners, 1);
        assert!(matches!(gate.exit_code(), 1 | 3));
        let before = gate.exit_code();
        assert!(!gate.claim(Outcome::Internal));
        assert_eq!(gate.exit_code(), before, "a loser does not change the announced code");
        gate.set_exit_code(Outcome::Internal);
        assert_eq!(gate.exit_code(), 4);
    }

    #[test]
    fn watchdog_fires_after_its_delay() {
        let (fired, wait) = sync_channel::<Instant>(1);
        let start = Instant::now();
        let watchdog = Watchdog::arm(Duration::from_millis(30), move || {
            let _ = fired.send(Instant::now());
        })
        .expect("thread");
        let at = wait.recv_timeout(Duration::from_secs(30)).expect("the watchdog must fire");
        assert!(at.duration_since(start) >= Duration::from_millis(30));
        watchdog.disarm(); // after firing: harmless, joins the finished thread
    }

    #[test]
    fn disarmed_watchdog_never_fires() {
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        let watchdog =
            Watchdog::arm(Duration::from_secs(3_600), move || flag.store(true, Ordering::SeqCst)).expect("thread");
        let start = Instant::now();
        watchdog.disarm();
        // `disarm` joined the thread: the decision is final, no waiting needed.
        assert!(!fired.load(Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_secs(60));
    }

    #[test]
    fn dropping_the_handle_also_disarms() {
        let (fired, wait) = sync_channel::<()>(1);
        let watchdog = Watchdog::arm(Duration::from_secs(3_600), move || {
            let _ = fired.send(());
        })
        .expect("thread");
        let Watchdog { disarm, thread } = watchdog;
        drop(disarm);
        thread.expect("thread handle").join().expect("join");
        // The action owned the only sender; if it had run, a message would be there.
        assert!(wait.try_recv().is_err());
    }

    #[test]
    fn writing_a_line_to_stdout_works() {
        // Under the test harness stdout is captured; the call must still succeed.
        assert_eq!(write_stdout_line(""), Ok(()));
    }
}
