//! Child processes of the simulator: starting them, talking to them, and
//! making sure none is left behind.
//!
//! # Lifetime guarantees
//!
//! Three independent mechanisms end a child:
//!
//! 1. the child's own time limit, which is shorter than the parent's;
//! 2. [`SpawnedChild`]'s destructor, which terminates the child if it is
//!    still running when the parent's scenario code leaves (normally or with
//!    an error);
//! 3. a job object created with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` whose
//!    only handle the parent holds: when the parent process ends for *any*
//!    reason — including the watchdog's `exit` and a crash — Windows
//!    terminates every process in the job.
//!
//! The child is assigned to the job right after it is created, not
//! atomically with creation. In that gap only mechanisms 1 and 2 apply; the
//! children never start processes themselves.
//!
//! # Start
//!
//! `std::process::Command` (which calls `CreateProcessW`) starts the
//! simulator's own executable with `CREATE_NO_WINDOW`, standard input and
//! output connected to pipes and standard error discarded. The creation
//! time is read with `GetProcessTimes` from the process handle that
//! `CreateProcessW` returned and that the parent still holds, so it
//! describes exactly the instance that was started.
//!
//! # Reading
//!
//! A reader thread per child reads protocol lines (see [`crate::protocol`])
//! and passes each decoded message through a bounded channel. The scenario
//! thread waits on the channel with the time left before the deadline, so
//! it is woken by the message itself, not by polling. The thread ends at end
//! of input, after the final report, after the first protocol error, or
//! after [`limits::MAX_CHILD_MESSAGES`] messages.

use std::io::{BufReader, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::JoinHandle;

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows::Win32::System::Threading::{CREATE_NO_WINDOW, CreateEventW, SetEvent, WaitForSingleObject};
use windows::core::PCWSTR;

use super::{OwnedHandle, ProcessTimes, WinResult, last_error, process_times, win};
use crate::error::SimError;
use crate::limits;
use crate::pacing::{Deadline, wait_millis};
use crate::protocol::{self, ChildMessage, ParentCommand, ProtocolError};

/// A job object that kills its processes when its last handle closes.
#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);

impl Job {
    /// Creates an unnamed job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub(crate) fn kill_on_close() -> WinResult<Self> {
        // SAFETY: no name and no security attributes: nothing is borrowed.
        let job = OwnedHandle::new(win(unsafe { CreateJobObjectW(None, PCWSTR::null()) })?);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0);
        // SAFETY: `info` is a fully initialised structure of the class named
        // by the second argument, and `size` is its size.
        win(unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                size,
            )
        })?;
        Ok(Self(job))
    }

    /// Puts a process into the job.
    fn assign(&self, process: HANDLE) -> WinResult<()> {
        // SAFETY: both handles are live; failure is reported, not undefined.
        win(unsafe { AssignProcessToJobObject(self.0.raw(), process) })
    }
}

/// An auto-reset event, initially not signalled: each [`signal`] releases one wait.
pub(crate) fn new_event() -> WinResult<OwnedHandle> {
    // SAFETY: no name and no security attributes: nothing is borrowed.
    win(unsafe { CreateEventW(None, false, false, PCWSTR::null()) }).map(OwnedHandle::new)
}

/// Signals an event created by [`new_event`].
pub(crate) fn signal(event: &OwnedHandle) -> WinResult<()> {
    // SAFETY: `event` owns a live event handle.
    win(unsafe { SetEvent(event.raw()) })
}

/// How a child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExitInfo {
    /// The process exit code.
    pub(crate) code: u32,
    /// Creation and exit time from the kernel (exit is 0 if it could not be read).
    pub(crate) times: ProcessTimes,
}

type Incoming = Result<ChildMessage, ProtocolError>;

/// How long the parent waits for the exit code of a child whose output
/// ended without a report, to put the code into the error message.
const SILENT_CHILD_EXIT_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// A running child of the simulator. Terminated on drop if still running.
#[derive(Debug)]
pub(crate) struct SpawnedChild {
    role: &'static str,
    child: Child,
    pid: u32,
    created: u64,
    job_assigned: WinResult<()>,
    stdin: Option<ChildStdin>,
    incoming: Receiver<Incoming>,
    reader: Option<JoinHandle<()>>,
    exited: bool,
}

fn reader_loop(stdout: std::process::ChildStdout, sender: SyncSender<Incoming>) {
    let mut reader = BufReader::new(stdout);
    for _ in 0..limits::MAX_CHILD_MESSAGES {
        let item = match protocol::read_bounded_line(&mut reader, limits::MAX_CHILD_LINE_BYTES) {
            Ok(Some(line)) => protocol::decode(&line),
            Ok(None) => return,
            Err(e) => Err(ProtocolError::Line(e)),
        };
        let last = !matches!(item, Ok(ChildMessage::Ready { .. }));
        if sender.send(item).is_err() || last {
            return;
        }
    }
    let _ = sender.send(Err(ProtocolError::Malformed(format!("more than {} messages", limits::MAX_CHILD_MESSAGES))));
}

impl SpawnedChild {
    /// Starts the simulator's own executable with `args` and puts it into `job`.
    pub(crate) fn spawn(role: &'static str, args: &[String], job: &Job) -> Result<Self, SimError> {
        let exe = std::env::current_exe().map_err(|e| SimError::Spawn(format!("own executable path: {e}")))?;
        let mut child = Command::new(exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .map_err(|e| SimError::Spawn(format!("CreateProcessW: {e}")))?;
        let pid = child.id();
        let handle = HANDLE(child.as_raw_handle());
        let job_assigned = job.assign(handle);
        let created = process_times(handle).map(|t| t.created).unwrap_or(0);
        let stdin = child.stdin.take();
        let (sender, incoming) = sync_channel::<Incoming>(limits::MAX_CHILD_MESSAGES + 1);
        let reader = match child.stdout.take() {
            Some(stdout) => std::thread::Builder::new()
                .name(format!("r13-sim-read-{role}"))
                .spawn(move || reader_loop(stdout, sender))
                .map_err(|e| SimError::Spawn(format!("reader thread: {e}"))),
            None => Err(SimError::Spawn("child has no stdout pipe".to_string())),
        };
        // Build the guard first so that a failure below still terminates the child.
        let mut this = Self { role, child, pid, created, job_assigned, stdin, incoming, reader: None, exited: false };
        this.reader = Some(reader?);
        Ok(this)
    }

    /// Process id of the child.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Creation time of the child (FILETIME), read from its process handle; 0 if that failed.
    pub(crate) fn created(&self) -> u64 {
        self.created
    }

    /// Result of putting the child into the kill-on-close job.
    pub(crate) fn job_assigned(&self) -> WinResult<()> {
        self.job_assigned
    }

    /// Waits for the child's next protocol message, at most until `deadline`.
    pub(crate) fn next_message(&mut self, deadline: &Deadline) -> Result<ChildMessage, SimError> {
        match self.incoming.recv_timeout(deadline.remaining()) {
            Ok(Ok(message)) => Ok(message),
            Ok(Err(e)) => Err(SimError::ChildProtocol { role: self.role, detail: e.to_string() }),
            Err(RecvTimeoutError::Timeout) => Err(SimError::TimeLimit),
            Err(RecvTimeoutError::Disconnected) => {
                let detail = match self.exit_code_after_silence(deadline) {
                    Some(code) => format!("its output ended without a report and it exited with code {code}"),
                    None => "its output ended without a report".to_string(),
                };
                Err(SimError::ChildFailed { role: self.role, detail })
            }
        }
    }

    /// For the error message of a child whose output ended early: its exit
    /// code, if the process ends within [`SILENT_CHILD_EXIT_WAIT`] (and the
    /// deadline). A closed pipe normally means the process is ending.
    fn exit_code_after_silence(&mut self, deadline: &Deadline) -> Option<u32> {
        let handle = HANDLE(self.child.as_raw_handle());
        let wait = deadline.remaining().min(SILENT_CHILD_EXIT_WAIT);
        // SAFETY: `handle` is the live process handle owned by `self.child`.
        if unsafe { WaitForSingleObject(handle, wait_millis(wait)) } != WAIT_OBJECT_0 {
            return None;
        }
        let status = self.child.try_wait().ok().flatten()?;
        self.exited = true;
        // On Windows `code()` is always present; the bit pattern is the DWORD exit code.
        status.code().map(|c| c as u32)
    }

    /// Sends one command line to the child.
    pub(crate) fn send(&mut self, command: ParentCommand) -> Result<(), SimError> {
        let role = self.role;
        let failed = |e: std::io::Error| SimError::ChildFailed {
            role,
            detail: format!("cannot send '{}': {e}", command.as_line()),
        };
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(SimError::ChildFailed { role, detail: "its input is already closed".to_string() });
        };
        stdin.write_all(command.as_line().as_bytes()).map_err(failed)?;
        stdin.write_all(b"\n").map_err(failed)?;
        stdin.flush().map_err(failed)
    }

    /// Waits for the child to exit, at most until `deadline`.
    ///
    /// Closes the child's input first (end of input tells a child to finish).
    /// `Err(SimError::TimeLimit)` leaves the child running; dropping the
    /// guard then terminates it.
    pub(crate) fn wait_exit(&mut self, deadline: &Deadline) -> Result<ExitInfo, SimError> {
        self.stdin = None;
        let handle = HANDLE(self.child.as_raw_handle());
        // SAFETY: `handle` is the live process handle owned by `self.child`.
        let waited = unsafe { WaitForSingleObject(handle, wait_millis(deadline.remaining())) };
        if waited == WAIT_TIMEOUT {
            return Err(SimError::TimeLimit);
        }
        if waited != WAIT_OBJECT_0 {
            return Err(SimError::Api { api: "WaitForSingleObject", code: last_error() });
        }
        let status = self
            .child
            .try_wait()
            .map_err(|e| SimError::ChildFailed { role: self.role, detail: format!("exit status: {e}") })?
            .ok_or(SimError::ChildFailed { role: self.role, detail: "signalled but no exit status".to_string() })?;
        self.exited = true;
        let times = process_times(handle).unwrap_or(ProcessTimes { created: self.created, exited: 0 });
        // On Windows `code()` is always present; the bit pattern is the DWORD exit code.
        let code = status.code().map_or(u32::MAX, |c| c as u32);
        Ok(ExitInfo { code, times })
    }
}

impl Drop for SpawnedChild {
    fn drop(&mut self) {
        self.stdin = None;
        if !self.exited {
            // Still running (or state unknown): terminate. `kill` on a
            // process that has already exited is a harmless error.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // The child's end of the pipe is closed now, so the reader sees end
        // of input (or a full channel that we drop here) and finishes.
        while self.incoming.try_recv().is_ok() {}
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn job_is_created_with_kill_on_close() {
        let job = Job::kill_on_close().expect("job");
        // An invalid process handle is refused, not accepted silently.
        assert!(job.assign(HANDLE(std::ptr::null_mut())).is_err());
    }

    #[test]
    fn events_signal() {
        let event = new_event().expect("event");
        // SAFETY: live event handle; zero timeout.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_TIMEOUT);
        signal(&event).expect("signal");
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_OBJECT_0);
        // Auto-reset: the successful wait consumed the signal.
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_TIMEOUT);
    }

    #[test]
    fn spawning_a_missing_role_is_reported() {
        // The test executable is not the simulator: it does not speak the
        // protocol. Whatever it prints, the parent must end up with a typed
        // error and no leftover process.
        let job = Job::kill_on_close().expect("job");
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(20));
        let mut child = match SpawnedChild::spawn(
            "clip-isolated",
            &["--list".to_string(), "--format".to_string(), "terse".to_string(), "no_such_test_name_zzz".to_string()],
            &job,
        ) {
            Ok(child) => child,
            Err(e) => panic!("spawn: {e}"),
        };
        assert_ne!(child.pid(), 0);
        assert_ne!(child.created(), 0);
        assert_eq!(child.job_assigned(), Ok(()));
        let message = child.next_message(&deadline);
        assert!(
            matches!(message, Err(SimError::ChildProtocol { .. }) | Err(SimError::ChildFailed { .. })),
            "{message:?}"
        );
        let exit = child.wait_exit(&deadline).expect("exit");
        assert!(exit.times.exited >= exit.times.created);
        assert_eq!(exit.times.created, child.created());
    }
}
