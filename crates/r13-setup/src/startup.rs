//! Elevated interactive startup for administrators. No credentials are stored.

use crate::layout::{Layout, WINDOW_RUN_ARGS};
use crate::ops::RegValue;

/// Fixed task name in the scheduler's root folder.
pub const TASK_NAME: &str = "RADAR-13 UI";
/// Only SYSTEM and administrators may read, run or modify the task.
pub const TASK_SDDL: &str = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// Legacy 32-bit Run location, accessed in the installer's 64-bit registry view.
pub const RUN32_KEY: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";

/// A complete task snapshot for rollback, including its security descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    /// Scheduler XML, including the enabled state.
    pub xml: String,
    /// Owner, group and DACL in SDDL form.
    pub sddl: String,
    /// Whether the task is enabled.
    pub enabled: bool,
}

impl Task {
    /// Identifies this installer's task before an update or removal.
    pub fn is_ours(&self) -> bool {
        self.xml.contains("<Source>RADAR-13</Source>")
    }
}

/// Autostart state changed as one rollback-capable installer step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The elevated task, if present.
    pub task: Option<Task>,
    /// Legacy RADAR-13 value in the 64-bit Run key.
    pub run: Option<RegValue>,
    /// Legacy RADAR-13 value in the 32-bit Run key.
    pub run32: Option<RegValue>,
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// One elevated UI per administrator's interactive session. Parallel instances
/// permit simultaneous console/RDP sessions; the UI has its own session mutex.
pub fn installed(layout: &Layout, enabled: bool) -> State {
    let command = escape(&layout.window_exe().to_string_lossy());
    let directory = escape(&layout.install_dir.to_string_lossy());
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>RADAR-13</Author><Source>RADAR-13</Source><URI>\{TASK_NAME}</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Administrators"><GroupId>S-1-5-32-544</GroupId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>{enabled}</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>
  <Actions Context="Administrators"><Exec><Command>{command}</Command><Arguments>{WINDOW_RUN_ARGS}</Arguments><WorkingDirectory>{directory}</WorkingDirectory></Exec></Actions>
</Task>"#
    );
    State { task: Some(Task { xml, sddl: TASK_SDDL.to_string(), enabled }), ..State::default() }
}

#[cfg(windows)]
pub(crate) mod windows {
    use super::{TASK_NAME, Task};
    use crate::ops::{OpsError, OpsResult};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{
        ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_DONT_ADD_PRINCIPAL_ACE,
        TASK_IGNORE_REGISTRATION_TRIGGERS, TASK_LOGON_GROUP, TaskScheduler,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::BSTR;

    struct Apartment(bool);
    impl Drop for Apartment {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: balances this thread's successful CoInitializeEx.
                unsafe { CoUninitialize() };
            }
        }
    }

    fn error(api: &'static str, error: windows::core::Error) -> OpsError {
        OpsError::Os { api, code: error.code().0 as u32, what: TASK_NAME.to_string() }
    }

    fn absent(error: &windows::core::Error) -> bool {
        matches!(error.code().0 as u32, 0x80070002 | 0x80070003)
    }

    struct Scheduler {
        folder: ITaskFolder,
        _apartment: Apartment,
    }

    fn connect() -> OpsResult<Scheduler> {
        // SAFETY: initialises COM on this thread; all interfaces are local to it.
        let status = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let apartment = if status.is_ok() {
            Apartment(true)
        } else if status.0 as u32 == 0x80010106 {
            // already initialised as STA
            Apartment(false)
        } else {
            return Err(error("CoInitializeEx", windows::core::Error::from_hresult(status)));
        };
        // SAFETY: local COM server; the requested interface owns its reference.
        let service: ITaskService = unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| error("CoCreateInstance(TaskScheduler)", e))?;
        let empty = VARIANT::default();
        // SAFETY: empty variants select the local machine and current credentials.
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(|e| error("ITaskService::Connect", e))?;
        // SAFETY: valid root folder name.
        let folder =
            unsafe { service.GetFolder(&BSTR::from("\\")) }.map_err(|e| error("ITaskService::GetFolder", e))?;
        Ok(Scheduler { folder, _apartment: apartment })
    }

    pub fn read() -> OpsResult<Option<Task>> {
        let scheduler = connect()?;
        // SAFETY: valid fixed name, no path supplied by an untrusted client.
        let task = match unsafe { scheduler.folder.GetTask(&BSTR::from(TASK_NAME)) } {
            Ok(task) => task,
            Err(e) if absent(&e) => return Ok(None),
            Err(e) => return Err(error("ITaskFolder::GetTask", e)),
        };
        // SAFETY: read-only queries on a live registered task.
        let (xml, sddl, enabled) = unsafe { (task.Xml(), task.GetSecurityDescriptor(7), task.Enabled()) };
        Ok(Some(Task {
            xml: xml.map_err(|e| error("IRegisteredTask::Xml", e))?.to_string(),
            sddl: sddl.map_err(|e| error("IRegisteredTask::GetSecurityDescriptor", e))?.to_string(),
            enabled: enabled.map_err(|e| error("IRegisteredTask::Enabled", e))?.as_bool(),
        }))
    }

    pub fn write(task: Option<&Task>) -> OpsResult<()> {
        let scheduler = connect()?;
        let name = BSTR::from(TASK_NAME);
        match task {
            Some(task) => {
                let empty = VARIANT::default();
                let sddl = VARIANT::from(task.sddl.as_str());
                let flags =
                    TASK_CREATE_OR_UPDATE.0 | TASK_DONT_ADD_PRINCIPAL_ACE.0 | TASK_IGNORE_REGISTRATION_TRIGGERS.0;
                // SAFETY: XML contains a group principal and an absolute Exec action.
                // No password or user credentials are passed to the scheduler.
                unsafe {
                    scheduler.folder.RegisterTask(
                        &name,
                        &BSTR::from(&task.xml),
                        flags,
                        &empty,
                        &empty,
                        TASK_LOGON_GROUP,
                        &sddl,
                    )
                }
                .map_err(|e| error("ITaskFolder::RegisterTask", e))?;
            }
            None => {
                // SAFETY: deletes only this product's fixed task name.
                match unsafe { scheduler.folder.DeleteTask(&name, 0) } {
                    Ok(()) => {}
                    Err(e) if absent(&e) => {}
                    Err(e) => return Err(error("ITaskFolder::DeleteTask", e)),
                }
            }
        }
        Ok(())
    }
}
