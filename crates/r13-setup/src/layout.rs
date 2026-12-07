//! Names, places and fixed settings of an installation.
//!
//! Everything the installer creates is named here, once. [`Layout`] turns
//! the known folders of the computer into the absolute paths of one
//! installation; the functions build the exact service configuration and
//! registry values that `install` writes and `status` compares.
//!
//! | what | value |
//! |---|---|
//! | service | `RADAR13`, display name `RADAR-13`, own process, `LocalSystem`, automatic start, delayed |
//! | service command line | `"<program>\radar13-service.exe" run --service` (always quoted: `Program Files` has a space) |
//! | program folder | `%ProgramFiles%\RADAR-13` (default access rules of Program Files) |
//! | staging folder | `%ProgramFiles%\RADAR-13.staging` (same volume, so the final step is a rename) |
//! | previous version during an upgrade | `%ProgramFiles%\RADAR-13.previous` |
//! | data root | `%ProgramData%\RADAR-13` ([`ROOT_SDDL`]) with `setup.log` |
//! | journal and service data | `%ProgramData%\RADAR-13\data` ([`DATA_SDDL`]) |
//! | journal anchors | `%ProgramData%\RADAR-13\anchor` ([`ANCHOR_SDDL`]) |
//! | service logs | `%ProgramData%\RADAR-13\logs` ([`LOGS_SDDL`]) |
//! | event source | `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13`: `TypesSupported` = 7 and, when the file exists, `EventMessageFile` = [`EVENT_MESSAGE_FILE`] |
//! | window at logon | Task Scheduler `RADAR-13 UI`, interactive Administrators group, highest privileges, `"<program>\radar13.exe" --background` |
//! | Apps & Features | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13` |
//!
//! # Access rules of the data folders
//!
//! Each descriptor sets the owner to `BUILTIN\Administrators` and a
//! *protected* DACL (`P`: nothing is inherited from `%ProgramData%`, whose
//! rules let every user create folders). Users get no entry at all: the
//! window reads data only through the service's pipe.
//!
//! * the root: `SYSTEM` and Administrators full control (the installer,
//!   an elevated administrator, writes `setup.log` there and removes the
//!   folders on `uninstall --remove-data`);
//! * `data`, `anchor`, `logs`: `SYSTEM` full control, Administrators read
//!   (`FR`, `FILE_GENERIC_READ`). The service runs as `SYSTEM` and is the
//!   only writer.
//!
//! Administrators being the owner keeps the implicit right to change the
//! DACL; read-only for administrators is a guard against mistakes of tools
//! run as administrator, not a boundary against an administrator.
//!
//! # Failure actions
//!
//! Restart after 5 s, 30 s and 60 s ([`FAILURE_RESTART_DELAYS_MS`]; the
//! third delay applies to every later failure), count reset after one day
//! without failure ([`FAILURE_RESET_S`]), and also when the service stops
//! itself with an error exit code (`SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`),
//! so a fatal stop of the service is retried like a crash.
//!
//! # The event source's message file
//!
//! RADAR-13 has no message table of its own (no resource compiler in its
//! build). It borrows `EventLogMessages.dll` of the .NET Framework 4, a part
//! of Windows 11 ([`EVENT_MESSAGE_FILE`]): every event id there is the
//! message `%1`, so Event Viewer shows insertion string 1 as the event's
//! text. The service writes a sentence there and the machine fields after
//! it (`r13_winsec::eventlog`, whose `GENERIC_MESSAGE_FILE` repeats the
//! value; each side pins it).
//!
//! `install` writes the value only when the file exists
//! ([`Layout::event_message_file`], looked for below the Windows folder);
//! without it the source is registered with `TypesSupported` alone and Event
//! Viewer shows the insertion strings after its "description cannot be
//! found" text. A value an earlier installation left is then kept as it is:
//! it names the missing file, which Event Viewer treats as no message file.
//! `uninstall` deletes the whole key, the value with it.

use std::path::{Path, PathBuf};

use crate::ops::{FailureActions, Folders, RegValue, ServiceConfig, SidType, StartType};

/// Version of this installer and of the payload it accepts.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// SPDX expression of the licence.
pub const LICENCE_SPDX: &str = "GPL-3.0-or-later";
/// The short licence notice of `--help` and `status`.
pub const LICENCE_NOTICE: &str = "RADAR-13 is free software under the GNU General Public License, version 3 or (at \
                                  your option) any later version (GPL-3.0-or-later). It comes with NO WARRANTY. The \
                                  licence text is the file LICENSE next to the programs; third-party notices are in \
                                  THIRD-PARTY-NOTICES.txt.";

/// Service name.
pub const SERVICE_NAME: &str = "RADAR13";
/// Service display name.
pub const SERVICE_DISPLAY_NAME: &str = "RADAR-13";
/// Service description (Services console).
pub const SERVICE_DESCRIPTION: &str = "RADAR-13 local security monitor: watches clipboard, keyboard, process, \
                                       remote-session and network activity of programs on this computer, keeps a \
                                       local journal and asks the user. Sends nothing anywhere.";
/// Account of the service.
pub const SERVICE_ACCOUNT: &str = "LocalSystem";
/// Arguments of the service command line.
pub const SERVICE_RUN_ARGS: &str = "run --service";
/// Exact service-object DACL: SYSTEM and elevated administrators retain
/// normal maintenance; authenticated users may only query/interrogate.
/// OWNER RIGHTS suppresses the implicit WRITE_DAC granted to an old owner.
pub const SERVICE_SDDL: &str = "D:P(A;;0xf01ff;;;SY)(A;;0xf01ff;;;BA)(A;;0x84;;;AU)(A;;RC;;;OW)";
/// Arguments of the window host at logon.
pub const WINDOW_RUN_ARGS: &str = "--background";
/// Restart delays of the failure actions, in milliseconds.
pub const FAILURE_RESTART_DELAYS_MS: [u32; 3] = [5_000, 30_000, 60_000];
/// Seconds without failure after which the failure count resets (one day).
pub const FAILURE_RESET_S: u32 = 86_400;

/// Folder name below `%ProgramFiles%` and `%ProgramData%`.
pub const PRODUCT_FOLDER: &str = "RADAR-13";
/// Staging folder name below `%ProgramFiles%`.
pub const STAGING_FOLDER: &str = "RADAR-13.staging";
/// Folder name of the previous version during an upgrade.
pub const PREVIOUS_FOLDER: &str = "RADAR-13.previous";
/// The service executable.
pub const SERVICE_EXE: &str = "radar13-service.exe";
/// The window host executable.
pub const WINDOW_EXE: &str = "radar13.exe";
/// The installer itself, copied into the program folder for `uninstall`.
pub const SETUP_EXE: &str = "radar13-setup.exe";
/// Payload folder of a package.
pub const PAYLOAD_FOLDER: &str = "payload";
/// Manifest of a package.
pub const MANIFEST_FILE: &str = "payload.sha256";

/// Data folder of the service.
pub const DATA_FOLDER: &str = "data";
/// Anchor folder of the journal.
pub const ANCHOR_FOLDER: &str = "anchor";
/// Log folder of the service.
pub const LOGS_FOLDER: &str = "logs";
/// The service's saved original of the net-event keywords, in `data`
/// (`r13-service`, module `system_settings`): present while bit `0x20` is
/// set by RADAR-13.
pub const SYSTEM_SETTINGS_FILE: &str = "system-settings.json";
/// Largest such file read (the service's own limit).
pub const MAX_SETTINGS_FILE_BYTES: u64 = 4_096;
/// The installer's log file in the data root.
pub const SETUP_LOG: &str = "setup.log";
/// Size at which `setup.log` is renamed to `setup.log.1` (1 MiB), so at most
/// about twice this size is kept.
pub const SETUP_LOG_CAP: u64 = 1024 * 1024;

/// Data root: owner Administrators; SYSTEM and Administrators full control.
pub const ROOT_SDDL: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// `data`: owner Administrators; SYSTEM full control, Administrators read.
pub const DATA_SDDL: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)";
/// `anchor`: as `data`, a separate folder with its own protected DACL.
pub const ANCHOR_SDDL: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)";
/// `logs`: as `data`.
pub const LOGS_SDDL: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)";

/// Event source name (Application log).
pub const EVENT_SOURCE: &str = "RADAR-13";
/// Registry key of the event source.
pub const EVENT_SOURCE_KEY: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13";
/// `TypesSupported` of the event source: error, warning, information.
pub const EVENT_TYPES_SUPPORTED: u32 = 0x7;
/// `EventMessageFile` of the event source (`REG_EXPAND_SZ`; the event log
/// expands `%SystemRoot%`): the .NET Framework 4's message table, whose
/// every event id is the message `%1` (module documentation).
pub const EVENT_MESSAGE_FILE: &str = r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";
/// [`EVENT_MESSAGE_FILE`] below the Windows folder, for the check that the
/// file exists.
pub const EVENT_MESSAGE_FILE_BELOW_WINDOWS: &str = r"Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";
/// Key of the programs started at every user logon.
pub const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Value name below [`RUN_KEY`].
pub const RUN_VALUE: &str = "RADAR-13";
/// Apps & Features entry.
pub const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13";
/// Publisher shown in Apps & Features.
pub const PUBLISHER: &str = "Vektor T13";
/// A Start-menu link that `uninstall` removes if one exists (`install`
/// creates none).
pub const START_MENU_LINK: &str = "RADAR-13.lnk";
/// Window class of the window host's main window.
pub const WINDOW_CLASS: &str = "RADAR13.Main.v1";
/// Registered window message (`RegisterWindowMessageW`) that asks a window
/// host to exit. Posted only to main windows whose process runs
/// `radar13.exe` from the program folder. The window host registers the
/// same name and handles it like its tray menu's Exit (`r13-ui`; the
/// `exit_message_is_shared_with_the_window_host` test holds the two names
/// together).
pub const WINDOW_EXIT_MESSAGE: &str = "RADAR13.Exit.v1";

/// The paths of one installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// `%ProgramFiles%\RADAR-13`.
    pub install_dir: PathBuf,
    /// `%ProgramFiles%\RADAR-13.staging`.
    pub staging_dir: PathBuf,
    /// `%ProgramFiles%\RADAR-13.previous`.
    pub previous_dir: PathBuf,
    /// `%ProgramData%\RADAR-13`.
    pub data_root: PathBuf,
    /// `%ProgramData%\RADAR-13\data`.
    pub data_dir: PathBuf,
    /// `%ProgramData%\RADAR-13\anchor`.
    pub anchor_dir: PathBuf,
    /// `%ProgramData%\RADAR-13\logs`.
    pub logs_dir: PathBuf,
    /// `%ProgramData%\RADAR-13\setup.log`.
    pub setup_log: PathBuf,
    /// `<common Start menu programs>\RADAR-13.lnk`.
    pub start_menu_link: PathBuf,
    /// [`EVENT_MESSAGE_FILE`] expanded: `<Windows folder>\Microsoft.NET\…\EventLogMessages.dll`.
    pub event_message_file: PathBuf,
}

impl Layout {
    /// The layout under the given known folders.
    pub fn new(folders: &Folders) -> Layout {
        let data_root = folders.program_data.join(PRODUCT_FOLDER);
        Layout {
            install_dir: folders.program_files.join(PRODUCT_FOLDER),
            staging_dir: folders.program_files.join(STAGING_FOLDER),
            previous_dir: folders.program_files.join(PREVIOUS_FOLDER),
            data_dir: data_root.join(DATA_FOLDER),
            anchor_dir: data_root.join(ANCHOR_FOLDER),
            logs_dir: data_root.join(LOGS_FOLDER),
            setup_log: data_root.join(SETUP_LOG),
            data_root,
            start_menu_link: folders.common_programs.join(START_MENU_LINK),
            event_message_file: folders.windows.join(EVENT_MESSAGE_FILE_BELOW_WINDOWS),
        }
    }

    /// The installed service executable.
    pub fn service_exe(&self) -> PathBuf {
        self.install_dir.join(SERVICE_EXE)
    }

    /// The installed window host.
    pub fn window_exe(&self) -> PathBuf {
        self.install_dir.join(WINDOW_EXE)
    }

    /// The installed copy of the installer.
    pub fn setup_exe(&self) -> PathBuf {
        self.install_dir.join(SETUP_EXE)
    }

    /// The data folders in creation order, with their descriptors.
    pub fn secured_dirs(&self) -> [(PathBuf, &'static str); 4] {
        [
            (self.data_root.clone(), ROOT_SDDL),
            (self.data_dir.clone(), DATA_SDDL),
            (self.anchor_dir.clone(), ANCHOR_SDDL),
            (self.logs_dir.clone(), LOGS_SDDL),
        ]
    }

    /// The service configuration `install` writes.
    pub fn service_config(&self) -> ServiceConfig {
        ServiceConfig {
            display_name: SERVICE_DISPLAY_NAME.to_string(),
            binary_path: quoted_command(&self.service_exe(), SERVICE_RUN_ARGS),
            own_process: true,
            start: StartType::Auto,
            delayed_auto_start: true,
            account: SERVICE_ACCOUNT.to_string(),
            description: SERVICE_DESCRIPTION.to_string(),
            sid_type: SidType::Unrestricted,
            failure: FailureActions {
                reset_s: FAILURE_RESET_S,
                restart_delays_ms: FAILURE_RESTART_DELAYS_MS.to_vec(),
                on_non_crash_failure: true,
            },
        }
    }

    /// Legacy Run value, retained for recognising previous installations.
    pub fn run_value(&self) -> RegValue {
        RegValue::Sz(quoted_command(&self.window_exe(), WINDOW_RUN_ARGS))
    }

    /// The values `install` writes below the event source key:
    /// `TypesSupported`, and `EventMessageFile` when `message_file_present`
    /// (the file [`Layout::event_message_file`] exists; module
    /// documentation, "The event source's message file").
    pub fn event_source_values(message_file_present: bool) -> Vec<(String, RegValue)> {
        let mut values = vec![("TypesSupported".to_string(), RegValue::Dword(EVENT_TYPES_SUPPORTED))];
        if message_file_present {
            values.push(("EventMessageFile".to_string(), RegValue::ExpandSz(EVENT_MESSAGE_FILE.to_string())));
        }
        values
    }

    /// The values of the Apps & Features entry; `size_kib` is the size of
    /// the installed files in KiB.
    pub fn uninstall_values(&self, size_kib: u32) -> Vec<(String, RegValue)> {
        let text = |name: &str, value: String| (name.to_string(), RegValue::Sz(value));
        vec![
            text("DisplayName", SERVICE_DISPLAY_NAME.to_string()),
            text("DisplayVersion", VERSION.to_string()),
            text("Publisher", PUBLISHER.to_string()),
            text("URLInfoAbout", "https://anti.bot".to_string()),
            text("HelpLink", "https://github.com/vektort13/RADAR-13/issues".to_string()),
            text("URLUpdateInfo", "https://github.com/vektort13/RADAR-13/releases".to_string()),
            text("UninstallString", quoted_command(&self.setup_exe(), "uninstall")),
            ("NoModify".to_string(), RegValue::Dword(1)),
            ("NoRepair".to_string(), RegValue::Dword(1)),
            ("EstimatedSize".to_string(), RegValue::Dword(size_kib)),
            text("InstallLocation", self.install_dir.display().to_string()),
            text("DisplayIcon", format!("{},0", self.window_exe().display())),
        ]
    }

    /// Whether `config` belongs to this installation: its command line runs
    /// this layout's service executable (compared without case).
    pub fn is_own_service(&self, config: &ServiceConfig) -> bool {
        command_program(&config.binary_path)
            .is_some_and(|program| program.eq_ignore_ascii_case(&self.service_exe().display().to_string()))
    }
}

/// `"<program>" <args>`.
pub fn quoted_command(program: &Path, args: &str) -> String {
    format!("\"{}\" {args}", program.display())
}

/// The program of a command line: the quoted first part, or the text up to
/// and including the first `.exe` when it is not quoted.
pub fn command_program(command: &str) -> Option<String> {
    let command = command.trim_start();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split_once('"').map(|(program, _)| program.to_string());
    }
    let lower = command.to_ascii_lowercase();
    lower.find(".exe").and_then(|end| command.get(..end + 4)).map(str::to_string)
}

/// KiB, rounded up, at most `u32::MAX`.
pub fn kib(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout::new(&Folders {
            program_files: PathBuf::from(r"C:\Program Files"),
            program_data: PathBuf::from(r"C:\ProgramData"),
            common_programs: PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
            windows: PathBuf::from(r"C:\Windows"),
        })
    }

    #[test]
    fn paths_follow_the_known_folders() {
        let layout = layout();
        assert_eq!(layout.install_dir, PathBuf::from(r"C:\Program Files\RADAR-13"));
        assert_eq!(layout.staging_dir, PathBuf::from(r"C:\Program Files\RADAR-13.staging"));
        assert_eq!(layout.previous_dir, PathBuf::from(r"C:\Program Files\RADAR-13.previous"));
        assert_eq!(layout.data_dir, PathBuf::from(r"C:\ProgramData\RADAR-13\data"));
        assert_eq!(layout.anchor_dir, PathBuf::from(r"C:\ProgramData\RADAR-13\anchor"));
        assert_eq!(layout.setup_log, PathBuf::from(r"C:\ProgramData\RADAR-13\setup.log"));
        assert_eq!(
            layout.event_message_file,
            PathBuf::from(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll")
        );
    }

    /// The service's event log writer (`r13_winsec::eventlog::GENERIC_MESSAGE_FILE`)
    /// pins the same text; the checked path is the same file below the
    /// Windows folder.
    #[test]
    fn the_message_file_is_the_frameworks_and_is_written_only_when_present() {
        assert_eq!(EVENT_MESSAGE_FILE, r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll");
        assert_eq!(EVENT_MESSAGE_FILE.strip_prefix(r"%SystemRoot%\"), Some(EVENT_MESSAGE_FILE_BELOW_WINDOWS));
        assert_eq!(
            Layout::event_source_values(true),
            vec![
                ("TypesSupported".to_string(), RegValue::Dword(7)),
                ("EventMessageFile".to_string(), RegValue::ExpandSz(EVENT_MESSAGE_FILE.to_string())),
            ]
        );
        assert_eq!(Layout::event_source_values(false), vec![("TypesSupported".to_string(), RegValue::Dword(7))]);
    }

    /// The service (`r13_service::runtime::installed` and `scm`) and the
    /// window (`--background`) repeat these values; each side pins them.
    #[test]
    fn names_shared_with_the_service_and_the_window_are_pinned() {
        assert_eq!(SERVICE_NAME, "RADAR13");
        assert_eq!(SERVICE_RUN_ARGS, "run --service");
        assert_eq!(WINDOW_RUN_ARGS, "--background");
        assert_eq!((PRODUCT_FOLDER, DATA_FOLDER, ANCHOR_FOLDER, LOGS_FOLDER), ("RADAR-13", "data", "anchor", "logs"));
        assert_eq!(EVENT_SOURCE, "RADAR-13");
        assert_eq!(crate::plan::SERVICE_PIPE, r"\\.\pipe\radar13-v1");
    }

    #[test]
    fn the_service_command_line_is_quoted() {
        let config = layout().service_config();
        assert_eq!(config.binary_path, r#""C:\Program Files\RADAR-13\radar13-service.exe" run --service"#);
        assert_eq!(config.start, StartType::Auto);
        assert!(config.delayed_auto_start && config.own_process);
        assert_eq!(config.sid_type, SidType::Unrestricted);
        assert_eq!(config.failure.restart_delays_ms, vec![5_000, 30_000, 60_000]);
        assert_eq!(config.failure.reset_s, 86_400);
        assert_eq!(
            layout().run_value(),
            RegValue::Sz(r#""C:\Program Files\RADAR-13\radar13.exe" --background"#.into())
        );
    }

    #[test]
    fn own_service_is_recognised_by_its_program() {
        let layout = layout();
        let mut config = layout.service_config();
        assert!(layout.is_own_service(&config));
        config.binary_path = r#""c:\program files\radar-13\RADAR13-SERVICE.EXE" run --service --other"#.to_string();
        assert!(layout.is_own_service(&config), "case does not matter");
        config.binary_path = r"C:\Program Files\RADAR-13\radar13-service.exe run --service".to_string();
        assert!(layout.is_own_service(&config), "an unquoted command line ends the program at .exe");
        config.binary_path = r#""C:\Tools\radar13-service.exe" run --service"#.to_string();
        assert!(!layout.is_own_service(&config));
        config.binary_path = r#""C:\Program Files\RADAR-13\radar13-service.exe"#.to_string();
        assert!(!layout.is_own_service(&config), "an unterminated quote names no program");
    }

    #[test]
    fn descriptors_protect_and_exclude_users() {
        for sddl in [ROOT_SDDL, DATA_SDDL, ANCHOR_SDDL, LOGS_SDDL] {
            assert!(sddl.starts_with("O:BAG:SYD:P("), "{sddl}");
            assert!(!sddl.contains(";BU)") && !sddl.contains(";WD)") && !sddl.contains(";AU)"), "{sddl}");
            assert!(sddl.contains("(A;OICI;FA;;;SY)"), "{sddl}");
        }
        for sddl in [DATA_SDDL, ANCHOR_SDDL, LOGS_SDDL] {
            assert!(sddl.contains("(A;OICI;FR;;;BA)"), "administrators read only: {sddl}");
        }
    }

    #[test]
    fn uninstall_entry_names_the_installed_programs() {
        let values = layout().uninstall_values(kib(10_000));
        let get = |name: &str| values.iter().find(|(known, _)| known == name).map(|(_, value)| value.clone());
        assert_eq!(
            get("UninstallString"),
            Some(RegValue::Sz(r#""C:\Program Files\RADAR-13\radar13-setup.exe" uninstall"#.into()))
        );
        assert_eq!(get("EstimatedSize"), Some(RegValue::Dword(10)));
        assert_eq!(get("NoModify"), Some(RegValue::Dword(1)));
        assert_eq!(get("Publisher"), Some(RegValue::Sz("Vektor T13".into())));
        assert_eq!(get("URLInfoAbout"), Some(RegValue::Sz("https://anti.bot".into())));
        assert_eq!(get("HelpLink"), Some(RegValue::Sz("https://github.com/vektort13/RADAR-13/issues".into())));
        assert_eq!(get("URLUpdateInfo"), Some(RegValue::Sz("https://github.com/vektort13/RADAR-13/releases".into())));
        assert_eq!(get("DisplayIcon"), Some(RegValue::Sz(r"C:\Program Files\RADAR-13\radar13.exe,0".into())));
        assert_eq!(values.len(), 12);
    }

    #[test]
    fn kib_rounds_up_and_saturates() {
        assert_eq!(kib(0), 0);
        assert_eq!(kib(1), 1);
        assert_eq!(kib(1024), 1);
        assert_eq!(kib(1025), 2);
        assert_eq!(kib(u64::MAX), u32::MAX);
    }
}
