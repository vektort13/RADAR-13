//! The RADAR-13 installer, `radar13-setup.exe`.
//!
//! ```text
//! radar13-setup install [--source DIR] [--scan-events on|off] [--dry-run]
//! radar13-setup uninstall [--remove-data] [--dry-run]
//! radar13-setup status
//! ```
//!
//! It installs, upgrades and removes the RADAR-13 Windows service
//! (`radar13-service.exe`), the window host (`radar13.exe`) with its user
//! interface and documentation, their data folders and their registry
//! entries. What goes where is listed in [`layout`].
//!
//! # How a run works
//!
//! 1. **Read** ([`facts::gather`], [`facts::check_payload`]): the state of
//!    the computer and the package, through [`ops::SystemRead`] only. The
//!    package is accepted only when every file matches `payload.sha256`
//!    and no file is unlisted.
//! 2. **Plan** ([`plan::plan_install`], [`plan::plan_uninstall`]): a pure
//!    function turns the facts into the exact list of steps, starting with
//!    the checks that were made. A failed check makes the plan a refusal.
//! 3. **Print** ([`text::render_plan`]): `--dry-run` stops here. The list a
//!    dry run prints is the list a real run executes, step for step.
//! 4. **Execute** ([`exec::execute`]): the steps in order through
//!    [`ops::SystemOps`], every step written to the console and to
//!    `%ProgramData%\RADAR-13\setup.log`; a failed critical step rolls the
//!    completed steps back, newest first.
//! 5. **Summarise** ([`text::render_outcome`]) with the exit code of
//!    [`exec::RunStatus`].
//!
//! [`app::run`] is this sequence for one command line; the program's
//! `main` calls it with the real computer and the console.
//!
//! Every effect on the computer goes through the two traits of [`ops`].
//! [`real::WindowsOps`] implements them with the Windows API (Windows
//! only); [`fake::RecordingOps`] implements them on an in-memory computer
//! and records every call, which is how the plans and their execution are
//! tested without changing the computer that runs the tests.
//!
//! # What the installer guarantees
//!
//! * **Nothing before the checks.** A refused plan changes nothing and
//!   writes nothing, not even its log.
//! * **Verified files only.** Each file (the installer's own copy included)
//!   is read whole, its size and SHA-256 compared with what the checks
//!   accepted, and only then written into a staging folder on the same
//!   volume; a file changed after the checks is refused and the install
//!   rolled back. A link in the package is opened as the link itself, not
//!   followed, so it fails that comparison. The staging folder
//!   is checked against the manifest again and moved into place with a
//!   rename; the previous version is renamed aside and removed only after
//!   the new service runs the new program.
//! * **The restart never deletes a later installation.** Files in use are
//!   moved aside into a sibling tombstone folder
//!   (`<folder>.removed-<n>`) and only those are scheduled for deletion at
//!   restart. An install is refused while the restart list holds anything
//!   below the program folder.
//! * **No search of the current directory or the package folder for code.**
//!   See *The executable*.
//! * **Quoted service command line**: `"C:\Program Files\RADAR-13\
//!   radar13-service.exe" run --service`.
//! * **Data folders that a user cannot plant.** An existing data folder
//!   that is a link or belongs to another owner than SYSTEM or
//!   Administrators refuses the install, and so does any link or entry of
//!   another owner below the data root; new folders get a protected DACL
//!   without any user entry.
//! * **The record of a changed system setting outlives `--remove-data`
//!   while nothing can restore the setting**: with the service stopped
//!   and a saved original of the net-event keywords present, the data root
//!   is kept and a note says how to remove it.
//! * **A service or folder of someone else is never touched**: a service
//!   named `RADAR13` that runs another program refuses the run.
//! * **The journal survives `uninstall`** unless `--remove-data` is given.
//!
//! # The executable
//!
//! `radar13-setup.exe` is typically started from a Downloads folder, which
//! the user (and anything running as the user) can write. Before an
//! elevated program's first instruction runs, Windows loads the DLLs its
//! import table names, and for a DLL that is neither a known DLL nor
//! already loaded it searches the program's own folder first. A planted
//! `vcruntime140.dll` or `version.dll` next to the installer would run
//! elevated. The build (`build.rs`) and `main` close that path:
//!
//! 1. **Manifest.** The linker embeds an application manifest with
//!    `requireAdministrator` (`/MANIFEST:EMBED`, `/MANIFESTUAC`), so
//!    Windows asks for elevation before the program starts.
//! 2. **No C runtime DLL.** The Visual C++ runtime is linked statically;
//!    the universal C runtime is imported only through `api-ms-win-crt-*`
//!    API sets, which Windows resolves to its own copy.
//! 3. **Delay-loaded imports.** Every imported DLL other than
//!    `kernel32.dll`, `ntdll.dll` and API sets is delay-loaded: it is loaded
//!    at its first call instead of at start.
//! 4. **First thing in `main`**: [`real::harden_process`] calls
//!    `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` (every later
//!    load, including the delay-loaded ones, searches System32 only),
//!    `SetDllDirectoryW("")` (removes the current directory from the
//!    search), `SetSearchPathMode` with safe search, and makes System32 the
//!    current directory. Only then is anything else called.
//! 5. **Self-check.** `status` lists the modules of its own process that
//!    were loaded from outside System32 and WinSxS; the expected list is
//!    empty.
//!
//! `tests/executable.rs` reads the built file and checks points 1 to 3.
//!
//! # Licence
//!
//! RADAR-13 is free software under the GNU General Public License, version
//! 3 or (at your option) any later version (`GPL-3.0-or-later`). The
//! package carries the licence text (`LICENSE`) and the notices of every
//! third-party component (`THIRD-PARTY-NOTICES.txt`); `help` and `status`
//! print the short notice ([`layout::LICENCE_NOTICE`]).

pub mod app;
pub mod cli;
pub mod exec;
pub mod facts;
pub mod fake;
pub mod layout;
pub mod manifest;
pub mod ops;
pub mod plan;
#[cfg(windows)]
pub mod real;
pub mod startup;
pub mod text;
