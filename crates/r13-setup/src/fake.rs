//! `RecordingOps`: an in-memory computer for tests.
//!
//! It implements [`SystemOps`] on a [`World`] (folders, files, one service,
//! registry keys, window hosts, the service's answers, the
//! filtering-platform objects) and records every call in order. Nothing in
//! it touches the real computer: it never calls Windows, never opens a file
//! and never reads the clock.
//!
//! # Semantics, close to Windows where the installer depends on it
//!
//! * Paths compare without letter case. A rename moves a whole subtree and
//!   refuses an existing target; a file in use can be renamed (as measured
//!   on Windows 11 for a running program and its folder) but not removed:
//!   [`SystemOps::remove_tree`] then moves it into the tombstone folder
//!   `<tree>.removed-<n>` and schedules it and the tombstone for deletion at
//!   restart, as the real implementation does. A file in
//!   [`World::unmovable`] cannot be renamed either: it is scheduled in
//!   place, with every folder above it.
//! * `copy_file` refuses a source whose content is not the expected digest.
//! * `secure_dir` refuses links, files and folders of an untrusted owner,
//!   like the real implementation.
//! * The service runs only after `start_service`, and its pipe exists only
//!   while it runs; `ask_service` needs the service running and the
//!   service executable present. A start of a stopped service runs the
//!   program of its configured command line ([`World::service_image`]); a
//!   start of a running one changes nothing. [`World::restart_old_after_stop`]
//!   models the service manager restarting the old program right after a
//!   stop.
//! * Window hosts of the installer's session exit when asked only while
//!   [`World::hosts_cooperate`] is set.
//! * The restart list ([`SystemRead::pending_at_reboot`]) is
//!   [`World::at_reboot`].
//! * A failure can be injected for the first call of an operation whose
//!   description contains a text ([`RecordingOps::fail_once`]).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::layout::{self, Layout};
use crate::manifest::{self, Manifest, ManifestFile};
use crate::ops::{
    DirFacts, FileDigest, FileEntry, Folders, HostsClosed, MAX_TOMBSTONES, OpsError, OpsResult, Owner, PathKind,
    PendingAtReboot, RegValue, Removed, ServiceAnswer, ServiceAsk, ServiceConfig, ServiceFacts, ServiceRun, SystemOps,
    SystemRead, WfpPurged, tombstone_path,
};

/// A folder of the fake computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeDir {
    /// Its path as created.
    pub path: PathBuf,
    /// Its owner.
    pub owner: Owner,
    /// Whether it is a link.
    pub link: bool,
    /// The descriptor last applied by `secure_dir`.
    pub sddl: Option<String>,
}

/// A file of the fake computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeFile {
    /// Its path as created.
    pub path: PathBuf,
    /// Its content.
    pub content: Vec<u8>,
}

/// The state of the fake computer. Every field is public so a test can set
/// up any situation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct World {
    /// The installer runs elevated.
    pub elevated: bool,
    /// Known folders.
    pub folders: Folders,
    /// The running installer.
    pub own_exe: PathBuf,
    /// The clock (constant).
    pub now_ms: i64,
    /// Folders by lower-case path.
    pub dirs: BTreeMap<String, FakeDir>,
    /// Files by lower-case path.
    pub files: BTreeMap<String, FakeFile>,
    /// Lower-case paths of files in use (cannot be removed now).
    pub in_use: BTreeSet<String>,
    /// What was scheduled for deletion at restart.
    pub at_reboot: Vec<PathBuf>,
    /// The service `RADAR13`.
    pub service: Option<ServiceFacts>,
    /// Whether the service starts (and its pipe appears) when asked.
    pub service_starts: bool,
    /// Registry: lower-case key -> lower-case value name -> (name, value).
    pub registry: BTreeMap<String, BTreeMap<String, (String, RegValue)>>,
    /// Elevated window startup task.
    pub startup_task: Option<crate::startup::Task>,
    /// Window hosts started from the program folder, all sessions.
    pub hosts_running: u32,
    /// Of those, the ones in the installer's own session (they obey).
    pub hosts_in_this_session: u32,
    /// The service's answer to every question.
    pub answer: ServiceAnswer,
    /// Filtering-platform objects of the installed key; `None` = the purge
    /// is not available.
    pub wfp: Option<WfpPurged>,
    /// Lower-case paths of files in use that cannot even be renamed (held
    /// open without delete sharing); a subset of `in_use`.
    pub unmovable: BTreeSet<String>,
    /// Lower-case paths of files and folders owned by someone other than
    /// `SYSTEM` or the administrators.
    pub untrusted: BTreeSet<String>,
    /// The restart list holds more than could be read.
    pub pending_incomplete: bool,
    /// Window hosts of this session exit when asked (the window host
    /// handles the exit message); `false` models one that does not.
    pub hosts_cooperate: bool,
    /// The image of the running service process.
    pub service_image: Option<PathBuf>,
    /// The next stop is followed at once by a restart of the *old* image
    /// (as the service manager's failure actions would do); consumed by it.
    pub restart_old_after_stop: Option<PathBuf>,
}

/// The program path of a service command line (`"C:\..\x.exe" args` or
/// `C:\..\x.exe args`).
pub fn command_exe(binary_path: &str) -> PathBuf {
    let text = binary_path.trim();
    let exe = match text.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or_default(),
        None => text.split(' ').next().unwrap_or_default(),
    };
    PathBuf::from(exe)
}

/// Lower-case key of a path.
pub fn key(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

fn below(child: &str, parent: &str) -> bool {
    child.len() > parent.len() && child.starts_with(parent) && child.as_bytes().get(parent.len()) == Some(&b'\\')
}

/// The folder of the test package.
pub const PACKAGE_DIR: &str = r"D:\pkg\RADAR-13";

impl World {
    /// A computer with nothing of RADAR-13: known folders exist, the Run
    /// key exists, the event source's message file of the .NET Framework
    /// exists ([`Layout::event_message_file`]), the installer runs elevated
    /// from [`PACKAGE_DIR`], which holds no package yet (see
    /// [`World::add_package`]).
    pub fn fresh() -> World {
        let folders = Folders {
            program_files: PathBuf::from(r"C:\Program Files"),
            program_data: PathBuf::from(r"C:\ProgramData"),
            common_programs: PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
            windows: PathBuf::from(r"C:\Windows"),
        };
        let mut world = World {
            elevated: true,
            own_exe: Path::new(PACKAGE_DIR).join(layout::SETUP_EXE),
            folders: folders.clone(),
            now_ms: 1_796_558_400_000,
            dirs: BTreeMap::new(),
            files: BTreeMap::new(),
            in_use: BTreeSet::new(),
            at_reboot: Vec::new(),
            service: None,
            service_starts: true,
            registry: BTreeMap::new(),
            startup_task: None,
            hosts_running: 0,
            hosts_in_this_session: 0,
            answer: ServiceAnswer { ok: true, reason: None },
            wfp: Some(WfpPurged::default()),
            unmovable: BTreeSet::new(),
            untrusted: BTreeSet::new(),
            pending_incomplete: false,
            hosts_cooperate: true,
            service_image: None,
            restart_old_after_stop: None,
        };
        for path in [
            PathBuf::from(r"C:\"),
            PathBuf::from(r"D:\"),
            PathBuf::from(r"D:\pkg"),
            PathBuf::from(PACKAGE_DIR),
            folders.program_files.clone(),
            folders.program_data.clone(),
            PathBuf::from(r"C:\ProgramData\Microsoft"),
            PathBuf::from(r"C:\ProgramData\Microsoft\Windows"),
            PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu"),
            folders.common_programs.clone(),
            folders.windows.clone(),
            folders.windows.join(r"Microsoft.NET"),
            folders.windows.join(r"Microsoft.NET\Framework64"),
            folders.windows.join(r"Microsoft.NET\Framework64\v4.0.30319"),
        ] {
            world.add_dir(&path, Owner::System);
        }
        world.add_file(&world.own_exe.clone(), b"installer program");
        world.add_file(&world.layout().event_message_file, b"message table of the .NET Framework");
        world.registry.insert(layout::RUN_KEY.to_lowercase(), BTreeMap::new());
        world
    }

    /// The layout of this computer.
    pub fn layout(&self) -> Layout {
        Layout::new(&self.folders)
    }

    /// Adds a folder.
    pub fn add_dir(&mut self, path: &Path, owner: Owner) {
        self.dirs.insert(key(path), FakeDir { path: path.to_path_buf(), owner, link: false, sddl: None });
    }

    /// Adds a file (its folder must be added separately).
    pub fn add_file(&mut self, path: &Path, content: &[u8]) {
        self.files.insert(key(path), FakeFile { path: path.to_path_buf(), content: content.to_vec() });
    }

    /// Writes a package into [`PACKAGE_DIR`]: `payload\<file>` for every
    /// `(relative, content)` and a matching `payload.sha256` of this
    /// installer's version.
    pub fn add_package(&mut self, files: &[(&str, &[u8])]) {
        let root = PathBuf::from(PACKAGE_DIR);
        let payload = root.join(layout::PAYLOAD_FOLDER);
        self.add_dir(&payload, Owner::Other);
        let mut listed = Vec::new();
        for (relative, content) in files {
            let path = crate::facts::path_below(&payload, relative);
            let mut parent = path.parent().map(Path::to_path_buf);
            while let Some(dir) = parent {
                if key(&dir) == key(&payload) {
                    break;
                }
                self.add_dir(&dir, Owner::Other);
                parent = dir.parent().map(Path::to_path_buf);
            }
            self.add_file(&path, content);
            listed.push(ManifestFile { path: (*relative).to_string(), sha256: sha256(content) });
        }
        let text = manifest::render(&Manifest { version: layout::VERSION.to_string(), files: listed });
        self.add_file(&root.join(layout::MANIFEST_FILE), text.as_bytes());
    }

    /// A small valid package.
    pub fn standard_package(&mut self, flavour: &str) {
        let service = format!("service {flavour}");
        let window = format!("window {flavour}");
        self.add_package(&[
            ("radar13-service.exe", service.as_bytes()),
            ("radar13.exe", window.as_bytes()),
            ("ui/index.html", b"<html>"),
            ("ui/js/app.js", b"app"),
            ("docs/site/index.html", b"docs"),
            ("LICENSE", b"GPL"),
            ("THIRD-PARTY-NOTICES.txt", b"notices"),
        ]);
    }

    /// Whether a folder or file exists at `path`.
    pub fn exists(&self, path: &Path) -> bool {
        let k = key(path);
        self.dirs.contains_key(&k) || self.files.contains_key(&k)
    }

    /// The content of a file.
    pub fn content(&self, path: &Path) -> Option<&[u8]> {
        self.files.get(&key(path)).map(|file| file.content.as_slice())
    }

    /// A registry value.
    pub fn reg(&self, key_path: &str, name: &str) -> Option<&RegValue> {
        self.registry.get(&key_path.to_lowercase()).and_then(|values| values.get(&name.to_lowercase())).map(|(_, v)| v)
    }

    fn parent_is_dir(&self, path: &Path) -> bool {
        path.parent().is_some_and(|parent| self.dirs.get(&key(parent)).is_some_and(|dir| !dir.link))
    }
}

/// SHA-256 of bytes.
pub fn sha256(content: &[u8]) -> [u8; 32] {
    Sha256::digest(content).into()
}

/// One recorded call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The operation's name (`secure_dir`, `copy_file`, ...).
    pub op: &'static str,
    /// Its arguments as text.
    pub detail: String,
    /// Whether it is a change ([`SystemOps`]) rather than a question
    /// ([`SystemRead`]).
    pub change: bool,
}

/// The recording fake.
#[derive(Debug)]
pub struct RecordingOps {
    world: RefCell<World>,
    calls: RefCell<Vec<Call>>,
    failures: RefCell<Vec<(&'static str, String)>>,
}

fn fake_error(op: &'static str, what: &str) -> OpsError {
    OpsError::Os { api: op, code: crate::ops::ERROR_ACCESS_DENIED, what: format!("injected failure: {what}") }
}

impl RecordingOps {
    /// A fake computer in the given state.
    pub fn new(world: World) -> RecordingOps {
        RecordingOps { world: RefCell::new(world), calls: RefCell::new(Vec::new()), failures: RefCell::new(Vec::new()) }
    }

    /// A copy of the current state.
    pub fn world(&self) -> World {
        self.world.borrow().clone()
    }

    /// Changes the state (to set up the next scenario).
    pub fn edit(&self, change: impl FnOnce(&mut World)) {
        change(&mut self.world.borrow_mut());
    }

    /// Every call so far.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }

    /// The changes so far, as `op detail` lines.
    pub fn changes(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .filter(|call| call.change)
            .map(|call| format!("{} {}", call.op, call.detail))
            .collect()
    }

    /// Forgets the recorded calls.
    pub fn clear_calls(&self) {
        self.calls.borrow_mut().clear();
    }

    /// The first later call of `op` whose description contains `contains`
    /// fails (once).
    pub fn fail_once(&self, op: &'static str, contains: &str) {
        self.failures.borrow_mut().push((op, contains.to_lowercase()));
    }

    fn record(&self, op: &'static str, detail: String, change: bool) -> OpsResult<()> {
        let lower = detail.to_lowercase();
        self.calls.borrow_mut().push(Call { op, detail: detail.clone(), change });
        let mut failures = self.failures.borrow_mut();
        if let Some(index) =
            failures.iter().position(|(name, contains)| *name == op && lower.contains(contains.as_str()))
        {
            failures.remove(index);
            return Err(fake_error(op, &detail));
        }
        Ok(())
    }

    fn absolute(path: &Path) -> OpsResult<()> {
        if path.is_absolute() { Ok(()) } else { Err(OpsError::Invalid(format!("relative path {}", path.display()))) }
    }
}

fn not_found(op: &'static str, what: &Path) -> OpsError {
    OpsError::Os { api: op, code: crate::ops::ERROR_FILE_NOT_FOUND, what: what.display().to_string() }
}

impl SystemRead for RecordingOps {
    fn startup(&self) -> OpsResult<crate::startup::State> {
        self.record("startup", String::new(), false)?;
        let world = self.world.borrow();
        Ok(crate::startup::State {
            task: world.startup_task.clone(),
            run: world.reg(layout::RUN_KEY, layout::RUN_VALUE).cloned(),
            run32: world.reg(crate::startup::RUN32_KEY, layout::RUN_VALUE).cloned(),
        })
    }
    fn is_elevated(&self) -> OpsResult<bool> {
        self.record("is_elevated", String::new(), false)?;
        Ok(self.world.borrow().elevated)
    }

    fn folders(&self) -> OpsResult<Folders> {
        self.record("folders", String::new(), false)?;
        Ok(self.world.borrow().folders.clone())
    }

    fn own_exe(&self) -> OpsResult<PathBuf> {
        self.record("own_exe", String::new(), false)?;
        Ok(self.world.borrow().own_exe.clone())
    }

    fn now_utc_ms(&self) -> i64 {
        self.world.borrow().now_ms
    }

    fn dir_facts(&self, path: &Path) -> OpsResult<DirFacts> {
        self.record("dir_facts", path.display().to_string(), false)?;
        Self::absolute(path)?;
        let world = self.world.borrow();
        let k = key(path);
        if let Some(dir) = world.dirs.get(&k) {
            return Ok(DirFacts {
                kind: if dir.link { PathKind::Link } else { PathKind::Dir },
                owner: Some(dir.owner),
            });
        }
        if world.files.contains_key(&k) {
            return Ok(DirFacts { kind: PathKind::File, owner: Some(Owner::Administrators) });
        }
        Ok(DirFacts::MISSING)
    }

    fn list_tree(&self, dir: &Path, cap: usize) -> OpsResult<Vec<FileEntry>> {
        self.record("list_tree", dir.display().to_string(), false)?;
        Self::absolute(dir)?;
        let world = self.world.borrow();
        let root = key(dir);
        if !world.dirs.contains_key(&root) {
            return Err(not_found("list_tree", dir));
        }
        if world.dirs.iter().any(|(k, d)| (k == &root || below(k, &root)) && d.link) {
            return Err(OpsError::Refused(format!("a link inside {}", dir.display())));
        }
        let mut out = Vec::new();
        for (k, file) in &world.files {
            if below(k, &root) {
                let relative = file
                    .path
                    .strip_prefix(dir)
                    .map(|rest| rest.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| k.get(root.len() + 1..).unwrap_or_default().replace('\\', "/"));
                out.push(FileEntry { relative, size: u64::try_from(file.content.len()).unwrap_or(u64::MAX) });
                if out.len() > cap {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn read_file(&self, path: &Path, cap: u64) -> OpsResult<Vec<u8>> {
        self.record("read_file", path.display().to_string(), false)?;
        let world = self.world.borrow();
        let file = world.files.get(&key(path)).ok_or_else(|| not_found("read_file", path))?;
        if u64::try_from(file.content.len()).unwrap_or(u64::MAX) > cap {
            return Err(OpsError::Invalid(format!("{} is larger than {cap} bytes", path.display())));
        }
        Ok(file.content.clone())
    }

    fn hash_file(&self, path: &Path) -> OpsResult<FileDigest> {
        self.record("hash_file", path.display().to_string(), false)?;
        let world = self.world.borrow();
        let file = world.files.get(&key(path)).ok_or_else(|| not_found("hash_file", path))?;
        Ok(FileDigest { size: u64::try_from(file.content.len()).unwrap_or(u64::MAX), sha256: sha256(&file.content) })
    }

    fn query_service(&self, name: &str) -> OpsResult<Option<ServiceFacts>> {
        self.record("query_service", name.to_string(), false)?;
        Ok(self.world.borrow().service.clone())
    }

    fn reg_key_exists(&self, key_path: &str) -> OpsResult<bool> {
        self.record("reg_key_exists", key_path.to_string(), false)?;
        Ok(self.world.borrow().registry.contains_key(&key_path.to_lowercase()))
    }

    fn reg_value(&self, key_path: &str, name: &str) -> OpsResult<Option<RegValue>> {
        self.record("reg_value", format!("{key_path} {name}"), false)?;
        Ok(self.world.borrow().reg(key_path, name).cloned())
    }

    fn window_hosts_running(&self, install_dir: &Path) -> OpsResult<u32> {
        self.record("window_hosts_running", install_dir.display().to_string(), false)?;
        Ok(self.world.borrow().hosts_running)
    }

    fn modules_outside_system(&self) -> OpsResult<Vec<String>> {
        self.record("modules_outside_system", String::new(), false)?;
        Ok(Vec::new())
    }

    fn pending_at_reboot(&self) -> OpsResult<PendingAtReboot> {
        self.record("pending_at_reboot", String::new(), false)?;
        let world = self.world.borrow();
        Ok(PendingAtReboot { paths: world.at_reboot.clone(), incomplete: world.pending_incomplete })
    }

    fn untrusted_below(&self, dir: &Path, cap: usize) -> OpsResult<Vec<PathBuf>> {
        self.record("untrusted_below", dir.display().to_string(), false)?;
        Self::absolute(dir)?;
        let world = self.world.borrow();
        let root = key(dir);
        if !world.dirs.get(&root).is_some_and(|found| !found.link) {
            return Err(OpsError::Refused(format!("{} is a link or not a folder", dir.display())));
        }
        let dirs = world.dirs.iter().filter(|(k, _)| below(k, &root)).map(|(k, d)| (k, d.path.clone(), d.link));
        let files = world.files.iter().filter(|(k, _)| below(k, &root)).map(|(k, f)| (k, f.path.clone(), false));
        let entries: Vec<(&String, PathBuf, bool)> = dirs.chain(files).collect();
        if entries.len() > cap {
            return Err(OpsError::Refused(format!("{} holds more than {cap} entries", dir.display())));
        }
        Ok(entries
            .into_iter()
            .filter(|(k, _, link)| *link || world.untrusted.contains(*k))
            .map(|(_, path, _)| path)
            .collect())
    }

    fn service_image(&self, name: &str) -> OpsResult<Option<PathBuf>> {
        self.record("service_image", name.to_string(), false)?;
        let world = self.world.borrow();
        let running = world.service.as_ref().is_some_and(|service| service.run == ServiceRun::Running);
        Ok(if running { world.service_image.clone() } else { None })
    }
}

impl SystemOps for RecordingOps {
    fn set_startup(&self, state: &crate::startup::State) -> OpsResult<()> {
        self.record("set_startup", crate::startup::TASK_NAME.to_string(), true)?;
        self.world.borrow_mut().startup_task = state.task.clone();
        for (key, value) in [(layout::RUN_KEY, &state.run), (crate::startup::RUN32_KEY, &state.run32)] {
            match value {
                Some(value) => self.set_reg_value(key, layout::RUN_VALUE, value)?,
                None => self.delete_reg_value(key, layout::RUN_VALUE)?,
            }
        }
        Ok(())
    }
    fn secure_dir(&self, path: &Path, sddl: &str) -> OpsResult<()> {
        self.record("secure_dir", format!("{} {sddl}", path.display()), true)?;
        Self::absolute(path)?;
        let mut world = self.world.borrow_mut();
        let k = key(path);
        if world.files.contains_key(&k) {
            return Err(OpsError::Refused(format!("{} is a file", path.display())));
        }
        if let Some(dir) = world.dirs.get_mut(&k) {
            if dir.link || !dir.owner.is_trusted() {
                return Err(OpsError::Refused(format!(
                    "{} is a link or not owned by SYSTEM/Administrators",
                    path.display()
                )));
            }
            dir.owner = Owner::Administrators;
            dir.sddl = Some(sddl.to_string());
            return Ok(());
        }
        if !world.parent_is_dir(path) {
            return Err(not_found("secure_dir", path));
        }
        world.dirs.insert(
            k,
            FakeDir {
                path: path.to_path_buf(),
                owner: Owner::Administrators,
                link: false,
                sddl: Some(sddl.to_string()),
            },
        );
        Ok(())
    }

    fn create_dir(&self, path: &Path) -> OpsResult<()> {
        self.record("create_dir", path.display().to_string(), true)?;
        Self::absolute(path)?;
        let mut world = self.world.borrow_mut();
        if world.exists(path) {
            return Err(OpsError::Os { api: "create_dir", code: 183, what: path.display().to_string() });
        }
        if !world.parent_is_dir(path) {
            return Err(not_found("create_dir", path));
        }
        world.add_dir(path, Owner::Administrators);
        Ok(())
    }

    fn copy_file(&self, from: &Path, to: &Path, expected: &FileDigest) -> OpsResult<()> {
        self.record("copy_file", format!("{} -> {}", from.display(), to.display()), true)?;
        let mut world = self.world.borrow_mut();
        let content = world.files.get(&key(from)).ok_or_else(|| not_found("copy_file", from))?.content.clone();
        let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
        if size != expected.size || sha256(&content) != expected.sha256 {
            return Err(OpsError::Refused(format!(
                "{} changed after it was checked; nothing was copied",
                from.display()
            )));
        }
        if world.exists(to) {
            return Err(OpsError::Os { api: "copy_file", code: 80, what: to.display().to_string() });
        }
        if !world.parent_is_dir(to) {
            return Err(not_found("copy_file", to));
        }
        world.add_file(to, &content);
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> OpsResult<()> {
        self.record("rename", format!("{} -> {}", from.display(), to.display()), true)?;
        let mut world = self.world.borrow_mut();
        let (old, new) = (key(from), key(to));
        if !world.exists(from) {
            return Err(not_found("rename", from));
        }
        if world.exists(to) {
            return Err(OpsError::Os { api: "rename", code: 183, what: to.display().to_string() });
        }
        if !world.parent_is_dir(to) {
            return Err(not_found("rename", to));
        }
        let moved = |k: &str| -> Option<String> {
            if k == old {
                Some(new.clone())
            } else if below(k, &old) {
                k.get(old.len()..).map(|rest| format!("{new}{rest}"))
            } else {
                None
            }
        };
        let rebase = |path: &Path| -> PathBuf {
            match path.strip_prefix(from) {
                Ok(rest) if rest.as_os_str().is_empty() => to.to_path_buf(),
                Ok(rest) => to.join(rest),
                Err(_) => path.to_path_buf(),
            }
        };
        let dir_keys: Vec<String> = world.dirs.keys().filter(|k| moved(k).is_some()).cloned().collect();
        for k in dir_keys {
            if let (Some(dir), Some(n)) = (world.dirs.remove(&k), moved(&k)) {
                world.dirs.insert(n, FakeDir { path: rebase(&dir.path), ..dir });
            }
        }
        let file_keys: Vec<String> = world.files.keys().filter(|k| moved(k).is_some()).cloned().collect();
        for k in file_keys {
            if let (Some(file), Some(n)) = (world.files.remove(&k), moved(&k)) {
                world.files.insert(n, FakeFile { path: rebase(&file.path), content: file.content });
            }
        }
        let busy: Vec<String> = world.in_use.iter().filter(|k| moved(k).is_some()).cloned().collect();
        for k in busy {
            world.in_use.remove(&k);
            if let Some(n) = moved(&k) {
                world.in_use.insert(n);
            }
        }
        Ok(())
    }

    fn remove_tree(&self, path: &Path) -> OpsResult<Removed> {
        self.record("remove_tree", path.display().to_string(), true)?;
        Self::absolute(path)?;
        let mut world = self.world.borrow_mut();
        let root = key(path);
        let mut removed = Removed::default();
        if world.dirs.get(&root).is_some_and(|dir| dir.link) {
            world.dirs.remove(&root);
            removed.removed = 1;
            return Ok(removed);
        }
        if world.files.contains_key(&root) || !world.dirs.contains_key(&root) {
            return Err(not_found("remove_tree", path));
        }
        // First pass: what can go goes; files in use are noted.
        let files: Vec<String> = world.files.keys().filter(|k| below(k, &root)).cloned().collect();
        let mut busy = Vec::new();
        for k in files {
            if world.in_use.contains(&k) {
                busy.push(k);
            } else {
                world.files.remove(&k);
                removed.removed += 1;
            }
        }
        // Step 1: files in use move into the first free tombstone folder.
        let mut moved = Vec::new();
        let mut stuck = Vec::new();
        if !busy.is_empty() {
            let free = (1..=MAX_TOMBSTONES).map(|n| tombstone_path(path, n)).find(|tomb| !world.exists(tomb));
            match free {
                Some(tomb) => {
                    world.add_dir(&tomb, Owner::Administrators);
                    for (index, k) in busy.iter().enumerate() {
                        let Some(file) = world.files.get(k).cloned() else { continue };
                        if world.unmovable.contains(k) {
                            stuck.push(file.path);
                            continue;
                        }
                        let name = file.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        let target = tomb.join(format!("{}-{name}", index + 1));
                        world.files.remove(k);
                        world.in_use.remove(k);
                        world.in_use.insert(key(&target));
                        world.add_file(&target, &file.content);
                        moved.push(target);
                    }
                    removed.tombstone = Some(tomb);
                }
                None => stuck = busy.iter().filter_map(|k| world.files.get(k).map(|f| f.path.clone())).collect(),
            }
        }
        // Step 2: the folders, children first.
        let mut dirs: Vec<String> = world.dirs.keys().filter(|k| *k == &root || below(k, &root)).cloned().collect();
        dirs.sort_by_key(|k| std::cmp::Reverse(k.len()));
        let mut stuck_dirs = Vec::new();
        for k in dirs {
            if world.files.keys().any(|f| below(f, &k)) {
                if let Some(dir) = world.dirs.get(&k) {
                    stuck_dirs.push(dir.path.clone());
                }
            } else {
                world.dirs.remove(&k);
                removed.removed += 1;
            }
        }
        // Step 3: deletion at restart, tombstone files before their folder.
        removed.at_reboot.extend(moved.iter().cloned());
        if let Some(tomb) = removed.tombstone.clone() {
            if moved.is_empty() {
                world.dirs.remove(&key(&tomb));
                removed.tombstone = None;
            } else {
                removed.at_reboot.push(tomb);
            }
        }
        removed.left_in_place = u64::try_from(stuck.len() + stuck_dirs.len()).unwrap_or(u64::MAX);
        removed.at_reboot.extend(stuck);
        removed.at_reboot.extend(stuck_dirs);
        world.at_reboot.extend(removed.at_reboot.iter().cloned());
        Ok(removed)
    }

    fn take_tree(&self, path: &Path) -> OpsResult<()> {
        self.record("take_tree", path.display().to_string(), true)?;
        Self::absolute(path)?;
        let mut world = self.world.borrow_mut();
        let root = key(path);
        if !world.dirs.get(&root).is_some_and(|dir| !dir.link && dir.owner.is_trusted()) {
            return Err(OpsError::Refused(format!(
                "{} is not a folder owned by SYSTEM or Administrators",
                path.display()
            )));
        }
        for (k, dir) in world.dirs.iter_mut() {
            if *k == root || below(k, &root) {
                dir.owner = Owner::Administrators;
                dir.sddl = Some("administrators full control".to_string());
            }
        }
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> OpsResult<Removed> {
        self.record("remove_file", path.display().to_string(), true)?;
        let mut world = self.world.borrow_mut();
        let k = key(path);
        if !world.files.contains_key(&k) {
            return Err(not_found("remove_file", path));
        }
        if world.in_use.contains(&k) {
            world.at_reboot.push(path.to_path_buf());
            return Ok(Removed { at_reboot: vec![path.to_path_buf()], left_in_place: 1, ..Removed::default() });
        }
        world.files.remove(&k);
        Ok(Removed { removed: 1, ..Removed::default() })
    }

    fn append_log(&self, path: &Path, text: &str, cap: u64) -> OpsResult<()> {
        self.record("append_log", format!("{} ({} bytes)", path.display(), text.len()), true)?;
        let mut world = self.world.borrow_mut();
        if !world.parent_is_dir(path) {
            return Err(not_found("append_log", path));
        }
        let k = key(path);
        let current = world.files.get(&k).map(|file| file.content.clone()).unwrap_or_default();
        let mut content = if u64::try_from(current.len()).unwrap_or(u64::MAX) >= cap {
            let rotated = PathBuf::from(format!("{}.1", path.display()));
            world.add_file(&rotated, &current);
            Vec::new()
        } else {
            current
        };
        content.extend_from_slice(text.as_bytes());
        world.add_file(path, &content);
        Ok(())
    }

    fn create_service(&self, name: &str, config: &ServiceConfig) -> OpsResult<()> {
        self.record("create_service", format!("{name} {}", config.binary_path), true)?;
        let mut world = self.world.borrow_mut();
        if world.service.is_some() {
            return Err(OpsError::Os { api: "CreateServiceW", code: 1073, what: name.to_string() });
        }
        world.service = Some(ServiceFacts {
            run: ServiceRun::Stopped,
            config: config.clone(),
            security_sddl: "D:(A;;0xf01ff;;;BA)".to_string(),
        });
        Ok(())
    }

    fn update_service(&self, name: &str, config: &ServiceConfig) -> OpsResult<()> {
        self.record("update_service", format!("{name} {}", config.binary_path), true)?;
        let mut world = self.world.borrow_mut();
        let service =
            world.service.as_mut().ok_or(OpsError::Os { api: "OpenServiceW", code: 1060, what: name.to_string() })?;
        service.config = config.clone();
        Ok(())
    }

    fn set_service_security(&self, name: &str, sddl: &str) -> OpsResult<()> {
        self.record("set_service_security", format!("{name} {sddl}"), true)?;
        {
            let mut world = self.world.borrow_mut();
            let service = world.service.as_mut().ok_or(OpsError::Os {
                api: "OpenServiceW",
                code: 1060,
                what: name.to_string(),
            })?;
            service.security_sddl = sddl.to_string();
        }
        // A separate injectable failure models a successful write followed
        // by failed readback, so rollback is tested after a partial step.
        self.record("verify_service_security", format!("{name} {sddl}"), false)?;
        if self.query_service(name)?.is_none_or(|service| service.security_sddl != sddl) {
            return Err(OpsError::Refused(format!("service {name}: security readback differs")));
        }
        Ok(())
    }

    fn start_service(&self, name: &str, _timeout_ms: u32) -> OpsResult<()> {
        self.record("start_service", name.to_string(), true)?;
        let mut world = self.world.borrow_mut();
        let starts = world.service_starts;
        let service =
            world.service.as_mut().ok_or(OpsError::Os { api: "OpenServiceW", code: 1060, what: name.to_string() })?;
        if !starts {
            return Err(OpsError::Os { api: "StartServiceW", code: 1053, what: name.to_string() });
        }
        // Already running (ERROR_SERVICE_ALREADY_RUNNING is accepted): the
        // running image stays whatever it is.
        if service.run != ServiceRun::Running {
            service.run = ServiceRun::Running;
            let image = command_exe(&service.config.binary_path);
            world.service_image = Some(image);
        }
        Ok(())
    }

    fn stop_service(&self, name: &str, _timeout_ms: u32) -> OpsResult<()> {
        self.record("stop_service", name.to_string(), true)?;
        let mut world = self.world.borrow_mut();
        let restart = world.restart_old_after_stop.take();
        let service =
            world.service.as_mut().ok_or(OpsError::Os { api: "OpenServiceW", code: 1060, what: name.to_string() })?;
        service.run = if restart.is_some() { ServiceRun::Running } else { ServiceRun::Stopped };
        world.service_image = restart;
        Ok(())
    }

    fn delete_service(&self, name: &str) -> OpsResult<()> {
        self.record("delete_service", name.to_string(), true)?;
        let mut world = self.world.borrow_mut();
        if world.service.take().is_none() {
            return Err(OpsError::Os { api: "OpenServiceW", code: 1060, what: name.to_string() });
        }
        Ok(())
    }

    fn wait_pipe(&self, pipe: &str, _timeout_ms: u32) -> OpsResult<()> {
        self.record("wait_pipe", pipe.to_string(), true)?;
        let world = self.world.borrow();
        if world.service.as_ref().is_some_and(|service| service.run == ServiceRun::Running) {
            Ok(())
        } else {
            Err(OpsError::Timeout(format!("no pipe {pipe}")))
        }
    }

    fn ask_service(&self, service_exe: &Path, ask: ServiceAsk, _timeout_ms: u32) -> OpsResult<ServiceAnswer> {
        self.record("ask_service", format!("{} {}", service_exe.display(), ask.ctl_words().join(" ")), true)?;
        let world = self.world.borrow();
        if !world.files.contains_key(&key(service_exe)) {
            return Err(not_found("ask_service", service_exe));
        }
        if !world.service.as_ref().is_some_and(|service| service.run == ServiceRun::Running) {
            return Err(OpsError::Timeout("the service does not run".to_string()));
        }
        Ok(world.answer.clone())
    }

    fn set_reg_value(&self, key_path: &str, name: &str, value: &RegValue) -> OpsResult<()> {
        self.record("set_reg_value", format!("{key_path} {name} = {value}"), true)?;
        self.world
            .borrow_mut()
            .registry
            .entry(key_path.to_lowercase())
            .or_default()
            .insert(name.to_lowercase(), (name.to_string(), value.clone()));
        Ok(())
    }

    fn delete_reg_value(&self, key_path: &str, name: &str) -> OpsResult<()> {
        self.record("delete_reg_value", format!("{key_path} {name}"), true)?;
        if let Some(values) = self.world.borrow_mut().registry.get_mut(&key_path.to_lowercase()) {
            values.remove(&name.to_lowercase());
        }
        Ok(())
    }

    fn delete_reg_key(&self, key_path: &str) -> OpsResult<()> {
        self.record("delete_reg_key", key_path.to_string(), true)?;
        self.world.borrow_mut().registry.remove(&key_path.to_lowercase());
        Ok(())
    }

    fn close_window_hosts(&self, install_dir: &Path, _timeout_ms: u32) -> OpsResult<HostsClosed> {
        self.record("close_window_hosts", install_dir.display().to_string(), true)?;
        let mut world = self.world.borrow_mut();
        let asked = world.hosts_in_this_session;
        if world.hosts_cooperate {
            world.hosts_running = world.hosts_running.saturating_sub(asked);
            world.hosts_in_this_session = 0;
        }
        Ok(HostsClosed { asked, remaining: world.hosts_running })
    }

    fn purge_wfp(&self) -> OpsResult<WfpPurged> {
        self.record("purge_wfp", String::new(), true)?;
        let mut world = self.world.borrow_mut();
        match world.wfp.as_mut() {
            Some(objects) => Ok(std::mem::take(objects)),
            None => Err(OpsError::NotAvailable("no purge in this build".to_string())),
        }
    }
}
