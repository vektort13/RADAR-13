//! What the installer reads before it plans: the state of the computer
//! ([`gather`]) and the package ([`check_payload`]). Both take only a
//! [`SystemRead`], so they cannot change anything.
//!
//! # The package check, step by step
//!
//! 1. Read `<source>\payload.sha256` (at most 1 MiB) and parse it
//!    ([`crate::manifest`]); its version must equal the installer's.
//! 2. List every file below `<source>\payload` without following links (a
//!    link anywhere in the tree refuses the package), at most
//!    [`crate::manifest::MAX_MANIFEST_FILES`] + 1 entries.
//! 3. Compare the two sets without letter case: a listed file that is
//!    missing and a file that is not listed both refuse the package. An
//!    unlisted file would otherwise be copied next to the service, where a
//!    DLL of the right name would be loaded by it.
//! 4. Hash every file and compare its SHA-256 with the manifest.
//! 5. The files the product needs must be listed: [`REQUIRED_FILES`].
//!
//! The manifest stays in memory. The copy reads each file whole and
//! compares it with the digest of step 4 *before* it writes anything
//! ([`crate::ops::SystemOps::copy_file`]), so a file changed in the source
//! folder between step 4 and the copy is never copied; after the copy,
//! [`verify_copy`] checks the staged files against the same list again (a
//! change inside the staging folder, which only administrators can write).
//!
//! The installer's own file (copied into the program folder for
//! `uninstall`) is hashed here, when the facts are read
//! ([`Facts::own_exe_digest`]), and copied under the same rule. What that
//! does NOT prove: that the file is the program that is running. It is read
//! by its path, and the folder it was started from (typically Downloads) is
//! writable by the user, so a file renamed aside and replaced between the
//! start of the process and this read is what gets hashed and installed —
//! the same trust as every other file of the package, whose folder the user
//! can change too.
//!
//! # The state of the computer, beyond what the plan's checks name
//!
//! * The restart list: entries at or below the program, staging or previous
//!   folder ([`Facts::pending_in_program`]); an earlier removal that could
//!   not move a file aside left it there, and the restart would delete a
//!   file of the new installation.
//! * Below an existing data root: links and entries of another owner
//!   ([`Facts::data_untrusted`]). The installer re-applies its access rules
//!   to the four data folders only; an entry a user owns below them keeps
//!   its owner's right to change its access rules, so such a tree is
//!   refused rather than secured.
//! * Whether the Start-menu folder can be trusted
//!   ([`Facts::start_menu_trusted`]).
//! * The saved original of the net-event keywords
//!   ([`Facts::saved_scan_original`]).
//! * Whether the event source's message file exists
//!   ([`Facts::event_message_file`]; [`crate::layout`], "The event source's
//!   message file").

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::layout::{self, Layout, MANIFEST_FILE, PAYLOAD_FOLDER, SERVICE_NAME, UNINSTALL_KEY};
use crate::manifest::{self, MAX_MANIFEST_BYTES, MAX_MANIFEST_FILES};
use crate::ops::{
    DirFacts, FileDigest, OpsError, OpsResult, PathKind, RegValue, ServiceFacts, SystemRead, is_at_or_below,
};

/// Files a package must contain (paths below `payload/`).
pub const REQUIRED_FILES: [&str; 5] =
    ["radar13-service.exe", "radar13.exe", "ui/index.html", "LICENSE", "THIRD-PARTY-NOTICES.txt"];
/// Most paths named in one problem message (the count is always given).
pub const MAX_NAMED_PROBLEMS: usize = 8;

/// The previous state of some values of one registry key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegSnapshot {
    /// The key path below `HKLM`.
    pub key: String,
    /// Whether the key existed.
    pub key_exists: bool,
    /// The values the installer writes there, with what they held before.
    pub values: Vec<(String, Option<RegValue>)>,
}

impl RegSnapshot {
    /// Whether any of the values exists.
    pub fn any_value(&self) -> bool {
        self.values.iter().any(|(_, value)| value.is_some())
    }
}

/// The state of the computer, as far as the installer cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The process runs elevated.
    pub elevated: bool,
    /// Paths of the installation.
    pub layout: Layout,
    /// The running installer.
    pub own_exe: PathBuf,
    /// Its size and SHA-256 as read now (`None` when it could not be
    /// read). A copy of it is made only when its content is still exactly
    /// this ([`crate::ops::SystemOps::copy_file`]).
    pub own_exe_digest: Option<FileDigest>,
    /// The service `RADAR13`, if it exists.
    pub service: Option<ServiceFacts>,
    /// `%ProgramFiles%\RADAR-13`.
    pub install_dir: DirFacts,
    /// `%ProgramFiles%\RADAR-13.staging` (a leftover of a failed run).
    pub staging_dir: DirFacts,
    /// `%ProgramFiles%\RADAR-13.previous` (a leftover of an upgrade).
    pub previous_dir: DirFacts,
    /// The data root and its three folders, in [`Layout::secured_dirs`] order.
    pub data_dirs: [DirFacts; 4],
    /// The event source key, with both values `install` may write
    /// (`TypesSupported`, `EventMessageFile`).
    pub event_source: RegSnapshot,
    /// The message file of the event source ([`Layout::event_message_file`])
    /// is a file; only then does `install` write `EventMessageFile`.
    pub event_message_file: bool,
    /// Elevated logon task and legacy Run values.
    pub startup: crate::startup::State,
    /// The Apps & Features key.
    pub uninstall: RegSnapshot,
    /// The Start-menu link.
    pub start_menu_link: DirFacts,
    /// The Start-menu folder lies below the data folder of all users and is
    /// a folder owned by `SYSTEM` or the administrators, so removing a link
    /// there cannot be pointed elsewhere.
    pub start_menu_trusted: bool,
    /// Window hosts started from the program folder, any session.
    pub window_hosts: u32,
    /// Paths on the restart list (deletion or rename at the next restart)
    /// at or below the program, staging or previous folder, at most
    /// [`MAX_NAMED_PROBLEMS`]: a restart would delete or replace files of a
    /// new installation there.
    pub pending_in_program: Vec<PathBuf>,
    /// The restart list could not be read whole.
    pub pending_incomplete: bool,
    /// Entries below the existing data root that a user may control (links,
    /// other owners), at most [`MAX_DATA_ENTRIES`] looked at; `Err` when the
    /// walk failed (too many entries, too deep).
    pub data_untrusted: Result<Vec<PathBuf>, String>,
    /// The saved original of the net-event keywords
    /// (`data\system-settings.json`), when that file exists: the text of its
    /// `original`, or `"unreadable"`.
    pub saved_scan_original: Option<String>,
}

/// Most entries below the data root walked by [`gather`] (journal segments,
/// anchors, logs: a few hundred in practice).
pub const MAX_DATA_ENTRIES: usize = 65_536;

/// The `original` of a saved-original file, or `"unreadable"`.
pub fn saved_original_text(bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|value| value.get("original").and_then(serde_json::Value::as_str).map(str::to_string))
        .filter(|text| {
            text.len() == 10
                && text.strip_prefix("0x").is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .unwrap_or_else(|| "unreadable".to_string())
}

impl Facts {
    /// The data root.
    pub fn data_root(&self) -> DirFacts {
        self.data_dirs[0]
    }

    /// Whether the service exists and belongs to this installation.
    pub fn own_service(&self) -> Option<&ServiceFacts> {
        self.service.as_ref().filter(|service| self.layout.is_own_service(&service.config))
    }
}

fn snapshot(read: &dyn SystemRead, key: &str, names: &[String]) -> OpsResult<RegSnapshot> {
    let key_exists = read.reg_key_exists(key)?;
    let mut values = Vec::with_capacity(names.len());
    for name in names {
        let value = if key_exists { read.reg_value(key, name)? } else { None };
        values.push((name.clone(), value));
    }
    Ok(RegSnapshot { key: key.to_string(), key_exists, values })
}

/// Reads the state of the computer (no change).
pub fn gather(read: &dyn SystemRead) -> OpsResult<Facts> {
    let folders = read.folders()?;
    let layout = Layout::new(&folders);
    let secured = layout.secured_dirs();
    let mut data_dirs = [DirFacts::MISSING; 4];
    for (facts, (path, _)) in data_dirs.iter_mut().zip(secured.iter()) {
        *facts = read.dir_facts(path)?;
    }
    let names = |values: Vec<(String, RegValue)>| values.into_iter().map(|(name, _)| name).collect::<Vec<_>>();
    let install_dir = read.dir_facts(&layout.install_dir)?;
    let window_hosts = if install_dir.exists() { read.window_hosts_running(&layout.install_dir)? } else { 0 };
    let own_exe = read.own_exe()?;
    let pending = read.pending_at_reboot()?;
    let pending_in_program = pending
        .paths
        .iter()
        .filter(|path| {
            [&layout.install_dir, &layout.staging_dir, &layout.previous_dir].iter().any(|dir| is_at_or_below(path, dir))
        })
        .take(MAX_NAMED_PROBLEMS)
        .cloned()
        .collect();
    let data_untrusted = if data_dirs[0].kind == PathKind::Dir {
        read.untrusted_below(&layout.data_root, MAX_DATA_ENTRIES).map_err(|error| error.to_string())
    } else {
        Ok(Vec::new())
    };
    let settings = layout.data_dir.join(layout::SYSTEM_SETTINGS_FILE);
    let saved_scan_original = if data_dirs[1].kind == PathKind::Dir && read.dir_facts(&settings)?.exists() {
        Some(
            read.read_file(&settings, layout::MAX_SETTINGS_FILE_BYTES)
                .map_or_else(|_| "unreadable".to_string(), |bytes| saved_original_text(&bytes)),
        )
    } else {
        None
    };
    let start_menu = read.dir_facts(&folders.common_programs)?;
    let start_menu_trusted = is_at_or_below(&folders.common_programs, &folders.program_data)
        && start_menu.kind == PathKind::Dir
        && start_menu.owner.is_some_and(crate::ops::Owner::is_trusted);
    Ok(Facts {
        elevated: read.is_elevated()?,
        own_exe_digest: read.hash_file(&own_exe).ok(),
        own_exe,
        service: read.query_service(SERVICE_NAME)?,
        install_dir,
        staging_dir: read.dir_facts(&layout.staging_dir)?,
        previous_dir: read.dir_facts(&layout.previous_dir)?,
        data_dirs,
        event_source: snapshot(read, layout::EVENT_SOURCE_KEY, &names(Layout::event_source_values(true)))?,
        event_message_file: read.dir_facts(&layout.event_message_file)?.kind == PathKind::File,
        startup: read.startup()?,
        uninstall: snapshot(read, UNINSTALL_KEY, &names(layout.uninstall_values(0)))?,
        start_menu_link: read.dir_facts(&layout.start_menu_link)?,
        start_menu_trusted,
        window_hosts,
        pending_in_program,
        pending_incomplete: pending.incomplete,
        data_untrusted,
        saved_scan_original,
        layout,
    })
}

/// One file of a checked package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadFile {
    /// Path below `payload/`, `/`-separated.
    pub relative: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256.
    pub sha256: [u8; 32],
}

/// A package whose every file matched its manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    /// The package folder (holds `payload.sha256` and `payload\`).
    pub source: PathBuf,
    /// `<source>\payload`.
    pub payload_dir: PathBuf,
    /// The manifest's version.
    pub version: String,
    /// Every file, in manifest order.
    pub files: Vec<PayloadFile>,
    /// Sum of the sizes.
    pub bytes: u64,
}

/// Why a package was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadProblem {
    /// The source path is not absolute.
    NotAbsolute(PathBuf),
    /// `payload.sha256` could not be read.
    Manifest(String),
    /// The manifest is malformed.
    Malformed(manifest::ManifestError),
    /// Another version than the installer's.
    Version {
        /// In the manifest.
        found: String,
        /// The installer's.
        expected: String,
    },
    /// Listing or hashing failed.
    Read(OpsError),
    /// More files than a manifest may list.
    TooManyFiles,
    /// Listed but not there.
    Missing(Vec<String>),
    /// There but not listed.
    Unlisted(Vec<String>),
    /// Content differs from the manifest.
    Changed(Vec<String>),
    /// A required file is not listed.
    Required(Vec<String>),
}

fn named(paths: &[String]) -> String {
    let shown: Vec<&str> = paths.iter().take(MAX_NAMED_PROBLEMS).map(String::as_str).collect();
    let more = paths.len().saturating_sub(MAX_NAMED_PROBLEMS);
    if more > 0 { format!("{} (and {more} more)", shown.join(", ")) } else { shown.join(", ") }
}

impl fmt::Display for PayloadProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayloadProblem::NotAbsolute(path) => {
                write!(f, "--source must be an absolute path (the current directory is never used): {}", path.display())
            }
            PayloadProblem::Manifest(text) => write!(f, "{MANIFEST_FILE} could not be read: {text}"),
            PayloadProblem::Malformed(error) => write!(f, "{error}"),
            PayloadProblem::Version { found, expected } => write!(
                f,
                "the package is version {found}, this installer is version {expected}; use the installer of the same package"
            ),
            PayloadProblem::Read(error) => write!(f, "the package could not be read: {error}"),
            PayloadProblem::TooManyFiles => write!(f, "payload holds more than {MAX_MANIFEST_FILES} files"),
            PayloadProblem::Missing(paths) => write!(f, "{} listed file(s) missing: {}", paths.len(), named(paths)),
            PayloadProblem::Unlisted(paths) => {
                write!(f, "{} file(s) in payload are not in {MANIFEST_FILE}: {}", paths.len(), named(paths))
            }
            PayloadProblem::Changed(paths) => {
                write!(f, "{} file(s) differ from {MANIFEST_FILE}: {}", paths.len(), named(paths))
            }
            PayloadProblem::Required(paths) => write!(f, "required file(s) not in the package: {}", named(paths)),
        }
    }
}

fn join_relative(base: &Path, relative: &str) -> PathBuf {
    relative.split('/').fold(base.to_path_buf(), |path, segment| path.join(segment))
}

/// Checks a package (module documentation, steps 1 to 5).
pub fn check_payload(read: &dyn SystemRead, source: &Path) -> Result<Payload, PayloadProblem> {
    if !source.is_absolute() {
        return Err(PayloadProblem::NotAbsolute(source.to_path_buf()));
    }
    let bytes = read
        .read_file(&source.join(MANIFEST_FILE), MAX_MANIFEST_BYTES)
        .map_err(|error| PayloadProblem::Manifest(error.to_string()))?;
    let parsed = manifest::parse(&bytes).map_err(PayloadProblem::Malformed)?;
    if parsed.version != layout::VERSION {
        return Err(PayloadProblem::Version { found: parsed.version, expected: layout::VERSION.to_string() });
    }
    let payload_dir = source.join(PAYLOAD_FOLDER);
    let listed = read.list_tree(&payload_dir, MAX_MANIFEST_FILES).map_err(PayloadProblem::Read)?;
    if listed.len() > MAX_MANIFEST_FILES {
        return Err(PayloadProblem::TooManyFiles);
    }
    let present: BTreeMap<String, u64> =
        listed.iter().map(|entry| (entry.relative.to_lowercase(), entry.size)).collect();
    let wanted: BTreeMap<String, &manifest::ManifestFile> =
        parsed.files.iter().map(|file| (file.path.to_lowercase(), file)).collect();
    let missing: Vec<String> =
        parsed.files.iter().filter(|f| !present.contains_key(&f.path.to_lowercase())).map(|f| f.path.clone()).collect();
    if !missing.is_empty() {
        return Err(PayloadProblem::Missing(missing));
    }
    let unlisted: Vec<String> = listed
        .iter()
        .filter(|e| !wanted.contains_key(&e.relative.to_lowercase()))
        .map(|e| e.relative.clone())
        .collect();
    if !unlisted.is_empty() {
        return Err(PayloadProblem::Unlisted(unlisted));
    }
    let required: Vec<String> = REQUIRED_FILES
        .iter()
        .filter(|name| !wanted.contains_key(&name.to_lowercase()))
        .map(|name| (*name).to_string())
        .collect();
    if !required.is_empty() {
        return Err(PayloadProblem::Required(required));
    }
    let mut files = Vec::with_capacity(parsed.files.len());
    let mut changed = Vec::new();
    let mut total: u64 = 0;
    for file in &parsed.files {
        let digest = read.hash_file(&join_relative(&payload_dir, &file.path)).map_err(PayloadProblem::Read)?;
        if digest.sha256 != file.sha256 {
            changed.push(file.path.clone());
        }
        total = total.saturating_add(digest.size);
        files.push(PayloadFile { relative: file.path.clone(), size: digest.size, sha256: digest.sha256 });
    }
    if !changed.is_empty() {
        return Err(PayloadProblem::Changed(changed));
    }
    Ok(Payload { source: source.to_path_buf(), payload_dir, version: parsed.version, files, bytes: total })
}

/// Checks the files below `dir` against `files` again (after a copy):
/// every file present with its hash, and nothing else.
pub fn verify_copy(read: &dyn SystemRead, dir: &Path, files: &[PayloadFile]) -> Result<(), PayloadProblem> {
    let listed = read.list_tree(dir, MAX_MANIFEST_FILES).map_err(PayloadProblem::Read)?;
    let wanted: BTreeMap<String, &PayloadFile> = files.iter().map(|f| (f.relative.to_lowercase(), f)).collect();
    let unlisted: Vec<String> = listed
        .iter()
        .filter(|e| !wanted.contains_key(&e.relative.to_lowercase()))
        .map(|e| e.relative.clone())
        .collect();
    if !unlisted.is_empty() {
        return Err(PayloadProblem::Unlisted(unlisted));
    }
    let mut changed = Vec::new();
    for file in files {
        let digest = read.hash_file(&join_relative(dir, &file.relative)).map_err(PayloadProblem::Read)?;
        if digest.sha256 != file.sha256 {
            changed.push(file.relative.clone());
        }
    }
    if changed.is_empty() { Ok(()) } else { Err(PayloadProblem::Changed(changed)) }
}

/// `relative` (`/`-separated) below `base`.
pub fn path_below(base: &Path, relative: &str) -> PathBuf {
    join_relative(base, relative)
}
