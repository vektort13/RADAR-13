//! The installed service's fixed places: directories under
//! `%ProgramData%\RADAR-13` and the product pipe.
//!
//! # Layout ([`InstalledLayout`])
//!
//! | path | holds | access list (set by the installer) |
//! |---|---|---|
//! | `%ProgramData%\RADAR-13\data` | the data directory: `journal\`, `policy.json`, `system-settings.json` | SYSTEM full control, Administrators read |
//! | `%ProgramData%\RADAR-13\anchor` | `checkpoint.json` (replaced at every checkpoint by the journal writer) and `anchor.json` (the anchor of the last clean stop) | SYSTEM full control, Administrators read |
//! | `%ProgramData%\RADAR-13\logs` | `service.log` and `service.log.1` ([`super::output`]) | SYSTEM full control, Administrators read |
//!
//! The folder names are the installer's (`r13_setup::layout`: `PRODUCT_FOLDER`,
//! `DATA_FOLDER`, `ANCHOR_FOLDER`, `LOGS_FOLDER`); the two crates do not
//! depend on each other, so the values are repeated here and pinned by a
//! test on each side. `%ProgramData%` is the known folder
//! `FOLDERID_ProgramData` (`SHGetKnownFolderPath`), not the environment
//! variable.
//!
//! # Checks at start ([`InstalledLayout::check`])
//!
//! The service never creates the three directories: created by the service
//! they would get permissions inherited from `%ProgramData%`, where every
//! user may create files. Each must exist, be a directory and not be a link
//! (reparse point); otherwise the service does not start and says which one
//! is wrong. Inside the data directory the service creates `journal\`, which
//! inherits the data directory's protected access list.
//!
//! What the checks do NOT verify: the owner and the access list of the
//! directories. The installer sets them and refuses folders owned by anyone
//! but SYSTEM or Administrators; an administrator can change them afterwards
//! and the service would not notice.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

/// The product's folder under `%ProgramData%`.
pub const PRODUCT_FOLDER: &str = "RADAR-13";
/// The data directory under the product folder.
pub const DATA_FOLDER: &str = "data";
/// The anchor directory under the product folder.
pub const ANCHOR_FOLDER: &str = "anchor";
/// The logs directory under the product folder.
pub const LOGS_FOLDER: &str = "logs";
/// The pipe of the installed service.
pub const PIPE_NAME: &str = r13_model::PIPE_NAME;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// The installed service's directories (module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledLayout {
    /// `%ProgramData%\RADAR-13`.
    pub root: PathBuf,
    /// The data directory.
    pub data: PathBuf,
    /// The anchor directory.
    pub anchor: PathBuf,
    /// The logs directory.
    pub logs: PathBuf,
}

/// What is wrong with one directory of the layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirProblem {
    /// It does not exist (or cannot be read).
    Missing,
    /// It is a file, not a directory.
    NotADirectory,
    /// It is a link (reparse point).
    Link,
}

impl DirProblem {
    /// A stable word for the problem.
    pub const fn word(&self) -> &'static str {
        match self {
            DirProblem::Missing => "missing",
            DirProblem::NotADirectory => "not_a_directory",
            DirProblem::Link => "link",
        }
    }
}

/// Judges a directory by its attributes (`None`: it could not be read). Pure.
pub fn judge_dir(attributes: Option<u32>) -> Result<(), DirProblem> {
    let Some(attributes) = attributes else { return Err(DirProblem::Missing) };
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        Err(DirProblem::Link)
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        Err(DirProblem::NotADirectory)
    } else {
        Ok(())
    }
}

impl InstalledLayout {
    /// The layout under the given `%ProgramData%`. Pure.
    pub fn under(program_data: &Path) -> Self {
        let root = program_data.join(PRODUCT_FOLDER);
        Self { data: root.join(DATA_FOLDER), anchor: root.join(ANCHOR_FOLDER), logs: root.join(LOGS_FOLDER), root }
    }

    /// The layout under this computer's `%ProgramData%` known folder.
    ///
    /// # Errors
    ///
    /// The known folder cannot be read.
    pub fn locate() -> Result<Self, String> {
        // SAFETY: `FOLDERID_ProgramData` is a GUID constant; no token is
        // passed (the folder is machine-wide, the same for every account).
        let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
            .map_err(|error| format!("SHGetKnownFolderPath(ProgramData): {error}"))?;
        // SAFETY: on success `raw` is a NUL-terminated string.
        let units = unsafe { raw.as_wide() }.to_vec();
        // SAFETY: the string was allocated by SHGetKnownFolderPath with
        // CoTaskMemAlloc and is freed exactly once, after it was copied.
        unsafe { CoTaskMemFree(Some(raw.0.cast_const().cast::<c_void>())) };
        Ok(Self::under(&PathBuf::from(OsString::from_wide(&units))))
    }

    /// The three directories the service needs, with a name for each.
    pub fn required(&self) -> [(&'static str, &Path); 3] {
        [("data", &self.data), ("anchor", &self.anchor), ("logs", &self.logs)]
    }

    /// Checks the three directories (module documentation, *Checks at
    /// start*); the first problem found, with the directory's name.
    ///
    /// # Errors
    ///
    /// A text naming the directory and its problem.
    pub fn check(&self) -> Result<(), String> {
        for (name, path) in self.required() {
            let attributes = std::fs::symlink_metadata(path).ok().map(|meta| meta.file_attributes());
            judge_dir(attributes).map_err(|problem| {
                format!(
                    "the {name} directory {} is {} (the installer creates it with its access list; the service \
                     never does)",
                    path.display(),
                    problem.word()
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_matches_the_installer() {
        let layout = InstalledLayout::under(Path::new(r"C:\ProgramData"));
        assert_eq!(layout.root, Path::new(r"C:\ProgramData\RADAR-13"));
        assert_eq!(layout.data, Path::new(r"C:\ProgramData\RADAR-13\data"));
        assert_eq!(layout.anchor, Path::new(r"C:\ProgramData\RADAR-13\anchor"));
        assert_eq!(layout.logs, Path::new(r"C:\ProgramData\RADAR-13\logs"));
        assert_eq!(PIPE_NAME, r"\\.\pipe\radar13-v1");
        assert_ne!(PIPE_NAME, super::super::cli::DEV_PIPE_NAME);
    }

    #[test]
    fn directories_are_judged_by_their_attributes() {
        assert_eq!(judge_dir(None), Err(DirProblem::Missing));
        assert_eq!(judge_dir(Some(0x20)), Err(DirProblem::NotADirectory));
        assert_eq!(judge_dir(Some(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)), Err(DirProblem::Link));
        assert_eq!(judge_dir(Some(FILE_ATTRIBUTE_REPARSE_POINT)), Err(DirProblem::Link));
        assert_eq!(judge_dir(Some(FILE_ATTRIBUTE_DIRECTORY | 0x2000)), Ok(()));
    }

    #[test]
    fn a_layout_without_its_directories_does_not_pass() {
        let base = std::env::temp_dir().join(format!("r13-installed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = InstalledLayout::under(&base);
        let missing = layout.check().expect_err("nothing exists");
        assert!(missing.contains("data directory") && missing.contains("missing"), "{missing}");
        std::fs::create_dir_all(&layout.data).expect("data");
        std::fs::create_dir_all(&layout.anchor).expect("anchor");
        std::fs::write(&layout.logs, b"a file").expect("file");
        let file = layout.check().expect_err("logs is a file");
        assert!(file.contains("logs directory") && file.contains("not_a_directory"), "{file}");
        std::fs::remove_file(&layout.logs).expect("remove");
        std::fs::create_dir_all(&layout.logs).expect("logs");
        assert_eq!(layout.check(), Ok(()));
        let _ = std::fs::remove_dir_all(&base);
    }
}
