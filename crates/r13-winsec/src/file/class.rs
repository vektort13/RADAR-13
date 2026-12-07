//! Coarse classification of where an executable lives.
//!
//! # Algorithm ([`path_class`], a pure function)
//!
//! 1. **Normalise** the path lexically: trim surrounding whitespace, strip a
//!    `\\?\` or `\??\` prefix, turn `/` into `\`, lower-case, drop empty and
//!    `.` components, and resolve `..` against the preceding component
//!    (never above the root). A path that is not drive-absolute (`x:\…`)
//!    after this is [`PathClass::Other`] if it is UNC (`\\server\share\…`)
//!    and [`PathClass::Unknown`] otherwise (empty, relative, an NT device
//!    path that was not translated first).
//! 2. **Classify** by directory prefix on whole components, first match wins:
//!    1. [`PathClass::Temp`]: under one of the known temporary directories,
//!       or under `<profiles root>\<any user>\appdata\local\temp`;
//!    2. [`PathClass::System`]: under the Windows directory;
//!    3. [`PathClass::ProgramFiles`]: under one of the Program Files directories;
//!    4. [`PathClass::ProgramData`]: under the ProgramData directory;
//!    5. [`PathClass::UserProfile`]: at least one component below the
//!       profiles root, i.e. `<profiles root>\<any name>` and everything
//!       under it. A file placed directly in the profiles root
//!       (`C:\Users\x.exe`) therefore counts too: textually it cannot be
//!       told apart from a profile directory;
//!    6. [`PathClass::Other`]: everything else, including the profiles root
//!       itself.
//!
//!    Temp is tested first because `C:\Windows\Temp` is inside the Windows
//!    directory and a user's `Temp` is inside the profile.
//!
//! # Limits
//!
//! * Purely textual. Junctions, symbolic links, `SUBST` drives and 8.3 short
//!   names (`C:\PROGRA~1`) are not resolved; a path spelled through one of
//!   them falls into `Other`, which is treated as user-writable, i.e. the
//!   error is on the cautious side.
//! * A component with a trailing space or dot (`C:\Windows \System32`) is a
//!   different directory from `C:\Windows` and is classified `Other`. This is
//!   deliberate: such look-alike directories are a known trick.
//! * `System` and `ProgramFiles` mean "inside that directory tree". They do
//!   **not** prove that ordinary users cannot write there: a few
//!   subdirectories of Windows (`Tasks`, `tracing`, some spool folders) are
//!   user-writable by default, and ACLs can be changed. No ACL is read.

use r13_model::PathClass;
use windows::Win32::Storage::FileSystem::GetTempPathW;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_UserProfiles, KF_FLAG_DONT_VERIFY,
    SHGetKnownFolderPath,
};
use windows::core::GUID;

use crate::util::{from_wide_until_nul, has_dir_prefix, wide_ptr_to_string};

/// Most Program Files or temporary directories a [`KnownDirs`] keeps per list.
pub const MAX_DIRS_PER_LIST: usize = 16;

/// The directories [`path_class`] compares against.
///
/// All entries are stored normalised (see the module algorithm). A directory
/// that is unknown is simply absent, and paths under it then fall into
/// `Other`: nothing is assumed about a default location.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnownDirs {
    windows: Option<String>,
    program_files: Vec<String>,
    program_data: Option<String>,
    profiles_root: Option<String>,
    temp: Vec<String>,
}

impl KnownDirs {
    /// Builds the table from explicit directories.
    ///
    /// Entries that are not drive-absolute paths after normalisation are
    /// dropped. The two lists are capped at [`MAX_DIRS_PER_LIST`] entries.
    /// `profiles_root` is the directory that contains the user profiles
    /// (`C:\Users`), not one profile.
    pub fn new(
        windows: Option<&str>,
        program_files: &[&str],
        program_data: Option<&str>,
        profiles_root: Option<&str>,
        temp: &[&str],
    ) -> Self {
        let list = |paths: &[&str]| -> Vec<String> {
            let mut kept: Vec<String> = Vec::new();
            for path in paths {
                if kept.len() >= MAX_DIRS_PER_LIST {
                    break;
                }
                if let Some(normal) = normalize_dir(path)
                    && !kept.contains(&normal)
                {
                    kept.push(normal);
                }
            }
            kept
        };
        Self {
            windows: windows.and_then(normalize_dir),
            program_files: list(program_files),
            program_data: program_data.and_then(normalize_dir),
            profiles_root: profiles_root.and_then(normalize_dir),
            temp: list(temp),
        }
    }

    /// Reads the directories of the running system.
    ///
    /// * Windows directory: `GetSystemWindowsDirectoryW`;
    /// * Program Files, Program Files (x86), ProgramData, the profiles root:
    ///   `SHGetKnownFolderPath` (`KF_FLAG_DONT_VERIFY`);
    /// * temporary directories: `<Windows>\Temp`, `<Windows>\SystemTemp` and
    ///   the calling process's own `GetTempPathW`.
    ///
    /// A directory the system does not report is left out rather than
    /// replaced by a conventional default. Per-user temporary directories of
    /// *other* users are covered by the profile pattern in [`path_class`].
    pub fn from_system() -> Self {
        let windows = system_windows_directory();
        let program_files: Vec<String> =
            [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86].into_iter().filter_map(known_folder).collect();
        let mut temp: Vec<String> = Vec::new();
        if let Some(windows) = &windows {
            temp.push(format!(r"{windows}\Temp"));
            temp.push(format!(r"{windows}\SystemTemp"));
        }
        temp.extend(process_temp_directory());
        Self::new(
            windows.as_deref(),
            &program_files.iter().map(String::as_str).collect::<Vec<_>>(),
            known_folder(&FOLDERID_ProgramData).as_deref(),
            known_folder(&FOLDERID_UserProfiles).as_deref(),
            &temp.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    /// The normalised Windows directory, when known.
    pub fn windows(&self) -> Option<&str> {
        self.windows.as_deref()
    }

    /// The normalised Program Files directories.
    pub fn program_files(&self) -> &[String] {
        &self.program_files
    }

    /// The normalised ProgramData directory, when known.
    pub fn program_data(&self) -> Option<&str> {
        self.program_data.as_deref()
    }

    /// The normalised directory that contains the user profiles, when known.
    pub fn profiles_root(&self) -> Option<&str> {
        self.profiles_root.as_deref()
    }

    /// The normalised temporary directories.
    pub fn temp(&self) -> &[String] {
        &self.temp
    }
}

/// The shape of a path after lexical normalisation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Normalized {
    /// `x:\a\b`, lower-case, no trailing separator (the root is `x:`).
    Drive(String),
    /// `\\server\share\…`.
    Unc,
    /// Empty, relative, or in a namespace this function does not understand.
    Unknown,
}

fn normalize(path: &str) -> Normalized {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Normalized::Unknown;
    }
    let unified = trimmed.replace('/', "\\").to_lowercase();
    let body = match unified.strip_prefix(r"\\?\").or_else(|| unified.strip_prefix(r"\??\")) {
        Some(rest) => match rest.strip_prefix(r"unc\") {
            Some(_) => return Normalized::Unc,
            None => rest,
        },
        None => unified.as_str(),
    };
    if let Some(rest) = body.strip_prefix(r"\\") {
        return if rest.is_empty() || rest.starts_with(['?', '.', '\\']) {
            Normalized::Unknown
        } else {
            Normalized::Unc
        };
    }
    let bytes = body.as_bytes();
    let drive_absolute = matches!(bytes, [letter, b':', b'\\', ..] if letter.is_ascii_lowercase());
    if !drive_absolute {
        return Normalized::Unknown;
    }
    let (drive, rest) = body.split_at(2);
    let mut components: Vec<&str> = Vec::new();
    for component in rest.split('\\') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    let mut normal = String::with_capacity(body.len());
    normal.push_str(drive);
    for component in components {
        normal.push('\\');
        normal.push_str(component);
    }
    Normalized::Drive(normal)
}

fn normalize_dir(path: &str) -> Option<String> {
    match normalize(path) {
        Normalized::Drive(normal) => Some(normal),
        _ => None,
    }
}

/// Whether `path` is `<profiles root>\<user>\<tail…>` with the given tail
/// components directly after the user component. Returns `true` for the
/// directory itself and for anything below it.
fn under_profile(path: &str, profiles_root: &str, tail: &[&str]) -> bool {
    if !has_dir_prefix(path, profiles_root) {
        return false;
    }
    let Some(rest) = path.get(profiles_root.len()..) else {
        return false;
    };
    let mut components = rest.split('\\').filter(|component| !component.is_empty());
    if components.next().is_none() {
        // The profiles root itself, not a profile.
        return false;
    }
    tail.iter().all(|expected| components.next() == Some(*expected))
}

/// Classifies the location of an executable. Pure: depends only on its
/// arguments. See the [module documentation](self) for the algorithm and limits.
pub fn path_class(path: &str, dirs: &KnownDirs) -> PathClass {
    let normal = match normalize(path) {
        Normalized::Drive(normal) => normal,
        Normalized::Unc => return PathClass::Other,
        Normalized::Unknown => return PathClass::Unknown,
    };
    let in_profile_temp =
        dirs.profiles_root.as_deref().is_some_and(|root| under_profile(&normal, root, &["appdata", "local", "temp"]));
    if in_profile_temp || dirs.temp.iter().any(|temp| has_dir_prefix(&normal, temp)) {
        return PathClass::Temp;
    }
    if dirs.windows.as_deref().is_some_and(|windows| has_dir_prefix(&normal, windows)) {
        return PathClass::System;
    }
    if dirs.program_files.iter().any(|directory| has_dir_prefix(&normal, directory)) {
        return PathClass::ProgramFiles;
    }
    if dirs.program_data.as_deref().is_some_and(|directory| has_dir_prefix(&normal, directory)) {
        return PathClass::ProgramData;
    }
    if dirs.profiles_root.as_deref().is_some_and(|root| under_profile(&normal, root, &[])) {
        return PathClass::UserProfile;
    }
    PathClass::Other
}

fn system_windows_directory() -> Option<String> {
    let mut buffer = [0u16; 512];
    // SAFETY: `buffer` is a writable buffer that outlives the call.
    let written = unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) } as usize;
    if written == 0 || written >= buffer.len() {
        return None;
    }
    Some(from_wide_until_nul(&buffer))
}

fn process_temp_directory() -> Option<String> {
    let mut buffer = [0u16; 512];
    // SAFETY: `buffer` is a writable buffer that outlives the call.
    let written = unsafe { GetTempPathW(Some(&mut buffer)) } as usize;
    if written == 0 || written >= buffer.len() {
        return None;
    }
    Some(from_wide_until_nul(&buffer))
}

/// Path of a known folder, without checking that it exists.
fn known_folder(id: &GUID) -> Option<String> {
    // SAFETY: `id` is a valid GUID reference; no token means "the current user".
    let pointer = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) }.ok()?;
    // SAFETY: on success the pointer is a NUL-terminated string allocated
    // with CoTaskMemAlloc, readable until it is freed below.
    let path = unsafe { wide_ptr_to_string(pointer.0.cast_const()) };
    // SAFETY: the block was allocated by the shell for the caller to free
    // with CoTaskMemFree, and is freed exactly once here.
    unsafe { CoTaskMemFree(Some(pointer.0.cast_const().cast())) };
    path.filter(|path| !path.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs() -> KnownDirs {
        KnownDirs::new(
            Some(r"C:\Windows"),
            &[r"C:\Program Files", r"C:\Program Files (x86)"],
            Some(r"C:\ProgramData"),
            Some(r"C:\Users"),
            &[r"C:\Windows\Temp", r"C:\Windows\SystemTemp", r"D:\Scratch\"],
        )
    }

    #[test]
    fn classification_table() {
        use PathClass::*;
        let cases: &[(&str, PathClass)] = &[
            // System
            (r"C:\Windows\System32\notepad.exe", System),
            (r"c:\windows\explorer.exe", System),
            (r"C:/Windows/System32/cmd.exe", System),
            (r"\\?\C:\Windows\System32\svchost.exe", System),
            (r"\??\C:\Windows\System32\svchost.exe", System),
            (r"  C:\Windows\System32\cmd.exe  ", System),
            (r"C:\Windows", System),
            // Program Files
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", ProgramFiles),
            (r"C:\Program Files (x86)\Vendor\app.exe", ProgramFiles),
            (r"C:\PROGRAM FILES\X\Y.EXE", ProgramFiles),
            // ProgramData
            (r"C:\ProgramData\Vendor\updater.exe", ProgramData),
            // Temp wins over System and over UserProfile
            (r"C:\Windows\Temp\x.exe", Temp),
            (r"C:\Windows\SystemTemp\x.exe", Temp),
            (r"C:\Users\anna\AppData\Local\Temp\x.exe", Temp),
            (r"C:\Users\anna\AppData\Local\Temp\7z\setup.exe", Temp),
            (r"C:\Users\Default\AppData\Local\Temp", Temp),
            (r"D:\Scratch\build\tool.exe", Temp),
            // UserProfile
            (r"C:\Users\anna\Downloads\x.exe", UserProfile),
            (r"C:\Users\anna\AppData\Local\Programs\app\app.exe", UserProfile),
            (r"C:\Users\anna\AppData\Local\Temporary\x.exe", UserProfile),
            (r"C:\Users\anna\AppData\LocalLow\Temp\x.exe", UserProfile),
            (r"C:\Users\Public\x.exe", UserProfile),
            (r"C:\Users\anna", UserProfile),
            (r"C:\Users\x.exe", UserProfile),
            // Other: look-alikes and unrelated locations
            (r"C:\Users", Other),
            (r"C:\Windows.old\System32\cmd.exe", Other),
            (r"C:\WindowsApps\x.exe", Other),
            (r"C:\Windows \System32\cmd.exe", Other),
            (r"C:\Windows.\System32\cmd.exe", Other),
            (r"C:\Program Files2\x.exe", Other),
            (r"C:\ProgramData2\x.exe", Other),
            (r"C:\Tools\x.exe", Other),
            (r"D:\Windows\System32\cmd.exe", Other),
            (r"C:\PROGRA~1\Vendor\app.exe", Other),
            (r"C:\", Other),
            (r"\\server\share\x.exe", Other),
            (r"\\?\UNC\server\share\x.exe", Other),
            // `..` cannot be used to borrow a trusted prefix
            (r"C:\Windows\..\Users\anna\evil.exe", UserProfile),
            (r"C:\Windows\System32\..\..\Tools\evil.exe", Other),
            (r"C:\Program Files\..\Windows\Temp\x.exe", Temp),
            (r"C:\Windows\.\System32\.\cmd.exe", System),
            (r"C:\..\..\Windows\System32\cmd.exe", System),
            (r"C:\Users\anna\..\..\Windows\notepad.exe", System),
            // Unknown: nothing to classify
            ("", Unknown),
            ("   ", Unknown),
            ("notepad.exe", Unknown),
            (r"Windows\System32\cmd.exe", Unknown),
            (r"C:cmd.exe", Unknown),
            (r"\Windows\System32\cmd.exe", Unknown),
            (r"\Device\HarddiskVolume4\Windows\System32\cmd.exe", Unknown),
            (r"\\.\pipe\x", Unknown),
            (r"\\", Unknown),
            ("C:\\Windows\\\0evil", Unknown),
        ];
        let dirs = dirs();
        for (path, expected) in cases {
            assert_eq!(path_class(path, &dirs), *expected, "{path:?}");
        }
    }

    #[test]
    fn a_file_directly_in_the_profiles_root_counts_as_a_profile_entry() {
        // `C:\Users\x.exe` has one component after the root, exactly like a
        // profile directory; textually the two cannot be told apart, and both
        // are user-writable territory.
        assert_eq!(path_class(r"C:\Users\x.exe", &dirs()), PathClass::UserProfile);
        assert!(PathClass::UserProfile.user_writable());
    }

    #[test]
    fn unknown_directories_are_not_assumed() {
        let empty = KnownDirs::default();
        assert_eq!(path_class(r"C:\Windows\System32\cmd.exe", &empty), PathClass::Other);
        assert_eq!(path_class(r"C:\Users\anna\AppData\Local\Temp\x.exe", &empty), PathClass::Other);
        assert_eq!(path_class("", &empty), PathClass::Unknown);
        // Only the Windows directory known: Program Files is not guessed.
        let partial = KnownDirs::new(Some(r"C:\Windows"), &[], None, None, &[]);
        assert_eq!(path_class(r"C:\Program Files\x.exe", &partial), PathClass::Other);
        assert_eq!(path_class(r"C:\Windows\x.exe", &partial), PathClass::System);
    }

    #[test]
    fn known_dirs_normalisation_and_caps() {
        let dirs = KnownDirs::new(
            Some(r"\\?\C:/WINDOWS/"),
            &[r"C:\Program Files", r"c:\program files\", "relative", r"\\server\share", ""],
            Some("ProgramData"),
            Some(r"C:\Users\."),
            &[],
        );
        assert_eq!(dirs.windows(), Some(r"c:\windows"));
        assert_eq!(dirs.program_files(), &[r"c:\program files".to_string()]);
        assert_eq!(dirs.program_data(), None);
        assert_eq!(dirs.profiles_root(), Some(r"c:\users"));
        assert!(dirs.temp().is_empty());

        let many: Vec<String> = (0..40).map(|index| format!(r"C:\T{index}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let capped = KnownDirs::new(None, &refs, None, None, &refs);
        assert_eq!(capped.program_files().len(), MAX_DIRS_PER_LIST);
        assert_eq!(capped.temp().len(), MAX_DIRS_PER_LIST);
    }

    #[test]
    fn a_drive_root_as_known_directory_matches_the_whole_drive() {
        let dirs = KnownDirs::new(None, &[], None, None, &[r"T:\"]);
        assert_eq!(path_class(r"T:\x.exe", &dirs), PathClass::Temp);
        assert_eq!(path_class(r"U:\x.exe", &dirs), PathClass::Other);
    }

    #[test]
    fn system_directories_are_found_and_classify_real_files() {
        let dirs = KnownDirs::from_system();
        let windows = dirs.windows().expect("Windows directory").to_string();
        assert!(!dirs.program_files().is_empty());
        assert!(dirs.program_data().is_some());
        assert!(dirs.profiles_root().is_some());
        assert!(dirs.temp().len() >= 2);
        assert_eq!(path_class(&format!(r"{windows}\System32\notepad.exe"), &dirs), PathClass::System);
        assert_eq!(path_class(&format!(r"{windows}\Temp\x.exe"), &dirs), PathClass::Temp);
        let program_files = dirs.program_files()[0].clone();
        assert_eq!(path_class(&format!(r"{program_files}\Vendor\app.exe"), &dirs), PathClass::ProgramFiles);
        // The test binary itself lives in the repository's target directory.
        let own = std::env::current_exe().unwrap();
        let class = path_class(&own.to_string_lossy(), &dirs);
        assert!(matches!(class, PathClass::Other | PathClass::UserProfile | PathClass::Temp), "{class:?}");
    }
}
