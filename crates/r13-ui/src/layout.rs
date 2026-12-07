//! Where the interface files and the documentation are: chosen by the host
//! from its own location, never from anything the page says.
//!
//! # Detection ([`detect`])
//!
//! 1. **Release layout**: `<exe folder>\ui\index.html` exists. The root is
//!    the exe folder. Only the file's presence is checked, not who can
//!    write the folder: it is protected when the program is installed where
//!    only administrators can write (Program Files), not when a copy is
//!    unpacked into the user's own folders.
//! 2. **Development layout**: otherwise the folders above the exe are
//!    searched, at most [`MAX_ANCESTORS`] (6) levels (the exe of a build
//!    sits in `target\<dir>\<profile>\`, three levels below the repository),
//!    for one that holds both `ui\index.html` and `crates\r13-ui\Cargo.toml`.
//!    That folder is the root.
//! 3. `--ui-dir DIR` (accepted only with `--dev`, [`crate::args`]) replaces
//!    only the interface folder; it must hold an `index.html`. The
//!    documentation stays at the root.
//! 4. Neither found → startup fails with a message (exit code 3).
//!
//! Paths are made absolute with `std::fs::canonicalize` and the `\\?\`
//! prefix it adds is removed again for drive paths ([`plain`]): WebView2
//! maps a virtual host to an ordinary path.
//!
//! # Documentation ([`Layout::docs_target`])
//!
//! The documentation is `<root>\docs\site\index.html`. A page id from the
//! page (already checked by [`crate::bridge::is_docs_page_id`]: lower-case
//! letters, digits, `/`, `_`, `-`, no empty segment, so no `..` and no
//! drive) selects `<root>\docs\site\<id>.html` when that file exists and,
//! after canonicalisation, is still inside `docs\site`; otherwise the index
//! is opened. The page never supplies a path or a URL.
//!
//! # Limits
//!
//! * In the development layout, whoever can write the repository controls
//!   the page the host shows. That is the developer.
//! * The release layout's write protection is assumed, never checked (no
//!   reading of the folder's access control list).
//! * The default browser opens the documentation; the host does not check
//!   which program that is.

use std::path::{Path, PathBuf};

/// Levels above the exe folder searched for the repository.
pub const MAX_ANCESTORS: usize = 6;

/// Which layout was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    Release,
    Development,
}

/// The folders the host uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub kind: LayoutKind,
    /// The program folder (release) or the repository (development).
    pub root: PathBuf,
    /// The folder mapped to `https://radar13.ui/`.
    pub ui_dir: PathBuf,
}

/// `\\?\C:\x` → `C:\x`; any other path unchanged.
pub fn plain(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.as_bytes().get(1) == Some(&b':')
                && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) =>
        {
            PathBuf::from(rest)
        }
        _ => path.to_path_buf(),
    }
}

fn absolute(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok().map(|path| plain(&path))
}

fn is_dev_root(dir: &Path) -> bool {
    dir.join("ui").join("index.html").is_file() && dir.join("crates").join("r13-ui").join("Cargo.toml").is_file()
}

/// Finds the layout for an exe at `exe`; see the [module documentation](self).
pub fn detect(exe: &Path, ui_override: Option<&Path>) -> Result<Layout, String> {
    let exe_dir = exe.parent().ok_or("the program path has no folder")?;
    let (kind, root) = if exe_dir.join("ui").join("index.html").is_file() {
        (LayoutKind::Release, exe_dir.to_path_buf())
    } else {
        let found = exe_dir.ancestors().skip(1).take(MAX_ANCESTORS).find(|dir| is_dev_root(dir));
        match found {
            Some(dir) => (LayoutKind::Development, dir.to_path_buf()),
            None => return Err("no ui folder next to the program and no repository above it".to_string()),
        }
    };
    let root = absolute(&root).ok_or("the program folder cannot be resolved")?;
    let ui_dir = match ui_override {
        Some(dir) => {
            if !dir.join("index.html").is_file() {
                return Err(format!("--ui-dir {} holds no index.html", dir.display()));
            }
            absolute(dir).ok_or("--ui-dir cannot be resolved")?
        }
        None => root.join("ui"),
    };
    Ok(Layout { kind, root, ui_dir })
}

impl Layout {
    /// `<root>\docs\site`.
    pub fn docs_root(&self) -> PathBuf {
        self.root.join("docs").join("site")
    }

    /// The file to open for `page` (see the [module documentation](self));
    /// `None` when even the index is missing.
    pub fn docs_target(&self, page: Option<&str>) -> Option<PathBuf> {
        let docs = self.docs_root();
        let index = docs.join("index.html");
        if let Some(page) = page.filter(|id| crate::bridge::is_docs_page_id(id)) {
            let mut candidate = docs.clone();
            for segment in page.split('/') {
                candidate.push(segment);
            }
            candidate.set_extension("html");
            if let (Some(found), Some(base)) = (absolute(&candidate), absolute(&docs))
                && found.is_file()
                && found.starts_with(&base)
            {
                return Some(found);
            }
        }
        index.is_file().then_some(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
    }

    #[test]
    fn plain_strips_only_the_drive_form() {
        assert_eq!(plain(Path::new(r"\\?\C:\x\y")), PathBuf::from(r"C:\x\y"));
        assert_eq!(plain(Path::new(r"\\?\UNC\server\share")), PathBuf::from(r"\\?\UNC\server\share"));
        assert_eq!(plain(Path::new(r"C:\x")), PathBuf::from(r"C:\x"));
    }

    #[test]
    fn release_layout_wins_over_a_repository() {
        let dir = crate::testing::temp_dir("layout-release");
        touch(&dir.join("ui").join("index.html"));
        touch(&dir.join("crates").join("r13-ui").join("Cargo.toml"));
        let layout = detect(&dir.join("radar13.exe"), None).unwrap();
        assert_eq!(layout.kind, LayoutKind::Release);
        assert_eq!(layout.ui_dir, plain(&std::fs::canonicalize(&dir).unwrap()).join("ui"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn development_layout_is_found_above_the_build_folder() {
        let dir = crate::testing::temp_dir("layout-dev");
        touch(&dir.join("ui").join("index.html"));
        touch(&dir.join("crates").join("r13-ui").join("Cargo.toml"));
        let exe = dir.join("target").join("a-r13-ui").join("debug").join("radar13.exe");
        touch(&exe);
        let layout = detect(&exe, None).unwrap();
        assert_eq!(layout.kind, LayoutKind::Development);
        assert_eq!(layout.root, plain(&std::fs::canonicalize(&dir).unwrap()));

        // Too deep: not found.
        let deep = dir.join("a").join("b").join("c").join("d").join("e").join("f").join("g").join("radar13.exe");
        assert!(detect(&deep, None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ui_dir_override_needs_an_index() {
        let dir = crate::testing::temp_dir("layout-override");
        touch(&dir.join("ui").join("index.html"));
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        assert!(detect(&dir.join("radar13.exe"), Some(&other)).is_err());
        touch(&other.join("index.html"));
        let layout = detect(&dir.join("radar13.exe"), Some(&other)).unwrap();
        assert_eq!(layout.ui_dir, plain(&std::fs::canonicalize(&other).unwrap()));
        assert_eq!(layout.root, plain(&std::fs::canonicalize(&dir).unwrap()), "docs stay at the root");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn docs_pages_resolve_inside_the_docs_folder_only() {
        let dir = crate::testing::temp_dir("layout-docs");
        touch(&dir.join("ui").join("index.html"));
        let layout = detect(&dir.join("radar13.exe"), None).unwrap();
        assert_eq!(layout.docs_target(None), None, "no documentation at all");

        let docs = layout.docs_root();
        touch(&docs.join("index.html"));
        touch(&docs.join("algorithms").join("prompts.html"));
        touch(&dir.join("secret.html"));
        let index = docs.join("index.html");
        assert_eq!(layout.docs_target(None), Some(index.clone()));
        assert_eq!(layout.docs_target(Some("algorithms/prompts")), Some(docs.join("algorithms").join("prompts.html")));
        for hostile in [
            "missing",
            "../secret",
            "..",
            "algorithms/../../secret",
            "C:/Windows/win",
            "",
            "a//b",
            "/x",
            "Algorithms/prompts",
        ] {
            assert_eq!(layout.docs_target(Some(hostile)), Some(index.clone()), "{hostile}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
