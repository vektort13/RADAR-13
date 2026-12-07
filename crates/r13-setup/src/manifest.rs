//! `payload.sha256`: the list of files a package installs, with their
//! SHA-256.
//!
//! # Format
//!
//! UTF-8 text, lines separated by `\n` (a `\r` before it is ignored):
//!
//! ```text
//! # RADAR-13 payload manifest 1
//! # version 0.1.0
//! 3f0c...64 hex digits...9a1b  payload/radar13-service.exe
//! ```
//!
//! 1. The first line is exactly [`HEADER`].
//! 2. Exactly one `# version X` line, before the first file line. `X` must
//!    equal the installer's own version (checked by the caller): an
//!    installer installs only the payload it was built with.
//! 3. Other lines starting with `#` are comments; empty lines are ignored.
//! 4. A file line is 64 lower-case hexadecimal digits, two spaces (or a
//!    space and `*`, the binary marker of `sha256sum`), and the path of the
//!    file relative to the package folder, which starts with `payload/`.
//!    So `sha256sum -c payload.sha256`, run in the package folder, checks
//!    the same thing with standard tools (it skips `#` lines).
//! 5. A path is refused unless every segment is non-empty, is not `.` or
//!    `..`, does not end with a dot or a space (Windows would silently
//!    drop them), is not a reserved device name (`CON`, `NUL`, `COM1`...)
//!    and has none of `\ : * ? " < > |` or control characters; the whole
//!    path has at most [`MAX_PATH_CHARS`] characters. The colon rule also
//!    excludes alternate data streams and drive letters.
//! 6. Two paths that differ only in letter case are a duplicate (Windows
//!    file names are not case-sensitive).
//!
//! # Limits (each a refusal, never a truncation)
//!
//! * [`MAX_MANIFEST_BYTES`] = 1 MiB of text;
//! * [`MAX_MANIFEST_FILES`] = 8 192 file lines (a package has a few
//!   hundred).
//!
//! # What a matching manifest proves, and what it does not
//!
//! It proves that the files are those the manifest names, byte for byte,
//! and that nothing else is in `payload/`. It does **not** prove who made
//! the package: whoever can write the package folder can write
//! `payload.sha256` too. There is no signature in this version.

use std::fmt;

/// First line of every manifest.
pub const HEADER: &str = "# RADAR-13 payload manifest 1";
/// Prefix of the version line.
pub const VERSION_PREFIX: &str = "# version ";
/// Prefix of every listed path.
pub const PATH_PREFIX: &str = "payload/";
/// Largest manifest accepted, in bytes.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Most file lines accepted.
pub const MAX_MANIFEST_FILES: usize = 8_192;
/// Longest path accepted, in characters (Program Files plus this stays
/// under the classic 260-character limit with room to spare).
pub const MAX_PATH_CHARS: usize = 180;

/// Device names Windows reserves in every folder.
const RESERVED: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2",
    "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// One listed file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    /// Path below `payload/`, segments separated by `/`.
    pub path: String,
    /// SHA-256 of the content.
    pub sha256: [u8; 32],
}

/// A parsed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The version line's value.
    pub version: String,
    /// The files, in the order of the manifest.
    pub files: Vec<ManifestFile>,
}

/// A manifest that was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestError {
    /// 1-based line number (0 for the whole file).
    pub line: usize,
    /// What is wrong.
    pub problem: String,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "payload.sha256: {}", self.problem)
        } else {
            write!(f, "payload.sha256 line {}: {}", self.line, self.problem)
        }
    }
}

impl std::error::Error for ManifestError {}

fn error(line: usize, problem: impl Into<String>) -> ManifestError {
    ManifestError { line, problem: problem.into() }
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_hash(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Checks one relative path against rule 5; `Err` names the problem.
pub fn check_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("empty path".to_string());
    }
    if path.chars().count() > MAX_PATH_CHARS {
        return Err(format!("path longer than {MAX_PATH_CHARS} characters"));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("segment {segment:?} is not allowed"));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(format!("segment {segment:?} ends with a dot or a space"));
        }
        if let Some(bad) = segment.chars().find(|c| c.is_control() || r#"\:*?"<>|"#.contains(*c)) {
            return Err(format!("segment {segment:?} contains {bad:?}"));
        }
        let stem = segment.split('.').next().unwrap_or_default().to_ascii_lowercase();
        if RESERVED.contains(&stem.trim_end()) {
            return Err(format!("segment {segment:?} is a reserved device name"));
        }
    }
    Ok(())
}

/// Parses a manifest (see the module documentation).
pub fn parse(bytes: &[u8]) -> Result<Manifest, ManifestError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
        return Err(error(0, format!("larger than {MAX_MANIFEST_BYTES} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| error(0, "not UTF-8 text"))?;
    let mut version: Option<String> = None;
    let mut files: Vec<ManifestFile> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (index, raw) in text.split('\n').enumerate() {
        let number = index + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if index == 0 {
            if line != HEADER {
                return Err(error(number, format!("the first line must be {HEADER:?}")));
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(value) = line.strip_prefix(VERSION_PREFIX) {
            if version.is_some() {
                return Err(error(number, "a second version line"));
            }
            if !files.is_empty() {
                return Err(error(number, "the version line must come before the files"));
            }
            if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(error(number, "the version is empty or contains spaces"));
            }
            version = Some(value.to_string());
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if version.is_none() {
            return Err(error(number, "a file line before the version line"));
        }
        if files.len() >= MAX_MANIFEST_FILES {
            return Err(error(number, format!("more than {MAX_MANIFEST_FILES} files")));
        }
        let (hash, rest) = line.split_at_checked(64).ok_or_else(|| error(number, "too short for a file line"))?;
        let sha256 = parse_hash(hash).ok_or_else(|| error(number, "not 64 lower-case hexadecimal digits"))?;
        let path = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or_else(|| error(number, "the hash must be followed by two spaces or a space and '*'"))?;
        let below = path
            .strip_prefix(PATH_PREFIX)
            .ok_or_else(|| error(number, format!("the path must start with {PATH_PREFIX:?}")))?;
        check_path(below).map_err(|problem| error(number, problem))?;
        if !seen.insert(below.to_lowercase()) {
            return Err(error(number, format!("{below:?} is listed twice (letter case does not count)")));
        }
        files.push(ManifestFile { path: below.to_string(), sha256 });
    }
    let version = version.ok_or_else(|| error(0, "no version line"))?;
    Ok(Manifest { version, files })
}

/// Writes a manifest in the canonical form: header, version, files sorted
/// by path.
pub fn render(manifest: &Manifest) -> String {
    let mut files: Vec<&ManifestFile> = manifest.files.iter().collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut out = format!("{HEADER}\n{VERSION_PREFIX}{}\n", manifest.version);
    for file in files {
        out.push_str(&format!("{}  {PATH_PREFIX}{}\n", hex(&file.sha256), file.path));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn text(lines: &[&str]) -> Vec<u8> {
        lines.join("\n").into_bytes()
    }

    #[test]
    fn a_canonical_manifest_round_trips() {
        let manifest = Manifest {
            version: "0.1.0".into(),
            files: vec![
                ManifestFile { path: "ui/index.html".into(), sha256: [7; 32] },
                ManifestFile { path: "LICENSE".into(), sha256: [1; 32] },
            ],
        };
        let rendered = render(&manifest);
        assert!(rendered.starts_with("# RADAR-13 payload manifest 1\n# version 0.1.0\n"));
        let parsed = parse(rendered.as_bytes()).unwrap();
        assert_eq!(parsed.version, "0.1.0");
        assert_eq!(parsed.files.first().map(|f| f.path.as_str()), Some("LICENSE"), "sorted by path");
        assert_eq!(parsed.files.len(), 2);
    }

    #[test]
    fn sha256sum_forms_comments_and_crlf_are_accepted() {
        let lines = [
            HEADER,
            "# version 1.2.3",
            "# a comment",
            "",
            &format!("{HASH}  payload/radar13.exe\r"),
            &format!("{HASH} *payload/ui/fonts/a b.woff2"),
        ];
        let parsed = parse(&text(&lines)).unwrap();
        assert_eq!(parsed.files.len(), 2);
        assert_eq!(parsed.files[1].path, "ui/fonts/a b.woff2");
        assert_eq!(parsed.files[0].sha256[1], 0x11);
    }

    #[test]
    fn structural_problems_are_refused_with_the_line() {
        let file = format!("{HASH}  payload/LICENSE");
        let cases: Vec<(Vec<&str>, usize)> = vec![
            (vec!["# other header", "# version 1", &file], 1),
            (vec![HEADER, &file], 2),
            (vec![HEADER, "# version 1", "# version 2"], 3),
            (vec![HEADER, "# version 1", &file, "# version 1"], 4),
            (vec![HEADER, "# version ", &file], 2),
            (vec![HEADER, "# version 1", "short"], 3),
            (vec![HEADER], 0),
        ];
        for (lines, line) in cases {
            let refused = parse(&text(&lines)).unwrap_err();
            assert_eq!(refused.line, line, "{lines:?}: {refused}");
        }
    }

    #[test]
    fn hashes_and_separators_are_strict() {
        let upper = HASH.to_uppercase();
        for bad in [
            format!("{upper}  payload/LICENSE"),
            format!("{}  payload/LICENSE", &HASH[..63]),
            format!("{HASH} payload/LICENSE"),
            format!("{HASH}\tpayload/LICENSE"),
            format!("{HASH}  LICENSE"),
            format!("{HASH}  payload\\LICENSE"),
        ] {
            assert!(parse(&text(&[HEADER, "# version 1", &bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn dangerous_paths_are_refused() {
        for bad in [
            "../x", "a/../x", "./x", "a//b", "a/", "a\\b", "C:/x", "x:stream", "file.", "file ", "CON", "nul.txt",
            "Com1.log", "a/lpt9", "a?b", "a\u{7}b",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        for good in ["LICENSE", "ui/js/app.js", "docs/site/a-b_c.d.html", "console.txt", "com10", "nul_x"] {
            assert!(check_path(good).is_ok(), "{good:?}");
        }
        assert!(check_path(&"a".repeat(MAX_PATH_CHARS)).is_ok());
        assert!(check_path(&"a".repeat(MAX_PATH_CHARS + 1)).is_err());
    }

    #[test]
    fn duplicates_differing_in_case_are_refused() {
        let a = format!("{HASH}  payload/ui/App.js");
        let b = format!("{HASH}  payload/ui/app.js");
        let refused = parse(&text(&[HEADER, "# version 1", &a, &b])).unwrap_err();
        assert_eq!(refused.line, 4);
    }

    #[test]
    fn the_caps_are_refusals() {
        let mut lines = vec![HEADER.to_string(), "# version 1".to_string()];
        for index in 0..MAX_MANIFEST_FILES {
            lines.push(format!("{HASH}  payload/f{index}"));
        }
        let at_cap = lines.join("\n");
        assert_eq!(parse(at_cap.as_bytes()).unwrap().files.len(), MAX_MANIFEST_FILES);
        lines.push(format!("{HASH}  payload/one-more"));
        let over = lines.join("\n");
        let refused = parse(over.as_bytes()).unwrap_err();
        assert!(refused.problem.contains("more than"), "{refused}");
        let huge = vec![b'#'; usize::try_from(MAX_MANIFEST_BYTES).unwrap() + 1];
        assert_eq!(parse(&huge).unwrap_err().line, 0);
        assert!(parse(&[0xff, 0xfe]).is_err(), "not UTF-8");
    }
}
