//! File identity: what program is at a path.
//!
//! * [`sha256_file`]: content hash with a size cap;
//! * [`nt_path_to_win32`] / [`DeviceMap`]: NT device paths → Win32 paths;
//! * [`path_class`] / [`KnownDirs`]: coarse location class;
//! * [`authenticode`] / [`authenticode_detailed`]: embedded and catalog signatures;
//! * [`signature_state`]: the outcome of that check as the model's four states;
//! * [`file_version`]: the numeric version resource;
//! * [`identify`]: all of the above combined into an [`r13_model::AppIdentity`].
//!
//! Separate from identity, [`guarded`] reads and writes small state files
//! of an elevated process without following links ([`read_regular`],
//! [`create_once`], [`replace_file`]).
//!
//! Each submodule ([`class`], [`hash`], [`ntpath`], [`trust`], [`version`],
//! [`guarded`]) documents its algorithm and limits; the functions and types are also
//! re-exported here. Common to the identity modules:
//! a fact that cannot be established stays absent (`None`); nothing is
//! replaced by a default or a guess, and an error is never reported as
//! "unsigned", "small" or "safe".

use std::path::Path;
use std::sync::OnceLock;

use r13_model::AppIdentity;

pub mod class;
mod fingerprint;
pub mod guarded;
pub mod hash;
mod installed;
pub mod ntpath;
pub mod trust;
pub mod version;

pub use class::{KnownDirs, MAX_DIRS_PER_LIST, path_class};
pub use fingerprint::{FileFingerprint, FileIdentityGuard};
pub use guarded::{Created, create_once, read_regular, replace_file};
pub use hash::{DEFAULT_MAX_HASH_BYTES, sha256_file};
pub use ntpath::{DeviceMap, MAX_DEVICE_PAIRS, REFRESH_INTERVAL, nt_path_to_win32};
pub use trust::{
    SignatureInfo, SignatureSource, authenticode, authenticode_detailed, authenticode_sha256, signature_state,
};
pub use version::file_version;

/// The known directories of the running system, read once per process.
pub fn known_dirs() -> &'static KnownDirs {
    static DIRS: OnceLock<KnownDirs> = OnceLock::new();
    DIRS.get_or_init(KnownDirs::from_system)
}

/// Describes the program at the Win32 path `path` with the system's known
/// directories and the default hash cap. See [`identify_with`].
pub fn identify(path: &str) -> AppIdentity {
    identify_with(path, known_dirs(), DEFAULT_MAX_HASH_BYTES)
}

/// Describes the program at the Win32 path `path`.
///
/// # Algorithm
///
/// * `key`: [`r13_model::AppKey::from_path`]; `path`: as given;
/// * `path_class`: [`path_class`] over `dirs` (textual, needs no file access);
/// * the file is opened **once**, without write sharing when possible, and
///   through that one handle:
///   * `sha256`: streaming hash, skipped (`None`) above `max_hash_bytes`;
///   * `signature` and `signer`: [`authenticode_detailed`]'s algorithm
///     (embedded, then catalog), reduced by [`signature_state`];
///   * `file_version`: [`file_version`]'s algorithm (the version resource,
///     parsed from the file's bytes).
///
/// # The signature state
///
/// `signature` always says which of four things happened, and `signer` is
/// present exactly for the last two:
///
/// * `Unknown`: the check could not be made or failed with an error. The
///   file does not exist or cannot be opened (also: it is a directory, or
///   another process holds it without sharing), or the system could not
///   answer (catalog service unreachable, I/O error, a verdict of "trusted"
///   without a readable signer). **Not** the same as unsigned: nothing is
///   known, and risk scoring must treat it so.
/// * `Unsigned`: the check completed and found neither an embedded
///   signature nor a catalog that lists the file. Text files, empty files
///   and freshly built executables end here.
/// * `Untrusted`: a signature is present but was not accepted: the chain
///   does not end in a trusted root, the certificate is not valid for code
///   signing, or the file's hash does not match what was signed (the file
///   was changed after signing). `signer.subject` is the name in the
///   signer's certificate and may be empty when it cannot be read; it is
///   whatever the signer wrote and proves nothing.
/// * `Trusted`: `WinVerifyTrust` accepted the signature; `signer.subject`
///   is never empty.
///
/// What was run for each state (default tests, real files): `Trusted` for
/// `notepad.exe` (catalog) and for an embedded-signed Windows component;
/// `Untrusted` for a copy of that component with one byte changed;
/// `Unsigned` for the test binary itself, a text file and an empty file;
/// `Unknown` for a missing path, a directory and a file another handle
/// holds without sharing. A signature with an untrusted *chain* (as opposed
/// to a broken hash) was not produced with a real file, since that needs a
/// self-made certificate; it is covered by the classification tables of
/// the [`trust`] module only.
///
/// Because hash, signature and version are taken through the same handle,
/// and that handle normally excludes writers, they describe the same bytes.
/// "Normally": if another process already had the file open for writing, it
/// is inspected anyway and the three facts may then describe different
/// moments of a changing file.
///
/// `max_hash_bytes` limits the SHA-256 only. The signature check has no size
/// cap of its own: verifying an embedded signature means hashing the whole
/// file, and a file without a trusted embedded signature is hashed up to
/// twice more for the catalog lookup (SHA-256, then SHA-1). A
/// multi-gigabyte file therefore costs several full reads.
///
/// # What stays `None`
///
/// Every piece that cannot be established: the file cannot be opened (then
/// `sha256`, `signer` and `file_version` are `None` and `signature` is
/// `Unknown`), it is too large to hash, it has no version resource. A
/// missing `signer` alone says nothing: read `signature` to tell "unsigned"
/// from "could not be checked". `package_family` and `service` are always
/// `None`: neither can be derived from a path, they are properties of a
/// process.
///
/// The function does not fail; for a path that does not exist it returns
/// what [`AppIdentity::from_path_only`] would.
pub fn identify_with(path: &str, dirs: &KnownDirs, max_hash_bytes: u64) -> AppIdentity {
    let mut identity = AppIdentity::from_path_only(path, path_class(path, dirs));
    if !matches!(identity.path_class, r13_model::PathClass::System | r13_model::PathClass::ProgramFiles)
        && installed::registered(path)
    {
        identity.category = Some(r13_model::AppCategory::Installed);
    }
    let file_path = Path::new(path);
    if let Ok((mut file, _write_locked)) = hash::open_for_inspection(file_path) {
        if let Ok(Some(hashes)) = hash::hashes_opened(&mut file, max_hash_bytes) {
            identity.sha256 = Some(hashes.sha256);
            identity.md5 = hashes.md5;
        }
        let (signature, signer) = signature_state(&trust::authenticode_opened(file_path, &file));
        identity.signature = signature;
        identity.signer = signer;
        identity.file_version = version::file_version_opened(&mut file);
    }
    identity
}

#[cfg(test)]
pub(crate) mod testing {
    //! Temporary files for tests, kept inside the build's own target directory.

    use std::path::{Path, PathBuf};

    /// `<repository>/target/a-r13-winsec/tmp`, created on demand.
    pub(crate) fn temp_dir() -> PathBuf {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest.parent().and_then(Path::parent).expect("crate lives in <root>/crates/<name>");
        let directory = root.join("target").join("a-r13-winsec").join("tmp");
        std::fs::create_dir_all(&directory).expect("create the test temp directory");
        directory
    }

    /// A file that is deleted when the value is dropped.
    pub(crate) struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        /// Creates `<temp_dir>/<16 random hex digits>-<label>` with `content`.
        pub(crate) fn with_content(label: &str, content: &[u8]) -> Self {
            let name = format!("{}-{label}", crate::random::nonce_hex(8).expect("system RNG"));
            let path = temp_dir().join(name);
            std::fs::write(&path, content).expect("write the temp file");
            Self { path }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Windows components that are expected to carry an *embedded* signature
    /// (boot-critical binaries do; most other components are signed through
    /// a catalog only), relative to the Windows directory. Only Windows'
    /// own files: the tests must not depend on, or reveal, other software.
    pub(crate) const EMBEDDED_CANDIDATES: [&str; 7] = [
        r"System32\ntoskrnl.exe",
        r"System32\winload.exe",
        r"System32\ci.dll",
        r"System32\hal.dll",
        r"System32\drivers\ntfs.sys",
        r"System32\drivers\tcpip.sys",
        r"explorer.exe",
    ];

    /// The first candidate whose signature is embedded and trusted. The
    /// tests that need one fail loudly if the machine has none; they never
    /// pass by skipping.
    pub(crate) fn embedded_signed_component() -> String {
        let windows = std::env::var("SystemRoot").unwrap();
        EMBEDDED_CANDIDATES
            .iter()
            .map(|relative| format!(r"{windows}\{relative}"))
            .find(|path| {
                matches!(
                    super::authenticode_detailed(path),
                    Ok(Some(info)) if info.source == super::SignatureSource::Embedded && info.signer.trusted
                )
            })
            .unwrap_or_else(|| panic!("no component with a trusted embedded signature among {EMBEDDED_CANDIDATES:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{TempFile, embedded_signed_component};
    use super::*;
    use r13_model::{AppKey, PathClass, SignatureState, Signer};

    #[test]
    fn signature_is_trusted_for_catalog_and_embedded_signed_components() {
        let windows = std::env::var("SystemRoot").unwrap();
        for path in [format!(r"{windows}\System32\notepad.exe"), embedded_signed_component()] {
            let identity = identify(&path);
            assert_eq!(identity.signature, SignatureState::Trusted, "{path}");
            let signer = identity.signer.expect("a trusted signature names its signer");
            assert!(signer.trusted, "{path}");
            assert!(!signer.subject.is_empty(), "{path}");
            assert!(signer.subject.contains("Microsoft"), "{path}: {signer:?}");
        }
    }

    #[test]
    fn signature_is_untrusted_for_a_signed_file_changed_after_signing() {
        let original = embedded_signed_component();
        let mut bytes = std::fs::read(&original).unwrap();
        // One byte in the middle of the image: far from the headers and from
        // the certificate table at the end, so the signature stays readable
        // and only the hash stops matching.
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;
        let tampered = TempFile::with_content("identify-tampered.exe", &bytes);
        let path = tampered.path().to_string_lossy().into_owned();

        let identity = identify(&path);
        assert_eq!(identity.signature, SignatureState::Untrusted, "{identity:?}");
        let signer = identity.signer.clone().expect("an untrusted signature still has a signer entry");
        assert!(!signer.trusted);
        // Consistent with the detailed check, whose status is a failure code.
        let detailed = authenticode_detailed(tampered.path()).unwrap().expect("a signature is present");
        assert_eq!(detailed.signer, signer);
        assert_eq!(detailed.source, SignatureSource::Embedded);
        assert_ne!(detailed.status, 0);
        // The content hash is that of the changed file, not of the original.
        assert_ne!(identity.sha256, identify(&original).sha256);
        assert!(identity.sha256.is_some());
    }

    #[test]
    fn signature_is_unsigned_when_the_check_finds_nothing() {
        // The freshly built test binary: a real executable without a signature.
        let own = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let text = TempFile::with_content("identify-text.txt", b"just some text, not an executable\r\n");
        let empty = TempFile::with_content("identify-empty.bin", b"");
        for path in [own, text.path().to_string_lossy().into_owned(), empty.path().to_string_lossy().into_owned()] {
            let identity = identify(&path);
            assert_eq!(identity.signature, SignatureState::Unsigned, "{path}");
            assert_eq!(identity.signer, None, "{path}");
            assert!(identity.sha256.is_some(), "the file was read: {path}");
        }
    }

    #[test]
    fn signature_is_unknown_when_the_file_cannot_be_checked() {
        use std::os::windows::fs::OpenOptionsExt;

        let unknown = |path: &str| {
            let identity = identify(path);
            assert_eq!(identity.signature, SignatureState::Unknown, "{path}");
            assert_eq!(identity.signer, None, "{path}");
            assert_eq!(identity.sha256, None, "{path}");
            assert_eq!(identity.file_version, None, "{path}");
        };
        // A path that does not exist.
        let gone = TempFile::with_content("identify-gone.bin", b"x");
        let gone_path = gone.path().to_string_lossy().into_owned();
        drop(gone);
        unknown(&gone_path);
        // A directory: it exists but is not a file that can be read.
        unknown(&testing::temp_dir().to_string_lossy());
        // A file another handle holds without sharing: it exists, it is unsigned, and
        // while it cannot be opened the answer is "unknown", not "unsigned".
        let held = TempFile::with_content("identify-held.bin", b"held by another handle");
        let held_path = held.path().to_string_lossy().into_owned();
        let exclusive = std::fs::OpenOptions::new().read(true).write(true).share_mode(0).open(held.path()).unwrap();
        unknown(&held_path);
        drop(exclusive);
        assert_eq!(identify(&held_path).signature, SignatureState::Unsigned);
    }

    #[test]
    fn signer_is_present_exactly_for_untrusted_and_trusted() {
        let consistent = |identity: &AppIdentity| match (identity.signature, &identity.signer) {
            (SignatureState::Unknown | SignatureState::Unsigned, None) => true,
            (SignatureState::Untrusted, Some(Signer { trusted: false, .. })) => true,
            (SignatureState::Trusted, Some(Signer { trusted: true, subject })) => !subject.is_empty(),
            _ => false,
        };
        let windows = std::env::var("SystemRoot").unwrap();
        let text = TempFile::with_content("identify-consistent.txt", b"text");
        for path in [
            format!(r"{windows}\System32\notepad.exe"),
            std::env::current_exe().unwrap().to_string_lossy().into_owned(),
            text.path().to_string_lossy().into_owned(),
            r"C:\Windows\System32\radar13-no-such-file.exe".to_string(),
            String::new(),
        ] {
            let identity = identify(&path);
            assert!(consistent(&identity), "{identity:?}");
        }
    }

    #[test]
    fn identify_a_windows_component() {
        let windows = std::env::var("SystemRoot").unwrap();
        let path = format!(r"{windows}\System32\notepad.exe");
        let identity = identify(&path);
        assert_eq!(identity.key, AppKey::from_path(&path));
        assert_eq!(identity.path, path);
        assert_eq!(identity.path_class, PathClass::System);
        assert_eq!(identity.file_name(), "notepad.exe");
        let sha256 = identity.sha256.expect("readable system file");
        assert_eq!(sha256.len(), 64);
        assert_eq!(Some(sha256), sha256_file(&path, DEFAULT_MAX_HASH_BYTES).unwrap());
        assert_eq!(identity.signature, SignatureState::Trusted);
        let signer = identity.signer.expect("signed system file");
        assert!(signer.trusted && signer.subject.contains("Microsoft"), "{signer:?}");
        assert!(identity.file_version.is_some());
        assert_eq!(identity.package_family, None);
        assert_eq!(identity.service, None);
    }

    #[test]
    fn identify_an_unsigned_file() {
        let temp = TempFile::with_content("identify.bin", b"abc");
        let path = temp.path().to_string_lossy().into_owned();
        let identity = identify(&path);
        assert_eq!(
            identity.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(identity.signature, SignatureState::Unsigned);
        assert_eq!(identity.signer, None);
        assert_eq!(identity.file_version, None);
        assert!(identity.path_class.user_writable(), "{:?}", identity.path_class);
    }

    #[test]
    fn identify_respects_the_hash_cap() {
        let temp = TempFile::with_content("identify-cap.bin", b"abcd");
        let path = temp.path().to_string_lossy().into_owned();
        let identity = identify_with(&path, &KnownDirs::default(), 3);
        assert_eq!(identity.sha256, None);
        assert_eq!(identity.path_class, PathClass::Other);
        assert!(identify_with(&path, &KnownDirs::default(), 4).sha256.is_some());
    }

    #[test]
    fn identify_a_missing_file_invents_nothing() {
        let path = r"C:\Windows\System32\radar13-no-such-file.exe";
        let identity = identify(path);
        assert_eq!(identity, AppIdentity::from_path_only(path, PathClass::System));
        let nonsense = identify("");
        assert_eq!(nonsense.path_class, PathClass::Unknown);
        assert_eq!(nonsense.sha256, None);
        assert_eq!(nonsense.signature, SignatureState::Unknown);
        assert_eq!(nonsense.signer, None);
    }
}
