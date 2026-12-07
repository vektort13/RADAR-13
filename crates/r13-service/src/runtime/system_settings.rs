//! The runtime's side of `ctl scan-events`: the file that keeps the original
//! value of the one system-wide setting RADAR-13 may change, and the effects
//! `ReadSetting` and `ApplySetting`. What is decided, and why, is in the
//! core's `settings` module.
//!
//! # The saved original ([`SYSTEM_SETTINGS_FILE`])
//!
//! `<data-dir>\system-settings.json`, one JSON object:
//!
//! ```json
//! {"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000000","saved_utc_ms":1796515200000}
//! ```
//!
//! * `original` is the engine's net-event keywords as found before
//!   RADAR-13 set bit `0x20` the first time, as `0x` and eight hex digits.
//! * **Written once** ([`save_original_once`]) with
//!   `r13_winsec::file::create_once`: the content goes to a new temporary
//!   file with a random name (`CREATE_NEW`, never through a link), is flushed
//!   to disk, and the open file is renamed to the final name without
//!   replacing anything. When anything exists at that name (a file, a link,
//!   a directory) nothing is written and the existing entry is kept: an
//!   existing saved original is never overwritten, also not by two writers
//!   racing, and a link planted at the name is never followed. The
//!   temporary file is deleted when a step fails. A crash leaves either no
//!   file or the complete file under the final name.
//! * **Read** ([`read_saved`]) with `r13_winsec::file::read_regular`: a link
//!   at the name, a directory or anything that is not a disk file is refused
//!   without being opened (no pipe can be reached through the name); at most
//!   [`MAX_SETTINGS_FILE_BYTES`] = 4 096 bytes. Unknown fields, another
//!   `schema`, another `setting`, a value that is not `0x` and eight hex
//!   digits, or an original **with** bit `0x20` make the file *invalid*:
//!   RADAR-13 saves the original only while the bit is clear, so such a file
//!   was not written by it. An invalid or unreadable file is reported and
//!   makes `enable` and `disable` refuse; the service never repairs,
//!   overwrites or deletes it then. A missing file is "no saved original".
//! * **Deleted** ([`remove_saved`], `DeleteFileW`, which deletes a link
//!   itself and never its target) after a successful `disable`, and right
//!   after an `enable` whose own save was not followed by a change (step 2
//!   below); a file already gone counts as deleted.
//!
//! # `ReadSetting` ([`read_facts`])
//!
//! 1. Open a dynamic engine session, read the keywords
//!    (`Engine::net_event_keywords`), close the session. A failure is
//!    reported with the WFP reason code.
//! 2. Read the saved original.
//!
//! # `ApplySetting` ([`apply`])
//!
//! The plan's steps in order; the first that fails ends the list:
//!
//! 1. `save_original`: [`save_original_once`] (a file that exists already is
//!    kept and the step succeeds);
//! 2. `set_port_scan_bit`: a dynamic engine session, then
//!    `Engine::set_port_scan_drop_events`, which writes through a second,
//!    non-dynamic session that exists for that one call, keeps every other
//!    bit, and reads the value back (`r13_wfp::options`). The outcome
//!    ([`write_outcome`]): `Done` with the values before and after;
//!    `Mismatch` when the value read back differs from the value written;
//!    `Unconfirmed` when the write was accepted but could not be read back
//!    (`WfpError::OptionUnconfirmed`); `Failed` with the WFP reason code
//!    otherwise (nothing was written).
//!    If step 1 **created** the saved file in this request and the write
//!    then `Failed`, or was `Done` without changing anything (someone set
//!    the bit between the read and the write), the file is deleted again
//!    (`unsaved`): it would otherwise name as "original" a value that
//!    RADAR-13 never changed, and a later `disable` would clear a bit
//!    RADAR-13 did not set. After `Mismatch` and `Unconfirmed` the file is
//!    kept: the bit may well have been set by this request;
//! 3. `remove_saved`: [`remove_saved`].
//!
//! Both effects run on the coordinator thread and take a few milliseconds
//! (one engine session each, one small file); no step can block on a pipe.
//!
//! Diagnostic texts never carry a path: the data directory lies in the
//! user's profile.

use std::fs;
use std::io;
use std::path::Path;

use r13_model::{SETTING_WFP_NET_EVENT_KEYWORDS, setting_value_hex};
use r13_wfp::{Engine, WfpError};
use r13_winsec::file::{Created, create_once, read_regular};
use serde::{Deserialize, Serialize};

use crate::core::{PORT_SCAN_BIT, SaveOutcome, SettingApplied, SettingFacts, SettingPlan, WriteOutcome};

/// The saved original, in the data directory.
pub const SYSTEM_SETTINGS_FILE: &str = "system-settings.json";
/// Largest saved file read.
pub const MAX_SETTINGS_FILE_BYTES: u64 = 4_096;
/// The only schema this build writes and reads.
pub const SETTINGS_SCHEMA: u32 = 1;

/// The content of [`SYSTEM_SETTINGS_FILE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSetting {
    /// [`SETTINGS_SCHEMA`].
    pub schema: u32,
    /// `wfp.net_event_keywords`.
    pub setting: String,
    /// The original value, `0x` and eight hex digits.
    pub original: String,
    /// When it was saved, Unix milliseconds.
    pub saved_utc_ms: i64,
}

/// `0x` followed by exactly eight hex digits (either case), as written by
/// `r13_model::setting_value_hex`.
pub fn parse_setting_hex(text: &str) -> Option<u32> {
    crate::core::parse_setting_value(text)
}

/// The saved original in `text`, or why the text is invalid (module
/// documentation, *Read*).
pub fn parse_saved(text: &str) -> Result<u32, String> {
    let saved: SavedSetting = serde_json::from_str(text).map_err(|error| format!("not a saved setting: {error}"))?;
    if saved.schema != SETTINGS_SCHEMA {
        return Err(format!("schema {} is not {SETTINGS_SCHEMA}", saved.schema));
    }
    if saved.setting != SETTING_WFP_NET_EVENT_KEYWORDS {
        return Err("the file names another setting".to_string());
    }
    let original =
        parse_setting_hex(&saved.original).ok_or_else(|| "the original is not 0x and eight hex digits".to_string())?;
    if original & PORT_SCAN_BIT != 0 {
        return Err("the original has bit 0x20 set; RADAR-13 never saves such a value".to_string());
    }
    Ok(original)
}

/// The saved original in the data directory `root`: `Ok(None)` when there
/// is none, `Err(detail)` when the file is unreadable or invalid.
pub fn read_saved(root: &Path) -> Result<Option<u32>, String> {
    let bytes = match read_regular(&root.join(SYSTEM_SETTINGS_FILE), MAX_SETTINGS_FILE_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(error) => return Err(format!("cannot read the saved original: {error}")),
    };
    let text = String::from_utf8(bytes).map_err(|_| "the saved original is not UTF-8".to_string())?;
    parse_saved(&text).map(Some)
}

/// Saves `original` unless something exists at the saved file's name
/// (module documentation).
pub fn save_original_once(root: &Path, original: u32, now_utc_ms: i64) -> SaveOutcome {
    let saved = SavedSetting {
        schema: SETTINGS_SCHEMA,
        setting: SETTING_WFP_NET_EVENT_KEYWORDS.to_string(),
        original: setting_value_hex(original),
        saved_utc_ms: now_utc_ms,
    };
    let text = match serde_json::to_string(&saved) {
        Ok(text) => text,
        Err(error) => return SaveOutcome::Failed { detail: format!("cannot encode: {error}") },
    };
    match create_once(root, SYSTEM_SETTINGS_FILE, text.as_bytes()) {
        Ok(Created::Written) => SaveOutcome::Written,
        Ok(Created::Exists) => SaveOutcome::KeptExisting,
        Err(error) => SaveOutcome::Failed { detail: format!("cannot write the saved original: {error}") },
    }
}

/// Deletes the saved original; a missing file counts as deleted.
pub fn remove_saved(root: &Path) -> Result<(), String> {
    match fs::remove_file(root.join(SYSTEM_SETTINGS_FILE)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot delete the saved original: {error}")),
    }
}

/// `ReadSetting` (module documentation).
pub fn read_facts(root: &Path) -> SettingFacts {
    let keywords = Engine::open_dynamic()
        .and_then(|engine| engine.net_event_keywords())
        .map_err(|error| error.reason().to_string());
    SettingFacts { keywords, saved_original: read_saved(root) }
}

/// The outcome of a write as the core takes it (module documentation,
/// `ApplySetting` step 2).
pub fn write_outcome(result: Result<r13_wfp::KeywordChange, WfpError>) -> WriteOutcome {
    match result {
        Ok(change) => WriteOutcome::Done { before: change.before, after: change.after },
        Err(WfpError::OptionNotApplied { expected, found, .. }) => WriteOutcome::Mismatch { expected, found },
        Err(error @ WfpError::OptionUnconfirmed { before, written, .. }) => {
            WriteOutcome::Unconfirmed { before, written, code: error.reason().to_string() }
        }
        Err(error) => WriteOutcome::Failed { code: error.reason().to_string() },
    }
}

/// Whether the file saved by this request must be deleted again after
/// `write` (module documentation, `ApplySetting` step 2).
fn save_is_void(write: &WriteOutcome) -> bool {
    match write {
        WriteOutcome::Failed { .. } => true,
        WriteOutcome::Done { before, after } => before == after,
        WriteOutcome::Mismatch { .. } | WriteOutcome::Unconfirmed { .. } => false,
    }
}

/// `ApplySetting` (module documentation), with the engine write supplied
/// by the caller (tests use a fake).
pub fn apply_with(
    root: &Path,
    plan: &SettingPlan,
    now_utc_ms: i64,
    write: impl FnOnce(bool) -> WriteOutcome,
) -> SettingApplied {
    let mut applied = SettingApplied::default();
    if let Some(original) = plan.save_original {
        let outcome = save_original_once(root, original, now_utc_ms);
        let failed = matches!(outcome, SaveOutcome::Failed { .. });
        applied.saved = Some(outcome);
        if failed {
            return applied;
        }
    }
    if let Some(on) = plan.set_port_scan_bit {
        let outcome = write(on);
        let done = matches!(outcome, WriteOutcome::Done { .. });
        if applied.saved == Some(SaveOutcome::Written) && save_is_void(&outcome) {
            applied.unsaved = Some(remove_saved(root));
        }
        applied.write = Some(outcome);
        if !done {
            return applied;
        }
    }
    if plan.remove_saved {
        applied.removed = Some(remove_saved(root));
    }
    applied
}

/// `ApplySetting` against the engine.
pub fn apply(root: &Path, plan: &SettingPlan, now_utc_ms: i64) -> SettingApplied {
    apply_with(root, plan, now_utc_ms, |on| {
        write_outcome(Engine::open_dynamic().and_then(|engine| engine.set_port_scan_drop_events(on)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fresh directory under the system temporary directory, removed by `Drop`.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!("r13-sysset-{tag}-{}-{nanos}", std::process::id()));
            let _ = fs::create_dir_all(&path);
            Self(path)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hex_values_are_exactly_eight_digits() {
        assert_eq!(parse_setting_hex("0x00000020"), Some(0x20));
        assert_eq!(parse_setting_hex("0x0000002A"), Some(0x2a));
        assert_eq!(parse_setting_hex(&setting_value_hex(u32::MAX)), Some(u32::MAX));
        for bad in ["0x20", "00000020", "0x000000200", "0x0000002g", "0X00000020", "", "0x+0000020"] {
            assert_eq!(parse_setting_hex(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_original_is_written_once_and_never_overwritten() {
        let dir = TempDir::new("once");
        assert_eq!(read_saved(&dir.0), Ok(None));
        assert_eq!(save_original_once(&dir.0, 0x03, 1_000), SaveOutcome::Written);
        assert_eq!(read_saved(&dir.0), Ok(Some(0x03)));
        assert_eq!(save_original_once(&dir.0, 0x01, 2_000), SaveOutcome::KeptExisting);
        assert_eq!(read_saved(&dir.0), Ok(Some(0x03)), "the first original stays");
        assert_eq!(dir.names(), [SYSTEM_SETTINGS_FILE], "no temporary file is left");
        let text = fs::read_to_string(dir.0.join(SYSTEM_SETTINGS_FILE)).expect("file");
        assert_eq!(
            text,
            r#"{"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000003","saved_utc_ms":1000}"#
        );
        assert_eq!(remove_saved(&dir.0), Ok(()));
        assert_eq!(remove_saved(&dir.0), Ok(()), "a missing file counts as deleted");
        assert_eq!(read_saved(&dir.0), Ok(None));
    }

    #[test]
    fn invalid_files_are_reported_not_used() {
        let dir = TempDir::new("invalid");
        let path = dir.0.join(SYSTEM_SETTINGS_FILE);
        for bad in [
            "not json",
            r#"{"schema":2,"setting":"wfp.net_event_keywords","original":"0x00000000","saved_utc_ms":1}"#,
            r#"{"schema":1,"setting":"other","original":"0x00000000","saved_utc_ms":1}"#,
            r#"{"schema":1,"setting":"wfp.net_event_keywords","original":"0","saved_utc_ms":1}"#,
            r#"{"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000000","saved_utc_ms":1,"x":1}"#,
            // RADAR-13 never saves an original that has the bit.
            r#"{"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000020","saved_utc_ms":1}"#,
            r#"{"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000023","saved_utc_ms":1}"#,
        ] {
            fs::write(&path, bad).expect("write");
            assert!(read_saved(&dir.0).is_err(), "{bad}");
        }
        fs::write(&path, vec![b' '; MAX_SETTINGS_FILE_BYTES as usize + 1]).expect("write");
        assert!(read_saved(&dir.0).is_err(), "over the size cap");
        fs::write(&path, [0xFF, 0xFE, 0x00]).expect("write");
        assert!(read_saved(&dir.0).is_err(), "not UTF-8");
    }

    #[test]
    fn a_link_at_the_saved_name_is_neither_read_nor_written_through() {
        let dir = TempDir::new("link");
        let target = dir.0.join("protected.txt");
        fs::write(&target, b"keep").expect("write");
        let link = dir.0.join(SYSTEM_SETTINGS_FILE);
        match std::os::windows::fs::symlink_file(&target, &link) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(1314) => {
                return eprintln!("skipped: no symbolic-link privilege");
            }
            Err(error) => panic!("symlink_file: {error}"),
        }
        assert!(read_saved(&dir.0).is_err(), "a link is refused, not followed");
        assert_eq!(save_original_once(&dir.0, 0, 1), SaveOutcome::KeptExisting, "the name exists");
        assert_eq!(fs::read(&target).expect("target"), b"keep");
        assert_eq!(remove_saved(&dir.0), Ok(()));
        assert_eq!(fs::read(&target).expect("target"), b"keep", "deleting the link keeps its target");
        assert_eq!(dir.names(), ["protected.txt"]);
    }

    #[test]
    fn apply_runs_the_steps_in_order_and_stops_at_the_first_failure() {
        let dir = TempDir::new("apply");
        let enable = SettingPlan { save_original: Some(0), set_port_scan_bit: Some(true), remove_saved: false };
        let applied = apply_with(&dir.0, &enable, 5, |on| {
            assert!(on);
            WriteOutcome::Done { before: 0, after: 0x20 }
        });
        assert_eq!(applied.saved, Some(SaveOutcome::Written));
        assert_eq!(applied.write, Some(WriteOutcome::Done { before: 0, after: 0x20 }));
        assert_eq!(applied.unsaved, None);
        assert_eq!(applied.removed, None);

        let disable = SettingPlan { save_original: None, set_port_scan_bit: Some(false), remove_saved: true };
        let mismatch = apply_with(&dir.0, &disable, 6, |_| WriteOutcome::Mismatch { expected: 0, found: 0x22 });
        assert_eq!(mismatch.removed, None, "no deletion after a failed write");
        assert_eq!(read_saved(&dir.0), Ok(Some(0)));

        let done = apply_with(&dir.0, &disable, 7, |_| WriteOutcome::Done { before: 0x20, after: 0 });
        assert_eq!(done.removed, Some(Ok(())));
        assert_eq!(read_saved(&dir.0), Ok(None));
    }

    #[test]
    fn a_save_not_followed_by_a_change_is_undone() {
        let dir = TempDir::new("unsave");
        let enable = SettingPlan { save_original: Some(0), set_port_scan_bit: Some(true), remove_saved: false };
        // Someone set the bit between the read and the write: nothing changed.
        let raced = apply_with(&dir.0, &enable, 1, |_| WriteOutcome::Done { before: 0x20, after: 0x20 });
        assert_eq!(raced.saved, Some(SaveOutcome::Written));
        assert_eq!(raced.unsaved, Some(Ok(())));
        assert_eq!(read_saved(&dir.0), Ok(None), "no stale original stays behind");
        // The write failed: nothing changed either.
        let failed = apply_with(&dir.0, &enable, 2, |_| WriteOutcome::Failed { code: "wfp.os_error".into() });
        assert_eq!(failed.unsaved, Some(Ok(())));
        assert_eq!(read_saved(&dir.0), Ok(None));
        // Unconfirmed and mismatched writes may have set the bit: the file stays.
        let unconfirmed = apply_with(&dir.0, &enable, 3, |_| WriteOutcome::Unconfirmed {
            before: 0,
            written: 0x20,
            code: "wfp.engine_unavailable".into(),
        });
        assert_eq!(unconfirmed.unsaved, None);
        assert_eq!(read_saved(&dir.0), Ok(Some(0)));
        // A file that existed before the request is never deleted by it.
        let kept = apply_with(&dir.0, &enable, 4, |_| WriteOutcome::Failed { code: "wfp.os_error".into() });
        assert_eq!(kept.saved, Some(SaveOutcome::KeptExisting));
        assert_eq!(kept.unsaved, None);
        assert_eq!(read_saved(&dir.0), Ok(Some(0)));
    }

    #[test]
    fn write_errors_map_to_typed_outcomes() {
        assert_eq!(
            write_outcome(Err(WfpError::OptionNotApplied { option: "O", expected: 0x20, found: 0 })),
            WriteOutcome::Mismatch { expected: 0x20, found: 0 }
        );
        assert_eq!(
            write_outcome(Ok(r13_wfp::KeywordChange { before: 0, after: 0x20 })),
            WriteOutcome::Done { before: 0, after: 0x20 }
        );
        assert_eq!(
            write_outcome(Err(WfpError::OptionUnconfirmed {
                option: "O",
                before: 0x03,
                written: 0x23,
                read_back: Box::new(WfpError::EngineUnavailable { code: 1753 }),
            })),
            WriteOutcome::Unconfirmed { before: 0x03, written: 0x23, code: "wfp.engine_unavailable".into() }
        );
        assert!(matches!(write_outcome(Err(WfpError::EngineUnavailable { code: 1753 })), WriteOutcome::Failed { .. }));
    }
}
