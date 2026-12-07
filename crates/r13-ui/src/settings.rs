//! The host's small settings file: `%LOCALAPPDATA%\RADAR-13\settings.json`.
//!
//! It holds the interface language and threat-alert sound preference.
//! The page cannot read or write the file; it can only send validated
//! `set_locale` and `set_sound` actions, which the host validates
//! ([`crate::bridge`]) and stores here.
//!
//! # Reading ([`parse`], [`load`])
//!
//! 1. A file larger than [`MAX_SETTINGS_BYTES`] (4 KiB) is not read at all.
//! 2. The text must be one JSON object; anything else gives the defaults.
//! 3. `locale` is taken when it is exactly `"ru"` or `"en"`; any other value
//!    (missing, `null`, another language, another type) is "no choice".
//! 4. Unknown fields are ignored, so a newer host can add fields and an older
//!    one still reads the language.
//! 5. `sound_enabled` accepts only a boolean; old files and invalid values
//!    default to `true`. Muting is saved as `false` and survives restarts.
//!
//! A missing, unreadable or malformed file is never an error: the defaults
//! (no locale: the page keeps Russian) apply.
//!
//! # Writing ([`save`])
//!
//! The JSON is written to `settings.json.tmp` in the same folder and then
//! renamed over `settings.json` (`MoveFileExW` with replace, through
//! `std::fs::rename`), so a crash leaves either the old or the new file,
//! never half of one. The folder is created when missing.
//!
//! # Limits
//!
//! * The file is in the user's profile: any program of the user can change
//!   it. It holds a preference, nothing that grants anything.
//! * Two hosts writing at the same moment: the last rename wins.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Largest settings file that is read.
pub const MAX_SETTINGS_BYTES: u64 = 4096;

/// Name of the product folder under `%LOCALAPPDATA%`.
pub const PRODUCT_DIR: &str = "RADAR-13";

/// File name of the settings inside [`PRODUCT_DIR`].
pub const SETTINGS_FILE: &str = "settings.json";

/// Interface language.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Locale {
    Ru,
    En,
}

impl Locale {
    /// `"ru"` or `"en"`; anything else is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ru" => Some(Locale::Ru),
            "en" => Some(Locale::En),
            _ => None,
        }
    }

    #[cfg(test)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::Ru => "ru",
            Locale::En => "en",
        }
    }
}

/// The settings of the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The language the user chose, or `None` to let the page keep its default.
    pub locale: Option<Locale>,
    /// Whether new threat detections and important questions make a sound.
    pub sound_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { locale: None, sound_enabled: true }
    }
}

#[derive(Serialize)]
struct Stored {
    locale: Option<Locale>,
    sound_enabled: bool,
}

/// Parses the file content; see the [module documentation](self).
pub fn parse(bytes: &[u8]) -> Settings {
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Settings::default();
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Settings::default();
    };
    let locale =
        value.as_object().and_then(|object| object.get("locale")).and_then(|v| v.as_str()).and_then(Locale::parse);
    let sound_enabled = value.get("sound_enabled").and_then(serde_json::Value::as_bool).unwrap_or(true);
    Settings { locale, sound_enabled }
}

/// The file content for `settings`.
pub fn serialize(settings: &Settings) -> String {
    serde_json::to_string(&Stored { locale: settings.locale, sound_enabled: settings.sound_enabled })
        .unwrap_or_else(|_| "{}".to_string())
}

/// Reads the settings from `path`; defaults when the file is missing, too
/// large, unreadable or malformed.
pub fn load(path: &Path) -> Settings {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_SETTINGS_BYTES => {}
        _ => return Settings::default(),
    }
    match std::fs::read(path) {
        Ok(bytes) => parse(&bytes),
        Err(_) => Settings::default(),
    }
}

/// Writes the settings to `path` through a temporary file and a rename.
pub fn save(path: &Path, settings: &Settings) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    std::fs::write(&temporary, serialize(settings))?;
    std::fs::rename(&temporary, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_locale_and_ignores_the_rest() {
        assert_eq!(parse(br#"{"locale":"en"}"#).locale, Some(Locale::En));
        assert_eq!(parse(br#"{"locale":"ru","future":{"x":1}}"#).locale, Some(Locale::Ru));
        for bad in [
            &b""[..],
            b"null",
            b"[]",
            b"\"en\"",
            br#"{"locale":"de"}"#,
            br#"{"locale":"EN"}"#,
            br#"{"locale":1}"#,
            br#"{"locale":null}"#,
            br#"{"locale":"en""#,
            b"\xff\xfe",
        ] {
            assert_eq!(parse(bad), Settings::default(), "{bad:?}");
        }
    }

    #[test]
    fn oversized_content_is_not_parsed() {
        let mut big = br#"{"locale":"en","pad":""#.to_vec();
        big.extend(std::iter::repeat_n(b'x', MAX_SETTINGS_BYTES as usize));
        big.extend(br#""}"#);
        assert_eq!(parse(&big), Settings::default());
    }

    #[test]
    fn round_trip_through_a_file() {
        let dir = crate::testing::temp_dir("settings");
        let path = dir.join(PRODUCT_DIR).join(SETTINGS_FILE);
        assert_eq!(load(&path), Settings::default(), "a missing file gives the defaults");
        save(&path, &Settings { locale: Some(Locale::En), sound_enabled: false }).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"locale":"en","sound_enabled":false}"#);
        assert_eq!(load(&path).locale, Some(Locale::En));
        assert!(!load(&path).sound_enabled);
        save(&path, &Settings::default()).unwrap();
        assert_eq!(load(&path).locale, None);
        assert!(load(&path).sound_enabled);
        assert!(!path.with_extension("json.tmp").exists(), "no temporary file is left");

        // A file above the cap is not read.
        std::fs::write(&path, vec![b' '; MAX_SETTINGS_BYTES as usize + 1]).unwrap();
        assert_eq!(load(&path), Settings::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn locale_words() {
        for locale in [Locale::Ru, Locale::En] {
            assert_eq!(Locale::parse(locale.as_str()), Some(locale));
            assert_eq!(serde_json::to_value(locale).unwrap(), locale.as_str());
        }
    }

    #[test]
    fn sound_is_enabled_for_old_settings_and_only_accepts_a_boolean() {
        for bytes in [
            &br#"{"locale":"en"}"#[..],
            br#"{"sound_enabled":null}"#,
            br#"{"sound_enabled":"false"}"#,
            br#"{"sound_enabled":0}"#,
        ] {
            assert!(parse(bytes).sound_enabled);
        }
        assert!(!parse(br#"{"locale":"ru","sound_enabled":false}"#).sound_enabled);
        assert!(parse(br#"{"sound_enabled":true}"#).sound_enabled);
    }
}
