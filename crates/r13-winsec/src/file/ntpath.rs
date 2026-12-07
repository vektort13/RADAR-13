//! Translation of NT device paths to Win32 paths.
//!
//! ETW and the kernel report image paths in the NT namespace
//! (`\Device\HarddiskVolume4\Windows\System32\x.exe`). Policy, hashing and
//! signature checks work on Win32 paths (`C:\Windows\System32\x.exe`).
//!
//! # Algorithm
//!
//! [`DeviceMap::from_system`] asks `GetLogicalDrives` which drive letters
//! exist and `QueryDosDeviceW` what each letter points to. Letters whose
//! target is a plain device (`\Device\…` without `;`, which marks network
//! redirector targets) are kept as `(device, letter)` pairs; `SUBST` drives
//! (`\??\C:\dir`) and mapped network drives are skipped. At most 26 pairs.
//!
//! [`DeviceMap::resolve`] then rewrites, in this order:
//!
//! 1. `\??\X:\rest`, `\\?\X:\rest`, `\DosDevices\X:\rest` → `X:\rest`;
//! 2. `\SystemRoot\rest` → `<Windows directory>\rest` (when known);
//! 3. `\Device\Mup\server\share\rest` → `\\server\share\rest`;
//! 4. `\Device\<name>\rest` → `<letter>:\rest`, using the pair with the
//!    **longest** device name that matches on a path-component boundary, case
//!    insensitively. When two letters name the same device the
//!    alphabetically first letter wins;
//! 5. a path that already is drive-absolute (`X:\…`) or UNC (`\\server\…`)
//!    is returned unchanged;
//! 6. anything else → `None`.
//!
//! [`nt_path_to_win32`] keeps one process-wide map. On a miss for a
//! `\Device\…` path the map is reloaded and the lookup retried, at most once
//! every [`REFRESH_INTERVAL`], so that a volume mounted after the map was
//! built is found without re-querying the system for every unknown path.
//!
//! # Limits
//!
//! * A volume without a drive letter (mounted in a folder, or not mounted)
//!   has no Win32 path in this scheme: `None`.
//! * The mapping is that of the *calling process's* DOS device namespace at
//!   the time the map was loaded. A drive letter remapped afterwards is
//!   noticed only through a miss.
//! * The translation is textual. It does not check that the file exists and
//!   does not resolve links, 8.3 names or `..` components.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::core::PCWSTR;

use crate::error::WinError;
use crate::util::from_wide_until_nul;

/// Minimum time between two reloads of the process-wide map caused by misses.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Most `(device, letter)` pairs a map holds: one per drive letter.
pub const MAX_DEVICE_PAIRS: usize = 26;

/// A table from NT device names to drive letters. See the [module documentation](self).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceMap {
    /// `(device name without trailing separator, "X:")`, sorted by letter.
    pairs: Vec<(String, String)>,
    /// The Windows directory, for `\SystemRoot`.
    system_root: Option<String>,
}

impl DeviceMap {
    /// Builds a map from explicit pairs, e.g. `("\Device\HarddiskVolume4", "C:")`.
    ///
    /// Pairs whose device does not start with `\Device\`, whose device
    /// contains `;`, or whose drive is not a letter followed by `:` are
    /// dropped; so is everything beyond [`MAX_DEVICE_PAIRS`]. `system_root`
    /// is the Windows directory used for `\SystemRoot` paths.
    pub fn from_pairs<I, D, L>(pairs: I, system_root: Option<&str>) -> Self
    where
        I: IntoIterator<Item = (D, L)>,
        D: AsRef<str>,
        L: AsRef<str>,
    {
        let mut kept: Vec<(String, String)> = Vec::new();
        for (device, letter) in pairs {
            let device = device.as_ref().trim_end_matches('\\');
            let letter = letter.as_ref();
            if kept.len() >= MAX_DEVICE_PAIRS {
                break;
            }
            if is_plain_device(device) && is_drive(letter) {
                kept.push((device.to_string(), letter.to_ascii_uppercase()));
            }
        }
        kept.sort_by(|left, right| left.1.cmp(&right.1));
        Self {
            pairs: kept,
            system_root: system_root
                .map(|root| root.trim_end_matches('\\').to_string())
                .filter(|root| !root.is_empty()),
        }
    }

    /// Reads the current drive letters of the system. See the module algorithm.
    pub fn from_system() -> Result<Self, WinError> {
        // SAFETY: plain query without arguments.
        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Err(WinError::last("GetLogicalDrives"));
        }
        let mut pairs = Vec::new();
        for index in 0..26u8 {
            if mask & (1u32 << index) == 0 {
                continue;
            }
            let letter = char::from(b'A' + index);
            let name = [letter as u16, u16::from(b':'), 0];
            let mut target = [0u16; 1024];
            // SAFETY: `name` is NUL-terminated and `target` is a writable buffer; both outlive the call.
            let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
            if written == 0 {
                // A letter can disappear between the two calls; skip it.
                continue;
            }
            // The result is a list of NUL-separated strings; the first is the current mapping.
            pairs.push((from_wide_until_nul(&target), format!("{letter}:")));
        }
        Ok(Self::from_pairs(pairs, system_windows_directory().as_deref()))
    }

    /// Number of `(device, letter)` pairs.
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Whether the map holds no pairs.
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// The NT device a drive letter (`"C:"`) points to, if it is in the map.
    pub fn device_of(&self, drive: &str) -> Option<&str> {
        self.pairs.iter().find(|(_, letter)| letter.eq_ignore_ascii_case(drive)).map(|(device, _)| device.as_str())
    }

    /// Translates one path. See the module algorithm. Never fails; `None`
    /// means "no Win32 form is known".
    pub fn resolve(&self, nt_path: &str) -> Option<String> {
        if nt_path.is_empty() || nt_path.contains('\0') {
            return None;
        }
        for prefix in [r"\??\", r"\\?\", r"\DosDevices\"] {
            if let Some(rest) = strip_prefix_ignore_case(nt_path, prefix) {
                return if is_drive_absolute(rest) { Some(rest.to_string()) } else { None };
            }
        }
        if let Some(rest) = strip_dir_prefix(nt_path, r"\SystemRoot") {
            return self.system_root.as_ref().map(|root| format!("{root}{rest}"));
        }
        if let Some(rest) = strip_dir_prefix(nt_path, r"\Device\Mup") {
            return if rest.len() > 1 { Some(format!(r"\{rest}")) } else { None };
        }
        if strip_prefix_ignore_case(nt_path, r"\Device\").is_some() {
            let mut best: Option<(&str, &str, &str)> = None;
            for (device, letter) in &self.pairs {
                if let Some(rest) = strip_dir_prefix(nt_path, device)
                    && best.is_none_or(|(chosen, _, _)| device.len() > chosen.len())
                {
                    best = Some((device.as_str(), letter.as_str(), rest));
                }
            }
            return best.map(
                |(_, letter, rest)| if rest.is_empty() { format!(r"{letter}\") } else { format!("{letter}{rest}") },
            );
        }
        if is_drive_absolute(nt_path) || is_unc(nt_path) {
            return Some(nt_path.to_string());
        }
        None
    }
}

fn is_plain_device(device: &str) -> bool {
    strip_prefix_ignore_case(device, r"\Device\").is_some_and(|rest| !rest.is_empty()) && !device.contains(';')
}

fn is_drive(text: &str) -> bool {
    matches!(text.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic())
}

/// `X:\…` (a bare `X:` or drive-relative `X:foo` does not count).
fn is_drive_absolute(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
}

/// `\\server\…`, excluding the `\\?\` and `\\.\` device prefixes.
fn is_unc(path: &str) -> bool {
    match path.strip_prefix(r"\\") {
        Some(rest) => !rest.is_empty() && !rest.starts_with(['?', '.', '\\']),
        None => false,
    }
}

/// ASCII-case-insensitive `strip_prefix`.
fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) { text.get(prefix.len()..) } else { None }
}

/// As [`strip_prefix_ignore_case`], but `prefix` must end on a component
/// boundary: the remainder is empty or starts with `\`.
fn strip_dir_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = strip_prefix_ignore_case(text, prefix)?;
    if rest.is_empty() || rest.starts_with('\\') { Some(rest) } else { None }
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

/// The process-wide map with its refresh bookkeeping.
#[derive(Debug)]
struct MapCache {
    map: DeviceMap,
    loaded_at: Instant,
}

impl MapCache {
    /// Resolves through the cached map; on a miss for a device path, reloads
    /// (if the last load is older than [`REFRESH_INTERVAL`]) and retries once.
    fn resolve(
        &mut self,
        nt_path: &str,
        now: Instant,
        load: impl FnOnce() -> Result<DeviceMap, WinError>,
    ) -> Option<String> {
        if let Some(found) = self.map.resolve(nt_path) {
            return Some(found);
        }
        let is_device_path = strip_prefix_ignore_case(nt_path, r"\Device\").is_some();
        if !is_device_path || now.saturating_duration_since(self.loaded_at) < REFRESH_INTERVAL {
            return None;
        }
        // Whether or not the reload works, do not try again before the interval has passed.
        self.loaded_at = now;
        if let Ok(fresh) = load() {
            self.map = fresh;
        }
        self.map.resolve(nt_path)
    }
}

/// Translates an NT path to a Win32 path using the process-wide [`DeviceMap`].
///
/// See the [module documentation](self) for the rules, the refresh policy and
/// the limits. `None` when no Win32 form is known or the map cannot be loaded.
pub fn nt_path_to_win32(nt_path: &str) -> Option<String> {
    static CACHE: Mutex<Option<MapCache>> = Mutex::new(None);
    let mut guard = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    if guard.is_none() {
        *guard = Some(MapCache { map: DeviceMap::from_system().ok()?, loaded_at: now });
    }
    guard.as_mut()?.resolve(nt_path, now, DeviceMap::from_system)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DeviceMap {
        DeviceMap::from_pairs(
            [
                (r"\Device\HarddiskVolume4", "C:"),
                (r"\Device\HarddiskVolume1", "D:"),
                (r"\Device\HarddiskVolume10", "E:"),
                (r"\Device\CdRom0\", "f:"),
            ],
            Some(r"C:\Windows"),
        )
    }

    #[test]
    fn resolve_table() {
        let map = sample();
        let cases: &[(&str, Option<&str>)] = &[
            (r"\Device\HarddiskVolume4\Windows\x.exe", Some(r"C:\Windows\x.exe")),
            (r"\device\harddiskvolume4\Windows\x.exe", Some(r"C:\Windows\x.exe")),
            (r"\Device\HarddiskVolume4", Some(r"C:\")),
            (r"\Device\HarddiskVolume4\", Some(r"C:\")),
            // Component boundary: Volume1 must not swallow Volume10 and vice versa.
            (r"\Device\HarddiskVolume1\a.exe", Some(r"D:\a.exe")),
            (r"\Device\HarddiskVolume10\a.exe", Some(r"E:\a.exe")),
            (r"\Device\HarddiskVolume100\a.exe", None),
            (r"\Device\CdRom0\setup.exe", Some(r"F:\setup.exe")),
            // Unknown volume.
            (r"\Device\HarddiskVolume7\a.exe", None),
            (r"\Device\", None),
            // Explicit DOS-device forms.
            (r"\??\C:\Windows\x.exe", Some(r"C:\Windows\x.exe")),
            (r"\\?\C:\Windows\x.exe", Some(r"C:\Windows\x.exe")),
            (r"\DosDevices\c:\x.exe", Some(r"c:\x.exe")),
            (r"\??\Volume{1234}\x.exe", None),
            (r"\??\C:", None),
            // SystemRoot.
            (r"\SystemRoot\System32\smss.exe", Some(r"C:\Windows\System32\smss.exe")),
            (r"\systemroot", Some(r"C:\Windows")),
            (r"\SystemRootKit\x.exe", None),
            // Network redirector.
            (r"\Device\Mup\server\share\x.exe", Some(r"\\server\share\x.exe")),
            (r"\Device\Mup", None),
            (r"\Device\Mup\", None),
            // Already Win32.
            (r"C:\Windows\x.exe", Some(r"C:\Windows\x.exe")),
            (r"\\server\share\x.exe", Some(r"\\server\share\x.exe")),
            // Not paths we can place.
            ("", None),
            ("x.exe", None),
            (r"C:x.exe", None),
            (r"\Windows\x.exe", None),
            (r"\\.\pipe\x", None),
            ("\\Device\\HarddiskVolume4\\a\0b", None),
        ];
        for (input, expected) in cases {
            assert_eq!(map.resolve(input).as_deref(), *expected, "{input:?}");
        }
    }

    #[test]
    fn longest_device_wins_and_first_letter_wins_ties() {
        let nested = DeviceMap::from_pairs([(r"\Device\Foo", "X:"), (r"\Device\Foo\Bar", "Y:")], None);
        assert_eq!(nested.resolve(r"\Device\Foo\Bar\a").as_deref(), Some(r"Y:\a"));
        assert_eq!(nested.resolve(r"\Device\Foo\Baz\a").as_deref(), Some(r"X:\Baz\a"));
        let twins = DeviceMap::from_pairs([(r"\Device\Vol", "Q:"), (r"\Device\Vol", "D:")], None);
        assert_eq!(twins.resolve(r"\Device\Vol\a").as_deref(), Some(r"D:\a"));
    }

    #[test]
    fn unusable_pairs_are_dropped_and_the_map_is_capped() {
        let map = DeviceMap::from_pairs(
            [
                (r"\??\C:\subst", "S:"),
                (r"\Device\LanmanRedirector\;Z:0000000000012345\server\share", "Z:"),
                (r"\Device\", "A:"),
                (r"\Device\Ok", "1:"),
                (r"\Device\Ok", "CC"),
                (r"\Device\Ok", "K:"),
            ],
            None,
        );
        assert_eq!(map.len(), 1);
        assert_eq!(map.device_of("k:"), Some(r"\Device\Ok"));
        assert_eq!(map.resolve(r"\SystemRoot\x"), None);

        let many = (0..100).map(|index| (format!(r"\Device\V{index}"), "C:".to_string()));
        assert_eq!(DeviceMap::from_pairs(many, None).len(), MAX_DEVICE_PAIRS);
        assert!(DeviceMap::default().is_empty());
    }

    #[test]
    fn cache_reloads_on_miss_but_not_more_often_than_the_interval() {
        let start = Instant::now();
        let old = DeviceMap::from_pairs([(r"\Device\HarddiskVolume4", "C:")], None);
        let new = DeviceMap::from_pairs([(r"\Device\HarddiskVolume4", "C:"), (r"\Device\HarddiskVolume9", "U:")], None);
        let mut cache = MapCache { map: old, loaded_at: start };
        let usb = r"\Device\HarddiskVolume9\tool.exe";

        // A hit never reloads.
        let hit =
            cache.resolve(r"\Device\HarddiskVolume4\a", start + REFRESH_INTERVAL * 10, || panic!("no reload on a hit"));
        assert_eq!(hit.as_deref(), Some(r"C:\a"));
        // A miss inside the interval does not reload.
        assert_eq!(cache.resolve(usb, start + REFRESH_INTERVAL / 2, || panic!("too early to reload")), None);
        // A miss on something that is not a device path never reloads.
        assert_eq!(cache.resolve("nonsense", start + REFRESH_INTERVAL * 10, || panic!("not a device path")), None);
        // A miss after the interval reloads once and finds the new volume.
        let later = start + REFRESH_INTERVAL;
        assert_eq!(cache.resolve(usb, later, || Ok(new.clone())).as_deref(), Some(r"U:\tool.exe"));
        assert_eq!(cache.loaded_at, later);
        // A failed reload keeps the old map and still starts a new interval.
        let much_later = later + REFRESH_INTERVAL;
        let missing = r"\Device\HarddiskVolume77\x";
        assert_eq!(cache.resolve(missing, much_later, || Err(WinError::Cancelled)), None);
        assert_eq!(cache.loaded_at, much_later);
        assert_eq!(cache.resolve(usb, much_later, || panic!("hit")).as_deref(), Some(r"U:\tool.exe"));
        assert_eq!(cache.resolve(missing, much_later + REFRESH_INTERVAL / 2, || panic!("too early")), None);
    }

    #[test]
    fn system_drive_round_trips() {
        let map = DeviceMap::from_system().unwrap();
        assert!(!map.is_empty());
        assert!(map.len() <= MAX_DEVICE_PAIRS);
        let windows = system_windows_directory().expect("Windows directory");
        let drive = windows.get(..2).expect("drive prefix");
        let device = map.device_of(drive).expect("system drive is mapped").to_string();
        assert!(device.starts_with(r"\Device\"), "{device}");

        let rest = windows.get(2..).unwrap();
        let nt = format!(r"{device}{rest}\System32\ntdll.dll");
        let win32 = format!(r"{windows}\System32\ntdll.dll");
        assert_eq!(map.resolve(&nt).as_deref(), Some(win32.as_str()));
        assert!(std::path::Path::new(&win32).is_file());
        // The process-wide function gives the same answer, twice (cached).
        assert_eq!(nt_path_to_win32(&nt).as_deref(), Some(win32.as_str()));
        assert_eq!(nt_path_to_win32(&nt).as_deref(), Some(win32.as_str()));
        assert_eq!(nt_path_to_win32(r"\SystemRoot\System32\ntdll.dll").as_deref(), Some(win32.as_str()));
    }

    #[test]
    fn process_wide_function_rejects_garbage() {
        assert_eq!(nt_path_to_win32(""), None);
        assert_eq!(nt_path_to_win32("not a path"), None);
        assert_eq!(nt_path_to_win32(r"\Device\NoSuchDeviceRadar13\x.exe"), None);
    }
}
