//! Registered install locations and exact DisplayIcon binaries, read without mutation.
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::System::Registry::*;
use windows::core::{PCWSTR, PWSTR};

#[derive(Default)]
struct Catalog {
    roots: Vec<String>,
    images: Vec<String>,
}
struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: this opened key is owned here and closed exactly once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}
fn open(parent: HKEY, path: &str, view: REG_SAM_FLAGS) -> Option<Key> {
    let wide = crate::util::to_wide(path).ok()?;
    let mut key = HKEY::default();
    // SAFETY: the path is NUL terminated and the output handle is writable.
    unsafe { RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), None, KEY_READ | view, &mut key) }.ok().ok()?;
    Some(Key(key))
}
fn children(key: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    for index in 0..4096 {
        let mut buffer = [0u16; 512];
        let mut length = buffer.len() as u32;
        // SAFETY: the buffer is writable for its advertised size, all optional outputs unused.
        let result =
            unsafe { RegEnumKeyExW(key, index, Some(PWSTR(buffer.as_mut_ptr())), &mut length, None, None, None, None) };
        if result == windows::Win32::Foundation::ERROR_NO_MORE_ITEMS {
            break;
        }
        if result.is_ok() {
            names.push(crate::util::from_wide_until_nul(&buffer[..length.min(512) as usize]));
        }
    }
    names
}
fn value(key: HKEY, name: &str) -> Option<String> {
    let name = crate::util::to_wide(name).ok()?;
    let mut buffer = [0u16; 4096];
    let mut bytes = size_of_val(&buffer) as u32;
    // SAFETY: the output buffer is aligned, writable for `bytes`, and remains alive during conversion.
    unsafe {
        RegGetValueW(
            key,
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    }
    .ok()
    .ok()?;
    Some(crate::util::from_wide_until_nul(&buffer))
}
fn normalized(path: &str) -> String {
    path.trim().trim_matches('"').trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase()
}
fn absolute(path: &str) -> bool {
    path.as_bytes().get(1) == Some(&b':') && path.as_bytes().get(2) == Some(&b'\\')
}
fn read_branch(catalog: &mut Catalog, parent: HKEY, path: &str, view: REG_SAM_FLAGS) {
    let Some(branch) = open(parent, path, view) else { return };
    for name in children(branch.0) {
        if catalog.roots.len() + catalog.images.len() >= 8192 {
            break;
        }
        let Some(key) = open(branch.0, &name, view) else { continue };
        if let Some(root) = value(key.0, "InstallLocation") {
            let root = normalized(&root);
            if absolute(&root) && root.len() > 3 {
                catalog.roots.push(root);
            }
        }
        if let Some(icon) = value(key.0, "DisplayIcon") {
            let image = if let Some(quoted) = icon.strip_prefix('"') {
                quoted.split('"').next().unwrap_or("")
            } else {
                icon.rsplit_once(',')
                    .filter(|(_, index)| index.trim().parse::<i32>().is_ok())
                    .map_or(icon.as_str(), |(path, _)| path)
            };
            let image = normalized(image);
            if absolute(&image) {
                catalog.images.push(image);
            }
        }
    }
}
fn read_catalog() -> Catalog {
    let mut catalog = Catalog::default();
    let branch = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        read_branch(&mut catalog, HKEY_LOCAL_MACHINE, branch, view);
        for sid in children(HKEY_USERS).into_iter().filter(|name| crate::security::is_sid_string(name)).take(64) {
            read_branch(&mut catalog, HKEY_USERS, &format!("{sid}\\{branch}"), view);
        }
    }
    catalog.roots.sort();
    catalog.roots.dedup();
    catalog.images.sort();
    catalog.images.dedup();
    catalog
}
fn matches(catalog: &Catalog, path: &str) -> bool {
    let path = normalized(path);
    catalog.images.binary_search(&path).is_ok()
        || catalog.roots.iter().any(|root| path.strip_prefix(root).is_some_and(|tail| tail.starts_with('\\')))
}
pub(super) fn registered(path: &str) -> bool {
    static CACHE: OnceLock<Mutex<(Instant, Catalog)>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new((Instant::now(), read_catalog())));
    let mut guard = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.0.elapsed() >= Duration::from_secs(600) {
        *guard = (Instant::now(), read_catalog());
    }
    matches(&guard.1, path)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installation_roots_observe_directory_boundaries_and_icons_are_exact() {
        let catalog = Catalog {
            roots: vec![r"d:\apps\editor".into()],
            images: vec![r"c:\users\a\appdata\local\browser\browser.exe".into()],
        };
        assert!(matches(&catalog, r"D:\Apps\Editor\helper.exe"));
        assert!(!matches(&catalog, r"D:\Apps\EditorPortable\x.exe"));
        assert!(matches(&catalog, r"C:\Users\a\AppData\Local\Browser\browser.exe"));
        assert!(!matches(&catalog, r"C:\Users\a\AppData\Local\Browser\other.exe"));
    }
}
