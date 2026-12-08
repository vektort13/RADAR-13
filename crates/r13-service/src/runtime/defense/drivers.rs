//! Exact whole-image Authenticode matches against Microsoft's driver policy.
//! File names alone never constitute an indicator match. No driver is unloaded.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Deserialize)]
struct Indicators {
    algorithm: String,
    policy_version: String,
    hashes: BTreeMap<String, String>,
}

fn indicators() -> Option<&'static Indicators> {
    static DATA: OnceLock<Option<Indicators>> = OnceLock::new();
    DATA.get_or_init(|| {
        let list: Indicators = serde_json::from_str(include_str!("../../../data/driver-indicators.json")).ok()?;
        (list.algorithm == "sha256_authenticode"
            && list.hashes.len() <= 10_000
            && list.hashes.keys().all(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())))
        .then_some(list)
    })
    .as_ref()
}

/// Source policy version and number of exact whole-image indicators.
pub fn source() -> Option<(&'static str, usize)> {
    let list = indicators()?;
    Some((&list.policy_version, list.hashes.len()))
}

/// Match a file using the Windows Authenticode hash algorithm, not its raw hash.
pub fn check(path: &Path) -> Result<Option<String>, String> {
    let list = indicators().ok_or_else(|| "security.query_failed".to_string())?;
    let hash = r13_winsec::file::authenticode_sha256(path).map_err(|_| "security.query_failed".to_string())?;
    Ok(list.hashes.get(&hash).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_image_sha256_indicators_are_bundled() {
        let list = indicators().expect("validated Microsoft policy indicators");
        assert!(list.hashes.len() >= 500);
        assert!(list.hashes.values().all(|name| !name.to_ascii_lowercase().contains(" page ")));
        assert_eq!(source().unwrap().0, list.policy_version);
    }

    #[test]
    fn current_windows_kernel_is_not_reported_by_name() {
        let root = std::env::var("SystemRoot").expect("Windows");
        let path = std::path::PathBuf::from(root).join("System32").join("ntoskrnl.exe");
        assert_eq!(check(&path).unwrap(), None);
    }
}
