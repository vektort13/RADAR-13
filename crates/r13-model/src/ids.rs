use serde::{Deserialize, Serialize};

/// Identifies one boot of the operating system.
///
/// Opaque: two values are comparable only for equality. PIDs, monotonic time
/// and "until reboot" rules are meaningful only inside one boot.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BootId(pub String);

/// One process *instance*.
///
/// Windows reuses PIDs, so a PID alone is not an identity. The creation time
/// (FILETIME: 100 ns ticks since 1601-01-01 UTC) disambiguates instances
/// within a boot. `created == 0` means the creation time is unknown; such a
/// key is *weak* and must not be used to grant or attribute anything.
///
/// In JSON `created` is a decimal string: a FILETIME does not fit a
/// JavaScript number (see [`crate::wire`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    #[serde(with = "crate::wire::u64_decimal")]
    pub created: u64,
}

impl ProcessKey {
    pub const fn new(pid: u32, created: u64) -> Self {
        Self { pid, created }
    }

    /// A key without creation time: usable for display, never for attribution.
    pub const fn weak(pid: u32) -> Self {
        Self { pid, created: 0 }
    }

    pub const fn is_exact(&self) -> bool {
        self.created != 0
    }
}

/// Stable key of an application across process instances and reboots.
///
/// Derived from the normalised image path only. It answers "is this the same
/// installed program location", not "is this the same code": content identity
/// is carried separately by `AppIdentity::sha256`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppKey(pub String);

impl AppKey {
    /// Normalises a Win32 path: strips the `\\?\` prefix, converts `/` to `\`,
    /// trims whitespace and lower-cases it.
    pub fn from_path(path: &str) -> Self {
        let trimmed = path.trim();
        let without_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
        Self(without_prefix.replace('/', "\\").to_lowercase())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Identifier of a policy rule. Unique for the lifetime of a policy store and
/// never above [`crate::wire::MAX_SAFE_JSON_INT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub u64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_key_normalises_path() {
        assert_eq!(
            AppKey::from_path(r"\\?\C:\Program Files\Foo/Bar.EXE "),
            AppKey(r"c:\program files\foo\bar.exe".to_string())
        );
    }

    #[test]
    fn weak_key_is_not_exact() {
        assert!(!ProcessKey::weak(4).is_exact());
        assert!(ProcessKey::new(4, 1).is_exact());
    }
}
