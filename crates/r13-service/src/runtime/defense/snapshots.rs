//! Bounded metadata snapshots. A complete first snapshot establishes a quiet baseline.
use r13_model::{SecurityEvent, SecurityEventKind, SecurityFlag, SecurityOrigin};
use std::collections::BTreeMap;

pub(super) const MAX_ITEMS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Item {
    pub value: String,
    pub image: Option<String>,
    pub flags: Vec<SecurityFlag>,
}

pub(super) struct Snapshot {
    pub scope: String,
    pub origin: SecurityOrigin,
    pub kind: SecurityEventKind,
    pub items: BTreeMap<String, Item>,
    pub errors: Vec<String>,
    /// The membership enumeration succeeded; failed member configurations have explicit placeholders.
    pub partial_entries: bool,
}

impl Snapshot {
    pub fn new(scope: impl Into<String>, origin: SecurityOrigin, kind: SecurityEventKind) -> Self {
        Self { scope: scope.into(), origin, kind, items: BTreeMap::new(), errors: Vec::new(), partial_entries: false }
    }
    pub fn insert(&mut self, key: String, mut item: Item) {
        if self.items.len() >= MAX_ITEMS {
            self.errors.push("security.capacity".into());
            return;
        }
        // Bound both the baseline and the wire representation, on UTF-8 boundaries.
        fn cap(s: &mut String) {
            if s.len() > 2048 {
                let mut n = 2048;
                while !s.is_char_boundary(n) {
                    n -= 1;
                }
                s.truncate(n);
            }
        }
        let mut key = key;
        cap(&mut key);
        cap(&mut item.value);
        if let Some(image) = &mut item.image {
            cap(image);
        }
        self.items.insert(key, item);
    }
}

#[derive(Default)]
pub(super) struct DiffBook {
    previous: BTreeMap<String, BTreeMap<String, Item>>,
    pub capacity_hit: bool,
}

impl DiffBook {
    /// Failed/incomplete snapshots never replace a known baseline or imply removals.
    pub fn apply(&mut self, mut snapshot: Snapshot) -> Vec<SecurityEvent> {
        if !snapshot.errors.is_empty() && !snapshot.partial_entries {
            return Vec::new();
        }
        if let Some(previous) = self.previous.get(&snapshot.scope) {
            for (key, item) in &mut snapshot.items {
                if item.value == "configuration=unknown"
                    && let Some(old) = previous.get(key)
                {
                    *item = old.clone();
                }
            }
        }
        let previous_count = self.previous.get(&snapshot.scope).map_or(0, BTreeMap::len);
        let total = self.previous.values().map(BTreeMap::len).sum::<usize>();
        if (!self.previous.contains_key(&snapshot.scope) && self.previous.len() >= 128)
            || total.saturating_sub(previous_count).saturating_add(snapshot.items.len()) > 16384
        {
            self.capacity_hit = true;
            return Vec::new();
        }
        let previous = self.previous.insert(snapshot.scope, snapshot.items.clone());
        let Some(previous) = previous else {
            return Vec::new();
        };
        let mut events = Vec::new();
        for (key, item) in &snapshot.items {
            let old = previous.get(key);
            if old == Some(item) {
                continue;
            }
            if old.is_some_and(|item| item.value == "configuration=unknown") {
                continue;
            }
            let mut e = SecurityEvent::new(snapshot.kind, key, snapshot.origin);
            e.before = old.map(|x| x.value.clone());
            e.after = Some(item.value.clone());
            e.related_image = item.image.clone();
            e.flags = item.flags.clone();
            e.flags.push(if old.is_some() { SecurityFlag::Updated } else { SecurityFlag::Added });
            if snapshot.kind == SecurityEventKind::ProtectionChanged {
                if item.value == "disabled" {
                    e.flags.push(SecurityFlag::Disabled);
                }
                if item.value == "enabled" {
                    e.flags.push(SecurityFlag::Enabled);
                }
            } else {
                e.flags.push(SecurityFlag::Autorun);
            }
            e.bound();
            events.push(e);
        }
        for (key, item) in &previous {
            if snapshot.items.contains_key(key) {
                continue;
            }
            let mut e = SecurityEvent::new(snapshot.kind, key, snapshot.origin);
            e.before = Some(item.value.clone());
            e.related_image = item.image.clone();
            e.flags = vec![SecurityFlag::Removed];
            e.bound();
            events.push(e);
        }
        events
    }
}

pub(super) fn broad_exclusion(text: &str) -> bool {
    let s = text.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    matches!(
        s.as_str(),
        "*" | "*.*"
            | "\\"
            | "c:"
            | "c:\\"
            | "%systemdrive%"
            | "%systemdrive%\\"
            | "%userprofile%"
            | "%temp%"
            | "%tmp%"
            | "exe"
            | ".exe"
            | "dll"
            | ".dll"
            | "ps1"
            | ".ps1"
    ) || s.ends_with(":\\*")
        || s.ends_with("\\users")
        || s.ends_with("\\users\\*")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snap(value: Option<&str>) -> Snapshot {
        let mut s = Snapshot::new("run", SecurityOrigin::RegistrySnapshot, SecurityEventKind::PersistenceChanged);
        if let Some(value) = value {
            s.insert("entry".into(), Item { value: value.into(), image: None, flags: vec![] });
        }
        s
    }
    #[test]
    fn first_baseline_is_quiet_then_add_change_remove_are_explicit() {
        let mut b = DiffBook::default();
        assert!(b.apply(snap(None)).is_empty());
        assert!(b.apply(snap(Some("a")))[0].has(SecurityFlag::Added));
        let changed = b.apply(snap(Some("b")));
        assert_eq!(changed[0].before.as_deref(), Some("a"));
        assert!(changed[0].has(SecurityFlag::Updated));
        assert!(b.apply(snap(None))[0].has(SecurityFlag::Removed));
    }
    #[test]
    fn partial_read_never_erases_baseline_or_synthesizes_deletions() {
        let mut b = DiffBook::default();
        b.apply(snap(Some("a")));
        let mut failed = snap(None);
        failed.errors.push("access_denied".into());
        assert!(b.apply(failed).is_empty());
        assert!(b.apply(snap(Some("a"))).is_empty());
        let mut restarted = DiffBook::default();
        assert!(restarted.apply(snap(Some("b"))).is_empty());
    }
    #[test]
    fn broad_exclusions_are_scoped_not_substrings() {
        for p in ["C:\\", "C:/*", "*", "%TEMP%", ".exe"] {
            assert!(broad_exclusion(p), "{p}");
        }
        assert!(!broad_exclusion(r"C:\Tools\example.exe"));
        assert!(!broad_exclusion(r"C:\Users\Jane\Tool\cache"));
    }
    #[test]
    fn per_member_configuration_failures_preserve_known_state_without_hiding_other_changes() {
        let mut b = DiffBook::default();
        let mut first = snap(Some("a"));
        first.partial_entries = true;
        first.errors.push("one other service unavailable".into());
        assert!(b.apply(first).is_empty());
        let mut unknown = snap(Some("configuration=unknown"));
        unknown.partial_entries = true;
        unknown.errors.push("configuration unavailable".into());
        assert!(b.apply(unknown).is_empty());
        let mut changed = snap(Some("b"));
        changed.partial_entries = true;
        changed.errors.push("one other service unavailable".into());
        let events = b.apply(changed);
        assert_eq!(events[0].before.as_deref(), Some("a"));
        assert!(events[0].has(SecurityFlag::Updated));
    }
}
