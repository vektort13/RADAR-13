//! The three object sets RADAR-13 can keep in the filtering engine, and how
//! long each one lives.
//!
//! Every object the crate adds (a provider, a sublayer, filters) belongs to
//! exactly one **object set**, named by [`WfpMode`]. An object set is a
//! provider key and a sublayer key that no other set uses, plus the lifetime
//! of everything in it. An [`crate::Engine`] is opened for one set
//! ([`crate::Engine::open`]) and from then on sees, adds and deletes only
//! objects of that set: "own" always means "provider key of this set".
//!
//! | set | provider key | sublayer key | session | provider, sublayer, filters |
//! |---|---|---|---|---|
//! | [`WfpMode::Dev`] | [`PROVIDER_KEY`] | [`SUBLAYER_KEY`] | dynamic | not persistent: deleted when the session ends |
//! | [`WfpMode::Installed`] | [`PROVIDER_KEY_INSTALLED`] | [`SUBLAYER_KEY_INSTALLED`] | not dynamic | persistent: kept until deleted |
//! | [`WfpMode::Lab`] | [`PROVIDER_KEY_LAB`] | [`SUBLAYER_KEY_LAB`] | not dynamic | persistent: kept until deleted |
//!
//! # Lifetime
//!
//! * **Dev** (the developer console, `radar13-service run --dev`): the
//!   session is opened with `FWPM_SESSION_FLAG_DYNAMIC`. The Base Filtering
//!   Engine (BFE) deletes every object of the session when the session ends:
//!   when the [`crate::Engine`] is dropped, or when the process exits, crashes
//!   or is killed. **Fail-open**: a dead developer service leaves no
//!   restriction behind. Measured on build 26200.9974: the filters of a
//!   killed process were gone under a millisecond after the kill.
//! * **Installed** (the Windows service): the session has no flag, and the
//!   provider, the sublayer and every filter carry their `PERSISTENT` flag
//!   (`FWPM_PROVIDER_FLAG_PERSISTENT`, `FWPM_SUBLAYER_FLAG_PERSISTENT`,
//!   `FWPM_FILTER_FLAG_PERSISTENT`, each `0x1`). BFE writes persistent objects
//!   to its store and loads them again when it starts. Closing the session
//!   removes nothing. **Fail-closed**: a restriction keeps working while the
//!   service is stopped, has crashed, or has not started yet after a boot
//!   (from the moment BFE has loaded its store). Only RADAR-13 removes it
//!   again: [`crate::Engine::set_blocked_apps`] when the policy no longer
//!   wants it, or [`crate::purge()`] (uninstall, `ctl wfp purge`).
//! * **Lab** (experiments only): the same lifetime as Installed under a third
//!   pair of keys, so that a laboratory run can measure "the process died, the
//!   block stayed" without touching an installed service's objects. Every
//!   lab run must end with [`crate::purge()`]`(WfpMode::Lab)`. A filter of this
//!   set may only name an executable under a directory called `target` (see
//!   [`lab_path_allowed`]). Measured on build 26200.9974 with
//!   `examples/wfp_persistent_lab.rs`: the process that had blocked a
//!   simulator was killed; a fresh session found its 4 filters, the provider
//!   and the sublayer, all persistent, about 50 ms after the kill, and the
//!   simulator's connect was still refused (`WSAEACCES`) at once and again one
//!   second later, until the set was purged.
//!
//! The sets never touch each other: a session of one set lists, adds and
//! deletes only objects whose provider key is its own, and a delete reads
//! the object back and checks that key first. A Dev session and the Lab (or
//! Installed) objects can exist at the same time; the lab experiment
//! `examples/wfp_persistent_lab.rs` shows it.
//!
//! # What "persistent" does and does not mean
//!
//! * Boot-time filters (`FWPM_FILTER_FLAG_BOOTTIME`, enforced by the TCP/IP
//!   driver before BFE runs) are **not** used by any set. Between the start of
//!   the network stack and the moment BFE has loaded its store, no RADAR-13
//!   restriction is in force. What Windows enforces in that interval by
//!   itself is not RADAR-13's to describe; it was not measured.
//! * A **temporary** restriction ("until 14:23") is a filter like any other;
//!   the engine knows no expiry. Its end is carried out by the service calling
//!   [`crate::Engine::set_blocked_apps`] without it. If the end passes while
//!   the service is not running, the restriction stays in force until the
//!   service runs again (fail-closed); a user interface must not promise the
//!   exact end time in that case.
//! * Persistence across a restart of BFE and across a reboot is Microsoft's
//!   documented behaviour of the `PERSISTENT` flags. Neither was performed in
//!   the lab (that would disturb the owner's computer); the lab experiment
//!   proves survival of the session and of the process that created the
//!   objects, nothing more.
//! * Anyone who may write to the engine (an elevated administrator, a
//!   service running as SYSTEM, another security product) can delete or add
//!   objects under RADAR-13's keys while the service is not looking. The
//!   service sees that only when it reads the store again: the drift report
//!   of [`crate::Engine::set_blocked_apps`] (see the [`crate::blockset`]
//!   module).
//!
//! # Constants and why
//!
//! * The six keys are random GUIDs fixed for the lifetime of the product, so
//!   that leftovers can always be recognised and purged; they differ from each
//!   other and from every built-in sublayer (pinned by unit tests).
//! * Sublayer weights: Dev [`SUBLAYER_WEIGHT`] (`0x9113`), Installed
//!   [`SUBLAYER_WEIGHT_INSTALLED`] (`0x9110`), Lab [`SUBLAYER_WEIGHT_LAB`]
//!   (`0x9120`). All three lie above the Windows Firewall sublayers (0 to 9
//!   on build 26200) and the universal sublayer (`0x8000`), so a drop that
//!   RADAR-13 and the system firewall would both cause is attributed to the
//!   RADAR-13 filter. They are distinct so that the order between two sets is
//!   one RADAR-13 chose rather than whatever the engine does with equal
//!   weights. That order only decides which filter a drop names when two
//!   sets block the same program; a block in any set blocks.

use std::fmt;

use serde::{Deserialize, Serialize};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER_FLAG_NONE, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER_FLAGS, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER_FLAG_PERSISTENT,
};

use crate::guid::{
    Guid, PROVIDER_KEY, PROVIDER_KEY_INSTALLED, PROVIDER_KEY_LAB, PROVIDER_NAME, PROVIDER_NAME_INSTALLED,
    PROVIDER_NAME_LAB, SUBLAYER_KEY, SUBLAYER_KEY_INSTALLED, SUBLAYER_KEY_LAB, SUBLAYER_NAME, SUBLAYER_NAME_INSTALLED,
    SUBLAYER_NAME_LAB, SUBLAYER_WEIGHT, SUBLAYER_WEIGHT_INSTALLED, SUBLAYER_WEIGHT_LAB,
};

/// Which object set an [`crate::Engine`] works on. See the
/// [module documentation](self) for keys, lifetimes and limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpMode {
    /// The developer console: a dynamic session whose objects end with it
    /// (fail-open), under [`PROVIDER_KEY`] and [`SUBLAYER_KEY`].
    Dev,
    /// The installed Windows service: persistent objects under
    /// [`PROVIDER_KEY_INSTALLED`] and [`SUBLAYER_KEY_INSTALLED`]
    /// (fail-closed).
    Installed,
    /// Laboratory runs only: persistent objects under [`PROVIDER_KEY_LAB`]
    /// and [`SUBLAYER_KEY_LAB`], for RADAR-13's own test executables.
    Lab,
}

/// Session flags of a persistent set: none (in particular not dynamic).
const PERSISTENT_SET_SESSION_FLAGS: u32 = 0;

impl WfpMode {
    /// The three sets, Dev first.
    pub const ALL: [WfpMode; 3] = [WfpMode::Dev, WfpMode::Installed, WfpMode::Lab];

    /// Key of the provider that marks every object of this set.
    pub const fn provider_key(self) -> Guid {
        match self {
            WfpMode::Dev => PROVIDER_KEY,
            WfpMode::Installed => PROVIDER_KEY_INSTALLED,
            WfpMode::Lab => PROVIDER_KEY_LAB,
        }
    }

    /// Key of the sublayer that holds every filter of this set.
    pub const fn sublayer_key(self) -> Guid {
        match self {
            WfpMode::Dev => SUBLAYER_KEY,
            WfpMode::Installed => SUBLAYER_KEY_INSTALLED,
            WfpMode::Lab => SUBLAYER_KEY_LAB,
        }
    }

    /// Display name of the provider (and of the session), as
    /// `netsh wfp show state` shows it.
    pub const fn provider_name(self) -> &'static str {
        match self {
            WfpMode::Dev => PROVIDER_NAME,
            WfpMode::Installed => PROVIDER_NAME_INSTALLED,
            WfpMode::Lab => PROVIDER_NAME_LAB,
        }
    }

    /// Display name of the sublayer.
    pub const fn sublayer_name(self) -> &'static str {
        match self {
            WfpMode::Dev => SUBLAYER_NAME,
            WfpMode::Installed => SUBLAYER_NAME_INSTALLED,
            WfpMode::Lab => SUBLAYER_NAME_LAB,
        }
    }

    /// Weight requested for the sublayer (see *Constants and why* in the
    /// [module documentation](self)).
    pub const fn sublayer_weight(self) -> u16 {
        match self {
            WfpMode::Dev => SUBLAYER_WEIGHT,
            WfpMode::Installed => SUBLAYER_WEIGHT_INSTALLED,
            WfpMode::Lab => SUBLAYER_WEIGHT_LAB,
        }
    }

    /// Whether the objects of this set outlive the session that added them
    /// (Installed and Lab).
    pub const fn is_persistent(self) -> bool {
        !matches!(self, WfpMode::Dev)
    }

    /// The set whose provider key is `key`, if it is one of RADAR-13's three.
    pub fn of_provider(key: Guid) -> Option<WfpMode> {
        WfpMode::ALL.into_iter().find(|mode| mode.provider_key() == key)
    }

    /// Lower-case name: `dev`, `installed` or `lab` (the serialised form).
    pub const fn as_str(self) -> &'static str {
        match self {
            WfpMode::Dev => "dev",
            WfpMode::Installed => "installed",
            WfpMode::Lab => "lab",
        }
    }

    /// `FWPM_SESSION0::flags`: dynamic for Dev, nothing for the persistent sets.
    pub(crate) const fn session_flags(self) -> u32 {
        if self.is_persistent() { PERSISTENT_SET_SESSION_FLAGS } else { FWPM_SESSION_FLAG_DYNAMIC }
    }

    /// `FWPM_PROVIDER0::flags`: persistent for the persistent sets.
    pub(crate) const fn provider_flags(self) -> u32 {
        if self.is_persistent() { FWPM_PROVIDER_FLAG_PERSISTENT } else { 0 }
    }

    /// `FWPM_SUBLAYER0::flags`: persistent for the persistent sets.
    pub(crate) const fn sublayer_flags(self) -> u32 {
        if self.is_persistent() { FWPM_SUBLAYER_FLAG_PERSISTENT } else { 0 }
    }

    /// `FWPM_FILTER0::flags`: persistent for the persistent sets. Never
    /// boot-time and never `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, so a permit
    /// stays a soft permit in every set.
    pub(crate) const fn filter_flags(self) -> FWPM_FILTER_FLAGS {
        if self.is_persistent() { FWPM_FILTER_FLAG_PERSISTENT } else { FWPM_FILTER_FLAG_NONE }
    }

    /// Description of a session of this set (shown by `netsh wfp show state`).
    pub(crate) const fn session_description(self) -> &'static str {
        match self {
            WfpMode::Dev => "RADAR-13 dynamic session: its objects are removed when it ends",
            WfpMode::Installed => "RADAR-13 service session: its objects are persistent until RADAR-13 deletes them",
            WfpMode::Lab => "RADAR-13 lab session: persistent test objects, purged by the run that made them",
        }
    }
}

impl fmt::Display for WfpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the Lab set may name the executable at this NT path: the path,
/// compared without regard to ASCII case, has a directory component called
/// `target` (`...\target\...`), the build output directory of the
/// repository where RADAR-13's own test executables live.
///
/// A seatbelt against mistakes, **not** a security boundary: any program
/// copied into a directory of that name passes. The other sets accept every
/// path.
pub fn lab_path_allowed(nt_path: &str) -> bool {
    nt_path.to_ascii_lowercase().contains("\\target\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
    };

    #[test]
    fn the_three_sets_use_six_different_keys() {
        let mut keys = Vec::new();
        for mode in WfpMode::ALL {
            keys.push(mode.provider_key());
            keys.push(mode.sublayer_key());
        }
        for (index, key) in keys.iter().enumerate() {
            assert!(!key.is_zero(), "{key}");
            for other in keys.iter().skip(index + 1) {
                assert_ne!(key, other);
            }
        }
        // Dev keeps the keys the crate has always used.
        assert_eq!(WfpMode::Dev.provider_key(), PROVIDER_KEY);
        assert_eq!(WfpMode::Dev.sublayer_key(), SUBLAYER_KEY);
        assert_eq!(WfpMode::Installed.provider_key().to_string(), "8463bdeb-126f-470d-9c03-96c5fb39b8c7");
        assert_eq!(WfpMode::Installed.sublayer_key().to_string(), "d9722ec4-ee78-4f09-bf2b-9c642cc322ca");
        assert_eq!(WfpMode::Lab.provider_key().to_string(), "7aa61ea2-fa0e-4859-b245-3106c1e3a3af");
        assert_eq!(WfpMode::Lab.sublayer_key().to_string(), "cfa62f74-9117-40e3-92a2-96566804622b");
    }

    #[test]
    fn no_key_collides_with_a_builtin_sublayer_or_provider() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform as wfp;
        for builtin in [
            wfp::FWPM_SUBLAYER_UNIVERSAL,
            wfp::FWPM_SUBLAYER_MPSSVC_WF,
            wfp::FWPM_SUBLAYER_MPSSVC_WSH,
            wfp::FWPM_SUBLAYER_MPSSVC_QUARANTINE,
            wfp::FWPM_SUBLAYER_INSPECTION,
            wfp::FWPM_PROVIDER_MPSSVC_WF,
            wfp::FWPM_PROVIDER_MPSSVC_WSH,
        ] {
            for mode in WfpMode::ALL {
                assert_ne!(mode.provider_key().to_windows(), builtin, "{mode}");
                assert_ne!(mode.sublayer_key().to_windows(), builtin, "{mode}");
            }
        }
    }

    #[test]
    fn a_provider_key_names_its_set_and_nothing_else_does() {
        for mode in WfpMode::ALL {
            assert_eq!(WfpMode::of_provider(mode.provider_key()), Some(mode));
            assert_eq!(WfpMode::of_provider(mode.sublayer_key()), None);
        }
        assert_eq!(WfpMode::of_provider(Guid(0)), None);
        assert_eq!(WfpMode::of_provider(Guid(0x1234)), None);
    }

    #[test]
    fn dev_is_dynamic_and_never_persistent() {
        let dev = WfpMode::Dev;
        assert!(!dev.is_persistent());
        assert_eq!(dev.session_flags(), FWPM_SESSION_FLAG_DYNAMIC);
        assert_eq!(dev.session_flags(), 1);
        assert_eq!(dev.provider_flags(), 0);
        assert_eq!(dev.sublayer_flags(), 0);
        assert_eq!(dev.filter_flags(), FWPM_FILTER_FLAG_NONE);
        assert_eq!(dev.filter_flags().0, 0);
    }

    #[test]
    fn the_persistent_sets_use_a_plain_session_and_persistent_objects_only() {
        for mode in [WfpMode::Installed, WfpMode::Lab] {
            assert!(mode.is_persistent());
            assert_eq!(mode.session_flags(), 0, "{mode}: not dynamic, nothing else");
            assert_eq!(mode.session_flags() & FWPM_SESSION_FLAG_DYNAMIC, 0);
            assert_eq!(mode.provider_flags(), FWPM_PROVIDER_FLAG_PERSISTENT);
            assert_eq!(mode.provider_flags(), 1);
            assert_eq!(mode.sublayer_flags(), FWPM_SUBLAYER_FLAG_PERSISTENT);
            assert_eq!(mode.sublayer_flags(), 1);
            assert_eq!(mode.filter_flags(), FWPM_FILTER_FLAG_PERSISTENT);
            assert_eq!(mode.filter_flags().0, 1);
        }
    }

    #[test]
    fn no_set_uses_boot_time_filters_or_hard_permits() {
        for mode in WfpMode::ALL {
            assert_eq!(mode.filter_flags().0 & FWPM_FILTER_FLAG_BOOTTIME.0, 0, "{mode}");
            assert_eq!(mode.filter_flags().0 & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0, 0, "{mode}");
        }
    }

    #[test]
    fn names_weights_and_descriptions() {
        assert_eq!(WfpMode::Dev.provider_name(), "RADAR-13");
        assert_eq!(WfpMode::Dev.sublayer_name(), "RADAR-13 application rules");
        assert_eq!(WfpMode::Dev.sublayer_weight(), 0x9113);
        assert_eq!(WfpMode::Installed.sublayer_weight(), 0x9110);
        assert_eq!(WfpMode::Lab.sublayer_weight(), 0x9120);
        let weights: std::collections::BTreeSet<u16> = WfpMode::ALL.into_iter().map(WfpMode::sublayer_weight).collect();
        assert_eq!(weights.len(), 3, "the sets never ask for one weight");
        assert!(weights.iter().all(|weight| *weight > 0x8000), "above the universal sublayer");
        let names: std::collections::BTreeSet<&str> =
            WfpMode::ALL.into_iter().flat_map(|mode| [mode.provider_name(), mode.sublayer_name()]).collect();
        assert_eq!(names.len(), 6);
        for mode in WfpMode::ALL {
            assert!(mode.provider_name().starts_with("RADAR-13"), "{mode}");
            assert!(mode.session_description().starts_with("RADAR-13"), "{mode}");
            assert!(mode.sublayer_name().encode_utf16().count() <= crate::MAX_NAME_UNITS);
        }
        assert!(WfpMode::Dev.session_description().contains("removed when it ends"));
    }

    #[test]
    fn serialised_and_displayed_names() {
        assert_eq!(serde_json::to_string(&WfpMode::ALL).unwrap(), r#"["dev","installed","lab"]"#);
        assert_eq!(serde_json::from_str::<WfpMode>(r#""lab""#).unwrap(), WfpMode::Lab);
        for mode in WfpMode::ALL {
            assert_eq!(mode.to_string(), mode.as_str());
        }
    }

    #[test]
    fn the_lab_set_names_only_executables_under_a_target_directory() {
        assert!(lab_path_allowed(r"\device\harddiskvolume3\work\radar-13\target\debug\r13-sim.exe"));
        assert!(lab_path_allowed(r"\device\harddiskvolume3\work\radar-13\TARGET\tmp\copy.exe"));
        for refused in [
            r"\device\harddiskvolume3\windows\system32\svchost.exe",
            r"\device\harddiskvolume3\program files\browser\browser.exe",
            r"\device\harddiskvolume3\work\targets\x.exe",
            r"\device\harddiskvolume3\work\mytarget\x.exe",
            r"\device\harddiskvolume3\work\target.exe",
            "",
        ] {
            assert!(!lab_path_allowed(refused), "{refused}");
        }
    }
}
