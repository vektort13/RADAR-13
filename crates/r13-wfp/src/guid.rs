//! GUID value type and the fixed identifiers of the objects RADAR-13 owns in
//! the Windows Filtering Platform.
//!
//! There are three pairs of keys, one per object set ([`crate::WfpMode`]):
//! the developer console's dynamic objects ([`PROVIDER_KEY`],
//! [`SUBLAYER_KEY`]), the installed service's persistent objects
//! ([`PROVIDER_KEY_INSTALLED`], [`SUBLAYER_KEY_INSTALLED`]) and the
//! laboratory's persistent objects ([`PROVIDER_KEY_LAB`],
//! [`SUBLAYER_KEY_LAB`]). The [`crate::mode`] module says why.

use std::fmt;

use serde::{Serialize, Serializer};

/// A GUID, stored as the 128-bit number whose hexadecimal digits are the
/// canonical text form read left to right
/// (`7ba44c69-31ed-46c6-86c5-084e07f37855` is `0x7ba44c69_31ed_46c6_86c5_084e07f37855`).
///
/// The crate uses its own type instead of exposing `windows::core::GUID` so
/// that callers do not have to depend on the same version of the `windows`
/// crate. Formats (and serialises) as lower-case `8-4-4-4-12` hex without
/// braces.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid(pub u128);

impl Guid {
    /// Wraps the 128-bit value.
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }

    /// The 128-bit value.
    pub const fn as_u128(self) -> u128 {
        self.0
    }

    /// The all-zero GUID, which WFP treats as "not specified".
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub(crate) const fn to_windows(self) -> windows::core::GUID {
        windows::core::GUID::from_u128(self.0)
    }

    pub(crate) const fn from_windows(guid: &windows::core::GUID) -> Self {
        Self(guid.to_u128())
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            (v >> 96) as u32,
            (v >> 80) as u16,
            (v >> 64) as u16,
            (v >> 48) as u16,
            v & 0xffff_ffff_ffff
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Key of the WFP provider that marks every object of the developer
/// console's dynamic set ([`crate::WfpMode::Dev`]):
/// `7ba44c69-31ed-46c6-86c5-084e07f37855`.
///
/// "Own filter" of a Dev engine means "a filter whose provider key is this
/// GUID". The value is fixed for the lifetime of the product so that leftovers
/// can always be recognised.
pub const PROVIDER_KEY: Guid = Guid(0x7ba44c69_31ed_46c6_86c5_084e07f37855);

/// Key of the WFP sublayer that holds every filter of the Dev set:
/// `418747af-ec28-4563-ba5e-66ac78556e39`.
pub const SUBLAYER_KEY: Guid = Guid(0x418747af_ec28_4563_ba5e_66ac78556e39);

/// Key of the provider of the installed service's persistent objects
/// ([`crate::WfpMode::Installed`]): `8463bdeb-126f-470d-9c03-96c5fb39b8c7`.
pub const PROVIDER_KEY_INSTALLED: Guid = Guid(0x8463bdeb_126f_470d_9c03_96c5fb39b8c7);

/// Key of the sublayer of the installed service's persistent filters:
/// `d9722ec4-ee78-4f09-bf2b-9c642cc322ca`.
pub const SUBLAYER_KEY_INSTALLED: Guid = Guid(0xd9722ec4_ee78_4f09_bf2b_9c642cc322ca);

/// Key of the provider of the laboratory's persistent objects
/// ([`crate::WfpMode::Lab`]): `7aa61ea2-fa0e-4859-b245-3106c1e3a3af`.
pub const PROVIDER_KEY_LAB: Guid = Guid(0x7aa61ea2_fa0e_4859_b245_3106c1e3a3af);

/// Key of the sublayer of the laboratory's persistent filters:
/// `cfa62f74-9117-40e3-92a2-96566804622b`.
pub const SUBLAYER_KEY_LAB: Guid = Guid(0xcfa62f74_9117_40e3_92a2_96566804622b);

/// Display name of the Dev provider, as shown by `netsh wfp show state`.
pub const PROVIDER_NAME: &str = "RADAR-13";

/// Display name of the Dev sublayer.
pub const SUBLAYER_NAME: &str = "RADAR-13 application rules";

/// Display name of the installed service's provider.
pub const PROVIDER_NAME_INSTALLED: &str = "RADAR-13 (installed service)";

/// Display name of the installed service's sublayer.
pub const SUBLAYER_NAME_INSTALLED: &str = "RADAR-13 application rules (persistent)";

/// Display name of the laboratory's provider.
pub const PROVIDER_NAME_LAB: &str = "RADAR-13 lab (persistent test objects)";

/// Display name of the laboratory's sublayer.
pub const SUBLAYER_NAME_LAB: &str = "RADAR-13 lab rules (persistent, test executables only)";

/// Weight (priority) *requested* for the RADAR-13 sublayer among the
/// sublayers of a layer: `0x9113` (37139).
///
/// Sublayers are evaluated from the highest weight to the lowest. The value
/// only decides *which filter is reported* when several sublayers would block
/// the same traffic; it cannot make a RADAR-13 `Permit` win over a `Block` of
/// another sublayer (see the crate-level documentation on arbitration).
///
/// The value sits above the Windows Firewall family of sublayers (weights
/// 0 to 9 on Windows 11 26200) and above the universal sublayer (`0x8000`),
/// so when both RADAR-13 and the system firewall would block an attempt the
/// drop is attributed to the RADAR-13 filter.
///
/// It is a request, not a guarantee: sublayer weights are unique, and when
/// the requested weight is already taken the engine assigns the next free
/// higher one (observed on Windows 11 26200: a request for `0x8000`, the
/// universal sublayer's weight, came back as `0x8002`). The weight actually
/// in force is reported by [`crate::Engine::sublayer_weights`].
///
/// This is the Dev sublayer's weight; the persistent sets ask for
/// [`SUBLAYER_WEIGHT_INSTALLED`] and [`SUBLAYER_WEIGHT_LAB`] (see the
/// [`crate::mode`] module).
pub const SUBLAYER_WEIGHT: u16 = 0x9113;

/// Weight requested for the installed service's sublayer: `0x9110` (37136).
/// Same reasoning as [`SUBLAYER_WEIGHT`]; distinct from it so that the sets
/// never ask for one weight.
pub const SUBLAYER_WEIGHT_INSTALLED: u16 = 0x9110;

/// Weight requested for the laboratory's sublayer: `0x9120` (37152).
pub const SUBLAYER_WEIGHT_LAB: u16 = 0x9120;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_canonical_lower_case() {
        assert_eq!(PROVIDER_KEY.to_string(), "7ba44c69-31ed-46c6-86c5-084e07f37855");
        assert_eq!(SUBLAYER_KEY.to_string(), "418747af-ec28-4563-ba5e-66ac78556e39");
        assert_eq!(Guid(0).to_string(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(Guid(u128::MAX).to_string(), "ffffffff-ffff-ffff-ffff-ffffffffffff");
        // Leading zeros of every group are kept.
        assert_eq!(Guid(0x0000000a_000b_000c_000d_00000000000e).to_string(), "0000000a-000b-000c-000d-00000000000e");
    }

    #[test]
    fn debug_wraps_display() {
        assert_eq!(format!("{:?}", Guid(1)), "Guid(00000000-0000-0000-0000-000000000001)");
    }

    #[test]
    fn own_keys_are_distinct_and_not_zero() {
        assert_ne!(PROVIDER_KEY, SUBLAYER_KEY);
        assert!(!PROVIDER_KEY.is_zero());
        assert!(!SUBLAYER_KEY.is_zero());
        assert!(Guid(0).is_zero());
    }

    #[test]
    fn own_keys_do_not_collide_with_builtin_sublayers() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform as wfp;
        for builtin in [
            wfp::FWPM_SUBLAYER_UNIVERSAL,
            wfp::FWPM_SUBLAYER_MPSSVC_WF,
            wfp::FWPM_SUBLAYER_MPSSVC_WSH,
            wfp::FWPM_SUBLAYER_MPSSVC_QUARANTINE,
            wfp::FWPM_SUBLAYER_INSPECTION,
        ] {
            assert_ne!(SUBLAYER_KEY.to_windows(), builtin);
            assert_ne!(PROVIDER_KEY.to_windows(), builtin);
        }
    }

    #[test]
    fn windows_round_trip_keeps_field_layout() {
        let g = PROVIDER_KEY.to_windows();
        assert_eq!(g.data1, 0x7ba44c69);
        assert_eq!(g.data2, 0x31ed);
        assert_eq!(g.data3, 0x46c6);
        assert_eq!(g.data4, [0x86, 0xc5, 0x08, 0x4e, 0x07, 0xf3, 0x78, 0x55]);
        assert_eq!(Guid::from_windows(&g), PROVIDER_KEY);
        assert_eq!(Guid::from_u128(PROVIDER_KEY.as_u128()), PROVIDER_KEY);
    }

    #[test]
    fn serialises_as_string() {
        assert_eq!(serde_json::to_string(&SUBLAYER_KEY).unwrap(), "\"418747af-ec28-4563-ba5e-66ac78556e39\"");
    }

    #[test]
    fn names_are_the_documented_ones() {
        assert_eq!(PROVIDER_NAME, "RADAR-13");
        assert_eq!(SUBLAYER_NAME, "RADAR-13 application rules");
        assert_eq!(PROVIDER_NAME_INSTALLED, "RADAR-13 (installed service)");
        assert_eq!(PROVIDER_NAME_LAB, "RADAR-13 lab (persistent test objects)");
    }

    #[test]
    fn persistent_keys_have_the_documented_values() {
        assert_eq!(PROVIDER_KEY_INSTALLED.to_string(), "8463bdeb-126f-470d-9c03-96c5fb39b8c7");
        assert_eq!(SUBLAYER_KEY_INSTALLED.to_string(), "d9722ec4-ee78-4f09-bf2b-9c642cc322ca");
        assert_eq!(PROVIDER_KEY_LAB.to_string(), "7aa61ea2-fa0e-4859-b245-3106c1e3a3af");
        assert_eq!(SUBLAYER_KEY_LAB.to_string(), "cfa62f74-9117-40e3-92a2-96566804622b");
        assert_eq!((SUBLAYER_WEIGHT_INSTALLED, SUBLAYER_WEIGHT_LAB), (0x9110, 0x9120));
    }
}
