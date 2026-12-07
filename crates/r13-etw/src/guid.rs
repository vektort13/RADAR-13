//! A plain GUID value type, independent of the Windows bindings.

use std::fmt;

/// A 128-bit GUID.
///
/// The value is stored in *textual* order: `Guid::from_u128(0x8C416C79_D49B_4F01_A467_E56D3AA8234C)`
/// is the GUID that prints as `8c416c79-d49b-4f01-a467-e56d3aa8234c`.
///
/// Guarantees: construction, parsing, formatting and comparison are pure and
/// never fail on any 128-bit value. Limits: no version/variant validation is
/// done; any 128 bits are a valid `Guid`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid(u128);

/// Why a string could not be parsed as a GUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuidParseError {
    /// The text is not 36 characters (38 with braces).
    BadLength,
    /// A hyphen is missing at position 8, 13, 18 or 23.
    BadSeparator,
    /// A character that is not a hexadecimal digit.
    BadDigit,
}

impl fmt::Display for GuidParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GuidParseError::BadLength => "a GUID must be 36 characters (optionally in braces)",
            GuidParseError::BadSeparator => "a GUID must have hyphens at positions 8, 13, 18 and 23",
            GuidParseError::BadDigit => "a GUID may contain only hexadecimal digits and hyphens",
        })
    }
}

impl std::error::Error for GuidParseError {}

impl Guid {
    /// The all-zero GUID.
    pub const ZERO: Guid = Guid(0);

    /// Builds a GUID from its textual-order 128-bit value.
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }

    /// The textual-order 128-bit value.
    pub const fn to_u128(self) -> u128 {
        self.0
    }

    /// Builds a GUID from the 16 bytes of the Windows in-memory layout
    /// (`Data1` little-endian `u32`, `Data2` and `Data3` little-endian `u16`,
    /// `Data4` eight bytes as they are). This is the layout of a GUID inside
    /// an ETW payload.
    pub const fn from_le_bytes(b: [u8; 16]) -> Self {
        let data1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u128;
        let data2 = u16::from_le_bytes([b[4], b[5]]) as u128;
        let data3 = u16::from_le_bytes([b[6], b[7]]) as u128;
        let data4 = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]) as u128;
        Self((data1 << 96) | (data2 << 80) | (data3 << 64) | data4)
    }

    /// The 16 bytes of the Windows in-memory layout; inverse of [`Guid::from_le_bytes`].
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let data1 = ((self.0 >> 96) as u32).to_le_bytes();
        let data2 = ((self.0 >> 80) as u16).to_le_bytes();
        let data3 = ((self.0 >> 64) as u16).to_le_bytes();
        let data4 = (self.0 as u64).to_be_bytes();
        [
            data1[0], data1[1], data1[2], data1[3], data2[0], data2[1], data3[0], data3[1], data4[0], data4[1],
            data4[2], data4[3], data4[4], data4[5], data4[6], data4[7],
        ]
    }

    /// Parses `8c416c79-d49b-4f01-a467-e56d3aa8234c`, in either letter case,
    /// optionally wrapped in `{}`. Surrounding whitespace is not accepted.
    pub fn parse(text: &str) -> Result<Self, GuidParseError> {
        let bytes = text.as_bytes();
        let inner = match bytes {
            [b'{', inner @ .., b'}'] => inner,
            other => other,
        };
        if inner.len() != 36 {
            return Err(GuidParseError::BadLength);
        }
        let mut value: u128 = 0;
        for (index, &byte) in inner.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return Err(GuidParseError::BadSeparator);
                }
                continue;
            }
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(GuidParseError::BadDigit),
            };
            value = (value << 4) | digit as u128;
        }
        Ok(Self(value))
    }
}

impl fmt::Display for Guid {
    /// Lower-case, hyphenated, without braces.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            (v >> 96) as u32,
            (v >> 80) as u16,
            (v >> 64) as u16,
            (v >> 48) as u16,
            v & 0xFFFF_FFFF_FFFF
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

impl std::str::FromStr for Guid {
    type Err = GuidParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Guid::parse(s)
    }
}

impl From<windows::core::GUID> for Guid {
    fn from(g: windows::core::GUID) -> Self {
        Self(g.to_u128())
    }
}

impl From<Guid> for windows::core::GUID {
    fn from(g: Guid) -> Self {
        windows::core::GUID::from_u128(g.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIN32K: u128 = 0x8C416C79_D49B_4F01_A467_E56D3AA8234C;

    #[test]
    fn display_is_lowercase_hyphenated() {
        assert_eq!(Guid::from_u128(WIN32K).to_string(), "8c416c79-d49b-4f01-a467-e56d3aa8234c");
        assert_eq!(Guid::ZERO.to_string(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(format!("{:?}", Guid::ZERO), "Guid(00000000-0000-0000-0000-000000000000)");
    }

    #[test]
    fn parse_accepts_case_and_braces() {
        let expected = Guid::from_u128(WIN32K);
        assert_eq!(Guid::parse("8C416C79-D49B-4F01-A467-E56D3AA8234C"), Ok(expected));
        assert_eq!(Guid::parse("{8c416c79-d49b-4f01-a467-e56d3aa8234c}"), Ok(expected));
        assert_eq!("8c416c79-d49b-4f01-a467-e56d3aa8234c".parse::<Guid>(), Ok(expected));
    }

    #[test]
    fn parse_rejects_malformed_text() {
        assert_eq!(Guid::parse(""), Err(GuidParseError::BadLength));
        assert_eq!(Guid::parse("8c416c79-d49b-4f01-a467-e56d3aa8234"), Err(GuidParseError::BadLength));
        assert_eq!(Guid::parse(" 8c416c79-d49b-4f01-a467-e56d3aa8234c"), Err(GuidParseError::BadLength));
        assert_eq!(Guid::parse("{8c416c79-d49b-4f01-a467-e56d3aa8234c"), Err(GuidParseError::BadLength));
        assert_eq!(Guid::parse("8c416c79xd49b-4f01-a467-e56d3aa8234c"), Err(GuidParseError::BadSeparator));
        assert_eq!(Guid::parse("8c416c7g-d49b-4f01-a467-e56d3aa8234c"), Err(GuidParseError::BadDigit));
        assert_eq!(Guid::parse("8c416c79-d49b-4f01-a467-e56d3aa8234é"), Err(GuidParseError::BadLength));
        assert_eq!(Guid::parse("8c416c79-d49b-4f01-a467-e56d3aa823-c"), Err(GuidParseError::BadDigit));
    }

    #[test]
    fn le_bytes_round_trip_matches_windows_layout() {
        let g = Guid::from_u128(WIN32K);
        let bytes = g.to_le_bytes();
        assert_eq!(
            bytes,
            [0x79, 0x6C, 0x41, 0x8C, 0x9B, 0xD4, 0x01, 0x4F, 0xA4, 0x67, 0xE5, 0x6D, 0x3A, 0xA8, 0x23, 0x4C]
        );
        assert_eq!(Guid::from_le_bytes(bytes), g);
    }

    #[test]
    fn converts_to_and_from_windows_guid() {
        let g = Guid::from_u128(WIN32K);
        let w: windows::core::GUID = g.into();
        assert_eq!(w.data1, 0x8C41_6C79);
        assert_eq!(w.data2, 0xD49B);
        assert_eq!(w.data3, 0x4F01);
        assert_eq!(w.data4, [0xA4, 0x67, 0xE5, 0x6D, 0x3A, 0xA8, 0x23, 0x4C]);
        assert_eq!(Guid::from(w), g);
    }
}
