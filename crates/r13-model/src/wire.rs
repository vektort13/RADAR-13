//! Rules of the JSON form that every implementation of the protocol must follow.
//!
//! * A message or journal record is one JSON **object**. Arrays, strings and
//!   numbers at the top level are refused, including the positional array
//!   form that some JSON libraries accept for tagged types.
//! * Every JSON number of the model is an integer at or below
//!   [`MAX_SAFE_JSON_INT`], so a JavaScript reader keeps it exact. This holds
//!   by construction for sequence numbers, request ids, policy versions, rule
//!   ids, the service generation and Unix milliseconds.
//! * A 64-bit value that can exceed the bound travels as a canonical decimal
//!   string ([`u64_decimal`]): a process creation time (FILETIME) and a
//!   monotonic nanosecond counter.
//! * The serialised text of a journal record is the input of its hash. Any
//!   change to how a type reachable from `RecordBody` serialises invalidates
//!   existing journals and needs a new `JOURNAL_SCHEMA`.

/// Largest integer a JavaScript `Number` represents exactly: 2^53 - 1.
pub const MAX_SAFE_JSON_INT: u64 = (1 << 53) - 1;

/// Serde adapter: a `u64` as a canonical decimal string.
///
/// Canonical means ASCII digits only, no sign, no leading zero (`"0"` itself
/// excepted) and a value that fits `u64`. Anything else is refused on input,
/// so one value has exactly one stored form.
pub mod u64_decimal {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse(&text).ok_or_else(|| D::Error::custom("expected a canonical decimal u64 in a string"))
    }

    /// Parses the canonical form; `None` for anything else.
    pub fn parse(text: &str) -> Option<u64> {
        let bytes = text.as_bytes();
        let canonical = !bytes.is_empty()
            && bytes.len() <= 20
            && bytes.iter().all(u8::is_ascii_digit)
            && (bytes.len() == 1 || bytes[0] != b'0');
        if canonical { text.parse().ok() } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::u64_decimal::parse;
    use super::*;

    #[test]
    fn canonical_decimal_only() {
        assert_eq!(parse("0"), Some(0));
        assert_eq!(parse("134000000000000000"), Some(134_000_000_000_000_000));
        assert_eq!(parse("18446744073709551615"), Some(u64::MAX));
        for bad in ["", "00", "007", "+7", "-1", " 7", "7 ", "1e3", "0x10", "18446744073709551616", "١٢٣"] {
            assert_eq!(parse(bad), None, "{bad:?} must be refused");
        }
    }

    #[test]
    fn safe_bound_is_two_to_the_53_minus_one() {
        assert_eq!(MAX_SAFE_JSON_INT, 9_007_199_254_740_991);
    }
}
