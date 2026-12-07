//! Decoded field values and name-based access to them.

use std::fmt;
use std::sync::Arc;

use crate::Guid;

/// One decoded payload field.
///
/// The variant is decided by the field's *input type* in the provider schema,
/// never by looking at the bytes. See [`crate::tdh`] for the mapping.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// 8-bit unsigned integer (`win:UInt8`, `win:AnsiChar`).
    U8(u8),
    /// 16-bit unsigned integer (`win:UInt16`, `win:UnicodeChar`).
    U16(u16),
    /// 32-bit unsigned integer (`win:UInt32`, `win:HexInt32`).
    U32(u32),
    /// 64-bit unsigned integer (`win:UInt64`, `win:HexInt64`, `win:SizeT` widened to 64 bits).
    U64(u64),
    /// 8-bit signed integer.
    I8(i8),
    /// 16-bit signed integer.
    I16(i16),
    /// 32-bit signed integer.
    I32(i32),
    /// 64-bit signed integer.
    I64(i64),
    /// `win:Boolean` (a 4-byte value; any non-zero value is `true`).
    Bool(bool),
    /// `win:Pointer`, zero-extended to 64 bits when the event is 32-bit.
    Pointer(u64),
    /// `win:FILETIME`: 100 ns ticks since 1601-01-01 UTC.
    FileTime(u64),
    /// `win:Float` (widened) or `win:Double`.
    Float(f64),
    /// A UTF-16 string, converted lossily (unpaired surrogates become U+FFFD).
    WideString(String),
    /// An 8-bit string. Decoded as UTF-8 (lossily) when the schema says UTF-8,
    /// otherwise byte-for-byte as ISO-8859-1, so text in other ANSI code pages
    /// is preserved but not rendered correctly.
    AnsiString(String),
    /// `win:GUID`.
    Guid(Guid),
    /// `win:SID` in string form (`S-1-5-18`).
    Sid(String),
    /// `win:Binary` and other raw byte fields (`win:SYSTEMTIME` is reported as its 16 raw bytes).
    Binary(Vec<u8>),
    /// An array field: one element per array item.
    Array(Vec<Value>),
    /// A structure field: its members in schema order.
    Struct(Vec<(Arc<str>, Value)>),
}

impl Value {
    /// Short stable name of the variant, used in "wrong type" errors.
    pub const fn type_name(&self) -> &'static str {
        match self {
            Value::U8(_) => "u8",
            Value::U16(_) => "u16",
            Value::U32(_) => "u32",
            Value::U64(_) => "u64",
            Value::I8(_) => "i8",
            Value::I16(_) => "i16",
            Value::I32(_) => "i32",
            Value::I64(_) => "i64",
            Value::Bool(_) => "bool",
            Value::Pointer(_) => "pointer",
            Value::FileTime(_) => "filetime",
            Value::Float(_) => "float",
            Value::WideString(_) => "wide string",
            Value::AnsiString(_) => "ansi string",
            Value::Guid(_) => "guid",
            Value::Sid(_) => "sid",
            Value::Binary(_) => "binary",
            Value::Array(_) => "array",
            Value::Struct(_) => "struct",
        }
    }

    /// The value as `u64` when it is an unsigned integer of any width
    /// (`U8`..`U64`); `None` for every other variant, including `Pointer`,
    /// `Bool` and signed integers.
    pub const fn as_unsigned(&self) -> Option<u64> {
        match self {
            Value::U8(v) => Some(*v as u64),
            Value::U16(v) => Some(*v as u64),
            Value::U32(v) => Some(*v as u64),
            Value::U64(v) => Some(*v),
            _ => None,
        }
    }

    /// The value as `i64` when it is a signed integer of any width (`I8`..`I64`).
    pub const fn as_signed(&self) -> Option<i64> {
        match self {
            Value::I8(v) => Some(*v as i64),
            Value::I16(v) => Some(*v as i64),
            Value::I32(v) => Some(*v as i64),
            Value::I64(v) => Some(*v),
            _ => None,
        }
    }

    /// The text when the value is a wide or ANSI string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::WideString(s) | Value::AnsiString(s) => Some(s),
            _ => None,
        }
    }

    /// A JSON rendering for diagnostics.
    ///
    /// Integers and FILETIMEs become numbers, pointers become `"0x…"` strings,
    /// GUIDs/SIDs/strings become strings, non-finite floats become `null`.
    /// Binary data is rendered as lower-case hex of at most
    /// [`JSON_BINARY_PREVIEW_BYTES`] bytes followed by `…(+N bytes)`.
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value as J;
        match self {
            Value::U8(v) => J::from(*v),
            Value::U16(v) => J::from(*v),
            Value::U32(v) => J::from(*v),
            Value::U64(v) => J::from(*v),
            Value::I8(v) => J::from(*v),
            Value::I16(v) => J::from(*v),
            Value::I32(v) => J::from(*v),
            Value::I64(v) => J::from(*v),
            Value::Bool(v) => J::from(*v),
            Value::Pointer(v) => J::from(format!("0x{v:x}")),
            Value::FileTime(v) => J::from(*v),
            Value::Float(v) => serde_json::Number::from_f64(*v).map_or(J::Null, J::Number),
            Value::WideString(s) | Value::AnsiString(s) | Value::Sid(s) => J::from(s.as_str()),
            Value::Guid(g) => J::from(g.to_string()),
            Value::Binary(bytes) => J::from(hex_preview(bytes)),
            Value::Array(items) => J::Array(items.iter().map(Value::to_json).collect()),
            Value::Struct(members) => {
                J::Object(members.iter().map(|(name, value)| (name.to_string(), value.to_json())).collect())
            }
        }
    }
}

/// Largest number of bytes of a binary field shown by [`Value::to_json`].
pub const JSON_BINARY_PREVIEW_BYTES: usize = 64;

fn hex_preview(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let shown = bytes.len().min(JSON_BINARY_PREVIEW_BYTES);
    let mut out = String::with_capacity(shown * 2 + 24);
    for byte in bytes.iter().take(shown) {
        let _ = write!(out, "{byte:02x}");
    }
    if bytes.len() > shown {
        let _ = write!(out, "…(+{} bytes)", bytes.len() - shown);
    }
    out
}

/// Why a typed field lookup failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldError {
    /// No field with this name exists in the decoded event.
    Missing {
        /// The name that was looked up.
        field: String,
    },
    /// The field exists but its schema type cannot be read as the requested type.
    WrongType {
        /// The name that was looked up.
        field: String,
        /// What the getter accepts.
        expected: &'static str,
        /// [`Value::type_name`] of what the event contains.
        found: &'static str,
    },
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldError::Missing { field } => write!(f, "field missing: {field}"),
            FieldError::WrongType { field, expected, found } => {
                write!(f, "wrong type for field {field}: expected {expected}, found {found}")
            }
        }
    }
}

impl std::error::Error for FieldError {}

/// The decoded fields of one event, in schema order, looked up by name.
///
/// Names are matched exactly (case-sensitive). When a schema repeats a name,
/// lookups return the first occurrence; iteration returns all of them.
///
/// The typed getters are strict about *kind* and lenient only about lossless
/// widening:
///
/// | getter | accepts |
/// |---|---|
/// | `get_u8` | `U8` |
/// | `get_u16` | `U8`, `U16` |
/// | `get_u32` | `U8`, `U16`, `U32` |
/// | `get_u64` | `U8`, `U16`, `U32`, `U64` |
/// | `get_i32` | `I8`, `I16`, `I32` |
/// | `get_i64` | `I8`, `I16`, `I32`, `I64` |
/// | `get_bool` | `Bool` |
/// | `get_pointer` | `Pointer` |
/// | `get_filetime` | `FileTime` |
/// | `get_str` | `WideString`, `AnsiString` |
/// | `get_guid` | `Guid` |
/// | `get_sid` | `Sid` |
/// | `get_binary` | `Binary` |
///
/// A getter never converts between signed and unsigned, never narrows, and
/// never reinterprets a pointer or FILETIME as an integer. Everything else is
/// [`FieldError::WrongType`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fields {
    entries: Vec<(Arc<str>, Value)>,
    trailing: usize,
}

impl Fields {
    /// Builds a field set by hand: for tests and for adapters fed from
    /// something other than a live event.
    pub fn from_pairs<N, I>(pairs: I) -> Self
    where
        N: AsRef<str>,
        I: IntoIterator<Item = (N, Value)>,
    {
        Self {
            entries: pairs.into_iter().map(|(name, value)| (Arc::from(name.as_ref()), value)).collect(),
            trailing: 0,
        }
    }

    pub(crate) fn from_decoded(entries: Vec<(Arc<str>, Value)>, trailing: usize) -> Self {
        Self { entries, trailing }
    }

    /// Number of top-level fields.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the event has no fields.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of payload bytes left after the last field the schema describes.
    /// Non-zero means the payload is longer than this schema version knows
    /// about; the described fields are still valid.
    pub fn trailing_bytes(&self) -> usize {
        self.trailing
    }

    /// All top-level fields in schema order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.entries.iter().map(|(name, value)| (&**name, value))
    }

    /// The first field with this exact name.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.entries.iter().find(|(n, _)| &**n == name).map(|(_, v)| v)
    }

    /// Like [`Fields::get`], but a missing field is an error.
    pub fn require(&self, name: &str) -> Result<&Value, FieldError> {
        self.get(name).ok_or_else(|| FieldError::Missing { field: name.to_string() })
    }

    fn wrong(name: &str, expected: &'static str, found: &Value) -> FieldError {
        FieldError::WrongType { field: name.to_string(), expected, found: found.type_name() }
    }

    fn unsigned(&self, name: &str, max: u64, expected: &'static str) -> Result<u64, FieldError> {
        let value = self.require(name)?;
        // The width check is on the schema type, not on the runtime value: a
        // `U64` holding 1 is still refused by `get_u32`.
        let type_max = match value {
            Value::U8(_) => u64::from(u8::MAX),
            Value::U16(_) => u64::from(u16::MAX),
            Value::U32(_) => u64::from(u32::MAX),
            Value::U64(_) => u64::MAX,
            _ => return Err(Self::wrong(name, expected, value)),
        };
        match value.as_unsigned() {
            Some(v) if type_max <= max => Ok(v),
            _ => Err(Self::wrong(name, expected, value)),
        }
    }

    fn signed(&self, name: &str, bits: u32, expected: &'static str) -> Result<i64, FieldError> {
        let value = self.require(name)?;
        let type_bits = match value {
            Value::I8(_) => 8,
            Value::I16(_) => 16,
            Value::I32(_) => 32,
            Value::I64(_) => 64,
            _ => return Err(Self::wrong(name, expected, value)),
        };
        match value.as_signed() {
            Some(v) if type_bits <= bits => Ok(v),
            _ => Err(Self::wrong(name, expected, value)),
        }
    }

    /// An 8-bit unsigned field.
    pub fn get_u8(&self, name: &str) -> Result<u8, FieldError> {
        self.unsigned(name, u64::from(u8::MAX), "u8").map(|v| v as u8)
    }

    /// An unsigned field of at most 16 bits.
    pub fn get_u16(&self, name: &str) -> Result<u16, FieldError> {
        self.unsigned(name, u64::from(u16::MAX), "unsigned integer of at most 16 bits").map(|v| v as u16)
    }

    /// An unsigned field of at most 32 bits.
    pub fn get_u32(&self, name: &str) -> Result<u32, FieldError> {
        self.unsigned(name, u64::from(u32::MAX), "unsigned integer of at most 32 bits").map(|v| v as u32)
    }

    /// An unsigned field of any width.
    pub fn get_u64(&self, name: &str) -> Result<u64, FieldError> {
        self.unsigned(name, u64::MAX, "unsigned integer")
    }

    /// A signed field of at most 32 bits.
    pub fn get_i32(&self, name: &str) -> Result<i32, FieldError> {
        self.signed(name, 32, "signed integer of at most 32 bits").map(|v| v as i32)
    }

    /// A signed field of any width.
    pub fn get_i64(&self, name: &str) -> Result<i64, FieldError> {
        self.signed(name, 64, "signed integer")
    }

    /// A `win:Boolean` field.
    pub fn get_bool(&self, name: &str) -> Result<bool, FieldError> {
        match self.require(name)? {
            Value::Bool(v) => Ok(*v),
            other => Err(Self::wrong(name, "bool", other)),
        }
    }

    /// A pointer field, zero-extended to 64 bits.
    pub fn get_pointer(&self, name: &str) -> Result<u64, FieldError> {
        match self.require(name)? {
            Value::Pointer(v) => Ok(*v),
            other => Err(Self::wrong(name, "pointer", other)),
        }
    }

    /// A FILETIME field (100 ns ticks since 1601-01-01 UTC).
    pub fn get_filetime(&self, name: &str) -> Result<u64, FieldError> {
        match self.require(name)? {
            Value::FileTime(v) => Ok(*v),
            other => Err(Self::wrong(name, "filetime", other)),
        }
    }

    /// A string field, wide or ANSI.
    pub fn get_str(&self, name: &str) -> Result<&str, FieldError> {
        let value = self.require(name)?;
        value.as_str().ok_or_else(|| Self::wrong(name, "string", value))
    }

    /// A GUID field.
    pub fn get_guid(&self, name: &str) -> Result<Guid, FieldError> {
        match self.require(name)? {
            Value::Guid(v) => Ok(*v),
            other => Err(Self::wrong(name, "guid", other)),
        }
    }

    /// A SID field in string form.
    pub fn get_sid(&self, name: &str) -> Result<&str, FieldError> {
        match self.require(name)? {
            Value::Sid(v) => Ok(v),
            other => Err(Self::wrong(name, "sid", other)),
        }
    }

    /// A binary field.
    pub fn get_binary(&self, name: &str) -> Result<&[u8], FieldError> {
        match self.require(name)? {
            Value::Binary(v) => Ok(v),
            other => Err(Self::wrong(name, "binary", other)),
        }
    }

    /// A JSON object `{name: value, …}` for diagnostics (see [`Value::to_json`]).
    /// When a name repeats, the last occurrence wins in the object.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::Value::Object(
            self.entries.iter().map(|(name, value)| (name.to_string(), value.to_json())).collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Fields {
        Fields::from_pairs([
            ("a8", Value::U8(200)),
            ("a16", Value::U16(60_000)),
            ("a32", Value::U32(4_000_000_000)),
            ("a64", Value::U64(u64::MAX)),
            ("small64", Value::U64(1)),
            ("s8", Value::I8(-5)),
            ("s32", Value::I32(i32::MIN)),
            ("s64", Value::I64(i64::MIN)),
            ("flag", Value::Bool(true)),
            ("ptr", Value::Pointer(0xFFFF_8000_0000_1000)),
            ("when", Value::FileTime(134_000_000_000_000_000)),
            ("wide", Value::WideString("C:\\x.dll".into())),
            ("ansi", Value::AnsiString("cmd.exe".into())),
            ("guid", Value::Guid(Guid::from_u128(5))),
            ("sid", Value::Sid("S-1-5-18".into())),
            ("bin", Value::Binary(vec![1, 2, 3])),
            ("a8", Value::U8(1)),
        ])
    }

    #[test]
    fn unsigned_getters_widen_but_never_narrow() {
        let f = sample();
        assert_eq!(f.get_u8("a8"), Ok(200));
        assert_eq!(f.get_u16("a8"), Ok(200));
        assert_eq!(f.get_u32("a8"), Ok(200));
        assert_eq!(f.get_u64("a8"), Ok(200));
        assert_eq!(f.get_u16("a16"), Ok(60_000));
        assert_eq!(f.get_u32("a32"), Ok(4_000_000_000));
        assert_eq!(f.get_u64("a64"), Ok(u64::MAX));
        assert!(matches!(f.get_u8("a16"), Err(FieldError::WrongType { found: "u16", .. })));
        assert!(matches!(f.get_u16("a32"), Err(FieldError::WrongType { found: "u32", .. })));
        // Narrowing is refused by schema type even when the value would fit.
        assert!(matches!(f.get_u32("small64"), Err(FieldError::WrongType { found: "u64", .. })));
    }

    #[test]
    fn signed_getters_widen_but_never_narrow_or_cross_signedness() {
        let f = sample();
        assert_eq!(f.get_i32("s8"), Ok(-5));
        assert_eq!(f.get_i64("s8"), Ok(-5));
        assert_eq!(f.get_i32("s32"), Ok(i32::MIN));
        assert_eq!(f.get_i64("s64"), Ok(i64::MIN));
        assert!(matches!(f.get_i32("s64"), Err(FieldError::WrongType { found: "i64", .. })));
        assert!(matches!(f.get_i32("a32"), Err(FieldError::WrongType { found: "u32", .. })));
        assert!(matches!(f.get_u32("s32"), Err(FieldError::WrongType { found: "i32", .. })));
    }

    #[test]
    fn kind_specific_getters() {
        let f = sample();
        assert_eq!(f.get_bool("flag"), Ok(true));
        assert_eq!(f.get_pointer("ptr"), Ok(0xFFFF_8000_0000_1000));
        assert_eq!(f.get_filetime("when"), Ok(134_000_000_000_000_000));
        assert_eq!(f.get_str("wide"), Ok("C:\\x.dll"));
        assert_eq!(f.get_str("ansi"), Ok("cmd.exe"));
        assert_eq!(f.get_guid("guid"), Ok(Guid::from_u128(5)));
        assert_eq!(f.get_sid("sid"), Ok("S-1-5-18"));
        assert_eq!(f.get_binary("bin"), Ok(&[1u8, 2, 3][..]));
    }

    #[test]
    fn kind_specific_getters_refuse_other_kinds() {
        let f = sample();
        assert!(matches!(f.get_bool("a8"), Err(FieldError::WrongType { expected: "bool", found: "u8", .. })));
        assert!(matches!(f.get_u64("ptr"), Err(FieldError::WrongType { found: "pointer", .. })));
        assert!(matches!(f.get_u64("when"), Err(FieldError::WrongType { found: "filetime", .. })));
        assert!(matches!(f.get_u64("flag"), Err(FieldError::WrongType { found: "bool", .. })));
        assert!(matches!(f.get_pointer("a64"), Err(FieldError::WrongType { found: "u64", .. })));
        assert!(matches!(f.get_filetime("a64"), Err(FieldError::WrongType { found: "u64", .. })));
        assert!(matches!(f.get_str("sid"), Err(FieldError::WrongType { found: "sid", .. })));
        assert!(matches!(f.get_guid("bin"), Err(FieldError::WrongType { found: "binary", .. })));
        assert!(matches!(f.get_sid("wide"), Err(FieldError::WrongType { found: "wide string", .. })));
        assert!(matches!(f.get_binary("wide"), Err(FieldError::WrongType { found: "wide string", .. })));
    }

    #[test]
    fn missing_field_is_reported_by_name() {
        let f = sample();
        let err = f.get_u32("CallerPid").unwrap_err();
        assert_eq!(err, FieldError::Missing { field: "CallerPid".into() });
        assert_eq!(err.to_string(), "field missing: CallerPid");
        assert!(f.get("callerpid").is_none());
        // Names are case-sensitive.
        assert!(f.get("A8").is_none());
        let wrong = f.get_bool("a8").unwrap_err();
        assert_eq!(wrong.to_string(), "wrong type for field a8: expected bool, found u8");
    }

    #[test]
    fn duplicate_names_resolve_to_the_first_and_iterate_all() {
        let f = sample();
        assert_eq!(f.get_u8("a8"), Ok(200));
        assert_eq!(f.iter().filter(|(name, _)| *name == "a8").count(), 2);
        assert_eq!(f.len(), 17);
        assert!(!f.is_empty());
        assert!(Fields::default().is_empty());
        assert_eq!(f.trailing_bytes(), 0);
    }

    #[test]
    fn json_rendering() {
        let f = Fields::from_pairs([
            ("n", Value::U64(u64::MAX)),
            ("i", Value::I32(-1)),
            ("p", Value::Pointer(0x1f)),
            ("t", Value::FileTime(5)),
            ("x", Value::Float(1.5)),
            ("nan", Value::Float(f64::NAN)),
            ("g", Value::Guid(Guid::from_u128(1))),
            ("b", Value::Binary(vec![0xAB, 0x01])),
            ("arr", Value::Array(vec![Value::U8(1), Value::U8(2)])),
            ("st", Value::Struct(vec![(Arc::from("m"), Value::Bool(false))])),
        ]);
        let json = f.to_json();
        assert_eq!(json["n"], serde_json::json!(u64::MAX));
        assert_eq!(json["i"], -1);
        assert_eq!(json["p"], "0x1f");
        assert_eq!(json["t"], 5);
        assert_eq!(json["x"], 1.5);
        assert!(json["nan"].is_null());
        assert_eq!(json["g"], "00000000-0000-0000-0000-000000000001");
        assert_eq!(json["b"], "ab01");
        assert_eq!(json["arr"], serde_json::json!([1, 2]));
        assert_eq!(json["st"]["m"], false);
    }

    #[test]
    fn json_binary_preview_is_bounded() {
        let long = Value::Binary(vec![0xFF; JSON_BINARY_PREVIEW_BYTES + 10]);
        let text = long.to_json();
        let text = text.as_str().unwrap();
        assert!(text.starts_with(&"ff".repeat(JSON_BINARY_PREVIEW_BYTES)));
        assert!(text.ends_with("…(+10 bytes)"));
        let exact = Value::Binary(vec![0; JSON_BINARY_PREVIEW_BYTES]).to_json();
        assert_eq!(exact.as_str().unwrap().len(), JSON_BINARY_PREVIEW_BYTES * 2);
    }

    #[test]
    fn as_helpers() {
        assert_eq!(Value::U16(7).as_unsigned(), Some(7));
        assert_eq!(Value::Pointer(7).as_unsigned(), None);
        assert_eq!(Value::I16(-7).as_signed(), Some(-7));
        assert_eq!(Value::U16(7).as_signed(), None);
        assert_eq!(Value::AnsiString("a".into()).as_str(), Some("a"));
        assert_eq!(Value::Sid("S-1-0".into()).as_str(), None);
    }
}
