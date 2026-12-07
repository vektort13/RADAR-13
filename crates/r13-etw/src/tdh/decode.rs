//! The bounds-checked payload walk.

use std::sync::Arc;

use super::DecodeError;
use super::schema::{FieldCount, FieldLength, InType, Kind, OUT_TYPE_IPV6, OUT_TYPE_UTF8, Property, Schema};
use super::value::{Fields, Value};
use crate::{Guid, PointerSize};

/// Largest number of values (scalars, array elements and structure members
/// together) decoded from one event. A payload that would produce more is
/// refused with [`DecodeError::TooManyValues`].
pub const MAX_VALUES_PER_EVENT: usize = 4096;

/// Deepest accepted nesting of structures inside structures.
pub const MAX_STRUCT_DEPTH: usize = 4;

/// Largest number of sub-authorities in a SID (`SID_MAX_SUB_AUTHORITIES`).
const SID_MAX_SUB_AUTHORITIES: usize = 15;

/// Decodes a payload according to a schema.
///
/// See the [module documentation](super) for the algorithm. Guarantees: the
/// function reads only inside `data`, allocates at most a small multiple of
/// `data.len()` plus [`MAX_VALUES_PER_EVENT`] values, terminates for every
/// input and never panics. It does not guarantee that the result is
/// *meaningful* when the schema does not belong to the payload: a wrong schema
/// of compatible shape decodes into wrong values without an error.
pub fn decode_payload(schema: &Schema, data: &[u8], pointer_size: PointerSize) -> Result<Fields, DecodeError> {
    let mut walker = Walker {
        schema,
        data,
        pos: 0,
        pointer_bytes: pointer_size.bytes(),
        integers: vec![None; schema.properties.len()],
        produced: 0,
    };
    let mut entries = Vec::with_capacity(schema.top_level);
    for index in 0..schema.top_level {
        let (name, value) = walker.property(index, 0)?;
        entries.push((name, value));
    }
    let trailing = data.len().saturating_sub(walker.pos);
    Ok(Fields::from_decoded(entries, trailing))
}

struct Walker<'s, 'd> {
    schema: &'s Schema,
    data: &'d [u8],
    /// Invariant: `pos <= data.len()`.
    pos: usize,
    pointer_bytes: usize,
    /// Last decoded value of every integer property, for length/count references.
    integers: Vec<Option<u64>>,
    produced: usize,
}

impl<'d> Walker<'_, 'd> {
    fn remaining(&self) -> &'d [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    fn take(&mut self, len: usize, prop: &Property) -> Result<&'d [u8], DecodeError> {
        let rest = self.remaining();
        let slice = rest.get(..len).ok_or_else(|| DecodeError::Truncated {
            field: prop.name.to_string(),
            needed: len,
            available: rest.len(),
        })?;
        self.pos += len;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self, prop: &Property) -> Result<[u8; N], DecodeError> {
        let slice = self.take(N, prop)?;
        <[u8; N]>::try_from(slice).map_err(|_| DecodeError::Truncated {
            field: prop.name.to_string(),
            needed: N,
            available: slice.len(),
        })
    }

    fn count_value(&mut self) -> Result<(), DecodeError> {
        self.produced += 1;
        if self.produced > MAX_VALUES_PER_EVENT {
            return Err(DecodeError::TooManyValues { limit: MAX_VALUES_PER_EVENT });
        }
        Ok(())
    }

    /// The value of an already decoded integer property.
    fn referenced(&self, index: u16, prop: &Property) -> Result<u64, DecodeError> {
        self.integers.get(usize::from(index)).copied().flatten().ok_or_else(|| DecodeError::BadReference {
            field: prop.name.to_string(),
            reason: "length or count refers to a field that is not a preceding integer",
        })
    }

    fn property(&mut self, index: usize, depth: usize) -> Result<(Arc<str>, Value), DecodeError> {
        let schema = self.schema;
        let prop = schema
            .properties
            .get(index)
            .ok_or(DecodeError::SchemaInvalid { reason: "property index outside the schema" })?;
        let count = match prop.count {
            FieldCount::One => None,
            FieldCount::Fixed(n) => Some(u64::from(n)),
            FieldCount::FromField(i) => Some(self.referenced(i, prop)?),
        };
        let value = match count {
            None => self.element(prop, index, depth)?,
            Some(n) => match prop.kind {
                // An array of characters is a string of that many characters.
                Kind::Scalar { in_type: InType::UnicodeChar, .. } => {
                    self.count_value()?;
                    let bytes = self.take(byte_len(n, 2, prop)?, prop)?;
                    Value::WideString(wide_to_string(bytes))
                }
                Kind::Scalar { in_type: InType::AnsiChar, out_type } => {
                    self.count_value()?;
                    let bytes = self.take(byte_len(n, 1, prop)?, prop)?;
                    Value::AnsiString(narrow_to_string(bytes, out_type))
                }
                _ => {
                    // Not pre-sized from `n`: the count comes from the payload.
                    let mut items = Vec::new();
                    for _ in 0..n {
                        items.push(self.element(prop, index, depth)?);
                    }
                    Value::Array(items)
                }
            },
        };
        Ok((Arc::clone(&prop.name), value))
    }

    fn element(&mut self, prop: &Property, index: usize, depth: usize) -> Result<Value, DecodeError> {
        match prop.kind {
            Kind::Scalar { in_type, out_type } => {
                self.count_value()?;
                self.scalar(prop, index, in_type, out_type)
            }
            Kind::Struct { start, members } => {
                if depth >= MAX_STRUCT_DEPTH {
                    return Err(DecodeError::SchemaInvalid { reason: "structures nested too deeply" });
                }
                self.count_value()?;
                let mut out = Vec::with_capacity(usize::from(members));
                let start = usize::from(start);
                for member in start..start + usize::from(members) {
                    out.push(self.property(member, depth + 1)?);
                }
                Ok(Value::Struct(out))
            }
        }
    }

    /// Length, in the type's own units, of a property with an explicit length.
    fn explicit_length(&self, prop: &Property) -> Result<Option<u64>, DecodeError> {
        match prop.length {
            FieldLength::Intrinsic => Ok(None),
            FieldLength::Fixed(n) => Ok(Some(u64::from(n))),
            FieldLength::FromField(i) => self.referenced(i, prop).map(Some),
        }
    }

    fn integer(&mut self, index: usize, value: u64) {
        if let Some(slot) = self.integers.get_mut(index) {
            *slot = Some(value);
        }
    }

    fn scalar(&mut self, prop: &Property, index: usize, in_type: InType, out_type: u16) -> Result<Value, DecodeError> {
        // An array element can revisit this property. In particular, a
        // negative signed length must not leave the preceding element's
        // non-negative value available to a later length/count reference.
        if let Some(slot) = self.integers.get_mut(index) {
            *slot = None;
        }
        Ok(match in_type {
            InType::UInt8 | InType::AnsiChar => {
                let v = u8::from_le_bytes(self.take_array(prop)?);
                self.integer(index, u64::from(v));
                Value::U8(v)
            }
            InType::UInt16 | InType::UnicodeChar => {
                let v = u16::from_le_bytes(self.take_array(prop)?);
                self.integer(index, u64::from(v));
                Value::U16(v)
            }
            InType::UInt32 | InType::HexInt32 => {
                let v = u32::from_le_bytes(self.take_array(prop)?);
                self.integer(index, u64::from(v));
                Value::U32(v)
            }
            InType::UInt64 | InType::HexInt64 => {
                let v = u64::from_le_bytes(self.take_array(prop)?);
                self.integer(index, v);
                Value::U64(v)
            }
            InType::Int8 => {
                let v = i8::from_le_bytes(self.take_array(prop)?);
                // A negative length or count is not usable: only non-negative values are remembered.
                if let Ok(unsigned) = u64::try_from(v) {
                    self.integer(index, unsigned);
                }
                Value::I8(v)
            }
            InType::Int16 => {
                let v = i16::from_le_bytes(self.take_array(prop)?);
                if let Ok(unsigned) = u64::try_from(v) {
                    self.integer(index, unsigned);
                }
                Value::I16(v)
            }
            InType::Int32 => {
                let v = i32::from_le_bytes(self.take_array(prop)?);
                if let Ok(unsigned) = u64::try_from(v) {
                    self.integer(index, unsigned);
                }
                Value::I32(v)
            }
            InType::Int64 => {
                let v = i64::from_le_bytes(self.take_array(prop)?);
                if let Ok(unsigned) = u64::try_from(v) {
                    self.integer(index, unsigned);
                }
                Value::I64(v)
            }
            InType::Float => Value::Float(f64::from(f32::from_le_bytes(self.take_array(prop)?))),
            InType::Double => Value::Float(f64::from_le_bytes(self.take_array(prop)?)),
            InType::Boolean => Value::Bool(u32::from_le_bytes(self.take_array(prop)?) != 0),
            InType::Pointer => Value::Pointer(self.pointer_sized(prop)?),
            InType::SizeT => {
                let v = self.pointer_sized(prop)?;
                self.integer(index, v);
                Value::U64(v)
            }
            InType::FileTime => Value::FileTime(u64::from_le_bytes(self.take_array(prop)?)),
            InType::SystemTime => Value::Binary(self.take(16, prop)?.to_vec()),
            InType::Guid => Value::Guid(Guid::from_le_bytes(self.take_array(prop)?)),
            InType::Sid => Value::Sid(self.sid(prop)?),
            InType::UnicodeString => match self.explicit_length(prop)? {
                Some(units) => {
                    let bytes = self.take(byte_len(units, 2, prop)?, prop)?;
                    Value::WideString(wide_to_string(bytes))
                }
                None => Value::WideString(self.wide_terminated()),
            },
            InType::AnsiString => match self.explicit_length(prop)? {
                Some(len) => {
                    let bytes = self.take(byte_len(len, 1, prop)?, prop)?;
                    Value::AnsiString(narrow_to_string(bytes, out_type))
                }
                None => Value::AnsiString(self.narrow_terminated(out_type)),
            },
            InType::Binary => {
                let len = match self.explicit_length(prop)? {
                    Some(len) => byte_len(len, 1, prop)?,
                    None if out_type == OUT_TYPE_IPV6 => 16,
                    None => {
                        return Err(DecodeError::BadReference {
                            field: prop.name.to_string(),
                            reason: "binary field without a length",
                        });
                    }
                };
                Value::Binary(self.take(len, prop)?.to_vec())
            }
            InType::CountedString => {
                let len = usize::from(u16::from_le_bytes(self.take_array(prop)?));
                Value::WideString(wide_to_string(self.take(len, prop)?))
            }
            InType::ReversedCountedString => {
                let len = usize::from(u16::from_be_bytes(self.take_array(prop)?));
                Value::WideString(wide_to_string(self.take(len, prop)?))
            }
            InType::CountedAnsiString => {
                let len = usize::from(u16::from_le_bytes(self.take_array(prop)?));
                Value::AnsiString(narrow_to_string(self.take(len, prop)?, out_type))
            }
            InType::ReversedCountedAnsiString => {
                let len = usize::from(u16::from_be_bytes(self.take_array(prop)?));
                Value::AnsiString(narrow_to_string(self.take(len, prop)?, out_type))
            }
            InType::CountedBinary => {
                let len = usize::from(u16::from_le_bytes(self.take_array(prop)?));
                Value::Binary(self.take(len, prop)?.to_vec())
            }
            InType::HexDump => {
                let len = u32::from_le_bytes(self.take_array(prop)?);
                Value::Binary(self.take(byte_len(u64::from(len), 1, prop)?, prop)?.to_vec())
            }
            InType::NonNullTerminatedString => {
                let rest = self.remaining();
                self.pos = self.data.len();
                Value::WideString(wide_to_string(rest))
            }
            InType::NonNullTerminatedAnsiString => {
                let rest = self.remaining();
                self.pos = self.data.len();
                Value::AnsiString(narrow_to_string(rest, out_type))
            }
            InType::Other(raw) => {
                return Err(DecodeError::UnsupportedType { field: prop.name.to_string(), in_type: raw });
            }
        })
    }

    fn pointer_sized(&mut self, prop: &Property) -> Result<u64, DecodeError> {
        if self.pointer_bytes == 4 {
            Ok(u64::from(u32::from_le_bytes(self.take_array(prop)?)))
        } else {
            Ok(u64::from_le_bytes(self.take_array(prop)?))
        }
    }

    /// A NUL-terminated UTF-16 string. The terminator is consumed. Like TDH,
    /// a string that reaches the end of the payload without a terminator is
    /// accepted and takes everything that is left (an odd last byte is dropped).
    fn wide_terminated(&mut self) -> String {
        let rest = self.remaining();
        let terminator = rest.as_chunks::<2>().0.iter().position(|pair| *pair == [0, 0]);
        match terminator {
            Some(units) => {
                let text = wide_to_string(rest.get(..units * 2).unwrap_or(rest));
                self.pos += units * 2 + 2;
                text
            }
            None => {
                self.pos = self.data.len();
                wide_to_string(rest)
            }
        }
    }

    /// A NUL-terminated 8-bit string, with the same end-of-payload rule.
    fn narrow_terminated(&mut self, out_type: u16) -> String {
        let rest = self.remaining();
        match rest.iter().position(|&b| b == 0) {
            Some(len) => {
                let text = narrow_to_string(rest.get(..len).unwrap_or(rest), out_type);
                self.pos += len + 1;
                text
            }
            None => {
                self.pos = self.data.len();
                narrow_to_string(rest, out_type)
            }
        }
    }

    fn sid(&mut self, prop: &Property) -> Result<String, DecodeError> {
        let rest = self.remaining();
        let sub_count = usize::from(rest.get(1).copied().ok_or_else(|| DecodeError::Truncated {
            field: prop.name.to_string(),
            needed: 8,
            available: rest.len(),
        })?);
        if sub_count > SID_MAX_SUB_AUTHORITIES {
            return Err(DecodeError::Malformed {
                field: prop.name.to_string(),
                reason: "SID with more than 15 sub-authorities",
            });
        }
        let bytes = self.take(8 + 4 * sub_count, prop)?;
        Ok(format_sid(bytes))
    }
}

/// `count * unit` as a `usize`, or a truncation error when it cannot possibly fit a payload.
fn byte_len(count: u64, unit: u64, prop: &Property) -> Result<usize, DecodeError> {
    count.checked_mul(unit).and_then(|bytes| usize::try_from(bytes).ok()).ok_or_else(|| DecodeError::Truncated {
        field: prop.name.to_string(),
        needed: usize::MAX,
        available: 0,
    })
}

/// UTF-16LE bytes to text, stopping at the first NUL; an odd last byte is ignored.
fn wide_to_string(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).take_while(|&unit| unit != 0);
    char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

/// 8-bit text, stopping at the first NUL: UTF-8 (lossy) when the schema says
/// so, otherwise ISO-8859-1 (every byte becomes the code point of the same value).
fn narrow_to_string(bytes: &[u8], out_type: u16) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let bytes = bytes.get(..end).unwrap_or(bytes);
    if out_type == OUT_TYPE_UTF8 {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        bytes.iter().map(|&b| char::from(b)).collect()
    }
}

/// Formats a binary SID whose length was already validated (`8 + 4 * count` bytes).
fn format_sid(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let revision = bytes.first().copied().unwrap_or(0);
    let mut authority: u64 = 0;
    for &byte in bytes.get(2..8).unwrap_or(&[]) {
        authority = (authority << 8) | u64::from(byte);
    }
    let mut out = String::new();
    // Windows prints authorities that do not fit in 32 bits in hexadecimal.
    if authority > u64::from(u32::MAX) {
        let _ = write!(out, "S-{revision}-0x{authority:012x}");
    } else {
        let _ = write!(out, "S-{revision}-{authority}");
    }
    for chunk in bytes.get(8..).unwrap_or(&[]).as_chunks::<4>().0 {
        let sub = u32::from_le_bytes(*chunk);
        let _ = write!(out, "-{sub}");
    }
    out
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Builds payload bytes field by field.
    #[derive(Default)]
    pub(crate) struct Payload(pub(crate) Vec<u8>);

    impl Payload {
        pub(crate) fn new() -> Self {
            Self::default()
        }
        pub(crate) fn u8(mut self, v: u8) -> Self {
            self.0.push(v);
            self
        }
        pub(crate) fn u16(mut self, v: u16) -> Self {
            self.0.extend_from_slice(&v.to_le_bytes());
            self
        }
        pub(crate) fn u32(mut self, v: u32) -> Self {
            self.0.extend_from_slice(&v.to_le_bytes());
            self
        }
        pub(crate) fn u64(mut self, v: u64) -> Self {
            self.0.extend_from_slice(&v.to_le_bytes());
            self
        }
        pub(crate) fn bytes(mut self, v: &[u8]) -> Self {
            self.0.extend_from_slice(v);
            self
        }
        /// UTF-16LE text followed by a NUL terminator.
        pub(crate) fn wstr(mut self, s: &str) -> Self {
            for unit in s.encode_utf16().chain(std::iter::once(0)) {
                self.0.extend_from_slice(&unit.to_le_bytes());
            }
            self
        }
        /// UTF-16LE text without a terminator.
        pub(crate) fn wchars(mut self, s: &str) -> Self {
            for unit in s.encode_utf16() {
                self.0.extend_from_slice(&unit.to_le_bytes());
            }
            self
        }
        /// 8-bit text followed by a NUL terminator.
        pub(crate) fn astr(mut self, s: &str) -> Self {
            self.0.extend_from_slice(s.as_bytes());
            self.0.push(0);
            self
        }
        pub(crate) fn build(self) -> Vec<u8> {
            self.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::Payload;
    use super::*;
    use crate::tdh::schema::SchemaBuilder;

    const P64: PointerSize = PointerSize::Bits64;
    const P32: PointerSize = PointerSize::Bits32;

    fn builder() -> SchemaBuilder {
        SchemaBuilder::new(Guid::from_u128(1), 1, 0)
    }

    /// LocalSystem, S-1-5-18.
    const SID_SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

    #[test]
    fn decodes_every_fixed_width_type() {
        let schema = builder()
            .field("u8", InType::UInt8)
            .field("i8", InType::Int8)
            .field("u16", InType::UInt16)
            .field("i16", InType::Int16)
            .field("u32", InType::UInt32)
            .field("i32", InType::Int32)
            .field("u64", InType::UInt64)
            .field("i64", InType::Int64)
            .field("h32", InType::HexInt32)
            .field("h64", InType::HexInt64)
            .field("f32", InType::Float)
            .field("f64", InType::Double)
            .field("bool", InType::Boolean)
            .field("ptr", InType::Pointer)
            .field("size", InType::SizeT)
            .field("ft", InType::FileTime)
            .field("st", InType::SystemTime)
            .field("guid", InType::Guid)
            .field("wc", InType::UnicodeChar)
            .field("ac", InType::AnsiChar)
            .build()
            .unwrap();
        let guid = Guid::from_u128(0x8C416C79_D49B_4F01_A467_E56D3AA8234C);
        let data = Payload::new()
            .u8(0xFE)
            .u8(0x80)
            .u16(0xFFFE)
            .u16(0x8000)
            .u32(0xFFFF_FFFE)
            .u32(0x8000_0000)
            .u64(u64::MAX - 1)
            .u64(0x8000_0000_0000_0000)
            .u32(0xDEAD_BEEF)
            .u64(0xDEAD_BEEF_0BAD_F00D)
            .bytes(&1.5f32.to_le_bytes())
            .bytes(&(-2.25f64).to_le_bytes())
            .u32(2)
            .u64(0xFFFF_8000_1234_5678)
            .u64(4096)
            .u64(134_000_000_000_000_000)
            .bytes(&[7u8; 16])
            .bytes(&guid.to_le_bytes())
            .u16(0x0416)
            .u8(b'Z')
            .build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get("u8"), Some(&Value::U8(0xFE)));
        assert_eq!(f.get("i8"), Some(&Value::I8(i8::MIN)));
        assert_eq!(f.get("u16"), Some(&Value::U16(0xFFFE)));
        assert_eq!(f.get("i16"), Some(&Value::I16(i16::MIN)));
        assert_eq!(f.get("u32"), Some(&Value::U32(0xFFFF_FFFE)));
        assert_eq!(f.get("i32"), Some(&Value::I32(i32::MIN)));
        assert_eq!(f.get("u64"), Some(&Value::U64(u64::MAX - 1)));
        assert_eq!(f.get("i64"), Some(&Value::I64(i64::MIN)));
        assert_eq!(f.get("h32"), Some(&Value::U32(0xDEAD_BEEF)));
        assert_eq!(f.get("h64"), Some(&Value::U64(0xDEAD_BEEF_0BAD_F00D)));
        assert_eq!(f.get("f32"), Some(&Value::Float(1.5)));
        assert_eq!(f.get("f64"), Some(&Value::Float(-2.25)));
        assert_eq!(f.get("bool"), Some(&Value::Bool(true)));
        assert_eq!(f.get("ptr"), Some(&Value::Pointer(0xFFFF_8000_1234_5678)));
        assert_eq!(f.get("size"), Some(&Value::U64(4096)));
        assert_eq!(f.get("ft"), Some(&Value::FileTime(134_000_000_000_000_000)));
        assert_eq!(f.get("st"), Some(&Value::Binary(vec![7; 16])));
        assert_eq!(f.get("guid"), Some(&Value::Guid(guid)));
        assert_eq!(f.get("wc"), Some(&Value::U16(0x0416)));
        assert_eq!(f.get("ac"), Some(&Value::U8(b'Z')));
        assert_eq!(f.trailing_bytes(), 0);
    }

    #[test]
    fn pointer_width_follows_the_event_not_the_consumer() {
        let schema = builder()
            .field("p", InType::Pointer)
            .field("s", InType::SizeT)
            .field("after", InType::UInt8)
            .build()
            .unwrap();
        let data = Payload::new().u32(0xFFFF_FFFF).u32(7).u8(9).build();
        let f = decode_payload(&schema, &data, P32).unwrap();
        assert_eq!(f.get_pointer("p"), Ok(0xFFFF_FFFF));
        assert_eq!(f.get_u64("s"), Ok(7));
        assert_eq!(f.get_u8("after"), Ok(9));
        // The same 9 bytes are too short for 64-bit pointers.
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::Truncated { field: "s".into(), needed: 8, available: 1 })
        );
    }

    #[test]
    fn boolean_is_four_bytes_and_any_nonzero_is_true() {
        let schema = builder().field("a", InType::Boolean).field("b", InType::Boolean).build().unwrap();
        let data = Payload::new().u32(0).u32(0x0100_0000).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!((f.get_bool("a"), f.get_bool("b")), (Ok(false), Ok(true)));
    }

    #[test]
    fn terminated_strings_consume_their_terminator() {
        let schema = builder()
            .field("w", InType::UnicodeString)
            .field("a", InType::AnsiString)
            .field("empty", InType::UnicodeString)
            .field("tail", InType::UInt16)
            .build()
            .unwrap();
        let data = Payload::new().wstr("C:\\Тест\\x.dll").astr("cmd.exe").wstr("").u16(0xBEEF).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get("w"), Some(&Value::WideString("C:\\Тест\\x.dll".into())));
        assert_eq!(f.get("a"), Some(&Value::AnsiString("cmd.exe".into())));
        assert_eq!(f.get_str("empty"), Ok(""));
        assert_eq!(f.get_u16("tail"), Ok(0xBEEF));
        assert_eq!(f.trailing_bytes(), 0);
    }

    #[test]
    fn unterminated_last_string_takes_the_rest_like_tdh() {
        let schema = builder().field("w", InType::UnicodeString).build().unwrap();
        let data = Payload::new().wchars("abc").u8(0x41).build(); // odd trailing byte
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get_str("w"), Ok("abc"));
        assert_eq!(f.trailing_bytes(), 0);

        let schema = builder().field("a", InType::AnsiString).build().unwrap();
        let f = decode_payload(&schema, b"xyz", P64).unwrap();
        assert_eq!(f.get_str("a"), Ok("xyz"));

        // ...but a field after an unterminated string finds nothing left.
        let schema = builder().field("w", InType::UnicodeString).field("n", InType::UInt32).build().unwrap();
        let data = Payload::new().wchars("abc").build();
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::Truncated { field: "n".into(), needed: 4, available: 0 })
        );
    }

    #[test]
    fn empty_payload_with_a_string_schema_gives_an_empty_string() {
        let schema = builder().field("w", InType::UnicodeString).build().unwrap();
        let f = decode_payload(&schema, &[], P64).unwrap();
        assert_eq!(f.get_str("w"), Ok(""));
    }

    #[test]
    fn unpaired_surrogate_becomes_replacement_character() {
        let schema = builder().field("w", InType::UnicodeString).build().unwrap();
        let data = Payload::new().u16(0xD800).u16(b'a'.into()).u16(0).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get_str("w"), Ok("\u{FFFD}a"));
    }

    #[test]
    fn ansi_is_latin1_unless_the_schema_says_utf8() {
        let latin = builder().field("a", InType::AnsiString).build().unwrap();
        let utf8 = builder()
            .field_with("a", InType::AnsiString, OUT_TYPE_UTF8, FieldLength::Intrinsic, FieldCount::One)
            .build()
            .unwrap();
        let data = [0xC3, 0xA9, 0]; // "é" in UTF-8
        assert_eq!(decode_payload(&latin, &data, P64).unwrap().get_str("a"), Ok("\u{C3}\u{A9}"));
        assert_eq!(decode_payload(&utf8, &data, P64).unwrap().get_str("a"), Ok("é"));
        // Invalid UTF-8 is replaced, not rejected.
        assert_eq!(decode_payload(&utf8, &[0xFF, 0], P64).unwrap().get_str("a"), Ok("\u{FFFD}"));
    }

    #[test]
    fn fixed_and_referenced_lengths() {
        let schema = builder()
            .field("len", InType::UInt16)
            .field_with("w", InType::UnicodeString, 0, FieldLength::FromField(0), FieldCount::One)
            .field_with("a", InType::AnsiString, 0, FieldLength::Fixed(4), FieldCount::One)
            .field_with("b", InType::Binary, 0, FieldLength::FromField(0), FieldCount::One)
            .build()
            .unwrap();
        let data = Payload::new().u16(3).wchars("abc").bytes(b"xy\0z").bytes(&[1, 2, 3]).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get_str("w"), Ok("abc"));
        // A fixed-length string stops at the first NUL but consumes its full length.
        assert_eq!(f.get_str("a"), Ok("xy"));
        assert_eq!(f.get_binary("b"), Ok(&[1u8, 2, 3][..]));
    }

    #[test]
    fn referenced_length_larger_than_payload_is_truncation() {
        let schema = builder()
            .field("len", InType::UInt32)
            .field_with("b", InType::Binary, 0, FieldLength::FromField(0), FieldCount::One)
            .build()
            .unwrap();
        let data = Payload::new().u32(u32::MAX).bytes(&[1, 2]).build();
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::Truncated { field: "b".into(), needed: u32::MAX as usize, available: 2 })
        );
        // A 64-bit length times two overflows: still a clean error.
        let schema = builder()
            .field("len", InType::UInt64)
            .field_with("w", InType::UnicodeString, 0, FieldLength::FromField(0), FieldCount::One)
            .build()
            .unwrap();
        let data = Payload::new().u64(u64::MAX).build();
        assert!(matches!(decode_payload(&schema, &data, P64), Err(DecodeError::Truncated { .. })));
    }

    #[test]
    fn length_reference_must_be_a_preceding_integer() {
        // Refers to itself (not decoded yet).
        let schema =
            builder().field_with("b", InType::Binary, 0, FieldLength::FromField(0), FieldCount::One).build().unwrap();
        assert!(matches!(decode_payload(&schema, &[0; 8], P64), Err(DecodeError::BadReference { .. })));
        // Refers to a string.
        let schema = builder()
            .field("s", InType::AnsiString)
            .field_with("b", InType::Binary, 0, FieldLength::FromField(0), FieldCount::One)
            .build()
            .unwrap();
        assert!(matches!(decode_payload(&schema, b"a\0bb", P64), Err(DecodeError::BadReference { .. })));
        // Refers to a negative signed integer.
        let schema = builder()
            .field("n", InType::Int32)
            .field_with("b", InType::Binary, 0, FieldLength::FromField(0), FieldCount::One)
            .build()
            .unwrap();
        let data = Payload::new().u32(-1i32 as u32).build();
        assert!(matches!(decode_payload(&schema, &data, P64), Err(DecodeError::BadReference { .. })));
        // Refers past the schema (only reachable through a hand-built schema).
        let schema =
            builder().field_with("b", InType::Binary, 0, FieldLength::FromField(40), FieldCount::One).build().unwrap();
        assert!(matches!(decode_payload(&schema, &[0; 8], P64), Err(DecodeError::BadReference { .. })));
    }

    #[test]
    fn negative_count_in_a_later_struct_cannot_reuse_the_previous_integer() {
        for in_type in [InType::Int8, InType::Int16, InType::Int32, InType::Int64] {
            let mut schema = builder()
                .struct_field("records", FieldCount::Fixed(2), &[("length", in_type), ("items", InType::UInt8)])
                .build()
                .unwrap();
            schema.properties[2].count = FieldCount::FromField(1);
            let width = match in_type {
                InType::Int8 => 1,
                InType::Int16 => 2,
                InType::Int32 => 4,
                InType::Int64 => 8,
                _ => unreachable!(),
            };
            let mut data = 1u64.to_le_bytes()[..width].to_vec();
            data.push(7);
            data.extend(std::iter::repeat_n(0xFF, width)); // -1 in the second record.
            data.push(9); // Previously consumed using the first record's length = 1.
            assert!(
                matches!(decode_payload(&schema, &data, P64), Err(DecodeError::BadReference { field, .. }) if field == "items"),
                "negative {in_type:?} must invalidate the current length"
            );
        }
    }

    #[test]
    fn binary_without_length_is_refused_except_ipv6() {
        let schema = builder().field("b", InType::Binary).build().unwrap();
        assert_eq!(
            decode_payload(&schema, &[0; 16], P64),
            Err(DecodeError::BadReference { field: "b".into(), reason: "binary field without a length" })
        );
        let schema = builder()
            .field_with("ip", InType::Binary, OUT_TYPE_IPV6, FieldLength::Intrinsic, FieldCount::One)
            .build()
            .unwrap();
        let f = decode_payload(&schema, &[9; 16], P64).unwrap();
        assert_eq!(f.get_binary("ip"), Ok(&[9u8; 16][..]));
    }

    #[test]
    fn counted_types() {
        let schema = builder()
            .field("cs", InType::CountedString)
            .field("cas", InType::CountedAnsiString)
            .field("cb", InType::CountedBinary)
            .field("rcs", InType::ReversedCountedString)
            .field("rcas", InType::ReversedCountedAnsiString)
            .field("hex", InType::HexDump)
            .build()
            .unwrap();
        let data = Payload::new()
            .u16(4)
            .wchars("hi")
            .u16(3)
            .bytes(b"abc")
            .u16(2)
            .bytes(&[0xAA, 0xBB])
            .bytes(&4u16.to_be_bytes())
            .wchars("yo")
            .bytes(&2u16.to_be_bytes())
            .bytes(b"ok")
            .u32(1)
            .u8(0x7F)
            .build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get_str("cs"), Ok("hi"));
        assert_eq!(f.get_str("cas"), Ok("abc"));
        assert_eq!(f.get_binary("cb"), Ok(&[0xAAu8, 0xBB][..]));
        assert_eq!(f.get_str("rcs"), Ok("yo"));
        assert_eq!(f.get_str("rcas"), Ok("ok"));
        assert_eq!(f.get_binary("hex"), Ok(&[0x7Fu8][..]));
    }

    #[test]
    fn counted_string_longer_than_payload_is_truncation() {
        let schema = builder().field("cs", InType::CountedString).build().unwrap();
        let data = Payload::new().u16(10).wchars("hi").build();
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::Truncated { field: "cs".into(), needed: 10, available: 4 })
        );
        let schema = builder().field("hex", InType::HexDump).build().unwrap();
        let data = Payload::new().u32(u32::MAX).build();
        assert!(matches!(decode_payload(&schema, &data, P64), Err(DecodeError::Truncated { .. })));
    }

    #[test]
    fn non_null_terminated_strings_take_the_rest() {
        let schema = builder().field("n", InType::UInt8).field("w", InType::NonNullTerminatedString).build().unwrap();
        let data = Payload::new().u8(1).wchars("rest").build();
        assert_eq!(decode_payload(&schema, &data, P64).unwrap().get_str("w"), Ok("rest"));
        let schema = builder().field("a", InType::NonNullTerminatedAnsiString).build().unwrap();
        assert_eq!(decode_payload(&schema, b"rest", P64).unwrap().get_str("a"), Ok("rest"));
    }

    #[test]
    fn sid_formats() {
        let schema = builder().field("sid", InType::Sid).field("after", InType::UInt8).build().unwrap();
        let data = Payload::new().bytes(&SID_SYSTEM).u8(5).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get_sid("sid"), Ok("S-1-5-18"));
        assert_eq!(f.get_u8("after"), Ok(5));

        // S-1-5-21-1-2-3-1001
        let mut user = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1, 2, 3, 1001] {
            user.extend_from_slice(&sub.to_le_bytes());
        }
        user.push(0);
        assert_eq!(decode_payload(&schema, &user, P64).unwrap().get_sid("sid"), Ok("S-1-5-21-1-2-3-1001"));

        // No sub-authorities and a large authority.
        let big = [1, 0, 0x01, 0, 0, 0, 0, 0, 9];
        assert_eq!(decode_payload(&schema, &big, P64).unwrap().get_sid("sid"), Ok("S-1-0x010000000000"));

        // Mandatory label: S-1-16-12288 (high integrity).
        let mut label = vec![1, 1, 0, 0, 0, 0, 0, 16];
        label.extend_from_slice(&12288u32.to_le_bytes());
        label.push(0);
        assert_eq!(decode_payload(&schema, &label, P64).unwrap().get_sid("sid"), Ok("S-1-16-12288"));
    }

    #[test]
    fn sid_errors() {
        let schema = builder().field("sid", InType::Sid).build().unwrap();
        assert_eq!(
            decode_payload(&schema, &[], P64),
            Err(DecodeError::Truncated { field: "sid".into(), needed: 8, available: 0 })
        );
        assert_eq!(
            decode_payload(&schema, &[1], P64),
            Err(DecodeError::Truncated { field: "sid".into(), needed: 8, available: 1 })
        );
        // Claims two sub-authorities, carries one.
        let mut short = vec![1, 2, 0, 0, 0, 0, 0, 5];
        short.extend_from_slice(&18u32.to_le_bytes());
        assert_eq!(
            decode_payload(&schema, &short, P64),
            Err(DecodeError::Truncated { field: "sid".into(), needed: 16, available: 12 })
        );
        let many = [1u8, 16, 0, 0, 0, 0, 0, 5];
        assert_eq!(
            decode_payload(&schema, &many, P64),
            Err(DecodeError::Malformed { field: "sid".into(), reason: "SID with more than 15 sub-authorities" })
        );
    }

    #[test]
    fn arrays_fixed_and_counted() {
        let schema = builder()
            .field("n", InType::UInt8)
            .field_with("fixed", InType::UInt16, 0, FieldLength::Intrinsic, FieldCount::Fixed(2))
            .field_with("dynamic", InType::UInt32, 0, FieldLength::Intrinsic, FieldCount::FromField(0))
            .field_with("none", InType::UInt32, 0, FieldLength::Intrinsic, FieldCount::Fixed(0))
            .field_with("chars", InType::UnicodeChar, 0, FieldLength::Intrinsic, FieldCount::Fixed(2))
            .field_with("achars", InType::AnsiChar, 0, FieldLength::Intrinsic, FieldCount::FromField(0))
            .build()
            .unwrap();
        let data = Payload::new().u8(3).u16(1).u16(2).u32(10).u32(20).u32(30).wchars("ok").bytes(b"abc").build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert_eq!(f.get("fixed"), Some(&Value::Array(vec![Value::U16(1), Value::U16(2)])));
        assert_eq!(f.get("dynamic"), Some(&Value::Array(vec![Value::U32(10), Value::U32(20), Value::U32(30)])));
        assert_eq!(f.get("none"), Some(&Value::Array(vec![])));
        assert_eq!(f.get_str("chars"), Ok("ok"));
        assert_eq!(f.get_str("achars"), Ok("abc"));
    }

    #[test]
    fn array_count_larger_than_payload_is_truncation_not_allocation() {
        let schema = builder()
            .field("n", InType::UInt64)
            .field_with("items", InType::UInt32, 0, FieldLength::Intrinsic, FieldCount::FromField(0))
            .build()
            .unwrap();
        let data = Payload::new().u64(u64::MAX).u32(1).build();
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::Truncated { field: "items".into(), needed: 4, available: 0 })
        );
    }

    #[test]
    fn zero_width_elements_are_bounded_by_the_value_cap() {
        // Each element is an empty counted-length string: no bytes consumed per element.
        let schema = builder()
            .field("n", InType::UInt32)
            .field("zero", InType::UInt8)
            .field_with("items", InType::AnsiString, 0, FieldLength::FromField(1), FieldCount::FromField(0))
            .build()
            .unwrap();
        let data = Payload::new().u32(u32::MAX).u8(0).build();
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::TooManyValues { limit: MAX_VALUES_PER_EVENT })
        );
        // Exactly at the cap (two scalars before the array) is accepted.
        let at_cap = (MAX_VALUES_PER_EVENT - 2) as u32;
        let data = Payload::new().u32(at_cap).u8(0).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        assert!(matches!(f.get("items"), Some(Value::Array(items)) if items.len() == at_cap as usize));
        let data = Payload::new().u32(at_cap + 1).u8(0).build();
        assert_eq!(
            decode_payload(&schema, &data, P64),
            Err(DecodeError::TooManyValues { limit: MAX_VALUES_PER_EVENT })
        );
    }

    #[test]
    fn structs_and_arrays_of_structs() {
        let schema = builder()
            .field("n", InType::UInt8)
            .struct_field("pairs", FieldCount::FromField(0), &[("x", InType::UInt8), ("name", InType::AnsiString)])
            .struct_field("one", FieldCount::One, &[("v", InType::UInt16)])
            .field("end", InType::UInt8)
            .build()
            .unwrap();
        let data = Payload::new().u8(2).u8(1).astr("a").u8(2).astr("bb").u16(7).u8(0xEE).build();
        let f = decode_payload(&schema, &data, P64).unwrap();
        let Some(Value::Array(pairs)) = f.get("pairs") else { panic!("pairs must be an array") };
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            pairs[1],
            Value::Struct(vec![(Arc::from("x"), Value::U8(2)), (Arc::from("name"), Value::AnsiString("bb".into()))])
        );
        assert_eq!(f.get("one"), Some(&Value::Struct(vec![(Arc::from("v"), Value::U16(7))])));
        assert_eq!(f.get_u8("end"), Ok(0xEE));
        assert!(f.get("x").is_none(), "struct members are not top-level fields");
    }

    #[test]
    fn struct_nesting_depth_is_capped() {
        // Hand-wire a chain of structures deeper than the cap: s0 -> s1 -> ... -> leaf.
        let depth = MAX_STRUCT_DEPTH + 1;
        let mut schema = builder().field("placeholder", InType::UInt8).build().unwrap();
        schema.properties.clear();
        for level in 0..depth {
            schema.properties.push(Property {
                name: Arc::from(format!("s{level}")),
                kind: Kind::Struct { start: (level + 1) as u16, members: 1 },
                length: FieldLength::Intrinsic,
                count: FieldCount::One,
            });
        }
        schema.properties.push(Property {
            name: Arc::from("leaf"),
            kind: Kind::Scalar { in_type: InType::UInt8, out_type: 0 },
            length: FieldLength::Intrinsic,
            count: FieldCount::One,
        });
        schema.top_level = 1;
        assert_eq!(
            decode_payload(&schema, &[1], P64),
            Err(DecodeError::SchemaInvalid { reason: "structures nested too deeply" })
        );
        // One level less is fine.
        schema.properties.remove(0);
        for (level, prop) in schema.properties.iter_mut().enumerate().take(depth - 1) {
            prop.kind = Kind::Struct { start: (level + 1) as u16, members: 1 };
        }
        assert!(decode_payload(&schema, &[1], P64).is_ok());
    }

    #[test]
    fn struct_member_range_outside_the_schema_is_an_error_not_a_panic() {
        let mut schema = builder().struct_field("s", FieldCount::One, &[("m", InType::UInt8)]).build().unwrap();
        schema.properties[0].kind = Kind::Struct { start: 1, members: 5 };
        assert_eq!(
            decode_payload(&schema, &[1, 2, 3, 4, 5], P64),
            Err(DecodeError::SchemaInvalid { reason: "property index outside the schema" })
        );
    }

    #[test]
    fn unsupported_type_names_the_field() {
        let schema = builder().field("ok", InType::UInt8).field("odd", InType::Other(310)).build().unwrap();
        assert_eq!(
            decode_payload(&schema, &[1, 2, 3], P64),
            Err(DecodeError::UnsupportedType { field: "odd".into(), in_type: 310 })
        );
    }

    #[test]
    fn every_truncation_point_of_a_real_layout_is_an_error() {
        // The layout of Win32k event 463 on build 26200.
        let schema = builder()
            .field("CallerPid", InType::UInt32)
            .field("CallerProcessCreateTime", InType::FileTime)
            .field("OwnerPid", InType::UInt32)
            .field("OwnerProcessCreateTime", InType::FileTime)
            .field("ClipboardSequenceNumber", InType::UInt32)
            .build()
            .unwrap();
        let full = Payload::new().u32(100).u64(1).u32(200).u64(2).u32(7174).build();
        assert_eq!(full.len(), 28);
        for len in 0..full.len() {
            assert!(
                matches!(decode_payload(&schema, &full[..len], P64), Err(DecodeError::Truncated { .. })),
                "length {len} must be a truncation error"
            );
        }
        let f = decode_payload(&schema, &full, P64).unwrap();
        assert_eq!(f.get_u32("ClipboardSequenceNumber"), Ok(7174));
    }

    #[test]
    fn trailing_bytes_are_reported_not_rejected() {
        let schema = builder().field("a", InType::UInt8).build().unwrap();
        let f = decode_payload(&schema, &[1, 2, 3], P64).unwrap();
        assert_eq!(f.get_u8("a"), Ok(1));
        assert_eq!(f.trailing_bytes(), 2);
    }

    #[test]
    fn empty_schema_decodes_to_no_fields() {
        let schema = builder().build().unwrap();
        let f = decode_payload(&schema, &[1, 2], P64).unwrap();
        assert!(f.is_empty());
        assert_eq!(f.trailing_bytes(), 2);
    }

    #[test]
    fn arbitrary_payloads_never_panic() {
        let schema = builder()
            .field("n", InType::UInt8)
            .field("len", InType::UInt16)
            .field_with("w", InType::UnicodeString, 0, FieldLength::FromField(1), FieldCount::One)
            .field("sid", InType::Sid)
            .field_with("items", InType::CountedString, 0, FieldLength::Intrinsic, FieldCount::FromField(0))
            .struct_field("s", FieldCount::FromField(0), &[("p", InType::Pointer), ("a", InType::AnsiString)])
            .field("hex", InType::HexDump)
            .field("tail", InType::UnicodeString)
            .build()
            .unwrap();
        let mut state = 0x9E37_79B9_u32;
        for round in 0..2000 {
            let len = (round % 97) as usize;
            let mut data = vec![0u8; len];
            for byte in &mut data {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                // Bias towards small values so that some payloads get deep into the walk.
                *byte = if state & 0x300 == 0 { (state >> 24) as u8 } else { ((state >> 24) & 3) as u8 };
            }
            let _ = decode_payload(&schema, &data, if round % 2 == 0 { P64 } else { P32 });
        }
    }
}
