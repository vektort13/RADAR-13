//! Event schemas: the list of named, typed properties of one event version,
//! parsed out of the `TRACE_EVENT_INFO` buffer that TDH returns.

use std::sync::Arc;

use super::DecodeError;
use crate::Guid;

/// Largest number of properties accepted in one schema.
pub const MAX_PROPERTIES: usize = 1024;

/// Largest accepted length, in UTF-16 units, of a name inside a schema.
pub const MAX_NAME_UNITS: usize = 512;

/// Where TDH found the description of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecodingSource {
    /// An instrumentation manifest registered on the system (`DecodingSourceXMLFile`).
    Manifest,
    /// A classic MOF class (`DecodingSourceWbem`).
    Wbem,
    /// WPP software tracing.
    Wpp,
    /// TraceLogging: the schema travels inside each event.
    TraceLogging,
    /// A value this crate does not know.
    Other(i32),
}

impl DecodingSource {
    /// Maps the raw `DECODING_SOURCE` value.
    pub const fn from_raw(raw: i32) -> Self {
        match raw {
            0 => DecodingSource::Manifest,
            1 => DecodingSource::Wbem,
            2 => DecodingSource::Wpp,
            3 => DecodingSource::TraceLogging,
            other => DecodingSource::Other(other),
        }
    }

    /// Short stable name for messages.
    pub const fn name(self) -> &'static str {
        match self {
            DecodingSource::Manifest => "manifest",
            DecodingSource::Wbem => "mof",
            DecodingSource::Wpp => "wpp",
            DecodingSource::TraceLogging => "tracelogging",
            DecodingSource::Other(_) => "unknown",
        }
    }
}

/// The input type of a property: how its bytes are laid out in the payload.
/// Values are the `TDH_INTYPE_*` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InType {
    /// `win:UnicodeString` (1).
    UnicodeString,
    /// `win:AnsiString` (2).
    AnsiString,
    /// `win:Int8` (3).
    Int8,
    /// `win:UInt8` (4).
    UInt8,
    /// `win:Int16` (5).
    Int16,
    /// `win:UInt16` (6).
    UInt16,
    /// `win:Int32` (7).
    Int32,
    /// `win:UInt32` (8).
    UInt32,
    /// `win:Int64` (9).
    Int64,
    /// `win:UInt64` (10).
    UInt64,
    /// `win:Float` (11).
    Float,
    /// `win:Double` (12).
    Double,
    /// `win:Boolean` (13): four bytes.
    Boolean,
    /// `win:Binary` (14).
    Binary,
    /// `win:GUID` (15).
    Guid,
    /// `win:Pointer` (16).
    Pointer,
    /// `win:FILETIME` (17).
    FileTime,
    /// `win:SYSTEMTIME` (18).
    SystemTime,
    /// `win:SID` (19).
    Sid,
    /// `win:HexInt32` (20).
    HexInt32,
    /// `win:HexInt64` (21).
    HexInt64,
    /// Counted UTF-16 string with a little-endian `u16` byte count (22 and 300).
    CountedString,
    /// Counted 8-bit string with a little-endian `u16` byte count (23 and 301).
    CountedAnsiString,
    /// Counted binary with a little-endian `u16` byte count (25).
    CountedBinary,
    /// Counted UTF-16 string with a big-endian `u16` byte count (302).
    ReversedCountedString,
    /// Counted 8-bit string with a big-endian `u16` byte count (303).
    ReversedCountedAnsiString,
    /// UTF-16 string that runs to the end of the payload (304).
    NonNullTerminatedString,
    /// 8-bit string that runs to the end of the payload (305).
    NonNullTerminatedAnsiString,
    /// One UTF-16 unit (306).
    UnicodeChar,
    /// One 8-bit character (307).
    AnsiChar,
    /// `SIZE_T`: pointer-sized unsigned integer (308).
    SizeT,
    /// Binary with a little-endian `u32` byte count (309).
    HexDump,
    /// Any other value: the property cannot be decoded and neither can anything after it.
    Other(u16),
}

impl InType {
    /// Maps a raw `TDH_INTYPE_*` value.
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            1 => InType::UnicodeString,
            2 => InType::AnsiString,
            3 => InType::Int8,
            4 => InType::UInt8,
            5 => InType::Int16,
            6 => InType::UInt16,
            7 => InType::Int32,
            8 => InType::UInt32,
            9 => InType::Int64,
            10 => InType::UInt64,
            11 => InType::Float,
            12 => InType::Double,
            13 => InType::Boolean,
            14 => InType::Binary,
            15 => InType::Guid,
            16 => InType::Pointer,
            17 => InType::FileTime,
            18 => InType::SystemTime,
            19 => InType::Sid,
            20 => InType::HexInt32,
            21 => InType::HexInt64,
            22 | 300 => InType::CountedString,
            23 | 301 => InType::CountedAnsiString,
            25 => InType::CountedBinary,
            302 => InType::ReversedCountedString,
            303 => InType::ReversedCountedAnsiString,
            304 => InType::NonNullTerminatedString,
            305 => InType::NonNullTerminatedAnsiString,
            306 => InType::UnicodeChar,
            307 => InType::AnsiChar,
            308 => InType::SizeT,
            309 => InType::HexDump,
            other => InType::Other(other),
        }
    }

    /// The canonical raw `TDH_INTYPE_*` value (22/23 for the counted strings).
    pub const fn raw(self) -> u16 {
        match self {
            InType::UnicodeString => 1,
            InType::AnsiString => 2,
            InType::Int8 => 3,
            InType::UInt8 => 4,
            InType::Int16 => 5,
            InType::UInt16 => 6,
            InType::Int32 => 7,
            InType::UInt32 => 8,
            InType::Int64 => 9,
            InType::UInt64 => 10,
            InType::Float => 11,
            InType::Double => 12,
            InType::Boolean => 13,
            InType::Binary => 14,
            InType::Guid => 15,
            InType::Pointer => 16,
            InType::FileTime => 17,
            InType::SystemTime => 18,
            InType::Sid => 19,
            InType::HexInt32 => 20,
            InType::HexInt64 => 21,
            InType::CountedString => 22,
            InType::CountedAnsiString => 23,
            InType::CountedBinary => 25,
            InType::ReversedCountedString => 302,
            InType::ReversedCountedAnsiString => 303,
            InType::NonNullTerminatedString => 304,
            InType::NonNullTerminatedAnsiString => 305,
            InType::UnicodeChar => 306,
            InType::AnsiChar => 307,
            InType::SizeT => 308,
            InType::HexDump => 309,
            InType::Other(raw) => raw,
        }
    }
}

/// `TDH_OUTTYPE_IPV6`: a binary property with this output type and no length is 16 bytes.
pub const OUT_TYPE_IPV6: u16 = 24;
/// `TDH_OUTTYPE_UTF8`: an 8-bit string with this output type is UTF-8.
pub const OUT_TYPE_UTF8: u16 = 35;

/// How long one element of a property is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldLength {
    /// Decided by the input type (fixed width, NUL terminator or length prefix).
    Intrinsic,
    /// A fixed length from the schema: UTF-16 units for wide strings, bytes otherwise.
    Fixed(u16),
    /// The value of the property with this index, in the same units.
    FromField(u16),
}

/// How many elements a property has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldCount {
    /// Not an array.
    One,
    /// An array with a fixed number of elements.
    Fixed(u16),
    /// An array whose length is the value of the property with this index.
    FromField(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Scalar {
        in_type: InType,
        out_type: u16,
    },
    /// Members are the properties `start .. start + members`.
    Struct {
        start: u16,
        members: u16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Property {
    pub(crate) name: Arc<str>,
    pub(crate) kind: Kind,
    pub(crate) length: FieldLength,
    pub(crate) count: FieldCount,
}

/// Public description of one top-level field of a schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldInfo<'a> {
    /// Field name as written in the provider manifest.
    pub name: &'a str,
    /// Input type, or `None` when the field is a structure.
    pub in_type: Option<InType>,
    /// Whether the field is an array.
    pub is_array: bool,
}

/// The layout of one event version: named, typed properties in payload order.
///
/// A schema is immutable once built. It is obtained from TDH (see
/// [`super::Decoder`]), parsed from a raw `TRACE_EVENT_INFO` buffer with
/// [`Schema::from_trace_event_info`], or assembled by hand with
/// [`SchemaBuilder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    pub(crate) provider: Guid,
    pub(crate) id: u16,
    pub(crate) version: u8,
    pub(crate) source: DecodingSource,
    pub(crate) provider_name: Option<String>,
    pub(crate) task_name: Option<String>,
    pub(crate) properties: Vec<Property>,
    pub(crate) top_level: usize,
}

impl Schema {
    /// Provider the schema belongs to.
    pub fn provider(&self) -> Guid {
        self.provider
    }

    /// Event id.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Event version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Where the description came from.
    pub fn source(&self) -> DecodingSource {
        self.source
    }

    /// Provider name from the manifest, when present.
    pub fn provider_name(&self) -> Option<&str> {
        self.provider_name.as_deref()
    }

    /// Task name from the manifest, when present.
    pub fn task_name(&self) -> Option<&str> {
        self.task_name.as_deref()
    }

    /// The top-level fields in payload order.
    pub fn fields(&self) -> impl Iterator<Item = FieldInfo<'_>> {
        self.properties.iter().take(self.top_level).map(|p| FieldInfo {
            name: &p.name,
            in_type: match p.kind {
                Kind::Scalar { in_type, .. } => Some(in_type),
                Kind::Struct { .. } => None,
            },
            is_array: !matches!(p.count, FieldCount::One),
        })
    }

    /// The first top-level field with this exact name.
    pub fn field(&self, name: &str) -> Option<FieldInfo<'_>> {
        self.fields().find(|f| f.name == name)
    }

    /// Parses the `TRACE_EVENT_INFO` structure returned by
    /// `TdhGetEventInformation`.
    ///
    /// Algorithm. The buffer starts with a fixed 112-byte header followed by
    /// `PropertyCount` records of 24 bytes (`EVENT_PROPERTY_INFO`); names are
    /// NUL-terminated UTF-16 strings addressed by byte offsets from the start
    /// of the buffer. Every offset and count read from the buffer is checked
    /// against the buffer length before use:
    ///
    /// * `PropertyCount <= `[`MAX_PROPERTIES`], `TopLevelPropertyCount <= PropertyCount`,
    ///   and the property array must fit in the buffer;
    /// * a property name must start inside the buffer, be terminated inside
    ///   it and be at most [`MAX_NAME_UNITS`] units long;
    /// * a structure property (flag `PropertyStruct`) must reference members
    ///   that lie inside the array and strictly after itself (so nesting cannot loop);
    /// * a length or count taken from another property (`PropertyParamLength`,
    ///   `PropertyParamCount`) must reference an index inside the array.
    ///
    /// Any violation yields [`DecodeError::SchemaInvalid`]; nothing is read
    /// out of bounds and nothing panics, whatever the bytes are.
    pub fn from_trace_event_info(buffer: &[u8]) -> Result<Self, DecodeError> {
        let r = Reader { buffer };
        if buffer.len() < layout::HEADER_LEN {
            return Err(invalid("buffer shorter than the TRACE_EVENT_INFO header"));
        }
        let provider = Guid::from_le_bytes(r.array16(layout::PROVIDER_GUID)?);
        let id = r.u16(layout::EVENT_ID)?;
        let version = r.u8(layout::EVENT_VERSION)?;
        let source = DecodingSource::from_raw(r.u32(layout::DECODING_SOURCE)? as i32);
        let provider_name = r.optional_name(layout::PROVIDER_NAME_OFFSET)?;
        let task_name = r.optional_name(layout::TASK_NAME_OFFSET)?;
        let property_count = r.u32(layout::PROPERTY_COUNT)? as usize;
        let top_level = r.u32(layout::TOP_LEVEL_PROPERTY_COUNT)? as usize;
        if property_count > MAX_PROPERTIES {
            return Err(invalid("too many properties"));
        }
        if top_level > property_count {
            return Err(invalid("top-level property count exceeds property count"));
        }
        let mut properties = Vec::with_capacity(property_count);
        for index in 0..property_count {
            // `index <= MAX_PROPERTIES`, so this cannot overflow.
            let base = layout::HEADER_LEN + index * layout::PROPERTY_LEN;
            let flags = r.u32(base + layout::P_FLAGS)?;
            let name_offset = r.u32(base + layout::P_NAME_OFFSET)? as usize;
            let name: Arc<str> = Arc::from(r.name(name_offset)?);
            let kind = if flags & layout::FLAG_STRUCT != 0 {
                let start = r.u16(base + layout::P_TYPE_A)?;
                let members = r.u16(base + layout::P_TYPE_B)?;
                let end = usize::from(start) + usize::from(members);
                if usize::from(start) <= index || end > property_count {
                    return Err(invalid("structure members out of range"));
                }
                Kind::Struct { start, members }
            } else {
                Kind::Scalar {
                    in_type: InType::from_raw(r.u16(base + layout::P_TYPE_A)?),
                    out_type: r.u16(base + layout::P_TYPE_B)?,
                }
            };
            let count_raw = r.u16(base + layout::P_COUNT)?;
            let length_raw = r.u16(base + layout::P_LENGTH)?;
            let count = if flags & layout::FLAG_PARAM_COUNT != 0 {
                if usize::from(count_raw) >= property_count {
                    return Err(invalid("count refers to a property outside the schema"));
                }
                FieldCount::FromField(count_raw)
            } else if flags & layout::FLAG_PARAM_FIXED_COUNT != 0 || count_raw > 1 {
                FieldCount::Fixed(count_raw)
            } else {
                FieldCount::One
            };
            let length = if flags & layout::FLAG_PARAM_LENGTH != 0 {
                if usize::from(length_raw) >= property_count {
                    return Err(invalid("length refers to a property outside the schema"));
                }
                FieldLength::FromField(length_raw)
            } else if flags & layout::FLAG_PARAM_FIXED_LENGTH != 0 || length_raw != 0 {
                FieldLength::Fixed(length_raw)
            } else {
                FieldLength::Intrinsic
            };
            properties.push(Property { name, kind, length, count });
        }
        Ok(Self { provider, id, version, source, provider_name, task_name, properties, top_level })
    }
}

fn invalid(reason: &'static str) -> DecodeError {
    DecodeError::SchemaInvalid { reason }
}

/// Byte offsets inside `TRACE_EVENT_INFO` / `EVENT_PROPERTY_INFO`. The layout
/// has no pointers, so it is the same for 32- and 64-bit processes; a unit
/// test checks these numbers against the `windows` crate definitions.
pub(crate) mod layout {
    pub(crate) const PROVIDER_GUID: usize = 0;
    pub(crate) const EVENT_ID: usize = 32;
    pub(crate) const EVENT_VERSION: usize = 34;
    pub(crate) const DECODING_SOURCE: usize = 48;
    pub(crate) const PROVIDER_NAME_OFFSET: usize = 52;
    pub(crate) const TASK_NAME_OFFSET: usize = 68;
    pub(crate) const PROPERTY_COUNT: usize = 100;
    pub(crate) const TOP_LEVEL_PROPERTY_COUNT: usize = 104;
    /// Size of the header, i.e. offset of `EventPropertyInfoArray`.
    pub(crate) const HEADER_LEN: usize = 112;
    /// Size of one `EVENT_PROPERTY_INFO`.
    pub(crate) const PROPERTY_LEN: usize = 24;
    pub(crate) const P_FLAGS: usize = 0;
    pub(crate) const P_NAME_OFFSET: usize = 4;
    /// `InType` or `StructStartIndex`.
    pub(crate) const P_TYPE_A: usize = 8;
    /// `OutType` or `NumOfStructMembers`.
    pub(crate) const P_TYPE_B: usize = 10;
    pub(crate) const P_COUNT: usize = 16;
    pub(crate) const P_LENGTH: usize = 18;

    pub(crate) const FLAG_STRUCT: u32 = 0x1;
    pub(crate) const FLAG_PARAM_LENGTH: u32 = 0x2;
    pub(crate) const FLAG_PARAM_COUNT: u32 = 0x4;
    pub(crate) const FLAG_PARAM_FIXED_LENGTH: u32 = 0x10;
    pub(crate) const FLAG_PARAM_FIXED_COUNT: u32 = 0x20;
}

/// Bounds-checked little-endian reads from a schema buffer.
struct Reader<'a> {
    buffer: &'a [u8],
}

impl Reader<'_> {
    fn bytes(&self, offset: usize, len: usize) -> Result<&[u8], DecodeError> {
        offset
            .checked_add(len)
            .and_then(|end| self.buffer.get(offset..end))
            .ok_or(invalid("offset outside the schema buffer"))
    }

    fn u8(&self, offset: usize) -> Result<u8, DecodeError> {
        self.bytes(offset, 1)?.first().copied().ok_or(invalid("offset outside the schema buffer"))
    }

    fn u16(&self, offset: usize) -> Result<u16, DecodeError> {
        let b = self.bytes(offset, 2)?;
        <[u8; 2]>::try_from(b).map(u16::from_le_bytes).map_err(|_| invalid("offset outside the schema buffer"))
    }

    fn u32(&self, offset: usize) -> Result<u32, DecodeError> {
        let b = self.bytes(offset, 4)?;
        <[u8; 4]>::try_from(b).map(u32::from_le_bytes).map_err(|_| invalid("offset outside the schema buffer"))
    }

    fn array16(&self, offset: usize) -> Result<[u8; 16], DecodeError> {
        <[u8; 16]>::try_from(self.bytes(offset, 16)?).map_err(|_| invalid("offset outside the schema buffer"))
    }

    /// A NUL-terminated UTF-16 string that starts at `offset`.
    fn name(&self, offset: usize) -> Result<String, DecodeError> {
        let tail = self.buffer.get(offset..).ok_or(invalid("name offset outside the schema buffer"))?;
        let mut units = Vec::new();
        for pair in tail.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(*pair);
            if unit == 0 {
                return Ok(String::from_utf16_lossy(&units));
            }
            if units.len() >= MAX_NAME_UNITS {
                return Err(invalid("name too long"));
            }
            units.push(unit);
        }
        Err(invalid("name not terminated inside the schema buffer"))
    }

    /// A name whose offset field may be zero ("absent"). Trailing whitespace
    /// that some manifests leave in provider/task names is trimmed.
    fn optional_name(&self, field_offset: usize) -> Result<Option<String>, DecodeError> {
        match self.u32(field_offset)? as usize {
            0 => Ok(None),
            offset => Ok(Some(self.name(offset)?.trim_end().to_string())),
        }
    }
}

/// Assembles a [`Schema`] by hand, for tests and for offline decoding.
///
/// Fields are appended in payload order. The builder cannot express every
/// schema TDH can return (nested structures inside structures are not
/// offered); it covers what the decoder's tests and callers need.
#[derive(Clone, Debug)]
pub struct SchemaBuilder {
    provider: Guid,
    id: u16,
    version: u8,
    top: Vec<Property>,
    /// Member lists of structure fields, by position in `top`.
    structs: Vec<(usize, Vec<Property>)>,
}

impl SchemaBuilder {
    /// Starts a manifest-style schema for `(provider, id, version)`.
    pub fn new(provider: Guid, id: u16, version: u8) -> Self {
        Self { provider, id, version, top: Vec::new(), structs: Vec::new() }
    }

    /// Appends a scalar field whose length is decided by its type.
    pub fn field(self, name: &str, in_type: InType) -> Self {
        self.field_with(name, in_type, 0, FieldLength::Intrinsic, FieldCount::One)
    }

    /// Appends a field with explicit output type, length and count.
    /// `FromField` indexes refer to top-level fields in the order they were added.
    pub fn field_with(
        mut self,
        name: &str,
        in_type: InType,
        out_type: u16,
        length: FieldLength,
        count: FieldCount,
    ) -> Self {
        self.top.push(Property { name: Arc::from(name), kind: Kind::Scalar { in_type, out_type }, length, count });
        self
    }

    /// Appends a structure field with scalar members of intrinsic length.
    pub fn struct_field(mut self, name: &str, count: FieldCount, members: &[(&str, InType)]) -> Self {
        let member_props = members
            .iter()
            .map(|(member, in_type)| Property {
                name: Arc::from(*member),
                kind: Kind::Scalar { in_type: *in_type, out_type: 0 },
                length: FieldLength::Intrinsic,
                count: FieldCount::One,
            })
            .collect();
        self.structs.push((self.top.len(), member_props));
        // The member range is filled in by `build`, once the number of top-level fields is known.
        self.top.push(Property {
            name: Arc::from(name),
            kind: Kind::Struct { start: 0, members: 0 },
            length: FieldLength::Intrinsic,
            count,
        });
        self
    }

    /// Finishes the schema. Fails with [`DecodeError::SchemaInvalid`] when it
    /// has more than [`MAX_PROPERTIES`] properties in total.
    pub fn build(self) -> Result<Schema, DecodeError> {
        let top_level = self.top.len();
        let mut properties = self.top;
        for (position, members) in self.structs {
            let start = properties.len();
            let count = members.len();
            if start + count > MAX_PROPERTIES {
                return Err(invalid("too many properties"));
            }
            properties.extend(members);
            if let Some(owner) = properties.get_mut(position) {
                // Both fit in u16 because of the MAX_PROPERTIES check above.
                owner.kind = Kind::Struct { start: start as u16, members: count as u16 };
            }
        }
        if properties.len() > MAX_PROPERTIES {
            return Err(invalid("too many properties"));
        }
        Ok(Schema {
            provider: self.provider,
            id: self.id,
            version: self.version,
            source: DecodingSource::Manifest,
            provider_name: None,
            task_name: None,
            properties,
            top_level,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Serialises a `TRACE_EVENT_INFO` buffer the way TDH lays it out.
    use super::layout::*;
    use super::*;

    pub(crate) struct RawProperty {
        pub(crate) flags: u32,
        pub(crate) name: &'static str,
        pub(crate) type_a: u16,
        pub(crate) type_b: u16,
        pub(crate) count: u16,
        pub(crate) length: u16,
    }

    impl RawProperty {
        pub(crate) fn scalar(name: &'static str, in_type: u16) -> Self {
            Self { flags: 0, name, type_a: in_type, type_b: 0, count: 1, length: 0 }
        }
    }

    pub(crate) fn trace_event_info(
        provider: Guid,
        id: u16,
        version: u8,
        source: i32,
        top_level: u32,
        props: &[RawProperty],
    ) -> Vec<u8> {
        let mut buffer = vec![0u8; HEADER_LEN + props.len() * PROPERTY_LEN];
        buffer[PROVIDER_GUID..PROVIDER_GUID + 16].copy_from_slice(&provider.to_le_bytes());
        buffer[EVENT_ID..EVENT_ID + 2].copy_from_slice(&id.to_le_bytes());
        buffer[EVENT_VERSION] = version;
        buffer[DECODING_SOURCE..DECODING_SOURCE + 4].copy_from_slice(&source.to_le_bytes());
        buffer[PROPERTY_COUNT..PROPERTY_COUNT + 4].copy_from_slice(&(props.len() as u32).to_le_bytes());
        buffer[TOP_LEVEL_PROPERTY_COUNT..TOP_LEVEL_PROPERTY_COUNT + 4].copy_from_slice(&top_level.to_le_bytes());
        let provider_name_at = append_name(&mut buffer, "Test-Provider ");
        buffer[PROVIDER_NAME_OFFSET..PROVIDER_NAME_OFFSET + 4].copy_from_slice(&provider_name_at.to_le_bytes());
        for (index, p) in props.iter().enumerate() {
            let name_at = append_name(&mut buffer, p.name);
            let base = HEADER_LEN + index * PROPERTY_LEN;
            buffer[base + P_FLAGS..base + P_FLAGS + 4].copy_from_slice(&p.flags.to_le_bytes());
            buffer[base + P_NAME_OFFSET..base + P_NAME_OFFSET + 4].copy_from_slice(&name_at.to_le_bytes());
            buffer[base + P_TYPE_A..base + P_TYPE_A + 2].copy_from_slice(&p.type_a.to_le_bytes());
            buffer[base + P_TYPE_B..base + P_TYPE_B + 2].copy_from_slice(&p.type_b.to_le_bytes());
            buffer[base + P_COUNT..base + P_COUNT + 2].copy_from_slice(&p.count.to_le_bytes());
            buffer[base + P_LENGTH..base + P_LENGTH + 2].copy_from_slice(&p.length.to_le_bytes());
        }
        buffer
    }

    fn append_name(buffer: &mut Vec<u8>, name: &str) -> u32 {
        let at = buffer.len() as u32;
        for unit in name.encode_utf16().chain(std::iter::once(0)) {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        at
    }
}

#[cfg(test)]
mod tests {
    use super::layout::*;
    use super::test_support::{RawProperty, trace_event_info};
    use super::*;
    use std::mem::{offset_of, size_of};
    use windows::Win32::System::Diagnostics::Etw::{
        EVENT_DESCRIPTOR, EVENT_PROPERTY_INFO, PropertyParamCount, PropertyParamFixedCount, PropertyParamFixedLength,
        PropertyParamLength, PropertyStruct, TRACE_EVENT_INFO,
    };

    #[test]
    fn layout_constants_match_the_windows_definitions() {
        assert_eq!(offset_of!(TRACE_EVENT_INFO, ProviderGuid), PROVIDER_GUID);
        assert_eq!(offset_of!(TRACE_EVENT_INFO, EventDescriptor) + offset_of!(EVENT_DESCRIPTOR, Id), EVENT_ID);
        assert_eq!(
            offset_of!(TRACE_EVENT_INFO, EventDescriptor) + offset_of!(EVENT_DESCRIPTOR, Version),
            EVENT_VERSION
        );
        assert_eq!(offset_of!(TRACE_EVENT_INFO, DecodingSource), DECODING_SOURCE);
        assert_eq!(offset_of!(TRACE_EVENT_INFO, ProviderNameOffset), PROVIDER_NAME_OFFSET);
        assert_eq!(offset_of!(TRACE_EVENT_INFO, TaskNameOffset), TASK_NAME_OFFSET);
        assert_eq!(offset_of!(TRACE_EVENT_INFO, PropertyCount), PROPERTY_COUNT);
        assert_eq!(offset_of!(TRACE_EVENT_INFO, TopLevelPropertyCount), TOP_LEVEL_PROPERTY_COUNT);
        assert_eq!(offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray), HEADER_LEN);
        assert_eq!(size_of::<EVENT_PROPERTY_INFO>(), PROPERTY_LEN);
        assert_eq!(offset_of!(EVENT_PROPERTY_INFO, Flags), P_FLAGS);
        assert_eq!(offset_of!(EVENT_PROPERTY_INFO, NameOffset), P_NAME_OFFSET);
        assert_eq!(offset_of!(EVENT_PROPERTY_INFO, Anonymous1), P_TYPE_A);
        assert_eq!(offset_of!(EVENT_PROPERTY_INFO, Anonymous2), P_COUNT);
        assert_eq!(offset_of!(EVENT_PROPERTY_INFO, Anonymous3), P_LENGTH);
        assert_eq!(PropertyStruct.0 as u32, FLAG_STRUCT);
        assert_eq!(PropertyParamLength.0 as u32, FLAG_PARAM_LENGTH);
        assert_eq!(PropertyParamCount.0 as u32, FLAG_PARAM_COUNT);
        assert_eq!(PropertyParamFixedLength.0 as u32, FLAG_PARAM_FIXED_LENGTH);
        assert_eq!(PropertyParamFixedCount.0 as u32, FLAG_PARAM_FIXED_COUNT);
    }

    #[test]
    fn in_type_raw_values_match_the_windows_constants() {
        use windows::Win32::System::Diagnostics::Etw as etw;
        let pairs = [
            (etw::TDH_INTYPE_UNICODESTRING.0, InType::UnicodeString),
            (etw::TDH_INTYPE_ANSISTRING.0, InType::AnsiString),
            (etw::TDH_INTYPE_INT8.0, InType::Int8),
            (etw::TDH_INTYPE_UINT8.0, InType::UInt8),
            (etw::TDH_INTYPE_INT16.0, InType::Int16),
            (etw::TDH_INTYPE_UINT16.0, InType::UInt16),
            (etw::TDH_INTYPE_INT32.0, InType::Int32),
            (etw::TDH_INTYPE_UINT32.0, InType::UInt32),
            (etw::TDH_INTYPE_INT64.0, InType::Int64),
            (etw::TDH_INTYPE_UINT64.0, InType::UInt64),
            (etw::TDH_INTYPE_FLOAT.0, InType::Float),
            (etw::TDH_INTYPE_DOUBLE.0, InType::Double),
            (etw::TDH_INTYPE_BOOLEAN.0, InType::Boolean),
            (etw::TDH_INTYPE_BINARY.0, InType::Binary),
            (etw::TDH_INTYPE_GUID.0, InType::Guid),
            (etw::TDH_INTYPE_POINTER.0, InType::Pointer),
            (etw::TDH_INTYPE_FILETIME.0, InType::FileTime),
            (etw::TDH_INTYPE_SYSTEMTIME.0, InType::SystemTime),
            (etw::TDH_INTYPE_SID.0, InType::Sid),
            (etw::TDH_INTYPE_HEXINT32.0, InType::HexInt32),
            (etw::TDH_INTYPE_HEXINT64.0, InType::HexInt64),
            (etw::TDH_INTYPE_MANIFEST_COUNTEDSTRING.0, InType::CountedString),
            (etw::TDH_INTYPE_MANIFEST_COUNTEDANSISTRING.0, InType::CountedAnsiString),
            (etw::TDH_INTYPE_MANIFEST_COUNTEDBINARY.0, InType::CountedBinary),
            (etw::TDH_INTYPE_REVERSEDCOUNTEDSTRING.0, InType::ReversedCountedString),
            (etw::TDH_INTYPE_REVERSEDCOUNTEDANSISTRING.0, InType::ReversedCountedAnsiString),
            (etw::TDH_INTYPE_NONNULLTERMINATEDSTRING.0, InType::NonNullTerminatedString),
            (etw::TDH_INTYPE_NONNULLTERMINATEDANSISTRING.0, InType::NonNullTerminatedAnsiString),
            (etw::TDH_INTYPE_UNICODECHAR.0, InType::UnicodeChar),
            (etw::TDH_INTYPE_ANSICHAR.0, InType::AnsiChar),
            (etw::TDH_INTYPE_SIZET.0, InType::SizeT),
            (etw::TDH_INTYPE_HEXDUMP.0, InType::HexDump),
        ];
        for (raw, expected) in pairs {
            let raw = raw as u16;
            assert_eq!(InType::from_raw(raw), expected, "raw {raw}");
            assert_eq!(expected.raw(), raw, "{expected:?}");
        }
        assert_eq!(InType::from_raw(etw::TDH_INTYPE_COUNTEDSTRING.0 as u16), InType::CountedString);
        assert_eq!(InType::from_raw(etw::TDH_INTYPE_COUNTEDANSISTRING.0 as u16), InType::CountedAnsiString);
        assert_eq!(InType::from_raw(etw::TDH_INTYPE_WBEMSID.0 as u16), InType::Other(310));
        assert_eq!(InType::from_raw(0), InType::Other(0));
        assert_eq!(InType::Other(999).raw(), 999);
        assert_eq!(etw::TDH_OUTTYPE_IPV6.0 as u16, OUT_TYPE_IPV6);
        assert_eq!(etw::TDH_OUTTYPE_UTF8.0 as u16, OUT_TYPE_UTF8);
    }

    #[test]
    fn decoding_source_mapping() {
        use windows::Win32::System::Diagnostics::Etw as etw;
        assert_eq!(DecodingSource::from_raw(etw::DecodingSourceXMLFile.0), DecodingSource::Manifest);
        assert_eq!(DecodingSource::from_raw(etw::DecodingSourceWbem.0), DecodingSource::Wbem);
        assert_eq!(DecodingSource::from_raw(etw::DecodingSourceWPP.0), DecodingSource::Wpp);
        assert_eq!(DecodingSource::from_raw(etw::DecodingSourceTlg.0), DecodingSource::TraceLogging);
        assert_eq!(DecodingSource::from_raw(77), DecodingSource::Other(77));
        assert_eq!(DecodingSource::TraceLogging.name(), "tracelogging");
    }

    fn provider() -> Guid {
        Guid::from_u128(0x8C416C79_D49B_4F01_A467_E56D3AA8234C)
    }

    #[test]
    fn parses_a_flat_schema() {
        let buffer = trace_event_info(
            provider(),
            463,
            0,
            0,
            3,
            &[
                RawProperty::scalar("CallerPid", 8),
                RawProperty::scalar("CallerProcessCreateTime", 17),
                RawProperty { type_b: 1, ..RawProperty::scalar("Name", 1) },
            ],
        );
        let schema = Schema::from_trace_event_info(&buffer).unwrap();
        assert_eq!(schema.provider(), provider());
        assert_eq!((schema.id(), schema.version()), (463, 0));
        assert_eq!(schema.source(), DecodingSource::Manifest);
        assert_eq!(schema.provider_name(), Some("Test-Provider"));
        assert_eq!(schema.task_name(), None);
        let fields: Vec<_> = schema.fields().collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], FieldInfo { name: "CallerPid", in_type: Some(InType::UInt32), is_array: false });
        assert_eq!(fields[1].in_type, Some(InType::FileTime));
        assert_eq!(schema.field("Name").unwrap().in_type, Some(InType::UnicodeString));
        assert!(schema.field("name").is_none());
    }

    #[test]
    fn parses_lengths_counts_and_structs() {
        let buffer = trace_event_info(
            provider(),
            1,
            2,
            0,
            4,
            &[
                RawProperty::scalar("Len", 6),
                RawProperty { flags: FLAG_PARAM_LENGTH, length: 0, ..RawProperty::scalar("Blob", 14) },
                RawProperty { flags: FLAG_PARAM_COUNT, count: 0, ..RawProperty::scalar("Items", 8) },
                RawProperty { flags: FLAG_STRUCT, name: "Pair", type_a: 4, type_b: 2, count: 3, length: 0 },
                RawProperty::scalar("X", 8),
                RawProperty { length: 5, ..RawProperty::scalar("Y", 2) },
            ],
        );
        let schema = Schema::from_trace_event_info(&buffer).unwrap();
        assert_eq!(schema.top_level, 4);
        assert_eq!(schema.properties[1].length, FieldLength::FromField(0));
        assert_eq!(schema.properties[2].count, FieldCount::FromField(0));
        assert_eq!(schema.properties[3].kind, Kind::Struct { start: 4, members: 2 });
        assert_eq!(schema.properties[3].count, FieldCount::Fixed(3));
        assert_eq!(schema.properties[5].length, FieldLength::Fixed(5));
        let pair = schema.field("Pair").unwrap();
        assert_eq!((pair.in_type, pair.is_array), (None, true));
        assert!(schema.field("X").is_none(), "struct members are not top-level fields");
    }

    #[test]
    fn fixed_count_flag_makes_a_one_element_array() {
        let buffer = trace_event_info(
            provider(),
            1,
            0,
            0,
            1,
            &[RawProperty { flags: FLAG_PARAM_FIXED_COUNT, count: 1, ..RawProperty::scalar("One", 8) }],
        );
        let schema = Schema::from_trace_event_info(&buffer).unwrap();
        assert_eq!(schema.properties[0].count, FieldCount::Fixed(1));
    }

    #[test]
    fn rejects_short_and_inconsistent_buffers() {
        let good = trace_event_info(provider(), 1, 0, 0, 1, &[RawProperty::scalar("A", 8)]);
        for len in [0, 1, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + PROPERTY_LEN - 1] {
            assert!(
                matches!(Schema::from_trace_event_info(&good[..len]), Err(DecodeError::SchemaInvalid { .. })),
                "length {len}"
            );
        }

        let mut too_many = good.clone();
        too_many[PROPERTY_COUNT..PROPERTY_COUNT + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Schema::from_trace_event_info(&too_many), Err(invalid("too many properties")));

        let mut top_exceeds = good.clone();
        top_exceeds[TOP_LEVEL_PROPERTY_COUNT..TOP_LEVEL_PROPERTY_COUNT + 4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            Schema::from_trace_event_info(&top_exceeds),
            Err(invalid("top-level property count exceeds property count"))
        );

        let mut bad_name = good.clone();
        let at = HEADER_LEN + P_NAME_OFFSET;
        bad_name[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Schema::from_trace_event_info(&bad_name), Err(invalid("name offset outside the schema buffer")));

        // Cut the buffer in the middle of the last name: no terminator inside the buffer.
        let unterminated = &good[..good.len() - 2];
        assert_eq!(
            Schema::from_trace_event_info(unterminated),
            Err(invalid("name not terminated inside the schema buffer"))
        );
    }

    #[test]
    fn rejects_overlong_names() {
        let long: &'static str = Box::leak("n".repeat(MAX_NAME_UNITS + 1).into_boxed_str());
        let buffer = trace_event_info(provider(), 1, 0, 0, 1, &[RawProperty::scalar(long, 8)]);
        assert_eq!(Schema::from_trace_event_info(&buffer), Err(invalid("name too long")));
        let ok: &'static str = Box::leak("n".repeat(MAX_NAME_UNITS).into_boxed_str());
        let buffer = trace_event_info(provider(), 1, 0, 0, 1, &[RawProperty::scalar(ok, 8)]);
        assert!(Schema::from_trace_event_info(&buffer).is_ok());
    }

    #[test]
    fn rejects_bad_struct_and_parameter_references() {
        // A structure that names itself as a member would recurse forever.
        let self_ref = trace_event_info(
            provider(),
            1,
            0,
            0,
            1,
            &[RawProperty { flags: FLAG_STRUCT, name: "S", type_a: 0, type_b: 1, count: 1, length: 0 }],
        );
        assert_eq!(Schema::from_trace_event_info(&self_ref), Err(invalid("structure members out of range")));

        let past_end = trace_event_info(
            provider(),
            1,
            0,
            0,
            1,
            &[
                RawProperty { flags: FLAG_STRUCT, name: "S", type_a: 1, type_b: 2, count: 1, length: 0 },
                RawProperty::scalar("M", 8),
            ],
        );
        assert_eq!(Schema::from_trace_event_info(&past_end), Err(invalid("structure members out of range")));

        let bad_length = trace_event_info(
            provider(),
            1,
            0,
            0,
            1,
            &[RawProperty { flags: FLAG_PARAM_LENGTH, length: 9, ..RawProperty::scalar("B", 14) }],
        );
        assert_eq!(
            Schema::from_trace_event_info(&bad_length),
            Err(invalid("length refers to a property outside the schema"))
        );

        let bad_count = trace_event_info(
            provider(),
            1,
            0,
            0,
            1,
            &[RawProperty { flags: FLAG_PARAM_COUNT, count: 1, ..RawProperty::scalar("B", 8) }],
        );
        assert_eq!(
            Schema::from_trace_event_info(&bad_count),
            Err(invalid("count refers to a property outside the schema"))
        );
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // A deterministic pseudo-random sweep: whatever the bytes, the parser returns.
        let mut state = 0x1234_5678_u32;
        for len in (0..600).step_by(7) {
            let mut buffer = vec![0u8; len];
            for byte in &mut buffer {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 24) as u8;
            }
            // Keep the property count small so the parser gets past the header checks sometimes.
            if len > PROPERTY_COUNT + 8 {
                buffer[PROPERTY_COUNT..PROPERTY_COUNT + 4].copy_from_slice(&((len as u32) % 5).to_le_bytes());
                buffer[TOP_LEVEL_PROPERTY_COUNT..TOP_LEVEL_PROPERTY_COUNT + 4].copy_from_slice(&0u32.to_le_bytes());
            }
            let _ = Schema::from_trace_event_info(&buffer);
        }
    }

    #[test]
    fn builder_places_struct_members_after_top_level_fields() {
        let schema = SchemaBuilder::new(provider(), 9, 1)
            .field("A", InType::UInt32)
            .struct_field("S", FieldCount::Fixed(2), &[("X", InType::UInt8), ("Y", InType::UInt16)])
            .field("B", InType::UnicodeString)
            .build()
            .unwrap();
        assert_eq!(schema.top_level, 3);
        assert_eq!(schema.properties.len(), 5);
        assert_eq!(schema.properties[1].kind, Kind::Struct { start: 3, members: 2 });
        assert_eq!(&*schema.properties[3].name, "X");
        assert_eq!(schema.fields().map(|f| f.name).collect::<Vec<_>>(), ["A", "S", "B"]);
        assert_eq!(schema.source(), DecodingSource::Manifest);
    }

    #[test]
    fn builder_refuses_too_many_properties() {
        let mut builder = SchemaBuilder::new(provider(), 9, 1);
        for _ in 0..MAX_PROPERTIES {
            builder = builder.field("f", InType::UInt8);
        }
        assert!(builder.clone().build().is_ok());
        assert_eq!(builder.clone().field("one more", InType::UInt8).build(), Err(invalid("too many properties")));
        assert_eq!(
            builder.struct_field("s", FieldCount::One, &[("m", InType::UInt8)]).build(),
            Err(invalid("too many properties"))
        );
    }
}
