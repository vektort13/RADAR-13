//! Schema-driven decoding of ETW payloads.
//!
//! # What this module does
//!
//! An ETW payload is a run of bytes with no self-description; its layout is
//! published by the provider (for the providers RADAR-13 uses: in an
//! instrumentation manifest registered with Windows). This module asks the
//! Trace Data Helper (TDH) for that layout **once per `(provider, event id,
//! event version)`**, keeps it in a bounded cache, and then decodes every
//! payload itself with a bounds-checked walk. TDH is *not* called per field or
//! per event.
//!
//! # Algorithm
//!
//! 1. **Schema lookup** ([`Decoder::schema`]). The key is `(provider GUID,
//!    event id, event version)`.
//!    * Cache hit: the stored schema (or the stored failure) is returned.
//!    * Cache miss: `TdhGetEventInformation` is called (first with a 4 KiB
//!      buffer, then once more with the size TDH asks for, at most
//!      [`MAX_EVENT_INFO_BYTES`]). For an event that came from ETW the native
//!      record is passed; for a synthetic event a record carrying only the
//!      provider GUID and event descriptor is passed, which is enough for
//!      manifest providers. The returned `TRACE_EVENT_INFO` is parsed by
//!      [`Schema::from_trace_event_info`] (every offset checked).
//!    * Only manifest schemas are accepted. TraceLogging, WPP and classic MOF
//!      events are refused with [`DecodeError::UnsupportedSource`]: their
//!      layout is not a function of `(provider, id, version)`, so caching it
//!      under that key would be wrong.
//!    * Deterministic outcomes are cached, including failures (*no schema
//!      registered*, *unsupported source*, *invalid schema*, *schema too
//!      large*): a provider without a schema costs one TDH call, not one per
//!      event. Other TDH errors are returned but not cached.
//!    * The cache holds at most its capacity ([`DEFAULT_SCHEMA_CAPACITY`] by
//!      default); inserting into a full cache evicts the entry that was
//!      inserted first (FIFO).
//!
//! 2. **Payload walk** ([`decode_payload`]). The top-level properties are
//!    visited in schema order with a cursor that starts at offset 0. For each
//!    property the element count is determined (1, a fixed count, or the value
//!    of an earlier integer property), then each element is read:
//!
//!    | input type | bytes consumed | [`Value`] |
//!    |---|---|---|
//!    | `UInt8/16/32/64`, `HexInt32/64`, `AnsiChar`, `UnicodeChar` | 1/2/4/8 | `U8`..`U64` |
//!    | `Int8/16/32/64` | 1/2/4/8 | `I8`..`I64` |
//!    | `Float`, `Double` | 4, 8 | `Float` |
//!    | `Boolean` | 4 | `Bool` (non-zero = true) |
//!    | `Pointer` | 4 or 8, from the event header's 32/64-bit flag | `Pointer` |
//!    | `SizeT` | 4 or 8, same rule | `U64` |
//!    | `FILETIME` | 8 | `FileTime` |
//!    | `SYSTEMTIME` | 16 | `Binary` (raw) |
//!    | `GUID` | 16 | `Guid` |
//!    | `SID` | `8 + 4 * SubAuthorityCount` (count is byte 1, at most 15) | `Sid` (`S-1-…`) |
//!    | `UnicodeString` | with a length: `2 * length`; otherwise up to and including the first `00 00` pair | `WideString` |
//!    | `AnsiString` | with a length: `length`; otherwise up to and including the first `00` | `AnsiString` |
//!    | `Binary` | the schema length (fixed or from an earlier property); 16 when the output type is IPv6 | `Binary` |
//!    | counted string/binary (22, 23, 25, 300, 301) | 2-byte little-endian byte count + that many bytes | string / `Binary` |
//!    | reversed counted string (302, 303) | 2-byte big-endian byte count + that many bytes | string |
//!    | non-NUL-terminated string (304, 305) | everything that is left | string |
//!    | `HexDump` (309) | 4-byte little-endian byte count + that many bytes | `Binary` |
//!
//!    A structure property is decoded by walking its member properties; an
//!    array property yields `Value::Array` (an array of characters yields a
//!    string).
//!
//!    Every read first checks that the bytes exist; a payload that ends early
//!    is [`DecodeError::Truncated`] naming the field. Like TDH itself, a
//!    NUL-terminated string that reaches the end of the payload without its
//!    terminator is accepted (it must then be the last field, or the next
//!    field fails as truncated). Bytes left after the last property are not
//!    an error; their number is reported by [`Fields::trailing_bytes`].
//!
//! 3. **Field access**. The result is a [`Fields`] map looked up by field
//!    *name*; nothing in this crate addresses a field by position.
//!
//! # Limits
//!
//! * Only manifest-described events are decoded.
//! * Value maps (enumerations/bit maps) are not applied: the raw integer is returned.
//! * `SYSTEMTIME` is not converted; `WBEMSID` and other unlisted input types
//!   make the event undecodable ([`DecodeError::UnsupportedType`]).
//! * ANSI strings are not converted from the system code page (see [`Value::AnsiString`]).
//! * A decoded event has at most [`MAX_VALUES_PER_EVENT`] values and structures
//!   nest at most [`MAX_STRUCT_DEPTH`] deep.
//! * Decoding proves that the payload *fits* the schema, not that the schema
//!   is the right one for the provider build that produced the payload; that
//!   is what the event version in the cache key is for.

mod decode;
mod schema;
mod value;

use std::fmt;
use std::sync::Arc;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_RECORD, TRACE_EVENT_INFO,
    TdhGetEventInformation,
};

pub use decode::{MAX_STRUCT_DEPTH, MAX_VALUES_PER_EVENT, decode_payload};
pub use schema::{
    DecodingSource, FieldCount, FieldInfo, FieldLength, InType, MAX_NAME_UNITS, MAX_PROPERTIES, OUT_TYPE_IPV6,
    OUT_TYPE_UTF8, Schema, SchemaBuilder,
};
pub use value::{FieldError, Fields, JSON_BINARY_PREVIEW_BYTES, Value};

use crate::fifo::FifoMap;
use crate::{Guid, RawEvent};

#[cfg(test)]
pub(crate) use decode::test_support as payload_support;

/// Default number of schemas (including remembered failures) a [`Decoder`] keeps.
pub const DEFAULT_SCHEMA_CAPACITY: usize = 256;

/// Largest `TRACE_EVENT_INFO` buffer accepted from TDH.
pub const MAX_EVENT_INFO_BYTES: u32 = 256 * 1024;

/// Why an event could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// TDH has no description of this event: the provider's manifest is not
    /// registered on this system or does not contain this id/version.
    SchemaNotFound,
    /// The event is described by something other than a manifest.
    UnsupportedSource(DecodingSource),
    /// The schema buffer is inconsistent (see [`Schema::from_trace_event_info`]).
    SchemaInvalid {
        /// What was wrong.
        reason: &'static str,
    },
    /// TDH asked for a schema buffer larger than [`MAX_EVENT_INFO_BYTES`].
    SchemaTooLarge {
        /// The size TDH asked for.
        bytes: u32,
    },
    /// `TdhGetEventInformation` failed with another Win32 error code.
    Tdh {
        /// The Win32 error code.
        code: u32,
    },
    /// The payload ended before the field did.
    Truncated {
        /// Field being read.
        field: String,
        /// Bytes the field needs (`usize::MAX` when the declared size overflows).
        needed: usize,
        /// Bytes that were left.
        available: usize,
    },
    /// The field has an input type this crate cannot size.
    UnsupportedType {
        /// Field being read.
        field: String,
        /// Raw `TDH_INTYPE_*` value.
        in_type: u16,
    },
    /// The field's length or count cannot be determined.
    BadReference {
        /// Field being read.
        field: String,
        /// What was wrong.
        reason: &'static str,
    },
    /// The field's bytes are not a valid value of its type.
    Malformed {
        /// Field being read.
        field: String,
        /// What was wrong.
        reason: &'static str,
    },
    /// The payload would decode into more than [`MAX_VALUES_PER_EVENT`] values.
    TooManyValues {
        /// The limit that was hit.
        limit: usize,
    },
}

impl DecodeError {
    /// Whether the same lookup would fail the same way again, so the failure
    /// can be remembered in the schema cache.
    fn is_deterministic_schema_failure(&self) -> bool {
        matches!(
            self,
            DecodeError::SchemaNotFound
                | DecodeError::UnsupportedSource(_)
                | DecodeError::SchemaInvalid { .. }
                | DecodeError::SchemaTooLarge { .. }
        )
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::SchemaNotFound => f.write_str("no schema is registered for this event"),
            DecodeError::UnsupportedSource(source) => {
                write!(f, "unsupported decoding source: {} (only manifest events are decoded)", source.name())
            }
            DecodeError::SchemaInvalid { reason } => write!(f, "invalid event schema: {reason}"),
            DecodeError::SchemaTooLarge { bytes } => write!(f, "event schema too large: {bytes} bytes"),
            DecodeError::Tdh { code } => write!(f, "TdhGetEventInformation failed with Win32 error {code}"),
            DecodeError::Truncated { field, needed, available } => {
                write!(f, "payload truncated at field {field}: {needed} bytes needed, {available} available")
            }
            DecodeError::UnsupportedType { field, in_type } => {
                write!(f, "field {field} has unsupported input type {in_type}")
            }
            DecodeError::BadReference { field, reason } => write!(f, "field {field}: {reason}"),
            DecodeError::Malformed { field, reason } => write!(f, "field {field} is malformed: {reason}"),
            DecodeError::TooManyValues { limit } => write!(f, "payload decodes into more than {limit} values"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Identity of a schema: provider, event id, event version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchemaKey {
    /// Provider GUID.
    pub provider: Guid,
    /// Event id.
    pub id: u16,
    /// Event version.
    pub version: u8,
}

impl SchemaKey {
    /// The key of an event.
    pub fn of(event: &RawEvent<'_>) -> Self {
        Self { provider: event.provider(), id: event.id(), version: event.version() }
    }
}

/// Counters of a [`Decoder`]'s schema cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Lookups answered from the cache.
    pub hits: u64,
    /// Lookups that had to ask TDH.
    pub misses: u64,
    /// Entries removed to make room.
    pub evictions: u64,
    /// Entries currently stored (schemas and remembered failures).
    pub entries: usize,
}

/// A bounded FIFO cache of schema lookups, with hit/miss counters.
#[derive(Debug)]
struct SchemaCache {
    entries: FifoMap<SchemaKey, Result<Arc<Schema>, DecodeError>>,
    hits: u64,
    misses: u64,
}

impl SchemaCache {
    fn new(capacity: usize) -> Self {
        Self { entries: FifoMap::new(capacity), hits: 0, misses: 0 }
    }

    fn insert(&mut self, key: SchemaKey, entry: Result<Arc<Schema>, DecodeError>) {
        self.entries.insert(key, entry);
    }

    /// Returns the cached outcome or computes, stores (when deterministic) and returns it.
    fn get_or_fetch(
        &mut self,
        key: SchemaKey,
        fetch: impl FnOnce() -> Result<Schema, DecodeError>,
    ) -> Result<Arc<Schema>, DecodeError> {
        if let Some(entry) = self.entries.get(&key) {
            self.hits += 1;
            return entry.clone();
        }
        self.misses += 1;
        let outcome = fetch().and_then(|schema| match schema.source() {
            DecodingSource::Manifest => Ok(Arc::new(schema)),
            other => Err(DecodeError::UnsupportedSource(other)),
        });
        match &outcome {
            Ok(_) => self.insert(key, outcome.clone()),
            Err(error) if error.is_deterministic_schema_failure() => self.insert(key, outcome.clone()),
            Err(_) => {}
        }
        outcome
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits,
            misses: self.misses,
            evictions: self.entries.evictions(),
            entries: self.entries.len(),
        }
    }
}

/// Decodes events, remembering schemas between events.
///
/// A `Decoder` is single-threaded state (`&mut self`); use one per consumer
/// thread. It is `Send`, so it can be moved into a consumer's handler.
#[derive(Debug)]
pub struct Decoder {
    cache: SchemaCache,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// A decoder that remembers up to [`DEFAULT_SCHEMA_CAPACITY`] schemas.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_SCHEMA_CAPACITY)
    }

    /// A decoder that remembers up to `capacity` schemas (at least 1).
    pub fn with_capacity(capacity: usize) -> Self {
        Self { cache: SchemaCache::new(capacity) }
    }

    /// Stores a schema under its own `(provider, id, version)`, replacing any
    /// cached outcome for that key. Subsequent lookups for that key do not
    /// call TDH. Intended for tests and offline decoding.
    pub fn insert_schema(&mut self, schema: Schema) {
        let key = SchemaKey { provider: schema.provider(), id: schema.id(), version: schema.version() };
        self.cache.insert(key, Ok(Arc::new(schema)));
    }

    /// The schema of an event, from the cache or from TDH (see the module
    /// documentation, step 1).
    pub fn schema(&mut self, event: &RawEvent<'_>) -> Result<Arc<Schema>, DecodeError> {
        self.cache.get_or_fetch(SchemaKey::of(event), || fetch_schema(event))
    }

    /// Decodes an event's payload into named fields (module documentation, steps 1–2).
    pub fn decode(&mut self, event: &RawEvent<'_>) -> Result<Fields, DecodeError> {
        let schema = self.schema(event)?;
        decode_payload(&schema, event.user_data(), event.pointer_size())
    }

    /// Cache counters.
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }
}

/// Asks TDH for the schema of an event and parses it.
fn fetch_schema(event: &RawEvent<'_>) -> Result<Schema, DecodeError> {
    let buffer = match event.native() {
        // SAFETY: a native pointer inside a `RawEvent` refers to a record that
        // ETW keeps valid for the event's lifetime, which outlives this call.
        Some(record) => unsafe { event_information(record)? },
        None => {
            let record = descriptor_only_record(event);
            // SAFETY: `record` is a fully initialised EVENT_RECORD on this
            // stack frame with null data pointers and zero lengths.
            unsafe { event_information(&record)? }
        }
    };
    Schema::from_trace_event_info(&buffer)
}

/// A record that carries only what TDH needs to find a manifest event: the
/// provider GUID and the event descriptor. It has no payload and no extended data.
fn descriptor_only_record(event: &RawEvent<'_>) -> EVENT_RECORD {
    let header = event.header();
    let mut record = EVENT_RECORD::default();
    record.EventHeader.ProviderId = header.provider.into();
    record.EventHeader.EventDescriptor.Id = header.id;
    record.EventHeader.EventDescriptor.Version = header.version;
    record.EventHeader.EventDescriptor.Channel = header.channel;
    record.EventHeader.EventDescriptor.Level = header.level;
    record.EventHeader.EventDescriptor.Opcode = header.opcode;
    record.EventHeader.EventDescriptor.Task = header.task;
    record.EventHeader.EventDescriptor.Keyword = header.keyword;
    let flag = if header.is_32bit { EVENT_HEADER_FLAG_32_BIT_HEADER } else { EVENT_HEADER_FLAG_64_BIT_HEADER };
    record.EventHeader.Flags = flag as u16;
    record
}

/// Calls `TdhGetEventInformation` and returns the `TRACE_EVENT_INFO` bytes.
///
/// # Safety
/// `record` must point to a valid `EVENT_RECORD` whose `UserData` and
/// `ExtendedData` pointers are either null (with zero lengths/counts) or valid
/// for the lengths the record states.
unsafe fn event_information(record: *const EVENT_RECORD) -> Result<Vec<u8>, DecodeError> {
    const FIRST_TRY_BYTES: u32 = 4096;
    let mut size = FIRST_TRY_BYTES;
    // Two attempts: the first with a typical size, the second with what TDH asked for.
    for _ in 0..2 {
        // u64 elements give the 8-byte alignment TRACE_EVENT_INFO needs.
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let mut needed = size;
        // SAFETY: `record` is valid per this function's contract; `storage`
        // is writable for `needed` (<= its length in bytes) bytes and aligned
        // for TRACE_EVENT_INFO; `needed` is a valid in/out pointer.
        let status = unsafe {
            TdhGetEventInformation(record, None, Some(storage.as_mut_ptr().cast::<TRACE_EVENT_INFO>()), &mut needed)
        };
        if status == ERROR_SUCCESS.0 {
            let len = (needed as usize).min(storage.len() * 8);
            let mut bytes = Vec::with_capacity(len);
            for word in &storage {
                bytes.extend_from_slice(&word.to_ne_bytes());
            }
            bytes.truncate(len);
            return Ok(bytes);
        }
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            if needed > MAX_EVENT_INFO_BYTES {
                return Err(DecodeError::SchemaTooLarge { bytes: needed });
            }
            if needed <= size {
                // TDH claims the buffer is too small yet asks for no more: do not loop on it.
                return Err(DecodeError::Tdh { code: status });
            }
            size = needed;
            continue;
        }
        if status == ERROR_NOT_FOUND.0 {
            return Err(DecodeError::SchemaNotFound);
        }
        return Err(DecodeError::Tdh { code: status });
    }
    Err(DecodeError::Tdh { code: ERROR_INSUFFICIENT_BUFFER.0 })
}

#[cfg(test)]
mod tests {
    use super::payload_support::Payload;
    use super::*;
    use crate::event::test_support::header;

    fn key(n: u16) -> SchemaKey {
        SchemaKey { provider: Guid::from_u128(1), id: n, version: 0 }
    }

    fn schema(n: u16) -> Schema {
        SchemaBuilder::new(Guid::from_u128(1), n, 0).field("a", InType::UInt8).build().unwrap()
    }

    #[test]
    fn fetch_happens_once_per_key() {
        let mut cache = SchemaCache::new(8);
        let mut calls = 0;
        for _ in 0..5 {
            let got = cache.get_or_fetch(key(1), || {
                calls += 1;
                Ok(schema(1))
            });
            assert_eq!(got.unwrap().id(), 1);
        }
        assert_eq!(calls, 1);
        assert_eq!(cache.stats(), CacheStats { hits: 4, misses: 1, evictions: 0, entries: 1 });
    }

    #[test]
    fn deterministic_failures_are_remembered_and_transient_ones_are_not() {
        let mut cache = SchemaCache::new(8);
        let mut calls = 0;
        for _ in 0..3 {
            let got = cache.get_or_fetch(key(1), || {
                calls += 1;
                Err(DecodeError::SchemaNotFound)
            });
            assert_eq!(got, Err(DecodeError::SchemaNotFound));
        }
        assert_eq!(calls, 1, "a missing schema must cost one TDH call");

        let mut transient_calls = 0;
        for _ in 0..3 {
            let got = cache.get_or_fetch(key(2), || {
                transient_calls += 1;
                Err(DecodeError::Tdh { code: 8 })
            });
            assert_eq!(got, Err(DecodeError::Tdh { code: 8 }));
        }
        assert_eq!(transient_calls, 3, "an unexplained TDH error must be retried");
        assert_eq!(cache.stats().entries, 1);
    }

    #[test]
    fn non_manifest_schemas_are_refused_and_the_refusal_is_cached() {
        let mut cache = SchemaCache::new(8);
        let mut calls = 0;
        for _ in 0..2 {
            let got = cache.get_or_fetch(key(1), || {
                calls += 1;
                let mut s = schema(1);
                s.source = DecodingSource::TraceLogging;
                Ok(s)
            });
            assert_eq!(got, Err(DecodeError::UnsupportedSource(DecodingSource::TraceLogging)));
        }
        assert_eq!(calls, 1);
    }

    #[test]
    fn full_cache_evicts_the_oldest_entry_first() {
        let mut cache = SchemaCache::new(3);
        for n in 1..=3 {
            cache.get_or_fetch(key(n), || Ok(schema(n))).unwrap();
        }
        // Touching key 1 does not protect it: eviction is by insertion order.
        cache.get_or_fetch(key(1), || unreachable!("cached")).unwrap();
        cache.get_or_fetch(key(4), || Ok(schema(4))).unwrap();
        assert_eq!(cache.stats().entries, 3);
        assert_eq!(cache.stats().evictions, 1);
        let mut refetched = false;
        cache
            .get_or_fetch(key(1), || {
                refetched = true;
                Ok(schema(1))
            })
            .unwrap();
        assert!(refetched, "key 1 was the oldest and must have been evicted");
        // That insertion evicted key 2; keys 3 and 4 are still cached.
        cache.get_or_fetch(key(3), || unreachable!("cached")).unwrap();
        cache.get_or_fetch(key(4), || unreachable!("cached")).unwrap();
        assert_eq!(cache.stats().evictions, 2);
        assert_eq!(cache.stats().entries, 3);
    }

    #[test]
    fn capacity_is_at_least_one_and_never_exceeded() {
        let mut cache = SchemaCache::new(0);
        for n in 0..50 {
            cache.get_or_fetch(key(n), || Ok(schema(n))).unwrap();
            assert_eq!(cache.stats().entries, 1);
        }
        assert_eq!(cache.stats().evictions, 49);
    }

    #[test]
    fn decoder_uses_a_seeded_schema_without_calling_tdh() {
        // The provider GUID is not registered anywhere: a TDH call would fail.
        let provider = Guid::from_u128(0xDEAD_BEEF_0000_0000_0000_0000_0000_0001);
        let mut decoder = Decoder::new();
        decoder.insert_schema(
            SchemaBuilder::new(provider, 7, 1)
                .field("Pid", InType::UInt32)
                .field("Name", InType::UnicodeString)
                .build()
                .unwrap(),
        );
        let data = Payload::new().u32(4321).wstr("x.exe").build();
        let event = RawEvent::synthetic(header(provider, 7, 1, 99), &data);
        let fields = decoder.decode(&event).unwrap();
        assert_eq!(fields.get_u32("Pid"), Ok(4321));
        assert_eq!(fields.get_str("Name"), Ok("x.exe"));
        assert_eq!(decoder.cache_stats(), CacheStats { hits: 1, misses: 0, evictions: 0, entries: 1 });

        // Another version of the same event is a different key.
        let other_version = RawEvent::synthetic(header(provider, 7, 2, 99), &data);
        assert_eq!(SchemaKey::of(&other_version), SchemaKey { provider, id: 7, version: 2 });
    }

    #[test]
    fn decoder_reports_truncation_from_a_seeded_schema() {
        let provider = Guid::from_u128(0xDEAD_BEEF_0000_0000_0000_0000_0000_0002);
        let mut decoder = Decoder::with_capacity(1);
        decoder.insert_schema(SchemaBuilder::new(provider, 1, 0).field("Pid", InType::UInt32).build().unwrap());
        let event = RawEvent::synthetic(header(provider, 1, 0, 1), &[1, 2]);
        assert_eq!(
            decoder.decode(&event),
            Err(DecodeError::Truncated { field: "Pid".into(), needed: 4, available: 2 })
        );
    }

    #[test]
    fn unregistered_provider_has_no_schema_and_the_answer_is_cached() {
        // Calls TDH for real; needs no privileges. The GUID is random and not registered.
        let provider = Guid::from_u128(0x5A1D_0C7E_93B2_4E11_8F00_7C3A_55D1_9E42);
        let mut decoder = Decoder::new();
        let event = RawEvent::synthetic(header(provider, 1, 0, 1), &[]);
        assert_eq!(decoder.decode(&event), Err(DecodeError::SchemaNotFound));
        assert_eq!(decoder.decode(&event), Err(DecodeError::SchemaNotFound));
        assert_eq!(decoder.cache_stats(), CacheStats { hits: 1, misses: 1, evictions: 0, entries: 1 });
    }

    #[test]
    fn error_messages_are_specific() {
        assert_eq!(
            DecodeError::Truncated { field: "CallerPid".into(), needed: 4, available: 1 }.to_string(),
            "payload truncated at field CallerPid: 4 bytes needed, 1 available"
        );
        assert_eq!(
            DecodeError::UnsupportedSource(DecodingSource::TraceLogging).to_string(),
            "unsupported decoding source: tracelogging (only manifest events are decoded)"
        );
        assert_eq!(DecodeError::SchemaNotFound.to_string(), "no schema is registered for this event");
        assert_eq!(DecodeError::Tdh { code: 8 }.to_string(), "TdhGetEventInformation failed with Win32 error 8");
        assert_eq!(
            DecodeError::TooManyValues { limit: 4096 }.to_string(),
            "payload decodes into more than 4096 values"
        );
    }

    #[test]
    fn descriptor_only_record_carries_identity_and_no_data() {
        let mut h = header(Guid::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716), 1, 3, 5);
        h.is_32bit = true;
        h.keyword = 0x10;
        let event = RawEvent::synthetic(h, &[1, 2, 3]);
        let record = descriptor_only_record(&event);
        assert_eq!(Guid::from(record.EventHeader.ProviderId), h.provider);
        assert_eq!(record.EventHeader.EventDescriptor.Id, 1);
        assert_eq!(record.EventHeader.EventDescriptor.Version, 3);
        assert_eq!(record.EventHeader.EventDescriptor.Keyword, 0x10);
        assert_eq!(u32::from(record.EventHeader.Flags), EVENT_HEADER_FLAG_32_BIT_HEADER);
        assert!(record.UserData.is_null());
        assert_eq!(record.UserDataLength, 0);
        assert!(record.ExtendedData.is_null());
        assert_eq!(record.ExtendedDataCount, 0);
    }
}
