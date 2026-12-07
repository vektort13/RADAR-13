//! The raw event as delivered by ETW, before any schema is applied.

use std::marker::PhantomData;
use std::ptr::NonNull;

use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD};

use crate::Guid;

/// Width of a pointer in the context that logged an event.
///
/// ETW payloads contain pointer-sized fields whose width depends on the
/// provider's context, not on the consumer: a 64-bit consumer can receive
/// events logged by 32-bit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PointerSize {
    /// 4-byte pointers (event logged by 32-bit code).
    Bits32,
    /// 8-byte pointers.
    Bits64,
}

impl PointerSize {
    /// Number of bytes of a pointer-sized payload field: 4 or 8.
    pub const fn bytes(self) -> usize {
        match self {
            PointerSize::Bits32 => 4,
            PointerSize::Bits64 => 8,
        }
    }
}

/// The fixed part of an event: who logged what, when.
///
/// All values are copied out of the ETW `EVENT_HEADER`; the struct owns no
/// pointers and can be kept after the callback returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventHeader {
    /// Provider that logged the event.
    pub provider: Guid,
    /// Event id within the provider (0 for classic and most TraceLogging events).
    pub id: u16,
    /// Event version: the payload layout of one id can change between versions.
    pub version: u8,
    /// Channel number from the event descriptor.
    pub channel: u8,
    /// Severity level (1 critical .. 5 verbose).
    pub level: u8,
    /// Opcode from the event descriptor.
    pub opcode: u8,
    /// Task number from the event descriptor.
    pub task: u16,
    /// Keyword bit mask of the event.
    pub keyword: u64,
    /// Process id from the event header: the process in whose context the
    /// provider logged the event. For kernel providers that audit an API call
    /// this is the calling process; it is NOT a process identity (PIDs are reused).
    pub pid: u32,
    /// Thread id from the event header.
    pub tid: u32,
    /// Time of the event as a FILETIME (100 ns ticks since 1601-01-01 UTC).
    /// A negative raw value (never produced by a healthy session) is reported as 0.
    pub timestamp: u64,
    /// The event was logged from a 32-bit context: pointer-sized payload fields are 4 bytes.
    pub is_32bit: bool,
}

impl EventHeader {
    /// Pointer width to use when decoding this event's payload.
    pub const fn pointer_size(&self) -> PointerSize {
        if self.is_32bit { PointerSize::Bits32 } else { PointerSize::Bits64 }
    }
}

/// One event as handed to a consumer callback.
///
/// A `RawEvent` borrows the payload bytes: inside an ETW callback they point
/// into the ETW buffer and are valid only until the callback returns, which is
/// why the type has a lifetime and is neither `Send` nor `Sync`. Copy
/// [`RawEvent::header`] and/or [`RawEvent::user_data`] to keep them.
///
/// A `RawEvent` built with [`RawEvent::synthetic`] has no native record behind
/// it; schema lookup for such an event goes by provider/id/version only (see
/// [`crate::tdh`]).
pub struct RawEvent<'a> {
    header: EventHeader,
    user_data: &'a [u8],
    native: Option<NonNull<EVENT_RECORD>>,
    _record: PhantomData<&'a EVENT_RECORD>,
}

impl std::fmt::Debug for RawEvent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The payload bytes are deliberately not printed: only their length.
        f.debug_struct("RawEvent")
            .field("header", &self.header)
            .field("user_data_len", &self.user_data.len())
            .field("native", &self.native.is_some())
            .finish()
    }
}

impl<'a> RawEvent<'a> {
    /// Builds an event that did not come from ETW: for tests, replays and
    /// offline decoding. No validation is done; `user_data` is taken as is.
    pub const fn synthetic(header: EventHeader, user_data: &'a [u8]) -> Self {
        Self { header, user_data, native: None, _record: PhantomData }
    }

    /// Wraps a record delivered to an `EventRecordCallback`.
    ///
    /// # Safety
    /// `record` must be a record passed by ETW to a callback that is still
    /// executing: its `UserData` must point to `UserDataLength` readable bytes
    /// (or be null) for the whole lifetime `'a`.
    pub(crate) unsafe fn from_native(record: &'a EVENT_RECORD) -> Self {
        let h = &record.EventHeader;
        let d = &h.EventDescriptor;
        let header = EventHeader {
            provider: Guid::from(h.ProviderId),
            id: d.Id,
            version: d.Version,
            channel: d.Channel,
            level: d.Level,
            opcode: d.Opcode,
            task: d.Task,
            keyword: d.Keyword,
            pid: h.ProcessId,
            tid: h.ThreadId,
            timestamp: u64::try_from(h.TimeStamp).unwrap_or(0),
            is_32bit: u32::from(h.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0,
        };
        let len = usize::from(record.UserDataLength);
        let user_data: &'a [u8] = if record.UserData.is_null() || len == 0 {
            &[]
        } else {
            // SAFETY: the caller guarantees that `UserData` points to
            // `UserDataLength` readable bytes that live for `'a`; the pointer
            // was checked for null and u8 has no alignment requirement.
            unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), len) }
        };
        Self { header, user_data, native: Some(NonNull::from(record)), _record: PhantomData }
    }

    /// The native record, when the event came from ETW.
    pub(crate) fn native(&self) -> Option<*const EVENT_RECORD> {
        self.native.map(|p| p.as_ptr().cast_const())
    }

    /// The fixed part of the event (a cheap copy).
    pub const fn header(&self) -> EventHeader {
        self.header
    }

    /// Provider that logged the event.
    pub const fn provider(&self) -> Guid {
        self.header.provider
    }

    /// Event id within the provider.
    pub const fn id(&self) -> u16 {
        self.header.id
    }

    /// Event version.
    pub const fn version(&self) -> u8 {
        self.header.version
    }

    /// Opcode from the event descriptor.
    pub const fn opcode(&self) -> u8 {
        self.header.opcode
    }

    /// Severity level.
    pub const fn level(&self) -> u8 {
        self.header.level
    }

    /// Keyword bit mask.
    pub const fn keyword(&self) -> u64 {
        self.header.keyword
    }

    /// Process id from the event header (see [`EventHeader::pid`] for what it does and does not mean).
    pub const fn pid(&self) -> u32 {
        self.header.pid
    }

    /// Thread id from the event header.
    pub const fn tid(&self) -> u32 {
        self.header.tid
    }

    /// Event time as a FILETIME.
    pub const fn timestamp(&self) -> u64 {
        self.header.timestamp
    }

    /// The undecoded payload. At most 65 535 bytes (the ETW length field is 16 bits).
    pub const fn user_data(&self) -> &'a [u8] {
        self.user_data
    }

    /// Whether the event was logged from a 32-bit context.
    pub const fn is_32bit(&self) -> bool {
        self.header.is_32bit
    }

    /// Pointer width to use when decoding the payload.
    pub const fn pointer_size(&self) -> PointerSize {
        self.header.pointer_size()
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A header with the given identity and neutral values elsewhere.
    pub(crate) fn header(provider: Guid, id: u16, version: u8, pid: u32) -> EventHeader {
        EventHeader {
            provider,
            id,
            version,
            channel: 0,
            level: 4,
            opcode: 0,
            task: 0,
            keyword: 0,
            pid,
            tid: 1,
            timestamp: 134_000_000_000_000_000,
            is_32bit: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Diagnostics::Etw::EVENT_HEADER_FLAG_64_BIT_HEADER;

    #[test]
    fn synthetic_event_exposes_what_it_was_given() {
        let provider = Guid::from_u128(7);
        let mut header = test_support::header(provider, 463, 2, 4242);
        header.keyword = 0x800_0000_0000;
        header.opcode = 9;
        header.level = 5;
        header.tid = 77;
        let data = [1u8, 2, 3];
        let ev = RawEvent::synthetic(header, &data);
        assert_eq!(ev.provider(), provider);
        assert_eq!((ev.id(), ev.version(), ev.opcode(), ev.level()), (463, 2, 9, 5));
        assert_eq!((ev.pid(), ev.tid()), (4242, 77));
        assert_eq!(ev.keyword(), 0x800_0000_0000);
        assert_eq!(ev.timestamp(), 134_000_000_000_000_000);
        assert_eq!(ev.user_data(), &data);
        assert!(!ev.is_32bit());
        assert_eq!(ev.pointer_size().bytes(), 8);
        assert!(ev.native().is_none());
        assert_eq!(ev.header(), header);
    }

    #[test]
    fn debug_output_does_not_contain_payload_bytes() {
        let data = [0xAB_u8; 4];
        let ev = RawEvent::synthetic(test_support::header(Guid::ZERO, 1, 0, 1), &data);
        let text = format!("{ev:?}");
        assert!(text.contains("user_data_len: 4"));
        assert!(!text.contains("171"), "payload bytes must not be printed: {text}");
    }

    fn native_record(flags: u16, timestamp: i64, data: &mut [u8]) -> EVENT_RECORD {
        let mut record = EVENT_RECORD::default();
        record.EventHeader.Flags = flags;
        record.EventHeader.ProcessId = 10;
        record.EventHeader.ThreadId = 20;
        record.EventHeader.TimeStamp = timestamp;
        record.EventHeader.ProviderId = Guid::from_u128(0xABCD).into();
        record.EventHeader.EventDescriptor.Id = 1001;
        record.EventHeader.EventDescriptor.Version = 3;
        record.EventHeader.EventDescriptor.Channel = 16;
        record.EventHeader.EventDescriptor.Level = 4;
        record.EventHeader.EventDescriptor.Opcode = 2;
        record.EventHeader.EventDescriptor.Task = 5;
        record.EventHeader.EventDescriptor.Keyword = 0x400;
        record.UserData = data.as_mut_ptr().cast();
        record.UserDataLength = data.len() as u16;
        record
    }

    #[test]
    fn native_record_is_copied_field_by_field() {
        let mut data = [9u8, 8, 7, 6, 5];
        let record = native_record(EVENT_HEADER_FLAG_64_BIT_HEADER as u16, 133_000_000_000_000_000, &mut data);
        // SAFETY: `record.UserData` points to `data`, which outlives `ev`.
        let ev = unsafe { RawEvent::from_native(&record) };
        let h = ev.header();
        assert_eq!(h.provider, Guid::from_u128(0xABCD));
        assert_eq!((h.id, h.version, h.channel, h.level, h.opcode, h.task), (1001, 3, 16, 4, 2, 5));
        assert_eq!((h.pid, h.tid, h.keyword), (10, 20, 0x400));
        assert_eq!(h.timestamp, 133_000_000_000_000_000);
        assert!(!h.is_32bit);
        assert_eq!(ev.user_data(), &[9, 8, 7, 6, 5]);
        assert!(ev.native().is_some());
    }

    #[test]
    fn native_record_32bit_flag_and_negative_time_and_null_data() {
        let mut data = [0u8; 0];
        let mut record = native_record(EVENT_HEADER_FLAG_32_BIT_HEADER as u16, -5, &mut data);
        record.UserData = std::ptr::null_mut();
        record.UserDataLength = 12; // a lying length with a null pointer must not be read
        // SAFETY: `UserData` is null, so no bytes are read.
        let ev = unsafe { RawEvent::from_native(&record) };
        assert!(ev.is_32bit());
        assert_eq!(ev.pointer_size(), PointerSize::Bits32);
        assert_eq!(ev.pointer_size().bytes(), 4);
        assert_eq!(ev.timestamp(), 0);
        assert!(ev.user_data().is_empty());
    }
}
