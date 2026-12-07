//! What the provider adapters have in common: their error type and the
//! by-name field accessors that turn a lookup failure into a schema mismatch.

use std::fmt;

use r13_model::reason;

use crate::tdh::{DecodeError, FieldError, Fields};

/// Why an adapter could not turn an event into an observation.
///
/// Both variants mean the same thing for the caller: the sensor's output can
/// no longer be trusted as is and its health must be degraded
/// (`SourceState::IntegrityUnverified`); the adapter never guesses a layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdapterError {
    /// The event decoded, but a field the adapter needs is missing or has a
    /// type it does not accept.
    SchemaMismatch {
        /// Provider event id.
        event_id: u16,
        /// Name of the field as the adapter expects it.
        field: &'static str,
        /// What exactly was wrong with it.
        cause: FieldError,
    },
    /// The payload could not be decoded against the provider's schema at all.
    Decode {
        /// Provider event id.
        event_id: u16,
        /// The decoder's error.
        error: DecodeError,
    },
}

impl AdapterError {
    /// A stable machine-readable reason, suitable for `SourceHealth::reason`.
    pub const fn reason_code(&self) -> &'static str {
        match self {
            AdapterError::SchemaMismatch { .. } => reason::ETW_SCHEMA_MISMATCH,
            AdapterError::Decode { .. } => reason::ETW_DECODE_FAILED,
        }
    }

    /// The provider event id the error is about.
    pub const fn event_id(&self) -> u16 {
        match self {
            AdapterError::SchemaMismatch { event_id, .. } | AdapterError::Decode { event_id, .. } => *event_id,
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdapterError::SchemaMismatch { event_id, field, cause } => {
                write!(f, "event {event_id}: schema mismatch at field {field}: {cause}")
            }
            AdapterError::Decode { event_id, error } => write!(f, "event {event_id}: {error}"),
        }
    }
}

impl std::error::Error for AdapterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AdapterError::SchemaMismatch { cause, .. } => Some(cause),
            AdapterError::Decode { error, .. } => Some(error),
        }
    }
}

/// Field access for one event: every failure becomes
/// [`AdapterError::SchemaMismatch`] naming the event and the field.
pub(crate) struct Expect<'a> {
    pub(crate) event_id: u16,
    pub(crate) fields: &'a Fields,
}

impl<'a> Expect<'a> {
    fn mismatch<T>(&self, field: &'static str, result: Result<T, FieldError>) -> Result<T, AdapterError> {
        result.map_err(|cause| AdapterError::SchemaMismatch { event_id: self.event_id, field, cause })
    }

    pub(crate) fn has(&self, field: &str) -> bool {
        self.fields.get(field).is_some()
    }

    pub(crate) fn u16(&self, field: &'static str) -> Result<u16, AdapterError> {
        self.mismatch(field, self.fields.get_u16(field))
    }

    pub(crate) fn u32(&self, field: &'static str) -> Result<u32, AdapterError> {
        self.mismatch(field, self.fields.get_u32(field))
    }

    pub(crate) fn u64(&self, field: &'static str) -> Result<u64, AdapterError> {
        self.mismatch(field, self.fields.get_u64(field))
    }

    pub(crate) fn filetime(&self, field: &'static str) -> Result<u64, AdapterError> {
        self.mismatch(field, self.fields.get_filetime(field))
    }

    pub(crate) fn str(&self, field: &'static str) -> Result<&'a str, AdapterError> {
        self.mismatch(field, self.fields.get_str(field))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdh::Value;
    use std::error::Error as _;

    #[test]
    fn lookups_name_the_event_and_field() {
        let fields = Fields::from_pairs([("Pid", Value::U32(7)), ("Name", Value::WideString("x".into()))]);
        let e = Expect { event_id: 463, fields: &fields };
        assert_eq!(e.u32("Pid"), Ok(7));
        assert_eq!(e.u64("Pid"), Ok(7));
        assert_eq!(e.str("Name"), Ok("x"));
        assert!(e.has("Pid") && !e.has("pid"));
        let missing = e.u32("CallerPid").unwrap_err();
        assert_eq!(
            missing,
            AdapterError::SchemaMismatch {
                event_id: 463,
                field: "CallerPid",
                cause: FieldError::Missing { field: "CallerPid".into() }
            }
        );
        assert_eq!(missing.to_string(), "event 463: schema mismatch at field CallerPid: field missing: CallerPid");
        assert_eq!(missing.reason_code(), reason::ETW_SCHEMA_MISMATCH);
        assert_eq!(missing.event_id(), 463);
        assert!(missing.source().is_some());
        assert!(matches!(
            e.u16("Pid"),
            Err(AdapterError::SchemaMismatch { field: "Pid", cause: FieldError::WrongType { .. }, .. })
        ));
        assert!(matches!(e.filetime("Pid"), Err(AdapterError::SchemaMismatch { field: "Pid", .. })));
    }

    #[test]
    fn decode_error_text_and_code() {
        let error = AdapterError::Decode { event_id: 1001, error: DecodeError::SchemaNotFound };
        assert_eq!(error.to_string(), "event 1001: no schema is registered for this event");
        assert_eq!(error.reason_code(), reason::ETW_DECODE_FAILED);
        assert_eq!(error.event_id(), 1001);
    }
}
