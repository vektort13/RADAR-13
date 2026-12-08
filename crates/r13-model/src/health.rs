use serde::{Deserialize, Serialize};

use crate::{BootId, Capability, Enforcement, Mode, SourceId};

/// Health of one sensor. These five states are the only ones the UI shows;
/// there is no generic "OK".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    /// Subscribed, delivering, self-test fresh, no loss in the current window.
    Working,
    /// Delivering, but with known loss or with part of the expected events missing.
    Partial,
    /// No confirmation of life within the freshness window. Last known data may be shown, marked as old.
    Stale,
    /// Not subscribed or failed: nothing is observed through this source.
    Unavailable,
    /// The source works but what it produced cannot be verified (journal chain broken, schema mismatch).
    IntegrityUnverified,
}

impl SourceState {
    /// Every state, in declaration order.
    pub const ALL: [SourceState; 5] = [
        SourceState::Working,
        SourceState::Partial,
        SourceState::Stale,
        SourceState::Unavailable,
        SourceState::IntegrityUnverified,
    ];
}

/// Health of one sensor with the evidence for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHealth {
    pub source: SourceId,
    pub state: SourceState,
    /// When the source entered this state.
    pub since_utc_ms: i64,
    pub last_event_utc_ms: Option<i64>,
    /// Last successful end-to-end control operation.
    pub last_selftest_utc_ms: Option<i64>,
    /// Events of this source that are not in the journal, since service
    /// start: the events the source reported as lost, plus the observations
    /// it delivered that the service's flood limiter did not journal (since
    /// model v5). Either makes the source `partial` for the freshness window.
    pub lost_events: u64,
    /// Stable machine-readable reason for the current state, e.g. `ok`,
    /// `etw.access_denied`, `etw.events_lost`, `selftest.overdue`, `not_implemented`.
    pub reason: String,
}

/// What the product can do about one capability right now, and through which sources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub capability: Capability,
    pub enforcement: Enforcement,
    pub sources: Vec<SourceId>,
}

/// The service's periodic statement about itself. The UI treats the absence
/// of a fresh heartbeat as "data is stale", never as "everything is fine".
///
/// Freshness is checked on three independent values: `generation` changes on
/// every service start, `beat` increases by one per heartbeat within a
/// generation, and a status reply echoes the client's one-time challenge.
/// A replayed old "healthy" message fails at least one of the three.
///
/// On one connection `beat` is strictly increasing across every heartbeat the
/// service sends, including the ones embedded in `Welcome` and `Status`, and
/// no `Heartbeat` message is pushed before `Welcome`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    /// Random value chosen at service start, in `1..=MAX_SAFE_JSON_INT`
    /// (53 random bits, so a JavaScript reader keeps it exact).
    pub generation: u64,
    /// Counter of heartbeats within this generation, starting at 1.
    pub beat: u64,
    pub utc_ms: i64,
    pub boot: BootId,
    /// Sequence number of the newest journal record.
    pub journal_seq: u64,
    /// Hash of the newest journal record (lower-case hex).
    pub journal_head: String,
    pub policy_version: u64,
    pub mode: Mode,
    pub sources: Vec<SourceHealth>,
    pub capabilities: Vec<CapabilityStatus>,
    /// Latest read-only OS inspection. Older peers omit this field.
    #[serde(default, skip_serializing_if = "crate::SecurityStatus::is_empty")]
    pub os_security: crate::SecurityStatus,
}
