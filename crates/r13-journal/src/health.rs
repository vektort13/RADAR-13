//! Health of the sensors: one state machine per [`SourceId`].
//!
//! [`HealthMonitor`] is pure: it has no clock and performs no I/O. Every
//! call that can change something takes the current time as a
//! [`Timestamp`]; intervals are measured on its monotonic part (`mono_ns`),
//! and its wall-clock part (`utc_ms`) is only copied into the output.
//!
//! # Inputs
//!
//! | Call | Meaning |
//! |---|---|
//! | [`on_subscribed`](HealthMonitor::on_subscribed) | the source was started successfully |
//! | [`on_stopped`](HealthMonitor::on_stopped) / [`on_error`](HealthMonitor::on_error) | it stopped / failed, with a reason code |
//! | [`set_not_implemented`](HealthMonitor::set_not_implemented) | this build has no such sensor |
//! | [`on_event`](HealthMonitor::on_event) | the source delivered an event |
//! | [`on_selftest`](HealthMonitor::on_selftest) | result of an end-to-end control operation |
//! | [`on_lost_total`](HealthMonitor::on_lost_total) | the source's cumulative "events lost" counter |
//! | [`on_suppressed`](HealthMonitor::on_suppressed) | the service did not journal some of the source's observations |
//! | [`set_partial_flag`](HealthMonitor::set_partial_flag) | a named known deficiency is present / gone |
//! | [`set_integrity`](HealthMonitor::set_integrity) | what the source produced can / cannot be verified |
//! | [`tick`](HealthMonitor::tick) | time passed |
//!
//! # State
//!
//! The state of a source at time `now` is the **first** of the following
//! that applies. `window = selftest_interval_ms + selftest_grace_ms`.
//!
//! 1. **`Unavailable`** — the source is not subscribed: never subscribed
//!    (`not_subscribed`), marked not implemented (`not_implemented`), stopped
//!    or failed (the reason given by the caller).
//! 2. **`IntegrityUnverified`** — the integrity flag is set (reason given by
//!    the caller).
//! 3. **`Stale`** — the source expects self-tests, and the last *passed*
//!    self-test of the current subscription — or, if there is none, the
//!    subscription itself — is more than `window` ago; **unless** the most
//!    recent self-test *failed* and an event arrived within the last
//!    `window` (then the source is alive but deficient: see `Partial`).
//!    Reason `selftest.overdue`, or `selftest.failed` when the most recent
//!    self-test failed and no event arrived within `window`.
//! 4. **`Partial`** — any of, in this order of reason:
//!    the loss counter grew, or observations were suppressed, less than
//!    `window` ago (`etw.events_lost` for the three ETW sources,
//!    `events_lost` for the others; see *Lost events*); the most recent
//!    self-test failed (`selftest.failed`); a partial flag is set (the
//!    reason is the alphabetically first flag).
//! 5. **`Working`** — otherwise (`ok`).
//!
//! Boundaries: "more than `window` ago" is strict — at exactly `window` the
//! source is not yet stale; a loss stops counting at exactly `window`.
//!
//! Consequences worth spelling out:
//!
//! * **Silence is not a failure.** A source that delivers no events stays
//!   `Working` as long as its self-tests pass (or it expects none). Only the
//!   absence of *proof of life* makes it `Stale`.
//! * A failed self-test is never shown as `Working`: before the window runs
//!   out it is `Partial`; afterwards it is `Partial` while events still
//!   arrive and `Stale` once they stop.
//! * A source that receives events but no self-test *result* at all (neither
//!   passed nor failed) for longer than `window` is `Stale` although events
//!   arrive: the control operation is the only proof that the events of
//!   interest would be seen.
//! * A freshly subscribed source that expects self-tests is `Working` until
//!   the window has passed without a passed self-test. Run the first
//!   self-test right after subscribing.
//! * Self-test results and events reported while the source is not
//!   subscribed are ignored.
//!
//! # Outputs
//!
//! Every mutating call returns the [`HealthEvent`]s it caused, in order:
//!
//! * [`Transition`] whenever the state **or its reason** changed (`from ==
//!   to` means only the reason changed, e.g. `not_subscribed` becoming
//!   `etw.access_denied`). The service journals it as
//!   `ObservationKind::SourceStateChanged`.
//! * [`GapClosed`] when a source that was not observing observes again, and
//!   when a source that observes reports lost events (*Lost events*). The
//!   service journals it as `ObservationKind::CoverageGap`.
//!
//! Time-driven changes (becoming stale, a loss ageing out) are noticed by
//! the next call that concerns the source, at the latest by `tick`; each
//! call first brings the source up to date and only then applies its own
//! input, so a late self-test yields "became `Stale`" followed by "back to
//! `Working`", not nothing. Call `tick` about once a second.
//!
//! [`snapshot`](HealthMonitor::snapshot) computes the state at the time
//! given to it, so it never reports a stale source as working even if `tick`
//! has not run. [`sensor_state`](HealthMonitor::sensor_state) does the same
//! for the state the source would have if the service had suppressed none
//! of its observations (*Lost events*): what the sensor itself delivered,
//! for a caller that needs to know whether the sensor missed something, not
//! whether everything was journaled.
//!
//! # Coverage gaps
//!
//! A source is *observing* when it is subscribed and rule 3 (staleness) does
//! not apply; the integrity flag does not matter here. When it stops
//! observing, the monitor remembers the wall-clock time of its last proof of
//! life — the latest of: successful subscription, passed self-test, event
//! received while subscribed — or, if it never showed life, the time the
//! monitor was created. When it observes again, [`GapClosed`] reports the
//! interval from that moment to now, the growth of the loss counter during
//! it (if the source reports one), and the reason of the outage. The
//! interval is deliberately pessimistic: it starts at the last moment the
//! source is *known* to have worked, not at the moment the outage was
//! noticed.
//!
//! # Lost events
//!
//! The product applies one rule to every source that reports lost events
//! (ETW buffers lost, the coordinator's channel full, the WFP queue
//! refusing items; the same rule since model v3 for every source and every
//! crate that documents losses). Here it is carried out by
//! [`on_lost_total`](HealthMonitor::on_lost_total)`(source, total, now)`:
//!
//! 1. The growth `N` of the source's cumulative counter since the previous
//!    report is computed (a smaller total means the source restarted its
//!    counter, and the new total counts in full; `on_subscribed` expects the
//!    counter to restart at 0). Every call is a *loss check*, also one with
//!    `N = 0`.
//! 2. If `N > 0`, the source is **`Partial`** with reason `etw.events_lost`
//!    (ETW sources) or `events_lost` (the others) for the freshness window:
//!    from `now` until `window` has passed (rule 4; a more severe state
//!    applies first).
//! 3. If `N > 0` and the source is observing at `now` (see *Coverage gaps*),
//!    the call returns, after any [`Transition`], a [`GapClosed`] with
//!    `lost_events: Some(N)`, that reason and `since_start: false`, whose
//!    interval runs from the **previous loss check** of the current
//!    subscription — or, when there is none, the **last delivered event** of
//!    the current subscription; when there is none either, the start of the
//!    subscription — to `now`, the moment the loss was detected (`from` is
//!    clamped to `to`). The service journals it as `CoverageGap`, and
//!    [`CoverageLog`](crate::coverage::CoverageLog) shows the interval as
//!    `Partial`, not `Unavailable`: events were delivered, some were lost.
//! 4. If `N > 0` and the source is not observing, no gap of its own is
//!    returned: the gap of the open outage covers that time and carries `N`
//!    in its `lost_events`. Every lost event is therefore counted in exactly
//!    one gap.
//!
//! The same rule covers observations the source delivered but the service
//! did not journal: its flood limiter suppressed them (one process, or the
//! process sensor as a whole, above its budget). The service reports them
//! with [`on_suppressed`](HealthMonitor::on_suppressed)`(source, count,
//! now)`: step 2 applies unchanged (`Partial` with the loss reason for the
//! window from `now`), and the count is added to `SourceHealth::lost_events`.
//! No gap is returned: the service journals the interval and the count of
//! suppressed observations itself (a `CoverageGap` with the loss reason per
//! flood report), so each suppressed observation is counted in exactly one
//! gap, and an outage gap never counts them. One rule for "we did not record
//! everything", whoever did not record it.
//!
//! What a loss gap does **not** prove: when the events were lost inside the
//! interval, nor which ones — a loss never says which process, which call
//! or which key. When the interval starts at the last delivered event (the
//! first check of a subscription), events may also have been lost between
//! the start of the subscription and that event. The count is what the
//! source reports; an ETW buffer lost counts as one event, a lower bound. A
//! caller that reports the counter only when it changed gets intervals that
//! reach back to the previous change; reporting it at every look gives the
//! tightest intervals.
//!
//! # Bounds
//!
//! The monitor holds a fixed number of sources. Per source at most
//! [`MAX_PARTIAL_FLAGS`] flags are kept (a further one is refused with
//! [`HealthError::TooManyFlags`]). Reason codes are trimmed and cut to
//! [`MAX_CODE_BYTES`] bytes (an empty one becomes the default reason of the
//! call). Flag codes are trimmed and must then be 1 to [`MAX_CODE_BYTES`]
//! bytes long: an empty or longer flag is refused with
//! [`HealthError::InvalidFlag`], never cut, because a cut flag could no
//! longer be cleared by its full name.

use std::collections::BTreeSet;
use std::fmt;

use r13_model::{ObservationKind, SourceHealth, SourceId, SourceState, Timestamp};

/// Default of [`SourceConfig::selftest_interval_ms`].
pub const DEFAULT_SELFTEST_INTERVAL_MS: u64 = 60_000;

/// Default of [`SourceConfig::selftest_grace_ms`].
pub const DEFAULT_SELFTEST_GRACE_MS: u64 = 15_000;

/// Largest number of partial flags kept per source.
pub const MAX_PARTIAL_FLAGS: usize = 16;

/// Longest reason or flag code kept, in bytes. Longer reasons are cut;
/// longer flags are refused.
pub const MAX_CODE_BYTES: usize = 96;

/// The reason vocabulary of the model. The monitor itself produces exactly
/// the codes of [`MONITOR_REASONS`]; every other reason is whatever the
/// caller passed to `on_stopped`, `on_error`, `set_integrity` and
/// `set_partial_flag`, and the caller is expected to take those from this
/// vocabulary too.
pub use r13_model::reason;

/// Every reason code the monitor produces by itself, with the state it goes
/// with:
///
/// | Code | When |
/// |---|---|
/// | `ok` | `Working` |
/// | `not_subscribed` | `Unavailable`: `on_subscribed` was never called |
/// | `not_implemented` | `Unavailable`: the build has no such sensor |
/// | `stopped` | `Unavailable`: `on_stopped` was called with an empty reason |
/// | `failed` | `Unavailable`: `on_error` was called with an empty reason |
/// | `integrity.unverified` | `IntegrityUnverified`: `set_integrity` was called with an empty reason |
/// | `selftest.overdue` | `Stale`: no passed self-test within the freshness window |
/// | `selftest.failed` | `Partial` or `Stale`: the most recent self-test failed |
/// | `etw.events_lost` | `Partial`: an ETW source reported lost events recently |
/// | `events_lost` | `Partial`: a non-ETW source reported lost events recently |
pub const MONITOR_REASONS: [&str; 10] = [
    reason::OK,
    reason::NOT_SUBSCRIBED,
    reason::NOT_IMPLEMENTED,
    reason::STOPPED,
    reason::FAILED,
    reason::INTEGRITY_UNVERIFIED,
    reason::SELFTEST_OVERDUE,
    reason::SELFTEST_FAILED,
    reason::ETW_EVENTS_LOST,
    reason::EVENTS_LOST,
];

/// The reasons of a loss (*Lost events* in the module documentation):
/// `etw.events_lost` for the ETW sources, `events_lost` for the others. A
/// gap with one of them is a loss gap, which the coverage log shows as
/// `Partial`.
pub const LOSS_REASONS: [&str; 2] = [reason::ETW_EVENTS_LOST, reason::EVENTS_LOST];

/// Whether `code` is one of [`LOSS_REASONS`] (compared exactly).
pub fn is_loss_reason(code: &str) -> bool {
    LOSS_REASONS.contains(&code)
}

/// Timing expectations for one source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SourceConfig {
    /// Whether the service runs periodic end-to-end self-tests for this
    /// source. Without them the source can never become `Stale`.
    pub expects_selftest: bool,
    /// Planned time between self-tests.
    pub selftest_interval_ms: u64,
    /// Extra time allowed before a missing passed self-test makes the source
    /// `Stale`.
    pub selftest_grace_ms: u64,
}

impl Default for SourceConfig {
    /// No self-tests expected; 60 s interval, 15 s grace: a freshness window
    /// of 75 s, which is also how long a loss keeps the source `Partial`.
    fn default() -> Self {
        Self {
            expects_selftest: false,
            selftest_interval_ms: DEFAULT_SELFTEST_INTERVAL_MS,
            selftest_grace_ms: DEFAULT_SELFTEST_GRACE_MS,
        }
    }
}

impl SourceConfig {
    /// The default timings with self-tests expected.
    pub fn with_selftest() -> Self {
        Self { expects_selftest: true, ..Self::default() }
    }

    /// `selftest_interval_ms + selftest_grace_ms`: how old the last proof of
    /// life may be before the source is stale, and how long a loss keeps the
    /// source `Partial` (*Lost events* in the [module documentation](self)).
    /// Used for every source, also one that expects no self-tests.
    pub fn freshness_window_ms(&self) -> u64 {
        self.selftest_interval_ms.saturating_add(self.selftest_grace_ms)
    }
}

/// A change of a source's state or of the reason for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    /// The source concerned.
    pub source: SourceId,
    /// State before. Equal to `to` when only the reason changed.
    pub from: SourceState,
    /// State now.
    pub to: SourceState,
    /// Stable machine-readable reason for the new state.
    pub reason: String,
}

impl Transition {
    /// Whether the state stayed the same and only its reason changed.
    pub fn is_reason_only(&self) -> bool {
        self.from == self.to
    }

    /// The journal form: `ObservationKind::SourceStateChanged`.
    pub fn to_observation_kind(&self) -> ObservationKind {
        ObservationKind::SourceStateChanged {
            source: self.source,
            from: self.from,
            to: self.to,
            reason: self.reason.clone(),
        }
    }
}

/// An interval during which a source did not observe has ended (an
/// *outage gap*), or an interval in which a source that observes lost
/// events (a *loss gap*, see *Lost events* in the
/// [module documentation](self)). The two are told apart by `reason`:
/// [`is_loss`](Self::is_loss).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapClosed {
    /// The source concerned.
    pub source: SourceId,
    /// Outage gap: wall clock of the last proof of life before the outage,
    /// or of the monitor's creation when `since_start` is set. Loss gap: the
    /// previous loss check, else the last delivered event, else the start of
    /// the subscription. Never later than `to_utc_ms` (clamped if the wall
    /// clock was set back meanwhile).
    pub from_utc_ms: i64,
    /// Outage gap: wall clock of the moment the source was found observing
    /// again. Loss gap: the moment the loss was detected.
    pub to_utc_ms: i64,
    /// Outage gap: growth of the source's loss counter during the outage;
    /// `None` when the source has never reported a loss counter. Loss gap:
    /// `Some(N)` with the `N > 0` events lost.
    pub lost_events: Option<u64>,
    /// Outage gap: the last reason the source was not observing, e.g.
    /// `selftest.overdue` or `etw.session_stopped`. Loss gap: one of
    /// [`LOSS_REASONS`].
    pub reason: String,
    /// The source had never shown life before: the gap is measured from the
    /// creation of the monitor (service start). Such gaps are normally a few
    /// milliseconds of start-up; the caller may choose not to journal short
    /// ones.
    pub since_start: bool,
}

impl GapClosed {
    /// Whether this is a loss gap: its reason is one of [`LOSS_REASONS`].
    pub fn is_loss(&self) -> bool {
        is_loss_reason(&self.reason)
    }

    /// The journal form: `ObservationKind::CoverageGap`.
    pub fn to_observation_kind(&self) -> ObservationKind {
        ObservationKind::CoverageGap {
            source: self.source,
            from_utc_ms: self.from_utc_ms,
            to_utc_ms: self.to_utc_ms,
            lost_events: self.lost_events,
            reason: self.reason.clone(),
        }
    }
}

/// Something the service should journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealthEvent {
    /// A state or reason change.
    Transition(Transition),
    /// The end of a coverage gap.
    GapClosed(GapClosed),
}

/// A refused [`HealthMonitor::set_partial_flag`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HealthError {
    /// The flag code is empty (after trimming) or longer than
    /// [`MAX_CODE_BYTES`].
    InvalidFlag,
    /// The source already has the maximum number of flags set.
    TooManyFlags {
        /// The limit, [`MAX_PARTIAL_FLAGS`].
        max: usize,
    },
}

impl fmt::Display for HealthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HealthError::InvalidFlag => {
                write!(f, "partial flag code must be 1..={MAX_CODE_BYTES} bytes")
            }
            HealthError::TooManyFlags { max } => write!(f, "source already has {max} partial flags"),
        }
    }
}

impl std::error::Error for HealthError {}

#[derive(Clone, Debug)]
enum Availability {
    NotSubscribed,
    NotImplemented,
    Subscribed,
    Stopped(String),
    Failed(String),
}

#[derive(Clone, Debug)]
struct Outage {
    from_utc_ms: i64,
    lost_at_start: u64,
    reason: String,
    since_start: bool,
}

#[derive(Clone, Debug)]
struct Entry {
    cfg: SourceConfig,
    availability: Availability,
    /// Start of the current subscription.
    subscribed_at: Option<Timestamp>,
    /// Last passed self-test of the current subscription.
    last_pass: Option<Timestamp>,
    /// The most recent self-test of the current subscription failed.
    last_selftest_failed: bool,
    /// Last event of the current subscription.
    last_event: Option<Timestamp>,
    /// Latest proof of life ever (subscription, passed self-test, event).
    last_life: Option<Timestamp>,
    last_event_utc_ms: Option<i64>,
    last_selftest_utc_ms: Option<i64>,
    /// Last value of the source's own counter.
    counter_last: u64,
    /// The source has reported a loss counter at least once.
    counter_seen: bool,
    /// Lost events accumulated since the monitor was created.
    lost_events: u64,
    /// Observations the service suppressed since the monitor was created
    /// (`on_suppressed`). Kept apart from `lost_events`, which outage gaps
    /// count from: a suppressed observation is counted in its flood gap only.
    suppressed: u64,
    /// The last loss or suppression.
    last_loss: Option<Timestamp>,
    /// The last loss the source itself reported (`on_lost_total`), without
    /// the suppressions: what [`HealthMonitor::sensor_state`] uses.
    last_sensor_loss: Option<Timestamp>,
    /// The previous loss check (`on_lost_total` call) of the current
    /// subscription.
    last_loss_check: Option<Timestamp>,
    flags: BTreeSet<String>,
    integrity: Option<String>,
    /// The state as last reported through a `Transition`.
    state: SourceState,
    reason: String,
    since_utc_ms: i64,
    /// Open while the source is not observing.
    outage: Option<Outage>,
}

const fn ms_to_ns(ms: u64) -> u64 {
    ms.saturating_mul(1_000_000)
}

/// Monotonic time from `from` to `now`; 0 if `now` is earlier.
const fn elapsed_ns(from: Timestamp, now: Timestamp) -> u64 {
    now.mono_ns.saturating_sub(from.mono_ns)
}

/// Trims `text`, substitutes `fallback` if nothing is left, and cuts the
/// result to [`MAX_CODE_BYTES`] bytes on a character boundary.
pub(crate) fn clamp_code(text: &str, fallback: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let mut end = trimmed.len().min(MAX_CODE_BYTES);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed.get(..end).unwrap_or(fallback).to_string()
}

const fn loss_reason(source: SourceId) -> &'static str {
    match source {
        SourceId::Win32kClipboard | SourceId::Win32kKeyboard | SourceId::KernelProcess => reason::ETW_EVENTS_LOST,
        SourceId::Wts
        | SourceId::Wfp
        | SourceId::WfpInbound
        | SourceId::Journal
        | SourceId::OsProtection
        | SourceId::Persistence
        | SourceId::WindowsSecurity
        | SourceId::SystemMonitor
        | SourceId::ProcessAccess
        | SourceId::FileActivity
        | SourceId::ProcessExecution => reason::EVENTS_LOST,
    }
}

impl Entry {
    fn new(created: Timestamp) -> Self {
        Self {
            cfg: SourceConfig::default(),
            availability: Availability::NotSubscribed,
            subscribed_at: None,
            last_pass: None,
            last_selftest_failed: false,
            last_event: None,
            last_life: None,
            last_event_utc_ms: None,
            last_selftest_utc_ms: None,
            counter_last: 0,
            counter_seen: false,
            lost_events: 0,
            suppressed: 0,
            last_loss: None,
            last_sensor_loss: None,
            last_loss_check: None,
            flags: BTreeSet::new(),
            integrity: None,
            state: SourceState::Unavailable,
            reason: reason::NOT_SUBSCRIBED.to_string(),
            since_utc_ms: created.utc_ms,
            outage: Some(Outage {
                from_utc_ms: created.utc_ms,
                lost_at_start: 0,
                reason: reason::NOT_SUBSCRIBED.to_string(),
                since_start: true,
            }),
        }
    }

    fn is_subscribed(&self) -> bool {
        matches!(self.availability, Availability::Subscribed)
    }

    /// Rule 3: the reason the source is stale at `now`, if it is.
    fn stale_reason(&self, now: Timestamp) -> Option<&'static str> {
        if !self.cfg.expects_selftest {
            return None;
        }
        let window = ms_to_ns(self.cfg.freshness_window_ms());
        let reference = self.last_pass.or(self.subscribed_at)?;
        if elapsed_ns(reference, now) <= window {
            return None;
        }
        if self.last_selftest_failed {
            let events_still_arrive = self.last_event.is_some_and(|event| elapsed_ns(event, now) <= window);
            if events_still_arrive {
                return None;
            }
            return Some(reason::SELFTEST_FAILED);
        }
        Some(reason::SELFTEST_OVERDUE)
    }

    /// Why the source is not observing at `now`; `None` when it is.
    fn outage_reason(&self, now: Timestamp) -> Option<&str> {
        match &self.availability {
            Availability::NotSubscribed => Some(reason::NOT_SUBSCRIBED),
            Availability::NotImplemented => Some(reason::NOT_IMPLEMENTED),
            Availability::Stopped(why) | Availability::Failed(why) => Some(why.as_str()),
            Availability::Subscribed => self.stale_reason(now),
        }
    }

    /// The state rules of the module documentation.
    fn derive(&self, source: SourceId, now: Timestamp) -> (SourceState, &str) {
        self.derive_with(source, now, self.last_loss)
    }

    /// The state rules with `last_loss` as the latest loss: every loss and
    /// suppression ([`Self::derive`]), or the sensor's own losses only.
    fn derive_with(&self, source: SourceId, now: Timestamp, last_loss: Option<Timestamp>) -> (SourceState, &str) {
        if !self.is_subscribed() {
            return (SourceState::Unavailable, self.outage_reason(now).unwrap_or(reason::NOT_SUBSCRIBED));
        }
        if let Some(why) = &self.integrity {
            return (SourceState::IntegrityUnverified, why);
        }
        if let Some(why) = self.stale_reason(now) {
            return (SourceState::Stale, why);
        }
        // Lost events: a loss keeps the source partial for the freshness
        // window.
        let loss_window = ms_to_ns(self.cfg.freshness_window_ms());
        if last_loss.is_some_and(|loss| elapsed_ns(loss, now) < loss_window) {
            return (SourceState::Partial, loss_reason(source));
        }
        if self.last_selftest_failed {
            return (SourceState::Partial, reason::SELFTEST_FAILED);
        }
        if let Some(flag) = self.flags.first() {
            return (SourceState::Partial, flag);
        }
        (SourceState::Working, reason::OK)
    }

    /// Brings the reported state and the outage bookkeeping up to `now`,
    /// pushing what changed.
    fn reconcile(&mut self, source: SourceId, now: Timestamp, created_utc_ms: i64, out: &mut Vec<HealthEvent>) {
        let (state, why) = self.derive(source, now);
        if state != self.state || why != self.reason {
            let why = why.to_string();
            out.push(HealthEvent::Transition(Transition { source, from: self.state, to: state, reason: why.clone() }));
            if state != self.state {
                self.since_utc_ms = now.utc_ms;
            }
            self.state = state;
            self.reason = why;
        }

        match self.outage_reason(now) {
            Some(why) => {
                // Not observing. Open an outage, or keep its reason current.
                let unchanged = self.outage.as_ref().is_some_and(|outage| outage.reason == why);
                if !unchanged {
                    let why = why.to_string();
                    match self.outage.as_mut() {
                        Some(outage) => outage.reason = why,
                        None => {
                            self.outage = Some(Outage {
                                from_utc_ms: self.last_life.map_or(created_utc_ms, |life| life.utc_ms),
                                lost_at_start: self.lost_events,
                                reason: why,
                                since_start: self.last_life.is_none(),
                            });
                        }
                    }
                }
            }
            None => {
                // Observing. If an outage was open, it ends now.
                if let Some(outage) = self.outage.take() {
                    out.push(HealthEvent::GapClosed(GapClosed {
                        source,
                        from_utc_ms: outage.from_utc_ms.min(now.utc_ms),
                        to_utc_ms: now.utc_ms,
                        lost_events: self.counter_seen.then(|| self.lost_events.saturating_sub(outage.lost_at_start)),
                        reason: outage.reason,
                        since_start: outage.since_start,
                    }));
                }
            }
        }
    }

    fn health(&self, source: SourceId, now: Timestamp) -> SourceHealth {
        let (state, why) = self.derive(source, now);
        SourceHealth {
            source,
            state,
            since_utc_ms: if state == self.state { self.since_utc_ms } else { now.utc_ms },
            last_event_utc_ms: self.last_event_utc_ms,
            last_selftest_utc_ms: self.last_selftest_utc_ms,
            lost_events: self.lost_events.saturating_add(self.suppressed),
            reason: why.to_string(),
        }
    }
}

/// The health state machines of all sources. See the
/// [module documentation](self) for the rules.
///
/// Not thread-safe by itself (`&mut self` for every input); wrap it in the
/// service's own lock.
#[derive(Clone, Debug)]
pub struct HealthMonitor {
    created_utc_ms: i64,
    /// One entry per source, at [`SourceId::index`].
    entries: [Entry; SourceId::ALL.len()],
}

// The per-source array is addressed with `SourceId::index`. The model
// documents `ALL[s.index()] == s`; this makes the build fail, instead of an
// index go out of range, should that ever stop being true.
const _: () = {
    let mut i = 0;
    while i < SourceId::ALL.len() {
        assert!(SourceId::ALL[i].index() == i);
        i += 1;
    }
};

impl HealthMonitor {
    /// A monitor created at `now` (service start). Every source starts as
    /// `Unavailable` with reason `not_subscribed` and the default
    /// [`SourceConfig`] (no self-tests expected).
    pub fn new(now: Timestamp) -> Self {
        Self { created_utc_ms: now.utc_ms, entries: SourceId::ALL.map(|_| Entry::new(now)) }
    }

    fn entry(&self, source: SourceId) -> &Entry {
        &self.entries[source.index()]
    }

    /// Brings `source` up to `now`, applies `change`, and reports everything
    /// that happened.
    fn apply(&mut self, source: SourceId, now: Timestamp, change: impl FnOnce(&mut Entry)) -> Vec<HealthEvent> {
        let created = self.created_utc_ms;
        let entry = &mut self.entries[source.index()];
        let mut out = Vec::new();
        entry.reconcile(source, now, created, &mut out);
        change(entry);
        entry.reconcile(source, now, created, &mut out);
        out
    }

    /// Replaces the timing expectations of `source`. May change its state
    /// (for example when self-tests become expected and none has passed).
    pub fn configure(&mut self, source: SourceId, config: SourceConfig, now: Timestamp) -> Vec<HealthEvent> {
        self.apply(source, now, |entry| entry.cfg = config)
    }

    /// The timing expectations of `source`.
    pub fn config(&self, source: SourceId) -> SourceConfig {
        self.entry(source).cfg
    }

    /// The source was started successfully at `now`. This begins a new
    /// subscription: earlier self-test results no longer count towards
    /// freshness (the freshness window restarts at `now`) and the source's
    /// loss counter is expected to restart from zero.
    ///
    /// Calling it for a source that is already subscribed does nothing; to
    /// record a restart call [`on_stopped`](Self::on_stopped) first.
    pub fn on_subscribed(&mut self, source: SourceId, now: Timestamp) -> Vec<HealthEvent> {
        self.apply(source, now, |entry| {
            if entry.is_subscribed() {
                return;
            }
            entry.availability = Availability::Subscribed;
            entry.subscribed_at = Some(now);
            entry.last_pass = None;
            entry.last_selftest_failed = false;
            entry.last_event = None;
            entry.counter_last = 0;
            entry.last_loss_check = None;
            entry.last_life = Some(now);
        })
    }

    /// The source stopped (session ended, unsubscribed). `reason` is a
    /// stable code such as `etw.session_stopped`; an empty one becomes
    /// `stopped`.
    pub fn on_stopped(&mut self, source: SourceId, reason: &str, now: Timestamp) -> Vec<HealthEvent> {
        let why = clamp_code(reason, reason::STOPPED);
        self.apply(source, now, |entry| entry.availability = Availability::Stopped(why))
    }

    /// The source failed or could not be started. `reason` is a stable code
    /// such as `etw.access_denied`; an empty one becomes `failed`.
    pub fn on_error(&mut self, source: SourceId, reason: &str, now: Timestamp) -> Vec<HealthEvent> {
        let why = clamp_code(reason, reason::FAILED);
        self.apply(source, now, |entry| entry.availability = Availability::Failed(why))
    }

    /// This build has no sensor for `source`: `Unavailable` with reason
    /// `not_implemented`. (A later `on_subscribed` overrides it.)
    pub fn set_not_implemented(&mut self, source: SourceId, now: Timestamp) -> Vec<HealthEvent> {
        self.apply(source, now, |entry| entry.availability = Availability::NotImplemented)
    }

    /// The source delivered an event at `now`. Only the fact and the time
    /// are recorded — never anything about the event's content. Ignored
    /// while the source is not subscribed.
    ///
    /// Cheap enough to call for every event: nothing is allocated unless a
    /// state, a reason or an outage changes.
    pub fn on_event(&mut self, source: SourceId, now: Timestamp) -> Vec<HealthEvent> {
        self.apply(source, now, |entry| {
            if !entry.is_subscribed() {
                return;
            }
            entry.last_event = Some(now);
            entry.last_event_utc_ms = Some(now.utc_ms);
            entry.last_life = Some(now);
        })
    }

    /// Result of an end-to-end control operation for `source`: the service
    /// performed a harmless action and did (`passed`) or did not see it come
    /// back through the sensor. Ignored while the source is not subscribed.
    pub fn on_selftest(&mut self, source: SourceId, passed: bool, now: Timestamp) -> Vec<HealthEvent> {
        self.apply(source, now, |entry| {
            if !entry.is_subscribed() {
                return;
            }
            if passed {
                entry.last_pass = Some(now);
                entry.last_selftest_failed = false;
                entry.last_selftest_utc_ms = Some(now.utc_ms);
                entry.last_life = Some(now);
            } else {
                entry.last_selftest_failed = true;
            }
        })
    }

    /// The current value of the source's own cumulative "events lost"
    /// counter: a loss check, carried out as *Lost events* in the
    /// [module documentation](self) says. Growth `N` since the previous
    /// report is added to `SourceHealth::lost_events` and makes the source
    /// `Partial` for the freshness window; while the source observes, the
    /// returned events end with a loss gap ([`GapClosed`] with
    /// `lost_events: Some(N)`). A value smaller than the previous one means
    /// the source restarted its counter: the new value counts in full.
    /// Accepted in any state (a final count may arrive after a stop; it then
    /// goes into the outage's gap).
    pub fn on_lost_total(&mut self, source: SourceId, total_lost: u64, now: Timestamp) -> Vec<HealthEvent> {
        let created_utc_ms = self.created_utc_ms;
        let mut loss_gap = None;
        let mut out = self.apply(source, now, |entry| {
            let grown = if total_lost >= entry.counter_last { total_lost - entry.counter_last } else { total_lost };
            // The interval of a loss gap starts at the previous check, else
            // at the last delivered event, else at the subscription.
            let from = entry.last_loss_check.or(entry.last_event).or(entry.subscribed_at);
            entry.counter_seen = true;
            entry.counter_last = total_lost;
            entry.last_loss_check = Some(now);
            if grown == 0 {
                return;
            }
            entry.lost_events = entry.lost_events.saturating_add(grown);
            entry.last_loss = Some(now);
            entry.last_sensor_loss = Some(now);
            // `apply` has brought the outage bookkeeping up to `now`: no
            // open outage means the source observes. Otherwise the outage's
            // own gap will carry the count.
            if entry.outage.is_none() {
                let from_utc_ms = from.map_or(created_utc_ms, |at| at.utc_ms).min(now.utc_ms);
                loss_gap = Some(GapClosed {
                    source,
                    from_utc_ms,
                    to_utc_ms: now.utc_ms,
                    lost_events: Some(grown),
                    reason: loss_reason(source).to_string(),
                    since_start: false,
                });
            }
        });
        out.extend(loss_gap.map(HealthEvent::GapClosed));
        out
    }

    /// `count` observations that `source` delivered were not journaled: the
    /// service's flood limiter suppressed them. The rule of *Lost events* in
    /// the [module documentation](self): the source is `Partial` with its
    /// loss reason (`etw.events_lost` for the ETW sources, `events_lost` for
    /// the others) for the freshness window from `now`, and `count` is added
    /// to `SourceHealth::lost_events`.
    ///
    /// Returns only the [`Transition`] it may cause, never a gap: the caller
    /// journals the interval and the count itself (the service's flood
    /// report), so that every suppressed observation is counted in exactly
    /// one gap. A `count` of 0 changes nothing but brings the source up to
    /// `now`. Accepted in any state, like `on_lost_total` (a source that is
    /// not subscribed is `Unavailable` anyway; the window still counts from
    /// `now`).
    pub fn on_suppressed(&mut self, source: SourceId, count: u64, now: Timestamp) -> Vec<HealthEvent> {
        self.apply(source, now, |entry| {
            if count == 0 {
                return;
            }
            entry.suppressed = entry.suppressed.saturating_add(count);
            entry.last_loss = Some(now);
        })
    }

    /// Sets (`on`) or clears a named, known deficiency of `source`, e.g.
    /// `kbd.poll_unverified`. While any flag is set the source is at best
    /// `Partial`. Setting a set flag or clearing an unset one changes
    /// nothing.
    ///
    /// Errors (nothing changes): [`HealthError::InvalidFlag`] for an empty
    /// or over-long code, [`HealthError::TooManyFlags`] when
    /// [`MAX_PARTIAL_FLAGS`] other flags are already set.
    pub fn set_partial_flag(
        &mut self,
        source: SourceId,
        flag: &str,
        on: bool,
        now: Timestamp,
    ) -> Result<Vec<HealthEvent>, HealthError> {
        let flag = flag.trim();
        if flag.is_empty() || flag.len() > MAX_CODE_BYTES {
            return Err(HealthError::InvalidFlag);
        }
        let flags = &self.entry(source).flags;
        if on && !flags.contains(flag) && flags.len() >= MAX_PARTIAL_FLAGS {
            return Err(HealthError::TooManyFlags { max: MAX_PARTIAL_FLAGS });
        }
        Ok(self.apply(source, now, |entry| {
            if on {
                entry.flags.insert(flag.to_string());
            } else {
                entry.flags.remove(flag);
            }
        }))
    }

    /// Declares whether what `source` produced can be verified. `ok = false`
    /// makes a subscribed source `IntegrityUnverified` with `reason` (an
    /// empty one becomes `integrity.unverified`) until `ok = true` is
    /// reported; `reason` is ignored when `ok` is true. Typical use: the
    /// journal source after `Integrity::Broken`.
    pub fn set_integrity(&mut self, source: SourceId, ok: bool, reason: &str, now: Timestamp) -> Vec<HealthEvent> {
        let why = (!ok).then(|| clamp_code(reason, reason::INTEGRITY_UNVERIFIED));
        self.apply(source, now, |entry| entry.integrity = why)
    }

    /// Notices everything that changed merely because time passed: sources
    /// becoming stale, losses ageing out of the window. Returns the events
    /// of all sources, in [`SourceId::ALL`] order.
    pub fn tick(&mut self, now: Timestamp) -> Vec<HealthEvent> {
        let created = self.created_utc_ms;
        let mut out = Vec::new();
        for (source, entry) in SourceId::ALL.into_iter().zip(self.entries.iter_mut()) {
            entry.reconcile(source, now, created, &mut out);
        }
        out
    }

    /// The health of one source as of `now`.
    ///
    /// `since_utc_ms` is the time of the last reported state change; if the
    /// state at `now` differs from the last reported one (time passed and no
    /// call has noticed yet) it is `now`.
    pub fn health(&self, source: SourceId, now: Timestamp) -> SourceHealth {
        self.entry(source).health(source, now)
    }

    /// The state of `source` as of `now` as if the service had suppressed
    /// none of its observations: the state rules with the losses the source
    /// itself reported ([`on_lost_total`](Self::on_lost_total)) and without
    /// those of [`on_suppressed`](Self::on_suppressed). `Working` here says
    /// that the sensor delivered everything it saw, as far as it can tell,
    /// even while the service did not journal all of it. Computed for `now`
    /// like [`health`](Self::health); consumes and produces no events.
    pub fn sensor_state(&self, source: SourceId, now: Timestamp) -> SourceState {
        let entry = self.entry(source);
        entry.derive_with(source, now, entry.last_sensor_loss).0
    }

    /// The health of every source as of `now`, in [`SourceId::ALL`] order.
    /// Computed for `now`, so a source whose self-test is overdue is reported
    /// `Stale` even if [`tick`](Self::tick) has not run. Does not consume or
    /// produce events.
    pub fn snapshot(&self, now: Timestamp) -> Vec<SourceHealth> {
        SourceId::ALL.into_iter().zip(self.entries.iter()).map(|(source, entry)| entry.health(source, now)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_UTC_MS: i64 = 1_796_515_200_000;
    const CLIP: SourceId = SourceId::Win32kClipboard;
    const KBD: SourceId = SourceId::Win32kKeyboard;
    const WINDOW_MS: u64 = 75_000;

    /// `ms` milliseconds after the monitor's creation, on both clocks.
    fn t(ms: u64) -> Timestamp {
        Timestamp::new(BASE_UTC_MS + ms as i64, ms * 1_000_000)
    }

    fn utc(ms: u64) -> i64 {
        BASE_UTC_MS + ms as i64
    }

    fn monitor() -> HealthMonitor {
        HealthMonitor::new(t(0))
    }

    /// A monitor in which `source` expects self-tests (60 s + 15 s).
    fn monitor_with_selftest(source: SourceId) -> HealthMonitor {
        let mut m = monitor();
        assert!(m.configure(source, SourceConfig::with_selftest(), t(0)).is_empty());
        m
    }

    fn state(m: &HealthMonitor, source: SourceId, at: Timestamp) -> (SourceState, String) {
        let h = m.health(source, at);
        (h.state, h.reason)
    }

    fn transition(source: SourceId, from: SourceState, to: SourceState, reason: &str) -> HealthEvent {
        HealthEvent::Transition(Transition { source, from, to, reason: reason.to_string() })
    }

    fn gap(
        source: SourceId,
        from_ms: u64,
        to_ms: u64,
        lost: Option<u64>,
        reason: &str,
        since_start: bool,
    ) -> HealthEvent {
        HealthEvent::GapClosed(GapClosed {
            source,
            from_utc_ms: utc(from_ms),
            to_utc_ms: utc(to_ms),
            lost_events: lost,
            reason: reason.to_string(),
            since_start,
        })
    }

    use SourceState::{IntegrityUnverified, Partial, Stale, Unavailable, Working};

    #[test]
    fn the_monitor_addresses_sources_by_the_model_index() {
        // Give every source a state of its own and read it back in `ALL`
        // order: a wrong index would show another source's state.
        let mut m = monitor();
        for source in SourceId::ALL {
            m.on_error(source, &format!("probe.{}", source.index()), t(1));
        }
        for (i, health) in m.snapshot(t(2)).iter().enumerate() {
            assert_eq!(health.source, SourceId::ALL[i]);
            assert_eq!(health.source.index(), i);
            assert_eq!(health.reason, format!("probe.{i}"));
            assert_eq!(m.health(SourceId::ALL[i], t(2)), *health);
        }
    }

    #[test]
    fn the_monitor_only_produces_codes_of_the_model_vocabulary() {
        for code in MONITOR_REASONS {
            assert!(reason::ALL.contains(&code), "{code} is not in r13_model::reason::ALL");
        }
        for source in SourceId::ALL {
            assert!(MONITOR_REASONS.contains(&loss_reason(source)));
        }
    }

    #[test]
    fn everything_starts_unavailable_in_stable_order() {
        let m = monitor();
        let snapshot = m.snapshot(t(5));
        assert_eq!(snapshot.len(), SourceId::ALL.len());
        for (health, source) in snapshot.iter().zip(SourceId::ALL) {
            assert_eq!(
                health,
                &SourceHealth {
                    source,
                    state: Unavailable,
                    since_utc_ms: utc(0),
                    last_event_utc_ms: None,
                    last_selftest_utc_ms: None,
                    lost_events: 0,
                    reason: "not_subscribed".to_string(),
                }
            );
        }
        assert_eq!(m.config(CLIP), SourceConfig::default());
    }

    #[test]
    fn subscription_makes_a_source_working_and_closes_the_startup_gap() {
        let mut m = monitor();
        let events = m.on_subscribed(CLIP, t(40));
        assert_eq!(
            events,
            vec![transition(CLIP, Unavailable, Working, "ok"), gap(CLIP, 0, 40, None, "not_subscribed", true),]
        );
        let h = m.health(CLIP, t(50));
        assert_eq!((h.state, h.since_utc_ms, h.reason.as_str()), (Working, utc(40), "ok"));
        // Other sources are untouched.
        assert_eq!(state(&m, KBD, t(50)), (Unavailable, "not_subscribed".to_string()));
        // Subscribing again changes nothing.
        assert!(m.on_subscribed(CLIP, t(60)).is_empty());
        assert_eq!(m.health(CLIP, t(70)).since_utc_ms, utc(40));
    }

    #[test]
    fn silence_is_not_a_failure() {
        // No self-tests expected, no events for a day: still working.
        let mut m = monitor();
        m.on_subscribed(CLIP, t(0));
        let day = 24 * 3_600_000;
        assert!(m.tick(t(day)).is_empty());
        assert_eq!(state(&m, CLIP, t(day)), (Working, "ok".to_string()));

        // Self-tests expected and passing, never a single event: working.
        let mut m = monitor_with_selftest(KBD);
        m.on_subscribed(KBD, t(0));
        for minute in 1..=120u64 {
            assert!(m.on_selftest(KBD, true, t(minute * 60_000)).is_empty());
            assert!(m.tick(t(minute * 60_000 + 30_000)).is_empty());
        }
        let h = m.health(KBD, t(121 * 60_000));
        assert_eq!((h.state, h.last_event_utc_ms, h.last_selftest_utc_ms), (Working, None, Some(utc(120 * 60_000))));
    }

    #[test]
    fn stop_and_error_make_a_source_unavailable_with_the_given_reason() {
        let mut m = monitor();
        m.on_subscribed(CLIP, t(10));
        assert_eq!(
            m.on_stopped(CLIP, "etw.session_stopped", t(20)),
            vec![transition(CLIP, Working, Unavailable, "etw.session_stopped")]
        );
        assert_eq!(m.health(CLIP, t(25)).since_utc_ms, utc(20));

        // A new reason for the same state is reported, with `from == to`,
        // and does not restart `since`.
        let events = m.on_error(CLIP, "etw.access_denied", t(30));
        assert_eq!(events, vec![transition(CLIP, Unavailable, Unavailable, "etw.access_denied")]);
        let HealthEvent::Transition(change) = &events[0] else { panic!("not a transition") };
        assert!(change.is_reason_only());
        assert_eq!(m.health(CLIP, t(35)).since_utc_ms, utc(20));
        // The same reason again is not news.
        assert!(m.on_error(CLIP, "etw.access_denied", t(36)).is_empty());

        // Recovery closes the gap that began at the last proof of life (the
        // subscription at 10), with the last reason of the outage.
        assert_eq!(
            m.on_subscribed(CLIP, t(500)),
            vec![transition(CLIP, Unavailable, Working, "ok"), gap(CLIP, 10, 500, None, "etw.access_denied", false),]
        );
    }

    #[test]
    fn error_before_any_subscription_keeps_the_gap_open_since_start() {
        let mut m = monitor();
        assert_eq!(
            m.on_error(CLIP, "etw.access_denied", t(5)),
            vec![transition(CLIP, Unavailable, Unavailable, "etw.access_denied")]
        );
        assert_eq!(
            m.on_subscribed(CLIP, t(3_600_000)),
            vec![
                transition(CLIP, Unavailable, Working, "ok"),
                gap(CLIP, 0, 3_600_000, None, "etw.access_denied", true),
            ]
        );
    }

    #[test]
    fn empty_reasons_get_a_default_and_long_ones_are_cut() {
        let mut m = monitor();
        m.on_subscribed(CLIP, t(1));
        m.on_stopped(CLIP, "   ", t(2));
        assert_eq!(state(&m, CLIP, t(2)).1, "stopped");
        m.on_error(CLIP, "", t(3));
        assert_eq!(state(&m, CLIP, t(3)).1, "failed");
        m.on_error(CLIP, &"é".repeat(200), t(4));
        let cut = state(&m, CLIP, t(4)).1;
        assert_eq!(cut, "é".repeat(MAX_CODE_BYTES / 2));
        assert!(cut.len() <= MAX_CODE_BYTES);
        // An odd limit inside a multi-byte character rounds down.
        assert_eq!(clamp_code(&format!("a{}", "é".repeat(100)), "x"), format!("a{}", "é".repeat(47)));
        assert_eq!(clamp_code("  padded  ", "x"), "padded");

        m.on_subscribed(CLIP, t(5));
        m.set_integrity(CLIP, false, "", t(6));
        assert_eq!(state(&m, CLIP, t(6)), (IntegrityUnverified, "integrity.unverified".to_string()));
    }

    #[test]
    fn not_implemented_sources_stay_unavailable_and_never_report_a_gap() {
        let mut m = monitor();
        assert_eq!(
            m.set_not_implemented(SourceId::Wfp, t(1)),
            vec![transition(SourceId::Wfp, Unavailable, Unavailable, "not_implemented")]
        );
        assert!(m.tick(t(1_000_000)).is_empty());
        assert!(m.on_event(SourceId::Wfp, t(1_000_001)).is_empty());
        assert!(m.on_selftest(SourceId::Wfp, true, t(1_000_002)).is_empty());
        let h = m.health(SourceId::Wfp, t(1_000_003));
        assert_eq!((h.state, h.reason.as_str(), h.since_utc_ms), (Unavailable, "not_implemented", utc(0)));
        assert_eq!(
            (h.last_event_utc_ms, h.last_selftest_utc_ms),
            (None, None),
            "inputs for an unsubscribed source are ignored"
        );
    }

    #[test]
    fn stale_exactly_after_interval_plus_grace_without_a_passed_selftest() {
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(1_000));

        // None since subscription: stale strictly after the window.
        assert!(m.tick(t(1_000 + WINDOW_MS)).is_empty());
        assert_eq!(state(&m, CLIP, t(1_000 + WINDOW_MS)), (Working, "ok".to_string()));
        assert_eq!(m.tick(t(1_000 + WINDOW_MS + 1)), vec![transition(CLIP, Working, Stale, "selftest.overdue")]);
        assert_eq!(m.health(CLIP, t(1_000 + WINDOW_MS + 2)).since_utc_ms, utc(1_000 + WINDOW_MS + 1));

        // A passed self-test brings it back and closes the gap, which began
        // at the last proof of life: the subscription.
        let back = 200_000;
        assert_eq!(
            m.on_selftest(CLIP, true, t(back)),
            vec![transition(CLIP, Stale, Working, "ok"), gap(CLIP, 1_000, back, None, "selftest.overdue", false)]
        );

        // From then on the window is measured from the last pass.
        assert!(m.tick(t(back + WINDOW_MS)).is_empty());
        assert_eq!(m.tick(t(back + WINDOW_MS + 1)), vec![transition(CLIP, Working, Stale, "selftest.overdue")]);
    }

    #[test]
    fn snapshot_never_shows_an_overdue_source_as_working_even_without_tick() {
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        let late = WINDOW_MS + 5_000;
        let h = &m.snapshot(t(late))[0];
        assert_eq!((h.source, h.state, h.reason.as_str()), (CLIP, Stale, "selftest.overdue"));
        assert_eq!(h.since_utc_ms, utc(late), "not yet reported: since is the time of asking");
        // Reading does not consume the transition.
        assert_eq!(m.tick(t(late + 1)), vec![transition(CLIP, Working, Stale, "selftest.overdue")]);
        assert_eq!(m.snapshot(t(late + 2))[0].since_utc_ms, utc(late + 1));
    }

    #[test]
    fn a_late_selftest_reports_the_outage_it_ended() {
        // No tick ran while the source went stale: the call that brings the
        // good news still reports both changes and the gap.
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        m.on_selftest(CLIP, true, t(10_000));
        let late = 10_000 + WINDOW_MS + 60_000;
        assert_eq!(
            m.on_selftest(CLIP, true, t(late)),
            vec![
                transition(CLIP, Working, Stale, "selftest.overdue"),
                transition(CLIP, Stale, Working, "ok"),
                gap(CLIP, 10_000, late, None, "selftest.overdue", false),
            ]
        );
    }

    #[test]
    fn events_without_any_selftest_result_do_not_prevent_staleness() {
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        for s in 1..=80u64 {
            let events = m.on_event(CLIP, t(s * 1_000));
            if s * 1_000 <= WINDOW_MS {
                assert!(events.is_empty(), "second {s}");
            }
        }
        assert_eq!(state(&m, CLIP, t(80_000)), (Stale, "selftest.overdue".to_string()));
        // The gap starts at the last proof of life before the outage was
        // noticed: the event at second 75.
        assert_eq!(
            m.on_selftest(CLIP, true, t(90_000)),
            vec![transition(CLIP, Stale, Working, "ok"), gap(CLIP, 75_000, 90_000, None, "selftest.overdue", false)]
        );
        assert_eq!(m.health(CLIP, t(90_000)).last_event_utc_ms, Some(utc(80_000)));
    }

    #[test]
    fn failed_selftest_is_partial_while_events_arrive_and_stale_when_they_stop() {
        let mut m = monitor_with_selftest(KBD);
        m.on_subscribed(KBD, t(0));
        m.on_selftest(KBD, true, t(1_000));

        // Failed: partial at once, never "working".
        assert_eq!(m.on_selftest(KBD, false, t(61_000)), vec![transition(KBD, Working, Partial, "selftest.failed")]);
        assert_eq!(m.health(KBD, t(61_000)).last_selftest_utc_ms, Some(utc(1_000)), "only passed tests count");

        // Events keep arriving: partial beyond the window (last pass + 75 s
        // = 76 s), because the source is demonstrably alive.
        for s in (62..=300u64).step_by(10) {
            assert!(m.on_event(KBD, t(s * 1_000)).is_empty(), "second {s}");
            assert!(m.on_selftest(KBD, false, t(s * 1_000 + 500)).is_empty());
        }
        assert_eq!(state(&m, KBD, t(300_000)), (Partial, "selftest.failed".to_string()));

        // The last event was at 292 s. It stops counting strictly after 75 s.
        let last_event = 292_000;
        assert!(m.tick(t(last_event + WINDOW_MS)).is_empty());
        assert_eq!(m.tick(t(last_event + WINDOW_MS + 1)), vec![transition(KBD, Partial, Stale, "selftest.failed")]);

        // An event alone revives it to partial (the test still fails) …
        let revive = 500_000;
        assert_eq!(
            m.on_event(KBD, t(revive)),
            vec![
                transition(KBD, Stale, Partial, "selftest.failed"),
                gap(KBD, last_event, revive, None, "selftest.failed", false),
            ]
        );
        // … and a passed self-test makes it working.
        assert_eq!(m.on_selftest(KBD, true, t(revive + 1_000)), vec![transition(KBD, Partial, Working, "ok")]);
    }

    #[test]
    fn failed_selftest_without_events_is_partial_then_stale() {
        let mut m = monitor_with_selftest(KBD);
        m.on_subscribed(KBD, t(0));
        m.on_selftest(KBD, true, t(1_000));
        assert_eq!(m.on_selftest(KBD, false, t(61_000)), vec![transition(KBD, Working, Partial, "selftest.failed")]);
        assert!(m.tick(t(1_000 + WINDOW_MS)).is_empty());
        assert_eq!(m.tick(t(1_000 + WINDOW_MS + 1)), vec![transition(KBD, Partial, Stale, "selftest.failed")]);
    }

    #[test]
    fn failed_selftest_matters_even_when_none_is_expected() {
        let mut m = monitor();
        m.on_subscribed(SourceId::Wts, t(0));
        assert_eq!(
            m.on_selftest(SourceId::Wts, false, t(10)),
            vec![transition(SourceId::Wts, Working, Partial, "selftest.failed")]
        );
        // Without expected self-tests it can never become stale.
        assert!(m.tick(t(10_000_000)).is_empty());
        assert_eq!(
            m.on_selftest(SourceId::Wts, true, t(10_000_001)),
            vec![transition(SourceId::Wts, Partial, Working, "ok")]
        );
    }

    #[test]
    fn loss_makes_a_source_partial_for_the_freshness_window_and_reports_a_loss_gap() {
        let mut m = monitor();
        m.on_subscribed(CLIP, t(0));
        m.on_event(CLIP, t(500));

        // A counter that does not grow is not a loss, but it is a check.
        assert!(m.on_lost_total(CLIP, 0, t(1_000)).is_empty());
        assert_eq!(m.health(CLIP, t(1_000)).lost_events, 0);
        m.on_event(CLIP, t(1_500));

        // Lost events: partial with the ETW code, and a gap from the previous check
        // (not from the later event) to the detection.
        assert_eq!(
            m.on_lost_total(CLIP, 7, t(2_000)),
            vec![
                transition(CLIP, Working, Partial, "etw.events_lost"),
                gap(CLIP, 1_000, 2_000, Some(7), "etw.events_lost", false),
            ]
        );
        assert_eq!(m.health(CLIP, t(2_000)).lost_events, 7);
        // The same total again: no new loss, no gap, the window is not extended.
        assert!(m.on_lost_total(CLIP, 7, t(50_000)).is_empty());

        // The window is the freshness window (60 s + 15 s by default).
        assert_eq!(m.config(CLIP).freshness_window_ms(), WINDOW_MS);
        assert!(m.tick(t(2_000 + WINDOW_MS - 1)).is_empty());
        assert_eq!(state(&m, CLIP, t(2_000 + WINDOW_MS - 1)), (Partial, "etw.events_lost".to_string()));
        assert_eq!(m.tick(t(2_000 + WINDOW_MS)), vec![transition(CLIP, Partial, Working, "ok")]);
        assert_eq!(m.health(CLIP, t(2_000 + WINDOW_MS)).lost_events, 7, "the count is kept after the window");

        // Further growth restarts the window, adds only the difference and
        // reaches back to the previous check (at 50 s).
        let later = 1_000_000;
        assert_eq!(
            m.on_lost_total(CLIP, 10, t(later)),
            vec![
                transition(CLIP, Working, Partial, "etw.events_lost"),
                gap(CLIP, 50_000, later, Some(3), "etw.events_lost", false),
            ]
        );
        assert_eq!(m.health(CLIP, t(later)).lost_events, 10);

        // A counter that went backwards restarted: its value counts in full.
        // Already partial for the same reason: only the gap is news.
        assert_eq!(
            m.on_lost_total(CLIP, 4, t(later + 1)),
            vec![gap(CLIP, later, later + 1, Some(4), "etw.events_lost", false)]
        );
        assert_eq!(m.health(CLIP, t(later + 1)).lost_events, 14);
        assert_eq!(state(&m, CLIP, t(later + 1 + WINDOW_MS - 1)).0, Partial, "the new loss restarted the window");
    }

    #[test]
    fn a_loss_gap_starts_at_the_previous_check_else_the_last_event_else_the_subscription() {
        let mut m = monitor();
        // No check yet in this subscription, events delivered: the last event.
        m.on_subscribed(KBD, t(100));
        m.on_event(KBD, t(200));
        m.on_event(KBD, t(300));
        assert_eq!(
            m.on_lost_total(KBD, 2, t(400)),
            vec![
                transition(KBD, Working, Partial, "etw.events_lost"),
                gap(KBD, 300, 400, Some(2), "etw.events_lost", false)
            ]
        );

        // No check and no event: the start of the subscription. Sources that
        // are not ETW sessions use the generic code.
        let wfp = SourceId::Wfp;
        m.on_subscribed(wfp, t(1_000));
        assert_eq!(
            m.on_lost_total(wfp, 1, t(1_250)),
            vec![
                transition(wfp, Working, Partial, "events_lost"),
                gap(wfp, 1_000, 1_250, Some(1), "events_lost", false)
            ]
        );
        // The inbound-drop source (model v4) follows the same rule with the generic code.
        let inbound = SourceId::WfpInbound;
        m.on_subscribed(inbound, t(1_000));
        assert_eq!(
            m.on_lost_total(inbound, 4, t(1_300)),
            vec![
                transition(inbound, Working, Partial, "events_lost"),
                gap(inbound, 1_000, 1_300, Some(4), "events_lost", false)
            ]
        );

        // A final count after a stop has no gap of its own: it goes into the
        // outage's gap (7 = 9 - 2), which reaches back to the last event.
        m.on_stopped(KBD, "etw.session_stopped", t(2_000));
        assert!(m.on_lost_total(KBD, 9, t(2_500)).is_empty());
        let resubscribed = m.on_subscribed(KBD, t(3_000));
        assert_eq!(resubscribed.last(), Some(&gap(KBD, 300, 3_000, Some(7), "etw.session_stopped", false)));
        // A new subscription forgets the checks and events of the old one.
        let events = m.on_lost_total(KBD, 5, t(3_500));
        assert_eq!(events.last(), Some(&gap(KBD, 3_000, 3_500, Some(5), "etw.events_lost", false)));

        // Every loss gap is a loss and is journaled as a coverage gap.
        let Some(HealthEvent::GapClosed(closed)) = events.last() else { panic!("a loss gap") };
        assert!(closed.is_loss());
        assert!(LOSS_REASONS.iter().all(|code| is_loss_reason(code) && MONITOR_REASONS.contains(code)));
        assert!(!is_loss_reason("selftest.overdue") && !is_loss_reason("events_lost "));
        assert_eq!(
            closed.to_observation_kind(),
            ObservationKind::CoverageGap {
                source: KBD,
                from_utc_ms: utc(3_000),
                to_utc_ms: utc(3_500),
                lost_events: Some(5),
                reason: "etw.events_lost".to_string(),
            }
        );

        // The window follows the source's own configuration.
        let quick = SourceConfig { expects_selftest: false, selftest_interval_ms: 1_000, selftest_grace_ms: 500 };
        m.configure(wfp, quick, t(1_250));
        assert_eq!(state(&m, wfp, t(1_250 + 1_499)).0, Partial);
        assert_eq!(m.tick(t(1_250 + 1_500)), vec![transition(wfp, Partial, Working, "ok")]);
    }

    #[test]
    fn suppressed_observations_make_the_source_partial_like_lost_events_without_a_gap() {
        let mut m = monitor();
        m.on_subscribed(CLIP, t(0));
        m.on_event(CLIP, t(500));
        // The same state and reason as a loss, but no gap: the caller journals one.
        assert_eq!(m.on_suppressed(CLIP, 3, t(1_000)), vec![transition(CLIP, Working, Partial, "etw.events_lost")]);
        assert_eq!(m.health(CLIP, t(1_000)).lost_events, 3);
        // More during the window: no news, but the window restarts.
        assert!(m.on_suppressed(CLIP, 2, t(30_000)).is_empty());
        assert_eq!(m.health(CLIP, t(30_000)).lost_events, 5);
        assert!(m.tick(t(30_000 + WINDOW_MS - 1)).is_empty());
        assert_eq!(state(&m, CLIP, t(30_000 + WINDOW_MS - 1)), (Partial, "etw.events_lost".to_string()));
        assert_eq!(m.tick(t(30_000 + WINDOW_MS)), vec![transition(CLIP, Partial, Working, "ok")]);
        assert_eq!(m.health(CLIP, t(30_000 + WINDOW_MS)).lost_events, 5, "the count is kept after the window");
        // Nothing suppressed: nothing changes.
        assert!(m.on_suppressed(CLIP, 0, t(200_000)).is_empty());
        assert_eq!(state(&m, CLIP, t(200_000)).0, Working);

        // A source that is not an ETW session uses the generic code.
        m.on_subscribed(SourceId::Wfp, t(0));
        assert_eq!(
            m.on_suppressed(SourceId::Wfp, 1, t(1_000)),
            vec![transition(SourceId::Wfp, Working, Partial, "events_lost")]
        );

        // An outage gap does not count suppressed observations: they are in
        // the caller's own gap already. Lost events still are.
        m.on_suppressed(KBD, 4, t(10));
        m.on_subscribed(KBD, t(100));
        m.on_lost_total(KBD, 0, t(150));
        m.on_suppressed(KBD, 6, t(200));
        m.on_stopped(KBD, "etw.session_stopped", t(300));
        m.on_lost_total(KBD, 2, t(350));
        let resubscribed = m.on_subscribed(KBD, t(400));
        assert_eq!(resubscribed.last(), Some(&gap(KBD, 100, 400, Some(2), "etw.session_stopped", false)));
        assert_eq!(m.health(KBD, t(400)).lost_events, 12);
    }

    #[test]
    fn the_sensor_state_leaves_out_what_the_service_suppressed() {
        let kp = SourceId::KernelProcess;
        let mut m = monitor();
        assert_eq!(m.sensor_state(kp, t(0)), Unavailable, "not subscribed");
        m.on_subscribed(kp, t(0));
        assert_eq!(m.sensor_state(kp, t(0)), Working);
        // Suppressed: the health says partial, the sensor delivered everything.
        m.on_suppressed(kp, 40, t(1_000));
        assert_eq!(state(&m, kp, t(1_000)).0, Partial);
        assert_eq!(m.sensor_state(kp, t(1_000)), Working);
        // A loss the sensor reported counts for both, for the same window.
        m.on_lost_total(kp, 3, t(2_000));
        assert_eq!(m.sensor_state(kp, t(2_000)), Partial);
        assert_eq!(m.sensor_state(kp, t(2_000 + WINDOW_MS - 1)), Partial);
        assert_eq!(m.sensor_state(kp, t(2_000 + WINDOW_MS)), Working);
        // A later suppression keeps the health partial, not the sensor state.
        m.on_suppressed(kp, 1, t(2_000 + WINDOW_MS));
        assert_eq!(state(&m, kp, t(2_000 + WINDOW_MS)).0, Partial);
        assert_eq!(m.sensor_state(kp, t(2_000 + WINDOW_MS)), Working);
        // An outage is an outage for both.
        m.on_error(kp, "etw.session_stopped", t(200_000));
        assert_eq!(m.sensor_state(kp, t(200_000)), Unavailable);
    }

    #[test]
    fn resubscription_expects_the_loss_counter_to_restart() {
        let mut m = monitor();
        m.on_subscribed(CLIP, t(0));
        m.on_lost_total(CLIP, 5, t(10));
        m.on_stopped(CLIP, "etw.session_stopped", t(20));
        m.on_subscribed(CLIP, t(30));
        // The new session reports 5 of its own.
        m.on_lost_total(CLIP, 5, t(40));
        assert_eq!(m.health(CLIP, t(40)).lost_events, 10);
    }

    #[test]
    fn gap_reports_the_loss_during_the_outage_when_the_source_counts() {
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        m.on_selftest(CLIP, true, t(1_000));
        // Observing: a loss gap of its own.
        let first = m.on_lost_total(CLIP, 3, t(2_000));
        assert_eq!(first.last(), Some(&gap(CLIP, 0, 2_000, Some(3), "etw.events_lost", false)));
        m.tick(t(1_000 + WINDOW_MS + 1));
        assert_eq!(state(&m, CLIP, t(80_000)).0, Stale);
        // 9 more are lost while stale: no gap of their own, stale outranks
        // partial, nothing visible changes.
        assert!(m.on_lost_total(CLIP, 12, t(90_000)).is_empty());
        let events = m.on_selftest(CLIP, true, t(100_000));
        assert_eq!(
            events,
            vec![
                transition(CLIP, Stale, Partial, "etw.events_lost"),
                gap(CLIP, 1_000, 100_000, Some(9), "selftest.overdue", false),
            ]
        );
        assert_eq!(m.health(CLIP, t(100_000)).lost_events, 12);
        // Every lost event is counted in exactly one gap.
        let counted: u64 = first
            .iter()
            .chain(&events)
            .filter_map(|event| match event {
                HealthEvent::GapClosed(closed) => closed.lost_events,
                HealthEvent::Transition(_) => None,
            })
            .sum();
        assert_eq!(counted, 12);

        // A source that counts but lost nothing reports Some(0).
        let mut m = monitor();
        m.on_subscribed(KBD, t(0));
        m.on_lost_total(KBD, 0, t(1));
        m.on_stopped(KBD, "stop", t(2));
        let events = m.on_subscribed(KBD, t(3));
        assert_eq!(events[1], gap(KBD, 0, 3, Some(0), "stop", false));
    }

    #[test]
    fn partial_flags() {
        let mut m = monitor();
        m.on_subscribed(KBD, t(0));
        assert_eq!(
            m.set_partial_flag(KBD, "kbd.poll_unverified", true, t(1)).unwrap(),
            vec![transition(KBD, Working, Partial, "kbd.poll_unverified")]
        );
        // Setting it again is not news.
        assert!(m.set_partial_flag(KBD, "kbd.poll_unverified", true, t(2)).unwrap().is_empty());
        // A second flag that sorts first becomes the reported reason.
        assert_eq!(
            m.set_partial_flag(KBD, "kbd.hook_unverified", true, t(3)).unwrap(),
            vec![transition(KBD, Partial, Partial, "kbd.hook_unverified")]
        );
        assert_eq!(m.health(KBD, t(4)).since_utc_ms, utc(1), "a new reason does not restart since");
        assert_eq!(
            m.set_partial_flag(KBD, "kbd.hook_unverified", false, t(5)).unwrap(),
            vec![transition(KBD, Partial, Partial, "kbd.poll_unverified")]
        );
        // Clearing an unknown flag changes nothing.
        assert!(m.set_partial_flag(KBD, "never.set", false, t(6)).unwrap().is_empty());
        assert_eq!(
            m.set_partial_flag(KBD, " kbd.poll_unverified ", false, t(7)).unwrap(),
            vec![transition(KBD, Partial, Working, "ok")]
        );
    }

    #[test]
    fn partial_flags_are_bounded_and_validated() {
        let mut m = monitor();
        m.on_subscribed(KBD, t(0));
        assert_eq!(m.set_partial_flag(KBD, "", true, t(1)), Err(HealthError::InvalidFlag));
        assert_eq!(m.set_partial_flag(KBD, "   ", true, t(1)), Err(HealthError::InvalidFlag));
        assert_eq!(m.set_partial_flag(KBD, &"x".repeat(MAX_CODE_BYTES + 1), true, t(1)), Err(HealthError::InvalidFlag));
        assert!(m.set_partial_flag(KBD, &"x".repeat(MAX_CODE_BYTES), true, t(1)).is_ok());
        m.set_partial_flag(KBD, &"x".repeat(MAX_CODE_BYTES), false, t(1)).unwrap();
        assert_eq!(state(&m, KBD, t(1)).0, Working, "refused flags leave no trace");

        for i in 0..MAX_PARTIAL_FLAGS {
            m.set_partial_flag(KBD, &format!("flag.{i:02}"), true, t(2)).unwrap();
        }
        assert_eq!(
            m.set_partial_flag(KBD, "one.too.many", true, t(3)),
            Err(HealthError::TooManyFlags { max: MAX_PARTIAL_FLAGS })
        );
        // A flag that is already set is still accepted at the limit, and
        // clearing one makes room again.
        assert!(m.set_partial_flag(KBD, "flag.03", true, t(3)).unwrap().is_empty());
        m.set_partial_flag(KBD, "flag.00", false, t(4)).unwrap();
        assert!(m.set_partial_flag(KBD, "one.too.many", true, t(5)).is_ok());
        // Other sources have their own budget.
        assert!(m.set_partial_flag(CLIP, "clip.flag", true, t(5)).is_ok());
        assert!(HealthError::TooManyFlags { max: 16 }.to_string().contains("16"));
    }

    #[test]
    fn integrity_flag() {
        let mut m = monitor();
        let journal = SourceId::Journal;
        // Set before subscription: unavailable still wins.
        assert!(m.set_integrity(journal, false, "journal.hash_mismatch", t(1)).is_empty());
        assert_eq!(state(&m, journal, t(1)), (Unavailable, "not_subscribed".to_string()));
        let events = m.on_subscribed(journal, t(2));
        assert_eq!(events[0], transition(journal, Unavailable, IntegrityUnverified, "journal.hash_mismatch"));
        // The source observes: the start-up gap closes although the state shown is not "working".
        assert_eq!(events[1], gap(journal, 0, 2, None, "not_subscribed", true));

        assert_eq!(
            m.set_integrity(journal, false, "journal.seq_gap", t(3)),
            vec![transition(journal, IntegrityUnverified, IntegrityUnverified, "journal.seq_gap")]
        );
        assert_eq!(
            m.set_integrity(journal, true, "ignored", t(4)),
            vec![transition(journal, IntegrityUnverified, Working, "ok")]
        );
        assert!(m.set_integrity(journal, true, "", t(5)).is_empty());
    }

    #[test]
    fn priority_order_of_the_states() {
        // Build a source to which every rule applies at once, then remove
        // the causes from the top.
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        m.on_selftest(CLIP, true, t(1_000));
        m.set_partial_flag(CLIP, "flag", true, t(1_001)).unwrap();
        m.on_lost_total(CLIP, 1, t(1_002));
        m.set_integrity(CLIP, false, "journal.hash_mismatch", t(1_003));
        m.on_stopped(CLIP, "etw.session_stopped", t(1_004));
        let overdue = 1_000 + WINDOW_MS + 1;

        // 1. Unavailable outranks everything.
        assert_eq!(state(&m, CLIP, t(overdue)), (Unavailable, "etw.session_stopped".to_string()));

        // 2. Integrity outranks staleness (the subscription is new, so the
        //    window restarts; let it run out again).
        m.on_subscribed(CLIP, t(overdue));
        let overdue_again = overdue + WINDOW_MS + 1;
        m.tick(t(overdue_again));
        assert_eq!(state(&m, CLIP, t(overdue_again)), (IntegrityUnverified, "journal.hash_mismatch".to_string()));

        // 3. Stale outranks partial (a loss inside its window and the flag
        //    set). The loss is reported while the source does not observe:
        //    no gap of its own, nothing visible changes.
        assert!(m.on_lost_total(CLIP, 1, t(overdue_again)).is_empty());
        assert_eq!(
            m.set_integrity(CLIP, true, "", t(overdue_again + 1)),
            vec![transition(CLIP, IntegrityUnverified, Stale, "selftest.overdue")]
        );

        // 4. Partial, in the documented order of reasons: loss, failed
        //    self-test, flag.
        let now = overdue_again + 2;
        let events = m.on_selftest(CLIP, true, t(now));
        assert_eq!(events[0], transition(CLIP, Stale, Partial, "etw.events_lost"));
        assert!(m.on_selftest(CLIP, false, t(now + 1)).is_empty(), "loss is reported before a failed self-test");
        let loss_over = overdue_again + WINDOW_MS;
        // Keep the source fresh until the loss ages out.
        let mut clock = now + 1;
        while clock + 60_000 < loss_over {
            clock += 60_000;
            m.on_selftest(CLIP, true, t(clock));
            m.on_selftest(CLIP, false, t(clock + 1));
        }
        assert_eq!(m.tick(t(loss_over)), vec![transition(CLIP, Partial, Partial, "selftest.failed")]);
        assert_eq!(m.on_selftest(CLIP, true, t(loss_over + 1)), vec![transition(CLIP, Partial, Partial, "flag")]);

        // 5. Working only when nothing applies.
        assert_eq!(
            m.set_partial_flag(CLIP, "flag", false, t(loss_over + 2)).unwrap(),
            vec![transition(CLIP, Partial, Working, "ok")]
        );
    }

    #[test]
    fn coverage_gap_is_tracked_under_the_integrity_flag() {
        // The state shown stays IntegrityUnverified throughout, yet the
        // source did stop observing for a while and that must be reported.
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        m.on_selftest(CLIP, true, t(1_000));
        m.set_integrity(CLIP, false, "journal.hash_mismatch", t(2_000));
        assert!(m.tick(t(1_000 + WINDOW_MS + 1)).is_empty(), "no visible change");
        assert_eq!(
            m.on_selftest(CLIP, true, t(200_000)),
            vec![gap(CLIP, 1_000, 200_000, None, "selftest.overdue", false)]
        );
    }

    #[test]
    fn stale_then_stopped_is_one_gap_with_the_latest_reason() {
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, t(0));
        m.on_selftest(CLIP, true, t(1_000));
        m.tick(t(100_000));
        assert_eq!(state(&m, CLIP, t(100_000)).0, Stale);
        m.on_stopped(CLIP, "etw.session_stopped", t(110_000));
        let events = m.on_subscribed(CLIP, t(120_000));
        assert_eq!(
            events,
            vec![
                transition(CLIP, Unavailable, Working, "ok"),
                gap(CLIP, 1_000, 120_000, None, "etw.session_stopped", false),
            ]
        );
    }

    #[test]
    fn enabling_selftests_later_can_make_a_source_stale() {
        let mut m = monitor();
        m.on_subscribed(CLIP, t(0));
        let late = WINDOW_MS + 10;
        assert!(m.tick(t(late)).is_empty());
        assert_eq!(
            m.configure(CLIP, SourceConfig::with_selftest(), t(late)),
            vec![transition(CLIP, Working, Stale, "selftest.overdue")]
        );
        assert_eq!(m.config(CLIP).freshness_window_ms(), WINDOW_MS);
        // Custom timings are honoured.
        let quick = SourceConfig { expects_selftest: true, selftest_interval_ms: 1_000, selftest_grace_ms: 500 };
        m.configure(KBD, quick, t(late));
        m.on_subscribed(KBD, t(late));
        assert!(m.tick(t(late + 1_500)).is_empty());
        assert_eq!(m.tick(t(late + 1_501)), vec![transition(KBD, Working, Stale, "selftest.overdue")]);
    }

    #[test]
    fn tick_reports_several_sources_in_model_order() {
        let mut m = monitor();
        for source in [SourceId::Wts, CLIP, KBD] {
            m.configure(source, SourceConfig::with_selftest(), t(0));
            m.on_subscribed(source, t(0));
        }
        assert_eq!(
            m.tick(t(WINDOW_MS + 1)),
            vec![
                transition(CLIP, Working, Stale, "selftest.overdue"),
                transition(KBD, Working, Stale, "selftest.overdue"),
                transition(SourceId::Wts, Working, Stale, "selftest.overdue"),
            ]
        );
        assert!(m.tick(t(WINDOW_MS + 2)).is_empty(), "a change is reported once");
    }

    #[test]
    fn clocks_going_backwards_do_not_panic_or_invert_a_gap() {
        let mut m = monitor_with_selftest(CLIP);
        m.on_subscribed(CLIP, Timestamp::new(utc(50_000), 50_000_000_000));
        // Monotonic time earlier than recorded: treated as no time passed.
        assert!(m.tick(Timestamp::new(utc(60_000), 1)).is_empty());
        assert_eq!(state(&m, CLIP, Timestamp::new(utc(60_000), 1)).0, Working);

        // The wall clock is set back during an outage: the gap is clamped,
        // not inverted.
        m.on_stopped(CLIP, "stop", Timestamp::new(utc(70_000), 70_000_000_000));
        let events = m.on_subscribed(CLIP, Timestamp::new(utc(10_000), 80_000_000_000));
        assert_eq!(events[1], gap(CLIP, 10_000, 10_000, None, "stop", false));

        // Extreme configuration values saturate.
        let huge = SourceConfig { expects_selftest: true, selftest_interval_ms: u64::MAX, selftest_grace_ms: u64::MAX };
        m.configure(CLIP, huge, t(0));
        assert!(m.tick(Timestamp::new(utc(0), u64::MAX)).is_empty());
        // A loss under the saturated window stays partial, and a loss gap
        // whose start lies after its end (wall clock set back) is clamped.
        let events = m.on_lost_total(CLIP, 1, Timestamp::new(utc(5_000), u64::MAX));
        assert_eq!(events.last(), Some(&gap(CLIP, 5_000, 5_000, Some(1), "etw.events_lost", false)));
        assert_eq!(state(&m, CLIP, Timestamp::new(utc(5_000), u64::MAX)).0, Partial);
    }

    #[test]
    fn journal_forms_of_the_events() {
        let change = Transition { source: CLIP, from: Working, to: Stale, reason: "selftest.overdue".to_string() };
        assert!(!change.is_reason_only());
        assert_eq!(
            change.to_observation_kind(),
            ObservationKind::SourceStateChanged {
                source: CLIP,
                from: Working,
                to: Stale,
                reason: "selftest.overdue".to_string()
            }
        );
        let closed = GapClosed {
            source: KBD,
            from_utc_ms: 10,
            to_utc_ms: 20,
            lost_events: Some(3),
            reason: "etw.session_stopped".to_string(),
            since_start: false,
        };
        assert_eq!(
            closed.to_observation_kind(),
            ObservationKind::CoverageGap {
                source: KBD,
                from_utc_ms: 10,
                to_utc_ms: 20,
                lost_events: Some(3),
                reason: "etw.session_stopped".to_string(),
            }
        );
    }
}
