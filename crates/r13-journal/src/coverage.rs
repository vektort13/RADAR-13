//! The coverage log: when each sensor was **not** in the working state.
//!
//! A chart of "what happened" is honest only together with "when were we
//! not looking". [`CoverageLog`] keeps, per [`SourceId`], the intervals in
//! which the source was in another state than `Working`, and answers
//! [`query`](CoverageLog::query) with the [`CoverageSpan`]s of an
//! `Activity` reply. Time that no span covers was observed normally; time
//! the log knows nothing about is reported as `Unavailable`, never as
//! observed.
//!
//! The log is pure: no clock, no I/O, no randomness. Every time is a
//! parameter, in wall-clock milliseconds (`utc_ms`), because that is what the
//! spans are shown in. All intervals are half-open: `[from, to)`.
//!
//! # Inputs
//!
//! | Call | Meaning |
//! |---|---|
//! | [`new`](CoverageLog::new) / [`after_open`](CoverageLog::after_open) | the service started at `T1`; it was not running since `T0` |
//! | [`on_event`](CoverageLog::on_event) / [`on_events`](CoverageLog::on_events) | what [`HealthMonitor`](crate::health::HealthMonitor) returned from a call made at that time |
//! | [`on_transition`](CoverageLog::on_transition) | a source changed state or reason |
//! | [`on_gap_closed`](CoverageLog::on_gap_closed) | a source is known not to have observed during an interval, or to have lost events in it |
//! | [`on_observation`](CoverageLog::on_observation) | the journal form of the two above |
//! | [`advance`](CoverageLog::advance) | time passed |
//! | [`on_service_start`](CoverageLog::on_service_start) / [`on_service_start_after`](CoverageLog::on_service_start_after) | a later start of the service, when replaying history |
//! | [`forget_before`](CoverageLog::forget_before) | history before a moment is no longer kept |
//!
//! [`CoverageReplay`] feeds a log from the journal at a service start (rule
//! G), so that a restart does not turn the earlier runs into "not known".
//!
//! `T0` is the last moment the previous run is known to have been running:
//! the time of the last journal record, `OpenReport::last_utc_ms`, or the
//! beginning of the retained journal, `OpenReport::first_utc_ms`, should the
//! former be unknown ([`after_open`](CoverageLog::after_open) makes that
//! choice). For an empty journal there is no previous run and `T0` is
//! `None`. `T1` is the wall clock at this start, the same instant the
//! `HealthMonitor` is created with.
//!
//! A typical service start:
//!
//! 1. `let (writer, report) = JournalWriter::open(dir, config)?;`
//! 2. `let monitor = HealthMonitor::new(now);`
//! 3. `let mut log = CoverageLog::after_open(&report, now.utc_ms);`
//! 4. from then on, after every call of the monitor:
//!    `log.on_events(&events, now.utc_ms)`;
//! 5. to answer `GetActivity`: `log.advance(now.utc_ms)` and then
//!    `log.query(from_utc_ms, to_utc_ms)`.
//!
//! # Severity
//!
//! Where two pieces of knowledge cover the same instant, the more severe
//! state is kept. The order is the priority order of the health monitor:
//!
//! | State | Severity |
//! |---|---|
//! | `Unavailable` | 4 |
//! | `IntegrityUnverified` | 3 |
//! | `Stale` | 2 |
//! | `Partial` | 1 |
//! | `Working` | 0 (never stored) |
//!
//! # State kept per source
//!
//! * **closed spans** — a list of `[from, to)` with a state and a reason
//!   code, ordered, not overlapping, with neighbours that touch and agree in
//!   state and reason joined; at most [`MAX_SPANS_PER_SOURCE`];
//! * **the open interval** — the non-working state the source is in *now*,
//!   with its start; absent while the source works;
//! * **the horizon** (`known_since`) — the instant before which the log
//!   knows nothing about the source.
//!
//! The log as a whole keeps **now**: the time of the most recent input.
//!
//! # Algorithm
//!
//! ## A. Recording a closed interval `[a, b)` with state `s` and reason `r`
//!
//! 1. `a` is raised to the horizon. If then `a >= b`, nothing is recorded:
//!    that time is already reported as unknown.
//! 2. The interval is laid over the list. Where nothing was recorded, it is
//!    recorded. Where a span was recorded, the **more severe** state stays
//!    together with its reason; on equal severity the span recorded first
//!    stays. A span that is only partly covered is split.
//! 3. Neighbours that touch and agree in state and reason are joined.
//! 4. If the list now holds more than [`MAX_SPANS_PER_SOURCE`] spans, the
//!    **oldest** spans are removed until it does not, and the horizon is
//!    raised to the end of the last removed span. Everything before the
//!    horizon — including time in which the source worked — is from then on
//!    reported as `Unavailable` with reason [`HISTORY_UNKNOWN`]: the log no
//!    longer knows it, and "not known" must not read as "observed".
//!
//! ## B. Service start: `new(T0, T1)`
//!
//! For every source:
//!
//! 1. the horizon is `min(T0, T1)`, or `T1` when `T0` is `None`;
//! 2. if `T0 < T1`, the closed span `[T0, T1)` is recorded as `Unavailable`
//!    with reason `service.not_running`, or `service.unclean_stop` when the
//!    previous run did not end with a `ServiceStop` record
//!    ([`after_run`](CoverageLog::after_run) with
//!    `previous_run_closed_cleanly = false`; `new` assumes a clean end);
//! 3. the open interval starts at `T1`: `Unavailable`, reason
//!    `not_subscribed` — exactly the state in which `HealthMonitor::new`
//!    puts every source without reporting a transition.
//!
//! *Now* becomes `T1`. If `T0 >= T1` (the wall clock was set back between
//! the runs) there is no "not running" span; everything before `T1` is
//! unknown, which reports the same state.
//!
//! [`on_service_start`](CoverageLog::on_service_start) (and
//! [`on_service_start_after`](CoverageLog::on_service_start_after), which
//! says how the previous run ended) does the same for a log that already
//! has history: it first closes every open interval at `max(T0, now)` (`T0`
//! defaults to *now*), then performs steps 2 and 3. The horizon is left
//! alone.
//!
//! ## C. Time: every input carries its time `t`
//!
//! 1. If `t >= now`: *now* becomes `t`. Open intervals grow by themselves.
//! 2. If `t < now` — the wall clock was set back — then for every source
//!    with an open interval, `[open.from, now)` is recorded as a closed span
//!    (rule A) and the open interval continues from `min(open.from, t)`.
//!    Then *now* becomes `t`. Nothing that was recorded is discarded: spans
//!    later than the new *now* stay, and a wall-clock instant that is lived
//!    twice shows the worse of its two states (rule A.2).
//!
//! ## D. Transition of a source to state `to` with reason `r` at time `t`
//!
//! 1. Rule C with `t`.
//! 2. If the open interval already has exactly this state and reason,
//!    nothing changes.
//! 3. Otherwise the open interval, if any, is closed: `[open.from, t)` is
//!    recorded (rule A).
//! 4. If `to` is not `Working`, a new open interval starts at `t` with `to`
//!    and `r`. A change of the reason alone therefore splits the interval in
//!    [`detail`](CoverageLog::detail) but not in `query`.
//!
//! The `from` state of the transition is not used.
//!
//! ## E. Closed gap `[from, to)` with reason `r`
//!
//! The health monitor reports an *outage gap* when a source observes again;
//! it starts at the last proof of life, which is earlier than the moment the
//! outage was noticed. It reports a *loss gap* when a source that observes
//! lost events (the rule for every source since model v3; *Lost events* in
//! [`health`](crate::health)):
//! from the previous loss check (or the last delivered event) to the moment
//! the loss was detected. The service journals both as `CoverageGap`, and
//! journals a loss gap of its own when its flood limiter suppressed
//! observations of a sensor (from the first to the last suppressed one);
//! the same suppression also makes the source `Partial` in the health
//! monitor for the freshness window (`HealthMonitor::on_suppressed`), and
//! that reaches the log as transitions (rule D). The interval is recorded
//! (rule A) with reason `r` and the state
//!
//! * `Partial` when `r` is `etw.events_lost` or `events_lost`
//!   ([`LOSS_REASONS`](crate::health::LOSS_REASONS)): events were
//!   delivered, some were lost — **not** `Unavailable`;
//! * `Stale` when `r` is `selftest.overdue` or `selftest.failed`;
//! * `Unavailable` otherwise.
//!
//! Where a loss gap overlaps a more severe span (an outage that was
//! recorded, or the start-up), the more severe state stays (rule A.2), so a
//! loss never hides an outage. The count (`lost_events`) is not kept: the
//! log answers *when*, the journal keeps *how many*.
//!
//! A gap does not move *now*; [`on_event`](CoverageLog::on_event) applies
//! rule C with the time of the monitor call before it.
//!
//! ## F. `query(from, to)`
//!
//! Nothing is returned when `from >= to`. Otherwise, for every source in
//! [`SourceId::ALL`] order:
//!
//! 1. the part of `[from, to)` before the horizon is `Unavailable`
//!    ([`HISTORY_UNKNOWN`]);
//! 2. the closed spans are cut to `[from, to)`;
//! 3. the open interval is taken as `[open.from, now)`, cut to
//!    `[from, to)`, and laid over the result by rule A.2. **Nothing is said
//!    about time after *now*** on behalf of the open interval;
//! 4. neighbours that touch and have the same state are joined (the reason
//!    is not part of a [`CoverageSpan`]);
//! 5. if more than [`MAX_QUERY_SPANS_PER_SOURCE`] spans remain, the result
//!    is made coarser: of the pauses between neighbouring spans the
//!    shortest are bridged first (the older one on equal length) until the
//!    limit holds, and a bridged pair becomes one span from the start of the
//!    first to the end of the second with the more severe state of the two.
//!    A coarser answer shows *more* unobserved time, never less.
//!
//! The result is ordered by source, then by time; the spans of one source do
//! not overlap; every span lies inside `[from, to)` and is not empty.
//!
//! ## G. Rebuilding from the journal at a start ([`CoverageReplay`])
//!
//! The service journals every transition (`SourceStateChanged`) and every
//! gap (`CoverageGap`) it feeds the log with, at the time it feeds it, and
//! every start (`ServiceStart`). A start replays the retained journal
//! oldest first into a [`CoverageReplay`]:
//!
//! 1. Records before the first `ServiceStart` are not used (the states of
//!    the sources then are not known); only their time is remembered.
//! 2. The first `ServiceStart`, at `T1`, creates the log by rule B with `T0`
//!    = the time of the record before it (`None` when there is none) and
//!    the end of the previous run as the record says
//!    (`previous_run_closed_cleanly`). Every later one is
//!    [`on_service_start_after`](CoverageLog::on_service_start_after) with
//!    the same `T0` and flag.
//! 3. `SourceStateChanged` and `CoverageGap` records go to
//!    [`on_observation`](CoverageLog::on_observation) at the time of the
//!    record; every other record only moves time (rule C).
//! 4. [`finish`](CoverageReplay::finish) performs the current start like
//!    step 2 (with `T0` = the last record and the flag from the journal as
//!    opened), and then [`forget_before`](CoverageLog::forget_before)
//!    `T1 -` [`REBUILD_WINDOW_MS`] (24 hours): the rebuilt log reports the
//!    last day, and earlier time as unknown.
//!
//! Without a `ServiceStart` in the retained journal, `finish` is rule B for
//! the current start alone. Memory is bounded by the log's own limits
//! ([`MAX_SPANS_PER_SOURCE`]); the replay keeps three numbers besides.
//!
//! What the rebuilt log proves is what the journal proves; it is the live
//! log of the earlier runs **except** for what never reached the journal:
//!
//! * transitions and gaps whose record could not be appended (the journal
//!   was failing — in particular the journal source's own failure, whose
//!   transition goes into the failing journal; the outage gap journaled
//!   after the recovery still shows that time as `Unavailable`);
//! * start-up gaps the service chose not to journal (shorter than its
//!   `START_GAP_IGNORE_MS`): the rebuilt log shows that time as
//!   `not_subscribed`, the same state;
//! * anything before the first retained `ServiceStart` (the journal was
//!   pruned) and anything older than [`REBUILD_WINDOW_MS`]: unknown
//!   ([`HISTORY_UNKNOWN`]), never "observed";
//! * a replay that stopped early (a read error): the caller then discards
//!   the replay and uses rule B for the current start alone, as before.
//!
//! [`RebuildSummary`] tells the caller how much was rebuilt, so the start can
//! say so.
//!
//! # Constants
//!
//! * [`MAX_SPANS_PER_SOURCE`] = 2048. The activity chart shows at most 24
//!   hours in minute buckets (`MAX_ACTIVITY_BUCKETS` = 1440); a source that
//!   changes state every minute for a day produces 1440 spans, so a full
//!   day of the worst flapping the chart can resolve fits with a margin.
//!   Memory: 14 sources × 2048 spans × (40 bytes + a reason of at most
//!   [`MAX_CODE_BYTES`] = 96 bytes) is below 4 MiB in the worst case and a
//!   few kilobytes normally.
//! * [`MAX_QUERY_SPANS_PER_SOURCE`] = 128. A span is at most 123 bytes of
//!   JSON while its times stay within ±(2^53 − 1), the range of the wire
//!   format, and 129 bytes with any `i64`; a full answer (14 × 128 spans plus
//!   the commas) therefore stays below 256 KiB and leaves more than 768 KiB
//!   of a 1 MiB frame for the buckets of the same reply.
//!
//! # What the result does not prove
//!
//! * An interval without a span means only that the health monitor called
//!   the source `Working` — subscribed, self-tests passing where expected,
//!   no recent loss. It does not prove that no event was missed; see the
//!   limits of [`health`](crate::health).
//! * A `Partial` span from a loss gap says that events were lost somewhere
//!   in it, not when or which; see *Lost events* in
//!   [`health`](crate::health).
//! * `service.not_running` (or `service.unclean_stop`) from `T0` to `T1`
//!   says that the journal has no record in that interval. The service may
//!   have run for a moment after its last record, and the computer may have
//!   been on or off. `service.unclean_stop` says in addition that the run
//!   before ended without a `ServiceStop` record (a crash, a power loss, a
//!   killed process), not why.
//! * A span before the horizon says "not known", not "was not observing".
//!
//! # Limits
//!
//! * The log lives in memory. After a restart it is as good as the replay
//!   of rule G: the last [`REBUILD_WINDOW_MS`] of what the journal holds,
//!   with the exceptions listed there. A caller that does not replay gets
//!   rule B alone: everything before `T0` unknown.
//! * Times are wall-clock labels. After the clock was set back, one label
//!   stands for two moments and shows the worse state of the two (rule C);
//!   after it was set forward during an outage, the outage looks that much
//!   longer. The log does not detect a forward step.
//! * *Now* is the time of the last input. Call
//!   [`advance`](CoverageLog::advance) before `query`, or an outage that is
//!   still open is reported only up to the last input.
//! * The state of a gap is derived from its reason code alone (rule E). The
//!   monitor never ends an outage with a loss code; a caller that stops or
//!   fails a source with `etw.events_lost` or `events_lost` as the reason
//!   gets that outage's gap shown as `Partial`.
//! * The log trusts the order of its inputs. A transition that was never
//!   fed leaves the previous state open.
//! * Reason codes are trimmed and cut to [`MAX_CODE_BYTES`] bytes; an empty
//!   one becomes `failed`.

use r13_model::{CoverageSpan, JournalRecord, ObservationKind, RecordBody, SourceId, SourceState, reason};

use crate::health::{GapClosed, HealthEvent, MAX_CODE_BYTES, Transition, clamp_code, is_loss_reason};
use crate::store::OpenReport;

/// Largest number of closed spans kept per source. See rule A.4 of the
/// [module documentation](self) for what happens at the limit.
pub const MAX_SPANS_PER_SOURCE: usize = 2048;

/// Largest number of spans per source in a [`CoverageLog::query`] result.
/// See rule F.5 for what happens at the limit.
pub const MAX_QUERY_SPANS_PER_SOURCE: usize = 128;

/// How far back [`CoverageReplay::finish`] keeps the rebuilt history: 24
/// hours before the start, the longest range the activity chart shows
/// (`MAX_ACTIVITY_BUCKETS` = 1 440 minutes). Rule G.4.
pub const REBUILD_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

/// Reason shown for time before the horizon: the log does not know what the
/// source did then. The model's [`reason::COVERAGE_HISTORY_UNKNOWN`]
/// (`coverage.history_unknown`), kept under this name for the users of this
/// module.
pub const HISTORY_UNKNOWN: &str = reason::COVERAGE_HISTORY_UNKNOWN;

/// The reason codes this module produces by itself. Every other reason is
/// taken from the events it is fed.
pub const COVERAGE_REASONS: [&str; 5] = [
    reason::SERVICE_NOT_RUNNING,
    reason::SERVICE_UNCLEAN_STOP,
    reason::NOT_SUBSCRIBED,
    reason::FAILED,
    HISTORY_UNKNOWN,
];

/// Rule B.2: the reason of the time between two runs.
const fn downtime_reason(previous_run_closed_cleanly: bool) -> &'static str {
    if previous_run_closed_cleanly { reason::SERVICE_NOT_RUNNING } else { reason::SERVICE_UNCLEAN_STOP }
}

const _: () = assert!(MAX_SPANS_PER_SOURCE >= 1 && MAX_QUERY_SPANS_PER_SOURCE >= 1);
const _: () = assert!(MAX_CODE_BYTES >= HISTORY_UNKNOWN.len());

/// One interval of [`CoverageLog::detail`]: a [`CoverageSpan`] with the
/// reason for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageDetail {
    /// The source concerned.
    pub source: SourceId,
    /// Start of the interval (inclusive).
    pub from_utc_ms: i64,
    /// End of the interval (exclusive).
    pub to_utc_ms: i64,
    /// The state during the interval; never `Working`.
    pub state: SourceState,
    /// Stable machine-readable reason, e.g. `service.not_running`,
    /// `etw.session_stopped` or [`HISTORY_UNKNOWN`].
    pub reason: String,
}

impl CoverageDetail {
    /// The same interval without its reason.
    pub const fn span(&self) -> CoverageSpan {
        CoverageSpan {
            source: self.source,
            from_utc_ms: self.from_utc_ms,
            to_utc_ms: self.to_utc_ms,
            state: self.state,
        }
    }
}

/// The severity order of the module documentation.
const fn severity(state: SourceState) -> u8 {
    match state {
        SourceState::Working => 0,
        SourceState::Partial => 1,
        SourceState::Stale => 2,
        SourceState::IntegrityUnverified => 3,
        SourceState::Unavailable => 4,
    }
}

/// Rule E: the state of a closed gap, from its reason.
fn gap_state(why: &str) -> SourceState {
    if is_loss_reason(why) {
        SourceState::Partial
    } else if why == reason::SELFTEST_OVERDUE || why == reason::SELFTEST_FAILED {
        SourceState::Stale
    } else {
        SourceState::Unavailable
    }
}

/// `[from, to)` with a state and a reason. `R` is `String` in the log and
/// `&str` while answering a query.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Piece<R> {
    from: i64,
    to: i64,
    state: SourceState,
    reason: R,
}

/// Appends `piece` to an ordered list, joining it with the last element when
/// the two touch and agree. Empty pieces are dropped.
fn push_piece<R: PartialEq>(out: &mut Vec<Piece<R>>, piece: Piece<R>) {
    if piece.from >= piece.to {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.to == piece.from
        && last.state == piece.state
        && last.reason == piece.reason
    {
        last.to = piece.to;
        return;
    }
    out.push(piece);
}

/// Rules A.2 and A.3: lays `new` over `list`, which is ordered, without
/// overlaps and joined, and stays so.
fn overlay<R: Clone + PartialEq>(list: &mut Vec<Piece<R>>, new: Piece<R>) {
    if new.from >= new.to || severity(new.state) == 0 {
        return;
    }
    // Everything that overlaps or touches [new.from, new.to].
    let lo = list.partition_point(|old| old.to < new.from);
    let hi = list.partition_point(|old| old.from <= new.to).max(lo);
    let touched: Vec<Piece<R>> = list.drain(lo..hi).collect();

    let part_of_new = |from: i64, to: i64| Piece { from, to, state: new.state, reason: new.reason.clone() };
    let mut out = Vec::with_capacity(touched.len() + 2);
    // Up to where the new interval has been dealt with.
    let mut cursor = new.from;
    for old in touched {
        let start = old.from.max(new.from);
        let end = old.to.min(new.to);
        if start >= end {
            // `old` only touches the new interval, on the left or the right.
            if old.from >= new.to {
                push_piece(&mut out, part_of_new(cursor, new.to));
                cursor = new.to;
            }
            push_piece(&mut out, old);
            continue;
        }
        if old.from < new.from {
            push_piece(&mut out, Piece { from: old.from, to: new.from, state: old.state, reason: old.reason.clone() });
        }
        push_piece(&mut out, part_of_new(cursor, start));
        if severity(new.state) > severity(old.state) {
            push_piece(&mut out, part_of_new(start, end));
        } else {
            push_piece(&mut out, Piece { from: start, to: end, state: old.state, reason: old.reason.clone() });
        }
        if old.to > new.to {
            push_piece(&mut out, Piece { from: new.to, to: old.to, state: old.state, reason: old.reason });
        }
        cursor = end;
    }
    push_piece(&mut out, part_of_new(cursor, new.to));
    list.splice(lo..lo, out);
}

/// Appends `span` to the ordered spans of one source, joining it with the
/// last one when the two touch and have the same state (rule F.4).
fn push_span(out: &mut Vec<CoverageSpan>, span: CoverageSpan) {
    if let Some(last) = out.last_mut()
        && last.to_utc_ms == span.from_utc_ms
        && last.state == span.state
    {
        last.to_utc_ms = span.to_utc_ms;
        return;
    }
    out.push(span);
}

/// Rule F.5: at most `max` spans, by bridging the shortest pauses first.
fn coarsen(spans: Vec<CoverageSpan>, max: usize) -> Vec<CoverageSpan> {
    let max = max.max(1);
    if spans.len() <= max {
        return spans;
    }
    let excess = spans.len() - max;
    // The pause after span `i`, for every span but the last.
    let mut pauses: Vec<(u64, usize)> = spans
        .iter()
        .zip(spans.iter().skip(1))
        .enumerate()
        .map(|(i, (a, b))| (b.from_utc_ms.abs_diff(a.to_utc_ms), i))
        .collect();
    pauses.sort_unstable();
    let mut bridged = vec![false; spans.len()];
    for (_, i) in pauses.into_iter().take(excess) {
        if let Some(flag) = bridged.get_mut(i) {
            *flag = true;
        }
    }

    let mut out: Vec<CoverageSpan> = Vec::with_capacity(max);
    let mut bridge_to_next = false;
    for (span, bridge_after) in spans.into_iter().zip(bridged) {
        match out.last_mut() {
            Some(last) if bridge_to_next => {
                last.to_utc_ms = span.to_utc_ms;
                if severity(span.state) > severity(last.state) {
                    last.state = span.state;
                }
            }
            _ => push_span(&mut out, span),
        }
        bridge_to_next = bridge_after;
    }
    out
}

#[derive(Clone, Debug)]
struct Open {
    from: i64,
    state: SourceState,
    reason: String,
}

#[derive(Clone, Debug)]
struct SourceLog {
    /// The horizon: nothing is known before it.
    known_since: i64,
    /// Closed spans: ordered, not overlapping, joined, none before the horizon.
    closed: Vec<Piece<String>>,
    /// The non-working state the source is in now.
    open: Option<Open>,
    /// Number of spans removed at the limit.
    evicted: u64,
}

impl SourceLog {
    /// Rule A.
    fn record(&mut self, from: i64, to: i64, state: SourceState, why: &str, cap: usize) {
        let from = from.max(self.known_since);
        if from >= to {
            return;
        }
        overlay(&mut self.closed, Piece { from, to, state, reason: why.to_string() });

        let excess = self.closed.len().saturating_sub(cap);
        if excess == 0 {
            return;
        }
        if let Some(last_removed) = self.closed.get(excess - 1) {
            self.known_since = self.known_since.max(last_removed.to);
        }
        self.closed.drain(..excess);
        self.evicted = self.evicted.saturating_add(excess as u64);
    }

    /// Ends the open interval, if any, at `at`.
    fn close_open(&mut self, at: i64, cap: usize) {
        if let Some(open) = self.open.take() {
            self.record(open.from, at, open.state, &open.reason, cap);
        }
    }

    /// Rules F.1 to F.3: what is known about `[from, to)`, with reasons.
    fn pieces(&self, from: i64, to: i64, now: i64) -> Vec<Piece<&str>> {
        let mut out: Vec<Piece<&str>> = Vec::new();
        if from >= to {
            return out;
        }
        if from < self.known_since {
            out.push(Piece {
                from,
                to: self.known_since.min(to),
                state: SourceState::Unavailable,
                reason: HISTORY_UNKNOWN,
            });
        }
        let first = self.closed.partition_point(|old| old.to <= from);
        for old in self.closed.iter().skip(first) {
            if old.from >= to {
                break;
            }
            push_piece(
                &mut out,
                Piece { from: old.from.max(from), to: old.to.min(to), state: old.state, reason: old.reason.as_str() },
            );
        }
        if let Some(open) = &self.open {
            overlay(
                &mut out,
                Piece { from: open.from.max(from), to: now.min(to), state: open.state, reason: open.reason.as_str() },
            );
        }
        out
    }
}

/// The record of when each source was not in the working state. See the
/// [module documentation](self) for the rules.
///
/// Not thread-safe by itself (`&mut self` for every input); keep it under
/// the same lock as the `HealthMonitor` it is fed from.
#[derive(Clone, Debug)]
pub struct CoverageLog {
    /// Time of the most recent input.
    now: i64,
    /// The limit of closed spans per source.
    cap: usize,
    /// One log per source, at [`SourceId::index`].
    sources: [SourceLog; SourceId::ALL.len()],
}

impl CoverageLog {
    /// The log of a service that started at `started_utc_ms` (`T1`) and is
    /// known not to have been running since `not_running_from_utc_ms`
    /// (`T0`): rule B of the module documentation.
    ///
    /// Pass `OpenReport::last_utc_ms` of the journal as `T0` — the time of
    /// the last record of the previous run, `None` for an empty journal —
    /// and create the `HealthMonitor` with the same `T1`. The previous run
    /// is taken to have ended cleanly; [`after_run`](Self::after_run) says
    /// otherwise.
    pub fn new(not_running_from_utc_ms: Option<i64>, started_utc_ms: i64) -> Self {
        Self::after_run(not_running_from_utc_ms, started_utc_ms, true)
    }

    /// [`new`](Self::new), saying how the previous run ended: when it did
    /// not end with a `ServiceStop` record (`previous_run_closed_cleanly =
    /// false`), the time from `T0` to `T1` has reason `service.unclean_stop`
    /// instead of `service.not_running` (rule B.2).
    pub fn after_run(
        not_running_from_utc_ms: Option<i64>,
        started_utc_ms: i64,
        previous_run_closed_cleanly: bool,
    ) -> Self {
        Self::start(not_running_from_utc_ms, started_utc_ms, previous_run_closed_cleanly, MAX_SPANS_PER_SOURCE)
    }

    /// [`after_run`](Self::after_run) with `T0` and the end of the previous
    /// run taken from what
    /// [`JournalWriter::open`](crate::store::JournalWriter::open) reported:
    /// the time of the last stored record (`OpenReport::last_utc_ms`), or —
    /// should that be unknown — the beginning of the retained journal
    /// (`OpenReport::first_utc_ms`), and
    /// `OpenReport::previous_run_closed_cleanly`. Both times are `None` for
    /// an empty journal, and then there is no previous run to report.
    pub fn after_open(report: &OpenReport, started_utc_ms: i64) -> Self {
        Self::after_run(report.last_utc_ms.or(report.first_utc_ms), started_utc_ms, report.previous_run_closed_cleanly)
    }

    #[cfg(test)]
    fn with_cap(not_running_from_utc_ms: Option<i64>, started_utc_ms: i64, cap: usize) -> Self {
        Self::start(not_running_from_utc_ms, started_utc_ms, true, cap)
    }

    fn start(not_running_from_utc_ms: Option<i64>, started_utc_ms: i64, clean: bool, cap: usize) -> Self {
        let known_since = not_running_from_utc_ms.map_or(started_utc_ms, |t0| t0.min(started_utc_ms));
        let mut log = Self {
            now: started_utc_ms,
            cap: cap.max(1),
            sources: SourceId::ALL.map(|_| SourceLog { known_since, closed: Vec::new(), open: None, evicted: 0 }),
        };
        log.on_service_start_after(not_running_from_utc_ms, started_utc_ms, clean);
        log
    }

    /// A later start of the service, for a log that already has history
    /// (replaying earlier runs from the journal): every open interval is
    /// closed at `max(T0, now)`, `[T0, T1)` is recorded as `Unavailable` with
    /// reason `service.not_running`, and every source is `not_subscribed`
    /// from `T1`. `T0` defaults to *now*. See rule B. The previous run is
    /// taken to have ended cleanly.
    pub fn on_service_start(&mut self, not_running_from_utc_ms: Option<i64>, started_utc_ms: i64) {
        self.on_service_start_after(not_running_from_utc_ms, started_utc_ms, true);
    }

    /// [`on_service_start`](Self::on_service_start), saying how the previous
    /// run ended: `[T0, T1)` has reason `service.unclean_stop` when it did
    /// not end with a `ServiceStop` record (rule B.2).
    pub fn on_service_start_after(
        &mut self,
        not_running_from_utc_ms: Option<i64>,
        started_utc_ms: i64,
        previous_run_closed_cleanly: bool,
    ) {
        let not_running_from = not_running_from_utc_ms.unwrap_or(self.now);
        let closed_at = not_running_from.max(self.now);
        let why = downtime_reason(previous_run_closed_cleanly);
        let cap = self.cap;
        for source in &mut self.sources {
            source.close_open(closed_at, cap);
            source.record(not_running_from, started_utc_ms, SourceState::Unavailable, why, cap);
            source.open = Some(Open {
                from: started_utc_ms,
                state: SourceState::Unavailable,
                reason: reason::NOT_SUBSCRIBED.to_string(),
            });
        }
        self.now = started_utc_ms;
    }

    /// Forgets the history before `cutoff_utc_ms`: the horizon of every
    /// source is raised to it (never lowered), closed spans that end at or
    /// before it are removed, one that reaches across it is cut there, and
    /// an open interval that began earlier is taken to begin there. From
    /// then on that time is reported as `Unavailable` with
    /// [`HISTORY_UNKNOWN`], as for any time before the horizon. *Now* is
    /// left alone. Rule G.4.
    pub fn forget_before(&mut self, cutoff_utc_ms: i64) {
        for log in &mut self.sources {
            if cutoff_utc_ms <= log.known_since {
                continue;
            }
            log.known_since = cutoff_utc_ms;
            let gone = log.closed.partition_point(|piece| piece.to <= cutoff_utc_ms);
            log.closed.drain(..gone);
            if let Some(first) = log.closed.first_mut()
                && first.from < cutoff_utc_ms
            {
                first.from = cutoff_utc_ms;
            }
            if let Some(open) = log.open.as_mut()
                && open.from < cutoff_utc_ms
            {
                open.from = cutoff_utc_ms;
            }
        }
    }

    /// Rule C.
    fn observe_time(&mut self, at_utc_ms: i64) {
        if at_utc_ms < self.now {
            let (was_now, cap) = (self.now, self.cap);
            for source in &mut self.sources {
                let Some(open) = source.open.take() else { continue };
                source.record(open.from, was_now, open.state, &open.reason, cap);
                source.open = Some(Open { from: open.from.min(at_utc_ms), ..open });
            }
        }
        self.now = at_utc_ms;
    }

    /// Time passed: *now* is `now_utc_ms`. Call it before
    /// [`query`](Self::query) so that an outage that is still open is
    /// reported up to the present. A time earlier than the last input is a
    /// wall clock that was set back (rule C).
    pub fn advance(&mut self, now_utc_ms: i64) {
        self.observe_time(now_utc_ms);
    }

    /// A source changed state or reason at `at_utc_ms` (rule D).
    pub fn on_transition(&mut self, change: &Transition, at_utc_ms: i64) {
        self.source_changed(change.source, change.to, &change.reason, at_utc_ms);
    }

    fn source_changed(&mut self, source: SourceId, to: SourceState, why: &str, at_utc_ms: i64) {
        self.observe_time(at_utc_ms);
        let cap = self.cap;
        let Some(log) = self.sources.get_mut(source.index()) else { return };
        let why = clamp_code(why, reason::FAILED);
        let working = severity(to) == 0;
        if !working && log.open.as_ref().is_some_and(|open| open.state == to && open.reason == why) {
            return;
        }
        log.close_open(at_utc_ms, cap);
        if !working {
            log.open = Some(Open { from: at_utc_ms, state: to, reason: why });
        }
    }

    /// A source is known not to have observed during the gap, or to have
    /// lost events in it (a loss gap); rule E. Does not move *now*.
    pub fn on_gap_closed(&mut self, gap: &GapClosed) {
        self.gap_closed(gap.source, gap.from_utc_ms, gap.to_utc_ms, &gap.reason);
    }

    fn gap_closed(&mut self, source: SourceId, from_utc_ms: i64, to_utc_ms: i64, why: &str) {
        let cap = self.cap;
        let Some(log) = self.sources.get_mut(source.index()) else { return };
        let why = clamp_code(why, reason::FAILED);
        log.record(from_utc_ms, to_utc_ms, gap_state(&why), &why, cap);
    }

    /// One event of the health monitor, returned by a call made at
    /// `at_utc_ms` (the `utc_ms` of the `Timestamp` given to that call).
    pub fn on_event(&mut self, event: &HealthEvent, at_utc_ms: i64) {
        match event {
            HealthEvent::Transition(change) => self.on_transition(change, at_utc_ms),
            HealthEvent::GapClosed(gap) => {
                self.observe_time(at_utc_ms);
                self.on_gap_closed(gap);
            }
        }
    }

    /// Everything one call of the health monitor returned, in order, plus
    /// the fact that time has reached `at_utc_ms` (also when `events` is
    /// empty). The usual way to feed the log:
    /// `log.on_events(&monitor.tick(now), now.utc_ms)`.
    pub fn on_events(&mut self, events: &[HealthEvent], at_utc_ms: i64) {
        self.observe_time(at_utc_ms);
        for event in events {
            self.on_event(event, at_utc_ms);
        }
    }

    /// The journal form of the same events, for replaying history: a
    /// `SourceStateChanged` is a transition at `at_utc_ms` (the time of the
    /// record), a `CoverageGap` is a closed gap. Every other observation
    /// only moves time. Returns whether the observation was one of the two.
    pub fn on_observation(&mut self, kind: &ObservationKind, at_utc_ms: i64) -> bool {
        match kind {
            ObservationKind::SourceStateChanged { source, to, reason, .. } => {
                self.source_changed(*source, *to, reason, at_utc_ms);
                true
            }
            ObservationKind::CoverageGap { source, from_utc_ms, to_utc_ms, reason, .. } => {
                self.observe_time(at_utc_ms);
                self.gap_closed(*source, *from_utc_ms, *to_utc_ms, reason);
                true
            }
            _ => {
                self.observe_time(at_utc_ms);
                false
            }
        }
    }

    /// *Now*: the time of the most recent input.
    pub fn now_utc_ms(&self) -> i64 {
        self.now
    }

    /// The intervals of `[from_utc_ms, to_utc_ms)` in which a source was not
    /// in the working state: cut to the range, joined, ordered by source
    /// ([`SourceId::ALL`] order) and time, at most
    /// [`MAX_QUERY_SPANS_PER_SOURCE`] per source. An outage that is still
    /// open is reported up to *now*. Rule F.
    ///
    /// Time before the horizon of a source is reported as `Unavailable`.
    pub fn query(&self, from_utc_ms: i64, to_utc_ms: i64) -> Vec<CoverageSpan> {
        self.query_capped(from_utc_ms, to_utc_ms, MAX_QUERY_SPANS_PER_SOURCE)
    }

    /// [`query`](Self::query) with another limit of spans per source (at
    /// least 1), for a caller whose reply has less — or more — room.
    pub fn query_capped(&self, from_utc_ms: i64, to_utc_ms: i64, max_spans_per_source: usize) -> Vec<CoverageSpan> {
        let mut out = Vec::new();
        for (source, log) in SourceId::ALL.into_iter().zip(self.sources.iter()) {
            let mut spans = Vec::new();
            for piece in log.pieces(from_utc_ms, to_utc_ms, self.now) {
                push_span(
                    &mut spans,
                    CoverageSpan { source, from_utc_ms: piece.from, to_utc_ms: piece.to, state: piece.state },
                );
            }
            out.extend(coarsen(spans, max_spans_per_source));
        }
        out
    }

    /// The same intervals for one source with their reasons, neither joined
    /// across different reasons nor made coarser. At most
    /// `2 * MAX_SPANS_PER_SOURCE + 3` entries.
    pub fn detail(&self, source: SourceId, from_utc_ms: i64, to_utc_ms: i64) -> Vec<CoverageDetail> {
        let Some(log) = self.sources.get(source.index()) else { return Vec::new() };
        log.pieces(from_utc_ms, to_utc_ms, self.now)
            .into_iter()
            .map(|piece| CoverageDetail {
                source,
                from_utc_ms: piece.from,
                to_utc_ms: piece.to,
                state: piece.state,
                reason: piece.reason.to_string(),
            })
            .collect()
    }

    /// The horizon of `source`: the log knows nothing about earlier time and
    /// reports it as `Unavailable`. It is `min(T0, T1)` of the first start
    /// and moves forward only when spans are removed at the limit.
    pub fn known_since_utc_ms(&self, source: SourceId) -> i64 {
        self.sources.get(source.index()).map_or(self.now, |log| log.known_since)
    }

    /// How many closed spans of `source` were removed at
    /// [`MAX_SPANS_PER_SOURCE`]. Not zero means the horizon has moved.
    pub fn evicted_spans(&self, source: SourceId) -> u64 {
        self.sources.get(source.index()).map_or(0, |log| log.evicted)
    }

    /// Number of closed spans currently kept for `source` (the open interval
    /// is not counted). Never more than [`MAX_SPANS_PER_SOURCE`].
    pub fn span_count(&self, source: SourceId) -> usize {
        self.sources.get(source.index()).map_or(0, |log| log.closed.len())
    }
}

/// What [`CoverageReplay::finish`] rebuilt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RebuildSummary {
    /// `ServiceStart` records of earlier runs that were replayed.
    pub runs: u64,
    /// `SourceStateChanged` and `CoverageGap` records that were replayed.
    pub records: u64,
    /// The earliest horizon of the rebuilt log over all sources: before it
    /// nothing is known (rule G).
    pub known_since_utc_ms: i64,
}

/// Rebuilds a [`CoverageLog`] from the journal at a service start: rule G
/// of the [module documentation](self). Feed it every retained record,
/// oldest first, with [`on_record`](Self::on_record), then call
/// [`finish`](Self::finish) for the current start.
///
/// Memory: one [`CoverageLog`] (bounded by [`MAX_SPANS_PER_SOURCE`]) and
/// three numbers, whatever the size of the journal.
#[derive(Clone, Debug, Default)]
pub struct CoverageReplay {
    /// Created by the first `ServiceStart`.
    log: Option<CoverageLog>,
    /// Wall clock of the last record fed.
    last_utc_ms: Option<i64>,
    runs: u64,
    records: u64,
}

impl CoverageReplay {
    /// Nothing replayed yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// One retained record, in journal order (rules G.1 to G.3).
    pub fn on_record(&mut self, record: &JournalRecord) {
        let at = record.at.utc_ms;
        match &record.body {
            RecordBody::ServiceStart { previous_run_closed_cleanly, .. } => {
                let clean = *previous_run_closed_cleanly;
                match self.log.as_mut() {
                    Some(log) => log.on_service_start_after(self.last_utc_ms, at, clean),
                    None => self.log = Some(CoverageLog::after_run(self.last_utc_ms, at, clean)),
                }
                self.runs = self.runs.saturating_add(1);
            }
            RecordBody::Observation { observation, .. } => {
                if let Some(log) = self.log.as_mut()
                    && log.on_observation(&observation.kind, at)
                {
                    self.records = self.records.saturating_add(1);
                }
            }
            RecordBody::Policy { .. }
            | RecordBody::ServiceStop { .. }
            | RecordBody::Checkpoint { .. }
            | RecordBody::SystemSettingChanged { .. }
            | RecordBody::JournalPruned { .. }
            | RecordBody::NetBlockChanged { .. } => {
                if let Some(log) = self.log.as_mut() {
                    log.advance(at);
                }
            }
        }
        self.last_utc_ms = Some(at);
    }

    /// The current start (rule G.4): `T0` is the time of the last stored
    /// record (`None` for an empty journal), `previous_run_closed_cleanly`
    /// how the journal as opened says the previous run ended, `T1` the wall
    /// clock of this start, the same instant the `HealthMonitor` is created
    /// with. Returns the log, with history older than [`REBUILD_WINDOW_MS`]
    /// before `T1` forgotten, and what was rebuilt.
    pub fn finish(
        self,
        not_running_from_utc_ms: Option<i64>,
        previous_run_closed_cleanly: bool,
        started_utc_ms: i64,
    ) -> (CoverageLog, RebuildSummary) {
        let mut log = match self.log {
            Some(mut log) => {
                log.on_service_start_after(not_running_from_utc_ms, started_utc_ms, previous_run_closed_cleanly);
                log
            }
            None => CoverageLog::after_run(not_running_from_utc_ms, started_utc_ms, previous_run_closed_cleanly),
        };
        log.forget_before(started_utc_ms.saturating_sub(REBUILD_WINDOW_MS));
        let known_since_utc_ms =
            SourceId::ALL.iter().map(|source| log.known_since_utc_ms(*source)).min().unwrap_or(started_utc_ms);
        let summary = RebuildSummary { runs: self.runs, records: self.records, known_since_utc_ms };
        (log, summary)
    }
}

#[cfg(test)]
mod tests;
