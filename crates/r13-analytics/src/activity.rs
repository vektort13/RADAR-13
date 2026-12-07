//! Activity index: per-minute counts behind the activity chart.
//!
//! An [`ActivityIndex`] answers the protocol's `GetActivity` request: how many
//! journal records of each capability, and how many records of level
//! `attention` and `suspicious`, were written in each interval of a time
//! range. It keeps one counter set per wall-clock minute in a ring of
//! [`RING_MINUTES`] minutes and adds minutes up into wider buckets on demand.
//!
//! The index performs no I/O and reads no clock. It is fed journal records,
//! the same ones live and when it is rebuilt after a restart, so a rebuilt
//! index equals the live one (see [Rebuilding](#rebuilding)).
//!
//! # What is counted
//!
//! One call of [`ActivityIndex::add`] is one journal record:
//!
//! * `capability`: the capability the record's observation is a use of, the
//!   model's `ObservationKind::capability`. `None` for records that concern
//!   no capability (process start, sensor health, a hook type that cannot see
//!   keystrokes, a clipboard write that Windows synthesised for a reader).
//!   The counter of that capability in the record's minute grows by one.
//! * `level`: the level of the risk summary stored with the record. `attention`
//!   and `suspicious` each have a counter per minute; `info` and `None` count
//!   nothing.
//! * The time is the **record time** (`JournalRecord::at.utc_ms`), the
//!   service's wall clock when it wrote the record, not the time of the
//!   observation inside it. Record times are what the journal orders by and
//!   what a replay sees again.
//!
//! A record with neither capability nor level counts nothing, but it still
//! tells the index how far the journal has come (step 1 below).
//!
//! The capability counts are the model's view: a network record about a
//! connection that a restriction cut (`existing_connection`) is counted under
//! `net`, as an event filter on `net` would list it. The dossier's counters
//! leave such records out because they are not attempts
//! ([`crate::dossier`]); the two views answer different questions. In the
//! same way a network record counts under `net` whatever fields the platform
//! left unreported: an unreported direction (which the dossier does not take
//! as outbound) or a missing remote address (which the scan detector cannot
//! use, [`crate::scan`]) does not remove the record from the chart. The
//! inbound-traffic records of model v4, `port_scan` and `inbound_summary`,
//! are network observations about no program; they count under `net` too
//! (and a `port_scan` of level `suspicious` in that counter). An
//! `inbound_summary` is one record per minute however many drops it counts:
//! the chart counts records, not packets.
//!
//! # Algorithm of [`ActivityIndex::add`]
//!
//! Minute `m` of a time `t` is `floor(t / 60000)`. The index keeps:
//! `head`, the newest minute fed; `floor`, the oldest minute it may speak
//! about; and one slot per ring position `m mod RING_MINUTES`, tagged with the
//! minute whose counts it holds. The *retained window* is every minute from
//! `max(head - RING_MINUTES + 1, floor)` on; minutes after `head` hold no
//! records yet and read as zero.
//!
//! 1. **Place the record in time.**
//!    * First record ever: `head = floor = m` ([`Added::Advanced`]).
//!    * `m > head`: `head = m` ([`Added::Advanced`]). Minutes that fall out
//!      of the window are dropped lazily, when their slot is reused.
//!    * `m` inside the retained window: nothing moves ([`Added::Within`]).
//!      This is the case of records written slightly out of order and of a
//!      wall clock that stepped back by less than the window.
//!    * `m` before the retained window: the journal's clock went back further
//!      than the index can follow (a record older than everything retained
//!      cannot otherwise appear, because the service stamps records when it
//!      writes them). The index is **re-anchored**: every slot is cleared and
//!      `head = floor = m` ([`Added::Reanchored`], counted in
//!      [`ActivityStats::reanchors`]). Counts stamped by the earlier clock are
//!      gone; queries before `m` are refused from now on.
//! 2. **Count.** The slot of `m` is reset if it is tagged with another minute
//!    (that minute has left the window), tagged `m`, and its counters are
//!    incremented. A counter that is already at `u32::MAX` stays there and
//!    the lost increment is counted in [`ActivityStats::saturated`].
//!
//! # Algorithm of [`ActivityIndex::query`]
//!
//! The request is the protocol's: bucket `i` covers
//! `[from + i * bucket_ms, from + (i + 1) * bucket_ms)`, and there are
//! `n = ceil((to - from) / bucket_ms)` buckets. `to` only decides `n`; the
//! last bucket has the full width even when it reaches past `to`.
//!
//! 1. **Check the request**, in this order, and refuse it with an
//!    [`ActivityQueryError`]:
//!    1. `bucket_ms < MIN_ACTIVITY_BUCKET_MS` (60 000): [`ActivityQueryError::BucketTooSmall`];
//!    2. `bucket_ms` is not a whole number of minutes:
//!       [`ActivityQueryError::BucketNotWholeMinutes`]. The index has one
//!       counter set per minute and cannot split a minute;
//!    3. `from` is not the start of a minute: [`ActivityQueryError::StartNotOnMinute`]
//!       ([`align_down_to_minute`] fixes that);
//!    4. `to < from`: [`ActivityQueryError::ReversedRange`];
//!    5. `n > MAX_ACTIVITY_BUCKETS` (1440): [`ActivityQueryError::TooManyBuckets`].
//! 2. `n == 0` (`to == from`): the answer is empty.
//! 3. Nothing was ever fed: [`ActivityQueryError::Empty`]. The index cannot
//!    tell "no records" from "not fed yet".
//! 4. `from` lies before the retained window:
//!    [`ActivityQueryError::BeforeRetention`], with the first time the index
//!    can answer for. A zero there would claim "no records" where the index
//!    simply no longer knows. [`ActivityIndex::first_answerable_start`] moves
//!    `from` forward by whole buckets to the first start that is answerable,
//!    which keeps the client's bucket grid; the protocol's reply carries its
//!    own `from_utc_ms`, so the service can answer the shortened range.
//! 5. Every slot whose minute `m` is inside the retained window and at or
//!    after `from` is added to bucket `(m - from_minute) / (bucket_ms / 60000)`
//!    when that bucket exists. Additions saturate at `u32::MAX`. The cost is
//!    one pass over the [`RING_MINUTES`] slots plus `n`, whatever the width
//!    of the buckets.
//! 6. Each bucket lists the capabilities with a non-zero count in
//!    `Capability::ALL` order (the model omits zero counts), and its
//!    `attention` and `suspicious` counters.
//!
//! # Constants
//!
//! | constant | value | why |
//! |---|---|---|
//! | [`MINUTE_MS`] | 60 000 ms | resolution of the index: one counter set per wall-clock minute |
//! | [`RING_MINUTES`] | 1500 minutes (25 hours) | a 24-hour chart (`MAX_ACTIVITY_BUCKETS` one-minute buckets) plus one hour, so that a 24-hour chart whose start is rounded down to a whole hour still lies inside the ring |
//! | `MAX_ACTIVITY_BUCKETS` (model) | 1440 | largest answer |
//! | `MIN_ACTIVITY_BUCKET_MS` (model) | 60 000 ms | smallest bucket the protocol accepts: one minute, the resolution of this index |
//!
//! Memory is fixed: [`RING_MINUTES`] slots with aggregate counters and six
//! application groups, under 640 KiB per index. Nothing grows with input.
//!
//! # Rebuilding
//!
//! [`ActivityIndex::apply_record`] takes a journal record: an observation
//! record is added with its record time, the model's capability of its
//! observation and the level of its stored risk summary; every other record
//! (service start and stop, policy change, checkpoint, change of a
//! system-wide setting) is added with neither, so it moves time forward like
//! any record. [`ActivityIndex::replay`] does
//! that for a sequence of records.
//!
//! The live service calls [`ActivityIndex::apply_record`] for every record it
//! appends, and rebuilds after a restart by replaying the journal in order;
//! both make the same calls, so the rebuilt index is equal to the live one
//! (a test compares them). The `floor` is the first record replayed: when the
//! oldest journal segments were pruned, the index refuses to speak about the
//! time before the oldest record that is left, instead of reporting zeros.
//!
//! # What the counts do NOT say
//!
//! * A zero is "no record was written", not "nothing happened". A sensor that
//!   was not working writes no records: whether a minute was observed at all
//!   comes from the coverage spans of the reply (sensor health), which this
//!   index does not know. A reply without them would make blindness look
//!   like calm.
//! * A record is counted at the minute it was **written**. ETW delivers
//!   events about one to two seconds late, filtering-platform events 0.1 to
//!   1 s late, and key-state polling is reported only at the next keyboard
//!   event, possibly much later; a record can therefore fall into the minute
//!   after the one in which the program acted.
//! * A count is a number of records, not of API calls or of user actions: the
//!   sensors fold many calls into one record (one paste is one read record).
//! * A capability count says that a program used the capability, never that
//!   it misused it. The `attention` and `suspicious` counters repeat the risk
//!   scoring stored with each record, with all of its limits
//!   ([`crate::risk`]).
//!
//! # Limits
//!
//! * The wall clock is trusted. A step back by less than the window puts new
//!   records into minutes that already hold records of the earlier clock, and
//!   the two cannot be told apart. A step forward moves `head`: minutes more
//!   than 25 hours before the new time leave the window, and when the clock
//!   is corrected the index re-anchors and keeps nothing from before the
//!   correction. Only someone who can change the system clock can cause
//!   either; the journal records both (`journal.wall_clock_backwards`).
//! * Answers have minute resolution. A bucket narrower than a minute, or one
//!   that does not start on a minute, is refused rather than estimated.
//! * Nothing older than [`RING_MINUTES`] before the newest record can be
//!   answered; older activity has to be read from the journal.

use r13_model::{
    ActivityBucket, BucketCount, Capability, JournalRecord, MAX_ACTIVITY_BUCKETS, MIN_ACTIVITY_BUCKET_MS, RecordBody,
    RiskLevel,
};
use serde::{Deserialize, Serialize};

use crate::capset::{CAPABILITY_COUNT, capability_index};

/// Resolution of the index: one counter set per minute of wall-clock time.
pub const MINUTE_MS: i64 = 60_000;

/// Number of minutes the index retains before its newest record: 25 hours.
pub const RING_MINUTES: usize = 1500;

/// [`RING_MINUTES`] as a minute difference.
const RING_SPAN: i64 = RING_MINUTES as i64;

/// The minute a time falls in: `floor(utc_ms / 60000)`.
const fn minute_of(utc_ms: i64) -> i64 {
    utc_ms.div_euclid(MINUTE_MS)
}

/// Start of a minute in Unix milliseconds, saturating at the ends of `i64`.
const fn minute_start(minute: i64) -> i64 {
    minute.saturating_mul(MINUTE_MS)
}

/// The start of the minute `utc_ms` falls in (saturating at the ends of
/// `i64`, where no whole minute exists). Use it to turn a client's `from`
/// into one that [`ActivityIndex::query`] accepts.
pub const fn align_down_to_minute(utc_ms: i64) -> i64 {
    minute_start(minute_of(utc_ms))
}

/// Counters of one minute or of one bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    capabilities: [u32; CAPABILITY_COUNT],
    attention: u32,
    suspicious: u32,
}

impl Tally {
    /// Adds `other`, saturating. Returns the number of increments lost to saturation.
    fn absorb(&mut self, other: &Tally) -> u64 {
        let mut lost = 0;
        for (mine, theirs) in self.capabilities.iter_mut().zip(other.capabilities) {
            lost += saturating_add(mine, theirs);
        }
        lost += saturating_add(&mut self.attention, other.attention);
        lost += saturating_add(&mut self.suspicious, other.suspicious);
        lost
    }

    fn to_bucket(self) -> ActivityBucket {
        ActivityBucket {
            counts: Capability::ALL
                .into_iter()
                .zip(self.capabilities)
                .filter(|(_, count)| *count > 0)
                .map(|(capability, count)| BucketCount { capability, count })
                .collect(),
            attention: self.attention,
            suspicious: self.suspicious,
        }
    }
}

/// `*counter += amount`, saturating at `u32::MAX`; returns what did not fit.
fn saturating_add(counter: &mut u32, amount: u32) -> u64 {
    let sum = u64::from(*counter) + u64::from(amount);
    let kept = u32::try_from(sum).unwrap_or(u32::MAX);
    *counter = kept;
    sum - u64::from(kept)
}

/// One ring position: the counters of the minute it is tagged with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Slot {
    /// The minute whose counts the slot holds; `None` while unused.
    minute: Option<i64>,
    tally: Tally,
    groups: [Tally; 6],
}

/// Where a record landed. See step 1 of the [`ActivityIndex::add`] algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Added {
    /// The first record, or a record newer than every earlier one: the index
    /// moved forward to its minute.
    Advanced,
    /// The record fell inside the retained window; nothing moved.
    Within,
    /// The record was older than everything the index could still speak
    /// about: the wall clock stepped back. The index was cleared and restarted
    /// at the record's minute.
    Reanchored,
}

/// Why [`ActivityIndex::query`] refused a request. Steps 1, 3 and 4 of the
/// query algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActivityQueryError {
    /// `bucket_ms` is below the protocol's `MIN_ACTIVITY_BUCKET_MS`.
    BucketTooSmall {
        /// The requested width.
        bucket_ms: u32,
    },
    /// `bucket_ms` is not a whole number of minutes, the resolution of the index.
    BucketNotWholeMinutes {
        /// The requested width.
        bucket_ms: u32,
    },
    /// `from_utc_ms` is not the start of a minute.
    StartNotOnMinute {
        /// The requested start.
        from_utc_ms: i64,
    },
    /// `to_utc_ms` is earlier than `from_utc_ms`.
    ReversedRange,
    /// The range needs more than the protocol's `MAX_ACTIVITY_BUCKETS` buckets.
    TooManyBuckets {
        /// Buckets the range would need (saturating).
        needed: u64,
    },
    /// No record has been fed: the index cannot tell "no records" from "not fed yet".
    Empty,
    /// The range starts before the oldest minute the index retains.
    BeforeRetention {
        /// Start of the oldest minute the index can answer for.
        retained_from_utc_ms: i64,
    },
}

impl std::fmt::Display for ActivityQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActivityQueryError::BucketTooSmall { bucket_ms } => {
                write!(f, "a bucket of {bucket_ms} ms is below the minimum of {MIN_ACTIVITY_BUCKET_MS} ms")
            }
            ActivityQueryError::BucketNotWholeMinutes { bucket_ms } => {
                write!(f, "a bucket of {bucket_ms} ms is not a whole number of minutes")
            }
            ActivityQueryError::StartNotOnMinute { from_utc_ms } => {
                write!(f, "the start {from_utc_ms} is not the start of a minute")
            }
            ActivityQueryError::ReversedRange => f.write_str("the end of the range is before its start"),
            ActivityQueryError::TooManyBuckets { needed } => {
                write!(f, "the range needs {needed} buckets, more than {MAX_ACTIVITY_BUCKETS}")
            }
            ActivityQueryError::Empty => f.write_str("no journal record has been fed to the activity index"),
            ActivityQueryError::BeforeRetention { retained_from_utc_ms } => {
                write!(f, "the range starts before {retained_from_utc_ms}, the oldest time the index retains")
            }
        }
    }
}

impl std::error::Error for ActivityQueryError {}

/// What an [`ActivityIndex`] has been through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityStats {
    /// Records fed ([`ActivityIndex::add`] calls), saturating.
    pub records: u64,
    /// Times the index was cleared because the wall clock stepped back
    /// further than the retained window.
    pub reanchors: u64,
    /// Counter increments lost because a per-minute counter was at `u32::MAX`.
    pub saturated: u64,
}

/// Per-minute activity counts of the last [`RING_MINUTES`] minutes. See the
/// [module documentation](self).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityIndex {
    slots: Vec<Slot>,
    /// Newest minute fed; `None` before the first record.
    head: Option<i64>,
    /// Oldest minute the index may speak about: the first minute fed, or the
    /// minute of the latest re-anchor. Meaningful only when `head` is set.
    floor: i64,
    stats: ActivityStats,
}

impl Default for ActivityIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityIndex {
    /// An empty index. Allocates its fixed ring of [`RING_MINUTES`] slots.
    pub fn new() -> Self {
        Self { slots: vec![Slot::default(); RING_MINUTES], head: None, floor: 0, stats: ActivityStats::default() }
    }

    /// Counts one journal record written at `at_utc_ms`. See the
    /// [module documentation](self) for the algorithm. Never panics.
    pub fn add(&mut self, at_utc_ms: i64, capability: Option<Capability>, level: Option<RiskLevel>) -> Added {
        self.add_grouped(at_utc_ms, capability, level, r13_model::AppCategory::Other)
    }

    fn add_grouped(
        &mut self,
        at_utc_ms: i64,
        capability: Option<Capability>,
        level: Option<RiskLevel>,
        category: r13_model::AppCategory,
    ) -> Added {
        self.stats.records = self.stats.records.saturating_add(1);
        let minute = minute_of(at_utc_ms);
        let added = match self.head {
            None => {
                self.head = Some(minute);
                self.floor = minute;
                Added::Advanced
            }
            Some(head) if minute > head => {
                self.head = Some(minute);
                Added::Advanced
            }
            Some(head) if minute >= self.window_start(head) => Added::Within,
            Some(_) => {
                self.slots.fill(Slot::default());
                self.head = Some(minute);
                self.floor = minute;
                self.stats.reanchors = self.stats.reanchors.saturating_add(1);
                Added::Reanchored
            }
        };

        let mut one = Tally::default();
        if let Some(capability) = capability
            && let Some(counter) = one.capabilities.get_mut(capability_index(capability))
        {
            *counter = 1;
        }
        match level {
            Some(RiskLevel::Attention) => one.attention = 1,
            Some(RiskLevel::Suspicious) => one.suspicious = 1,
            Some(RiskLevel::Info) | None => {}
        }
        let position = usize::try_from(minute.rem_euclid(RING_SPAN)).unwrap_or(0);
        if let Some(slot) = self.slots.get_mut(position) {
            if slot.minute != Some(minute) {
                *slot = Slot { minute: Some(minute), ..Slot::default() };
            }
            let lost = slot.tally.absorb(&one);
            self.stats.saturated = self.stats.saturated.saturating_add(lost);
            if let Some(index) = r13_model::AppCategory::ALL.iter().position(|group| *group == category) {
                slot.groups[index].absorb(&one);
            }
        }
        added
    }

    /// Counts one journal record: an observation record with the model's
    /// capability of its observation and the level of its stored risk
    /// summary, every other record with neither. The time is the record's
    /// own `at.utc_ms`. See [Rebuilding](self#rebuilding).
    pub fn apply_record(&mut self, record: &JournalRecord) -> Added {
        let at = record.at.utc_ms;
        match &record.body {
            RecordBody::Observation { observation, risk, app, .. } => self.add_grouped(
                at,
                observation.kind.capability(),
                risk.as_ref().map(|risk| risk.level),
                app.as_ref().map_or(r13_model::AppCategory::Other, |app| app.group()),
            ),
            RecordBody::Policy { .. }
            | RecordBody::ServiceStart { .. }
            | RecordBody::ServiceStop { .. }
            | RecordBody::Checkpoint { .. }
            | RecordBody::SystemSettingChanged { .. }
            | RecordBody::JournalPruned { .. }
            | RecordBody::NetBlockChanged { .. } => self.add(at, None, None),
        }
    }

    /// Applies journal records in the order given (oldest first) and returns
    /// the statistics afterwards.
    pub fn replay<'a>(&mut self, records: impl IntoIterator<Item = &'a JournalRecord>) -> ActivityStats {
        for record in records {
            self.apply_record(record);
        }
        self.stats
    }

    /// The buckets of `[from_utc_ms, to_utc_ms)` cut into `bucket_ms`, as the
    /// protocol's `Activity` reply carries them. See the
    /// [module documentation](self) for the algorithm.
    ///
    /// # Errors
    ///
    /// Every case of [`ActivityQueryError`], as listed in steps 1, 3 and 4 of
    /// the query algorithm.
    pub fn query(
        &self,
        from_utc_ms: i64,
        to_utc_ms: i64,
        bucket_ms: u32,
    ) -> Result<Vec<ActivityBucket>, ActivityQueryError> {
        self.query_category(from_utc_ms, to_utc_ms, bucket_ms, None)
    }

    /// Same grid and coverage semantics as `query`, restricted before aggregation.
    pub fn query_category(
        &self,
        from_utc_ms: i64,
        to_utc_ms: i64,
        bucket_ms: u32,
        category: Option<r13_model::AppCategory>,
    ) -> Result<Vec<ActivityBucket>, ActivityQueryError> {
        if bucket_ms < MIN_ACTIVITY_BUCKET_MS {
            return Err(ActivityQueryError::BucketTooSmall { bucket_ms });
        }
        if i64::from(bucket_ms) % MINUTE_MS != 0 {
            return Err(ActivityQueryError::BucketNotWholeMinutes { bucket_ms });
        }
        if from_utc_ms.rem_euclid(MINUTE_MS) != 0 {
            return Err(ActivityQueryError::StartNotOnMinute { from_utc_ms });
        }
        if to_utc_ms < from_utc_ms {
            return Err(ActivityQueryError::ReversedRange);
        }
        let width = i128::from(bucket_ms);
        let needed = (i128::from(to_utc_ms) - i128::from(from_utc_ms) + width - 1) / width;
        if needed > i128::from(MAX_ACTIVITY_BUCKETS) {
            return Err(ActivityQueryError::TooManyBuckets { needed: u64::try_from(needed).unwrap_or(u64::MAX) });
        }
        let count = usize::try_from(needed).unwrap_or(0);
        if count == 0 {
            return Ok(Vec::new());
        }
        let Some(head) = self.head else {
            return Err(ActivityQueryError::Empty);
        };
        let start = self.window_start(head);
        let from_minute = minute_of(from_utc_ms);
        if from_minute < start {
            return Err(ActivityQueryError::BeforeRetention { retained_from_utc_ms: minute_start(start) });
        }

        let minutes_per_bucket = i64::from(bucket_ms) / MINUTE_MS;
        let mut tallies = vec![Tally::default(); count];
        for slot in &self.slots {
            let Some(minute) = slot.minute else { continue };
            if minute < start || minute < from_minute {
                continue;
            }
            let Ok(index) = usize::try_from((minute - from_minute) / minutes_per_bucket) else { continue };
            if let Some(tally) = tallies.get_mut(index) {
                // Saturation while adding minutes up is reported as `u32::MAX`, not counted again.
                let source = category
                    .and_then(|group| r13_model::AppCategory::ALL.iter().position(|item| *item == group))
                    .map_or(&slot.tally, |index| &slot.groups[index]);
                tally.absorb(source);
            }
        }
        Ok(tallies.into_iter().map(Tally::to_bucket).collect())
    }

    /// The earliest start on the grid `from_utc_ms + k * bucket_ms` (`k >= 0`)
    /// that is not before the retained window: `from_utc_ms` itself when it
    /// is already answerable. `None` when nothing has been fed. Use it after
    /// [`ActivityQueryError::BeforeRetention`] to answer the part of the
    /// range that the index still holds; the result saturates at the end of
    /// `i64` and is not checked otherwise (a `bucket_ms` of 0 gives the
    /// retained start itself).
    pub fn first_answerable_start(&self, from_utc_ms: i64, bucket_ms: u32) -> Option<i64> {
        let retained = self.retained_from_utc_ms()?;
        if from_utc_ms >= retained {
            return Some(from_utc_ms);
        }
        if bucket_ms == 0 {
            return Some(retained);
        }
        let width = i128::from(bucket_ms);
        let missing = i128::from(retained) - i128::from(from_utc_ms);
        let steps = (missing + width - 1) / width;
        let start = i128::from(from_utc_ms) + steps * width;
        Some(i64::try_from(start).unwrap_or(i64::MAX))
    }

    /// Start of the oldest minute the index can answer for; `None` before the first record.
    pub fn retained_from_utc_ms(&self) -> Option<i64> {
        self.head.map(|head| minute_start(self.window_start(head)))
    }

    /// Start of the newest minute fed; `None` before the first record.
    pub fn newest_minute_utc_ms(&self) -> Option<i64> {
        self.head.map(minute_start)
    }

    /// What the index has been through.
    pub fn stats(&self) -> ActivityStats {
        self.stats
    }

    /// First minute of the retained window for a given head.
    fn window_start(&self, head: i64) -> i64 {
        head.saturating_sub(RING_SPAN - 1).max(self.floor)
    }
}

#[cfg(test)]
mod tests;
