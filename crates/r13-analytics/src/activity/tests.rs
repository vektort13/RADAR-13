use r13_model::{
    Actor, AppIdentity, BootId, ClipboardWriteClass, Evidence, GENESIS_HASH, JOURNAL_SCHEMA, NetDirection, NetScope,
    Observation, ObservationKind, PathClass, PolicyChange, PortSweepFinding, ProcessKey, RiskSummary, RuleId,
    SETTING_WFP_NET_EVENT_KEYWORDS, SessionState, SourceId, Timestamp, hook,
};

use super::*;

const T0: i64 = 1_796_515_200_000;
const MINUTE: i64 = MINUTE_MS;
const HOUR: i64 = 60 * MINUTE;
const RING: i64 = RING_MINUTES as i64;
/// One-minute buckets.
const ONE: u32 = 60_000;

fn bucket(counts: &[(Capability, u32)], attention: u32, suspicious: u32) -> ActivityBucket {
    ActivityBucket {
        counts: counts
            .iter()
            .map(|(capability, count)| BucketCount { capability: *capability, count: *count })
            .collect(),
        attention,
        suspicious,
    }
}

fn empty() -> ActivityBucket {
    ActivityBucket::default()
}

/// An index fed one record without anything to count at `at`.
fn index_at(at: i64) -> ActivityIndex {
    let mut index = ActivityIndex::new();
    index.add(at, None, None);
    index
}

// ---- counting -----------------------------------------------------------------------------------

#[test]
fn records_are_counted_per_capability_and_level_in_their_minute() {
    let mut index = ActivityIndex::new();
    assert_eq!(index.add(T0, Some(Capability::ClipRead), Some(RiskLevel::Info)), Added::Advanced);
    assert_eq!(index.add(T0 + 10, Some(Capability::ClipRead), Some(RiskLevel::Attention)), Added::Within);
    assert_eq!(index.add(T0 + 59_999, Some(Capability::KbdHook), Some(RiskLevel::Suspicious)), Added::Within);
    // Level without capability (a hook type that sees no keystrokes, scored for its identity).
    index.add(T0 + 30_000, None, Some(RiskLevel::Suspicious));
    // Capability without level (an unscored remote session).
    index.add(T0 + 30_000, Some(Capability::Remote), None);
    // Neither: counts nothing.
    index.add(T0 + 30_000, None, None);
    // The next minute.
    assert_eq!(index.add(T0 + MINUTE, Some(Capability::Net), None), Added::Advanced);

    let buckets = index.query(T0, T0 + 2 * MINUTE, ONE).unwrap();
    assert_eq!(
        buckets,
        [
            bucket(&[(Capability::ClipRead, 2), (Capability::KbdHook, 1), (Capability::Remote, 1)], 1, 2),
            bucket(&[(Capability::Net, 1)], 0, 0),
        ]
    );
    assert_eq!(index.stats(), ActivityStats { records: 7, reanchors: 0, saturated: 0 });
}

#[test]
fn capabilities_are_listed_in_model_order_and_zero_counts_are_omitted() {
    let mut index = ActivityIndex::new();
    for capability in Capability::ALL.into_iter().rev() {
        index.add(T0, Some(capability), None);
    }
    let buckets = index.query(T0, T0 + MINUTE, ONE).unwrap();
    let listed: Vec<Capability> = buckets[0].counts.iter().map(|count| count.capability).collect();
    assert_eq!(listed, Capability::ALL);
    assert!(buckets[0].counts.iter().all(|count| count.count == 1));

    let quiet = index_at(T0);
    assert_eq!(quiet.query(T0, T0 + MINUTE, ONE).unwrap(), [empty()]);
    assert!(
        serde_json::to_value(&quiet.query(T0, T0 + MINUTE, ONE).unwrap()[0]).unwrap()["counts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn minute_boundaries_follow_floor_division_also_before_1970() {
    let mut index = ActivityIndex::new();
    index.add(-1, Some(Capability::Net), None);
    index.add(0, Some(Capability::ClipRead), None);
    index.add(MINUTE - 1, Some(Capability::ClipRead), None);
    index.add(MINUTE, Some(Capability::KbdPoll), None);
    assert_eq!(align_down_to_minute(-1), -MINUTE);
    assert_eq!(align_down_to_minute(MINUTE - 1), 0);
    assert_eq!(align_down_to_minute(MINUTE), MINUTE);
    assert_eq!(
        index.query(-MINUTE, 2 * MINUTE, ONE).unwrap(),
        [
            bucket(&[(Capability::Net, 1)], 0, 0),
            bucket(&[(Capability::ClipRead, 2)], 0, 0),
            bucket(&[(Capability::KbdPoll, 1)], 0, 0),
        ]
    );
}

// ---- aggregation --------------------------------------------------------------------------------

#[test]
fn minutes_are_added_up_into_wider_buckets() {
    let mut index = ActivityIndex::new();
    // One read per minute for 30 minutes, an attention record every tenth minute.
    for minute in 0..30 {
        let level = (minute % 10 == 9).then_some(RiskLevel::Attention);
        index.add(T0 + minute * MINUTE + 5, Some(Capability::ClipRead), level);
    }
    let five = index.query(T0, T0 + 30 * MINUTE, 5 * ONE).unwrap();
    assert_eq!(five.len(), 6);
    for (i, b) in five.iter().enumerate() {
        let attention = u32::from(i % 2 == 1);
        assert_eq!(*b, bucket(&[(Capability::ClipRead, 5)], attention, 0), "bucket {i}");
    }
    // The sum over any grid is the same.
    for width in [1u32, 2, 3, 6, 10, 15, 30] {
        let buckets = index.query(T0, T0 + 30 * MINUTE, width * ONE).unwrap();
        let reads: u32 = buckets.iter().flat_map(|b| b.counts.iter()).map(|c| c.count).sum();
        let attention: u32 = buckets.iter().map(|b| b.attention).sum();
        assert_eq!((reads, attention), (30, 3), "{width}-minute buckets");
        assert_eq!(buckets.len(), (30 / width) as usize);
    }
    // A grid that starts later skips what came before it.
    let later = index.query(T0 + 10 * MINUTE, T0 + 20 * MINUTE, 10 * ONE).unwrap();
    assert_eq!(later, [bucket(&[(Capability::ClipRead, 10)], 1, 0)]);
}

#[test]
fn the_last_bucket_has_the_full_width_and_to_only_sets_the_number_of_buckets() {
    let mut index = ActivityIndex::new();
    for minute in 0..10 {
        index.add(T0 + minute * MINUTE, Some(Capability::Net), None);
    }
    // [T0, T0 + 6 min) in 5-minute buckets: two buckets, the second covering minutes 5 to 9.
    let buckets = index.query(T0, T0 + 6 * MINUTE, 5 * ONE).unwrap();
    assert_eq!(buckets, [bucket(&[(Capability::Net, 5)], 0, 0), bucket(&[(Capability::Net, 5)], 0, 0)]);
    // One millisecond is one bucket; an exact multiple adds none.
    assert_eq!(index.query(T0, T0 + 1, 5 * ONE).unwrap().len(), 1);
    assert_eq!(index.query(T0, T0 + 10 * MINUTE, 5 * ONE).unwrap().len(), 2);
    assert_eq!(index.query(T0, T0 + 10 * MINUTE + 1, 5 * ONE).unwrap().len(), 3);
    // An empty range is an empty answer, even for an index that was never fed.
    assert_eq!(index.query(T0, T0, ONE), Ok(Vec::new()));
    assert_eq!(ActivityIndex::new().query(T0, T0, ONE), Ok(Vec::new()));
}

#[test]
fn minutes_after_the_newest_record_are_zero() {
    let mut index = ActivityIndex::new();
    index.add(T0, Some(Capability::ClipWrite), None);
    let buckets = index.query(T0, T0 + 3 * HOUR, 60 * ONE).unwrap();
    assert_eq!(buckets, [bucket(&[(Capability::ClipWrite, 1)], 0, 0), empty(), empty()]);
    assert_eq!(index.newest_minute_utc_ms(), Some(T0));
}

#[test]
fn bucket_counts_saturate() {
    let mut index = ActivityIndex::new();
    index.add(T0, Some(Capability::ClipRead), Some(RiskLevel::Suspicious));
    index.add(T0 + MINUTE, Some(Capability::ClipRead), Some(RiskLevel::Suspicious));
    for slot in &mut index.slots {
        if slot.minute.is_some() {
            slot.tally.capabilities[capability_index(Capability::ClipRead)] = u32::MAX - 1;
            slot.tally.suspicious = u32::MAX - 1;
        }
    }
    // Per minute: one more fits, the next is lost and counted.
    index.add(T0, Some(Capability::ClipRead), Some(RiskLevel::Suspicious));
    assert_eq!(index.stats().saturated, 0);
    index.add(T0, Some(Capability::ClipRead), Some(RiskLevel::Suspicious));
    assert_eq!(index.stats().saturated, 2);
    let minutes = index.query(T0, T0 + 2 * MINUTE, ONE).unwrap();
    assert_eq!(minutes[0], bucket(&[(Capability::ClipRead, u32::MAX)], 0, u32::MAX));
    // Adding minutes up saturates too.
    let wide = index.query(T0, T0 + 2 * MINUTE, 2 * ONE).unwrap();
    assert_eq!(wide, [bucket(&[(Capability::ClipRead, u32::MAX)], 0, u32::MAX)]);
}

// ---- request checks -----------------------------------------------------------------------------

#[test]
fn malformed_requests_are_refused_in_a_fixed_order() {
    let index = index_at(T0);
    assert_eq!(index.query(T0, T0 + MINUTE, 999), Err(ActivityQueryError::BucketTooSmall { bucket_ms: 999 }));
    assert_eq!(index.query(T0, T0 + MINUTE, 0), Err(ActivityQueryError::BucketTooSmall { bucket_ms: 0 }));
    // The protocol's smallest bucket is one minute; wider ones must be whole minutes too.
    const { assert!(MIN_ACTIVITY_BUCKET_MS == ONE) };
    for bucket_ms in [1_000, 30_000, MIN_ACTIVITY_BUCKET_MS - 1] {
        assert_eq!(
            index.query(T0, T0 + MINUTE, bucket_ms),
            Err(ActivityQueryError::BucketTooSmall { bucket_ms }),
            "{bucket_ms}"
        );
    }
    assert!(index.query(T0, T0 + MINUTE, MIN_ACTIVITY_BUCKET_MS).is_ok());
    for bucket_ms in [60_001, 90_000, 119_999, u32::MAX] {
        assert_eq!(
            index.query(T0, T0 + MINUTE, bucket_ms),
            Err(ActivityQueryError::BucketNotWholeMinutes { bucket_ms }),
            "{bucket_ms}"
        );
    }
    for from in [T0 + 1, T0 - 1, T0 + 59_999, -1, i64::MIN, i64::MAX] {
        assert_eq!(
            index.query(from, T0 + HOUR, ONE),
            Err(ActivityQueryError::StartNotOnMinute { from_utc_ms: from }),
            "{from}"
        );
    }
    assert_eq!(index.query(T0, T0 - 1, ONE), Err(ActivityQueryError::ReversedRange));
    // The bucket is checked before the start, the start before the range.
    assert_eq!(
        index.query(T0 + 1, T0 - 1, 90_000),
        Err(ActivityQueryError::BucketNotWholeMinutes { bucket_ms: 90_000 })
    );
    assert_eq!(index.query(T0 + 1, T0 - 1, ONE), Err(ActivityQueryError::StartNotOnMinute { from_utc_ms: T0 + 1 }));
}

#[test]
fn at_most_the_protocol_limit_of_buckets_is_answered() {
    let mut index = index_at(T0);
    index.add(T0 + 1439 * MINUTE, Some(Capability::Net), None);
    let limit = i64::from(MAX_ACTIVITY_BUCKETS);
    let all = index.query(T0, T0 + limit * MINUTE, ONE).unwrap();
    assert_eq!(all.len(), MAX_ACTIVITY_BUCKETS as usize);
    assert_eq!(all[1439], bucket(&[(Capability::Net, 1)], 0, 0));
    assert_eq!(
        index.query(T0, T0 + limit * MINUTE + 1, ONE),
        Err(ActivityQueryError::TooManyBuckets { needed: u64::from(MAX_ACTIVITY_BUCKETS) + 1 })
    );
    // The count is exact far beyond u32 and saturates only at the end of u64.
    let huge = index.query(0, i64::MAX, ONE);
    assert_eq!(huge, Err(ActivityQueryError::TooManyBuckets { needed: (i64::MAX as u64).div_ceil(60_000) }));
    // The bucket limit is checked before what the index holds.
    assert_eq!(
        ActivityIndex::new().query(T0, T0 + limit * MINUTE + 1, ONE),
        Err(ActivityQueryError::TooManyBuckets { needed: u64::from(MAX_ACTIVITY_BUCKETS) + 1 })
    );
}

#[test]
fn an_index_that_was_never_fed_refuses_to_answer() {
    let index = ActivityIndex::new();
    assert_eq!(index.query(T0, T0 + HOUR, ONE), Err(ActivityQueryError::Empty));
    assert_eq!(index.retained_from_utc_ms(), None);
    assert_eq!(index.newest_minute_utc_ms(), None);
    assert_eq!(index.first_answerable_start(T0, ONE), None);
    assert_eq!(index.stats(), ActivityStats::default());
    assert_eq!(ActivityIndex::default(), index);
}

#[test]
fn errors_explain_themselves_and_serialise_with_a_type_tag() {
    let errors = [
        ActivityQueryError::BucketTooSmall { bucket_ms: 5 },
        ActivityQueryError::BucketNotWholeMinutes { bucket_ms: 90_000 },
        ActivityQueryError::StartNotOnMinute { from_utc_ms: 7 },
        ActivityQueryError::ReversedRange,
        ActivityQueryError::TooManyBuckets { needed: 1441 },
        ActivityQueryError::Empty,
        ActivityQueryError::BeforeRetention { retained_from_utc_ms: T0 },
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
        let json = serde_json::to_value(error).unwrap();
        assert!(json["type"].is_string());
        assert_eq!(serde_json::from_value::<ActivityQueryError>(json).unwrap(), error);
    }
    assert_eq!(serde_json::to_value(ActivityQueryError::Empty).unwrap()["type"], "empty");
    assert_eq!(serde_json::to_value(Added::Reanchored).unwrap(), "reanchored");
}

// ---- retention ----------------------------------------------------------------------------------

#[test]
fn nothing_before_the_first_record_is_claimed() {
    let mut index = ActivityIndex::new();
    index.add(T0 + 10 * MINUTE + 5, Some(Capability::Net), None);
    assert_eq!(index.retained_from_utc_ms(), Some(T0 + 10 * MINUTE));
    assert_eq!(
        index.query(T0 + 9 * MINUTE, T0 + 11 * MINUTE, ONE),
        Err(ActivityQueryError::BeforeRetention { retained_from_utc_ms: T0 + 10 * MINUTE })
    );
    assert_eq!(index.query(T0 + 10 * MINUTE, T0 + 11 * MINUTE, ONE).unwrap(), [bucket(&[(Capability::Net, 1)], 0, 0)]);
}

#[test]
fn the_ring_retains_twenty_five_hours_before_the_newest_record() {
    assert_eq!(RING_MINUTES, 25 * 60);
    assert!(RING_MINUTES >= MAX_ACTIVITY_BUCKETS as usize + 59, "a whole-hour-aligned 24-hour chart fits");
    let mut index = ActivityIndex::new();
    index.add(T0, Some(Capability::ClipRead), None);
    index.add(T0 + (RING - 1) * MINUTE, Some(Capability::ClipWrite), None);
    // Minute 0 and minute 1499 are both retained: 1500 minutes.
    assert_eq!(index.retained_from_utc_ms(), Some(T0));
    let day = index.query(T0, T0 + RING * MINUTE, 25 * ONE).unwrap();
    assert_eq!(day.len(), 60);
    assert_eq!(day[0], bucket(&[(Capability::ClipRead, 1)], 0, 0));
    assert_eq!(day[59], bucket(&[(Capability::ClipWrite, 1)], 0, 0));

    // One minute more and minute 0 leaves the window; its slot is reused by the new minute.
    assert_eq!(index.add(T0 + RING * MINUTE, Some(Capability::Net), None), Added::Advanced);
    assert_eq!(index.retained_from_utc_ms(), Some(T0 + MINUTE));
    assert_eq!(
        index.query(T0, T0 + MINUTE, ONE),
        Err(ActivityQueryError::BeforeRetention { retained_from_utc_ms: T0 + MINUTE })
    );
    let window = index.query(T0 + MINUTE, T0 + (RING + 1) * MINUTE, 25 * ONE).unwrap();
    let reads: u32 =
        window.iter().flat_map(|b| &b.counts).filter(|c| c.capability == Capability::ClipRead).map(|c| c.count).sum();
    assert_eq!(reads, 0, "the read of minute 0 is gone");
    assert_eq!(window[59], bucket(&[(Capability::Net, 1), (Capability::ClipWrite, 1)], 0, 0));
}

#[test]
fn a_stale_slot_is_never_read_as_a_later_minute() {
    let mut index = ActivityIndex::new();
    index.add(T0 + 5 * MINUTE, Some(Capability::KbdRaw), None);
    // The head jumps far ahead without touching the slot of minute 5.
    index.add(T0 + 2000 * MINUTE, Some(Capability::Net), None);
    let start = T0 + (2000 - (RING - 1)) * MINUTE;
    assert_eq!(index.retained_from_utc_ms(), Some(start));
    // Minute 1505 shares the ring position of minute 5 and holds nothing.
    let buckets = index.query(start, T0 + 2001 * MINUTE, 25 * ONE).unwrap();
    assert!(buckets.iter().all(|b| b.counts.iter().all(|c| c.capability != Capability::KbdRaw)));
    let minute_1505 = index.query(T0 + 1505 * MINUTE, T0 + 1506 * MINUTE, ONE).unwrap();
    assert_eq!(minute_1505, [empty()]);
}

#[test]
fn the_first_answerable_start_keeps_the_client_grid() {
    let mut index = ActivityIndex::new();
    index.add(T0 + 7 * MINUTE + 1, Some(Capability::Net), None);
    let retained = T0 + 7 * MINUTE;
    // Already answerable: unchanged.
    assert_eq!(index.first_answerable_start(retained, 5 * ONE), Some(retained));
    assert_eq!(index.first_answerable_start(T0 + HOUR, 5 * ONE), Some(T0 + HOUR));
    // Before: moved forward by whole buckets (T0, T0 + 5, T0 + 10 minutes ...).
    assert_eq!(index.first_answerable_start(T0, 5 * ONE), Some(T0 + 10 * MINUTE));
    assert_eq!(index.first_answerable_start(T0 + 2 * MINUTE, 5 * ONE), Some(retained));
    assert_eq!(index.first_answerable_start(T0, 0), Some(retained));
    // The moved start is answerable.
    let from = index.first_answerable_start(T0, 5 * ONE).unwrap();
    assert!(index.query(from, T0 + 24 * HOUR, 5 * ONE).is_ok());
    // When no part of the range is answerable, the moved start lies past the end of the range.
    let from = index.first_answerable_start(T0, ONE).unwrap();
    assert_eq!(from, retained);
    assert_eq!(index.query(from, T0 + MINUTE, ONE), Err(ActivityQueryError::ReversedRange));
    assert_eq!(index.query(from, from, ONE), Ok(Vec::new()));
    // Extremes saturate instead of overflowing.
    assert_eq!(
        index.first_answerable_start(i64::MIN, u32::MAX).map(|start| start <= retained + i64::from(u32::MAX)),
        Some(true)
    );
}

// ---- wall clock ---------------------------------------------------------------------------------

#[test]
fn a_step_back_to_before_the_first_record_reanchors() {
    // The ring could hold the minute, but the index does not claim to know the time before the
    // first record it was fed.
    let mut index = ActivityIndex::new();
    index.add(T0 + HOUR, Some(Capability::ClipRead), None);
    assert_eq!(index.add(T0 + 30 * MINUTE, Some(Capability::Net), Some(RiskLevel::Attention)), Added::Reanchored);
    assert_eq!(index.stats().reanchors, 1);
    assert_eq!(index.retained_from_utc_ms(), Some(T0 + 30 * MINUTE));
    assert_eq!(index.newest_minute_utc_ms(), Some(T0 + 30 * MINUTE));
    // The read stamped by the earlier clock at T0 + 1 h is gone.
    let buckets = index.query(T0 + 30 * MINUTE, T0 + 2 * HOUR, 30 * ONE).unwrap();
    assert_eq!(buckets, [bucket(&[(Capability::Net, 1)], 1, 0), empty(), empty()]);
}

#[test]
fn a_step_back_after_the_first_record_is_merged() {
    let mut index = ActivityIndex::new();
    index.add(T0, Some(Capability::Net), None);
    index.add(T0 + HOUR, Some(Capability::ClipRead), None);
    // Back by 30 minutes, still after the first record: merged into the minute it names.
    assert_eq!(index.add(T0 + 30 * MINUTE, Some(Capability::ClipRead), None), Added::Within);
    assert_eq!(index.add(T0 + HOUR, Some(Capability::ClipRead), None), Added::Within);
    assert_eq!(index.newest_minute_utc_ms(), Some(T0 + HOUR));
    let hours = index.query(T0, T0 + 2 * HOUR, 30 * ONE).unwrap();
    assert_eq!(
        hours,
        [
            bucket(&[(Capability::Net, 1)], 0, 0),
            bucket(&[(Capability::ClipRead, 1)], 0, 0),
            bucket(&[(Capability::ClipRead, 2)], 0, 0),
            empty(),
        ]
    );
    assert_eq!(index.stats().reanchors, 0);
}

#[test]
fn a_step_back_beyond_the_window_reanchors() {
    let mut index = ActivityIndex::new();
    index.add(T0, Some(Capability::Net), None);
    index.add(T0 + 30 * HOUR, Some(Capability::ClipRead), None);
    // Older than everything retained (25 hours before T0 + 30 h is T0 + 5 h).
    assert_eq!(index.add(T0 + 2 * HOUR, Some(Capability::KbdPoll), Some(RiskLevel::Suspicious)), Added::Reanchored);
    assert_eq!(index.stats().reanchors, 1);
    assert_eq!(index.newest_minute_utc_ms(), Some(T0 + 2 * HOUR));
    assert_eq!(index.retained_from_utc_ms(), Some(T0 + 2 * HOUR));
    // What the earlier clock stamped is gone, also from the minutes that now lie in the future.
    let rest = index.query(T0 + 2 * HOUR, T0 + 32 * HOUR, 60 * ONE).unwrap();
    assert_eq!(rest.len(), 30);
    assert_eq!(rest[0], bucket(&[(Capability::KbdPoll, 1)], 0, 1));
    assert!(rest[1..].iter().all(|b| *b == empty()), "the read stamped T0 + 30 h is not in bucket 28");
    assert_eq!(
        index.query(T0, T0 + HOUR, ONE),
        Err(ActivityQueryError::BeforeRetention { retained_from_utc_ms: T0 + 2 * HOUR })
    );
    // After a re-anchor the index follows the new clock normally.
    assert_eq!(index.add(T0 + 2 * HOUR + MINUTE, Some(Capability::Net), None), Added::Advanced);
}

#[test]
fn a_clock_that_jumps_forward_and_is_corrected_ends_at_the_corrected_time() {
    let mut index = ActivityIndex::new();
    index.add(T0, Some(Capability::Net), None);
    // A record stamped a year ahead.
    let ahead = T0 + 365 * 24 * HOUR;
    assert_eq!(index.add(ahead, Some(Capability::ClipRead), None), Added::Advanced);
    // The recent past is now outside the window.
    assert!(matches!(index.query(T0, T0 + HOUR, ONE), Err(ActivityQueryError::BeforeRetention { .. })));
    // The correction brings it back, without the record stamped a year ahead.
    assert_eq!(index.add(T0 + MINUTE, Some(Capability::KbdHook), None), Added::Reanchored);
    assert_eq!(index.query(T0 + MINUTE, T0 + 2 * MINUTE, ONE).unwrap(), [bucket(&[(Capability::KbdHook, 1)], 0, 0)]);
    let year = index.query(ahead - 1439 * MINUTE, ahead + MINUTE, 24 * 60 * ONE / 4).unwrap();
    assert!(year.iter().all(|b| *b == empty()));
}

#[test]
fn extreme_times_do_not_panic() {
    let mut index = ActivityIndex::new();
    for at in [i64::MIN, i64::MAX, 0, -1, i64::MIN + 1, i64::MAX - 1, T0] {
        for capability in Capability::ALL {
            index.add(at, Some(capability), Some(RiskLevel::Suspicious));
        }
        let _ = index.query(at, at, ONE);
        let _ = index.query(align_down_to_minute(at), i64::MAX, ONE);
        let _ = index.query(align_down_to_minute(at), align_down_to_minute(at).saturating_add(HOUR), 60 * ONE);
        let _ = index.first_answerable_start(at, u32::MAX);
        let _ = index.first_answerable_start(i64::MIN, 1);
        let _ = index.retained_from_utc_ms();
    }
    assert_eq!(align_down_to_minute(i64::MIN), i64::MIN, "saturates where no whole minute exists");
    assert_eq!(align_down_to_minute(i64::MAX), (i64::MAX / MINUTE) * MINUTE);
    // The newest minute of all is still answered.
    let mut top = ActivityIndex::new();
    top.add(i64::MAX, Some(Capability::Net), None);
    let last = align_down_to_minute(i64::MAX);
    assert_eq!(top.query(last, i64::MAX, ONE).unwrap(), [bucket(&[(Capability::Net, 1)], 0, 0)]);
}

// ---- rebuilding from the journal ------------------------------------------------------------------

fn record(seq: u64, at: i64, body: RecordBody) -> JournalRecord {
    JournalRecord {
        schema: JOURNAL_SCHEMA,
        seq,
        boot: BootId("01dd7d7682335cc0".into()),
        generation: 1,
        at: Timestamp::new(at, seq),
        policy_version: 1,
        body,
        prev: GENESIS_HASH.into(),
        hash: GENESIS_HASH.into(),
    }
}

fn observation_body(observed_at: i64, kind: ObservationKind, level: Option<RiskLevel>) -> RecordBody {
    RecordBody::Observation {
        observation: Observation {
            at: Timestamp::new(observed_at, 0),
            source: SourceId::Win32kClipboard,
            evidence: Evidence::Observed,
            kind,
        },
        app: Some(AppIdentity::from_path_only(r"C:\Apps\tool.exe", PathClass::Other)),
        session: None,
        verdict: None,
        risk: level.map(|level| RiskSummary { score: 0, level, reasons: Vec::new(), alternatives: Vec::new() }),
    }
}

/// A journal with every record type, observations of every kind, and two clock steps.
fn journal(records: usize) -> Vec<JournalRecord> {
    let p = ProcessKey::new(40, 1_000_040);
    let kinds = [
        ObservationKind::ClipboardRead { caller: p, owner: None, sequence: 1, calls: 2 },
        ObservationKind::ClipboardWrite { writer: p, class: ClipboardWriteClass::Write, calls: 3, rewrite: None },
        ObservationKind::ClipboardWrite {
            writer: p,
            class: ClipboardWriteClass::SynthesizedByRead,
            calls: 1,
            rewrite: None,
        },
        ObservationKind::WindowsHook {
            process: p,
            hook_type: hook::WH_KEYBOARD_LL,
            module: None,
            succeeded: true,
            repeats: None,
        },
        ObservationKind::WindowsHook {
            process: p,
            hook_type: hook::WH_MOUSE_LL,
            module: None,
            succeeded: true,
            repeats: None,
        },
        ObservationKind::KeyStatePolling { process: p, background_calls: 5, ms_since_last_key: Some(1) },
        ObservationKind::NetworkAttempt {
            process: None,
            image: None,
            direction: Some(NetDirection::Outbound),
            protocol: Some(6),
            remote_address: Some("203.0.113.1".into()),
            remote_port: Some(443),
            local_port: None,
            blocked: true,
            existing_connection: false,
        },
        ObservationKind::SessionChanged {
            session: 2,
            state: SessionState::Active,
            remote: true,
            client_address: None,
            seen_at_start: false,
            user_changed: false,
            client_name_changed: false,
        },
        ObservationKind::ProcessExited { process: p, exit_code: None },
        port_scan(NetScope::Lan),
        inbound_summary(T0),
    ];
    let levels = [None, Some(RiskLevel::Info), Some(RiskLevel::Attention), Some(RiskLevel::Suspicious)];
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(records);
    let mut at = T0;
    for n in 0..records {
        at += (next() % 40_000) as i64;
        // A small step back, and once a step back of two days (beyond the ring).
        if n == records / 3 {
            at -= 20 * MINUTE;
        }
        if n == 2 * records / 3 {
            at -= 48 * HOUR;
        }
        let seq = n as u64 + 1;
        let body = match next() % 12 {
            0 => RecordBody::ServiceStart {
                version: "0.1.0".into(),
                previous_run_closed_cleanly: true,
                gap_from_utc_ms: None,
                reason: None,
            },
            1 if seq.is_multiple_of(2) => setting_changed(),
            1 => RecordBody::Checkpoint { records: seq, head: GENESIS_HASH.into() },
            2 => RecordBody::Policy { change: PolicyChange::RuleExpired { id: RuleId(3) } },
            _ => {
                let kind = kinds[(next() % kinds.len() as u64) as usize].clone();
                // The observation's own time differs from the record time; only the latter counts.
                observation_body(at - 50 * MINUTE, kind, levels[(next() % 4) as usize])
            }
        };
        out.push(record(seq, at, body));
    }
    out
}

#[test]
fn replaying_the_journal_rebuilds_the_same_index() {
    let records = journal(5000);
    // Live: the service applies every record it appends.
    let mut live = ActivityIndex::new();
    let mut outcomes = Vec::new();
    for r in &records {
        outcomes.push(live.apply_record(r));
    }
    assert!(outcomes.contains(&Added::Within) && outcomes.contains(&Added::Advanced));
    assert_eq!(outcomes.iter().filter(|o| **o == Added::Reanchored).count(), 1, "the two-day step back");

    // Through the stored JSON form, as after a restart.
    let stored: Vec<String> = records.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
    let read_back: Vec<JournalRecord> = stored.iter().map(|line| serde_json::from_str(line).unwrap()).collect();
    let mut rebuilt = ActivityIndex::new();
    let stats = rebuilt.replay(&read_back);
    assert_eq!(rebuilt, live);
    assert_eq!(stats, live.stats());
    assert_eq!(stats.records, 5000);

    // The same answers, over the whole retained window and in several grids.
    let from = rebuilt.retained_from_utc_ms().unwrap();
    for width in [1u32, 5, 60] {
        let to = from + i64::from(width) * MINUTE * 300;
        assert_eq!(rebuilt.query(from, to, width * ONE), live.query(from, to, width * ONE));
    }
    // The halves add up to the whole.
    let (first, second) = read_back.split_at(read_back.len() / 2);
    let mut halves = ActivityIndex::new();
    halves.replay(first);
    halves.replay(second);
    assert_eq!(halves, live);
}

#[test]
fn records_count_by_the_models_capability_and_the_stored_level_at_the_record_time() {
    let p = ProcessKey::new(40, 1_000_040);
    let mut index = ActivityIndex::new();
    let records = [
        record(
            1,
            T0,
            RecordBody::ServiceStart {
                version: "0.1.0".into(),
                previous_run_closed_cleanly: true,
                gap_from_utc_ms: None,
                reason: None,
            },
        ),
        // Observed an hour earlier, written now: counted now.
        record(
            2,
            T0 + 5,
            observation_body(
                T0 - HOUR,
                ObservationKind::ClipboardRead { caller: p, owner: None, sequence: 1, calls: 1 },
                Some(RiskLevel::Attention),
            ),
        ),
        // Windows' conversion for a reader is not a clipboard write.
        record(
            3,
            T0 + 6,
            observation_body(
                T0,
                ObservationKind::ClipboardWrite {
                    writer: p,
                    class: ClipboardWriteClass::SynthesizedByRead,
                    calls: 1,
                    rewrite: None,
                },
                None,
            ),
        ),
        // A hook that cannot see keystrokes: no capability, but its level counts.
        record(
            4,
            T0 + 7,
            observation_body(
                T0,
                ObservationKind::WindowsHook {
                    process: p,
                    hook_type: hook::WH_MOUSE_LL,
                    module: None,
                    succeeded: true,
                    repeats: None,
                },
                Some(RiskLevel::Suspicious),
            ),
        ),
        record(5, T0 + MINUTE, RecordBody::ServiceStop { reason: r13_model::reason::SERVICE_STOP_REQUESTED.into() }),
    ];
    let outcomes: Vec<Added> = records.iter().map(|r| index.apply_record(r)).collect();
    assert_eq!(outcomes, [Added::Advanced, Added::Within, Added::Within, Added::Within, Added::Advanced]);
    assert_eq!(index.retained_from_utc_ms(), Some(T0), "the first record of any type sets the floor");
    assert_eq!(index.query(T0, T0 + 2 * MINUTE, ONE).unwrap(), [bucket(&[(Capability::ClipRead, 1)], 1, 1), empty()]);
    assert!(matches!(index.query(T0 - HOUR, T0, ONE), Err(ActivityQueryError::BeforeRetention { .. })));
}

#[test]
fn a_network_record_with_unreported_fields_still_counts_under_net() {
    // Every `Option` field `None`: the platform did not report it. The record
    // is still a network attempt, and the chart counts it, whatever the
    // dossier and the scan detector make of it.
    let bare = ObservationKind::NetworkAttempt {
        process: None,
        image: None,
        direction: None,
        protocol: None,
        remote_address: None,
        remote_port: None,
        local_port: None,
        blocked: false,
        existing_connection: false,
    };
    assert_eq!(bare.capability(), Some(Capability::Net));
    let no_address = ObservationKind::NetworkAttempt {
        process: None,
        image: None,
        direction: Some(NetDirection::Inbound),
        protocol: Some(6),
        remote_address: None,
        remote_port: None,
        local_port: Some(445),
        blocked: true,
        existing_connection: false,
    };
    let mut index = ActivityIndex::new();
    let records = [
        record(1, T0, observation_body(T0, bare, None)),
        record(2, T0 + 1, observation_body(T0, no_address, Some(RiskLevel::Attention))),
    ];
    for r in &records {
        index.apply_record(r);
    }
    assert_eq!(index.query(T0, T0 + MINUTE, ONE).unwrap(), [bucket(&[(Capability::Net, 2)], 1, 0)]);
}

/// A port scan from a documentation address.
fn port_scan(scope: NetScope) -> ObservationKind {
    ObservationKind::PortScan {
        remote_address: "203.0.113.7".into(),
        scope,
        protocols: vec![6],
        local_ports: vec![22, 445],
        port_sweep: Some(PortSweepFinding { ports: 15, window_ms: 9_000 }),
        scanner: None,
    }
}

/// The summary of the minute that starts at `from`.
fn inbound_summary(from: i64) -> ObservationKind {
    ObservationKind::InboundSummary {
        from_utc_ms: from,
        to_utc_ms: from + MINUTE,
        drops: 9,
        remotes: 2,
        lan_drops: 4,
        internet_drops: 5,
        scan_prevention_drops: 1,
        firewall_drops: 8,
        suppressed_alerts: 0,
        reply_shaped_drops: 0,
    }
}

/// RADAR-13 set the port-scanning keyword of the WFP engine.
fn setting_changed() -> RecordBody {
    RecordBody::SystemSettingChanged {
        setting: SETTING_WFP_NET_EVENT_KEYWORDS.into(),
        before: "0x00000000".into(),
        after: "0x00000020".into(),
        by: Actor { sid: "S-1-5-21-1-2-3-500".into(), session: 1, elevated: true },
    }
}

#[test]
fn inbound_findings_count_under_net_and_a_setting_change_only_sets_the_time() {
    // The journal form of a finding about inbound traffic: no application.
    let inbound_body = |kind: ObservationKind, level: RiskLevel| RecordBody::Observation {
        observation: Observation {
            at: Timestamp::new(T0, 0),
            source: SourceId::WfpInbound,
            evidence: Evidence::Derived,
            kind,
        },
        app: None,
        session: None,
        verdict: None,
        risk: Some(RiskSummary { score: 0, level, reasons: Vec::new(), alternatives: Vec::new() }),
    };
    let mut index = ActivityIndex::new();
    let records = [
        record(1, T0, setting_changed()),
        record(2, T0 + 1, inbound_body(port_scan(NetScope::Lan), RiskLevel::Suspicious)),
        record(3, T0 + 2, inbound_body(port_scan(NetScope::Internet), RiskLevel::Info)),
        record(4, T0 + 3, inbound_body(inbound_summary(T0 - MINUTE), RiskLevel::Info)),
        record(5, T0 + MINUTE, setting_changed()),
    ];
    let outcomes: Vec<Added> = records.iter().map(|r| index.apply_record(r)).collect();
    assert_eq!(outcomes, [Added::Advanced, Added::Within, Added::Within, Added::Within, Added::Advanced]);
    assert_eq!(index.retained_from_utc_ms(), Some(T0), "a setting change sets the floor like any record");
    // Three records under `net` (records, not packets: the summary's nine
    // drops are one record), one of them suspicious; the second minute holds
    // the setting change only, which counts nothing.
    assert_eq!(index.query(T0, T0 + 2 * MINUTE, ONE).unwrap(), [bucket(&[(Capability::Net, 3)], 0, 1), empty()]);
}

#[test]
fn memory_is_fixed() {
    let mut index = ActivityIndex::new();
    assert_eq!(index.slots.len(), RING_MINUTES);
    for minute in 0..(3 * RING) {
        index.add(T0 + minute * MINUTE, Some(Capability::Net), Some(RiskLevel::Attention));
    }
    assert_eq!(index.slots.len(), RING_MINUTES);
    assert!(index.slots.iter().all(|slot| slot.minute.is_some()));
    // Aggregate plus six primary groups, with fixed 25-hour retention.
    assert!(std::mem::size_of::<Slot>() * RING_MINUTES <= 640 * 1024);
}

#[test]
fn category_queries_partition_counts_and_risk_before_time_aggregation() {
    let mut index = ActivityIndex::new();
    for (n, category) in r13_model::AppCategory::ALL.into_iter().enumerate() {
        for _ in 0..=n {
            index.add_grouped(T0, Some(Capability::ClipRead), Some(RiskLevel::Attention), category);
            index.add_grouped(T0 + MINUTE, Some(Capability::Net), Some(RiskLevel::Suspicious), category);
        }
    }
    let all = index.query(T0, T0 + 3 * MINUTE, 3 * ONE).unwrap();
    assert_eq!(all[0].counts.iter().map(|entry| entry.count).sum::<u32>(), 42);
    for (n, category) in r13_model::AppCategory::ALL.into_iter().enumerate() {
        let one = index.query_category(T0, T0 + 3 * MINUTE, ONE, Some(category)).unwrap();
        assert_eq!(one[0].attention, (n + 1) as u32);
        assert_eq!(one[1].suspicious, (n + 1) as u32);
        assert_eq!(one[2], ActivityBucket::default());
        let wide = index.query_category(T0, T0 + 3 * MINUTE, 3 * ONE, Some(category)).unwrap();
        assert_eq!(wide[0].counts.iter().map(|entry| entry.count).sum::<u32>(), (2 * (n + 1)) as u32);
    }
}
