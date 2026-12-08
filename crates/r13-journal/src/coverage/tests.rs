use r13_model::Timestamp;
use r13_model::wire::MAX_SAFE_JSON_INT;

use super::*;
use crate::health::{HealthMonitor, SourceConfig};

use SourceState::{IntegrityUnverified, Partial, Stale, Unavailable, Working};

const CLIP: SourceId = SourceId::Win32kClipboard;
const KBD: SourceId = SourceId::Win32kKeyboard;
const WFP: SourceId = SourceId::Wfp;

fn span(source: SourceId, from: i64, to: i64, state: SourceState) -> CoverageSpan {
    CoverageSpan { source, from_utc_ms: from, to_utc_ms: to, state }
}

fn det(source: SourceId, from: i64, to: i64, state: SourceState, why: &str) -> CoverageDetail {
    CoverageDetail { source, from_utc_ms: from, to_utc_ms: to, state, reason: why.to_string() }
}

/// A transition to `to`. The `from` state is not used by the log.
fn change(source: SourceId, to: SourceState, why: &str) -> Transition {
    Transition { source, from: Working, to, reason: why.to_string() }
}

fn gap(source: SourceId, from: i64, to: i64, why: &str) -> GapClosed {
    GapClosed {
        source,
        from_utc_ms: from,
        to_utc_ms: to,
        lost_events: None,
        reason: why.to_string(),
        since_start: false,
    }
}

/// The spans of one source in `[from, to)`, without the source.
fn of(log: &CoverageLog, source: SourceId, from: i64, to: i64) -> Vec<(i64, i64, SourceState)> {
    log.query(from, to)
        .into_iter()
        .filter(|s| s.source == source)
        .map(|s| (s.from_utc_ms, s.to_utc_ms, s.state))
        .collect()
}

fn p(from: i64, to: i64, state: SourceState, why: &'static str) -> Piece<&'static str> {
    Piece { from, to, state, reason: why }
}

/// A log in which CLIP works from 10 on; the other sources never subscribe.
fn clip_working() -> CoverageLog {
    let mut log = CoverageLog::new(None, 0);
    log.on_transition(&change(CLIP, Working, "ok"), 10);
    log
}

// ---------------------------------------------------------------- start-up

#[test]
fn start_up_records_that_the_service_was_not_running_for_every_source() {
    let mut log = CoverageLog::new(Some(1_000), 5_000);
    assert_eq!(log.now_utc_ms(), 5_000);
    for source in SourceId::ALL {
        assert_eq!(log.known_since_utc_ms(source), 1_000);
        assert_eq!(log.span_count(source), 1);
        assert_eq!(log.evicted_spans(source), 0);
        assert_eq!(
            log.detail(source, 0, 10_000),
            vec![
                det(source, 0, 1_000, Unavailable, HISTORY_UNKNOWN),
                det(source, 1_000, 5_000, Unavailable, "service.not_running"),
            ]
        );
    }
    // The spans join across the reasons: before the start nothing was observed.
    assert_eq!(log.query(0, 10_000), SourceId::ALL.map(|s| span(s, 0, 5_000, Unavailable)).to_vec());

    // After the start every source is "not subscribed" until the monitor
    // says otherwise — the state `HealthMonitor::new` begins with.
    log.advance(7_000);
    assert_eq!(
        log.detail(KBD, 0, 10_000),
        vec![
            det(KBD, 0, 1_000, Unavailable, HISTORY_UNKNOWN),
            det(KBD, 1_000, 5_000, Unavailable, "service.not_running"),
            det(KBD, 5_000, 7_000, Unavailable, "not_subscribed"),
        ]
    );
    assert_eq!(log.query(0, 10_000), SourceId::ALL.map(|s| span(s, 0, 7_000, Unavailable)).to_vec());
}

#[test]
fn without_a_previous_run_everything_before_the_start_is_unknown() {
    let log = CoverageLog::new(None, 5_000);
    for source in SourceId::ALL {
        assert_eq!(log.known_since_utc_ms(source), 5_000);
        assert_eq!(log.span_count(source), 0, "there is no 'not running' interval to record");
        assert_eq!(log.detail(source, 0, 6_000), vec![det(source, 0, 5_000, Unavailable, HISTORY_UNKNOWN)]);
    }
    assert_eq!(of(&log, CLIP, 4_000, 6_000), vec![(4_000, 5_000, Unavailable)]);
    assert!(log.query(5_000, 6_000).is_empty(), "nothing is said about time after now");
}

#[test]
fn after_open_takes_the_last_record_of_the_previous_run_as_t0() {
    use crate::store::testdir::TestDir;
    use crate::store::{Config, JournalWriter};
    use r13_model::{BootId, RecordBody};

    let dir = TestDir::new("coverage_after_open");
    let config = Config::new(BootId("boot-1".to_string()), 7);

    // An empty journal: no previous run, nothing is reported as "not running".
    let (mut writer, report) = JournalWriter::open(dir.path(), config.clone()).unwrap();
    assert_eq!(report.last_utc_ms, None);
    let log = CoverageLog::after_open(&report, 5_000);
    assert_eq!(log.known_since_utc_ms(CLIP), 5_000);
    assert_eq!(log.span_count(CLIP), 0);

    // A run whose records span 1 000 to 2 000 (dropped without `close`, so
    // no closing checkpoint follows the stop record).
    let start = RecordBody::ServiceStart {
        version: "0.1.0".to_string(),
        previous_run_closed_cleanly: true,
        gap_from_utc_ms: None,
        reason: None,
    };
    writer.append(start, Timestamp::new(1_000, 1), 1).unwrap();
    writer.append(RecordBody::ServiceStop { reason: "x".to_string() }, Timestamp::new(2_000, 2), 1).unwrap();
    drop(writer);

    let (_writer, report) = JournalWriter::open(dir.path(), config).unwrap();
    assert_eq!((report.first_utc_ms, report.last_utc_ms), (Some(1_000), Some(2_000)));
    let log = CoverageLog::after_open(&report, 9_000);
    for source in SourceId::ALL {
        assert_eq!(log.known_since_utc_ms(source), 2_000);
        assert_eq!(
            log.detail(source, 0, 9_000),
            vec![
                det(source, 0, 2_000, Unavailable, HISTORY_UNKNOWN),
                det(source, 2_000, 9_000, Unavailable, "service.not_running")
            ]
        );
    }
}

#[test]
fn a_last_record_time_at_or_after_the_start_gives_no_not_running_interval() {
    // The wall clock was set back between the runs.
    for t0 in [5_000, 9_000, i64::MAX] {
        let log = CoverageLog::new(Some(t0), 5_000);
        assert_eq!(log.known_since_utc_ms(CLIP), 5_000);
        assert_eq!(log.span_count(CLIP), 0);
        assert_eq!(log.detail(CLIP, 0, 20_000), vec![det(CLIP, 0, 5_000, Unavailable, HISTORY_UNKNOWN)]);
    }
}

// ------------------------------------------------------- fed by the monitor

fn ts(ms: i64) -> Timestamp {
    Timestamp::new(ms, ms as u64 * 1_000_000)
}

#[test]
fn fed_by_the_health_monitor_it_shows_every_outage_with_its_reason() {
    let mut monitor = HealthMonitor::new(ts(5_000));
    let mut log = CoverageLog::new(Some(1_000), 5_000);
    log.on_events(&monitor.configure(CLIP, SourceConfig::with_selftest(), ts(5_000)), 5_000);

    // Subscribed 40 ms after the start; a first self-test passes at 6 s.
    log.on_events(&monitor.on_subscribed(CLIP, ts(5_040)), 5_040);
    log.on_events(&monitor.on_selftest(CLIP, true, ts(6_000)), 6_000);
    // No further self-test: stale 75 s later, noticed by a tick.
    log.on_events(&monitor.tick(ts(81_000)), 81_000);
    assert_eq!(of(&log, CLIP, 5_040, 100_000), vec![], "exactly at the window the source is not yet stale");
    log.on_events(&monitor.tick(ts(81_001)), 81_001);
    log.advance(90_000);
    assert_eq!(of(&log, CLIP, 5_040, 100_000), vec![(81_001, 90_000, Stale)], "open: reported up to now");

    // The self-test passes again at 100 s. The gap reaches back to the last
    // proof of life (6 s): the source is not known to have worked since.
    log.on_events(&monitor.on_selftest(CLIP, true, ts(100_000)), 100_000);
    assert_eq!(of(&log, CLIP, 5_040, 200_000), vec![(6_000, 100_000, Stale)]);

    // The session stops, then cannot be restarted.
    log.on_events(&monitor.on_stopped(CLIP, "etw.session_stopped", ts(120_000)), 120_000);
    log.on_events(&monitor.on_error(CLIP, "etw.access_denied", ts(121_000)), 121_000);
    log.on_events(&monitor.tick(ts(130_000)), 130_000);
    assert_eq!(
        log.detail(CLIP, 0, 200_000),
        vec![
            det(CLIP, 0, 1_000, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, 1_000, 5_000, Unavailable, "service.not_running"),
            det(CLIP, 5_000, 5_040, Unavailable, "not_subscribed"),
            det(CLIP, 6_000, 100_000, Stale, "selftest.overdue"),
            det(CLIP, 120_000, 121_000, Unavailable, "etw.session_stopped"),
            det(CLIP, 121_000, 130_000, Unavailable, "etw.access_denied"),
        ]
    );
    assert_eq!(
        of(&log, CLIP, 0, 200_000),
        vec![(0, 5_040, Unavailable), (6_000, 100_000, Stale), (120_000, 130_000, Unavailable)]
    );

    // Subscribed again at 140 s: the gap reaches back to the last proof of
    // life (the self-test at 100 s) and takes the last reason of the outage.
    log.on_events(&monitor.on_subscribed(CLIP, ts(140_000)), 140_000);
    log.on_events(&monitor.tick(ts(150_000)), 150_000);
    assert_eq!(
        log.detail(CLIP, 5_040, 200_000),
        vec![
            det(CLIP, 6_000, 100_000, Stale, "selftest.overdue"),
            det(CLIP, 100_000, 120_000, Unavailable, "etw.access_denied"),
            det(CLIP, 120_000, 121_000, Unavailable, "etw.session_stopped"),
            det(CLIP, 121_000, 140_000, Unavailable, "etw.access_denied"),
        ]
    );
    assert_eq!(of(&log, CLIP, 5_040, 200_000), vec![(6_000, 100_000, Stale), (100_000, 140_000, Unavailable)]);

    // A source nobody subscribed to was never observing, up to now.
    assert_eq!(of(&log, WFP, 0, 200_000), vec![(0, 150_000, Unavailable)]);
    // The whole answer is ordered by source, then time.
    let all = log.query(0, 200_000);
    let order: Vec<usize> = all.iter().map(|s| s.source.index()).collect();
    assert!(order.windows(2).all(|w| w[0] <= w[1]));
    // Three spans of the clipboard source, one for every other source.
    assert_eq!(all.len(), 3 + (SourceId::ALL.len() - 1));
}

#[test]
fn a_gap_under_the_integrity_flag_is_kept_below_the_more_severe_state() {
    let mut monitor = HealthMonitor::new(ts(0));
    let mut log = CoverageLog::new(None, 0);
    log.on_events(&monitor.configure(CLIP, SourceConfig::with_selftest(), ts(0)), 0);
    log.on_events(&monitor.on_subscribed(CLIP, ts(0)), 0);
    log.on_events(&monitor.on_selftest(CLIP, true, ts(1_000)), 1_000);
    log.on_events(&monitor.set_integrity(CLIP, false, "journal.hash_mismatch", ts(2_000)), 2_000);
    // Stale meanwhile, invisible behind the integrity state; the self-test
    // at 200 s reports the gap.
    log.on_events(&monitor.tick(ts(76_001)), 76_001);
    log.on_events(&monitor.on_selftest(CLIP, true, ts(200_000)), 200_000);
    log.advance(210_000);
    assert_eq!(
        log.detail(CLIP, 0, 300_000),
        vec![
            det(CLIP, 1_000, 2_000, Stale, "selftest.overdue"),
            det(CLIP, 2_000, 210_000, IntegrityUnverified, "journal.hash_mismatch"),
        ]
    );
    // Once the integrity state ends, the stale interval under it is what remains.
    log.on_events(&monitor.set_integrity(CLIP, true, "", ts(220_000)), 220_000);
    log.advance(230_000);
    assert_eq!(of(&log, CLIP, 0, 300_000), vec![(1_000, 2_000, Stale), (2_000, 220_000, IntegrityUnverified)]);
}

// ------------------------------------------------------------- lost events

#[test]
fn a_loss_is_partial_from_the_previous_check_to_the_end_of_the_window_not_unavailable() {
    let mut monitor = HealthMonitor::new(ts(0));
    let mut log = CoverageLog::new(None, 0);
    log.on_events(&monitor.on_subscribed(CLIP, ts(0)), 0);
    log.on_events(&monitor.on_lost_total(CLIP, 0, ts(10_000)), 10_000);
    log.on_events(&monitor.on_event(CLIP, ts(15_000)), 15_000);
    let detected = monitor.on_lost_total(CLIP, 4, ts(20_000));
    assert!(matches!(detected.last(), Some(HealthEvent::GapClosed(closed)) if closed.is_loss()));
    log.on_events(&detected, 20_000);
    log.advance(30_000);
    // The gap [10 s, 20 s) and the partial state from 20 s on, one span.
    assert_eq!(log.detail(CLIP, 0, 200_000), vec![det(CLIP, 10_000, 30_000, Partial, "etw.events_lost")]);

    // The loss ages out after the freshness window (75 s).
    log.on_events(&monitor.tick(ts(20_000 + 74_999)), 94_999);
    assert_eq!(monitor.health(CLIP, ts(94_999)).state, Partial);
    log.on_events(&monitor.tick(ts(95_000)), 95_000);
    log.advance(120_000);
    assert_eq!(log.detail(CLIP, 0, 200_000), vec![det(CLIP, 10_000, 95_000, Partial, "etw.events_lost")]);
    assert_eq!(of(&log, CLIP, 0, 200_000), vec![(10_000, 95_000, Partial)]);

    // A source that is not an ETW session: the generic code, also partial.
    log.on_events(&monitor.on_subscribed(WFP, ts(120_000)), 120_000);
    log.on_events(&monitor.on_lost_total(WFP, 2, ts(121_000)), 121_000);
    log.advance(122_000);
    assert_eq!(log.detail(WFP, 120_000, 200_000), vec![det(WFP, 120_000, 122_000, Partial, "events_lost")]);
}

#[test]
fn a_journaled_loss_gap_is_partial_and_never_hides_an_outage() {
    // The journal form, as the service writes it for a flooding sensor.
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Unavailable, "etw.session_stopped"), 1_000);
    log.on_transition(&change(CLIP, Working, "ok"), 2_000);
    let kind = ObservationKind::CoverageGap {
        source: CLIP,
        from_utc_ms: 500,
        to_utc_ms: 3_000,
        lost_events: Some(40),
        reason: reason::EVENTS_LOST.to_string(),
    };
    assert!(log.on_observation(&kind, 3_000));
    log.advance(4_000);
    assert_eq!(
        log.detail(CLIP, 0, 5_000),
        vec![
            det(CLIP, 0, 10, Unavailable, "not_subscribed"),
            det(CLIP, 500, 1_000, Partial, "events_lost"),
            det(CLIP, 1_000, 2_000, Unavailable, "etw.session_stopped"),
            det(CLIP, 2_000, 3_000, Partial, "events_lost"),
        ]
    );
    assert_eq!(
        of(&log, CLIP, 0, 5_000),
        vec![(0, 10, Unavailable), (500, 1_000, Partial), (1_000, 2_000, Unavailable), (2_000, 3_000, Partial)]
    );

    // The monitor's form with the ETW code; the count does not matter.
    for lost in [Some(2), Some(0), None] {
        let mut other = clip_working();
        other.on_gap_closed(&GapClosed { lost_events: lost, ..gap(CLIP, 100, 200, reason::ETW_EVENTS_LOST) });
        other.advance(300);
        assert_eq!(of(&other, CLIP, 10, 300), vec![(100, 200, Partial)], "{lost:?}");
    }
    // Outage gaps keep their states.
    let mut other = clip_working();
    other.on_gap_closed(&gap(CLIP, 100, 200, "selftest.overdue"));
    other.on_gap_closed(&gap(CLIP, 300, 400, "etw.session_stopped"));
    other.advance(500);
    assert_eq!(of(&other, CLIP, 10, 500), vec![(100, 200, Stale), (300, 400, Unavailable)]);
}

// ------------------------------------------------------------- transitions

#[test]
fn an_open_interval_is_reported_up_to_now_and_not_beyond() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Unavailable, "etw.session_stopped"), 100);
    assert_eq!(of(&log, CLIP, 0, 1_000), vec![(0, 10, Unavailable)], "now is 100: the open interval is still empty");
    log.advance(250);
    assert_eq!(of(&log, CLIP, 0, 1_000), vec![(0, 10, Unavailable), (100, 250, Unavailable)]);
    // Cut to the range on both sides.
    assert_eq!(of(&log, CLIP, 5, 200), vec![(5, 10, Unavailable), (100, 200, Unavailable)]);
    assert_eq!(of(&log, CLIP, 150, 160), vec![(150, 160, Unavailable)]);
    // After now: nothing, for any source.
    assert!(log.query(250, 400).is_empty());
    assert!(log.query(300, 400).is_empty());

    // Back to work: the interval is closed at that moment and stays.
    log.on_transition(&change(CLIP, Working, "ok"), 300);
    log.advance(10_000);
    assert_eq!(of(&log, CLIP, 0, 20_000), vec![(0, 10, Unavailable), (100, 300, Unavailable)]);
    assert_eq!(log.now_utc_ms(), 10_000);
}

#[test]
fn a_change_of_reason_splits_the_detail_but_not_the_span() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Partial, "kbd.poll_unverified"), 100);
    log.on_transition(&change(CLIP, Partial, "etw.events_lost"), 200);
    // The same state and reason again is not news: the start stays.
    log.on_transition(&change(CLIP, Partial, "etw.events_lost"), 250);
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 300);
    log.advance(400);
    assert_eq!(
        log.detail(CLIP, 50, 1_000),
        vec![
            det(CLIP, 100, 200, Partial, "kbd.poll_unverified"),
            det(CLIP, 200, 300, Partial, "etw.events_lost"),
            det(CLIP, 300, 400, Stale, "selftest.overdue"),
        ]
    );
    assert_eq!(of(&log, CLIP, 50, 1_000), vec![(100, 300, Partial), (300, 400, Stale)]);
    assert_eq!(log.detail(CLIP, 50, 1_000)[1].span(), span(CLIP, 200, 300, Partial));
}

#[test]
fn working_to_working_and_instant_outages_leave_no_span() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Working, "ok"), 50);
    // Stale and back within the same millisecond.
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 60);
    log.on_transition(&change(CLIP, Working, "ok"), 60);
    log.advance(100);
    assert_eq!(of(&log, CLIP, 0, 1_000), vec![(0, 10, Unavailable)]);
    assert_eq!(log.span_count(CLIP), 1);
}

#[test]
fn reasons_are_trimmed_cut_and_never_empty() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Unavailable, "   "), 100);
    log.on_transition(&change(CLIP, Unavailable, &format!("  {}  ", "r".repeat(300))), 200);
    log.on_transition(&change(CLIP, Working, ""), 300);
    log.on_gap_closed(&gap(CLIP, 400, 500, ""));
    let detail = log.detail(CLIP, 50, 1_000);
    assert_eq!(detail[0], det(CLIP, 100, 200, Unavailable, "failed"));
    assert_eq!(detail[1], det(CLIP, 200, 300, Unavailable, &"r".repeat(MAX_CODE_BYTES)));
    assert_eq!(detail[2], det(CLIP, 400, 500, Unavailable, "failed"));
    assert_eq!(detail.len(), 3);
}

// -------------------------------------------------------------------- gaps

#[test]
fn a_gap_is_stale_for_the_selftest_reasons_and_unavailable_otherwise() {
    assert_eq!(gap_state("selftest.overdue"), Stale);
    assert_eq!(gap_state("selftest.failed"), Stale);
    for why in ["not_subscribed", "stopped", "failed", "etw.session_stopped", "etw.access_denied", "anything.else"] {
        assert_eq!(gap_state(why), Unavailable, "{why}");
    }

    let mut log = clip_working();
    log.advance(1_000);
    log.on_gap_closed(&gap(CLIP, 100, 200, "selftest.failed"));
    log.on_gap_closed(&gap(CLIP, 300, 400, "wfp.engine_unavailable"));
    assert_eq!(log.now_utc_ms(), 1_000, "a gap does not move now");
    assert_eq!(
        log.detail(CLIP, 50, 1_000),
        vec![det(CLIP, 100, 200, Stale, "selftest.failed"), det(CLIP, 300, 400, Unavailable, "wfp.engine_unavailable")]
    );
    // Empty and inverted gaps record nothing.
    log.on_gap_closed(&gap(CLIP, 600, 600, "stopped"));
    log.on_gap_closed(&gap(CLIP, 700, 650, "stopped"));
    assert_eq!(log.span_count(CLIP), 3);
}

#[test]
fn a_gap_widens_an_outage_backwards_and_never_lessens_what_is_recorded() {
    let mut log = clip_working();
    // Unavailable from 500 to 600 as the monitor reported it …
    log.on_transition(&change(CLIP, Unavailable, "etw.session_stopped"), 500);
    log.on_transition(&change(CLIP, Working, "ok"), 600);
    // … and the gap says: no proof of life since 350.
    log.on_event(&HealthEvent::GapClosed(gap(CLIP, 350, 600, "etw.session_stopped")), 600);
    assert_eq!(log.detail(CLIP, 50, 1_000), vec![det(CLIP, 350, 600, Unavailable, "etw.session_stopped")]);

    // A stale gap laid over a recorded unavailable interval: the more
    // severe state stays where it was recorded.
    log.on_gap_closed(&gap(CLIP, 300, 800, "selftest.overdue"));
    assert_eq!(
        log.detail(CLIP, 50, 1_000),
        vec![
            det(CLIP, 300, 350, Stale, "selftest.overdue"),
            det(CLIP, 350, 600, Unavailable, "etw.session_stopped"),
            det(CLIP, 600, 800, Stale, "selftest.overdue"),
        ]
    );
    // An unavailable gap over all of it replaces the stale parts only; on
    // equal severity the reason recorded first stays.
    log.on_gap_closed(&gap(CLIP, 200, 900, "etw.access_denied"));
    assert_eq!(
        log.detail(CLIP, 50, 1_000),
        vec![
            det(CLIP, 200, 350, Unavailable, "etw.access_denied"),
            det(CLIP, 350, 600, Unavailable, "etw.session_stopped"),
            det(CLIP, 600, 900, Unavailable, "etw.access_denied"),
        ]
    );
    assert_eq!(of(&log, CLIP, 50, 1_000), vec![(200, 900, Unavailable)]);
}

// ----------------------------------------------------------------- overlay

#[test]
fn overlay_keeps_the_list_ordered_disjoint_and_joined() {
    let mut list: Vec<Piece<&str>> = Vec::new();
    overlay(&mut list, p(30, 40, Stale, "a"));
    overlay(&mut list, p(10, 20, Stale, "a"));
    overlay(&mut list, p(50, 60, Partial, "b"));
    assert_eq!(list, vec![p(10, 20, Stale, "a"), p(30, 40, Stale, "a"), p(50, 60, Partial, "b")]);

    // Empty, inverted and working intervals are ignored.
    overlay(&mut list, p(25, 25, Unavailable, "x"));
    overlay(&mut list, p(28, 22, Unavailable, "x"));
    overlay(&mut list, p(0, 100, Working, "ok"));
    assert_eq!(list.len(), 3);

    // Touching and agreeing: joined on the left, on the right, on both sides.
    overlay(&mut list, p(20, 25, Stale, "a"));
    assert_eq!(list[0], p(10, 25, Stale, "a"));
    overlay(&mut list, p(28, 30, Stale, "a"));
    assert_eq!(list[1], p(28, 40, Stale, "a"));
    overlay(&mut list, p(25, 28, Stale, "a"));
    assert_eq!(list, vec![p(10, 40, Stale, "a"), p(50, 60, Partial, "b")]);

    // Touching but different in state or reason: not joined.
    overlay(&mut list, p(40, 45, Stale, "other"));
    overlay(&mut list, p(45, 50, Partial, "a"));
    assert_eq!(
        list,
        vec![p(10, 40, Stale, "a"), p(40, 45, Stale, "other"), p(45, 50, Partial, "a"), p(50, 60, Partial, "b")]
    );
}

#[test]
fn overlay_lets_the_more_severe_state_win_and_the_first_reason_on_a_tie() {
    // Less severe over more severe: only the uncovered parts are added.
    let mut list = vec![p(20, 30, Unavailable, "u")];
    overlay(&mut list, p(10, 40, Stale, "s"));
    assert_eq!(list, vec![p(10, 20, Stale, "s"), p(20, 30, Unavailable, "u"), p(30, 40, Stale, "s")]);

    // More severe over less severe, in the middle: the old one is split.
    let mut list = vec![p(10, 40, Partial, "p")];
    overlay(&mut list, p(20, 30, Stale, "s"));
    assert_eq!(list, vec![p(10, 20, Partial, "p"), p(20, 30, Stale, "s"), p(30, 40, Partial, "p")]);

    // More severe covering everything.
    let mut list = vec![p(10, 20, Partial, "p"), p(25, 30, Stale, "s")];
    overlay(&mut list, p(0, 50, IntegrityUnverified, "i"));
    assert_eq!(list, vec![p(0, 50, IntegrityUnverified, "i")]);

    // Entirely inside a more severe one: nothing changes.
    let mut list = vec![p(10, 40, Unavailable, "u")];
    overlay(&mut list, p(20, 30, IntegrityUnverified, "i"));
    assert_eq!(list, vec![p(10, 40, Unavailable, "u")]);

    // Equal severity, other reason: what was recorded first stays.
    let mut list = vec![p(20, 30, Stale, "first")];
    overlay(&mut list, p(10, 40, Stale, "second"));
    assert_eq!(list, vec![p(10, 20, Stale, "second"), p(20, 30, Stale, "first"), p(30, 40, Stale, "second")]);

    // Partial overlaps at both ends, over a mixture.
    let mut list = vec![p(0, 15, Partial, "p"), p(20, 30, Unavailable, "u"), p(35, 50, Partial, "q")];
    overlay(&mut list, p(10, 40, Stale, "s"));
    assert_eq!(
        list,
        vec![
            p(0, 10, Partial, "p"),
            p(10, 20, Stale, "s"),
            p(20, 30, Unavailable, "u"),
            p(30, 40, Stale, "s"),
            p(40, 50, Partial, "q"),
        ]
    );

    // The full order of severity.
    let order = [Partial, Stale, IntegrityUnverified, Unavailable];
    assert_eq!(severity(Working), 0);
    for (i, weaker) in order.iter().enumerate() {
        assert!(severity(*weaker) > 0);
        for stronger in &order[i + 1..] {
            let mut list = vec![p(0, 10, *weaker, "w")];
            overlay(&mut list, p(0, 10, *stronger, "s"));
            assert_eq!(list, vec![p(0, 10, *stronger, "s")], "{stronger:?} over {weaker:?}");
            overlay(&mut list, p(0, 10, *weaker, "w"));
            assert_eq!(list, vec![p(0, 10, *stronger, "s")], "{weaker:?} over {stronger:?}");
        }
    }
}

// ------------------------------------------------------------------- query

#[test]
fn query_cuts_to_the_range_and_refuses_empty_ranges() {
    let mut log = CoverageLog::new(Some(100), 200);
    log.advance(1_000);
    assert!(log.query(500, 500).is_empty());
    assert!(log.query(600, 500).is_empty());
    assert!(log.detail(CLIP, 600, 500).is_empty());
    assert_eq!(of(&log, CLIP, 150, 160), vec![(150, 160, Unavailable)]);
    assert_eq!(of(&log, CLIP, 0, 50), vec![(0, 50, Unavailable)], "before the horizon");
    assert_eq!(of(&log, CLIP, 999, 5_000), vec![(999, 1_000, Unavailable)]);

    // The whole of time does not overflow anything.
    let all = log.query(i64::MIN, i64::MAX);
    assert_eq!(all, SourceId::ALL.map(|s| span(s, i64::MIN, 1_000, Unavailable)).to_vec());
    assert_eq!(log.detail(KBD, i64::MIN, i64::MAX).len(), 3);
}

#[test]
fn extreme_times_do_not_panic() {
    let mut log = CoverageLog::new(Some(i64::MIN), i64::MAX);
    log.advance(i64::MIN);
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), i64::MAX);
    log.on_gap_closed(&gap(CLIP, i64::MIN, i64::MAX, "stopped"));
    log.on_service_start(Some(i64::MAX), i64::MIN);
    log.on_service_start(None, 0);
    log.advance(i64::MAX);
    for cap in [0, 1, 2, usize::MAX] {
        let spans = log.query_capped(i64::MIN, i64::MAX, cap);
        assert!(spans.iter().all(|s| s.from_utc_ms < s.to_utc_ms));
    }
    assert!(!log.query(i64::MIN, i64::MAX).is_empty());
}

// ---------------------------------------------------------------- capacity

#[test]
fn at_the_limit_the_oldest_spans_go_and_their_time_is_reported_as_unknown() {
    let mut log = CoverageLog::with_cap(None, 0, 3);
    log.on_transition(&change(CLIP, Working, "ok"), 10);
    log.advance(10_000);
    // Three spans fit: [0, 10) from the start-up and two gaps.
    log.on_gap_closed(&gap(CLIP, 100, 200, "etw.session_stopped"));
    log.on_gap_closed(&gap(CLIP, 300, 400, "selftest.overdue"));
    assert_eq!((log.span_count(CLIP), log.evicted_spans(CLIP), log.known_since_utc_ms(CLIP)), (3, 0, 0));
    assert_eq!(
        of(&log, CLIP, 0, 1_000),
        vec![(0, 10, Unavailable), (100, 200, Unavailable), (300, 400, Stale)],
        "between the spans the source worked"
    );

    // The fourth removes the oldest. Everything up to its end is no longer
    // known — and is reported as unavailable, although the answer is the
    // same here because that span was itself "unavailable".
    log.on_gap_closed(&gap(CLIP, 500, 600, "etw.session_stopped"));
    assert_eq!((log.span_count(CLIP), log.evicted_spans(CLIP), log.known_since_utc_ms(CLIP)), (3, 1, 10));

    // The fifth removes [100, 200): now the working time [10, 100) before it
    // is also reported as unavailable, with the honest reason.
    log.on_gap_closed(&gap(CLIP, 700, 800, "etw.session_stopped"));
    assert_eq!((log.span_count(CLIP), log.evicted_spans(CLIP), log.known_since_utc_ms(CLIP)), (3, 2, 200));
    assert_eq!(
        log.detail(CLIP, 0, 1_000),
        vec![
            det(CLIP, 0, 200, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, 300, 400, Stale, "selftest.overdue"),
            det(CLIP, 500, 600, Unavailable, "etw.session_stopped"),
            det(CLIP, 700, 800, Unavailable, "etw.session_stopped"),
        ]
    );
    assert_eq!(of(&log, CLIP, 0, 250), vec![(0, 200, Unavailable)]);

    // What lies before the horizon is not recorded any more; an interval
    // across it is cut.
    log.on_gap_closed(&gap(CLIP, 20, 50, "etw.session_stopped"));
    assert_eq!((log.span_count(CLIP), log.evicted_spans(CLIP)), (3, 2));
    log.on_gap_closed(&gap(CLIP, 150, 250, "selftest.failed"));
    assert_eq!((log.span_count(CLIP), log.evicted_spans(CLIP), log.known_since_utc_ms(CLIP)), (3, 3, 250));
    assert_eq!(
        log.detail(CLIP, 0, 450),
        vec![det(CLIP, 0, 250, Unavailable, HISTORY_UNKNOWN), det(CLIP, 300, 400, Stale, "selftest.overdue")],
        "the span [200, 250) was the oldest and went at once: its time is unknown"
    );

    // Other sources keep their own budget and horizon.
    assert_eq!((log.span_count(KBD), log.evicted_spans(KBD), log.known_since_utc_ms(KBD)), (0, 0, 0));

    // A limit of 0 is treated as 1: the start-up leaves the one span
    // [0, 10) "not running"; closing "not subscribed" at 20 adds [10, 20)
    // with another reason, so [0, 10) goes and the horizon moves to 10.
    let mut tiny = CoverageLog::with_cap(Some(0), 10, 0);
    assert_eq!((tiny.span_count(CLIP), tiny.evicted_spans(CLIP), tiny.known_since_utc_ms(CLIP)), (1, 0, 0));
    tiny.on_transition(&change(CLIP, Working, "ok"), 20);
    assert_eq!((tiny.span_count(CLIP), tiny.evicted_spans(CLIP), tiny.known_since_utc_ms(CLIP)), (1, 1, 10));
    tiny.on_gap_closed(&gap(CLIP, 30, 40, "stopped"));
    assert_eq!((tiny.span_count(CLIP), tiny.evicted_spans(CLIP), tiny.known_since_utc_ms(CLIP)), (1, 2, 20));
    assert_eq!(
        tiny.detail(CLIP, 0, 50),
        vec![det(CLIP, 0, 20, Unavailable, HISTORY_UNKNOWN), det(CLIP, 30, 40, Unavailable, "stopped")]
    );
}

#[test]
fn a_flapping_source_stays_within_the_real_limit() {
    let mut log = CoverageLog::new(None, 0);
    const FLAPS: i64 = 3_000;
    for i in 0..FLAPS {
        // Not working during [10 i, 10 i + 5), working for the next 5 ms.
        log.on_transition(&change(CLIP, Working, "ok"), 10 * i + 5);
        log.on_transition(&change(CLIP, Unavailable, "etw.session_stopped"), 10 * (i + 1));
        assert!(log.span_count(CLIP) <= MAX_SPANS_PER_SOURCE);
    }
    let evicted = FLAPS as usize - MAX_SPANS_PER_SOURCE;
    assert_eq!(log.span_count(CLIP), MAX_SPANS_PER_SOURCE);
    assert_eq!(log.evicted_spans(CLIP), evicted as u64);
    // The horizon is the end of the last span that went.
    let horizon = 10 * (evicted as i64 - 1) + 5;
    assert_eq!(log.known_since_utc_ms(CLIP), horizon);

    // Asked without a limit, the answer is the unknown past and every kept span.
    let exact = log.query_capped(0, 10 * FLAPS, usize::MAX);
    let clip: Vec<&CoverageSpan> = exact.iter().filter(|s| s.source == CLIP).collect();
    assert_eq!(clip.len(), 1 + MAX_SPANS_PER_SOURCE);
    assert_eq!(*clip[0], span(CLIP, 0, horizon, Unavailable));
    assert_eq!(*clip[1], span(CLIP, horizon + 5, horizon + 10, Unavailable));

    // The ordinary query is made coarser: all pauses are 5 ms, so the oldest
    // are bridged, and the answer is never larger than the limit.
    let coarse = of(&log, CLIP, 0, 10 * FLAPS);
    assert_eq!(coarse.len(), MAX_QUERY_SPANS_PER_SOURCE);
    let bridged = (1 + MAX_SPANS_PER_SOURCE - MAX_QUERY_SPANS_PER_SOURCE) as i64;
    assert_eq!(coarse[0], (0, horizon + 10 * bridged, Unavailable));
    assert_eq!(coarse[1], (horizon + 10 * bridged + 5, horizon + 10 * bridged + 10, Unavailable));
    assert_eq!(coarse[coarse.len() - 1], (10 * FLAPS - 10, 10 * FLAPS - 5, Unavailable));
    // A source without history is not affected.
    assert_eq!(of(&log, KBD, 0, 10 * FLAPS), vec![(0, 10 * FLAPS, Unavailable)]);
}

#[test]
fn a_full_answer_fits_well_inside_a_frame() {
    // The longest span the wire format allows.
    let longest = CoverageSpan {
        source: SourceId::ProcessExecution,
        from_utc_ms: -(MAX_SAFE_JSON_INT as i64),
        to_utc_ms: -(MAX_SAFE_JSON_INT as i64),
        state: IntegrityUnverified,
    };
    for source in SourceId::ALL {
        for state in [Working, Partial, Stale, Unavailable, IntegrityUnverified] {
            let other = CoverageSpan { source, state, ..longest };
            assert!(serde_json::to_string(&other).unwrap().len() <= serde_json::to_string(&longest).unwrap().len());
        }
    }
    let one = serde_json::to_string(&longest).unwrap().len();
    assert!(one <= 128);
    // Even the full fourteen-source answer stays below a quarter frame,
    // leaving the remaining space for the activity buckets and envelope.
    let widest = CoverageSpan { from_utc_ms: i64::MIN, to_utc_ms: i64::MIN, ..longest };
    assert!(serde_json::to_string(&widest).unwrap().len() <= 134);
    assert_eq!(SourceId::ALL.len(), 14);
    for span in [longest, widest] {
        let full = vec![span; SourceId::ALL.len() * MAX_QUERY_SPANS_PER_SOURCE];
        let encoded = serde_json::to_string(&full).unwrap().len();
        assert!(encoded < r13_model::MAX_FRAME_BYTES / 4, "{encoded} bytes");
        assert!(r13_model::MAX_FRAME_BYTES - encoded > r13_model::MAX_FRAME_BYTES * 3 / 4);
    }
}

// --------------------------------------------------------------- coarsening

#[test]
fn coarsening_bridges_the_shortest_pauses_first_and_keeps_the_worse_state() {
    let spans = vec![
        span(CLIP, 0, 10, Partial),
        span(CLIP, 10, 20, Stale),       // pause 0 before
        span(CLIP, 50, 60, Partial),     // pause 30
        span(CLIP, 65, 70, Unavailable), // pause 5
        span(CLIP, 170, 180, Partial),   // pause 100
    ];
    assert_eq!(coarsen(spans.clone(), 5), spans);
    assert_eq!(coarsen(spans.clone(), 9), spans);
    // One too many: the pause of zero goes first — a state is lost, no
    // working time is.
    assert_eq!(
        coarsen(spans.clone(), 4),
        vec![
            span(CLIP, 0, 20, Stale),
            span(CLIP, 50, 60, Partial),
            span(CLIP, 65, 70, Unavailable),
            span(CLIP, 170, 180, Partial),
        ]
    );
    // Then the 5 ms pause, then the 30 ms one.
    assert_eq!(
        coarsen(spans.clone(), 3),
        vec![span(CLIP, 0, 20, Stale), span(CLIP, 50, 70, Unavailable), span(CLIP, 170, 180, Partial)]
    );
    assert_eq!(coarsen(spans.clone(), 2), vec![span(CLIP, 0, 70, Unavailable), span(CLIP, 170, 180, Partial)]);
    assert_eq!(coarsen(spans.clone(), 1), vec![span(CLIP, 0, 180, Unavailable)]);
    assert_eq!(coarsen(spans.clone(), 0), vec![span(CLIP, 0, 180, Unavailable)], "0 is treated as 1");
    assert_eq!(coarsen(Vec::new(), 1), Vec::new());

    // Equal pauses: the older one is bridged.
    let even = vec![span(CLIP, 0, 10, Stale), span(CLIP, 20, 30, Stale), span(CLIP, 40, 50, Stale)];
    assert_eq!(coarsen(even, 2), vec![span(CLIP, 0, 30, Stale), span(CLIP, 40, 50, Stale)]);

    // Bridging may make neighbours agree; they are then joined, and the
    // answer has fewer spans than the limit. Of the two pauses of zero only
    // the older one is bridged: [0, 20) becomes unavailable and then touches
    // the unavailable [20, 30).
    let touching = vec![
        span(CLIP, 0, 10, Unavailable),
        span(CLIP, 10, 20, Stale),
        span(CLIP, 20, 30, Unavailable),
        span(CLIP, 100, 110, Stale),
        span(CLIP, 300, 310, Stale),
    ];
    assert_eq!(
        coarsen(touching, 4),
        vec![span(CLIP, 0, 30, Unavailable), span(CLIP, 100, 110, Stale), span(CLIP, 300, 310, Stale)]
    );
}

#[test]
fn query_capped_limits_every_source_separately() {
    let mut log = CoverageLog::new(None, 0);
    for source in [CLIP, KBD] {
        log.on_transition(&change(source, Working, "ok"), 10);
    }
    log.advance(10_000);
    for i in 0..10 {
        log.on_gap_closed(&gap(CLIP, 100 + 100 * i, 150 + 100 * i, "stopped"));
    }
    log.on_gap_closed(&gap(KBD, 100, 150, "stopped"));
    let exact = log.query(0, 10_000);
    assert_eq!(exact.iter().filter(|s| s.source == CLIP).count(), 11);
    let coarse = log.query_capped(0, 10_000, 3);
    assert_eq!(coarse.iter().filter(|s| s.source == CLIP).count(), 3);
    assert_eq!(coarse.iter().filter(|s| s.source == KBD).count(), 2, "KBD was within the limit: untouched");
    assert_eq!(coarse.iter().filter(|s| s.source == WFP).count(), 1);
    // The first pause (90 ms) is longer than the others (50 ms): it survives.
    assert_eq!(coarse[0], span(CLIP, 0, 10, Unavailable));
    assert_eq!(coarse[1].from_utc_ms, 100);
}

// ------------------------------------------------------------ clock set back

#[test]
fn a_clock_set_back_during_an_outage_loses_nothing() {
    let mut log = CoverageLog::new(None, 1_000);
    log.advance(2_000);
    // The wall clock jumps back by 500 ms.
    log.advance(1_500);
    assert_eq!(log.now_utc_ms(), 1_500);
    assert_eq!(of(&log, CLIP, 0, 5_000), vec![(0, 2_000, Unavailable)], "the time up to 2000 was lived and stays");
    assert_eq!(log.span_count(CLIP), 1);
    log.advance(1_800);
    assert_eq!(of(&log, CLIP, 0, 5_000), vec![(0, 2_000, Unavailable)]);
    log.advance(2_500);
    assert_eq!(of(&log, CLIP, 0, 5_000), vec![(0, 2_500, Unavailable)]);
    assert_eq!(log.span_count(CLIP), 1, "the same state and reason: one span");
}

#[test]
fn an_instant_lived_twice_shows_the_worse_of_its_two_states() {
    // CLIP worked from 10 to 1000 …
    let mut log = clip_working();
    log.advance(1_000);
    // … the clock is set back to 400 and, in the repeated time, the source
    // is stale from 400 to 600.
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 400);
    assert_eq!(log.now_utc_ms(), 400);
    log.on_transition(&change(CLIP, Working, "ok"), 600);
    log.advance(2_000);
    assert_eq!(of(&log, CLIP, 0, 5_000), vec![(0, 10, Unavailable), (400, 600, Stale)]);
    // The sources that were not observing all along are unaffected.
    assert_eq!(of(&log, KBD, 0, 5_000), vec![(0, 2_000, Unavailable)]);

    // The other way round: stale the first time, working the second.
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 400);
    log.on_transition(&change(CLIP, Working, "ok"), 600);
    log.advance(1_000);
    log.advance(300);
    log.advance(2_000);
    assert_eq!(of(&log, CLIP, 0, 5_000), vec![(0, 10, Unavailable), (400, 600, Stale)]);
}

#[test]
fn an_open_interval_that_began_after_the_new_time_continues_from_it() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Partial, "events_lost"), 500);
    log.advance(800);
    // Back to 300: [500, 800) was lived and is kept; the source is still
    // partial, so the open interval now starts at 300.
    log.advance(300);
    assert_eq!(log.detail(CLIP, 50, 5_000), vec![det(CLIP, 500, 800, Partial, "events_lost")]);
    log.advance(400);
    assert_eq!(
        log.detail(CLIP, 50, 5_000),
        vec![det(CLIP, 300, 400, Partial, "events_lost"), det(CLIP, 500, 800, Partial, "events_lost")]
    );
    log.advance(900);
    assert_eq!(log.detail(CLIP, 50, 5_000), vec![det(CLIP, 300, 900, Partial, "events_lost")]);
    log.on_transition(&change(CLIP, Working, "ok"), 950);
    log.advance(5_000);
    assert_eq!(log.detail(CLIP, 50, 5_000), vec![det(CLIP, 300, 950, Partial, "events_lost")]);
    assert_eq!(log.span_count(CLIP), 2);
}

#[test]
fn a_transition_reported_with_an_earlier_time_is_a_clock_step_for_every_source() {
    let mut log = clip_working();
    log.on_transition(&change(KBD, Working, "ok"), 20);
    log.on_transition(&change(KBD, Stale, "selftest.overdue"), 700);
    log.advance(1_000);
    // CLIP fails "at 200" by the wall clock.
    log.on_transition(&change(CLIP, Unavailable, "etw.session_stopped"), 200);
    // KBD's stale interval [700, 1000) was lived and is kept; it continues from 200.
    log.advance(250);
    assert_eq!(of(&log, KBD, 50, 5_000), vec![(200, 250, Stale), (700, 1_000, Stale)]);
    assert_eq!(of(&log, CLIP, 50, 5_000), vec![(200, 250, Unavailable)]);
}

// ---------------------------------------------------------------- replaying

#[test]
fn a_later_service_start_closes_what_was_open_and_adds_the_not_running_interval() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 500);
    // The run ended some time after its last record at 700; the next began at 900.
    log.on_service_start(Some(700), 900);
    log.advance(1_000);
    assert_eq!(log.now_utc_ms(), 1_000);
    assert_eq!(
        log.detail(CLIP, 0, 5_000),
        vec![
            det(CLIP, 0, 10, Unavailable, "not_subscribed"),
            det(CLIP, 500, 700, Stale, "selftest.overdue"),
            det(CLIP, 700, 900, Unavailable, "service.not_running"),
            det(CLIP, 900, 1_000, Unavailable, "not_subscribed"),
        ]
    );
    assert_eq!(
        log.detail(KBD, 0, 5_000),
        vec![
            det(KBD, 0, 700, Unavailable, "not_subscribed"),
            det(KBD, 700, 900, Unavailable, "service.not_running"),
            det(KBD, 900, 1_000, Unavailable, "not_subscribed"),
        ]
    );
    assert_eq!(log.known_since_utc_ms(CLIP), 0, "the horizon does not move");

    // Without a last record time the last input stands in for it.
    let mut log = clip_working();
    log.advance(300);
    log.on_service_start(None, 450);
    assert_eq!(log.detail(CLIP, 100, 5_000), vec![det(CLIP, 300, 450, Unavailable, "service.not_running")]);

    // A last record older than what the log already heard does not shorten
    // an open interval; a start "before" now adds no not-running interval.
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 500);
    log.advance(800);
    log.on_service_start(Some(600), 550);
    log.advance(560);
    assert_eq!(
        log.detail(CLIP, 100, 5_000),
        vec![det(CLIP, 500, 550, Stale, "selftest.overdue"), det(CLIP, 550, 560, Unavailable, "not_subscribed")]
            .into_iter()
            .chain([det(CLIP, 560, 800, Stale, "selftest.overdue")])
            .collect::<Vec<_>>()
    );
}

#[test]
fn journal_observations_feed_the_log_like_the_events_they_were_made_from() {
    let mut from_events = clip_working();
    let mut from_journal = clip_working();

    let stale = change(CLIP, Stale, "selftest.overdue");
    let back = change(CLIP, Working, "ok");
    let closed = gap(CLIP, 300, 600, "selftest.overdue");

    from_events.on_transition(&stale, 500);
    from_events.on_transition(&back, 600);
    from_events.on_event(&HealthEvent::GapClosed(closed.clone()), 600);
    from_events.advance(700);

    assert!(from_journal.on_observation(&stale.to_observation_kind(), 500));
    assert!(from_journal.on_observation(&back.to_observation_kind(), 600));
    assert!(from_journal.on_observation(&closed.to_observation_kind(), 600));
    // Any other observation only tells the time, the inbound-traffic kinds
    // of model v4 included: they are facts about traffic, not about health.
    assert!(!from_journal.on_observation(&ObservationKind::SelfTest { source: CLIP, passed: true }, 650));
    let scan = ObservationKind::PortScan {
        remote_address: "203.0.113.7".into(),
        scope: r13_model::NetScope::Internet,
        protocols: vec![6],
        local_ports: vec![445],
        port_sweep: None,
        scanner: Some(r13_model::ScannerFinding { failed: 4, succeeded: 0, span_ms: 10 }),
    };
    assert!(!from_journal.on_observation(&scan, 660));
    let summary = ObservationKind::InboundSummary {
        from_utc_ms: 0,
        to_utc_ms: 60_000,
        drops: 1,
        remotes: 1,
        lan_drops: 0,
        internet_drops: 1,
        scan_prevention_drops: 1,
        firewall_drops: 0,
        suppressed_alerts: 0,
        reply_shaped_drops: 0,
    };
    assert!(!from_journal.on_observation(&summary, 700));

    assert_eq!(from_journal.now_utc_ms(), 700);
    for source in SourceId::ALL {
        assert_eq!(from_journal.detail(source, 0, 5_000), from_events.detail(source, 0, 5_000));
    }
    assert_eq!(from_events.detail(CLIP, 100, 5_000), vec![det(CLIP, 300, 600, Stale, "selftest.overdue")]);
}

#[test]
fn an_unclean_end_of_the_previous_run_gives_the_downtime_its_own_reason() {
    let log = CoverageLog::after_run(Some(1_000), 5_000, false);
    assert_eq!(
        log.detail(CLIP, 0, 5_000),
        vec![
            det(CLIP, 0, 1_000, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, 1_000, 5_000, Unavailable, "service.unclean_stop")
        ]
    );
    // The state is the same as for a clean stop: only the reason differs.
    assert_eq!(log.query(0, 5_000), CoverageLog::new(Some(1_000), 5_000).query(0, 5_000));

    let mut log = clip_working();
    log.advance(300);
    log.on_service_start_after(Some(300), 450, false);
    assert_eq!(log.detail(CLIP, 100, 450), vec![det(CLIP, 300, 450, Unavailable, "service.unclean_stop")]);
    log.on_service_start_after(Some(500), 600, true);
    assert_eq!(
        log.detail(CLIP, 450, 600),
        vec![
            det(CLIP, 450, 500, Unavailable, "not_subscribed"),
            det(CLIP, 500, 600, Unavailable, "service.not_running")
        ]
    );
}

#[test]
fn after_open_takes_the_end_of_the_previous_run_from_the_journal() {
    use crate::store::testdir::TestDir;
    use crate::store::{Config, JournalWriter};
    use r13_model::{BootId, RecordBody};

    let dir = TestDir::new("coverage_after_open_unclean");
    let config = Config::new(BootId("boot-1".to_string()), 7);
    let (mut writer, _) = JournalWriter::open(dir.path(), config.clone()).unwrap();
    let start = RecordBody::ServiceStart {
        version: "0.1.0".to_string(),
        previous_run_closed_cleanly: true,
        gap_from_utc_ms: None,
        reason: None,
    };
    writer.append(start, Timestamp::new(1_000, 1), 1).unwrap();
    // No ServiceStop: the run ended uncleanly.
    drop(writer);
    let (_writer, report) = JournalWriter::open(dir.path(), config).unwrap();
    assert!(!report.previous_run_closed_cleanly);
    let log = CoverageLog::after_open(&report, 9_000);
    assert_eq!(log.detail(KBD, 1_000, 9_000), vec![det(KBD, 1_000, 9_000, Unavailable, "service.unclean_stop")]);
}

#[test]
fn forget_before_raises_the_horizon_and_cuts_what_reaches_across() {
    let mut log = clip_working();
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 100);
    log.on_transition(&change(CLIP, Working, "ok"), 200);
    log.on_transition(&change(CLIP, Partial, "etw.events_lost"), 300);
    log.on_transition(&change(CLIP, Working, "ok"), 400);
    log.on_transition(&change(CLIP, Stale, "selftest.overdue"), 500);
    log.advance(700);
    assert_eq!(log.span_count(CLIP), 3);

    log.forget_before(350);
    assert_eq!(log.known_since_utc_ms(CLIP), 350);
    assert_eq!(log.known_since_utc_ms(KBD), 350);
    assert_eq!(log.span_count(CLIP), 1, "the spans that ended before the cut are gone");
    assert_eq!(
        log.detail(CLIP, 0, 700),
        vec![
            det(CLIP, 0, 350, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, 350, 400, Partial, "etw.events_lost"),
            det(CLIP, 500, 700, Stale, "selftest.overdue"),
        ]
    );
    // KBD never subscribed: its open interval now begins at the cut.
    assert_eq!(
        log.detail(KBD, 0, 700),
        vec![det(KBD, 0, 350, Unavailable, HISTORY_UNKNOWN), det(KBD, 350, 700, Unavailable, "not_subscribed")]
    );

    // Never lowered; an open interval that began later is left alone.
    log.forget_before(100);
    assert_eq!(log.known_since_utc_ms(CLIP), 350);
    log.forget_before(600);
    assert_eq!(
        log.detail(CLIP, 0, 700),
        vec![det(CLIP, 0, 600, Unavailable, HISTORY_UNKNOWN), det(CLIP, 600, 700, Stale, "selftest.overdue")]
    );
    assert_eq!(log.now_utc_ms(), 700, "now is left alone");
}

// ---------------------------------------------------------- rebuilding (G)

fn rec(seq: u64, at: i64, body: r13_model::RecordBody) -> r13_model::JournalRecord {
    r13_model::JournalRecord {
        schema: r13_model::JOURNAL_SCHEMA,
        seq,
        boot: r13_model::BootId("boot".to_string()),
        generation: 1,
        at: Timestamp::new(at, seq),
        policy_version: 1,
        body,
        prev: r13_model::GENESIS_HASH.to_string(),
        hash: r13_model::GENESIS_HASH.to_string(),
    }
}

fn obs_rec(seq: u64, at: i64, source: SourceId, kind: ObservationKind) -> r13_model::JournalRecord {
    let observation =
        r13_model::Observation { at: Timestamp::new(at, seq), source, evidence: r13_model::Evidence::Derived, kind };
    rec(
        seq,
        at,
        r13_model::RecordBody::Observation { observation, app: None, session: None, verdict: None, risk: None },
    )
}

fn start_rec(seq: u64, at: i64, clean: bool) -> r13_model::JournalRecord {
    rec(
        seq,
        at,
        r13_model::RecordBody::ServiceStart {
            version: "0.1.0".to_string(),
            previous_run_closed_cleanly: clean,
            gap_from_utc_ms: None,
            reason: None,
        },
    )
}

fn other_rec(seq: u64, at: i64) -> r13_model::JournalRecord {
    rec(seq, at, r13_model::RecordBody::Checkpoint { records: seq - 1, head: r13_model::GENESIS_HASH.to_string() })
}

#[test]
fn a_replay_of_the_journal_rebuilds_the_log_the_earlier_runs_had() {
    // The live log of two runs, fed from the monitor's events.
    let mut live = CoverageLog::new(None, 1_000);
    let clip_up = change(CLIP, Working, "ok");
    let kbd_up = change(KBD, Working, "ok");
    let stale = change(CLIP, Stale, "selftest.overdue");
    let lossy = change(KBD, Partial, "etw.events_lost");
    let outage = gap(CLIP, 4_000, 6_000, "selftest.overdue");
    let loss = gap(KBD, 6_500, 7_000, "etw.events_lost");
    live.on_transition(&clip_up, 1_100);
    live.on_transition(&kbd_up, 1_100);
    live.on_transition(&stale, 5_000);
    live.on_transition(&clip_up, 6_000);
    live.on_gap_closed(&outage);
    live.on_transition(&lossy, 7_000);
    live.on_gap_closed(&loss);
    live.on_transition(&kbd_up, 8_000);
    live.advance(9_000);
    // The run ended without ServiceStop; the second ran cleanly from 20 000 to 30 000.
    live.on_service_start_after(Some(9_000), 20_000, false);
    live.on_transition(&clip_up, 20_100);
    live.advance(30_000);
    live.on_service_start_after(Some(30_000), 40_000, true);

    // The same runs as the journal holds them.
    let journal = [
        start_rec(1, 1_000, true),
        obs_rec(2, 1_100, CLIP, clip_up.to_observation_kind()),
        obs_rec(3, 1_100, KBD, kbd_up.to_observation_kind()),
        obs_rec(4, 5_000, CLIP, stale.to_observation_kind()),
        obs_rec(5, 6_000, CLIP, clip_up.to_observation_kind()),
        obs_rec(6, 6_000, CLIP, outage.to_observation_kind()),
        obs_rec(7, 7_000, KBD, lossy.to_observation_kind()),
        obs_rec(8, 7_000, KBD, loss.to_observation_kind()),
        obs_rec(9, 8_000, KBD, kbd_up.to_observation_kind()),
        other_rec(10, 9_000),
        start_rec(11, 20_000, false),
        obs_rec(12, 20_100, CLIP, clip_up.to_observation_kind()),
        rec(13, 30_000, r13_model::RecordBody::ServiceStop { reason: "service.stop_requested".to_string() }),
    ];
    let mut replay = CoverageReplay::new();
    for record in &journal {
        replay.on_record(record);
    }
    let (rebuilt, summary) = replay.finish(Some(30_000), true, 40_000);
    assert_eq!(summary, RebuildSummary { runs: 2, records: 9, known_since_utc_ms: 1_000 });
    for source in SourceId::ALL {
        assert_eq!(rebuilt.detail(source, 0, 40_000), live.detail(source, 0, 40_000), "{source:?}");
    }
    assert_eq!(rebuilt.query(0, 40_000), live.query(0, 40_000));
    // The earlier runs are history, not "not observed": the clipboard sensor
    // worked between its outages, and the downtimes carry their reasons.
    assert_eq!(
        rebuilt.detail(CLIP, 0, 40_000),
        vec![
            det(CLIP, 0, 1_000, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, 1_000, 1_100, Unavailable, "not_subscribed"),
            det(CLIP, 4_000, 6_000, Stale, "selftest.overdue"),
            det(CLIP, 9_000, 20_000, Unavailable, "service.unclean_stop"),
            det(CLIP, 20_000, 20_100, Unavailable, "not_subscribed"),
            det(CLIP, 30_000, 40_000, Unavailable, "service.not_running"),
        ]
    );
    assert_eq!(of(&rebuilt, KBD, 6_000, 9_000), vec![(6_500, 8_000, Partial)]);
}

#[test]
fn a_replay_keeps_the_last_day_and_says_how_much_it_knows() {
    let day = REBUILD_WINDOW_MS;
    let t1 = 10 * day;
    let journal = [
        start_rec(1, t1 - 2 * day, true),
        obs_rec(2, t1 - 2 * day + 10, CLIP, change(CLIP, Working, "ok").to_observation_kind()),
        obs_rec(3, t1 - day - 100, CLIP, change(CLIP, Stale, "selftest.overdue").to_observation_kind()),
        obs_rec(4, t1 - day + 100, CLIP, change(CLIP, Working, "ok").to_observation_kind()),
        other_rec(5, t1 - 1_000),
    ];
    let mut replay = CoverageReplay::new();
    for record in &journal {
        replay.on_record(record);
    }
    let (log, summary) = replay.finish(Some(t1 - 1_000), true, t1);
    assert_eq!(summary.known_since_utc_ms, t1 - day);
    assert_eq!(summary.runs, 1);
    assert_eq!(
        log.detail(CLIP, t1 - 3 * day, t1),
        vec![
            det(CLIP, t1 - 3 * day, t1 - day, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, t1 - day, t1 - day + 100, Stale, "selftest.overdue"),
            det(CLIP, t1 - 1_000, t1, Unavailable, "service.not_running"),
        ]
    );
}

#[test]
fn a_replay_without_a_start_record_is_rule_b_and_ignores_what_came_before_the_first_start() {
    // A pruned journal whose first retained records belong to a run whose
    // start was removed: the states of that run are not known.
    let journal =
        [obs_rec(41, 500, CLIP, change(CLIP, Stale, "selftest.overdue").to_observation_kind()), other_rec(42, 800)];
    let mut replay = CoverageReplay::new();
    for record in &journal {
        replay.on_record(record);
    }
    let (log, summary) = replay.clone().finish(Some(800), false, 2_000);
    assert_eq!(summary, RebuildSummary { runs: 0, records: 0, known_since_utc_ms: 800 });
    let plain = CoverageLog::after_run(Some(800), 2_000, false);
    for source in SourceId::ALL {
        assert_eq!(log.detail(source, 0, 3_000), plain.detail(source, 0, 3_000));
    }

    // A start after them: the time from the record before it is the downtime,
    // and nothing before that record is known.
    replay.on_record(&start_rec(43, 1_000, true));
    replay.on_record(&obs_rec(44, 1_100, CLIP, change(CLIP, Working, "ok").to_observation_kind()));
    let (log, summary) = replay.finish(Some(1_100), true, 2_000);
    assert_eq!(summary, RebuildSummary { runs: 1, records: 1, known_since_utc_ms: 800 });
    assert_eq!(
        log.detail(CLIP, 0, 2_000),
        vec![
            det(CLIP, 0, 800, Unavailable, HISTORY_UNKNOWN),
            det(CLIP, 800, 1_000, Unavailable, "service.not_running"),
            det(CLIP, 1_000, 1_100, Unavailable, "not_subscribed"),
            det(CLIP, 1_100, 2_000, Unavailable, "service.not_running"),
        ]
    );
}

// ------------------------------------------------------------ reason codes

#[test]
fn the_codes_of_this_module_are_in_the_model_vocabulary() {
    for code in COVERAGE_REASONS {
        assert!(reason::ALL.contains(&code), "{code} is not in r13_model::reason::ALL");
    }
    // The model owns the code since model v3.
    assert_eq!(HISTORY_UNKNOWN, reason::COVERAGE_HISTORY_UNKNOWN);
    assert_eq!(HISTORY_UNKNOWN, "coverage.history_unknown");
    // The log itself emits exactly these.
    let log = CoverageLog::new(Some(0), 10);
    let mut seen: Vec<String> = log.detail(CLIP, -5, 20).into_iter().map(|d| d.reason).collect();
    let mut later = log.clone();
    later.advance(15);
    seen.extend(later.detail(CLIP, 10, 20).into_iter().map(|d| d.reason));
    assert_eq!(seen, [HISTORY_UNKNOWN, "service.not_running", "not_subscribed"]);
    assert!(seen.iter().all(|code| COVERAGE_REASONS.contains(&code.as_str())));
}

// ------------------------------------------------- differential, randomised

/// The reference: one state per millisecond of a small universe, written
/// without any interval arithmetic.
const UNIVERSE: i64 = 64;
const REASONS: [&str; 5] = ["etw.session_stopped", "selftest.overdue", "selftest.failed", "events_lost", "kbd.flag"];
const STATES: [SourceState; 5] = [Working, Partial, Stale, Unavailable, IntegrityUnverified];

type Mark = Option<(SourceState, &'static str)>;

#[derive(Clone)]
struct RefSource {
    known_since: i64,
    marks: Vec<Mark>,
    open: Option<(i64, SourceState, &'static str)>,
}

fn stronger(state: SourceState, than: Mark) -> bool {
    than.is_none_or(|(old, _)| severity(state) > severity(old))
}

/// Maximal runs of equal values, as `(from, to, value)`.
fn runs<T: Copy + PartialEq>(values: &[Option<T>], offset: i64) -> Vec<(i64, i64, T)> {
    let mut out: Vec<(i64, i64, T)> = Vec::new();
    for (i, value) in values.iter().enumerate() {
        let at = offset + i as i64;
        let Some(value) = value else { continue };
        match out.last_mut() {
            Some(last) if last.1 == at && last.2 == *value => last.1 = at + 1,
            _ => out.push((at, at + 1, *value)),
        }
    }
    out
}

impl RefSource {
    fn mark(&mut self, from: i64, to: i64, state: SourceState, why: &'static str, cap: usize) {
        if state != Working {
            for ms in from.max(self.known_since).max(0)..to.min(UNIVERSE) {
                let slot = &mut self.marks[ms as usize];
                if stronger(state, *slot) {
                    *slot = Some((state, why));
                }
            }
        }
        loop {
            let kept = runs(&self.marks, 0);
            if kept.len() <= cap {
                break;
            }
            let (from, to, _) = kept[0];
            for ms in from..to {
                self.marks[ms as usize] = None;
            }
            self.known_since = self.known_since.max(to);
        }
    }

    fn at(&self, ms: i64, now: i64) -> Mark {
        let mut value =
            if ms < self.known_since { Some((Unavailable, HISTORY_UNKNOWN)) } else { self.marks[ms as usize] };
        if let Some((from, state, why)) = self.open
            && from <= ms
            && ms < now
            && stronger(state, value)
        {
            value = Some((state, why));
        }
        value
    }
}

struct Reference {
    now: i64,
    cap: usize,
    sources: Vec<RefSource>,
}

impl Reference {
    fn new(t0: Option<i64>, t1: i64, cap: usize) -> Self {
        let known_since = t0.map_or(t1, |t0| t0.min(t1));
        let source = RefSource { known_since, marks: vec![None; UNIVERSE as usize], open: None };
        let mut reference = Self { now: t1, cap, sources: vec![source; SourceId::ALL.len()] };
        reference.service_start(t0, t1);
        reference
    }

    fn service_start(&mut self, t0: Option<i64>, t1: i64) {
        let t0 = t0.unwrap_or(self.now);
        let closed_at = t0.max(self.now);
        for source in &mut self.sources {
            if let Some((from, state, why)) = source.open.take() {
                source.mark(from, closed_at, state, why, self.cap);
            }
            source.mark(t0, t1, Unavailable, "service.not_running", self.cap);
            source.open = Some((t1, Unavailable, "not_subscribed"));
        }
        self.now = t1;
    }

    fn time(&mut self, t: i64) {
        if t < self.now {
            for source in &mut self.sources {
                if let Some((from, state, why)) = source.open {
                    source.mark(from, self.now, state, why, self.cap);
                    source.open = Some((from.min(t), state, why));
                }
            }
        }
        self.now = t;
    }

    fn transition(&mut self, source: SourceId, to: SourceState, why: &'static str, t: i64) {
        self.time(t);
        let cap = self.cap;
        let source = &mut self.sources[source.index()];
        if to != Working && source.open.is_some_and(|(_, state, old)| state == to && old == why) {
            return;
        }
        if let Some((from, state, old)) = source.open.take() {
            source.mark(from, t, state, old, cap);
        }
        if to != Working {
            source.open = Some((t, to, why));
        }
    }

    fn gap(&mut self, source: SourceId, from: i64, to: i64, why: &'static str) {
        let cap = self.cap;
        self.sources[source.index()].mark(from, to, gap_state(why), why, cap);
    }

    fn detail(&self, source: SourceId, from: i64, to: i64) -> Vec<CoverageDetail> {
        let values: Vec<Mark> = (from..to).map(|ms| self.sources[source.index()].at(ms, self.now)).collect();
        runs(&values, from).into_iter().map(|(a, b, (state, why))| det(source, a, b, state, why)).collect()
    }

    fn query(&self, from: i64, to: i64) -> Vec<CoverageSpan> {
        let mut out = Vec::new();
        for source in SourceId::ALL {
            let values: Vec<Option<SourceState>> =
                (from..to).map(|ms| self.sources[source.index()].at(ms, self.now).map(|(state, _)| state)).collect();
            out.extend(runs(&values, from).into_iter().map(|(a, b, state)| span(source, a, b, state)));
        }
        out
    }
}

/// xorshift64*: small, deterministic, good enough to pick test inputs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn time(&mut self) -> i64 {
        self.below(UNIVERSE as u64) as i64
    }
}

/// The state of `source` at `ms` according to `spans`.
fn state_at(spans: &[CoverageSpan], source: SourceId, ms: i64) -> SourceState {
    spans.iter().find(|s| s.source == source && s.from_utc_ms <= ms && ms < s.to_utc_ms).map_or(Working, |s| s.state)
}

fn assert_well_formed(spans: &[CoverageSpan], from: i64, to: i64) {
    for s in spans {
        assert!(from <= s.from_utc_ms && s.from_utc_ms < s.to_utc_ms && s.to_utc_ms <= to, "{s:?} in [{from}, {to})");
        assert_ne!(s.state, Working);
    }
    for pair in spans.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        assert!(a.source.index() <= b.source.index(), "ordered by source");
        if a.source == b.source {
            assert!(a.to_utc_ms <= b.from_utc_ms, "{a:?} and {b:?} overlap or are out of order");
            assert!(a.to_utc_ms < b.from_utc_ms || a.state != b.state, "{a:?} and {b:?} should be one span");
        }
    }
}

#[test]
fn the_log_agrees_with_a_per_millisecond_reference_on_random_histories() {
    let sources = [CLIP, KBD, WFP];
    let mut checks = 0u32;
    for seed in 1..=400u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let cap = [1, 2, 3, 5, 8, 1_000][rng.below(6) as usize];
        let t1 = rng.below(8) as i64;
        let t0 = match rng.below(3) {
            0 => None,
            1 => Some(0),
            _ => Some(rng.below(10) as i64),
        };
        let mut log = CoverageLog::with_cap(t0, t1, cap);
        let mut reference = Reference::new(t0, t1, cap);

        for step in 0..120 {
            // Mostly forward in small steps; sometimes anywhere (a clock step).
            let t = if rng.below(8) == 0 { rng.time() } else { (log.now_utc_ms() + rng.below(3) as i64).min(UNIVERSE) };
            let source = sources[rng.below(3) as usize];
            let why = REASONS[rng.below(5) as usize];
            match rng.below(20) {
                0..=8 => {
                    let to = STATES[rng.below(5) as usize];
                    log.on_transition(&change(source, to, why), t);
                    reference.transition(source, to, why, t);
                }
                9..=13 => {
                    let (a, b) = (rng.time(), rng.time() + 1);
                    log.on_gap_closed(&gap(source, a, b, why));
                    reference.gap(source, a, b, why);
                }
                14..=18 => {
                    log.advance(t);
                    reference.time(t);
                }
                _ => {
                    let from = (rng.below(2) == 0).then(|| rng.time());
                    log.on_service_start(from, t);
                    reference.service_start(from, t);
                }
            }

            let context = format!("seed {seed}, step {step}, cap {cap}");
            assert_eq!(log.now_utc_ms(), reference.now, "{context}");
            for source in SourceId::ALL {
                let expected = &reference.sources[source.index()];
                assert_eq!(log.known_since_utc_ms(source), expected.known_since, "{context}");
                assert_eq!(log.span_count(source), runs(&expected.marks, 0).len(), "{context}");
                assert!(log.span_count(source) <= cap, "{context}");
                assert_eq!(log.detail(source, 0, UNIVERSE), reference.detail(source, 0, UNIVERSE), "{context}");
            }
            let exact = log.query_capped(0, UNIVERSE, usize::MAX);
            assert_eq!(exact, reference.query(0, UNIVERSE), "{context}");
            assert_eq!(log.query(0, UNIVERSE), exact, "{context}: below the limit nothing is made coarser");
            assert_well_formed(&exact, 0, UNIVERSE);

            // A random window gives exactly the cut of the whole.
            let (a, b) = (rng.time(), rng.time());
            let (a, b) = (a.min(b), a.max(b) + 1);
            assert_eq!(log.query_capped(a, b, usize::MAX), reference.query(a, b), "{context}, window [{a}, {b})");
            assert_eq!(log.detail(source, a, b), reference.detail(source, a, b), "{context}, window [{a}, {b})");

            // A coarser answer has at most the asked number of spans per
            // source and never shows a millisecond as better than it was.
            let limit = 1 + rng.below(4) as usize;
            let coarse = log.query_capped(0, UNIVERSE, limit);
            assert_well_formed(&coarse, 0, UNIVERSE);
            for source in SourceId::ALL {
                let count = coarse.iter().filter(|s| s.source == source).count();
                let exact_count = exact.iter().filter(|s| s.source == source).count();
                assert!(count <= limit, "{context}");
                if exact_count <= limit {
                    assert_eq!(count, exact_count, "{context}: within the limit nothing changes");
                }
                for ms in 0..UNIVERSE {
                    assert!(
                        severity(state_at(&coarse, source, ms)) >= severity(state_at(&exact, source, ms)),
                        "{context}: {source:?} at {ms} looks better in the coarse answer"
                    );
                }
            }
            checks += 1;
        }
    }
    assert_eq!(checks, 400 * 120);
}
