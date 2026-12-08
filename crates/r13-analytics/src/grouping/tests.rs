use r13_model::{AppKey, Capability, Decision, Mode, PromptTiming, RiskLevel};

use super::*;

const T0: i64 = 1_796_515_200_000;
const NORMAL: Presentation = Presentation { mode: Mode::Ask, quiet: false };
const QUIET: Presentation = Presentation { mode: Mode::Ask, quiet: true };
const LEARNING: Presentation = Presentation { mode: Mode::Learning, quiet: false };
const TIMINGS: [PromptTiming; 4] =
    [PromptTiming::Before, PromptTiming::After, PromptTiming::Suspicion, PromptTiming::ProtectionProblem];
const LEVELS: [RiskLevel; 3] = [RiskLevel::Info, RiskLevel::Attention, RiskLevel::Suspicious];

/// A suspicious incident of its own key.
fn suspicious(app: u32, at: i64) -> Candidate {
    with(app, Capability::KbdHook, PromptTiming::Suspicion, RiskLevel::Suspicious, at)
}

fn key(n: u32) -> AppKey {
    AppKey::from_path(&format!(r"C:\Apps\app{n}.exe"))
}

fn candidate(app: u32, at: i64) -> Candidate {
    Candidate {
        app: key(app),
        capability: Capability::ClipRead,
        timing: PromptTiming::After,
        level: RiskLevel::Attention,
        at_utc_ms: at,
    }
}

fn with(app: u32, capability: Capability, timing: PromptTiming, level: RiskLevel, at: i64) -> Candidate {
    Candidate { app: key(app), capability, timing, level, at_utc_ms: at }
}

fn is_show(placement: &Placement) -> bool {
    matches!(placement, Placement::ShowNew { .. })
}

fn is_digest(placement: &Placement) -> bool {
    matches!(placement, Placement::Digest { .. })
}

// ---- joining ---------------------------------------------------------------

#[test]
fn first_candidate_is_shown_and_repeats_update_it() {
    let mut g = IncidentGrouper::new();
    let first = g.offer(candidate(1, T0), NORMAL);
    let Placement::ShowNew { incident } = &first else { panic!("{first:?}") };
    assert_eq!(incident.id, 1);
    assert_eq!(incident.count, 1);
    assert!(incident.shown);
    assert_eq!((incident.first_utc_ms, incident.last_utc_ms), (T0, T0));
    assert!(first.interrupts());

    let second = g.offer(candidate(1, T0 + 5_000), NORMAL);
    let Placement::UpdateExisting { incident, count, escalated } = &second else { panic!("{second:?}") };
    assert_eq!(incident.id, 1);
    assert_eq!((*count, incident.count), (2, 2));
    assert!(!escalated);
    assert_eq!((incident.first_utc_ms, incident.last_utc_ms), (T0, T0 + 5_000));
    assert!(!second.interrupts());
    assert_eq!(second.incident().id, 1);

    let third = g.offer(candidate(1, T0 + 9_000), NORMAL);
    assert!(matches!(third, Placement::UpdateExisting { count: 3, .. }));
    assert_eq!(g.len(), 1);
    assert_eq!(g.incident(1).unwrap().count, 3);
    assert!(g.incident(2).is_none());
}

#[test]
fn join_window_is_ten_minutes_from_the_last_occurrence() {
    let mut g = IncidentGrouper::new();
    assert!(is_show(&g.offer(candidate(1, T0), NORMAL)));
    // Exactly ten minutes later still joins; the window slides with each occurrence.
    let at = T0 + JOIN_WINDOW_MS as i64;
    assert!(matches!(g.offer(candidate(1, at), NORMAL), Placement::UpdateExisting { count: 2, .. }));
    let at = at + JOIN_WINDOW_MS as i64;
    assert!(matches!(g.offer(candidate(1, at), NORMAL), Placement::UpdateExisting { count: 3, .. }));
    // One millisecond past the window opens a new incident with a new pop-up.
    let at = at + JOIN_WINDOW_MS as i64 + 1;
    let placement = g.offer(candidate(1, at), NORMAL);
    let Placement::ShowNew { incident } = &placement else { panic!("{placement:?}") };
    assert_eq!((incident.id, incident.count), (2, 1));
    assert_eq!(g.len(), 2);
    // The closed incident keeps its final state.
    assert_eq!(g.incident(1).unwrap().count, 3);
}

#[test]
fn an_incident_that_never_pauses_resurfaces_after_an_hour() {
    let mut g = IncidentGrouper::new();
    let mut shows = Vec::new();
    // One occurrence every five minutes for three hours.
    for step in 0..=36i64 {
        let at = T0 + step * 5 * 60 * 1000;
        if is_show(&g.offer(candidate(1, at), NORMAL)) {
            shows.push(step * 5);
        }
    }
    assert_eq!(shows, [0, 65, 130], "minutes at which a pop-up appeared");
    // Exactly 60 minutes after the first occurrence still joins.
    let mut g = IncidentGrouper::new();
    for step in 0..=12i64 {
        let placement = g.offer(candidate(1, T0 + step * 5 * 60 * 1000), NORMAL);
        assert_eq!(is_show(&placement), step == 0, "step {step}");
    }
    assert_eq!(g.incident(1).unwrap().count, 13);
}

#[test]
fn different_app_capability_or_timing_is_a_different_incident() {
    let mut g = IncidentGrouper::new();
    let base = with(1, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, T0);
    assert!(is_show(&g.offer(base.clone(), NORMAL)));
    let other_app = Candidate { app: key(2), ..base.clone() };
    let other_capability = Candidate { capability: Capability::KbdHook, ..base.clone() };
    let other_timing = Candidate { timing: PromptTiming::Suspicion, ..base.clone() };
    let ids: Vec<u64> = [other_app, other_capability, other_timing]
        .into_iter()
        .map(|c| {
            let placement = g.offer(c, NORMAL);
            assert!(is_show(&placement));
            placement.incident().id
        })
        .collect();
    assert_eq!(ids, [2, 3, 4]);
    // The level is not part of the key.
    let louder = Candidate { level: RiskLevel::Suspicious, ..base };
    assert!(matches!(g.offer(louder, NORMAL), Placement::UpdateExisting { count: 2, escalated: true, .. }));
}

#[test]
fn escalation_is_flagged_and_the_level_never_goes_down() {
    let mut g = IncidentGrouper::new();
    let at = |n: i64| T0 + n * 1000;
    let offer = |g: &mut IncidentGrouper, level, n| {
        g.offer(with(1, Capability::KbdPoll, PromptTiming::Suspicion, level, at(n)), NORMAL)
    };
    assert!(is_show(&offer(&mut g, RiskLevel::Info, 0)));
    let p = offer(&mut g, RiskLevel::Info, 1);
    assert!(matches!(&p, Placement::UpdateExisting { escalated: false, .. }));
    let p = offer(&mut g, RiskLevel::Suspicious, 2);
    assert!(matches!(&p, Placement::UpdateExisting { escalated: true, .. }));
    assert_eq!(p.incident().level, RiskLevel::Suspicious);
    let p = offer(&mut g, RiskLevel::Attention, 3);
    assert!(matches!(&p, Placement::UpdateExisting { escalated: false, .. }));
    assert_eq!(p.incident().level, RiskLevel::Suspicious);
}

// ---- rate limit ---------------------------------------------------------------

#[test]
fn at_most_four_new_popups_per_rolling_minute() {
    let mut g = IncidentGrouper::new();
    for app in 0..4 {
        assert!(is_show(&g.offer(candidate(app, T0 + i64::from(app) * 1000), NORMAL)), "app {app}");
    }
    // The excess goes to the digest ...
    for app in 4..10 {
        let placement = g.offer(candidate(app, T0 + 10_000), NORMAL);
        assert!(is_digest(&placement), "app {app}");
        assert!(!placement.incident().shown);
    }
    // ... also at the last millisecond of the first pop-up's minute.
    assert!(is_digest(&g.offer(candidate(10, T0 + 59_999), NORMAL)));
    // At 60 000 ms the first pop-up has left the window: exactly one slot.
    assert!(is_show(&g.offer(candidate(11, T0 + 60_000), NORMAL)));
    assert!(is_digest(&g.offer(candidate(12, T0 + 60_000), NORMAL)));
    // The second pop-up (T0 + 1000) leaves at T0 + 61 000.
    assert!(is_digest(&g.offer(candidate(13, T0 + 60_999), NORMAL)));
    assert!(is_show(&g.offer(candidate(13, T0 + 61_000), NORMAL)), "the digest incident is promoted");
    assert_eq!(g.digest(i64::MIN).len(), 8);
}

#[test]
fn any_sixty_second_interval_holds_at_most_four_popups() {
    let mut g = IncidentGrouper::new();
    let mut shown_at: Vec<i64> = Vec::new();
    // A new application every 7 s for half an hour.
    for step in 0..260i64 {
        let at = T0 + step * 7_000;
        if is_show(&g.offer(candidate(step as u32, at), NORMAL)) {
            shown_at.push(at);
        }
    }
    assert!(shown_at.len() > 100);
    for (i, start) in shown_at.iter().enumerate() {
        let in_window = shown_at[i..].iter().filter(|at| **at - *start < POPUP_RATE_WINDOW_MS as i64).count();
        assert!(in_window <= MAX_NEW_POPUPS_PER_MINUTE, "{in_window} pop-ups within a minute of {start}");
    }
}

#[test]
fn earlier_low_level_popups_cannot_push_a_suspicious_incident_into_the_digest() {
    for low in [RiskLevel::Info, RiskLevel::Attention] {
        let mut g = IncidentGrouper::new();
        // Four harmless incidents use up the ordinary budget of the minute ...
        for app in 0..4 {
            let c = with(app, Capability::ClipRead, PromptTiming::After, low, T0 + i64::from(app));
            assert!(is_show(&g.offer(c, NORMAL)));
        }
        let fifth = with(4, Capability::ClipRead, PromptTiming::After, low, T0 + 10);
        assert!(is_digest(&g.offer(fifth, NORMAL)), "the ordinary budget is spent");
        // ... and the suspicious incident that follows at once is shown all the same, with every timing.
        for (n, timing) in [PromptTiming::Before, PromptTiming::After, PromptTiming::Suspicion].into_iter().enumerate()
        {
            let c = with(50 + n as u32, Capability::KbdHook, timing, RiskLevel::Suspicious, T0 + 11);
            let placement = g.offer(c, NORMAL);
            assert!(is_show(&placement), "{low:?} then suspicious {timing:?}: {placement:?}");
            assert!(placement.incident().shown);
        }
        assert_eq!(g.digest(i64::MIN).len(), 1, "only the fifth low-level incident waits");
    }
}

#[test]
fn suspicious_popups_have_a_budget_of_their_own_and_count_against_the_ordinary_one() {
    let mut g = IncidentGrouper::new();
    for app in 0..4 {
        assert!(is_show(&g.offer(suspicious(app, T0 + i64::from(app) * 1000), NORMAL)), "app {app}");
    }
    // A fifth suspicious incident within the minute waits: the documented limit.
    assert!(is_digest(&g.offer(suspicious(4, T0 + 10_000), NORMAL)));
    // Lower levels wait as well while the user is being shown four serious things.
    assert!(is_digest(&g.offer(candidate(100, T0 + 10_000), NORMAL)));
    assert!(is_digest(&g.offer(suspicious(5, T0 + 59_999), NORMAL)));
    // At 60 000 ms the first pop-up has left the window: one suspicious slot.
    assert!(is_show(&g.offer(suspicious(6, T0 + 60_000), NORMAL)));
    assert!(is_digest(&g.offer(suspicious(7, T0 + 60_000), NORMAL)));
    assert!(is_digest(&g.offer(candidate(101, T0 + 60_000), NORMAL)), "still four pop-ups in the last minute");
    // A waiting suspicious incident is promoted by its next occurrence once a slot is free.
    let placement = g.offer(suspicious(4, T0 + 61_000), NORMAL);
    let Placement::ShowNew { incident } = &placement else { panic!("{placement:?}") };
    assert_eq!(incident.count, 2);
}

#[test]
fn a_waiting_incident_that_becomes_suspicious_is_promoted() {
    let mut g = IncidentGrouper::new();
    for app in 0..4 {
        assert!(is_show(&g.offer(candidate(app, T0), NORMAL)));
    }
    // The fifth incident of the minute starts at Attention and waits in the digest.
    let waiting = g.offer(candidate(9, T0 + 1), NORMAL);
    assert!(is_digest(&waiting));
    assert!(is_digest(&g.offer(candidate(9, T0 + 2), NORMAL)));
    // Its next occurrence is suspicious: the incident asks as a suspicious one and is shown.
    let louder = Candidate { level: RiskLevel::Suspicious, ..candidate(9, T0 + 3) };
    let placement = g.offer(louder, NORMAL);
    let Placement::ShowNew { incident } = &placement else { panic!("{placement:?}") };
    assert_eq!((incident.id, incident.count, incident.level), (waiting.incident().id, 3, RiskLevel::Suspicious));
    assert!(g.digest(i64::MIN).is_empty());

    // The level of the incident decides, not that of the latest candidate: an incident that was
    // suspicious while it waited is promoted by a low-level repeat.
    let mut g = IncidentGrouper::new();
    assert!(is_digest(&g.offer(suspicious(1, T0), QUIET)));
    for app in 10..14 {
        assert!(is_show(&g.offer(candidate(app, T0 + 1), NORMAL)));
    }
    let repeat = Candidate { level: RiskLevel::Info, ..suspicious(1, T0 + 2) };
    let placement = g.offer(repeat, NORMAL);
    assert!(is_show(&placement), "{placement:?}");
    assert_eq!(placement.incident().level, RiskLevel::Suspicious);
}

#[test]
fn any_minute_holds_at_most_eight_popups_and_four_below_suspicious() {
    let mut g = IncidentGrouper::new();
    let mut shown: Vec<(i64, RiskLevel)> = Vec::new();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut at = T0;
    for step in 0..4000u32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        at += (state % 4_000) as i64;
        let level = LEVELS[(state >> 20) as usize % 3];
        let timing = TIMINGS[(state >> 30) as usize % 3];
        let placement = g.offer(with(step, Capability::ClipRead, timing, level, at), NORMAL);
        if is_show(&placement) {
            shown.push((at, level));
        }
    }
    assert!(shown.len() > 500);
    let mut busiest = (0, 0);
    for (i, (start, _)) in shown.iter().enumerate() {
        let window: Vec<RiskLevel> = shown[i..]
            .iter()
            .take_while(|(at, _)| *at - *start < POPUP_RATE_WINDOW_MS as i64)
            .map(|(_, level)| *level)
            .collect();
        let suspicious = window.iter().filter(|level| **level == RiskLevel::Suspicious).count();
        let lower = window.len() - suspicious;
        assert!(suspicious <= MAX_SUSPICIOUS_POPUPS_PER_MINUTE, "{suspicious} suspicious pop-ups from {start}");
        assert!(lower <= MAX_NEW_POPUPS_PER_MINUTE, "{lower} lower-level pop-ups from {start}");
        busiest = (busiest.0.max(window.len()), busiest.1.max(suspicious));
    }
    assert_eq!(busiest.1, MAX_SUSPICIOUS_POPUPS_PER_MINUTE, "the script reaches the suspicious bound");
    assert!(busiest.0 > MAX_NEW_POPUPS_PER_MINUTE, "and more than four pop-ups in a minute: {busiest:?}");
    assert!(g.budget.recent.len() <= MAX_NEW_POPUPS_PER_MINUTE + MAX_SUSPICIOUS_POPUPS_PER_MINUTE);
}

#[test]
fn updates_do_not_consume_the_popup_budget() {
    let mut g = IncidentGrouper::new();
    assert!(is_show(&g.offer(candidate(1, T0), NORMAL)));
    for n in 1..100 {
        assert!(matches!(g.offer(candidate(1, T0 + n), NORMAL), Placement::UpdateExisting { .. }));
    }
    for app in 2..5 {
        assert!(is_show(&g.offer(candidate(app, T0 + 200), NORMAL)));
    }
    assert!(is_digest(&g.offer(candidate(5, T0 + 201), NORMAL)));
}

// ---- quiet and learning modes -----------------------------------------------

#[test]
fn quiet_mode_sends_everything_to_the_digest_except_protection_problems() {
    let mut g = IncidentGrouper::new();
    for (n, timing) in [PromptTiming::Before, PromptTiming::After, PromptTiming::Suspicion].into_iter().enumerate() {
        let c = with(n as u32, Capability::Net, timing, RiskLevel::Suspicious, T0);
        let placement = g.offer(c, QUIET);
        assert!(is_digest(&placement), "{timing:?}");
        assert!(!placement.incident().shown);
    }
    let problem = with(9, Capability::ClipRead, PromptTiming::ProtectionProblem, RiskLevel::Info, T0);
    assert!(is_show(&g.offer(problem.clone(), QUIET)));
    // Its repeats update the pop-up; they do not open more.
    assert!(matches!(
        g.offer(Candidate { at_utc_ms: T0 + 1, ..problem }, QUIET),
        Placement::UpdateExisting { count: 2, .. }
    ));
    assert_eq!(g.digest(T0).len(), 3);
}

#[test]
fn learning_mode_is_quiet_only_below_suspicious() {
    const STRICT: Presentation = Presentation { mode: Mode::Strict, quiet: false };
    for level in LEVELS {
        assert_eq!(LEARNING.suppresses_popups(level), level < RiskLevel::Suspicious, "{level:?}");
        assert!(QUIET.suppresses_popups(level));
        assert!(Presentation { mode: Mode::Learning, quiet: true }.suppresses_popups(level));
        assert!(!NORMAL.suppresses_popups(level));
        assert!(!STRICT.suppresses_popups(level));
    }

    let mut g = IncidentGrouper::new();
    // Info and Attention are collected quietly, whatever the timing.
    let mut app = 0;
    for timing in [PromptTiming::Before, PromptTiming::After, PromptTiming::Suspicion] {
        for level in [RiskLevel::Info, RiskLevel::Attention] {
            app += 1;
            assert!(is_digest(&g.offer(with(app, Capability::ClipRead, timing, level, T0), LEARNING)), "{timing:?}");
        }
    }
    // A suspicious incident is shown in learning mode as in every other mode.
    for (n, presentation) in [LEARNING, NORMAL, STRICT].into_iter().enumerate() {
        let c = with(100 + n as u32, Capability::KbdHook, PromptTiming::Suspicion, RiskLevel::Suspicious, T0 + 1);
        assert!(is_show(&g.offer(c, presentation)), "{presentation:?}");
    }
    // So is a protection problem.
    let problem = with(200, Capability::Net, PromptTiming::ProtectionProblem, RiskLevel::Attention, T0);
    assert!(is_show(&g.offer(problem, LEARNING)));
    // An incident that sat in the digest in learning mode is promoted when it becomes suspicious.
    let quiet_one = with(1, Capability::ClipRead, PromptTiming::Before, RiskLevel::Info, T0 + 2);
    assert!(is_digest(&g.offer(quiet_one.clone(), LEARNING)));
    let louder = Candidate { level: RiskLevel::Suspicious, at_utc_ms: T0 + 3, ..quiet_one.clone() };
    let placement = g.offer(louder, LEARNING);
    let Placement::ShowNew { incident } = &placement else { panic!("{placement:?}") };
    assert_eq!((incident.count, incident.level), (3, RiskLevel::Suspicious));
    // Once shown, a lower-level repeat in learning mode updates it.
    assert!(matches!(g.offer(quiet_one, LEARNING), Placement::UpdateExisting { count: 4, escalated: false, .. }));
    assert_eq!(g.digest(i64::MIN).len(), 5, "the other five quiet incidents are still digest entries");
}

#[test]
fn protection_problems_bypass_quiet_mode_and_both_rate_budgets() {
    let problem = |n: u32, at| with(n, Capability::KbdHook, PromptTiming::ProtectionProblem, RiskLevel::Attention, at);
    let mut g = IncidentGrouper::new();
    // Use up both rate budgets first.
    for app in 100..104 {
        assert!(is_show(&g.offer(candidate(app, T0), NORMAL)));
    }
    for app in 200..204 {
        assert!(is_show(&g.offer(suspicious(app, T0), NORMAL)));
    }
    assert!(is_digest(&g.offer(candidate(104, T0 + 1), NORMAL)));
    assert!(is_digest(&g.offer(suspicious(204, T0 + 1), NORMAL)));
    // Ten different protection problems at once are all shown, in every mode and when quiet.
    for n in 0..10 {
        let presentation = [NORMAL, QUIET, LEARNING][(n % 3) as usize];
        assert!(is_show(&g.offer(problem(n, T0 + 2), presentation)), "problem {n}");
    }
    // They did not consume the rate budgets: a minute later exactly four ordinary pop-ups fit again.
    let later = T0 + POPUP_RATE_WINDOW_MS as i64;
    for app in 300..304 {
        assert!(is_show(&g.offer(candidate(app, later), NORMAL)));
    }
    assert!(is_digest(&g.offer(candidate(304, later), NORMAL)));
    assert_eq!(g.budget.protection.len(), 10);
}

#[test]
fn protection_problem_popups_are_bounded_per_key() {
    let problem = |at| with(1, Capability::Net, PromptTiming::ProtectionProblem, RiskLevel::Attention, at);
    let gap = JOIN_WINDOW_MS as i64 + 1;
    let mut g = IncidentGrouper::new();
    // A sensor that fails, recovers and fails again every ten minutes: each failure is a new incident.
    let placements: Vec<Placement> = (0..6).map(|n| g.offer(problem(T0 + n * gap), QUIET)).collect();
    let shown: Vec<bool> = placements.iter().map(is_show).collect();
    assert_eq!(shown, [true, true, false, false, false, false], "two pop-ups per key and hour");
    let ids: Vec<u64> = placements.iter().map(|p| p.incident().id).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6]);
    // The refused ones are digest entries, not lost.
    assert_eq!(g.digest(i64::MIN).len(), 4);
    assert!(g.digest(i64::MIN).iter().all(|incident| incident.timing == PromptTiming::ProtectionProblem));

    // Another key is not affected: same application with another capability, and another application.
    let other_capability =
        with(1, Capability::ClipRead, PromptTiming::ProtectionProblem, RiskLevel::Info, T0 + 5 * gap);
    assert!(is_show(&g.offer(other_capability, QUIET)));
    assert!(is_show(
        &g.offer(with(2, Capability::Net, PromptTiming::ProtectionProblem, RiskLevel::Info, T0 + 5 * gap), QUIET)
    ));

    // The window is one hour from each grant, exclusive at the far end. The sixth incident is still
    // open; its next reports join it and ask again.
    let first_expires = T0 + PROTECTION_POPUP_WINDOW_MS as i64;
    let placement = g.offer(problem(first_expires - 1), QUIET);
    assert!(is_digest(&placement), "still two grants within the hour");
    assert_eq!((placement.incident().id, placement.incident().count), (6, 2));
    let placement = g.offer(problem(first_expires), QUIET);
    assert!(is_show(&placement), "the refused incident is promoted once a slot is free");
    assert_eq!((placement.incident().id, placement.incident().count), (6, 3));
    assert_eq!(g.digest(i64::MIN).len(), 3);
    let for_this_key = |g: &IncidentGrouper| {
        g.budget
            .protection
            .iter()
            .filter(|(_, app, capability)| *app == key(1) && *capability == Capability::Net)
            .count()
    };
    assert_eq!(for_this_key(&g), MAX_PROTECTION_POPUPS_PER_KEY);
    assert_eq!(g.budget.protection.len(), 4);
}

#[test]
fn a_persistent_protection_problem_asks_once_an_hour() {
    let mut g = IncidentGrouper::new();
    let mut shows = Vec::new();
    // The same problem reported every five minutes for five hours.
    for step in 0..=60i64 {
        let at = T0 + step * 5 * 60 * 1000;
        let c = with(1, Capability::Net, PromptTiming::ProtectionProblem, RiskLevel::Attention, at);
        if is_show(&g.offer(c, QUIET)) {
            shows.push(step * 5);
        }
    }
    assert_eq!(shows, [0, 65, 130, 195, 260], "minutes at which a pop-up appeared: the per-key bound never bites");
    assert!(g.digest(i64::MIN).is_empty());
}

#[test]
fn protection_problem_popups_are_bounded_in_total() {
    let problem = |n: u32, at| with(n, Capability::Net, PromptTiming::ProtectionProblem, RiskLevel::Suspicious, at);
    let mut g = IncidentGrouper::new();
    // A flood of problems under invented keys, one per second.
    let shown: Vec<bool> =
        (0..40u32).map(|n| is_show(&g.offer(problem(n, T0 + i64::from(n) * 1000), NORMAL))).collect();
    assert_eq!(shown.iter().filter(|s| **s).count(), MAX_PROTECTION_POPUPS_PER_HOUR);
    assert!(shown[..MAX_PROTECTION_POPUPS_PER_HOUR].iter().all(|s| *s), "the first fourteen are shown");
    assert_eq!(MAX_PROTECTION_POPUPS_PER_HOUR, 14, "the total interruption budget stays fixed as sources are added");
    assert_eq!(g.digest(i64::MIN).len(), 40 - MAX_PROTECTION_POPUPS_PER_HOUR);
    assert_eq!(g.budget.protection.len(), MAX_PROTECTION_POPUPS_PER_HOUR);
    // A real problem of a source that has not spoken yet is in the digest too: the documented limit.
    assert!(is_digest(&g.offer(problem(999, T0 + 60_000), NORMAL)));
    // The ordinary budgets are not affected by any of this.
    assert!(is_show(&g.offer(candidate(500, T0 + 60_000), NORMAL)));
    assert!(is_show(
        &g.offer(with(501, Capability::Net, PromptTiming::Suspicion, RiskLevel::Suspicious, T0 + 60_000), NORMAL)
    ));

    // One hour after the first grant one slot is free again, and so on, second by second.
    let hour = PROTECTION_POPUP_WINDOW_MS as i64;
    assert!(is_digest(&g.offer(problem(1000, T0 + hour - 1), NORMAL)));
    assert!(is_show(&g.offer(problem(1001, T0 + hour), NORMAL)));
    assert!(is_digest(&g.offer(problem(1002, T0 + hour), NORMAL)));
    assert!(is_show(&g.offer(problem(1003, T0 + hour + 1000), NORMAL)));
    // Any rolling hour holds at most fourteen.
    assert_eq!(g.budget.protection.len(), MAX_PROTECTION_POPUPS_PER_HOUR);
}

#[test]
fn a_digest_incident_is_promoted_when_popups_are_possible_again() {
    let mut g = IncidentGrouper::new();
    let first = g.offer(candidate(1, T0), QUIET);
    assert!(is_digest(&first));
    // Still quiet: it stays in the digest and counts.
    let second = g.offer(candidate(1, T0 + 1000), QUIET);
    let Placement::Digest { incident } = &second else { panic!("{second:?}") };
    assert_eq!((incident.id, incident.count, incident.shown), (1, 2, false));
    assert_eq!(g.digest(T0).len(), 1);

    // Quiet mode ends: the next occurrence of the same incident gets the pop-up.
    let third = g.offer(candidate(1, T0 + 2000), NORMAL);
    let Placement::ShowNew { incident } = &third else { panic!("{third:?}") };
    assert_eq!((incident.id, incident.count, incident.shown), (1, 3, true));
    assert!(g.digest(T0).is_empty(), "a shown incident leaves the digest");
    assert!(matches!(g.offer(candidate(1, T0 + 3000), QUIET), Placement::UpdateExisting { count: 4, .. }));
}

// ---- presentation is not policy ----------------------------------------------

#[test]
fn before_prompts_keep_their_deny_default_on_every_path() {
    assert_eq!(unanswered_default(PromptTiming::Before), Some(Decision::Deny));
    for timing in [PromptTiming::After, PromptTiming::Suspicion, PromptTiming::ProtectionProblem] {
        assert_eq!(unanswered_default(timing), None);
    }

    let before = |app, at| with(app, Capability::Net, PromptTiming::Before, RiskLevel::Attention, at);
    let mut g = IncidentGrouper::new();
    let script = [
        // Shown, then updated.
        (1, T0, NORMAL),
        (1, T0 + 1, NORMAL),
        // Digest because of quiet mode, then joined in the digest.
        (2, T0 + 2, QUIET),
        (2, T0 + 3, QUIET),
        // Digest because of learning mode.
        (3, T0 + 4, LEARNING),
        // Three more pop-ups use up the minute's budget; the next two go to the digest.
        (10, T0 + 5, NORMAL),
        (11, T0 + 5, NORMAL),
        (12, T0 + 5, NORMAL),
        (20, T0 + 6, NORMAL),
        (21, T0 + 7, NORMAL),
        // Promoted out of the digest once pop-ups are possible again.
        (2, T0 + 70_000, NORMAL),
    ];
    let seen: Vec<Placement> = script.into_iter().map(|(app, at, how)| g.offer(before(app, at), how)).collect();

    let kinds: Vec<&str> = seen
        .iter()
        .map(|p| match p {
            Placement::ShowNew { .. } => "show",
            Placement::UpdateExisting { .. } => "update",
            Placement::Digest { .. } => "digest",
        })
        .collect();
    assert_eq!(
        kinds,
        ["show", "update", "digest", "digest", "digest", "show", "show", "show", "digest", "digest", "show"]
    );
    for placement in &seen {
        assert_eq!(placement.incident().timing, PromptTiming::Before);
        assert_eq!(placement.incident().unanswered_default(), Some(Decision::Deny), "{placement:?}");
    }
    for incident in g.digest(i64::MIN) {
        assert_eq!(incident.unanswered_default(), Some(Decision::Deny));
    }
}

#[test]
fn no_placement_ever_means_allow() {
    // Whatever goes in, the only decision the module can state is Deny for
    // Before, and the candidate's timing, capability and application come
    // back unchanged.
    let mut g = IncidentGrouper::new();
    let levels = [RiskLevel::Info, RiskLevel::Attention, RiskLevel::Suspicious];
    let mut n = 0u32;
    for presentation in [NORMAL, QUIET, LEARNING, Presentation { mode: Mode::Strict, quiet: true }] {
        for timing in TIMINGS {
            for level in levels {
                for capability in Capability::ALL {
                    n += 1;
                    let c = with(n % 7, capability, timing, level, T0 + i64::from(n) * 900);
                    let placement = g.offer(c.clone(), presentation);
                    let incident = placement.incident();
                    assert_eq!((&incident.app, incident.capability, incident.timing), (&c.app, c.capability, c.timing));
                    assert!(incident.level >= c.level);
                    assert_ne!(incident.unanswered_default(), Some(Decision::Allow));
                    assert_ne!(incident.unanswered_default(), Some(Decision::Ask));
                    assert_eq!(incident.unanswered_default().is_some(), timing == PromptTiming::Before);
                }
            }
        }
    }
}

// ---- digest -------------------------------------------------------------------

#[test]
fn digest_lists_unshown_incidents_since_a_time_highest_level_first() {
    let mut g = IncidentGrouper::new();
    let quiet = |g: &mut IncidentGrouper, app, level, at| {
        g.offer(with(app, Capability::ClipRead, PromptTiming::After, level, at), QUIET).incident().id
    };
    let info_old = quiet(&mut g, 1, RiskLevel::Info, T0);
    let suspicious = quiet(&mut g, 2, RiskLevel::Suspicious, T0 + 1000);
    let attention = quiet(&mut g, 3, RiskLevel::Attention, T0 + 2000);
    let info_new = quiet(&mut g, 4, RiskLevel::Info, T0 + 3000);
    let attention_newer = quiet(&mut g, 5, RiskLevel::Attention, T0 + 4000);
    // A shown incident and a protection problem are not part of the digest.
    assert!(is_show(&g.offer(candidate(6, T0 + 5000), NORMAL)));
    assert!(is_show(
        &g.offer(with(7, Capability::Net, PromptTiming::ProtectionProblem, RiskLevel::Suspicious, T0), QUIET)
    ));

    let ids = |list: Vec<Incident>| list.into_iter().map(|i| i.id).collect::<Vec<_>>();
    assert_eq!(ids(g.digest(i64::MIN)), [suspicious, attention_newer, attention, info_new, info_old]);
    assert_eq!(ids(g.digest(T0)), [suspicious, attention_newer, attention, info_new, info_old]);
    assert_eq!(ids(g.digest(T0 + 1)), [suspicious, attention_newer, attention, info_new]);
    assert_eq!(ids(g.digest(T0 + 3000)), [attention_newer, info_new]);
    assert!(g.digest(T0 + 4001).is_empty());
    assert!(g.digest(i64::MAX).is_empty());

    // "Since" looks at the latest occurrence: a repeat brings an old entry back.
    quiet(&mut g, 1, RiskLevel::Info, T0 + 6000);
    assert_eq!(ids(g.digest(T0 + 4001)), [info_old]);
    assert!(IncidentGrouper::new().digest(0).is_empty());
    assert!(IncidentGrouper::new().is_empty());
}

// ---- bounds ---------------------------------------------------------------------

#[test]
fn stored_incidents_are_capped_and_the_least_important_is_evicted() {
    let mut g = IncidentGrouper::new();
    // Two suspicious digest entries first, then fill with info entries.
    let s1 = g.offer(with(900_001, Capability::Net, PromptTiming::Suspicion, RiskLevel::Suspicious, T0), QUIET);
    let s2 = g.offer(with(900_002, Capability::Net, PromptTiming::Suspicion, RiskLevel::Suspicious, T0 + 1), QUIET);
    for n in 0..(MAX_INCIDENTS as u32 - 2) {
        g.offer(with(n, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, T0 + 10 + i64::from(n)), QUIET);
    }
    assert_eq!(g.len(), MAX_INCIDENTS);
    assert_eq!(g.evicted(), 0);

    // A flood of further info incidents evicts the oldest info ones, never the suspicious ones.
    for n in 0..5000u32 {
        g.offer(
            with(10_000 + n, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, T0 + 5000 + i64::from(n)),
            QUIET,
        );
        assert_eq!(g.len(), MAX_INCIDENTS);
    }
    assert_eq!(g.evicted(), 5000);
    assert_eq!(g.evicted_unshown(), 5000, "every one of them is missing from the digest");
    assert!(g.incident(s1.incident().id).is_some());
    assert!(g.incident(s2.incident().id).is_some());
    assert!(g.incident(3).is_none(), "the oldest info incident is gone");
    let digest = g.digest(i64::MIN);
    assert_eq!(digest.len(), MAX_INCIDENTS);
    assert_eq!(digest[0].level, RiskLevel::Suspicious);
    assert_eq!(digest[1].level, RiskLevel::Suspicious);
    assert!(g.open.len() <= MAX_INCIDENTS);
    assert!(g.budget.recent.is_empty() && g.budget.protection.is_empty(), "quiet mode granted nothing");

    // An evicted key starts a fresh incident when it comes back.
    let again = g.offer(with(0, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, T0 + 20), QUIET);
    assert_eq!(again.incident().count, 1);
    assert!(again.incident().id > MAX_INCIDENTS as u64);
}

#[test]
fn a_new_incident_is_never_its_own_eviction_victim() {
    let mut g = IncidentGrouper::new();
    for n in 0..MAX_INCIDENTS as u32 {
        g.offer(
            with(n, Capability::Net, PromptTiming::Suspicion, RiskLevel::Suspicious, T0 + 100 + i64::from(n)),
            QUIET,
        );
    }
    // The store is full of suspicious incidents; an old info candidate arrives.
    let placement = g.offer(with(77_777, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, T0), QUIET);
    let id = placement.incident().id;
    assert!(g.incident(id).is_some());
    assert_eq!(g.len(), MAX_INCIDENTS);
    assert_eq!(g.evicted(), 1);
    assert!(g.incident(1).is_none(), "the least recently updated suspicious incident made room");
    // Its repeat joins it.
    let repeat = g.offer(with(77_777, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, T0 + 1), QUIET);
    assert_eq!((repeat.incident().id, repeat.incident().count), (id, 2));
}

#[test]
fn finished_popups_are_evicted_before_any_digest_entry() {
    let mut g = IncidentGrouper::new();
    // Ten pop-ups, twenty seconds apart so the rate limit lets each through.
    for n in 0..10u32 {
        assert!(is_show(&g.offer(candidate(n, T0 + i64::from(n) * 20_000), NORMAL)));
    }
    // An hour later those can no longer be joined. Fill the store with digest entries.
    let later = T0 + 3_600_000;
    for n in 0..(MAX_INCIDENTS as u32 - 10) {
        let level = if n == 0 { RiskLevel::Info } else { RiskLevel::Attention };
        g.offer(with(1000 + n, Capability::ClipRead, PromptTiming::After, level, later + i64::from(n)), QUIET);
    }
    assert_eq!((g.len(), g.evicted()), (MAX_INCIDENTS, 0));

    // The next ten new incidents push out the ten finished pop-ups, oldest first.
    for n in 0..10u32 {
        g.offer(with(5000 + n, Capability::ClipRead, PromptTiming::After, RiskLevel::Info, later + 5000), QUIET);
        assert!(g.incident(u64::from(n) + 1).is_none(), "pop-up {n} made room");
        assert!(g.incident(u64::from(n) + 2).is_some() || n == 9);
    }
    assert_eq!((g.len(), g.evicted(), g.evicted_unshown()), (MAX_INCIDENTS, 10, 0));
    assert_eq!(g.digest(i64::MIN).len(), MAX_INCIDENTS, "the digest lost nothing");

    // Only then does the digest lose an entry: the lowest level first.
    let info_entry = 11;
    assert_eq!(g.incident(info_entry).map(|i| i.level), Some(RiskLevel::Info));
    g.offer(with(6000, Capability::ClipRead, PromptTiming::After, RiskLevel::Suspicious, later + 6000), QUIET);
    assert!(g.incident(info_entry).is_none());
    assert_eq!((g.evicted(), g.evicted_unshown()), (11, 1));
}

#[test]
fn a_popup_that_can_still_be_joined_outlives_digest_entries() {
    let mut g = IncidentGrouper::new();
    let popup = g.offer(candidate(1, T0), NORMAL);
    assert!(is_show(&popup));
    for n in 0..(MAX_INCIDENTS as u32 - 1) {
        g.offer(with(1000 + n, Capability::ClipRead, PromptTiming::After, RiskLevel::Suspicious, T0 + 1), QUIET);
    }
    assert_eq!(g.len(), MAX_INCIDENTS);
    // One more: the oldest digest entry goes, although the pop-up is older and of a lower level.
    g.offer(with(9000, Capability::ClipRead, PromptTiming::After, RiskLevel::Suspicious, T0 + 2), QUIET);
    assert_eq!((g.evicted(), g.evicted_unshown()), (1, 1));
    assert!(g.incident(2).is_none());
    // So its repeat still updates the existing pop-up.
    let repeat = g.offer(candidate(1, T0 + 3), NORMAL);
    assert!(matches!(repeat, Placement::UpdateExisting { count: 2, .. }));
    assert_eq!(repeat.incident().id, popup.incident().id);
}

#[test]
fn when_every_incident_is_a_live_popup_the_least_recent_one_goes() {
    // The budgets keep `offer` from ever filling the store with pop-ups that can all still be
    // joined, so that state is built directly: the last eviction class must still be defined.
    let mut g = IncidentGrouper::new();
    for n in 1..=MAX_INCIDENTS as u64 {
        let app = key(n as u32);
        let incident = Incident {
            id: n,
            app: app.clone(),
            capability: Capability::Net,
            timing: PromptTiming::After,
            level: RiskLevel::Attention,
            first_utc_ms: T0 + n as i64,
            last_utc_ms: T0 + n as i64,
            count: 1,
            shown: true,
        };
        g.incidents.insert(n, incident);
        g.open.insert((app, Capability::Net, timing_rank(PromptTiming::After)), n);
    }
    g.next_id = MAX_INCIDENTS as u64;
    let newcomer = with(50_000, Capability::Net, PromptTiming::After, RiskLevel::Attention, T0 + 2000);
    assert!(is_show(&g.offer(newcomer, NORMAL)));
    assert_eq!((g.len(), g.evicted(), g.evicted_unshown()), (MAX_INCIDENTS, 1, 0));
    assert!(g.incident(1).is_none(), "the least recently updated pop-up made room");
    assert!(g.incident(2).is_some());
    assert_eq!(g.open.len(), MAX_INCIDENTS);
    // The evicted pop-up's repeat asks for a pop-up again instead of updating.
    let repeat = g.offer(with(1, Capability::Net, PromptTiming::After, RiskLevel::Attention, T0 + 2001), NORMAL);
    assert!(is_show(&repeat));
    assert_eq!(repeat.incident().count, 1);
}

#[test]
fn closed_incidents_of_one_key_do_not_grow_without_bound() {
    let mut g = IncidentGrouper::new();
    // One key, one occurrence per hour for a year: every one opens a new incident.
    for hour in 0..8760i64 {
        g.offer(candidate(1, T0 + hour * 3_600_000), QUIET);
    }
    assert_eq!(g.len(), MAX_INCIDENTS);
    assert_eq!(g.open.len(), 1);
    assert_eq!(g.evicted(), 8760 - MAX_INCIDENTS as u64);
}

#[test]
fn oversized_application_keys_are_cut_for_storage() {
    let mut g = IncidentGrouper::new();
    let long = AppKey(format!(r"c:\{}\tool.exe", "ы".repeat(4000)));
    assert!(long.0.len() > MAX_APP_KEY_BYTES);
    let c = Candidate {
        app: long.clone(),
        capability: Capability::ClipRead,
        timing: PromptTiming::After,
        level: RiskLevel::Info,
        at_utc_ms: T0,
    };
    let first = g.offer(c.clone(), NORMAL);
    let stored = &first.incident().app.0;
    assert!(stored.len() <= MAX_APP_KEY_BYTES);
    assert!(long.0.starts_with(stored.as_str()));
    // The same long key joins its incident.
    assert!(matches!(
        g.offer(Candidate { at_utc_ms: T0 + 1, ..c }, NORMAL),
        Placement::UpdateExisting { count: 2, .. }
    ));
    // A key at exactly the limit is stored unchanged.
    let exact = AppKey("a".repeat(MAX_APP_KEY_BYTES));
    let c = Candidate {
        app: exact.clone(),
        capability: Capability::Net,
        timing: PromptTiming::After,
        level: RiskLevel::Info,
        at_utc_ms: T0,
    };
    assert_eq!(g.offer(c, NORMAL).incident().app, exact);
}

// ---- time robustness --------------------------------------------------------------

#[test]
fn a_clock_that_steps_back_does_not_block_popups() {
    let mut g = IncidentGrouper::new();
    for app in 0..4 {
        assert!(is_show(&g.offer(candidate(app, T0), NORMAL)));
    }
    assert!(is_digest(&g.offer(candidate(4, T0 + 1), NORMAL)));
    // The clock goes back a day: pop-ups "from the future" no longer count.
    let yesterday = T0 - 86_400_000;
    for app in 10..14 {
        assert!(is_show(&g.offer(candidate(app, yesterday), NORMAL)));
    }
    assert!(is_digest(&g.offer(candidate(14, yesterday + 1), NORMAL)));
    // A late event close to an incident's last time joins it; a far one does not.
    let mut g = IncidentGrouper::new();
    assert!(is_show(&g.offer(candidate(1, T0), NORMAL)));
    assert!(matches!(g.offer(candidate(1, T0 - 5_000), NORMAL), Placement::UpdateExisting { count: 2, .. }));
    assert_eq!(g.incident(1).unwrap().last_utc_ms, T0);
    assert!(is_show(&g.offer(candidate(1, T0 - JOIN_WINDOW_MS as i64 - 1), NORMAL)));
}

#[test]
fn extreme_inputs_do_not_panic() {
    let mut g = IncidentGrouper::new();
    for at in [i64::MIN, i64::MAX, 0, -1, i64::MAX, i64::MIN] {
        for timing in TIMINGS {
            g.offer(with(1, Capability::Autorun, timing, RiskLevel::Suspicious, at), NORMAL);
            g.offer(with(1, Capability::Autorun, timing, RiskLevel::Info, at), QUIET);
        }
    }
    let c = Candidate {
        app: AppKey(String::new()),
        capability: Capability::Camera,
        timing: PromptTiming::After,
        level: RiskLevel::Info,
        at_utc_ms: 0,
    };
    g.offer(c, NORMAL);
    assert!(!g.is_empty());
    let _ = g.digest(i64::MIN);
    // The counter saturates instead of overflowing.
    let mut g = IncidentGrouper::new();
    g.offer(candidate(1, T0), NORMAL);
    g.incidents.get_mut(&1).unwrap().count = u32::MAX;
    assert!(matches!(g.offer(candidate(1, T0), NORMAL), Placement::UpdateExisting { count: u32::MAX, .. }));
}

#[test]
fn same_sequence_gives_the_same_placements() {
    let run = || {
        let mut g = IncidentGrouper::new();
        let mut out = Vec::new();
        for step in 0..3000u32 {
            let presentation = match step % 13 {
                0 => QUIET,
                1 => LEARNING,
                _ => NORMAL,
            };
            let c = with(
                step % 9,
                Capability::ALL[(step % 11) as usize],
                TIMINGS[(step % 4) as usize],
                [RiskLevel::Info, RiskLevel::Attention, RiskLevel::Suspicious][(step % 3) as usize],
                T0 + i64::from(step) * 4321,
            );
            out.push(g.offer(c, presentation));
        }
        (out, g.digest(i64::MIN), g.evicted())
    };
    assert_eq!(run(), run());
}

#[test]
fn placement_json_shape() {
    let mut g = IncidentGrouper::new();
    let json = serde_json::to_value(g.offer(candidate(1, T0), NORMAL)).unwrap();
    assert_eq!(json["type"], "show_new");
    assert_eq!(json["incident"]["capability"], "clip.read");
    assert_eq!(json["incident"]["timing"], "after");
    assert_eq!(json["incident"]["level"], "attention");
    let json = serde_json::to_value(g.offer(candidate(1, T0), NORMAL)).unwrap();
    assert_eq!(json["type"], "update_existing");
    assert_eq!(json["count"], 2);
    let placement = g.offer(candidate(2, T0), QUIET);
    let json = serde_json::to_value(&placement).unwrap();
    assert_eq!(json["type"], "digest");
    assert_eq!(serde_json::from_value::<Placement>(json).unwrap(), placement);
}

// ---- lock screen ------------------------------------------------------------------

fn text(title: &str, body: &str) -> NotificationText {
    NotificationText {
        title: title.into(),
        body: body.into(),
        app_name: "tool.exe".into(),
        ..NotificationText::default()
    }
}

#[test]
fn typed_fields_are_dropped_and_their_values_removed_everywhere() {
    let full = NotificationText {
        title: r"Clipboard read by C:\Users\Jane Doe\AppData\Local\Temp\tool.exe".into(),
        body: r#"Started as "c:\users\jane doe\appdata\local\temp\TOOL.EXE" -enc AAAA and connected to Files-01"#
            .into(),
        app_name: r"C:\Users\Jane Doe\AppData\Local\Temp\tool.exe".into(),
        app_path: Some(r"C:\Users\Jane Doe\AppData\Local\Temp\tool.exe".into()),
        command_line: Some(r#""c:\users\jane doe\appdata\local\temp\TOOL.EXE" -enc AAAA"#.into()),
        host: Some("files-01".into()),
    };
    let safe = lock_screen_redact(&full);
    assert_eq!(safe.app_path, None);
    assert_eq!(safe.command_line, None);
    assert_eq!(safe.host, None);
    assert_eq!(safe.app_name, "tool.exe");
    assert_eq!(safe.title, "Clipboard read by [hidden]");
    assert_eq!(safe.body, "Started as [hidden] and connected to [hidden]");
    let everything = format!("{} {} {}", safe.title, safe.body, safe.app_name).to_lowercase();
    for leaked in ["jane", "doe", "appdata", "temp", "-enc", "aaaa", "files-01", "c:"] {
        assert!(!everything.contains(leaked), "{leaked} leaked: {everything}");
    }
}

#[test]
fn path_like_and_host_like_tokens_are_hidden_without_typed_fields() {
    let cases = [
        (r"Read by C:\Windows\System32\cmd.exe today", "Read by [hidden] today"),
        (r"Loaded from \\fileserver\share\x.dll now", "Loaded from [hidden] now"),
        (r"Runs from C:\Program Files\App\app.exe quietly", "Runs from [hidden] quietly"),
        (r#"Runs "C:\Users\John Smith Jr\x.exe" quietly"#, "Runs [hidden] quietly"),
        ("Connected to evil.example.com on port 443", "Connected to [hidden] on port 443"),
        ("Connected to 203.0.113.7 and 2001:db8::1", "Connected to [hidden] and [hidden]"),
        ("Opened https://example.org/a?b=c in a browser", "Opened [hidden] in a browser"),
        ("Started with -enc aGk= --hidden /c whoami", "Started with [hidden] aGk= [hidden] whoami"),
        ("Variable %TEMP% and user@host are hidden", "Variable [hidden] and [hidden] are hidden"),
        ("Home is /home/jane/.config here", "Home is [hidden] here"),
        ("(C:\\x\\y.exe) wrote the clipboard", "[hidden] wrote the clipboard"),
        ("At 12:30 the program read the clipboard.", "At 12:30 the program read the clipboard."),
        ("Nothing to hide here, really!", "Nothing to hide here, really!"),
        ("", ""),
        ("   spaced    out   ", "spaced out"),
    ];
    for (input, expected) in cases {
        assert_eq!(lock_screen_redact(&text(input, "")).title, expected, "input: {input}");
        assert_eq!(lock_screen_redact(&text("", input)).body, expected, "input: {input}");
    }
}

#[test]
fn an_unterminated_quote_hides_to_the_end() {
    let safe = lock_screen_redact(&text(r#"Runs "C:\Users\John Smith\x.exe quietly"#, ""));
    assert_eq!(safe.title, "Runs [hidden]");
}

#[test]
fn documented_gaps_of_the_token_filter() {
    // These are the limits the documentation states; the test pins them so
    // that nobody mistakes the filter for a guarantee.
    let safe = lock_screen_redact(&text("Connected to fileserver", r"Runs from C:\Users\John Smith Jr\x.exe"));
    assert_eq!(safe.title, "Connected to fileserver", "a single-label host name is not recognisable");
    assert_eq!(safe.body, "Runs from [hidden] Smith [hidden]", "an unquoted path with blanks leaks a middle word");
    // Passing the values as typed fields closes both gaps.
    let mut typed = text("Connected to fileserver", r"Runs from C:\Users\John Smith Jr\x.exe");
    typed.host = Some("fileserver".into());
    typed.app_path = Some(r"C:\Users\John Smith Jr\x.exe".into());
    let safe = lock_screen_redact(&typed);
    assert_eq!(safe.title, "Connected to [hidden]");
    assert_eq!(safe.body, "Runs from [hidden]");
}

#[test]
fn app_name_keeps_only_the_file_name() {
    let name = |app_name: &str| {
        lock_screen_redact(&NotificationText { app_name: app_name.into(), ..NotificationText::default() }).app_name
    };
    assert_eq!(name("notepad.exe"), "notepad.exe");
    assert_eq!(name(r"C:\Users\jane\Downloads\setup.exe"), "setup.exe");
    assert_eq!(name("C:/Users/jane/Downloads/setup.exe"), "setup.exe");
    assert_eq!(name(r"C:\dir\"), "");
    assert_eq!(name(""), "");
    assert_eq!(name("Visual Studio Code"), "Visual Studio Code");
    assert_eq!(name("  spaced   name  "), "spaced name");

    // A process started by its bare file name: the command line equals the
    // name the lock screen may show, so it is not treated as a secret.
    let bare = lock_screen_redact(&NotificationText {
        title: "Clipboard read".into(),
        app_name: r"C:\Tools\Tool.exe".into(),
        app_path: Some(r"C:\Tools\Tool.exe".into()),
        command_line: Some(" tool.EXE ".into()),
        ..NotificationText::default()
    });
    assert_eq!(bare.app_name, "Tool.exe");
    assert_eq!(bare.title, "Clipboard read");

    // A name that contains another typed value is hidden, whole word by whole word.
    let hidden = lock_screen_redact(&NotificationText {
        app_name: "Files-01 Sync Agent".into(),
        host: Some("FILES-01".into()),
        ..NotificationText::default()
    });
    assert_eq!(hidden.app_name, "[hidden] Sync Agent");
    let hidden = lock_screen_redact(&NotificationText {
        app_name: "myfiles-01x".into(),
        host: Some("files-01".into()),
        ..NotificationText::default()
    });
    assert_eq!(hidden.app_name, "[hidden]");
}

#[test]
fn overlapping_and_embedded_secrets_are_removed_whole() {
    // The command line contains the path: both are removed as one span, in either order.
    let mut full = NotificationText {
        title: r#"Ran "C:\x y\t.exe" -enc AAAA then stopped"#.into(),
        body: "see evil.example.com:8443/path now".into(),
        app_name: "t.exe".into(),
        app_path: Some(r"C:\x y\t.exe".into()),
        command_line: Some(r#""C:\x y\t.exe" -enc AAAA"#.into()),
        host: Some("example".into()),
    };
    let safe = lock_screen_redact(&full);
    assert_eq!(safe.title, "Ran [hidden] then stopped");
    // A secret inside a longer word hides the whole word, not just its middle.
    assert_eq!(safe.body, "see [hidden] now");

    // The same with the two overlapping values swapped between the fields.
    std::mem::swap(&mut full.app_path, &mut full.command_line);
    assert_eq!(lock_screen_redact(&full).title, "Ran [hidden] then stopped");

    // Occurrences that overlap themselves leave no remainder.
    let repeated = NotificationText { title: "x aaa y".into(), host: Some("aa".into()), ..NotificationText::default() };
    assert_eq!(lock_screen_redact(&repeated).title, "x [hidden] y");

    // A secret longer than the text cannot occur in it.
    let long =
        NotificationText { title: "short".into(), host: Some("s".repeat(10_000)), ..NotificationText::default() };
    assert_eq!(lock_screen_redact(&long).title, "short");
}

#[test]
fn secrets_match_in_any_letter_case_including_non_ascii() {
    // The text was built from a lower-cased key; the typed path has its original case.
    let full = NotificationText {
        title: r"Read by c:\users\иван иванович петров\tool.exe now".into(),
        body: "Сервер ФАЙЛЫ-01 ответил".into(),
        app_name: "тул.exe".into(),
        app_path: Some(r"C:\Users\Иван Иванович Петров\Tool.exe".into()),
        command_line: Some("ТУЛ.EXE".into()),
        host: Some("файлы-01".into()),
    };
    let safe = lock_screen_redact(&full);
    // Without the case-insensitive match the middle word of the unquoted path would remain.
    assert_eq!(safe.title, "Read by [hidden] now");
    assert_eq!(safe.body, "Сервер [hidden] ответил");
    // The command line equals the program's file name apart from case: not a secret.
    assert_eq!(safe.app_name, "тул.exe");

    assert!(!same_ignoring_case("Straße.EXE", "strasse.exe"), "no full case folding");
    assert!(same_ignoring_case("Straße.EXE", "straße.exe"));
    assert!(same_ignoring_case("", ""));
    assert!(!same_ignoring_case("a", "ab"));
    assert_eq!(prefix_match_len("ИВАН и", "иван"), Some("ИВАН".len()));
    assert_eq!(prefix_match_len("ив", "иван"), None);
    assert_eq!(prefix_match_len("anything", ""), Some(0));
}

#[test]
fn a_switch_inside_a_quoted_span_hides_the_span() {
    let safe = lock_screen_redact(&text(r#"Ran "tool -enc AAAA" and "plain words" today"#, ""));
    assert_eq!(safe.title, r#"Ran [hidden] and "plain words" today"#);
}

#[test]
fn output_is_bounded() {
    let long_title = "word ".repeat(100);
    let safe = lock_screen_redact(&text(&long_title, ""));
    assert_eq!(safe.title.chars().count(), LOCK_SCREEN_MAX_CHARS);
    assert!(safe.title.ends_with('…'));

    // Exactly at the limit: untouched.
    let exact = "a".repeat(LOCK_SCREEN_MAX_CHARS);
    assert_eq!(lock_screen_redact(&text(&exact, "")).title, exact);

    // Multi-byte text is cut on a character boundary.
    let cyrillic = "ы".repeat(LOCK_SCREEN_MAX_CHARS + 50);
    let safe = lock_screen_redact(&text(&cyrillic, ""));
    assert_eq!(safe.title.chars().count(), LOCK_SCREEN_MAX_CHARS);

    // A field too long to examine is hidden as a whole.
    let huge = "x ".repeat(LOCK_SCREEN_INPUT_MAX_BYTES);
    assert_eq!(lock_screen_redact(&text(&huge, &huge)).body, REDACTED);
    let at_limit = "y".repeat(LOCK_SCREEN_INPUT_MAX_BYTES);
    assert_ne!(lock_screen_redact(&text(&at_limit, "")).title, REDACTED);

    let long_name = NotificationText { app_name: "n".repeat(1000), ..NotificationText::default() };
    assert_eq!(lock_screen_redact(&long_name).app_name.chars().count(), LOCK_SCREEN_MAX_CHARS);
    let huge_name =
        NotificationText { app_name: "n".repeat(LOCK_SCREEN_INPUT_MAX_BYTES + 1), ..NotificationText::default() };
    assert_eq!(lock_screen_redact(&huge_name).app_name, REDACTED);
}

#[test]
fn redaction_is_idempotent_and_handles_odd_secrets() {
    let full = NotificationText {
        title: "Ünïcödé C:\\ы\\я.exe → host.example".into(),
        body: "a a a".into(),
        app_name: "я.exe".into(),
        app_path: Some("C:\\ы\\я.exe".into()),
        command_line: Some("   ".into()),
        host: Some("a".into()),
    };
    let once = lock_screen_redact(&full);
    assert_eq!(once.title, "Ünïcödé [hidden] → [hidden]");
    // A one-letter secret is still removed wherever it occurs.
    assert_eq!(once.body, "[hidden]");
    assert_eq!(once.app_name, "я.exe");
    assert_eq!(lock_screen_redact(&once), once);
}
