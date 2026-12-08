use r13_journal::LinkSummary;
use r13_model::{
    Evidence, JOURNAL_SCHEMA, JournalRecord, Observation, ObservationKind, ProcessKey, RiskSummary, SourceId, Timestamp,
};

use super::*;
use crate::bridge::LinkUpdate;
use crate::link::{PageAddr, PageId};

fn heartbeat(generation: u64, seq: u64) -> Heartbeat {
    serde_json::from_value(serde_json::json!({
        "generation": generation, "beat": 1, "utc_ms": 1796515200000i64,
        "boot": "boot", "journal_seq": seq, "journal_head": "0",
        "policy_version": 1, "mode": "ask", "sources": [], "capabilities": []
    }))
    .unwrap()
}

fn pushed(message: ServerMessage) -> HostEvent {
    HostEvent::Message { message, to: Audience::All }
}

fn welcome(generation: u64, seq: u64) -> HostEvent {
    pushed(ServerMessage::Welcome {
        protocol: 1,
        service_version: "test".to_string(),
        challenge: "verified".to_string(),
        heartbeat: heartbeat(generation, seq),
        session: 1,
        dev_mode: false,
    })
}

fn fresh(fresh: bool, age_ms: u64) -> HostEvent {
    HostEvent::Fresh(LinkSummary {
        fresh,
        reason: if fresh { LinkFreshness::Ok } else { LinkFreshness::StaleHeartbeat },
        age_ms: Some(age_ms),
    })
}

fn risk(level: RiskLevel) -> RiskSummary {
    RiskSummary { score: 75, level, reasons: vec![], alternatives: vec![] }
}

fn prompt(seq: u64, level: Option<RiskLevel>) -> HostEvent {
    let mut prompt = crate::testing::sample_prompt();
    prompt.seq = seq;
    prompt.risk = level.map(risk);
    pushed(ServerMessage::Prompt { prompt })
}

fn record(seq: u64, generation: u64, level: RiskLevel) -> JournalRecord {
    // The body fixture uses a real model observation so that the alert path
    // cannot accidentally start matching arbitrary JSON fields elsewhere.
    let body = RecordBody::Observation {
        observation: Observation {
            at: Timestamp::new(1796515200000, 1),
            source: SourceId::Win32kClipboard,
            evidence: Evidence::Observed,
            kind: ObservationKind::ClipboardRead { caller: ProcessKey::new(42, 1), owner: None, sequence: 1, calls: 1 },
        },
        app: None,
        session: Some(1),
        verdict: None,
        risk: Some(risk(level)),
    };
    JournalRecord {
        schema: JOURNAL_SCHEMA,
        seq,
        boot: BootId("boot".to_string()),
        generation,
        at: Timestamp::new(1796515200000, 1),
        policy_version: 1,
        body,
        prev: "0".to_string(),
        hash: "1".to_string(),
    }
}

fn event(seq: u64, level: RiskLevel) -> HostEvent {
    pushed(ServerMessage::Event { record: record(seq, 7, level) })
}

fn ready() -> AlertGate {
    let mut gate = AlertGate::new(true);
    assert!(!gate.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)), 0));
    assert!(!gate.observe(&welcome(7, 10), 0));
    assert!(!gate.observe(&fresh(true, 0), 0));
    gate
}

#[test]
fn new_suspicious_event_or_important_prompt_alerts_once_for_both_pages() {
    let mut gate = ready();
    assert!(gate.observe(&event(11, RiskLevel::Suspicious), 1));
    assert!(!gate.observe(&prompt(11, Some(RiskLevel::Suspicious)), 1));
    gate.observe(&fresh(true, 0), 5_001);
    assert!(!gate.observe(&event(11, RiskLevel::Suspicious), 5_001), "same event never replays");
    assert!(gate.observe(&prompt(12, Some(RiskLevel::Attention)), 5_001));
    assert!(!gate.observe(&prompt(12, Some(RiskLevel::Attention)), 12_000), "replacement never repeats");
}

#[test]
fn ordinary_events_do_not_consume_an_important_following_prompt() {
    for level in [RiskLevel::Info, RiskLevel::Attention] {
        let mut gate = ready();
        assert!(!gate.observe(&event(11, level), 1));
        assert!(gate.observe(&prompt(11, Some(RiskLevel::Attention)), 1));
    }
    let mut gate = ready();
    assert!(!gate.observe(&prompt(11, None), 1));
    assert!(!gate.observe(&prompt(12, Some(RiskLevel::Info)), 1));
    assert!(gate.seen.is_empty());
}

#[test]
fn startup_and_reconnect_baselines_keep_old_questions_silent() {
    let mut gate = ready();
    assert!(!gate.observe(&prompt(10, Some(RiskLevel::Suspicious)), 1));
    assert!(gate.observe(&prompt(11, Some(RiskLevel::Suspicious)), 1));
    gate.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Lost, None)), 20_000);
    assert!(!gate.observe(&prompt(12, Some(RiskLevel::Suspicious)), 20_000));
    gate.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)), 20_001);
    gate.observe(&welcome(7, 15), 20_001);
    gate.observe(&fresh(true, 0), 20_001);
    assert!(!gate.observe(&prompt(11, Some(RiskLevel::Suspicious)), 20_002));
    assert!(!gate.observe(&prompt(15, Some(RiskLevel::Suspicious)), 20_002));
    assert!(gate.observe(&prompt(16, Some(RiskLevel::Suspicious)), 20_002));
}

#[test]
fn history_replies_and_page_targeted_messages_never_alert_or_consume_live_events() {
    let mut gate = ready();
    assert!(!gate.observe(
        &pushed(ServerMessage::Events { request: 1, records: vec![record(11, 7, RiskLevel::Suspicious)], more: false }),
        1
    ));
    let HostEvent::Message { message, .. } = event(11, RiskLevel::Suspicious) else { unreachable!() };
    assert!(
        !gate.observe(
            &HostEvent::Message { message, to: Audience::Page(PageAddr { page: PageId::Popup, epoch: 1 }) },
            1
        )
    );
    assert!(gate.observe(&event(11, RiskLevel::Suspicious), 1));
}

#[test]
fn mute_stale_and_burst_suppressions_are_consumed_without_retroactive_playback() {
    let mut gate = ready();
    gate.enabled = false;
    assert!(!gate.observe(&event(11, RiskLevel::Suspicious), 1));
    gate.enabled = true;
    assert!(!gate.observe(&prompt(11, Some(RiskLevel::Suspicious)), 2));
    gate.observe(&fresh(false, 6_000), 2);
    assert!(!gate.observe(&event(12, RiskLevel::Suspicious), 2));
    gate.observe(&fresh(true, 0), 3);
    assert!(!gate.observe(&event(12, RiskLevel::Suspicious), 3));
    assert!(gate.observe(&event(13, RiskLevel::Suspicious), 3));
    assert!(!gate.observe(&event(14, RiskLevel::Suspicious), 4));
    gate.observe(&fresh(true, 0), 5_003);
    assert!(!gate.observe(&event(14, RiskLevel::Suspicious), 5_003));
    assert!(gate.observe(&event(15, RiskLevel::Suspicious), 5_003));
}

#[test]
fn burst_gap_and_freshness_use_exact_monotonic_thresholds() {
    let mut gate = ready();
    assert!(gate.observe(&event(11, RiskLevel::Suspicious), 0));
    assert!(!gate.observe(&event(12, RiskLevel::Suspicious), ALERT_GAP_MS - 1));
    assert!(gate.observe(&event(13, RiskLevel::Suspicious), ALERT_GAP_MS));
    let mut gate = ready();
    assert!(!gate.observe(&event(11, RiskLevel::Suspicious), DEFAULT_STALE_AFTER_MS + 1));
    gate.observe(&fresh(true, DEFAULT_STALE_AFTER_MS - 1), 20_000);
    assert!(gate.observe(&event(12, RiskLevel::Suspicious), 20_001));
}

#[test]
fn generation_or_boot_changes_require_a_new_baseline_and_fresh_verdict() {
    let mut gate = ready();
    let mut changed = heartbeat(8, 20);
    changed.boot = BootId("next-boot".to_string());
    gate.observe(
        &pushed(ServerMessage::Status {
            request: 0,
            challenge: "verified".to_string(),
            heartbeat: changed,
            digest_pending: 0,
            counters: None,
        }),
        1,
    );
    assert!(!gate.observe(&prompt(21, Some(RiskLevel::Suspicious)), 1), "await fresh verdict");
    gate.observe(&fresh(true, 0), 2);
    assert!(!gate.observe(&prompt(20, Some(RiskLevel::Suspicious)), 2), "generation baseline");
    assert!(!gate.observe(&event(22, RiskLevel::Suspicious), 2), "old record identity");
    assert!(gate.observe(&prompt(22, Some(RiskLevel::Suspicious)), 2));
}

#[test]
fn newer_same_generation_heartbeat_does_not_swallow_a_queued_live_event() {
    let mut gate = ready();
    gate.observe(&pushed(ServerMessage::Heartbeat { heartbeat: heartbeat(7, 100) }), 1);
    assert!(gate.observe(&event(11, RiskLevel::Suspicious), 2));
}

#[test]
fn dedupe_memory_is_bounded_and_eviction_does_not_allow_replay() {
    let mut gate = ready();
    gate.enabled = false;
    for seq in 11..2_000 {
        assert!(!gate.observe(&event(seq, RiskLevel::Suspicious), 1));
        assert!(gate.seen.len() <= MAX_SEEN_ALERTS);
    }
    gate.enabled = true;
    assert!(!gate.observe(&event(11, RiskLevel::Suspicious), 2));
    assert!(gate.observe(&event(2_001, RiskLevel::Suspicious), 2));
}

#[test]
fn preview_is_bounded_and_never_consumes_the_threat_cooldown() {
    let mut gate = ready();
    assert!(gate.preview(0));
    assert!(!gate.preview(PREVIEW_GAP_MS - 1));
    assert!(gate.observe(&event(11, RiskLevel::Suspicious), 1));
    assert!(gate.preview(PREVIEW_GAP_MS));
    gate.enabled = false;
    assert!(!gate.preview(PREVIEW_GAP_MS * 2));
}

#[test]
fn real_host_request_path_has_one_source_and_test_mode_does_not_touch_audio() {
    let mut sounds = AlertSounds::new(true, true);
    sounds.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)), 0);
    sounds.observe(&welcome(7, 10), 0);
    sounds.observe(&fresh(true, 0), 0);
    sounds.observe(&event(11, RiskLevel::Suspicious), 1);
    sounds.observe(&prompt(11, Some(RiskLevel::Suspicious)), 1);
    assert_eq!(sounds.report()["requests"], 1);
    assert_eq!(sounds.report()["played"], 1, "unit playback is a silent API stub");
    sounds.set_enabled(false);
    sounds.preview(1_000);
    assert_eq!(sounds.report()["requests"], 1);
    sounds.set_enabled(true);
    sounds.preview(1_000);
    assert_eq!(sounds.report()["requests"], 2);
    let mut capture = AlertSounds::new(true, false);
    capture.preview(0);
    capture.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)), 0);
    capture.observe(&welcome(7, 10), 0);
    capture.observe(&fresh(true, 0), 0);
    capture.observe(&event(11, RiskLevel::Suspicious), 1);
    assert_eq!(capture.report()["requests"], 0);
    assert_eq!(capture.report()["played"], 0);
    assert_eq!(capture.report()["runtime_allowed"], false);
}

#[test]
fn exact_notification_exception_consumes_replays_without_silencing_the_next_threat() {
    let mut sounds = AlertSounds::new(true, true);
    sounds.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)), 0);
    sounds.observe(&welcome(7, 10), 0);
    sounds.observe(&fresh(true, 0), 0);
    sounds.observe_muted(&event(11, RiskLevel::Suspicious), 1, true);
    assert_eq!(sounds.report()["requests"], 0, "the exact exception stays silent");
    sounds.observe(&event(11, RiskLevel::Suspicious), 2);
    assert_eq!(sounds.report()["requests"], 0, "removing an exception does not replay its old sequence");
    sounds.observe(&event(12, RiskLevel::Suspicious), 2);
    assert_eq!(sounds.report()["requests"], 1, "the exception cannot consume another threat's cooldown");
    sounds.observe(&prompt(12, Some(RiskLevel::Suspicious)), 3);
    assert_eq!(sounds.report()["requests"], 1, "the same live finding still plays at most once");
}

#[test]
fn tray_gate_exact_exception_does_not_spend_another_findings_alert_gap() {
    let mut gate = ready();
    assert!(!gate.observe_muted(&event(11, RiskLevel::Suspicious), 1, true));
    assert!(!gate.observe(&event(11, RiskLevel::Suspicious), 2), "the suppressed sequence is consumed");
    assert!(gate.observe_muted(&event(12, RiskLevel::Suspicious), 2, false));
    assert!(!gate.observe(&event(12, RiskLevel::Suspicious), 3));
}

#[test]
fn silent_security_baseline_never_requests_audio_and_does_not_spend_alert_gap() {
    let mut sounds = AlertSounds::new(true, true);
    sounds.observe(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)), 0);
    sounds.observe(&welcome(7, 10), 0);
    sounds.observe(&fresh(true, 0), 0);
    let mut historical = record(11, 7, RiskLevel::Suspicious);
    if let RecordBody::Observation { observation, .. } = &mut historical.body {
        let mut finding = r13_model::SecurityEvent::new(
            r13_model::SecurityEventKind::ProcessLaunch,
            "selected launch",
            r13_model::SecurityOrigin::ProcessTelemetry,
        );
        finding.notify = false;
        observation.kind = ObservationKind::Security { event: finding };
    }
    sounds.observe(&pushed(ServerMessage::Event { record: historical }), 1);
    assert_eq!(sounds.report()["requests"], 0);
    sounds.observe(&event(12, RiskLevel::Suspicious), 2);
    assert_eq!(sounds.report()["requests"], 1);
}

#[test]
fn original_wave_is_short_bounded_pcm_with_silent_edges_and_no_clipping() {
    let bytes = &ALERT_WAVE.0;
    assert_eq!(&bytes[..4], b"RIFF");
    assert_eq!(&bytes[8..16], b"WAVEfmt ");
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    assert_eq!(u32_at(4) as usize + 8, bytes.len());
    assert_eq!((u16_at(20), u16_at(22), u16_at(34)), (1, 1, 16), "mono PCM16");
    assert_eq!(u32_at(24), 44_100);
    assert_eq!(&bytes[36..40], b"data");
    assert_eq!(u32_at(40) as usize + 44, bytes.len());
    let samples: Vec<_> = bytes[44..].as_chunks::<2>().0.iter().map(|p| i16::from_le_bytes(*p)).collect();
    let duration_ms = samples.len() * 1_000 / u32_at(24) as usize;
    assert!((300..=800).contains(&duration_ms), "brief notification: {duration_ms}ms");
    let peak = samples.iter().map(|sample| i32::from(*sample).abs()).max().unwrap();
    assert!((1_000..10_000).contains(&peak), "moderate peak, no clipped samples: {peak}");
    assert!(samples[..400].iter().chain(samples[samples.len() - 400..].iter()).all(|sample| *sample == 0));
}
