use r13_model::{
    AppKey, Capability, NetDirection, ProcessKey, SessionState, Signer, SourceId, SourceState, hook, raw_input, reason,
};

use super::*;
use crate::dossier::ClipperBasis;

const PROC: ProcessKey = ProcessKey::new(4242, 134_000_000_000_000_000);
const OTHER: ProcessKey = ProcessKey::new(5151, 134_000_000_000_000_001);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Id {
    Unsigned,
    Untrusted,
    Trusted,
    TrustedWindows,
    Unknown,
}

const IDS: [Id; 5] = [Id::Unsigned, Id::Untrusted, Id::Trusted, Id::TrustedWindows, Id::Unknown];
const PATHS: [PathClass; 7] = [
    PathClass::System,
    PathClass::ProgramFiles,
    PathClass::ProgramData,
    PathClass::UserProfile,
    PathClass::Temp,
    PathClass::Other,
    PathClass::Unknown,
];

fn app(id: Id, path_class: PathClass) -> AppIdentity {
    let mut app = AppIdentity::from_path_only(r"C:\Dir\tool.exe", path_class);
    app.sha256 = Some("ab".repeat(32));
    match id {
        Id::Unsigned => app.set_checked_signer(None),
        Id::Untrusted => app.set_checked_signer(Some(Signer { subject: "Microsoft Windows".into(), trusted: false })),
        Id::Trusted => app.set_checked_signer(Some(Signer { subject: "Example Software Ltd".into(), trusted: true })),
        Id::TrustedWindows => {
            app.set_checked_signer(Some(Signer { subject: "Microsoft Windows".into(), trusted: true }));
        }
        // Not checked, or the file could not be read at all.
        Id::Unknown => app.sha256 = None,
    }
    app
}

fn hook_kind(hook_type: i32, succeeded: bool) -> ObservationKind {
    ObservationKind::WindowsHook { process: PROC, hook_type, module: None, succeeded, repeats: None }
}

fn raw_kind(usage: u16, flags: u32, visible_windows: u32, succeeded: bool) -> ObservationKind {
    ObservationKind::RawInputRegistration {
        process: PROC,
        usage_page: 1,
        usage,
        flags,
        windows: visible_windows,
        visible_windows,
        succeeded,
    }
}

fn poll_kind(background_calls: u32) -> ObservationKind {
    ObservationKind::KeyStatePolling { process: PROC, background_calls, ms_since_last_key: Some(10) }
}

fn read_calls(owner: Option<ProcessKey>, calls: u32) -> ObservationKind {
    ObservationKind::ClipboardRead { caller: PROC, owner, sequence: 7, calls }
}

fn read_kind() -> ObservationKind {
    read_calls(Some(OTHER), 2)
}

fn write_class(class: ClipboardWriteClass) -> ObservationKind {
    ObservationKind::ClipboardWrite { writer: PROC, class, calls: 3, rewrite: None }
}

fn write_kind() -> ObservationKind {
    write_class(ClipboardWriteClass::Write)
}

fn net(process: Option<ProcessKey>, existing_connection: bool) -> ObservationKind {
    ObservationKind::NetworkAttempt {
        process,
        image: Some(r"\device\harddiskvolume4\dir\tool.exe".into()),
        direction: Some(NetDirection::Outbound),
        protocol: Some(6),
        remote_address: Some("203.0.113.7".into()),
        remote_port: Some(443),
        local_port: None,
        blocked: true,
        existing_connection,
    }
}

fn net_kind() -> ObservationKind {
    net(Some(PROC), false)
}

/// Every scored shape of observation the table distinguishes.
fn scored_kinds() -> Vec<ObservationKind> {
    let sink = raw_input::RIDEV_INPUTSINK;
    vec![
        hook_kind(hook::WH_KEYBOARD_LL, true),
        hook_kind(hook::WH_KEYBOARD_LL, false),
        hook_kind(0, true),
        hook_kind(0, false),
        hook_kind(hook::WH_KEYBOARD, true),
        hook_kind(hook::WH_KEYBOARD, false),
        hook_kind(hook::WH_GETMESSAGE, true),
        hook_kind(hook::WH_GETMESSAGE, false),
        hook_kind(hook::WH_MOUSE_LL, true),
        raw_kind(6, sink, 0, true),
        raw_kind(6, sink, 0, false),
        raw_kind(6, sink, 3, true),
        raw_kind(6, sink, 3, false),
        raw_kind(6, 0, 1, true),
        raw_kind(6, 0, 1, false),
        raw_kind(6, raw_input::RIDEV_REMOVE, 0, true),
        raw_kind(2, sink, 0, true),
        poll_kind(1),
        poll_kind(HEAVY_POLLING_CALLS),
        read_kind(),
        read_calls(Some(OTHER), MANY_READ_CALLS),
        read_calls(Some(PROC), 1),
        read_calls(None, 1),
        write_kind(),
        write_class(ClipboardWriteClass::SuspectedRewrite),
        write_class(ClipboardWriteClass::Render),
        write_class(ClipboardWriteClass::Denied),
        net_kind(),
        net(None, false),
        net(Some(PROC), true),
    ]
}

fn all_patterns() -> Vec<Pattern> {
    vec![
        Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::ClipRead], quiet_ms: None },
        Pattern::ClipboardToShell {
            writer: AppKey::from_path(r"C:\b\chrome.exe"),
            reader: AppKey::from_path(r"C:\w\powershell.exe"),
            within_ms: 900,
        },
        Pattern::ClipperSuspect {
            basis: ClipperBasis::FollowUpWrite,
            victim_writer: Some(AppKey::from_path(r"C:\a\a.exe")),
            within_ms: Some(40),
            repeats: 2,
        },
        Pattern::RepeatedBackgroundRead { count: 5, window_ms: 1000 },
    ]
}

fn pattern_subset(mask: usize) -> Vec<Pattern> {
    all_patterns().into_iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, p)| p).collect()
}

fn score(
    app: &AppIdentity,
    kind: &ObservationKind,
    context: ProcessContext,
    last_hour: u32,
    patterns: &[Pattern],
) -> RiskSummary {
    assess(&RiskInput { app, kind, context, history: HistoryView { same_capability_last_hour: last_hour, patterns } })
        .expect("scored kind")
}

fn ctx(visible: Option<bool>, age: Option<u32>) -> ProcessContext {
    ProcessContext { has_visible_window: visible, file_age_days: age, session_zero: false }
}

fn codes(summary: &RiskSummary) -> Vec<&str> {
    summary.reasons.iter().map(|r| r.code.as_str()).collect()
}

/// Runs `check` over the whole grid of inputs the scoring distinguishes.
fn for_every_input(mut check: impl FnMut(&AppIdentity, &ObservationKind, ProcessContext, u32, &[Pattern])) {
    let kinds = scored_kinds();
    let subsets: Vec<Vec<Pattern>> = (0..16).map(pattern_subset).collect();
    for id in IDS {
        for path in PATHS {
            let app = app(id, path);
            for age in [None, Some(0), Some(3)] {
                for visible in [None, Some(true), Some(false)] {
                    for session_zero in [false, true] {
                        let context = ProcessContext { has_visible_window: visible, file_age_days: age, session_zero };
                        for kind in &kinds {
                            for last_hour in [0, REPEATED_READS_PER_HOUR] {
                                for patterns in &subsets {
                                    check(&app, kind, context, last_hour, patterns);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---- the table -------------------------------------------------------

fn is_word(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A reason code is one word of `[a-z0-9_]`; a finding is
/// `<capability wire name>.<word>`.
fn is_reason_code(row: &WeightRow) -> bool {
    match row.group {
        FactorGroup::Finding => row.code.split_once('.').is_some_and(|(capability, word)| {
            Capability::ALL.iter().any(|known| known.as_str() == capability) && is_word(word)
        }),
        _ => is_word(row.code),
    }
}

#[test]
fn table_is_aligned_with_the_enum_and_codes_are_unique() {
    for (index, row) in WEIGHTS.iter().enumerate() {
        assert_eq!(row.factor as usize, index, "{} is out of order", row.code);
        assert_eq!(row.factor.row(), row);
        assert_eq!(row.factor.code(), row.code);
        assert_eq!(row.factor.weight(), row.weight);
        assert!(!row.explanation.is_empty());
        assert_ne!(row.group, FactorGroup::Limit, "the limit group is for the computed reason only");
        assert!(is_reason_code(row), "{}", row.code);
        assert_eq!(WEIGHTS.iter().filter(|other| other.code == row.code).count(), 1, "duplicate {}", row.code);
        assert_eq!(explain(row.code), Some(row));
    }
    assert_eq!(explain("no_such_code"), None);
    assert_eq!(explain(MITIGATION_CAP_CODE), None);
    assert!(MITIGATION_CAP_EXPLANATION.contains(&MITIGATION_CAP.to_string()));
}

#[test]
fn table_holds_the_specified_weights() {
    let expect = [
        ("unsigned", 20),
        ("signature_untrusted", 25),
        ("signature_trusted", -15),
        ("signer_microsoft_windows", -10),
        ("signature_unknown", 20),
        ("temp_path", 25),
        ("user_profile_path", 10),
        ("program_data_path", 10),
        ("other_path", 5),
        ("unknown_path", 5),
        ("program_files_path", -5),
        ("system_path", -10),
        ("file_age_under_1_day", 15),
        ("file_age_under_7_days", 8),
        ("no_visible_window", 15),
        ("session_zero", 0),
        ("kbd_hook_low_level", 30),
        ("kbd_hook_journal_record", 30),
        ("kbd_hook_keyboard", 20),
        ("kbd_hook_getmessage", 10),
        ("kbd_hook_message_filter", 10),
        ("windows_hook_other", 0),
        ("raw_input_sink_hidden", 30),
        ("raw_input_sink_visible", 12),
        ("raw_input_foreground", 5),
        ("raw_input_remove", 0),
        ("raw_input_other_device", 0),
        ("key_state_polling", 25),
        ("key_state_polling_heavy", 10),
        ("clipboard_read", 10),
        ("clipboard_read_repeated", 10),
        ("clipboard_read_many_calls", 10),
        ("clipboard_read_own_data", 0),
        ("clipboard_write", 5),
        ("clipboard_write_suspected_rewrite", 5),
        ("clipboard_write_render", 0),
        ("clipboard_write_denied", 0),
        ("net_existing_connection_cut", 0),
        ("first_network_after_collection", 25),
        ("clipboard_to_shell", 30),
        ("clipper_suspect", 30),
        ("repeated_background_read", 10),
        ("net.scan_lan", 60),
        ("net.scan_internet", 0),
    ];
    for (code, weight) in expect {
        assert_eq!(explain(code).map(|row| row.weight), Some(weight), "{code}");
    }
    // Together with the eight `_failed` rows checked by `a_failed_call_counts_half`, that is the whole table.
    assert_eq!(WEIGHTS.len(), expect.len() + 8);
}

#[test]
fn an_unknown_signature_never_weighs_less_than_no_signature() {
    assert!(Factor::SignatureUnknown.weight() >= Factor::Unsigned.weight());
    assert!(Factor::SignatureUntrusted.weight() >= Factor::Unsigned.weight());
    assert_ne!(Factor::SignatureUnknown.code(), Factor::Unsigned.code());
    // And so for every scored observation and every location.
    for path in PATHS {
        for kind in &scored_kinds() {
            let unknown = score(&app(Id::Unknown, path), kind, ctx(Some(false), Some(0)), 3, &[]);
            let unsigned = score(&app(Id::Unsigned, path), kind, ctx(Some(false), Some(0)), 3, &[]);
            assert!(unknown.score >= unsigned.score, "{kind:?} in {path:?}");
            assert!(!codes(&unknown).contains(&"unsigned"), "unknown is never reported as unsigned");
            assert!(!codes(&unsigned).contains(&"signature_unknown"));
        }
    }
}

#[test]
fn a_failed_call_counts_half() {
    let pairs = [
        (Factor::KbdHookLowLevel, Factor::KbdHookLowLevelFailed),
        (Factor::KbdHookJournalRecord, Factor::KbdHookJournalRecordFailed),
        (Factor::KbdHookKeyboard, Factor::KbdHookKeyboardFailed),
        (Factor::KbdHookGetMessage, Factor::KbdHookGetMessageFailed),
        (Factor::KbdHookMessageFilter, Factor::KbdHookMessageFilterFailed),
        (Factor::RawInputSinkHidden, Factor::RawInputSinkHiddenFailed),
        (Factor::RawInputSinkVisible, Factor::RawInputSinkVisibleFailed),
        (Factor::RawInputForeground, Factor::RawInputForegroundFailed),
    ];
    for (succeeded, failed) in pairs {
        assert_eq!(failed.weight(), succeeded.weight() / 2, "{}", failed.code());
        assert!(failed.weight() <= succeeded.weight());
        assert_eq!(failed.code(), format!("{}_failed", succeeded.code()));
    }
}

#[test]
fn module_documentation_table_matches_the_constant() {
    let source = include_str!("../risk.rs");
    let mut documented: Vec<(String, i16, String)> = Vec::new();
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("//! | `") else { continue };
        let mut cells = rest.split('|');
        let code = cells.next().unwrap().trim().trim_end_matches('`').to_string();
        let weight: i16 = cells.next().unwrap().trim().trim_start_matches('+').parse().unwrap();
        let group = cells.next().unwrap().trim().to_string();
        documented.push((code, weight, group));
    }
    let actual: Vec<(String, i16, String)> = WEIGHTS
        .iter()
        .map(|row| {
            let group = serde_json::to_value(row.group).unwrap().as_str().unwrap().to_string();
            (row.code.to_string(), row.weight, group)
        })
        .collect();
    assert_eq!(documented, actual);
}

#[test]
fn explanations_quote_the_thresholds_they_describe() {
    assert!(Factor::KeyStatePollingHeavy.row().explanation.contains(&HEAVY_POLLING_CALLS.to_string()));
    assert!(Factor::ClipboardReadRepeated.row().explanation.contains(&REPEATED_READS_PER_HOUR.to_string()));
    assert!(Factor::ClipboardReadManyCalls.row().explanation.contains(&MANY_READ_CALLS.to_string()));
    assert!(Factor::RepeatedBackgroundRead.row().explanation.contains(&crate::dossier::REPEATED_READ_MIN.to_string()));
    for signer in WINDOWS_COMPONENT_SIGNERS {
        assert!(Factor::SignerMicrosoftWindows.row().explanation.contains(&format!("\"{signer}\"")));
    }
    // The numbers quoted in the module documentation are the constants.
    let source = include_str!("../risk.rs");
    let top = SUSPICIOUS_THRESHOLD - 1;
    for snippet in [
        format!("`background_calls >= {HEAVY_POLLING_CALLS}` ([`HEAVY_POLLING_CALLS`])"),
        format!("[`HistoryView::same_capability_last_hour`] `>= {REPEATED_READS_PER_HOUR}`"),
        format!("`calls >= {MANY_READ_CALLS}` requests ([`MANY_READ_CALLS`])"),
        format!("[`MITIGATION_CAP`] = {MITIGATION_CAP} points"),
        format!(
            "`< {ATTENTION_THRESHOLD}` Info, `{ATTENTION_THRESHOLD}..={top}` Attention, `>= {SUSPICIOUS_THRESHOLD}` Suspicious"
        ),
    ] {
        assert!(source.contains(&snippet), "the module documentation does not say: {snippet}");
    }
}

#[test]
fn weight_rows_serialise_without_the_enum() {
    let json = serde_json::to_value(Factor::TempPath.row()).unwrap();
    assert_eq!(json["code"], "temp_path");
    assert_eq!(json["weight"], 25);
    assert_eq!(json["group"], "location");
    assert!(json.get("factor").is_none());
    let json = serde_json::to_value(ALTERNATIVES).unwrap();
    assert_eq!(json[0]["trigger"], "kbd.hook");
    assert_eq!(serde_json::to_value(FactorGroup::Limit).unwrap(), "limit");
}

// ---- levels and clamping --------------------------------------------

#[test]
fn level_boundaries() {
    assert_eq!(level_for(0), RiskLevel::Info);
    assert_eq!(level_for(29), RiskLevel::Info);
    assert_eq!(level_for(30), RiskLevel::Attention);
    assert_eq!(level_for(59), RiskLevel::Attention);
    assert_eq!(level_for(60), RiskLevel::Suspicious);
    assert_eq!(level_for(100), RiskLevel::Suspicious);
    assert_eq!(level_for(u8::MAX), RiskLevel::Suspicious);
}

#[test]
fn level_boundaries_are_reached_by_real_inputs() {
    let none = ctx(None, None);
    // unsigned +20, Other +5.
    let s = score(&app(Id::Unsigned, PathClass::Other), &net_kind(), none, 0, &[]);
    assert_eq!((s.score, s.level), (25, RiskLevel::Info));
    // unsigned +20, UserProfile +10, and a read of the reader's own data that scores 0: exactly 30.
    let s = score(&app(Id::Unsigned, PathClass::UserProfile), &read_calls(Some(PROC), 1), none, 0, &[]);
    assert_eq!((s.score, s.level), (30, RiskLevel::Attention));
    // The same program installing a hook that cannot see keystrokes: no capability use, action only.
    let s = score(&app(Id::Unsigned, PathClass::Temp), &hook_kind(hook::WH_MOUSE_LL, true), none, 0, &[]);
    assert_eq!((s.score, s.level), (0, RiskLevel::Info));
    // unsigned +20, Other +5, failed foreground raw input +2: 27 stays Info.
    let s = score(&app(Id::Unsigned, PathClass::Other), &raw_kind(6, 0, 1, false), none, 0, &[]);
    assert_eq!((s.score, s.level), (27, RiskLevel::Info));
    // unsigned +20, UserProfile +10, key polling +25: 55.
    let s = score(&app(Id::Unsigned, PathClass::UserProfile), &poll_kind(1), none, 0, &[]);
    assert_eq!((s.score, s.level), (55, RiskLevel::Attention));
    // unsigned +20, Temp +25, file younger than 7 days +8, failed WH_GETMESSAGE hook +5: 58, still Attention.
    let young = ctx(None, Some(2));
    let s = score(&app(Id::Unsigned, PathClass::Temp), &hook_kind(hook::WH_GETMESSAGE, false), young, 0, &[]);
    assert_eq!((s.score, s.level), (58, RiskLevel::Attention));
    // unsigned +20, UserProfile +10, low-level hook +30: exactly 60.
    let s = score(&app(Id::Unsigned, PathClass::UserProfile), &hook_kind(hook::WH_KEYBOARD_LL, true), none, 0, &[]);
    assert_eq!((s.score, s.level), (60, RiskLevel::Suspicious));
}

#[test]
fn score_is_clamped_to_100_and_to_0() {
    // 25 + 25 + 15 + 30 + 15 + 25 + 30 + 30 + 10 = 205.
    let s = score(
        &app(Id::Untrusted, PathClass::Temp),
        &hook_kind(hook::WH_KEYBOARD_LL, true),
        ctx(Some(false), Some(0)),
        0,
        &all_patterns(),
    );
    assert_eq!(s.score, 100);
    assert_eq!(s.level, RiskLevel::Suspicious);
    assert_eq!(s.reasons.iter().map(|r| i32::from(r.weight)).sum::<i32>(), 205);

    // -15 -10 -10 capped to -25, action weight 0 => clamp at 0.
    let s = score(
        &app(Id::TrustedWindows, PathClass::System),
        &raw_kind(6, raw_input::RIDEV_REMOVE, 0, true),
        ctx(None, None),
        0,
        &[],
    );
    assert_eq!(s.score, 0);
    assert_eq!(s.level, RiskLevel::Info);
}

// ---- structural properties over the whole grid -------------------------

#[test]
fn reasons_sum_to_the_score_and_level_follows_the_score() {
    let mut checked = 0u32;
    for_every_input(|app, kind, context, last_hour, patterns| {
        let s = score(app, kind, context, last_hour, patterns);
        let sum: i32 = s.reasons.iter().map(|r| i32::from(r.weight)).sum();
        assert_eq!(i32::from(s.score), sum.clamp(0, 100));
        assert!(s.score <= 100);
        assert_eq!(s.level, level_for(s.score));
        // Every reason is a table row with the table's weight, or the cap.
        for reason in &s.reasons {
            match explain(&reason.code) {
                Some(row) => assert_eq!(row.weight, reason.weight),
                None => {
                    assert_eq!(reason.code, MITIGATION_CAP_CODE);
                    assert!(reason.weight > 0);
                }
            }
        }
        // Every alternative has an explanation.
        for code in &s.alternatives {
            assert!(explain_alternative(code).is_some(), "{code}");
        }
        // No reason appears twice.
        let mut seen = codes(&s);
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before);
        checked += 1;
    });
    assert!(checked > 100_000);
}

#[test]
fn mitigation_never_removes_more_than_the_cap() {
    for_every_input(|app, kind, context, last_hour, patterns| {
        let s = score(app, kind, context, last_hour, patterns);
        let positive: i32 = s
            .reasons
            .iter()
            .filter(|r| r.weight > 0 && r.code != MITIGATION_CAP_CODE)
            .map(|r| i32::from(r.weight))
            .sum();
        let removed = positive.min(100) - i32::from(s.score);
        assert!(removed <= i32::from(MITIGATION_CAP), "removed {removed} from {positive}: {s:?}");
        // What would be Suspicious without mitigation never becomes Info.
        if positive >= i32::from(SUSPICIOUS_THRESHOLD) {
            assert!(s.level >= RiskLevel::Attention, "{s:?}");
            assert!(i32::from(s.score) >= i32::from(SUSPICIOUS_THRESHOLD) - i32::from(MITIGATION_CAP));
        }
        // A call that uses no capability is its action row alone: patterns
        // and mitigation do not apply (step 1).
        if kind.capability().is_none() {
            assert_eq!((s.score, s.level, s.reasons.len()), (0, RiskLevel::Info, 1), "{kind:?}");
            return;
        }
        // Points that came from patterns are never mitigated away.
        let from_patterns: i32 =
            patterns.iter().map(|p| i32::from(explain(p.code()).expect("pattern code is a table row").weight)).sum();
        assert!(i32::from(s.score) >= from_patterns.min(100), "{from_patterns} pattern points, {s:?}");
        let has_strong_pattern =
            patterns.iter().any(|p| matches!(p, Pattern::ClipboardToShell { .. } | Pattern::ClipperSuspect { .. }));
        if has_strong_pattern {
            assert!(s.level >= RiskLevel::Attention, "{s:?}");
        }
    });
}

#[test]
fn the_cap_gives_back_what_exceeds_25_points() {
    let hook = hook_kind(hook::WH_KEYBOARD_LL, true);
    // -15 -10 -10 = -35: ten points are given back.
    let s = score(&app(Id::TrustedWindows, PathClass::System), &hook, ctx(Some(false), None), 0, &[]);
    assert_eq!(
        codes(&s),
        [
            "signature_trusted",
            "signer_microsoft_windows",
            "system_path",
            "kbd_hook_low_level",
            "no_visible_window",
            MITIGATION_CAP_CODE
        ]
    );
    assert_eq!(s.reasons.last().unwrap().weight, 10);
    assert_eq!(s.score, 30 + 15 - 25);

    // -15 -10 -5 = -30: five points are given back.
    let s = score(&app(Id::TrustedWindows, PathClass::ProgramFiles), &hook, ctx(None, None), 0, &[]);
    assert_eq!(s.reasons.last().unwrap(), &RiskReason { code: MITIGATION_CAP_CODE.into(), weight: 5 });
    assert_eq!(s.score, 30 - 25);

    // Exactly -25 is within the cap: nothing is given back.
    let s = score(&app(Id::Trusted, PathClass::System), &hook, ctx(None, None), 0, &[]);
    assert!(!codes(&s).contains(&MITIGATION_CAP_CODE));
    assert_eq!(s.score, 30 - 25);
    let s = score(&app(Id::TrustedWindows, PathClass::Other), &hook, ctx(None, None), 0, &[]);
    assert!(!codes(&s).contains(&MITIGATION_CAP_CODE));
    assert_eq!(s.score, 30 + 5 - 25);

    // Without positive points there is nothing to give back; the clamp ends at 0.
    let s = score(&app(Id::Trusted, PathClass::ProgramFiles), &net_kind(), ctx(None, None), 0, &[]);
    assert_eq!(codes(&s), ["signature_trusted", "program_files_path"]);
    assert_eq!(s.score, 0);
}

#[test]
fn a_trusted_signature_cannot_turn_a_suspicious_pattern_into_info() {
    // Facts worth 30 + 30 + 15 = 75 for an unsigned program in an unknown place.
    let kind = hook_kind(hook::WH_KEYBOARD_LL, true);
    let patterns = [all_patterns().remove(2)];
    let best = score(&app(Id::TrustedWindows, PathClass::System), &kind, ctx(Some(false), None), 0, &patterns);
    assert_eq!(best.score, 75 - 25);
    assert_eq!(best.level, RiskLevel::Attention);
}

#[test]
fn patterns_are_exempt_from_mitigation() {
    // The paste-and-run lure read by the real, Microsoft-signed PowerShell
    // in System32: read +10, pattern +30, mitigation -35. Only the 10
    // points of the read can be offset; the pattern keeps the score at 30.
    let shell = [all_patterns().remove(1)];
    let s = score(&app(Id::TrustedWindows, PathClass::System), &read_kind(), ctx(Some(true), None), 0, &shell);
    assert_eq!(
        s.reasons,
        vec![
            RiskReason { code: "signature_trusted".into(), weight: -15 },
            RiskReason { code: "signer_microsoft_windows".into(), weight: -10 },
            RiskReason { code: "system_path".into(), weight: -10 },
            RiskReason { code: "clipboard_read".into(), weight: 10 },
            RiskReason { code: "clipboard_to_shell".into(), weight: 30 },
            RiskReason { code: MITIGATION_CAP_CODE.into(), weight: 25 },
        ]
    );
    assert_eq!((s.score, s.level), (30, RiskLevel::Attention));

    // A signed program whose only positive points are a pattern keeps all of them.
    let first_network = [all_patterns().remove(0)];
    let s = score(&app(Id::Trusted, PathClass::ProgramFiles), &net_kind(), ctx(None, None), 0, &first_network);
    assert_eq!(s.score, 25);
    assert_eq!(s.reasons.last().unwrap(), &RiskReason { code: MITIGATION_CAP_CODE.into(), weight: 20 });

    // Where enough other points exist, the ordinary cap of 25 is what limits.
    let hook = hook_kind(hook::WH_KEYBOARD_LL, true);
    let s = score(&app(Id::TrustedWindows, PathClass::System), &hook, ctx(Some(false), None), 0, &shell);
    assert_eq!(s.score, 30 + 15 + 30 - 25);
}

#[test]
fn pattern_codes_match_the_table() {
    for pattern in all_patterns() {
        let row = pattern_factor(&pattern).row();
        assert_eq!(pattern.code(), row.code);
        assert_eq!(row.group, FactorGroup::Pattern);
        assert!(PATTERN_FACTORS.contains(&row.factor));
    }
    let pattern_rows = WEIGHTS.iter().filter(|row| row.group == FactorGroup::Pattern).count();
    assert_eq!(pattern_rows, PATTERN_FACTORS.len());
    // Both bases of the clipper hypothesis are one pattern kind with one weight.
    let rewrite = Pattern::ClipperSuspect {
        basis: ClipperBasis::ReadThenRewrite,
        victim_writer: None,
        within_ms: None,
        repeats: 1,
    };
    assert_eq!(pattern_factor(&rewrite), Factor::ClipperSuspect);
}

// ---- monotonicity ----------------------------------------------------

#[test]
fn adding_a_pattern_never_lowers_the_score() {
    let kinds = scored_kinds();
    for id in IDS {
        for path in PATHS {
            let app = app(id, path);
            for kind in &kinds {
                for mask in 0..16usize {
                    let base = score(&app, kind, ctx(Some(false), Some(0)), 0, &pattern_subset(mask));
                    for extra in 0..4 {
                        if mask & (1 << extra) != 0 {
                            continue;
                        }
                        let more =
                            score(&app, kind, ctx(Some(false), Some(0)), 0, &pattern_subset(mask | (1 << extra)));
                        assert!(more.score >= base.score);
                        assert!(more.level >= base.level);
                    }
                }
            }
        }
    }
}

#[test]
fn worsening_any_single_fact_never_lowers_the_score() {
    // Each chain lists states of one fact from least to most alarming by weight.
    let id_chain = [Id::TrustedWindows, Id::Trusted, Id::Unsigned, Id::Unknown, Id::Untrusted];
    let path_chain =
        [PathClass::System, PathClass::ProgramFiles, PathClass::Other, PathClass::UserProfile, PathClass::Temp];
    let age_chain = [None, Some(6), Some(0)];
    let visible_chain = [None, Some(false)];
    let kinds = scored_kinds();
    for mask in [0usize, 5, 15] {
        let patterns = pattern_subset(mask);
        for kind in &kinds {
            for last_hour in [0, 2] {
                for (i, id) in id_chain.iter().enumerate() {
                    for (p, path) in path_chain.iter().enumerate() {
                        for (a, age) in age_chain.iter().enumerate() {
                            for (v, visible) in visible_chain.iter().enumerate() {
                                let at = |id: Id, path: PathClass, visible, age, last_hour| {
                                    score(&app(id, path), kind, ctx(visible, age), last_hour, &patterns)
                                };
                                let base = at(*id, *path, *visible, *age, last_hour);
                                let mut worse = Vec::new();
                                if let Some(next) = id_chain.get(i + 1) {
                                    worse.push(at(*next, *path, *visible, *age, last_hour));
                                }
                                if let Some(next) = path_chain.get(p + 1) {
                                    worse.push(at(*id, *next, *visible, *age, last_hour));
                                }
                                if let Some(next) = age_chain.get(a + 1) {
                                    worse.push(at(*id, *path, *visible, *next, last_hour));
                                }
                                if let Some(next) = visible_chain.get(v + 1) {
                                    worse.push(at(*id, *path, *next, *age, last_hour));
                                }
                                worse.push(at(*id, *path, *visible, *age, last_hour + 1));
                                for w in worse {
                                    assert!(w.score >= base.score, "{base:?} -> {w:?}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_stronger_action_never_scores_lower() {
    let sink = raw_input::RIDEV_INPUTSINK;
    let chains: Vec<Vec<ObservationKind>> = vec![
        vec![
            hook_kind(hook::WH_MOUSE_LL, true),
            hook_kind(hook::WH_GETMESSAGE, false),
            hook_kind(hook::WH_GETMESSAGE, true),
            hook_kind(hook::WH_KEYBOARD, true),
            hook_kind(hook::WH_KEYBOARD_LL, true),
        ],
        vec![hook_kind(hook::WH_KEYBOARD_LL, false), hook_kind(hook::WH_KEYBOARD_LL, true)],
        vec![hook_kind(hook::WH_KEYBOARD, false), hook_kind(hook::WH_KEYBOARD, true)],
        vec![hook_kind(1, true), hook_kind(0, false), hook_kind(0, true)],
        vec![
            raw_kind(6, raw_input::RIDEV_REMOVE, 0, true),
            raw_kind(6, 0, 1, false),
            raw_kind(6, 0, 1, true),
            raw_kind(6, sink, 1, true),
            raw_kind(6, sink, 0, true),
        ],
        vec![raw_kind(6, sink, 0, false), raw_kind(6, sink, 0, true)],
        vec![poll_kind(0), poll_kind(HEAVY_POLLING_CALLS - 1), poll_kind(HEAVY_POLLING_CALLS), poll_kind(u32::MAX)],
        vec![
            read_calls(Some(PROC), u32::MAX),
            read_calls(Some(OTHER), 1),
            read_calls(Some(OTHER), MANY_READ_CALLS - 1),
            read_calls(Some(OTHER), MANY_READ_CALLS),
            read_calls(None, u32::MAX),
        ],
        vec![
            write_class(ClipboardWriteClass::Render),
            write_class(ClipboardWriteClass::Denied),
            write_class(ClipboardWriteClass::Write),
            write_class(ClipboardWriteClass::SuspectedRewrite),
        ],
        vec![net(Some(PROC), true), net(Some(PROC), false), net(None, false)],
    ];
    for id in IDS {
        for path in PATHS {
            let app = app(id, path);
            for visible in [None, Some(true), Some(false)] {
                for chain in &chains {
                    let scores: Vec<u8> =
                        chain.iter().map(|k| score(&app, k, ctx(visible, None), 0, &[]).score).collect();
                    assert!(scores.windows(2).all(|w| w[0] <= w[1]), "{scores:?} for {chain:?}");
                }
            }
        }
    }
}

// ---- determinism and unscored kinds ----------------------------------

#[test]
fn equal_input_gives_equal_output() {
    for_every_input(|app, kind, context, last_hour, patterns| {
        // Sample the grid: comparing every point twice would only repeat the same code path.
        if last_hour != 0 || patterns.len() != 2 {
            return;
        }
        let a = score(app, kind, context, last_hour, patterns);
        let b = score(app, kind, context, last_hour, patterns);
        assert_eq!(a, b);
    });
    let patterns = all_patterns();
    let mut reversed = patterns.clone();
    reversed.reverse();
    let a = score(&app(Id::Unsigned, PathClass::Temp), &read_kind(), ctx(None, None), 0, &patterns);
    let b = score(&app(Id::Unsigned, PathClass::Temp), &read_kind(), ctx(None, None), 0, &reversed);
    assert_eq!(a, b, "the order of patterns in the input must not matter");
}

#[test]
fn unscored_kinds_return_none() {
    let app = app(Id::Untrusted, PathClass::Temp);
    let image = r"\Device\HarddiskVolume4\x.exe".to_string();
    let unscored = [
        ObservationKind::SelfTest { source: SourceId::Win32kClipboard, passed: true },
        ObservationKind::SelfTest { source: SourceId::Win32kKeyboard, passed: false },
        ObservationKind::SourceStateChanged {
            source: SourceId::Wfp,
            from: SourceState::Working,
            to: SourceState::Unavailable,
            reason: reason::ETW_SESSION_STOPPED.into(),
        },
        ObservationKind::CoverageGap {
            source: SourceId::KernelProcess,
            from_utc_ms: 1,
            to_utc_ms: 2,
            lost_events: Some(3),
            reason: reason::ETW_EVENTS_LOST.into(),
        },
        ObservationKind::ProcessStarted {
            process: PROC,
            parent: None,
            creator: None,
            image: image.clone(),
            session: 1,
        },
        ObservationKind::ProcessSeen { process: PROC, parent: Some(OTHER), image, session: 1 },
        ObservationKind::ProcessExited { process: PROC, exit_code: Some(0) },
        ObservationKind::SessionChanged {
            session: 2,
            state: SessionState::Active,
            remote: true,
            client_address: Some("198.51.100.4".into()),
            seen_at_start: false,
            user_changed: false,
            client_name_changed: false,
        },
        // What Windows stores for a reader that asked for a converted text format.
        write_class(ClipboardWriteClass::SynthesizedByRead),
        // Not about a program: `assess_inbound` scores these.
        port_scan(NetScope::Lan),
        port_scan(NetScope::Internet),
        inbound_summary(),
    ];
    let patterns = all_patterns();
    for kind in &unscored {
        let input = RiskInput {
            app: &app,
            kind,
            context: ctx(Some(false), Some(0)),
            history: HistoryView { same_capability_last_hour: 99, patterns: &patterns },
        };
        assert_eq!(assess(&input), None, "{kind:?}");
    }
    for kind in &scored_kinds() {
        let input = RiskInput { app: &app, kind, context: ProcessContext::default(), history: HistoryView::default() };
        assert!(assess(&input).is_some(), "{kind:?}");
        // A kind about a program never gets an inbound-traffic summary.
        assert_eq!(assess_inbound(kind), None, "{kind:?}");
    }
    for kind in &unscored[..unscored.len() - 3] {
        assert_eq!(assess_inbound(kind), None, "{kind:?}");
    }
}

// ---- findings about inbound traffic -----------------------------------

fn port_scan(scope: NetScope) -> ObservationKind {
    ObservationKind::PortScan {
        remote_address: match scope {
            NetScope::Lan => "fe80::1".into(),
            NetScope::Internet => "203.0.113.7".into(),
        },
        scope,
        protocols: vec![6],
        local_ports: vec![22, 445],
        port_sweep: Some(r13_model::PortSweepFinding { ports: 15, window_ms: 900 }),
        scanner: None,
    }
}

fn inbound_summary() -> ObservationKind {
    ObservationKind::InboundSummary {
        from_utc_ms: 1_796_515_200_000,
        to_utc_ms: 1_796_515_260_000,
        drops: 3,
        remotes: 2,
        lan_drops: 1,
        internet_drops: 2,
        scan_prevention_drops: 2,
        firewall_drops: 1,
        suppressed_alerts: 0,
        reply_shaped_drops: 1,
    }
}

#[test]
fn a_lan_scan_is_suspicious_and_an_internet_scan_is_info() {
    let lan = assess_inbound(&port_scan(NetScope::Lan)).expect("scored");
    assert_eq!((lan.score, lan.level), (60, RiskLevel::Suspicious));
    assert_eq!(lan.reasons, vec![RiskReason { code: "net.scan_lan".into(), weight: 60 }]);
    assert_eq!(lan.alternatives, ["device_discovery", "network_monitoring_tool", "owner_security_scan"]);
    assert_eq!(i16::from(SUSPICIOUS_THRESHOLD), Factor::ScanLan.weight(), "exactly at the suspicious threshold");

    let internet = assess_inbound(&port_scan(NetScope::Internet)).expect("scored");
    assert_eq!((internet.score, internet.level), (0, RiskLevel::Info));
    assert_eq!(internet.reasons, vec![RiskReason { code: "net.scan_internet".into(), weight: 0 }]);
    assert_eq!(internet.alternatives, ["internet_background_scanning"]);

    // The level depends on the scope alone: not on the detector, the ports or the address text.
    for scope in NetScope::ALL {
        let base = assess_inbound(&port_scan(scope)).unwrap();
        let ObservationKind::PortScan { remote_address, .. } = port_scan(scope) else { unreachable!() };
        let other = ObservationKind::PortScan {
            remote_address,
            scope,
            protocols: vec![6, 17],
            local_ports: (1..=32).collect(),
            port_sweep: None,
            scanner: Some(r13_model::ScannerFinding { failed: 400, succeeded: 0, span_ms: 1 }),
        };
        assert_eq!(assess_inbound(&other), Some(base));
    }
}

#[test]
fn an_inbound_summary_is_info_without_reasons() {
    let summary = assess_inbound(&inbound_summary()).expect("scored");
    assert_eq!(
        summary,
        RiskSummary { score: 0, level: RiskLevel::Info, reasons: Vec::new(), alternatives: Vec::new() }
    );
}

#[test]
fn findings_follow_the_summary_rules() {
    // Reasons sum to the score, the level follows the score, every alternative is explained.
    for kind in [port_scan(NetScope::Lan), port_scan(NetScope::Internet), inbound_summary()] {
        let s = assess_inbound(&kind).unwrap();
        let sum: i32 = s.reasons.iter().map(|r| i32::from(r.weight)).sum();
        assert_eq!(i32::from(s.score), sum.clamp(0, 100), "{kind:?}");
        assert_eq!(level_for(s.score), s.level);
        for reason in &s.reasons {
            assert_eq!(explain(&reason.code).map(|row| row.group), Some(FactorGroup::Finding));
        }
        assert!(s.alternatives.iter().all(|code| explain_alternative(code).is_some()));
        assert_eq!(assess_inbound(&kind), Some(s), "deterministic");
    }
    // The finding rows are used by `assess_inbound` only, never by `assess`.
    let finding_codes: Vec<&str> =
        WEIGHTS.iter().filter(|row| row.group == FactorGroup::Finding).map(|row| row.code).collect();
    assert_eq!(finding_codes, ["net.scan_lan", "net.scan_internet"]);
    for_every_input(|app, kind, context, last_hour, patterns| {
        let s = score(app, kind, context, last_hour, patterns);
        assert!(s.reasons.iter().all(|r| !finding_codes.contains(&r.code.as_str())), "{kind:?}");
    });
}

// ---- individual rules ------------------------------------------------

#[test]
fn identity_rules() {
    let k = net_kind();
    let c = ctx(None, None);
    let identity =
        |app: &AppIdentity| codes(&score(app, &k, c, 0, &[])).into_iter().map(str::to_string).next().unwrap();
    assert_eq!(codes(&score(&app(Id::Unsigned, PathClass::Other), &k, c, 0, &[])), ["unsigned", "other_path"]);
    assert_eq!(
        codes(&score(&app(Id::Unknown, PathClass::Unknown), &k, c, 0, &[])),
        ["signature_unknown", "unknown_path"]
    );
    assert_eq!(codes(&score(&app(Id::Trusted, PathClass::Other), &k, c, 0, &[])), ["signature_trusted", "other_path"]);
    assert_eq!(
        codes(&score(&app(Id::TrustedWindows, PathClass::Other), &k, c, 0, &[])),
        ["signature_trusted", "signer_microsoft_windows", "other_path"]
    );
    // An untrusted signature that merely claims to be Windows earns no bonus.
    assert_eq!(
        codes(&score(&app(Id::Untrusted, PathClass::Other), &k, c, 0, &[])),
        ["signature_untrusted", "other_path"]
    );

    // The state decides, not the hash: a readable file whose check failed is unknown, not unsigned ...
    let mut readable = app(Id::Unknown, PathClass::Other);
    readable.sha256 = Some("cd".repeat(32));
    assert_eq!(identity(&readable), "signature_unknown");
    // ... and a file confirmed unsigned stays unsigned without a hash.
    let mut no_hash = app(Id::Unsigned, PathClass::Other);
    no_hash.sha256 = None;
    assert_eq!(identity(&no_hash), "unsigned");
    // A trusted signature whose signer name could not be read is trusted, without the bonus.
    let mut unnamed = app(Id::Unknown, PathClass::Other);
    unnamed.set_checked_signer(Some(Signer { subject: String::new(), trusted: true }));
    assert_eq!(codes(&score(&unnamed, &k, c, 0, &[])), ["signature_trusted", "other_path"]);

    // Fields that contradict each other establish nothing; no mitigating factor is given.
    let mut state_without_signer = app(Id::TrustedWindows, PathClass::Other);
    state_without_signer.signer = None;
    assert_eq!(identity(&state_without_signer), "signature_unknown");
    let mut state_against_signer = app(Id::TrustedWindows, PathClass::Other);
    state_against_signer.signer = Some(Signer { subject: "Microsoft Windows".into(), trusted: false });
    assert_eq!(identity(&state_against_signer), "signature_unknown");
    let mut signer_without_state = app(Id::TrustedWindows, PathClass::Other);
    signer_without_state.signature = SignatureState::Unknown;
    assert_eq!(identity(&signer_without_state), "signature_unknown");
    let mut unsigned_with_signer = app(Id::TrustedWindows, PathClass::Other);
    unsigned_with_signer.signature = SignatureState::Unsigned;
    assert_eq!(identity(&unsigned_with_signer), "signature_unknown");
    let mut untrusted_without_signer = app(Id::Untrusted, PathClass::Other);
    untrusted_without_signer.signer = None;
    assert_eq!(identity(&untrusted_without_signer), "signature_untrusted");
}

#[test]
fn windows_signer_recognition() {
    for signer in WINDOWS_COMPONENT_SIGNERS {
        assert!(is_windows_component_signer(signer));
    }
    // The subject is the bare common name: the whole of it must match.
    for other in [
        "Microsoft Corporation",
        "microsoft windows",
        "Not Microsoft Windows",
        "Microsoft Windows ",
        " Microsoft Windows",
        "Microsoft Windows Hardware Compatibility Publisher",
        "Microsoft Windows Third Party Application Component",
        "Microsoft Windows Early Launch Anti-malware Publisher",
        "Microsoft Windows Fan Club LLC",
        // A distinguished name is not what the model supplies, and is not parsed.
        "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
        "Evil Corp, CN=Microsoft Windows",
        "",
        "ы",
    ] {
        assert!(!is_windows_component_signer(other), "{other:?}");
    }
    // End to end: a trusted certificate whose name only contains the text earns no bonus.
    let mut spoof = app(Id::Trusted, PathClass::Other);
    spoof.set_checked_signer(Some(Signer { subject: "Evil Corp, CN=Microsoft Windows".into(), trusted: true }));
    assert_eq!(codes(&score(&spoof, &net_kind(), ctx(None, None), 0, &[])), ["signature_trusted", "other_path"]);
}

#[test]
fn file_age_rules() {
    let app = app(Id::Unsigned, PathClass::Other);
    let k = net_kind();
    let age =
        |days| codes(&score(&app, &k, ctx(None, days), 0, &[])).into_iter().map(str::to_string).collect::<Vec<_>>();
    assert!(age(Some(0)).contains(&"file_age_under_1_day".to_string()));
    assert!(!age(Some(0)).contains(&"file_age_under_7_days".to_string()));
    assert!(age(Some(1)).contains(&"file_age_under_7_days".to_string()));
    assert!(age(Some(6)).contains(&"file_age_under_7_days".to_string()));
    assert_eq!(age(Some(7)), ["unsigned", "other_path"]);
    assert_eq!(age(Some(u32::MAX)), ["unsigned", "other_path"]);
    assert_eq!(age(None), ["unsigned", "other_path"]);
}

#[test]
fn visible_window_rules() {
    let app = app(Id::Unsigned, PathClass::Other);
    let has =
        |kind: &ObservationKind, context| codes(&score(&app, kind, context, 0, &[])).contains(&"no_visible_window");
    let hidden = ctx(Some(false), None);
    // Applies to clipboard and keyboard actions.
    assert!(has(&read_kind(), hidden));
    assert!(has(&write_kind(), hidden));
    assert!(has(&write_class(ClipboardWriteClass::SuspectedRewrite), hidden));
    assert!(has(&hook_kind(hook::WH_KEYBOARD_LL, true), hidden));
    assert!(has(&hook_kind(hook::WH_KEYBOARD, false), hidden));
    assert!(has(&hook_kind(0, false), hidden));
    assert!(has(&poll_kind(5), hidden));
    // Unknown and visible add nothing.
    assert!(!has(&read_kind(), ctx(None, None)));
    assert!(!has(&read_kind(), ctx(Some(true), None)));
    // Not for network attempts, hooks that cannot see keystrokes, own-data reads, raw input,
    // and not for the two informational write classes.
    assert!(!has(&net_kind(), hidden));
    assert!(!has(&net(Some(PROC), true), hidden));
    assert!(!has(&hook_kind(hook::WH_MOUSE_LL, true), hidden));
    assert!(!has(&read_calls(Some(PROC), 1), hidden));
    assert!(!has(&raw_kind(6, raw_input::RIDEV_INPUTSINK, 0, true), hidden));
    assert!(!has(&raw_kind(6, 0, 1, true), hidden));
    assert!(!has(&write_class(ClipboardWriteClass::Render), hidden));
    assert!(!has(&write_class(ClipboardWriteClass::Denied), hidden));
}

#[test]
fn session_zero_replaces_the_window_factor() {
    let app = app(Id::Unsigned, PathClass::Other);
    let zero = ProcessContext { has_visible_window: Some(false), file_age_days: None, session_zero: true };
    let s = score(&app, &read_kind(), zero, 0, &[]);
    assert_eq!(codes(&s), ["unsigned", "other_path", "clipboard_read", "session_zero"]);
    assert_eq!(s.score, 35);
    // Where the window factor does not apply, session 0 is not mentioned either.
    let s = score(&app, &net_kind(), zero, 0, &[]);
    assert_eq!(codes(&s), ["unsigned", "other_path"]);
}

#[test]
fn hook_rules() {
    let app = app(Id::Unknown, PathClass::Unknown);
    let action = |kind: &ObservationKind| {
        let s = score(&app, kind, ctx(None, None), 0, &[]);
        (s.reasons[2].code.clone(), s.reasons[2].weight)
    };
    assert_eq!(action(&hook_kind(13, true)), ("kbd_hook_low_level".into(), 30));
    assert_eq!(action(&hook_kind(13, false)), ("kbd_hook_low_level_failed".into(), 15));
    assert_eq!(action(&hook_kind(0, true)), ("kbd_hook_journal_record".into(), 30));
    assert_eq!(action(&hook_kind(0, false)), ("kbd_hook_journal_record_failed".into(), 15));
    assert_eq!(action(&hook_kind(2, true)), ("kbd_hook_keyboard".into(), 20));
    assert_eq!(action(&hook_kind(2, false)), ("kbd_hook_keyboard_failed".into(), 10));
    assert_eq!(action(&hook_kind(3, true)), ("kbd_hook_getmessage".into(), 10));
    assert_eq!(action(&hook_kind(3, false)), ("kbd_hook_getmessage_failed".into(), 5));
    // A message-filtering type from a module outside Windows sees key messages.
    let foreign = |hook_type: i32, succeeded: bool| ObservationKind::WindowsHook {
        process: PROC,
        hook_type,
        module: Some(r"C:\Users\u\AppData\Local\Temp\k.dll".into()),
        succeeded,
        repeats: None,
    };
    for hook_type in [hook::WH_CBT, hook::WH_MSGFILTER, hook::WH_SYSMSGFILTER, hook::WH_DEBUG] {
        assert_eq!(action(&foreign(hook_type, true)), ("kbd_hook_message_filter".into(), 10));
        assert_eq!(action(&foreign(hook_type, false)), ("kbd_hook_message_filter_failed".into(), 5));
    }
    // Any other type is no capability use: the informational row is the whole
    // summary, whoever made the call and however it looks.
    let worst = self::app(Id::Untrusted, PathClass::Temp);
    for other in [-1, 1, 4, 5, 7, 12, 14, 99, i32::MAX, i32::MIN] {
        for succeeded in [true, false] {
            let s = score(&worst, &hook_kind(other, succeeded), ctx(Some(false), Some(0)), 9, &all_patterns());
            assert_eq!(
                s,
                RiskSummary {
                    score: 0,
                    level: RiskLevel::Info,
                    reasons: vec![RiskReason { code: "windows_hook_other".into(), weight: 0 }],
                    alternatives: Vec::new(),
                },
                "hook type {other}"
            );
        }
    }
}

#[test]
fn hook_scoring_agrees_with_the_model_capability() {
    // A hook carries a keyboard weight, the window factor and the keyboard
    // alternatives exactly when the model says the observation is a use of
    // the keyboard-hook capability.
    let app = app(Id::Unknown, PathClass::Unknown);
    let modules = [None, Some(r"C:\Windows\System32\msctf.dll"), Some(r"C:\Users\u\AppData\Local\Temp\k.dll")];
    for hook_type in (-2..=20).chain([99, i32::MIN, i32::MAX]) {
        for (succeeded, module) in [true, false].into_iter().flat_map(|ok| modules.map(|m| (ok, m))) {
            let kind = match hook_kind(hook_type, succeeded) {
                ObservationKind::WindowsHook { process, hook_type, succeeded, repeats, .. } => {
                    ObservationKind::WindowsHook {
                        process,
                        hook_type,
                        module: module.map(str::to_string),
                        succeeded,
                        repeats,
                    }
                }
                other => other,
            };
            let s = score(&app, &kind, ctx(Some(false), None), 0, &[]);
            let keyboard = kind.capability() == Some(Capability::KbdHook);
            assert_eq!(keyboard, hook::call_sees_keystrokes(hook_type, module));
            let action = s.reasons.iter().find(|r| r.code.starts_with("kbd_hook") || r.code == "windows_hook_other");
            assert_eq!(action.is_some_and(|r| r.weight > 0), keyboard, "hook type {hook_type}");
            assert_eq!(action.is_some_and(|r| r.code == "windows_hook_other"), !keyboard);
            assert_eq!(codes(&s).contains(&"no_visible_window"), keyboard);
            assert_eq!(!s.alternatives.is_empty(), keyboard);
            // Identity and location count only for a capability use.
            assert_eq!(codes(&s).contains(&"signature_unknown"), keyboard);
            assert_eq!(s.level == RiskLevel::Info && s.score == 0, !keyboard);
        }
    }
}

#[test]
fn raw_input_rules() {
    let app = app(Id::Unknown, PathClass::Unknown);
    let action = |kind: &ObservationKind| {
        let s = score(&app, kind, ctx(Some(false), None), 0, &[]);
        if kind.capability().is_some() {
            assert_eq!(s.reasons.len(), 3, "raw input never gets the generic window factor");
            (s.reasons[2].code.clone(), s.reasons[2].weight)
        } else {
            // No keyboard added: no capability use, the action row is the whole summary.
            assert_eq!((s.reasons.len(), s.score, s.level), (1, 0, RiskLevel::Info), "{kind:?}");
            assert!(s.alternatives.is_empty());
            (s.reasons[0].code.clone(), s.reasons[0].weight)
        }
    };
    let sink = raw_input::RIDEV_INPUTSINK;
    let exsink = raw_input::RIDEV_EXINPUTSINK;
    assert_eq!(action(&raw_kind(6, sink, 0, true)), ("raw_input_sink_hidden".into(), 30));
    assert_eq!(action(&raw_kind(7, exsink, 0, true)), ("raw_input_sink_hidden".into(), 30));
    assert_eq!(action(&raw_kind(6, sink, 1, true)), ("raw_input_sink_visible".into(), 12));
    assert_eq!(action(&raw_kind(6, 0, 0, true)), ("raw_input_foreground".into(), 5));
    assert_eq!(action(&raw_kind(6, sink, 0, false)), ("raw_input_sink_hidden_failed".into(), 15));
    assert_eq!(action(&raw_kind(6, sink, 1, false)), ("raw_input_sink_visible_failed".into(), 6));
    assert_eq!(action(&raw_kind(6, 0, 0, false)), ("raw_input_foreground_failed".into(), 2));
    assert_eq!(action(&raw_kind(6, raw_input::RIDEV_REMOVE | sink, 0, true)), ("raw_input_remove".into(), 0));
    assert_eq!(action(&raw_kind(2, sink, 0, true)), ("raw_input_other_device".into(), 0));
    assert_eq!(action(&raw_kind(6, raw_input::RIDEV_EXCLUDE | sink, 0, true)), ("raw_input_other_device".into(), 0));
    assert_eq!(action(&raw_kind(0, raw_input::RIDEV_PAGEONLY | sink, 0, true)), ("raw_input_sink_hidden".into(), 30));
    // A keyboard usage number on another usage page is not a keyboard.
    let vendor = ObservationKind::RawInputRegistration {
        process: PROC,
        usage_page: 0xFF00,
        usage: 6,
        flags: sink,
        windows: 0,
        visible_windows: 0,
        succeeded: true,
    };
    assert_eq!(action(&vendor), ("raw_input_other_device".into(), 0));
}

#[test]
fn key_polling_rules() {
    let app = app(Id::Unknown, PathClass::Unknown);
    let c = ctx(None, None);
    assert_eq!(score(&app, &poll_kind(0), c, 0, &[]).score, 25 + 25);
    assert_eq!(score(&app, &poll_kind(999), c, 0, &[]).score, 25 + 25);
    assert_eq!(score(&app, &poll_kind(1000), c, 0, &[]).score, 25 + 25 + 10);
    assert_eq!(score(&app, &poll_kind(u32::MAX), c, 0, &[]).score, 25 + 25 + 10);
    // The history counter is about clipboard reads only.
    assert_eq!(score(&app, &poll_kind(0), c, 50, &[]).score, 25 + 25);
}

#[test]
fn clipboard_read_rules() {
    let app = app(Id::Unknown, PathClass::Unknown);
    let c = ctx(None, None);
    assert_eq!(score(&app, &read_kind(), c, 0, &[]).score, 25 + 10);
    assert_eq!(score(&app, &read_kind(), c, 2, &[]).score, 25 + 10);
    let repeated = score(&app, &read_kind(), c, 3, &[]);
    assert_eq!(repeated.score, 25 + 10 + 10);
    assert!(codes(&repeated).contains(&"clipboard_read_repeated"));

    // One record is one occasion; the number of requests folded into it matters only when it is very large.
    assert_eq!(score(&app, &read_calls(Some(OTHER), 0), c, 0, &[]).score, 25 + 10);
    assert_eq!(score(&app, &read_calls(Some(OTHER), MANY_READ_CALLS - 1), c, 0, &[]).score, 25 + 10);
    let many = score(&app, &read_calls(Some(OTHER), MANY_READ_CALLS), c, 0, &[]);
    assert_eq!(codes(&many), ["signature_unknown", "unknown_path", "clipboard_read", "clipboard_read_many_calls"]);
    assert_eq!(many.score, 25 + 10 + 10);
    assert_eq!(score(&app, &read_calls(None, u32::MAX), c, 3, &[]).score, 25 + 10 + 10 + 10);

    // Reading back one's own data is informational, however often and with however many requests.
    let s = score(&app, &read_calls(Some(PROC), u32::MAX), ctx(Some(false), None), 100, &[]);
    assert_eq!(codes(&s), ["signature_unknown", "unknown_path", "clipboard_read_own_data"]);
    // A weak key (creation time unknown) cannot establish that.
    let weak = ProcessKey::weak(7);
    let not_proven = ObservationKind::ClipboardRead { caller: weak, owner: Some(weak), sequence: 1, calls: 1 };
    assert!(codes(&score(&app, &not_proven, c, 0, &[])).contains(&"clipboard_read"));
}

#[test]
fn clipboard_write_rules() {
    let app = app(Id::Unknown, PathClass::Unknown);
    let c = ctx(None, None);
    let action = |class| {
        let s = score(&app, &write_class(class), c, 100, &[]);
        assert_eq!(s.reasons.len(), 3);
        assert_eq!(s.alternatives, ["any_copy_action"]);
        (s.reasons[2].code.clone(), s.reasons[2].weight)
    };
    assert_eq!(action(ClipboardWriteClass::Write), ("clipboard_write".into(), 5));
    // The presumed write is weighted as a write; the suspicion itself is the pattern.
    assert_eq!(action(ClipboardWriteClass::SuspectedRewrite), ("clipboard_write_suspected_rewrite".into(), 5));
    // Rendering promised data is part of the earlier copy, a refused call is information.
    assert_eq!(action(ClipboardWriteClass::Render), ("clipboard_write_render".into(), 0));
    assert_eq!(action(ClipboardWriteClass::Denied), ("clipboard_write_denied".into(), 0));
    // The number of calls folded into the record changes nothing.
    let one =
        ObservationKind::ClipboardWrite { writer: PROC, class: ClipboardWriteClass::Write, calls: 1, rewrite: None };
    let many = ObservationKind::ClipboardWrite {
        writer: PROC,
        class: ClipboardWriteClass::Write,
        calls: u32::MAX,
        rewrite: None,
    };
    assert_eq!(score(&app, &one, c, 0, &[]), score(&app, &many, c, 0, &[]));

    // What Windows synthesised for a reader scores nothing at all, whatever the history says.
    let synthesized = write_class(ClipboardWriteClass::SynthesizedByRead);
    assert_eq!(synthesized.capability(), None);
    let patterns = all_patterns();
    let input = RiskInput {
        app: &app,
        kind: &synthesized,
        context: ctx(Some(false), Some(0)),
        history: HistoryView { same_capability_last_hour: 50, patterns: &patterns },
    };
    assert_eq!(assess(&input), None);
}

#[test]
fn network_rules() {
    let app = app(Id::Unsigned, PathClass::Other);
    let c = ctx(Some(false), None);
    // An attempt has no action weight, with or without a process instance.
    assert_eq!(codes(&score(&app, &net_kind(), c, 0, &[])), ["unsigned", "other_path"]);
    assert_eq!(score(&app, &net(None, false), c, 0, &[]), score(&app, &net_kind(), c, 0, &[]));
    // A cut existing connection is named as what it is and adds nothing.
    let cut = score(&app, &net(Some(PROC), true), c, 0, &[]);
    assert_eq!(codes(&cut), ["unsigned", "other_path", "net_existing_connection_cut"]);
    assert_eq!(cut.score, 25);
    assert!(cut.alternatives.is_empty());
}

#[test]
fn patterns_add_their_weight_once_per_kind() {
    let app = app(Id::Unknown, PathClass::Unknown);
    let one = [all_patterns().remove(1)];
    let twice = [one[0].clone(), one[0].clone()];
    let a = score(&app, &read_kind(), ctx(None, None), 0, &one);
    let b = score(&app, &read_kind(), ctx(None, None), 0, &twice);
    assert_eq!(a, b);
    assert_eq!(a.score, 25 + 10 + 30);

    let all = score(&app, &net_kind(), ctx(None, None), 0, &all_patterns());
    assert_eq!(
        codes(&all),
        [
            "signature_unknown",
            "unknown_path",
            "first_network_after_collection",
            "clipboard_to_shell",
            "clipper_suspect",
            "repeated_background_read"
        ]
    );
    assert_eq!(all.score, 100);
}

#[test]
fn alternatives_follow_the_action_and_the_patterns() {
    let app = app(Id::Unsigned, PathClass::Temp);
    let alt =
        |kind: &ObservationKind, patterns: &[Pattern]| score(&app, kind, ctx(None, None), 0, patterns).alternatives;
    assert_eq!(
        alt(&hook_kind(13, true), &[]),
        ["hotkey_utility", "accessibility_tool", "game_overlay", "keyboard_layout_switcher"]
    );
    assert!(alt(&hook_kind(hook::WH_MOUSE_LL, true), &[]).is_empty(), "information only: nothing to explain away");
    assert_eq!(alt(&raw_kind(6, 0, 1, true), &[]), ["game", "media_keys_handler"]);
    assert_eq!(alt(&poll_kind(1), &[]), ["game", "hotkey_utility"]);
    assert_eq!(
        alt(&read_kind(), &[]),
        ["clipboard_manager", "password_manager", "remote_desktop_client", "office_app"]
    );
    assert_eq!(alt(&write_kind(), &[]), ["any_copy_action"]);
    assert!(alt(&net_kind(), &[]).is_empty());
    assert_eq!(alt(&net_kind(), &all_patterns()[..1]), ["update_check", "cloud_sync", "unrelated_network_activity"]);
    // The clipper hypothesis names the invisible clear first.
    assert_eq!(
        alt(&write_class(ClipboardWriteClass::SuspectedRewrite), &all_patterns()[2..3]),
        ["any_copy_action", "clipboard_cleared_by_another_program", "clipboard_manager", "remote_desktop_client"]
    );
    // Pattern alternatives are appended without repeating what the action already listed.
    assert_eq!(
        alt(&read_kind(), &all_patterns()),
        [
            "clipboard_manager",
            "password_manager",
            "remote_desktop_client",
            "office_app",
            "update_check",
            "cloud_sync",
            "unrelated_network_activity",
            "user_pasted_own_command",
            "clipboard_cleared_by_another_program"
        ]
    );
    assert!(alternatives_for("nothing").is_empty());
    assert!(alternatives_for("").is_empty());
    // Every pattern and every scored capability has an entry.
    for factor in PATTERN_FACTORS {
        assert!(!alternatives_for(factor.code()).is_empty(), "{}", factor.code());
    }
    for capability in
        [Capability::KbdHook, Capability::KbdRaw, Capability::KbdPoll, Capability::ClipRead, Capability::ClipWrite]
    {
        assert!(!alternatives_for(capability.as_str()).is_empty());
    }
}

#[test]
fn every_alternative_code_has_exactly_one_explanation() {
    // Triggers are capability wire names, pattern codes or finding codes.
    for row in ALTERNATIVES {
        let is_capability = Capability::ALL.iter().any(|capability| capability.as_str() == row.trigger);
        let is_pattern = PATTERN_FACTORS.iter().any(|factor| factor.code() == row.trigger);
        let is_finding = explain(row.trigger).is_some_and(|found| found.group == FactorGroup::Finding);
        assert!(is_capability || is_pattern || is_finding, "{}", row.trigger);
        assert_eq!(ALTERNATIVES.iter().filter(|other| other.trigger == row.trigger).count(), 1);
        assert!(!row.codes.is_empty());
        for code in row.codes {
            assert!(explain_alternative(code).is_some(), "{code} has no explanation");
            assert_eq!(row.codes.iter().filter(|other| *other == code).count(), 1);
        }
    }
    // And no explanation is left without a use.
    for text in ALTERNATIVE_TEXTS {
        assert!(ALTERNATIVES.iter().any(|row| row.codes.contains(&text.code)), "{} is unused", text.code);
        assert_eq!(ALTERNATIVE_TEXTS.iter().filter(|other| other.code == text.code).count(), 1);
        assert!(!text.explanation.is_empty());
        assert!(text.code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        assert!(explain(text.code).is_none(), "{} is also a reason code", text.code);
        assert_eq!(explain_alternative(text.code), Some(text));
    }
    assert_eq!(explain_alternative("nothing"), None);
}

#[test]
fn example_from_the_specification_is_reproduced() {
    // A week-old unsigned program in Temp, without a window, installs a
    // low-level keyboard hook: 20 + 25 + 8 + 30 + 15 = 98.
    let hook = hook_kind(hook::WH_KEYBOARD_LL, true);
    let s = score(&app(Id::Unsigned, PathClass::Temp), &hook, ctx(Some(false), Some(5)), 0, &[]);
    assert_eq!(
        s.reasons,
        vec![
            RiskReason { code: "unsigned".into(), weight: 20 },
            RiskReason { code: "temp_path".into(), weight: 25 },
            RiskReason { code: "file_age_under_7_days".into(), weight: 8 },
            RiskReason { code: "kbd_hook_low_level".into(), weight: 30 },
            RiskReason { code: "no_visible_window".into(), weight: 15 },
        ]
    );
    assert_eq!((s.score, s.level), (98, RiskLevel::Suspicious));

    // The same hook from a Microsoft-signed program in Program Files with a window: 30 - 15 - 5 = 10.
    let mut signed = app(Id::Trusted, PathClass::ProgramFiles);
    signed.set_checked_signer(Some(Signer { subject: "Microsoft Corporation".into(), trusted: true }));
    let s = score(&signed, &hook, ctx(Some(true), Some(400)), 0, &[]);
    assert_eq!((s.score, s.level), (10, RiskLevel::Info));
}
