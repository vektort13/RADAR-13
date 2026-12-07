//! The public API used the way the service is expected to wire it:
//! observation -> dossier -> risk -> grouping, journal records -> dossier
//! rows and activity chart, inbound attempts -> scan.

use std::net::{IpAddr, Ipv4Addr};

use r13_analytics::activity::ActivityIndex;
use r13_analytics::catalog::catalog;
use r13_analytics::dossier::{DossierBook, MAX_APP_SUMMARIES, Pattern};
use r13_analytics::grouping::{
    Candidate, IncidentGrouper, NotificationText, Placement, Presentation, lock_screen_redact, unanswered_default,
};
use r13_analytics::risk::{self, MITIGATION_CAP_CODE, ProcessContext, RiskInput};
use r13_analytics::scan::{Attempt, ScanDetector};
use r13_model::{
    AppIdentity, BootId, BucketCount, Capability, ClipboardWriteClass, Decision, Evidence, GENESIS_HASH,
    JOURNAL_SCHEMA, JournalRecord, Mode, NetDirection, Observation, ObservationKind, PathClass, ProcessKey,
    PromptTiming, RecordBody, RiskLevel, RiskSummary, Signer, SourceId, Timestamp,
};

const T0: i64 = 1_796_515_200_000;
const NORMAL: Presentation = Presentation { mode: Mode::Ask, quiet: false };

/// A process instance as the service resolves it: the exact key and the program's identity.
struct Proc {
    key: ProcessKey,
    app: AppIdentity,
}

fn process(pid: u32, path: &str, path_class: PathClass, signer: Option<&str>) -> Proc {
    let mut app = AppIdentity::from_path_only(path, path_class);
    app.sha256 = Some(format!("{pid:064x}"));
    // The signature check completed: signed by `signer`, or not signed at all.
    app.set_checked_signer(signer.map(|subject| Signer { subject: subject.to_string(), trusted: true }));
    Proc { key: ProcessKey::new(pid, 133_000_000_000_000_000 + u64::from(pid)), app }
}

fn observed(at: i64, source: SourceId, kind: ObservationKind) -> Observation {
    Observation { at: Timestamp::new(at, 0), source, evidence: Evidence::Observed, kind }
}

/// The journal record the service writes for an observation.
fn journal_record(seq: u64, observation: &Observation, app: &AppIdentity, risk: Option<RiskSummary>) -> JournalRecord {
    JournalRecord {
        schema: JOURNAL_SCHEMA,
        seq,
        boot: BootId("01dd7d7682335cc0".into()),
        generation: 1,
        at: Timestamp::new(observation.at.utc_ms + 1, seq),
        policy_version: 1,
        body: RecordBody::Observation {
            observation: observation.clone(),
            app: Some(app.clone()),
            session: None,
            verdict: None,
            risk,
        },
        prev: GENESIS_HASH.into(),
        hash: GENESIS_HASH.into(),
    }
}

const WINDOWED: ProcessContext =
    ProcessContext { has_visible_window: Some(true), file_age_days: Some(400), session_zero: false };

#[test]
fn paste_and_run_lure_reaches_the_user_as_one_popup() {
    let mut book = DossierBook::new();
    let mut grouper = IncidentGrouper::new();
    let mut activity = ActivityIndex::new();
    let mut journal = Vec::new();
    let browser = process(
        4100,
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        PathClass::ProgramFiles,
        Some("Google LLC"),
    );
    let shell = process(
        5200,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        PathClass::System,
        Some("Microsoft Windows"),
    );

    // The page copies a command; an ordinary, low-attention event.
    let write = observed(
        T0,
        SourceId::Win32kClipboard,
        ObservationKind::ClipboardWrite {
            writer: browser.key,
            class: ClipboardWriteClass::Write,
            calls: 3,
            rewrite: None,
        },
    );
    let delta = book.apply(&write, Some(&browser.app));
    assert!(delta.new_app && delta.patterns.is_empty());
    let summary =
        risk::assess(&RiskInput { app: &browser.app, kind: &write.kind, context: WINDOWED, history: delta.history() })
            .expect("clipboard writes are scored");
    assert_eq!((summary.score, summary.level), (0, RiskLevel::Info));
    book.record_risk(&browser.app.key, &summary, write.at.utc_ms);
    journal.push(journal_record(1, &write, &browser.app, Some(summary)));

    // Eight seconds later a shell reads it (two requests folded into one record).
    let read = observed(
        T0 + 8000,
        SourceId::Win32kClipboard,
        ObservationKind::ClipboardRead { caller: shell.key, owner: Some(browser.key), sequence: 77, calls: 2 },
    );
    let delta = book.apply(&read, Some(&shell.app));
    assert_eq!(
        delta.patterns,
        [Pattern::ClipboardToShell { writer: browser.app.key.clone(), reader: shell.app.key.clone(), within_ms: 8000 }]
    );

    // The reader is a Microsoft-signed system tool. Its signature may not hide the pattern.
    let summary =
        risk::assess(&RiskInput { app: &shell.app, kind: &read.kind, context: WINDOWED, history: delta.history() })
            .expect("clipboard reads are scored");
    assert_eq!((summary.score, summary.level), (30, RiskLevel::Attention));
    let total: i32 = summary.reasons.iter().map(|reason| i32::from(reason.weight)).sum();
    assert_eq!(total, 30, "the reasons explain the whole score");
    assert!(summary.reasons.iter().any(|reason| reason.code == "clipboard_to_shell" && reason.weight == 30));
    assert!(summary.reasons.iter().any(|reason| reason.code == MITIGATION_CAP_CODE && reason.weight == 25));
    // Every code the summary carries is in the catalogue the interface translates.
    let vocabulary = catalog();
    for reason in &summary.reasons {
        assert!(vocabulary.reasons.iter().any(|entry| entry.code == reason.code), "{}", reason.code);
    }
    for code in &summary.alternatives {
        assert!(vocabulary.alternatives.iter().any(|entry| entry.code == code), "{code}");
    }
    assert!(summary.alternatives.iter().any(|code| code == "user_pasted_own_command"));
    assert!(book.record_risk(&shell.app.key, &summary, read.at.utc_ms));
    journal.push(journal_record(2, &read, &shell.app, Some(summary.clone())));

    // One pop-up; the further reads of the same paste update it.
    let candidate = |at| Candidate {
        app: shell.app.key.clone(),
        capability: Capability::ClipRead,
        timing: PromptTiming::After,
        level: summary.level,
        at_utc_ms: at,
    };
    assert!(grouper.offer(candidate(T0 + 8000), NORMAL).interrupts());
    assert!(matches!(grouper.offer(candidate(T0 + 8010), NORMAL), Placement::UpdateExisting { count: 2, .. }));

    // The applications view shows both programs, the shell with its recorded risk first.
    let rows = book.summaries(T0 + 60_000, MAX_APP_SUMMARIES);
    assert_eq!((rows.rows.len(), rows.total), (2, 2));
    assert_eq!(rows.rows[0].app.key, shell.app.key);
    assert_eq!(rows.rows[0].risk.as_ref().map(|risk| risk.level), Some(RiskLevel::Attention));
    assert_eq!(rows.rows[1].risk.as_ref().map(|risk| risk.level), Some(RiskLevel::Info));

    // The activity chart, fed with the journal records, shows the minute.
    for record in &journal {
        activity.apply_record(record);
    }
    let minute = activity.query(T0, T0 + 60_000, 60_000).expect("a valid request");
    assert_eq!(
        minute[0].counts,
        [
            BucketCount { capability: Capability::ClipRead, count: 1 },
            BucketCount { capability: Capability::ClipWrite, count: 1 }
        ]
    );
    assert_eq!((minute[0].attention, minute[0].suspicious), (1, 0));

    // After a restart both are rebuilt from the journal alone.
    let mut rebuilt_book = DossierBook::new();
    rebuilt_book.replay(&journal);
    assert_eq!(rebuilt_book.summaries(T0 + 60_000, MAX_APP_SUMMARIES), rows);
    let mut rebuilt_activity = ActivityIndex::new();
    rebuilt_activity.replay(&journal);
    assert_eq!(rebuilt_activity, activity);
}

#[test]
fn collection_followed_by_a_first_connection_is_a_scored_hypothesis() {
    let mut book = DossierBook::new();
    let tool = process(6300, r"C:\Users\u\AppData\Local\Temp\helper.exe", PathClass::Temp, None);
    let hidden = ProcessContext { has_visible_window: Some(false), file_age_days: Some(0), session_zero: false };

    let poll = observed(
        T0,
        SourceId::Win32kKeyboard,
        ObservationKind::KeyStatePolling { process: tool.key, background_calls: 1500, ms_since_last_key: Some(20) },
    );
    let delta = book.apply(&poll, Some(&tool.app));
    assert_eq!(delta.first_time_capability, Some(Capability::KbdPoll));
    let summary =
        risk::assess(&RiskInput { app: &tool.app, kind: &poll.kind, context: hidden, history: delta.history() })
            .expect("key polling is scored");
    // unsigned 20 + temp 25 + new file 15 + no window 15 + polling 25 + heavy 10 = 110, clamped.
    assert_eq!((summary.score, summary.level), (100, RiskLevel::Suspicious));

    // The filtering platform names the program file, never a process: the service resolves the
    // identity from the image path and passes it along.
    let connect = observed(
        T0 + 3000,
        SourceId::Wfp,
        ObservationKind::NetworkAttempt {
            process: None,
            image: Some(r"\device\harddiskvolume3\users\u\appdata\local\temp\helper.exe".into()),
            direction: Some(NetDirection::Outbound),
            protocol: Some(6),
            remote_address: Some("203.0.113.50".into()),
            remote_port: Some(443),
            local_port: None,
            blocked: true,
            existing_connection: false,
        },
    );
    // Without the resolved identity the record is attributed to nobody.
    let mut unresolved = DossierBook::new();
    unresolved.apply(&poll, Some(&tool.app));
    assert!(unresolved.apply(&connect, None).app.is_none());

    let delta = book.apply(&connect, Some(&tool.app));
    assert_eq!(
        delta.patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::KbdPoll], quiet_ms: None }]
    );
    let summary =
        risk::assess(&RiskInput { app: &tool.app, kind: &connect.kind, context: hidden, history: delta.history() })
            .expect("network attempts are scored");
    // unsigned 20 + temp 25 + new file 15 + pattern 25; no window factor for a network attempt.
    assert_eq!((summary.score, summary.level), (85, RiskLevel::Suspicious));
    assert!(!summary.alternatives.is_empty(), "a pattern always comes with other explanations");

    // A connection that the restriction cut afterwards is not a new attempt.
    let ObservationKind::NetworkAttempt { process, image, direction, protocol, remote_address, remote_port, .. } =
        connect.kind.clone()
    else {
        unreachable!("built above")
    };
    let cut = observed(
        T0 + 4000,
        SourceId::Wfp,
        ObservationKind::NetworkAttempt {
            process,
            image,
            direction,
            protocol,
            remote_address,
            remote_port,
            local_port: Some(50_000),
            blocked: true,
            existing_connection: true,
        },
    );
    let delta = book.apply(&cut, Some(&tool.app));
    assert!(delta.patterns.is_empty());
    assert_eq!(book.get(&tool.app.key).unwrap().capability(Capability::Net).unwrap().count(), 1);

    // Process bookkeeping is never scored.
    let exit = ObservationKind::ProcessExited { process: tool.key, exit_code: Some(0) };
    assert!(
        risk::assess(&RiskInput { app: &tool.app, kind: &exit, context: hidden, history: delta.history() }).is_none()
    );
}

#[test]
fn quiet_mode_changes_the_presentation_and_not_the_decision() {
    let mut grouper = IncidentGrouper::new();
    let app = AppIdentity::from_path_only(r"C:\Apps\Notes\notes.exe", PathClass::Other).key;
    let blocked = Candidate {
        app: app.clone(),
        capability: Capability::Net,
        timing: PromptTiming::Before,
        level: RiskLevel::Attention,
        at_utc_ms: T0,
    };
    let quiet = Presentation { mode: Mode::Ask, quiet: true };
    let placement = grouper.offer(blocked, quiet);
    assert!(matches!(placement, Placement::Digest { .. }));
    assert_eq!(placement.incident().unanswered_default(), Some(Decision::Deny));
    assert_eq!(unanswered_default(PromptTiming::Before), Some(Decision::Deny));

    let away = grouper.digest(T0);
    assert_eq!(away.len(), 1);
    assert_eq!((away[0].app.clone(), away[0].count, away[0].shown), (app, 1, false));

    // A protection problem is shown even in quiet mode.
    let problem = Candidate {
        app: AppIdentity::from_path_only("sensor:win32k-keyboard", PathClass::Unknown).key,
        capability: Capability::KbdHook,
        timing: PromptTiming::ProtectionProblem,
        level: RiskLevel::Suspicious,
        at_utc_ms: T0 + 1,
    };
    assert!(grouper.offer(problem, quiet).interrupts());

    // In learning mode a suspicious incident is shown, a lesser one waits in the digest.
    let learning = Presentation { mode: Mode::Learning, quiet: false };
    let hook = |level, at| Candidate {
        app: AppIdentity::from_path_only(r"C:\Tools\keys.exe", PathClass::Other).key,
        capability: Capability::KbdHook,
        timing: PromptTiming::After,
        level,
        at_utc_ms: at,
    };
    assert!(matches!(grouper.offer(hook(RiskLevel::Attention, T0 + 2), learning), Placement::Digest { .. }));
    assert!(grouper.offer(hook(RiskLevel::Suspicious, T0 + 3), learning).interrupts());

    // What may appear on a locked screen names the program and nothing else about it.
    let text = lock_screen_redact(&NotificationText {
        title: r"Connection blocked for C:\Apps\Notes\notes.exe".into(),
        body: "It tried to reach sync.example.net and stays blocked until you decide.".into(),
        app_name: r"C:\Apps\Notes\notes.exe".into(),
        app_path: Some(r"C:\Apps\Notes\notes.exe".into()),
        command_line: Some(r#""C:\Apps\Notes\notes.exe" --profile work"#.into()),
        host: Some("sync.example.net".into()),
    });
    assert_eq!(text.app_name, "notes.exe");
    assert_eq!(text.title, "Connection blocked for [hidden]");
    assert_eq!(text.body, "It tried to reach [hidden] and stays blocked until you decide.");
    assert_eq!((text.app_path, text.command_line, text.host), (None, None, None));
}

#[test]
fn a_port_sweep_raises_one_alert_per_detector() {
    let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let prober = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77));
    let mut detector = ScanDetector::with_allowlist([gateway]).expect("one address fits the allowlist");

    let mut alerts = Vec::new();
    for n in 0..40u16 {
        let at = T0 + i64::from(n) * 100;
        // The gateway touches the same ports and is ignored.
        assert!(
            detector
                .observe(Attempt {
                    remote: gateway,
                    remote_port: 53,
                    local_port: 1000 + n,
                    protocol: 6,
                    accepted: false,
                    at_utc_ms: at
                })
                .is_none()
        );
        if let Some(alert) = detector.observe(Attempt {
            remote: prober,
            remote_port: 40_000,
            local_port: 1000 + n,
            protocol: 6,
            accepted: false,
            at_utc_ms: at,
        }) {
            alerts.push((n, alert));
        }
    }
    assert_eq!(alerts.len(), 2);

    // Four refused first contacts are enough for the random walk ...
    let (n, first) = alerts[0];
    assert_eq!((n, first.remote), (3, prober));
    let scanner = first.scanner.expect("random-walk finding");
    assert_eq!((scanner.failed, scanner.succeeded, scanner.span_ms), (4, 0, 300));
    assert!(first.port_sweep.is_none());

    // ... and the fifteenth distinct port completes the sweep.
    let (n, second) = alerts[1];
    assert_eq!(n, 14);
    let sweep = second.port_sweep.expect("sliding-window finding");
    assert_eq!((sweep.ports, sweep.window_ms), (15, 1400));
    assert!(second.scanner.is_none());

    assert!(detector.status(&gateway).is_none());
    assert_eq!(detector.stats().tracked_remotes, 1);
}
