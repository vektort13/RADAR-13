use r13_model::{
    Actor, BootId, Evidence, GENESIS_HASH, JOURNAL_SCHEMA, MAX_FRAME_BYTES, NetScope, PathClass, PolicyChange,
    RiskReason, RuleId, SETTING_WFP_NET_EVENT_KEYWORDS, ScannerFinding, SessionState, Signer, SourceId, SourceState,
    Timestamp, reason,
};

use super::*;
use crate::risk::{ProcessContext, RiskInput, assess};

const T0: i64 = 1_796_515_200_000;
const SECOND: i64 = 1000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;

const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const NOTES: &str = r"C:\Apps\Notes\notes.exe";
const CLIP: &str = r"C:\Users\u\AppData\Local\Temp\clip.exe";

const WRITE: ClipboardWriteClass = ClipboardWriteClass::Write;
const RENDER: ClipboardWriteClass = ClipboardWriteClass::Render;
const SYNTHESIZED: ClipboardWriteClass = ClipboardWriteClass::SynthesizedByRead;
const REWRITE: ClipboardWriteClass = ClipboardWriteClass::SuspectedRewrite;
const DENIED: ClipboardWriteClass = ClipboardWriteClass::Denied;
const NOT_WRITES: [ClipboardWriteClass; 3] = [RENDER, SYNTHESIZED, DENIED];

fn hash(n: u32) -> String {
    format!("{n:064x}")
}

fn identity(path: &str, sha256: Option<String>) -> AppIdentity {
    let mut app = AppIdentity::from_path_only(path, PathClass::Other);
    app.sha256 = sha256;
    app
}

/// A process instance as the service knows it: its exact key and the identity
/// of its program. The book is given the two separately, as the journal
/// stores them.
#[derive(Clone, Debug)]
struct Proc {
    key: ProcessKey,
    app: AppIdentity,
}

/// A process instance with an exact key derived from the PID.
fn process(pid: u32, path: &str) -> Proc {
    Proc { key: ProcessKey::new(pid, 1_000_000 + u64::from(pid)), app: identity(path, Some(hash(1))) }
}

fn app_path(n: u32) -> String {
    format!(r"C:\Apps\app{n}\app{n}.exe")
}

fn obs(at: i64, kind: ObservationKind) -> Observation {
    Observation { at: Timestamp::new(at, 0), source: SourceId::Win32kClipboard, evidence: Evidence::Observed, kind }
}

fn read_kind(caller: ProcessKey, owner: Option<ProcessKey>, sequence: u32) -> ObservationKind {
    ObservationKind::ClipboardRead { caller, owner, sequence, calls: 2 }
}

fn read(book: &mut DossierBook, p: &Proc, owner: Option<ProcessKey>, sequence: u32, at: i64) -> DossierDelta {
    book.apply(&obs(at, read_kind(p.key, owner, sequence)), Some(&p.app))
}

fn write_kind(writer: ProcessKey, class: ClipboardWriteClass) -> ObservationKind {
    ObservationKind::ClipboardWrite { writer, class, calls: 3, rewrite: None }
}

fn write_as(book: &mut DossierBook, p: &Proc, class: ClipboardWriteClass, at: i64) -> DossierDelta {
    book.apply(&obs(at, write_kind(p.key, class)), Some(&p.app))
}

fn write(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    write_as(book, p, WRITE, at)
}

fn net_kind(process: Option<ProcessKey>, direction: NetDirection, existing_connection: bool) -> ObservationKind {
    ObservationKind::NetworkAttempt {
        process,
        image: Some(r"\device\harddiskvolume4\apps\tool.exe".into()),
        direction: Some(direction),
        protocol: Some(6),
        remote_address: Some("203.0.113.9".into()),
        remote_port: Some(443),
        local_port: None,
        blocked: true,
        existing_connection,
    }
}

fn net(book: &mut DossierBook, p: &Proc, direction: NetDirection, at: i64) -> DossierDelta {
    book.apply(&obs(at, net_kind(Some(p.key), direction, false)), Some(&p.app))
}

fn net_out(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    net(book, p, NetDirection::Outbound, at)
}

/// A cut of a connection that existed before the restriction.
fn net_cut(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    book.apply(&obs(at, net_kind(Some(p.key), NetDirection::Outbound, true)), Some(&p.app))
}

/// An outbound attempt for which the platform named only the program file.
fn net_by_image(book: &mut DossierBook, app: Option<&AppIdentity>, at: i64) -> DossierDelta {
    book.apply(&obs(at, net_kind(None, NetDirection::Outbound, false)), app)
}

fn hook_kind(process: ProcessKey, hook_type: i32, succeeded: bool) -> ObservationKind {
    ObservationKind::WindowsHook { process, hook_type, module: None, succeeded, repeats: None }
}

fn hook(book: &mut DossierBook, p: &Proc, hook_type: i32, succeeded: bool, at: i64) -> DossierDelta {
    book.apply(&obs(at, hook_kind(p.key, hook_type, succeeded)), Some(&p.app))
}

fn raw_kind(process: ProcessKey, usage: u16, flags: u32, succeeded: bool) -> ObservationKind {
    ObservationKind::RawInputRegistration {
        process,
        usage_page: 1,
        usage,
        flags,
        windows: 1,
        visible_windows: 0,
        succeeded,
    }
}

fn raw(book: &mut DossierBook, p: &Proc, usage: u16, flags: u32, succeeded: bool, at: i64) -> DossierDelta {
    book.apply(&obs(at, raw_kind(p.key, usage, flags, succeeded)), Some(&p.app))
}

fn poll_kind(process: ProcessKey) -> ObservationKind {
    ObservationKind::KeyStatePolling { process, background_calls: 10, ms_since_last_key: Some(5) }
}

fn poll(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    book.apply(&obs(at, poll_kind(p.key)), Some(&p.app))
}

fn start_kind(p: &Proc) -> ObservationKind {
    ObservationKind::ProcessStarted {
        process: p.key,
        parent: None,
        creator: None,
        image: p.app.path.clone(),
        session: 1,
    }
}

fn start(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    book.apply(&obs(at, start_kind(p)), Some(&p.app))
}

fn seen_kind(p: &Proc) -> ObservationKind {
    ObservationKind::ProcessSeen { process: p.key, parent: None, image: p.app.path.clone(), session: 1 }
}

fn seen(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    book.apply(&obs(at, seen_kind(p)), Some(&p.app))
}

fn exit_kind(process: ProcessKey) -> ObservationKind {
    ObservationKind::ProcessExited { process, exit_code: Some(0) }
}

fn exit(book: &mut DossierBook, p: &Proc, at: i64) -> DossierDelta {
    book.apply(&obs(at, exit_kind(p.key)), Some(&p.app))
}

fn risk(score: u8) -> RiskSummary {
    RiskSummary {
        score,
        level: crate::risk::level_for(score),
        reasons: vec![RiskReason { code: "unsigned".into(), weight: 20 }],
        alternatives: vec!["game".into()],
    }
}

fn rewrite_pattern(victim: Option<&Proc>, within_ms: Option<u64>, repeats: u32) -> Pattern {
    Pattern::ClipperSuspect {
        basis: ClipperBasis::ReadThenRewrite,
        victim_writer: victim.map(|p| p.app.key.clone()),
        within_ms,
        repeats,
    }
}

fn follow_up_pattern(victim: &Proc, within_ms: u64, repeats: u32) -> Pattern {
    Pattern::ClipperSuspect {
        basis: ClipperBasis::FollowUpWrite,
        victim_writer: Some(victim.app.key.clone()),
        within_ms: Some(within_ms),
        repeats,
    }
}

// ---- basics ------------------------------------------------------------------

#[test]
fn first_observation_creates_the_dossier_and_later_ones_extend_it() {
    let mut book = DossierBook::new();
    assert!(book.is_empty());
    let p = process(100, NOTES);

    let d = poll(&mut book, &p, T0);
    assert_eq!(d.app.as_ref(), Some(&p.app.key));
    assert_eq!(d.skipped, None);
    assert!(d.new_app);
    assert!(!d.content_changed);
    assert_eq!(d.first_time_capability, Some(Capability::KbdPoll));
    assert_eq!(d.same_capability_last_hour, 0);
    assert!(d.patterns.is_empty());

    let d = poll(&mut book, &p, T0 + SECOND);
    assert!(!d.new_app);
    assert_eq!(d.first_time_capability, None);
    assert_eq!(d.same_capability_last_hour, 1);

    let dossier = book.get(&p.app.key).expect("tracked");
    assert_eq!(dossier.identity(), &p.app);
    assert_eq!(dossier.first_seen_utc_ms(), T0);
    assert_eq!(dossier.last_seen_utc_ms(), T0 + SECOND);
    assert_eq!(dossier.running_instances(), 1);
    assert_eq!(dossier.live_instances().collect::<Vec<_>>(), [p.key]);
    assert_eq!(dossier.versions(), [ContentVersion { sha256: hash(1), first_seen_utc_ms: T0 }]);
    let history = dossier.capability(Capability::KbdPoll).expect("polled");
    assert_eq!(history.count(), 2);
    assert_eq!(history.last_utc_ms(), T0 + SECOND);
    assert_eq!(history.recent().collect::<Vec<_>>(), [T0, T0 + SECOND]);
    assert!(dossier.capability(Capability::Net).is_none());
    assert_eq!(dossier.first_network_utc_ms(), None);

    assert_eq!(book.app_of(&p.key), Some(&p.app.key));
    assert_eq!(book.len(), 1);
    assert_eq!(book.get(&AppKey::from_path(r"C:\nowhere.exe")).map(|_| ()), None);
}

#[test]
fn history_survives_the_exit_of_a_process_and_continues_with_the_next_instance() {
    let mut book = DossierBook::new();
    let first = process(100, NOTES);
    assert!(start(&mut book, &first, T0).new_app);
    assert_eq!(poll(&mut book, &first, T0 + 1).first_time_capability, Some(Capability::KbdPoll));
    exit(&mut book, &first, T0 + 2);
    assert_eq!(book.get(&first.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.app_of(&first.key), None);

    // A new process of the same program, days later.
    let second = process(2220, NOTES);
    let later = T0 + 72 * HOUR;
    let d = start(&mut book, &second, later);
    assert!(!d.new_app);
    assert_eq!(d.first_time_capability, None, "process start is not a capability");
    let d = poll(&mut book, &second, later + 1);
    assert_eq!(d.first_time_capability, None, "the application polled before, in another instance");
    let dossier = book.get(&second.app.key).unwrap();
    assert_eq!(dossier.capability(Capability::KbdPoll).unwrap().count(), 2);
    assert_eq!(dossier.first_seen_utc_ms(), T0);
    assert_eq!(dossier.last_seen_utc_ms(), later + 1);
    assert_eq!(dossier.live_instances().collect::<Vec<_>>(), [second.key]);
}

#[test]
fn later_observations_of_a_known_instance_need_no_identity() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    start(&mut book, &p, T0);
    let d = book.apply(&obs(T0 + 1, poll_kind(p.key)), None);
    assert_eq!(d.app.as_ref(), Some(&p.app.key));
    assert_eq!(d.first_time_capability, Some(Capability::KbdPoll));
    // Exit without an identity resolves through the instance index as well.
    let d = book.apply(&obs(T0 + 2, exit_kind(p.key)), None);
    assert_eq!(d.app.as_ref(), Some(&p.app.key));
    assert_eq!(book.get(&p.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.stats().live_instances, 0);
    // After the exit the instance is unknown again.
    assert_eq!(book.apply(&obs(T0 + 3, poll_kind(p.key)), None).skipped, Some(SkipReason::UnknownProcess));
}

#[test]
fn a_process_seen_at_start_of_observation_is_registered_like_a_started_one() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let d = seen(&mut book, &p, T0);
    assert!(d.new_app);
    assert_eq!(d.first_time_capability, None);
    assert_eq!(book.app_of(&p.key), Some(&p.app.key));
    assert_eq!(book.get(&p.app.key).unwrap().running_instances(), 1);
    assert!(book.get(&p.app.key).unwrap().capability(Capability::Net).is_none());
    // Its later observations need no identity.
    assert_eq!(book.apply(&obs(T0 + 1, poll_kind(p.key)), None).app.as_ref(), Some(&p.app.key));
}

// ---- content versions ----------------------------------------------------------

#[test]
fn new_content_at_the_same_path_is_reported_once_per_version() {
    let mut book = DossierBook::new();
    let mut p = process(100, NOTES);
    assert!(!poll(&mut book, &p, T0).content_changed, "the first hash is not a change");
    assert!(!poll(&mut book, &p, T0 + 1).content_changed);

    // The file was replaced: same path, new hash, new process.
    let mut updated = process(104, NOTES);
    updated.app.sha256 = Some(hash(2));
    let d = poll(&mut book, &updated, T0 + HOUR);
    assert!(d.content_changed);
    assert!(!d.new_app);
    assert!(!poll(&mut book, &updated, T0 + HOUR + 1).content_changed, "reported once");

    // The old instance is still running and keeps reporting the old hash: no flapping.
    assert!(!poll(&mut book, &p, T0 + HOUR + 2).content_changed);
    assert!(!poll(&mut book, &updated, T0 + HOUR + 3).content_changed);

    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(
        dossier.versions(),
        [
            ContentVersion { sha256: hash(1), first_seen_utc_ms: T0 },
            ContentVersion { sha256: hash(2), first_seen_utc_ms: T0 + HOUR },
        ]
    );
    assert_eq!(dossier.identity().sha256, Some(hash(2)), "the latest supplied identity is kept");

    // Hash comparison ignores hex case.
    p.app.sha256 = Some(hash(1).to_uppercase());
    assert!(!poll(&mut book, &p, T0 + HOUR + 4).content_changed);
    assert_eq!(book.get(&p.app.key).unwrap().versions().len(), 2);
}

#[test]
fn an_unknown_hash_is_neither_a_change_nor_a_version() {
    let mut book = DossierBook::new();
    let mut unreadable = process(100, NOTES);
    unreadable.app.sha256 = None;
    assert!(!poll(&mut book, &unreadable, T0).content_changed);
    assert!(book.get(&unreadable.app.key).unwrap().versions().is_empty());

    // The first hash that becomes known is not a change either.
    let readable = process(100, NOTES);
    assert!(!poll(&mut book, &readable, T0 + 1).content_changed);
    // Losing the hash again says nothing.
    assert!(!poll(&mut book, &unreadable, T0 + 2).content_changed);
    assert_eq!(book.get(&readable.app.key).unwrap().versions().len(), 1);
}

#[test]
fn content_versions_are_capped() {
    let mut book = DossierBook::new();
    for n in 0..20u32 {
        let mut p = process(100, NOTES);
        p.app.sha256 = Some(hash(n));
        let d = poll(&mut book, &p, T0 + i64::from(n));
        assert_eq!(d.content_changed, n > 0);
    }
    let versions = book.get(&AppKey::from_path(NOTES)).unwrap().versions().to_vec();
    assert_eq!(versions.len(), MAX_CONTENT_VERSIONS);
    assert_eq!(versions[0].sha256, hash(4), "the four oldest were dropped");
    assert_eq!(versions[15].sha256, hash(19));
    // A dropped hash that comes back is a change again.
    let mut p = process(100, NOTES);
    p.app.sha256 = Some(hash(0));
    assert!(poll(&mut book, &p, T0 + 100).content_changed);
}

// ---- attribution -----------------------------------------------------------------

#[test]
fn observations_without_a_process_are_skipped_quietly() {
    let mut book = DossierBook::new();
    let kinds = [
        ObservationKind::SessionChanged {
            session: 2,
            state: SessionState::Active,
            remote: true,
            client_address: None,
            seen_at_start: false,
            user_changed: false,
            client_name_changed: false,
        },
        ObservationKind::SourceStateChanged {
            source: SourceId::Wfp,
            from: SourceState::Working,
            to: SourceState::Stale,
            reason: reason::SELFTEST_OVERDUE.into(),
        },
        ObservationKind::CoverageGap {
            source: SourceId::Win32kKeyboard,
            from_utc_ms: T0,
            to_utc_ms: T0 + 1,
            lost_events: None,
            reason: reason::ETW_EVENTS_LOST.into(),
        },
        ObservationKind::SelfTest { source: SourceId::Journal, passed: true },
        port_scan_kind(NetScope::Lan),
        port_scan_kind(NetScope::Internet),
        inbound_summary_kind(),
    ];
    let p = process(100, NOTES);
    for kind in kinds {
        for app in [Some(&p.app), None] {
            let d = book.apply(&obs(T0, kind.clone()), app);
            assert_eq!(d, DossierDelta { skipped: Some(SkipReason::NoSubject), ..DossierDelta::default() });
        }
    }
    assert!(book.is_empty());
    assert_eq!(book.stats().skipped, 0, "these are not attribution failures");
}

/// A port scan from a documentation address; about traffic, not a process.
fn port_scan_kind(scope: NetScope) -> ObservationKind {
    ObservationKind::PortScan {
        remote_address: "203.0.113.7".into(),
        scope,
        protocols: vec![6],
        local_ports: vec![22, 135, 445, 3389],
        port_sweep: None,
        scanner: Some(ScannerFinding { failed: 4, succeeded: 0, span_ms: 900 }),
    }
}

/// The inbound summary of the minute that starts at `T0`.
fn inbound_summary_kind() -> ObservationKind {
    ObservationKind::InboundSummary {
        from_utc_ms: T0,
        to_utc_ms: T0 + MINUTE,
        drops: 3,
        remotes: 1,
        lan_drops: 3,
        internet_drops: 0,
        scan_prevention_drops: 0,
        firewall_drops: 3,
        suppressed_alerts: 0,
        reply_shaped_drops: 0,
    }
}

#[test]
fn inbound_findings_neither_complete_nor_reset_a_pattern() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let other = process(200, CHROME);
    write(&mut book, &other, T0);
    read(&mut book, &p, Some(other.key), 1, T0 + SECOND);
    let before = format!("{book:?}");

    // A scan and a summary arrive between the collection and the first
    // network attempt, even with an identity supplied by mistake.
    for (n, kind) in [port_scan_kind(NetScope::Lan), inbound_summary_kind(), port_scan_kind(NetScope::Internet)]
        .into_iter()
        .enumerate()
    {
        let at = T0 + 2 * SECOND + n as i64;
        let d = book.apply(&obs(at, kind), Some(&p.app));
        assert_eq!(d, DossierDelta { skipped: Some(SkipReason::NoSubject), ..DossierDelta::default() });
    }
    assert_eq!(format!("{book:?}"), before, "nothing changed: no ring, no clipboard state, no counter");
    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(dossier.collected_since_network(), [Capability::ClipRead]);
    assert_eq!(dossier.first_network_utc_ms(), None);
    assert!(dossier.capability(Capability::Net).is_none(), "an inbound finding is no network use of the program");

    // The program's own first network attempt still completes the pattern.
    let d = net_out(&mut book, &p, T0 + 3 * SECOND);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::ClipRead], quiet_ms: None }]
    );
}

#[test]
fn weak_keys_are_never_attributed() {
    let mut book = DossierBook::new();
    let known = process(100, NOTES);
    let weak = ProcessKey::weak(100);

    // A weak subject with an identity, and one without.
    let d = book.apply(&obs(T0, poll_kind(weak)), Some(&known.app));
    assert_eq!((d.app.clone(), d.skipped), (None, Some(SkipReason::WeakProcessKey)));
    assert!(!d.new_app);
    assert_eq!(book.apply(&obs(T0, poll_kind(weak)), None).skipped, Some(SkipReason::WeakProcessKey));
    assert!(book.is_empty());
    assert_eq!(book.stats().skipped, 2);

    // Not even when a live instance with that PID is registered: a PID alone is not an identity.
    poll(&mut book, &known, T0 + 1);
    for kind in [poll_kind(weak), hook_kind(weak, hook::WH_KEYBOARD_LL, true), write_kind(weak, WRITE)] {
        for app in [Some(&known.app), None] {
            assert_eq!(book.apply(&obs(T0 + 2, kind.clone()), app).skipped, Some(SkipReason::WeakProcessKey));
        }
    }
    let dossier = book.get(&known.app.key).unwrap();
    assert_eq!(dossier.capability(Capability::KbdPoll).unwrap().count(), 1);
    assert!(dossier.capability(Capability::KbdHook).is_none());
    assert_eq!(book.app_of(&weak), None);
    assert_eq!(book.stats().skipped, 8);
}

#[test]
fn an_unknown_process_without_an_identity_is_skipped() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    assert_eq!(book.apply(&obs(T0, poll_kind(p.key)), None).skipped, Some(SkipReason::UnknownProcess));
    // Same PID as a registered instance but another creation time: a different process.
    poll(&mut book, &p, T0);
    let reused = ProcessKey::new(100, 999);
    assert_eq!(book.apply(&obs(T0, poll_kind(reused)), None).skipped, Some(SkipReason::UnknownProcess));
    assert_eq!(book.len(), 1);
    assert_eq!(book.stats().skipped, 2);

    for reason in [
        SkipReason::NoSubject,
        SkipReason::WeakProcessKey,
        SkipReason::UnknownProcess,
        SkipReason::NoIdentity,
        SkipReason::IdentityTooLarge,
        SkipReason::BookFull,
    ] {
        assert!(!reason.to_string().is_empty());
        let _: &dyn std::error::Error = &reason;
    }
}

#[test]
fn a_network_attempt_without_a_process_is_attributed_by_the_supplied_identity_only() {
    let mut book = DossierBook::new();
    let app = identity(NOTES, Some(hash(1)));

    // With the identity the caller resolved from the image path.
    let d = net_by_image(&mut book, Some(&app), T0);
    assert_eq!(d.app.as_ref(), Some(&app.key));
    assert!(d.new_app);
    assert_eq!(d.first_time_capability, Some(Capability::Net));
    let dossier = book.get(&app.key).unwrap();
    assert_eq!(dossier.running_instances(), 0, "no process was named, so no instance is registered");
    assert_eq!(dossier.first_network_utc_ms(), Some(T0));
    assert_eq!(dossier.last_outbound_utc_ms(), Some(T0));
    assert_eq!(book.stats().live_instances, 0);

    // It takes part in the correlation with what the application's processes did.
    let p = process(100, NOTES);
    poll(&mut book, &p, T0 + 11 * MINUTE);
    let d = net_by_image(&mut book, Some(&app), T0 + 12 * MINUTE);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::KbdPoll], quiet_ms: Some(720_000) }]
    );

    // Without an identity it belongs to nobody, however many applications are known.
    let before = format!("{book:?}");
    let d = net_by_image(&mut book, None, T0 + 13 * MINUTE);
    assert_eq!(d, DossierDelta { skipped: Some(SkipReason::NoIdentity), ..DossierDelta::default() });
    assert_eq!(book.stats().skipped, 1);
    assert_eq!(book.get(&app.key).unwrap().capability(Capability::Net).unwrap().count(), 2);
    // Nothing but the skip counter changed.
    assert_eq!(format!("{book:?}").replace("skipped: 1", "skipped: 0"), before);
}

#[test]
fn oversized_identities_are_refused() {
    let mut book = DossierBook::new();
    let long_path = format!(r"C:\{}\x.exe", "d".repeat(MAX_IDENTITY_BYTES));
    let p = process(100, &long_path);
    let d = poll(&mut book, &p, T0);
    assert_eq!(d.skipped, Some(SkipReason::IdentityTooLarge));
    assert!(book.is_empty());
    assert_eq!(net_by_image(&mut book, Some(&p.app), T0).skipped, Some(SkipReason::IdentityTooLarge));

    // Just inside the limit: key + path + hash.
    let budget = MAX_IDENTITY_BYTES - 64;
    let path = format!(r"C:\{}", "d".repeat(budget / 2 - 3));
    let p = process(100, &path);
    assert_eq!(identity_bytes(&p.app), MAX_IDENTITY_BYTES);
    assert!(poll(&mut book, &p, T0).new_app);
    let mut one_more = p.clone();
    one_more.app.file_version = Some("1".into());
    assert_eq!(poll(&mut book, &one_more, T0).skipped, Some(SkipReason::IdentityTooLarge));

    // Every string of the identity is counted.
    let mut signed = identity(NOTES, None);
    signed.set_checked_signer(Some(Signer { subject: "s".repeat(MAX_IDENTITY_BYTES), trusted: true }));
    assert!(identity_bytes(&signed) > MAX_IDENTITY_BYTES);
    let mut packaged = identity(NOTES, None);
    packaged.package_family = Some("p".repeat(MAX_IDENTITY_BYTES));
    packaged.service = Some("s".into());
    assert_eq!(identity_bytes(&packaged), identity_bytes(&identity(NOTES, None)) + MAX_IDENTITY_BYTES + 1);
}

#[test]
fn a_reused_pid_retires_the_older_instance() {
    let mut book = DossierBook::new();
    let mut old = process(500, NOTES);
    old.key = ProcessKey::new(500, 10);
    let mut new = process(500, CLIP);
    new.key = ProcessKey::new(500, 20);

    poll(&mut book, &old, T0);
    assert_eq!(book.get(&old.app.key).unwrap().running_instances(), 1);
    // The exit of `old` was never seen; `new` shows up with the same PID.
    poll(&mut book, &new, T0 + 1);
    assert_eq!(book.get(&old.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.get(&new.app.key).unwrap().running_instances(), 1);
    assert_eq!(book.app_of(&old.key), None);
    assert_eq!(book.stats().live_instances, 1);

    // A late event about the old instance is counted for its application but does not revive it.
    let d = poll(&mut book, &old, T0 + 2);
    assert_eq!(d.app.as_ref(), Some(&old.app.key));
    assert_eq!(book.get(&old.app.key).unwrap().capability(Capability::KbdPoll).unwrap().count(), 2);
    assert_eq!(book.get(&old.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.app_of(&new.key), Some(&new.app.key));
    assert_eq!(book.stats().live_instances, 1);
}

#[test]
fn an_instance_reported_under_another_application_key_moves() {
    let mut book = DossierBook::new();
    let p = process(600, NOTES);
    poll(&mut book, &p, T0);
    let mut renamed = p.clone();
    renamed.app = identity(CLIP, Some(hash(1)));
    poll(&mut book, &renamed, T0 + 1);
    assert_eq!(book.get(&p.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.get(&renamed.app.key).unwrap().running_instances(), 1);
    assert_eq!(book.app_of(&p.key), Some(&renamed.app.key));
    assert_eq!(book.stats().live_instances, 1);
}

#[test]
fn a_skipped_exit_still_retires_a_registered_instance() {
    let mut book = DossierBook::new();
    let p = process(700, NOTES);
    poll(&mut book, &p, T0);
    // The exit arrives with an identity the book refuses.
    let mut oversized = p.app.clone();
    oversized.file_version = Some("v".repeat(MAX_IDENTITY_BYTES));
    let d = book.apply(&obs(T0 + 1, exit_kind(p.key)), Some(&oversized));
    assert_eq!(d.skipped, Some(SkipReason::IdentityTooLarge));
    assert_eq!(book.get(&p.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.app_of(&p.key), None);
    // An exit of an instance nobody registered is skipped without effect.
    let d = book.apply(&obs(T0 + 2, exit_kind(ProcessKey::new(9, 9))), None);
    assert_eq!(d.skipped, Some(SkipReason::UnknownProcess));
    assert_eq!(book.stats().skipped, 2);
}

#[test]
fn retain_instances_reconciles_with_reality() {
    let mut book = DossierBook::new();
    let a = process(4, NOTES);
    let b = process(8, NOTES);
    let c = process(12, CLIP);
    for p in [&a, &b, &c] {
        poll(&mut book, p, T0);
    }
    assert_eq!(book.stats().live_instances, 3);
    let dropped = book.retain_instances(|key| *key == b.key);
    assert_eq!(dropped, 2);
    assert_eq!(book.get(&a.app.key).unwrap().live_instances().collect::<Vec<_>>(), [b.key]);
    assert_eq!(book.get(&c.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.retain_instances(|_| true), 0);
    assert_eq!(book.retain_instances(|_| false), 1);
    assert_eq!(book.stats().live_instances, 0);
    assert_eq!(book.len(), 2, "dossiers stay; only liveness changed");
}

#[test]
fn a_service_start_forgets_liveness_and_the_last_writer_but_no_history() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let shell = process(20, POWERSHELL);
    write(&mut book, &browser, T0);
    poll(&mut book, &shell, T0 + 1);
    book.record_risk(&shell.app.key, &risk(40), T0 + 1);
    assert_eq!(book.stats().live_instances, 2);
    assert!(book.last_clipboard_write().is_some());

    assert_eq!(book.service_started(), 2);
    assert_eq!(book.stats().live_instances, 0);
    assert_eq!(book.app_of(&browser.key), None);
    assert_eq!(book.last_clipboard_write(), None);
    assert_eq!(book.service_started(), 0);

    // Histories, counters and recorded risk stay.
    assert_eq!(book.len(), 2);
    let dossier = book.get(&shell.app.key).unwrap();
    assert_eq!(dossier.running_instances(), 0);
    assert_eq!(dossier.capability(Capability::KbdPoll).unwrap().count(), 1);
    assert_eq!(dossier.recent_risk(T0 + 2).map(|r| r.score), Some(40));
    assert_eq!(book.get(&browser.app.key).unwrap().last_clipboard_write_utc_ms(), Some(T0));

    // An observation of the old instance without an identity is unknown now ...
    assert_eq!(book.apply(&obs(T0 + 2, poll_kind(shell.key)), None).skipped, Some(SkipReason::UnknownProcess));
    // ... until the process sensor reports it as still running.
    assert!(!seen(&mut book, &shell, T0 + 3).new_app);
    assert_eq!(book.apply(&obs(T0 + 4, poll_kind(shell.key)), None).app.as_ref(), Some(&shell.app.key));

    // A shell read with no reported owner is not blamed on the browser's write from before the restart.
    assert!(read(&mut book, &shell, None, 5, T0 + 5).patterns.is_empty());
    // With the owner reported, the browser's own latest write still counts.
    seen(&mut book, &browser, T0 + 6);
    assert_eq!(read(&mut book, &shell, Some(browser.key), 5, T0 + 7).patterns.len(), 1);
}

// ---- CollectedThenFirstNetwork -----------------------------------------------------

#[test]
fn first_network_attempt_after_collection_is_flagged() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let other = process(200, CHROME);
    write(&mut book, &other, T0);
    read(&mut book, &p, Some(other.key), 1, T0 + SECOND);
    hook(&mut book, &p, hook::WH_KEYBOARD_LL, true, T0 + 2 * SECOND);
    assert_eq!(book.get(&p.app.key).unwrap().collected_since_network(), [Capability::ClipRead, Capability::KbdHook]);

    let d = net_out(&mut book, &p, T0 + 3 * SECOND);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork {
            capabilities: vec![Capability::ClipRead, Capability::KbdHook],
            quiet_ms: None,
        }]
    );
    assert_eq!(d.first_time_capability, Some(Capability::Net));
    let dossier = book.get(&p.app.key).unwrap();
    assert!(dossier.collected_since_network().is_empty());
    assert_eq!(dossier.first_network_utc_ms(), Some(T0 + 3 * SECOND));
    assert_eq!(dossier.last_outbound_utc_ms(), Some(T0 + 3 * SECOND));

    // The very next attempt has nothing collected before it.
    assert!(net_out(&mut book, &p, T0 + 3 * SECOND + 1).patterns.is_empty());
}

#[test]
fn network_without_collection_is_not_flagged() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    assert!(net_out(&mut book, &p, T0).patterns.is_empty());
    // A clipboard write of any class is not collection.
    for (n, class) in [WRITE, RENDER, SYNTHESIZED, REWRITE, DENIED].into_iter().enumerate() {
        write_as(&mut book, &p, class, T0 + HOUR + n as i64);
    }
    assert!(book.get(&p.app.key).unwrap().collected_since_network().is_empty());
    let d = net_out(&mut book, &p, T0 + 2 * HOUR);
    assert!(d.patterns.iter().all(|pattern| !matches!(pattern, Pattern::CollectedThenFirstNetwork { .. })));
}

#[test]
fn a_late_outbound_attempt_does_not_erase_newer_collection() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    net_out(&mut book, &p, T0);
    poll(&mut book, &p, T0 + SECOND);

    assert!(net_out(&mut book, &p, T0 - SECOND).patterns.is_empty());
    assert_eq!(book.get(&p.app.key).unwrap().collected_since_network(), [Capability::KbdPoll]);
    let d = net_out(&mut book, &p, T0 + NETWORK_SILENCE_MS as i64);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork {
            capabilities: vec![Capability::KbdPoll],
            quiet_ms: Some(NETWORK_SILENCE_MS),
        }]
    );
}

#[test]
fn a_network_attempt_cannot_correlate_collection_from_its_future() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0 + MINUTE);

    assert!(net_out(&mut book, &p, T0).patterns.is_empty());
    assert_eq!(book.get(&p.app.key).unwrap().collected_since_network(), [Capability::KbdPoll]);
    let d = net_out(&mut book, &p, T0 + NETWORK_SILENCE_MS as i64);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork {
            capabilities: vec![Capability::KbdPoll],
            quiet_ms: Some(NETWORK_SILENCE_MS),
        }]
    );
}

#[test]
fn collection_on_both_sides_of_an_attempt_keeps_the_later_signal() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0);
    poll(&mut book, &p, T0 + HOUR);
    assert_eq!(net_out(&mut book, &p, T0 + SECOND).patterns.len(), 1);
    assert_eq!(book.get(&p.app.key).unwrap().collected_since_network(), [Capability::KbdPoll]);
    assert_eq!(
        net_out(&mut book, &p, T0 + HOUR + SECOND).patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::KbdPoll], quiet_ms: Some(HOUR as u64) }]
    );
    assert!(book.get(&p.app.key).unwrap().collected_since_network().is_empty());
}

#[test]
fn collection_delivered_after_a_newer_outbound_is_already_consumed() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    net_out(&mut book, &p, T0 + MINUTE);
    poll(&mut book, &p, T0);
    hook(&mut book, &p, hook::WH_KEYBOARD_LL, true, T0);
    raw(&mut book, &p, 6, raw_input::RIDEV_INPUTSINK, true, T0);
    read(&mut book, &p, None, 1, T0);
    assert!(book.get(&p.app.key).unwrap().collected_since_network().is_empty());
    assert!(net_out(&mut book, &p, T0 + HOUR).patterns.is_empty());
    // The late calls are still part of the factual capability history.
    assert_eq!(book.get(&p.app.key).unwrap().capability(Capability::KbdPoll).unwrap().count(), 1);
}

#[test]
fn pending_collection_is_bounded_and_keeps_the_newest_timestamps() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    for n in 0..100i64 {
        poll(&mut book, &p, T0 + n);
    }
    for n in 1..100i64 {
        poll(&mut book, &p, T0 - n);
    }
    let times = &book.get(&p.app.key).unwrap().collected[&Capability::KbdPoll];
    assert_eq!(times.len(), TIMESTAMP_RING);
    assert_eq!(times.first(), Some(&(T0 + 36)));
    assert_eq!(times.last(), Some(&(T0 + 99)));
    assert!(net_out(&mut book, &p, T0).patterns.is_empty(), "future timestamps cannot complete the pattern");
    assert_eq!(net_out(&mut book, &p, T0 + HOUR).patterns.len(), 1);
}

#[test]
fn ten_minutes_of_network_silence_make_an_attempt_first_again() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    assert!(net_out(&mut book, &p, T0).patterns.is_empty());

    // Collection, then an attempt one millisecond short of ten minutes: not flagged, and the set is cleared.
    poll(&mut book, &p, T0 + SECOND);
    let short = T0 + NETWORK_SILENCE_MS as i64 - 1;
    assert!(net_out(&mut book, &p, short).patterns.is_empty());
    assert!(book.get(&p.app.key).unwrap().collected_since_network().is_empty());

    // Collection again, then an attempt exactly ten minutes after the previous one.
    poll(&mut book, &p, short + SECOND);
    let d = net_out(&mut book, &p, short + NETWORK_SILENCE_MS as i64);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork {
            capabilities: vec![Capability::KbdPoll],
            quiet_ms: Some(NETWORK_SILENCE_MS),
        }]
    );
}

#[test]
fn a_chatty_application_is_flagged_only_on_its_first_attempt() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0);
    assert_eq!(net_out(&mut book, &p, T0 + 1).patterns.len(), 1);
    // It keeps polling keys and talks to the network every five minutes for a day.
    for step in 1..=288i64 {
        let at = T0 + step * 5 * MINUTE;
        poll(&mut book, &p, at - SECOND);
        assert!(net_out(&mut book, &p, at).patterns.is_empty(), "step {step}");
    }
}

#[test]
fn inbound_attempts_neither_trigger_nor_reset_the_correlation() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0);
    let d = net(&mut book, &p, NetDirection::Inbound, T0 + 1);
    assert!(d.patterns.is_empty());
    assert_eq!(d.first_time_capability, Some(Capability::Net));
    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(dossier.collected_since_network(), [Capability::KbdPoll]);
    assert_eq!(dossier.first_network_utc_ms(), Some(T0 + 1));
    assert_eq!(dossier.last_outbound_utc_ms(), None);
    // The outbound attempt that follows is still the first outbound one.
    let d = net_out(&mut book, &p, T0 + 2);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::KbdPoll], quiet_ms: None }]
    );
}

#[test]
fn an_unreported_direction_is_not_outbound_and_neither_triggers_nor_resets_the_correlation() {
    // The platform reported nothing but the fact of the attempt.
    let unknown = |process: ProcessKey| ObservationKind::NetworkAttempt {
        process: Some(process),
        image: None,
        direction: None,
        protocol: None,
        remote_address: None,
        remote_port: None,
        local_port: None,
        blocked: false,
        existing_connection: false,
    };
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0);
    hook(&mut book, &p, hook::WH_KEYBOARD_LL, true, T0 + 1);

    // No "first network after collection", whatever was collected and
    // however long the silence.
    for at in [T0 + 2, T0 + 2 * HOUR] {
        let d = book.apply(&obs(at, unknown(p.key)), Some(&p.app));
        assert!(d.patterns.iter().all(|pattern| !matches!(pattern, Pattern::CollectedThenFirstNetwork { .. })));
    }
    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(dossier.collected_since_network(), [Capability::KbdHook, Capability::KbdPoll], "nothing was reset");
    assert_eq!(dossier.last_outbound_utc_ms(), None);
    // It is still a network attempt of the application: counted, and its time
    // is the first network attempt of any direction.
    assert_eq!(dossier.capability(Capability::Net).map(CapabilityHistory::count), Some(2));
    assert_eq!(dossier.first_network_utc_ms(), Some(T0 + 2));

    // The first reported outbound attempt is still the first outbound one.
    let d = net_out(&mut book, &p, T0 + 3 * HOUR);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork {
            capabilities: vec![Capability::KbdHook, Capability::KbdPoll],
            quiet_ms: None
        }]
    );

    // An outbound attempt without a remote address is still outbound: the
    // direction decides, not the address.
    let q = process(200, CLIP);
    poll(&mut book, &q, T0);
    let no_address = ObservationKind::NetworkAttempt {
        process: Some(q.key),
        image: None,
        direction: Some(NetDirection::Outbound),
        protocol: None,
        remote_address: None,
        remote_port: None,
        local_port: None,
        blocked: true,
        existing_connection: false,
    };
    let d = book.apply(&obs(T0 + 1, no_address), Some(&q.app));
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::KbdPoll], quiet_ms: None }]
    );
}

#[test]
fn a_cut_existing_connection_is_not_an_attempt() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0);

    // The platform cuts a connection the program had before it was restricted.
    let d = net_cut(&mut book, &p, T0 + 1);
    assert_eq!(d.app.as_ref(), Some(&p.app.key));
    assert!(d.patterns.is_empty(), "not a first connection");
    assert_eq!(d.first_time_capability, None, "not the application's first network use");
    assert_eq!(d.same_capability_last_hour, 0);
    let dossier = book.get(&p.app.key).unwrap();
    assert!(dossier.capability(Capability::Net).is_none());
    assert_eq!(dossier.first_network_utc_ms(), None);
    assert_eq!(dossier.last_outbound_utc_ms(), None);
    assert_eq!(dossier.collected_since_network(), [Capability::KbdPoll]);
    assert_eq!(dossier.last_seen_utc_ms(), T0 + 1, "the record is still part of the application's history");

    // The real attempt that follows is the first one, and it is flagged.
    let d = net_out(&mut book, &p, T0 + 2);
    assert_eq!(d.first_time_capability, Some(Capability::Net));
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::KbdPoll], quiet_ms: None }]
    );

    // A cut does not end a quiet period either: ten minutes after the last real attempt,
    // with a cut in between, the next attempt is "first again" and what was collected is still known.
    let q = process(200, CLIP);
    net_out(&mut book, &q, T0);
    poll(&mut book, &q, T0 + MINUTE);
    assert!(net_cut(&mut book, &q, T0 + 5 * MINUTE).patterns.is_empty());
    let d = net_out(&mut book, &q, T0 + 10 * MINUTE);
    assert_eq!(
        d.patterns,
        [Pattern::CollectedThenFirstNetwork {
            capabilities: vec![Capability::KbdPoll],
            quiet_ms: Some(NETWORK_SILENCE_MS),
        }]
    );
    assert_eq!(book.get(&q.app.key).unwrap().capability(Capability::Net).unwrap().count(), 2);

    // The same holds for a cut that names no process.
    let app = identity(r"C:\Apps\quiet\quiet.exe", None);
    let d = book.apply(&obs(T0, net_kind(None, NetDirection::Outbound, true)), Some(&app));
    assert!(d.new_app && d.patterns.is_empty() && d.first_time_capability.is_none());
    assert_eq!(book.get(&app.key).unwrap().first_network_utc_ms(), None);
}

#[test]
fn only_calls_that_can_collect_count_as_collection() {
    let collected = |act: &dyn Fn(&mut DossierBook, &Proc)| {
        let mut book = DossierBook::new();
        let p = process(100, NOTES);
        act(&mut book, &p);
        book.get(&p.app.key).map(AppDossier::collected_since_network).unwrap_or_default()
    };
    let sink = raw_input::RIDEV_INPUTSINK;

    // Hooks: successful and of a type that sees keystrokes, exactly as the model defines it.
    for hook_type in (-64..=64).chain([i32::MIN, i32::MAX]) {
        let expected = if hook::sees_keystrokes(hook_type) { vec![Capability::KbdHook] } else { Vec::new() };
        assert_eq!(collected(&|b, p| drop(hook(b, p, hook_type, true, T0))), expected, "hook type {hook_type}");
        assert!(collected(&|b, p| drop(hook(b, p, hook_type, false, T0))).is_empty(), "failed hook {hook_type}");
    }
    assert_eq!(collected(&|b, p| drop(hook(b, p, 0, true, T0))), [Capability::KbdHook], "WH_JOURNALRECORD");
    assert!(collected(&|b, p| drop(hook(b, p, 1, true, T0))).is_empty(), "WH_JOURNALPLAYBACK");
    assert!(collected(&|b, p| drop(hook(b, p, hook::WH_MOUSE_LL, true, T0))).is_empty());
    // A message-filtering hook counts only with a hook procedure in a module outside Windows.
    let with_module = |hook_type: i32, module: &str| {
        let module = Some(module.to_owned());
        move |b: &mut DossierBook, p: &Proc| {
            let kind = ObservationKind::WindowsHook {
                process: p.key,
                hook_type,
                module: module.clone(),
                succeeded: true,
                repeats: None,
            };
            drop(b.apply(&obs(T0, kind), Some(&p.app)));
        }
    };
    let foreign = r"C:\Users\Public\filter.dll";
    let windows = r"C:\Windows\System32\user32.dll";
    for hook_type in [hook::WH_CBT, hook::WH_MSGFILTER, hook::WH_SYSMSGFILTER, hook::WH_DEBUG] {
        assert_eq!(collected(&with_module(hook_type, foreign)), [Capability::KbdHook], "type {hook_type}");
        assert!(collected(&with_module(hook_type, windows)).is_empty(), "type {hook_type} from Windows");
    }
    assert!(collected(&with_module(hook::WH_MOUSE_LL, foreign)).is_empty());

    // Raw input: successful, covering keyboards, delivered in the background.
    assert_eq!(collected(&|b, p| drop(raw(b, p, 6, sink, true, T0))), [Capability::KbdRaw]);
    assert_eq!(collected(&|b, p| drop(raw(b, p, 7, raw_input::RIDEV_EXINPUTSINK, true, T0))), [Capability::KbdRaw]);
    let page_only = raw_input::RIDEV_PAGEONLY | sink;
    assert_eq!(collected(&|b, p| drop(raw(b, p, 0, page_only, true, T0))), [Capability::KbdRaw], "the whole page");
    assert!(collected(&|b, p| drop(raw(b, p, 6, sink, false, T0))).is_empty());
    assert!(collected(&|b, p| drop(raw(b, p, 6, 0, true, T0))).is_empty(), "foreground-only delivery");
    assert!(collected(&|b, p| drop(raw(b, p, 2, sink, true, T0))).is_empty(), "a mouse");
    assert!(collected(&|b, p| drop(raw(b, p, 6, sink | raw_input::RIDEV_REMOVE, true, T0))).is_empty());
    assert!(collected(&|b, p| drop(raw(b, p, 6, sink | raw_input::RIDEV_EXCLUDE, true, T0))).is_empty());
    for usage in [0u16, 2, 6, 7] {
        for flags in [0, sink, page_only, raw_input::RIDEV_NOLEGACY | sink, raw_input::RIDEV_EXCLUDE | sink] {
            let model = raw_input::covers_keyboard(1, usage, flags) && raw_input::in_background(flags);
            let got = collected(&|b, p| drop(raw(b, p, usage, flags, true, T0)));
            assert_eq!(got == [Capability::KbdRaw], model, "usage {usage} flags {flags:#x}");
        }
    }

    // Polling and foreign clipboard reads always; own-data reads and writes never.
    assert_eq!(collected(&|b, p| drop(poll(b, p, T0))), [Capability::KbdPoll]);
    assert_eq!(collected(&|b, p| drop(read(b, p, None, 1, T0))), [Capability::ClipRead]);
    assert!(collected(&|b, p| drop(read(b, p, Some(p.key), 1, T0))).is_empty());
    for class in [WRITE, RENDER, SYNTHESIZED, REWRITE, DENIED] {
        assert!(collected(&|b, p| drop(write_as(b, p, class, T0))).is_empty(), "{class:?}");
    }

    // All four together, reported in capability order.
    let all = collected(&|b, p| {
        poll(b, p, T0);
        raw(b, p, 6, sink, true, T0);
        hook(b, p, hook::WH_KEYBOARD, true, T0);
        read(b, p, None, 1, T0);
    });
    assert_eq!(all, [Capability::ClipRead, Capability::KbdHook, Capability::KbdPoll, Capability::KbdRaw]);
}

#[test]
fn a_read_of_data_owned_by_another_instance_of_the_same_application_is_own_data() {
    let mut book = DossierBook::new();
    let main = process(100, CHROME);
    let helper = process(104, CHROME);
    write(&mut book, &main, T0);
    read(&mut book, &helper, Some(main.key), 1, T0 + 1);
    assert!(book.get(&main.app.key).unwrap().collected_since_network().is_empty());
    assert_eq!(book.get(&main.app.key).unwrap().capability(Capability::ClipRead).unwrap().count(), 1);
    assert!(book.get(&main.app.key).unwrap().read_occasions.is_empty());
}

#[test]
fn an_attempt_older_than_the_last_one_is_not_a_first() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    net_out(&mut book, &p, T0 + HOUR);
    poll(&mut book, &p, T0 + HOUR + 1);
    // Out-of-order event from before the last attempt.
    assert!(net_out(&mut book, &p, T0).patterns.is_empty());
    assert_eq!(book.get(&p.app.key).unwrap().last_outbound_utc_ms(), Some(T0 + HOUR));
    assert_eq!(book.get(&p.app.key).unwrap().first_network_utc_ms(), Some(T0));
}

// ---- ClipboardToShell ----------------------------------------------------------------

/// Browser writes at T0, `reader` reads `gap` ms later.
fn paste(writer: &str, reader: &str, gap: i64, owner_reported: bool) -> Vec<Pattern> {
    let mut book = DossierBook::new();
    let browser = process(10, writer);
    let shell = process(20, reader);
    write(&mut book, &browser, T0);
    read(&mut book, &shell, owner_reported.then_some(browser.key), 5, T0 + gap).patterns
}

#[test]
fn a_shell_reading_what_a_browser_wrote_is_flagged() {
    let patterns = paste(CHROME, POWERSHELL, 5 * SECOND, true);
    assert_eq!(
        patterns,
        [Pattern::ClipboardToShell {
            writer: AppKey::from_path(CHROME),
            reader: AppKey::from_path(POWERSHELL),
            within_ms: 5000,
        }]
    );
    // Without a reported owner the book-wide last writer is used.
    assert_eq!(paste(CHROME, POWERSHELL, 5 * SECOND, false), patterns);
}

#[test]
fn every_listed_shell_and_browser_is_recognised() {
    for shell in SHELL_HOSTS {
        for browser in BROWSERS {
            let reader = format!(r"C:\Somewhere\{}", shell.to_uppercase());
            let writer = format!(r"D:\Portable\{browser}");
            assert_eq!(paste(&writer, &reader, SECOND, true).len(), 1, "{browser} -> {shell}");
        }
    }
    assert!(SHELL_HOSTS.iter().chain(BROWSERS.iter()).all(|name| *name == name.to_lowercase()));
    assert!(!SHELL_HOSTS.contains(&"conhost.exe"));
    assert!(!SHELL_HOSTS.contains(&"explorer.exe"));
}

#[test]
fn other_readers_and_writers_are_not_flagged() {
    // Readers that are not in the list, including the console host and the Run dialog's process.
    for reader in [
        r"C:\Windows\System32\conhost.exe",
        r"C:\Windows\explorer.exe",
        NOTES,
        r"C:\x\powershell.exe.bak",
        r"C:\x\mypowershell.exe",
    ] {
        assert!(paste(CHROME, reader, SECOND, true).is_empty(), "{reader}");
        assert!(paste(CHROME, reader, SECOND, false).is_empty(), "{reader}");
    }
    // Writers that are not browsers.
    for writer in [NOTES, POWERSHELL, r"C:\x\chrome.exe.old", r"C:\chrome.exe\helper.exe"] {
        assert!(paste(writer, POWERSHELL, SECOND, true).is_empty(), "{writer}");
        assert!(paste(writer, POWERSHELL, SECOND, false).is_empty(), "{writer}");
    }
}

#[test]
fn shell_and_browser_names_are_matched_on_the_file_name_only() {
    assert!(is_shell_host(&AppKey("C:/X/POWERSHELL.EXE".into())));
    assert!(is_shell_host(&AppKey("cmd.exe".into())));
    assert!(!is_shell_host(&AppKey(r"c:\cmd.exe\other.exe".into())));
    assert!(!is_shell_host(&AppKey(String::new())));
    assert!(is_browser(&AppKey(r"c:\program files\yandex\browser.exe".into())));
    assert!(!is_browser(&AppKey(r"c:\program files\yandex\browser.exe\".into())));
}

#[test]
fn the_shell_window_is_120_seconds_inclusive() {
    let limit = CLIPBOARD_TO_SHELL_WINDOW_MS as i64;
    assert_eq!(paste(CHROME, POWERSHELL, 0, true).len(), 1);
    assert_eq!(paste(CHROME, POWERSHELL, limit, true).len(), 1);
    assert!(paste(CHROME, POWERSHELL, limit + 1, true).is_empty());
    assert!(paste(CHROME, POWERSHELL, limit + 1, false).is_empty());
    // A read stamped before the write is not "within".
    assert!(paste(CHROME, POWERSHELL, -1, true).is_empty());
    assert!(paste(CHROME, POWERSHELL, -1, false).is_empty());
}

#[test]
fn an_owner_the_book_cannot_name_ends_the_check() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let shell = process(20, POWERSHELL);
    write(&mut book, &browser, T0);
    // The event names an owner process the book has never seen: no fallback to the last writer.
    let stranger = ProcessKey::new(999, 5);
    assert!(read(&mut book, &shell, Some(stranger), 5, T0 + SECOND).patterns.is_empty());
    // An owner without creation time cannot be named either.
    assert!(read(&mut book, &shell, Some(ProcessKey::weak(10)), 5, T0 + SECOND).patterns.is_empty());
    // The same read with the real owner is flagged.
    assert_eq!(read(&mut book, &shell, Some(browser.key), 6, T0 + 2 * SECOND).patterns.len(), 1);
}

#[test]
fn a_browser_owner_without_a_recorded_write_is_not_flagged() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let shell = process(20, POWERSHELL);
    // The browser is known (it polled keys) but its write was never observed.
    poll(&mut book, &browser, T0);
    assert!(read(&mut book, &shell, Some(browser.key), 5, T0 + SECOND).patterns.is_empty());
    // Records that are not writes do not count as its write either. (The shell's repeated reads
    // complete `repeated_background_read` on the way; only the shell pattern is under test here.)
    let to_shell =
        |d: DossierDelta| d.patterns.iter().filter(|p| matches!(p, Pattern::ClipboardToShell { .. })).count();
    for (n, class) in NOT_WRITES.into_iter().enumerate() {
        write_as(&mut book, &browser, class, T0 + 2 * SECOND + n as i64);
        assert_eq!(to_shell(read(&mut book, &shell, Some(browser.key), 6, T0 + 3 * SECOND)), 0, "{class:?}");
        assert_eq!(to_shell(read(&mut book, &shell, None, 6, T0 + 3 * SECOND)), 0, "{class:?}");
    }
    assert_eq!(book.get(&browser.app.key).unwrap().last_clipboard_write_utc_ms(), None);
    assert_eq!(book.last_clipboard_write(), None);
}

#[test]
fn the_reported_owner_wins_over_the_last_writer() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let notes = process(30, NOTES);
    let shell = process(20, POWERSHELL);
    write(&mut book, &browser, T0);
    // A later write of another program.
    write(&mut book, &notes, T0 + SECOND);
    // The provider says the browser still owns the clipboard.
    let d = read(&mut book, &shell, Some(browser.key), 5, T0 + 2 * SECOND);
    assert_eq!(d.patterns.len(), 1);
    // Without an owner the last writer (not a browser) is used: nothing.
    assert!(read(&mut book, &shell, None, 6, T0 + 4 * SECOND).patterns.is_empty());
}

#[test]
fn what_windows_does_during_the_paste_does_not_hide_the_browser() {
    // The browser copies with delayed rendering. Five seconds later the shell pastes: Windows asks the
    // browser to render (a `render` record by the browser) and stores a converted text format under the
    // shell's identity (a `synthesized_by_read` record by the shell). Neither is a new write.
    for owner_reported in [true, false] {
        let mut book = DossierBook::new();
        let browser = process(10, CHROME);
        let shell = process(20, POWERSHELL);
        write(&mut book, &browser, T0);
        let paste_at = T0 + 5 * SECOND;
        assert!(write_as(&mut book, &browser, RENDER, paste_at).patterns.is_empty());
        assert!(write_as(&mut book, &shell, SYNTHESIZED, paste_at + 1).patterns.is_empty());
        assert!(write_as(&mut book, &shell, DENIED, paste_at + 1).patterns.is_empty());
        assert_eq!(
            book.last_clipboard_write(),
            Some(ClipboardWriteMark { app: Some(browser.app.key.clone()), process: browser.key, at_utc_ms: T0 })
        );
        let d = read(&mut book, &shell, owner_reported.then_some(browser.key), 5, paste_at + 2);
        assert_eq!(
            d.patterns,
            [Pattern::ClipboardToShell {
                writer: browser.app.key.clone(),
                reader: shell.app.key.clone(),
                within_ms: 5002,
            }],
            "owner reported: {owner_reported}; the time is counted from the copy, not from the render"
        );
        assert_eq!(book.get(&shell.app.key).unwrap().last_clipboard_write_utc_ms(), None);
    }
}

#[test]
fn an_unattributed_write_makes_the_last_writer_unknown() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let shell = process(20, POWERSHELL);
    write(&mut book, &browser, T0);
    let by_browser =
        Some(ClipboardWriteMark { app: Some(browser.app.key.clone()), process: browser.key, at_utc_ms: T0 });
    assert_eq!(book.last_clipboard_write(), by_browser);

    // Unattributed records that are not writes change nothing.
    let stranger = ProcessKey::new(777, 1);
    for class in NOT_WRITES {
        let d = book.apply(&obs(T0 + SECOND, write_kind(stranger, class)), None);
        assert_eq!(d.skipped, Some(SkipReason::UnknownProcess));
        assert_eq!(book.last_clipboard_write(), by_browser, "{class:?}");
    }

    // A process the book cannot attribute writes the clipboard.
    for (n, class) in [WRITE, REWRITE].into_iter().enumerate() {
        let at = T0 + SECOND + n as i64;
        let d = book.apply(&obs(at, write_kind(stranger, class)), None);
        assert_eq!(d.skipped, Some(SkipReason::UnknownProcess));
        assert_eq!(
            book.last_clipboard_write(),
            Some(ClipboardWriteMark { app: None, process: stranger, at_utc_ms: at })
        );
    }
    // A weak writer is unattributed too.
    book.apply(&obs(T0 + SECOND + 5, write_kind(ProcessKey::weak(3), WRITE)), Some(&browser.app));
    assert_eq!(book.last_clipboard_write().map(|mark| mark.app), Some(None));

    // The browser is no longer known to own the content, so a shell read is not blamed on it.
    assert!(read(&mut book, &shell, None, 5, T0 + 2 * SECOND).patterns.is_empty());
    assert!(DossierBook::new().last_clipboard_write().is_none());
}

#[test]
fn a_late_browser_write_cannot_replace_the_newer_clipboard_owner() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let notes = process(30, NOTES);
    let shell = process(20, POWERSHELL);
    write(&mut book, &notes, T0 + SECOND);
    write(&mut book, &browser, T0);
    assert_eq!(book.last_clipboard_write().and_then(|mark| mark.app), Some(notes.app.key));
    assert!(read(&mut book, &shell, None, 5, T0 + 2 * SECOND).patterns.is_empty());
}

#[test]
fn a_late_unattributed_write_cannot_erase_a_newer_browser_write() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let shell = process(20, POWERSHELL);
    write(&mut book, &browser, T0 + SECOND);
    let stranger = ProcessKey::new(777, 1);
    let skipped = book.apply(&obs(T0, write_kind(stranger, WRITE)), None);
    assert_eq!(skipped.skipped, Some(SkipReason::UnknownProcess));
    assert_eq!(book.last_clipboard_write().and_then(|mark| mark.app), Some(browser.app.key));
    assert!(matches!(
        read(&mut book, &shell, None, 5, T0 + 2 * SECOND).patterns.as_slice(),
        [Pattern::ClipboardToShell { within_ms: 1000, .. }]
    ));
}

#[test]
fn a_late_rewrite_cannot_blame_a_writer_from_its_future() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let clipper = process(20, CLIP);
    write(&mut book, &victim, T0 + SECOND);
    let d = write_as(&mut book, &clipper, REWRITE, T0);
    assert_eq!(
        d.patterns,
        [Pattern::ClipperSuspect {
            basis: ClipperBasis::ReadThenRewrite,
            victim_writer: None,
            within_ms: None,
            repeats: 1,
        }]
    );
    assert_eq!(book.last_clipboard_write().and_then(|mark| mark.app), Some(victim.app.key));
}

// ---- ClipperSuspect -------------------------------------------------------------------

#[test]
fn the_second_follow_up_write_within_an_hour_is_flagged() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let clipper = process(20, CLIP);

    write(&mut book, &victim, T0);
    assert!(write(&mut book, &clipper, T0 + 100).patterns.is_empty(), "one follow-up can be coincidence");

    write(&mut book, &victim, T0 + MINUTE);
    let d = write(&mut book, &clipper, T0 + MINUTE + CLIPPER_FOLLOW_UP_MS as i64);
    assert_eq!(d.patterns, [follow_up_pattern(&victim, 1500, 2)]);

    // A third one, after another program's write, keeps counting.
    let other = process(30, CHROME);
    write(&mut book, &other, T0 + 2 * MINUTE);
    let d = write(&mut book, &clipper, T0 + 2 * MINUTE + 7);
    assert_eq!(d.patterns, [follow_up_pattern(&other, 7, 3)]);
    // The victims themselves are not flagged.
    assert!(write(&mut book, &victim, T0 + 3 * MINUTE).patterns.is_empty());
}

#[test]
fn slow_or_same_application_writes_are_not_follow_ups() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let other = process(20, CLIP);

    // 1501 ms after the other program's write: too late, every time.
    for round in 0..5i64 {
        let at = T0 + round * MINUTE;
        write(&mut book, &victim, at);
        assert!(write(&mut book, &other, at + CLIPPER_FOLLOW_UP_MS as i64 + 1).patterns.is_empty());
    }
    // A program writing right after itself.
    for n in 0..10 {
        assert!(write(&mut book, &victim, T0 + HOUR + n).patterns.is_empty());
    }
    // Another instance of the same application is the same application.
    let second_instance = process(14, NOTES);
    for n in 0..10 {
        assert!(write(&mut book, &second_instance, T0 + HOUR + 20 + n).patterns.is_empty());
    }
    // A write stamped before the previous one.
    write(&mut book, &victim, T0 + 2 * HOUR);
    assert!(write(&mut book, &other, T0 + 2 * HOUR - 1).patterns.is_empty());
    write(&mut book, &victim, T0 + 2 * HOUR + 10);
    assert!(write(&mut book, &other, T0 + 2 * HOUR + 9).patterns.is_empty());
    assert!(book.get(&other.app.key).unwrap().clipper_inputs.is_empty());
}

#[test]
fn follow_ups_more_than_an_hour_apart_do_not_add_up() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let other = process(20, CLIP);
    write(&mut book, &victim, T0);
    assert!(write(&mut book, &other, T0 + 10).patterns.is_empty());
    // Exactly one hour after the first follow-up still counts ...
    let at = T0 + 10 + CLIPPER_REPEAT_WINDOW_MS as i64;
    write(&mut book, &victim, at - 10);
    assert_eq!(write(&mut book, &other, at).patterns.len(), 1);
    // ... but a follow-up more than an hour after the previous one starts over.
    let later = at + CLIPPER_REPEAT_WINDOW_MS as i64 + 1;
    write(&mut book, &victim, later - 10);
    assert!(write(&mut book, &other, later).patterns.is_empty());
}

#[test]
fn consecutive_write_records_are_one_follow_up() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let other = process(20, CLIP);
    let mut flagged = 0;
    for round in 0..2i64 {
        let at = T0 + round * MINUTE;
        // Three records from the victim, then three from the other program.
        for n in 0..3 {
            write(&mut book, &victim, at + n);
        }
        for n in 0..3 {
            flagged += write(&mut book, &other, at + 10 + n).patterns.len();
        }
    }
    assert_eq!(flagged, 1, "only the first record of the second round completes the pattern");
    assert_eq!(book.get(&other.app.key).unwrap().clipper_inputs.len(), 2);
}

#[test]
fn an_unknown_writer_in_between_breaks_the_chain() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let other = process(20, CLIP);
    let stranger = ProcessKey::new(777, 1);
    for round in 0..3i64 {
        let at = T0 + round * MINUTE;
        write(&mut book, &victim, at);
        book.apply(&obs(at + 1, write_kind(stranger, WRITE)), None);
        assert!(write(&mut book, &other, at + 2).patterns.is_empty(), "round {round}");
    }
}

#[test]
fn clipper_input_count_saturates_at_the_ring_size() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let other = process(20, CLIP);
    let mut last = Vec::new();
    for round in 0..40i64 {
        let at = T0 + round * SECOND * 10;
        write(&mut book, &victim, at);
        last = write(&mut book, &other, at + 5).patterns;
    }
    assert_eq!(last, [follow_up_pattern(&victim, 5, CLIPPER_INPUT_RING as u32)]);
    assert_eq!(book.get(&other.app.key).unwrap().clipper_inputs.len(), CLIPPER_INPUT_RING);
}

#[test]
fn a_suspected_rewrite_completes_the_pattern_at_once() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let clipper = process(20, CLIP);

    // The victim copies; the clipper reads and the clipboard changes with no other writer in sight.
    write(&mut book, &victim, T0);
    read(&mut book, &clipper, Some(victim.key), 1, T0 + 200);
    let d = write_as(&mut book, &clipper, REWRITE, T0 + 300);
    assert_eq!(d.patterns, [rewrite_pattern(Some(&victim), Some(300), 1)], "one occurrence is enough");
    // It is a write: the clipper owns the clipboard now.
    assert_eq!(
        book.last_clipboard_write(),
        Some(ClipboardWriteMark { app: Some(clipper.app.key.clone()), process: clipper.key, at_utc_ms: T0 + 300 })
    );
    assert_eq!(book.get(&clipper.app.key).unwrap().last_clipboard_write_utc_ms(), Some(T0 + 300));

    // The time limit of the follow-up rule does not apply: a rewrite of a ten-minute-old copy counts.
    write(&mut book, &victim, T0 + MINUTE);
    let d = write_as(&mut book, &clipper, REWRITE, T0 + 11 * MINUTE);
    assert_eq!(d.patterns, [rewrite_pattern(Some(&victim), Some(600_000), 2)]);

    // Its own content rewritten, an unknown previous writer, no previous writer at all:
    // still the pattern, without a victim.
    let d = write_as(&mut book, &clipper, REWRITE, T0 + 12 * MINUTE);
    assert_eq!(d.patterns, [rewrite_pattern(None, None, 3)]);
    book.apply(&obs(T0 + 13 * MINUTE, write_kind(ProcessKey::new(777, 1), WRITE)), None);
    let d = write_as(&mut book, &clipper, REWRITE, T0 + 13 * MINUTE + 5);
    assert_eq!(d.patterns, [rewrite_pattern(None, None, 4)]);
    let mut fresh = DossierBook::new();
    assert_eq!(write_as(&mut fresh, &clipper, REWRITE, T0).patterns, [rewrite_pattern(None, None, 1)]);

    // A record stamped before a later write cannot attribute its victim to
    // that future writer. The observed rewrite still completes the pattern.
    let mut book = DossierBook::new();
    write(&mut book, &victim, T0 + 50);
    let d = write_as(&mut book, &clipper, REWRITE, T0);
    assert_eq!(d.patterns, [rewrite_pattern(None, None, 1)]);
}

#[test]
fn a_suspected_rewrite_and_a_follow_up_write_add_up() {
    let mut book = DossierBook::new();
    let victim = process(10, NOTES);
    let clipper = process(20, CLIP);
    write(&mut book, &victim, T0);
    assert_eq!(write_as(&mut book, &clipper, REWRITE, T0 + 100).patterns.len(), 1);
    // The first follow-up write within the hour is already the second clipper input.
    write(&mut book, &victim, T0 + MINUTE);
    let d = write(&mut book, &clipper, T0 + MINUTE + 100);
    assert_eq!(d.patterns, [follow_up_pattern(&victim, 100, 2)]);
    // More than an hour later a single follow-up is silent again.
    let later = T0 + 3 * HOUR;
    write(&mut book, &victim, later);
    assert!(write(&mut book, &clipper, later + 100).patterns.is_empty());
}

#[test]
fn records_that_are_not_writes_are_never_the_second_write() {
    for class in NOT_WRITES {
        let mut book = DossierBook::new();
        let victim = process(10, NOTES);
        let other = process(20, CLIP);
        // Round after round another program's record follows the victim's copy within milliseconds.
        for round in 0..6i64 {
            let at = T0 + round * MINUTE;
            write(&mut book, &victim, at);
            let d = write_as(&mut book, &other, class, at + 10);
            assert!(d.patterns.is_empty(), "{class:?} round {round}");
            assert_eq!(d.app.as_ref(), Some(&other.app.key));
        }
        let dossier = book.get(&other.app.key).unwrap();
        assert!(dossier.clipper_inputs.is_empty(), "{class:?}");
        assert_eq!(dossier.last_clipboard_write_utc_ms(), None, "{class:?}");
        assert_eq!(book.last_clipboard_write().and_then(|mark| mark.app), Some(victim.app.key.clone()));
    }
}

#[test]
fn a_render_is_part_of_the_owners_earlier_copy_not_a_new_write() {
    // The owner copies with delayed rendering. Thirty seconds later the user pastes into an editor:
    // the owner renders, and the editor, half a second later, copies something of its own.
    let run = |render_class: ClipboardWriteClass| {
        let mut book = DossierBook::new();
        let owner = process(10, NOTES);
        let editor = process(20, CLIP);
        let mut patterns = Vec::new();
        for round in 0..3i64 {
            let at = T0 + round * 5 * MINUTE;
            write(&mut book, &owner, at);
            write_as(&mut book, &owner, render_class, at + 30 * SECOND);
            patterns.extend(write(&mut book, &editor, at + 30 * SECOND + 500).patterns);
        }
        (patterns, book.get(&owner.app.key).unwrap().last_clipboard_write_utc_ms())
    };
    // The editor's copy comes 30.5 s after the owner's write: not a follow-up.
    let (patterns, owner_last_write) = run(RENDER);
    assert!(patterns.is_empty());
    assert_eq!(owner_last_write, Some(T0 + 10 * MINUTE), "the render did not move the owner's last write");
    // Had the render been taken for a write, the editor would be a clipper suspect.
    let (patterns, _) = run(WRITE);
    assert_eq!(patterns.len(), 2);
}

// ---- RepeatedBackgroundRead --------------------------------------------------------------

#[test]
fn five_read_occasions_within_ten_minutes_are_flagged() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    for n in 0..4u32 {
        let d = read(&mut book, &p, None, n, T0 + i64::from(n) * MINUTE);
        assert!(d.patterns.is_empty(), "read {n}");
        assert_eq!(d.same_capability_last_hour, n);
    }
    let d = read(&mut book, &p, None, 4, T0 + 4 * MINUTE);
    assert_eq!(d.patterns, [Pattern::RepeatedBackgroundRead { count: 5, window_ms: 4 * 60_000 }]);
    assert_eq!(d.same_capability_last_hour, 4);
    // It stays flagged while five occasions are inside the window.
    let d = read(&mut book, &p, None, 5, T0 + 5 * MINUTE);
    assert_eq!(d.patterns, [Pattern::RepeatedBackgroundRead { count: 6, window_ms: 5 * 60_000 }]);
}

#[test]
fn the_read_window_is_ten_minutes_inclusive() {
    let window = REPEATED_READ_WINDOW_MS as i64;
    let run = |last_at: i64| {
        let mut book = DossierBook::new();
        let p = process(100, NOTES);
        for n in 0..4u32 {
            read(&mut book, &p, None, n, T0 + i64::from(n));
        }
        read(&mut book, &p, None, 99, T0 + last_at).patterns
    };
    assert_eq!(run(window), [Pattern::RepeatedBackgroundRead { count: 5, window_ms: REPEATED_READ_WINDOW_MS }]);
    // One millisecond later the first occasion has left the window.
    assert!(run(window + 1).is_empty());
}

#[test]
fn one_read_record_is_one_occasion_whatever_it_folds() {
    // The sensor folds the requests of one paste into one record; the book adds no folding of its own.
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    for (n, calls) in [1u32, 2, 7, 500, u32::MAX].into_iter().enumerate() {
        let kind = ObservationKind::ClipboardRead { caller: p.key, owner: None, sequence: 42, calls };
        let d = book.apply(&obs(T0 + n as i64 * 100, kind), Some(&p.app));
        assert_eq!(d.same_capability_last_hour, n as u32, "record {n}: every earlier record is an occasion");
        assert_eq!(d.patterns.is_empty(), n < 4, "record {n}");
    }
    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(dossier.capability(Capability::ClipRead).unwrap().count(), 5, "the counter counts records");
    assert_eq!(dossier.read_occasions.len(), 5, "not 1 (same sequence number) and not the sum of calls");

    // Same sequence number, same millisecond: still separate records, separate occasions.
    let mut book = DossierBook::new();
    let flagged: Vec<bool> = (0..6).map(|_| !read(&mut book, &p, None, 7, T0).patterns.is_empty()).collect();
    assert_eq!(flagged, [false, false, false, false, true, true]);
}

#[test]
fn own_data_reads_and_other_applications_do_not_count() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let q = process(200, CLIP);
    write(&mut book, &p, T0);
    for n in 0..20u32 {
        // The owner is the reader itself.
        let d = read(&mut book, &p, Some(p.key), n, T0 + i64::from(n) * SECOND * 2);
        assert!(d.patterns.is_empty());
        assert_eq!(d.same_capability_last_hour, 0);
    }
    assert_eq!(book.get(&p.app.key).unwrap().capability(Capability::ClipRead).unwrap().count(), 20);
    // Four foreign reads by each of two applications: neither reaches five.
    for n in 0..4u32 {
        assert!(read(&mut book, &p, None, 100 + n, T0 + HOUR + i64::from(n) * SECOND * 2).patterns.is_empty());
        assert!(read(&mut book, &q, None, 100 + n, T0 + HOUR + i64::from(n) * SECOND * 2).patterns.is_empty());
    }
    // An own-data read reports the foreign occasions before it and does not become one.
    let d = read(&mut book, &p, Some(p.key), 200, T0 + HOUR + 10 * SECOND);
    assert_eq!(d.same_capability_last_hour, 4);
    assert_eq!(book.get(&p.app.key).unwrap().read_occasions.len(), 4);
}

#[test]
fn read_occasion_count_saturates_at_the_ring_size() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let mut last = DossierDelta::default();
    for n in 0..100u32 {
        last = read(&mut book, &p, None, n, T0 + i64::from(n) * 5 * SECOND);
    }
    assert_eq!(last.patterns, [Pattern::RepeatedBackgroundRead { count: TIMESTAMP_RING as u32, window_ms: 63 * 5000 }]);
    assert_eq!(last.same_capability_last_hour, TIMESTAMP_RING as u32);
    assert_eq!(book.get(&p.app.key).unwrap().read_occasions.len(), TIMESTAMP_RING);
}

// ---- counters and rings ---------------------------------------------------------------------

#[test]
fn counters_count_everything_and_rings_keep_the_last_64() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let mut last = DossierDelta::default();
    for n in 0..200i64 {
        last = poll(&mut book, &p, T0 + n * SECOND);
    }
    assert_eq!(last.same_capability_last_hour, TIMESTAMP_RING as u32, "saturates at the ring size");
    let history = book.get(&p.app.key).unwrap().capability(Capability::KbdPoll).unwrap();
    assert_eq!(history.count(), 200);
    assert_eq!(history.last_utc_ms(), T0 + 199 * SECOND);
    let recent: Vec<i64> = history.recent().collect();
    assert_eq!(recent.len(), TIMESTAMP_RING);
    assert_eq!(recent[0], T0 + 136 * SECOND);
    assert_eq!(recent[63], T0 + 199 * SECOND);
    assert_eq!(history.count_within(T0 + 199 * SECOND, 9_000), 10);
    assert_eq!(history.count_within(T0 + 199 * SECOND, 0), 1);
    assert_eq!(history.count_within(T0, u64::MAX), 0, "times after `now` are not within");
}

#[test]
fn capability_counters_stay_exact_in_json() {
    let mut history = CapabilityHistory { count: MAX_SAFE_JSON_INT - 1, ..CapabilityHistory::default() };
    history.record(T0);
    assert_eq!(history.count(), MAX_SAFE_JSON_INT);
    history.record(T0 + 1);
    assert_eq!(history.count(), MAX_SAFE_JSON_INT, "saturates at 2^53 - 1, not at u64::MAX");
    assert_eq!(history.last_utc_ms(), T0 + 1);
}

#[test]
fn counters_follow_the_capability_the_model_assigns() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let count = |book: &DossierBook, capability| {
        book.get(&p.app.key).and_then(|d| d.capability(capability)).map_or(0, CapabilityHistory::count)
    };

    // A hook that cannot see keystrokes is information: attributed, but no keyboard capability.
    let d = hook(&mut book, &p, hook::WH_MOUSE_LL, true, T0);
    assert_eq!((d.app.as_ref(), d.first_time_capability), (Some(&p.app.key), None));
    assert_eq!(count(&book, Capability::KbdHook), 0);
    assert_eq!(book.get(&p.app.key).unwrap().last_seen_utc_ms(), T0);
    // Every keystroke-seeing type counts, successful or not.
    for (n, hook_type) in [hook::WH_KEYBOARD_LL, hook::WH_KEYBOARD, hook::WH_GETMESSAGE, 0].into_iter().enumerate() {
        let d = hook(&mut book, &p, hook_type, n % 2 == 0, T0 + 1);
        assert_eq!(d.first_time_capability.is_some(), n == 0);
    }
    assert_eq!(count(&book, Capability::KbdHook), 4);

    // A write Windows synthesised for a reader is not a use of the clipboard-write capability.
    let d = write_as(&mut book, &p, SYNTHESIZED, T0 + 2);
    assert_eq!((d.first_time_capability, d.same_capability_last_hour), (None, 0));
    assert_eq!(count(&book, Capability::ClipWrite), 0);
    // The other four classes are records of that capability.
    for (n, class) in [RENDER, DENIED, WRITE, REWRITE].into_iter().enumerate() {
        let d = write_as(&mut book, &p, class, T0 + 3);
        assert_eq!(d.same_capability_last_hour, n as u32, "{class:?}");
    }
    assert_eq!(count(&book, Capability::ClipWrite), 4);

    // Every observation of the model's capability is counted, also one that
    // collects nothing (a failed registration). A registration that adds no
    // keyboard (another device, a removal) is no use of it and counts nothing.
    for (kind, capability) in [
        (raw_kind(p.key, 2, raw_input::RIDEV_INPUTSINK, true), None),
        (raw_kind(p.key, 6, raw_input::RIDEV_REMOVE, true), None),
        (raw_kind(p.key, 6, 0, false), Some(Capability::KbdRaw)),
    ] {
        assert_eq!(kind.capability(), capability);
        book.apply(&obs(T0 + 4, kind), None);
    }
    assert_eq!(count(&book, Capability::KbdRaw), 1);
    assert_eq!(book.get(&p.app.key).unwrap().collected_since_network(), [Capability::KbdHook]);

    // Process life-cycle records count nothing.
    start(&mut book, &p, T0 + 5);
    seen(&mut book, &p, T0 + 5);
    exit(&mut book, &p, T0 + 5);
    let row = book.get(&p.app.key).unwrap().summary(T0 + 5);
    let listed: Vec<Capability> = row.activity.iter().map(|entry| entry.capability).collect();
    assert_eq!(listed, [Capability::ClipWrite, Capability::KbdHook, Capability::KbdRaw]);
}

#[test]
fn same_capability_last_hour_looks_back_one_hour_only() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    poll(&mut book, &p, T0);
    poll(&mut book, &p, T0 + 30 * MINUTE);
    // Exactly one hour after the first: both earlier ones count.
    assert_eq!(poll(&mut book, &p, T0 + HOUR).same_capability_last_hour, 2);
    // One millisecond later the first has left the window.
    assert_eq!(poll(&mut book, &p, T0 + HOUR + 1).same_capability_last_hour, 2);
    assert_eq!(poll(&mut book, &p, T0 + 3 * HOUR).same_capability_last_hour, 0);
    // Capabilities are counted separately.
    assert_eq!(write(&mut book, &p, T0 + 3 * HOUR).same_capability_last_hour, 0);
    assert_eq!(write(&mut book, &p, T0 + 3 * HOUR).same_capability_last_hour, 1);
}

#[test]
fn delta_history_feeds_risk_scoring() {
    let mut book = DossierBook::new();
    let browser = process(10, CHROME);
    let shell = process(20, POWERSHELL);
    write(&mut book, &browser, T0);
    let d = read(&mut book, &shell, Some(browser.key), 5, T0 + SECOND);
    let view = d.history();
    assert_eq!(view.same_capability_last_hour, 0);
    assert_eq!(view.patterns, d.patterns.as_slice());
    assert_eq!(view.patterns.len(), 1);
    assert_eq!(DossierDelta::default().history().patterns.len(), 0);

    // Every pattern code is a row of the weight table with the group `pattern`.
    let victim = process(30, NOTES);
    for pattern in [
        d.patterns[0].clone(),
        rewrite_pattern(None, None, 1),
        follow_up_pattern(&victim, 1, 2),
        Pattern::RepeatedBackgroundRead { count: 5, window_ms: 1 },
        Pattern::CollectedThenFirstNetwork { capabilities: vec![Capability::ClipRead], quiet_ms: None },
    ] {
        let row = crate::risk::explain(pattern.code()).expect("a weight row");
        assert_eq!(row.group, crate::risk::FactorGroup::Pattern, "{}", pattern.code());
    }
}

// ---- bounds --------------------------------------------------------------------------------

#[test]
fn the_least_recently_seen_idle_application_is_evicted_at_the_cap() {
    let mut book = DossierBook::new();
    for n in 0..MAX_APPS as u32 {
        let p = process(4 + n * 4, &app_path(n));
        poll(&mut book, &p, T0 + i64::from(n));
        exit(&mut book, &p, T0 + i64::from(n));
    }
    assert_eq!(book.len(), MAX_APPS);
    assert_eq!(book.stats().live_instances, 0);
    assert_eq!(book.stats().evicted_apps, 0);

    // Application 0 is seen again, so application 1 is now the least recently seen.
    let again = process(4, &app_path(0));
    poll(&mut book, &again, T0 + HOUR);
    exit(&mut book, &again, T0 + HOUR);

    let newcomer = process(1_000_000, &app_path(999_999));
    let d = poll(&mut book, &newcomer, T0 + 2 * HOUR);
    assert!(d.new_app);
    assert_eq!(book.len(), MAX_APPS);
    assert_eq!(book.stats().evicted_apps, 1);
    assert!(book.get(&AppKey::from_path(&app_path(1))).is_none());
    assert!(book.get(&AppKey::from_path(&app_path(0))).is_some());
    assert!(book.get(&AppKey::from_path(&app_path(2))).is_some());
    assert_eq!(book.order.len(), MAX_APPS);

    // An evicted application that comes back starts a new history.
    let back = process(8, &app_path(1));
    let d = poll(&mut book, &back, T0 + 3 * HOUR);
    assert!(d.new_app);
    assert_eq!(d.first_time_capability, Some(Capability::KbdPoll));
    assert!(book.get(&AppKey::from_path(&app_path(2))).is_none(), "application 2 made room");
    assert_eq!(book.len(), MAX_APPS);
}

#[test]
fn running_applications_are_never_evicted_and_a_full_book_refuses() {
    let mut book = DossierBook::new();
    let procs: Vec<Proc> = (0..MAX_APPS as u32).map(|n| process(4 + n * 4, &app_path(n))).collect();
    for (n, p) in procs.iter().enumerate() {
        poll(&mut book, p, T0 + n as i64);
    }
    assert_eq!(book.stats().live_instances, MAX_APPS);

    let newcomer = process(2_000_000, &app_path(999_999));
    let d = poll(&mut book, &newcomer, T0 + HOUR);
    assert_eq!((d.app.clone(), d.skipped), (None, Some(SkipReason::BookFull)));
    assert!(!d.new_app);
    assert_eq!(book.len(), MAX_APPS);
    assert_eq!(book.stats().refused_apps, 1);
    assert_eq!(book.stats().evicted_apps, 0);
    assert!(book.get(&newcomer.app.key).is_none());
    // A network attempt that names only the program is refused the same way.
    assert_eq!(net_by_image(&mut book, Some(&newcomer.app), T0 + HOUR).skipped, Some(SkipReason::BookFull));
    assert_eq!(book.stats().refused_apps, 2);

    // Known applications are still served.
    assert_eq!(poll(&mut book, &procs[5], T0 + HOUR).skipped, None);

    // One application exits: it becomes the eviction candidate, although it is not the oldest.
    exit(&mut book, &procs[77], T0 + HOUR);
    let d = poll(&mut book, &newcomer, T0 + HOUR + 1);
    assert!(d.new_app);
    assert!(book.get(&procs[77].app.key).is_none());
    assert!(book.get(&procs[0].app.key).is_some());
    assert_eq!(book.len(), MAX_APPS);
    assert_eq!(book.stats().evicted_apps, 1);

    // After a service start nobody is known to be running, so the book accepts newcomers again.
    assert_eq!(book.service_started(), MAX_APPS);
    let another = process(2_000_004, &app_path(999_998));
    assert!(poll(&mut book, &another, T0 + HOUR + 2).new_app);
    assert_eq!(book.stats().evicted_apps, 2);
}

#[test]
fn instances_per_application_are_capped() {
    let mut book = DossierBook::new();
    let procs: Vec<Proc> = (0..=MAX_INSTANCES_PER_APP as u32).map(|n| process(4 + n * 4, CHROME)).collect();
    for p in &procs[..MAX_INSTANCES_PER_APP] {
        poll(&mut book, p, T0);
    }
    let key = procs[0].app.key.clone();
    assert_eq!(book.get(&key).unwrap().running_instances() as usize, MAX_INSTANCES_PER_APP);
    assert_eq!(book.stats().instance_cap_hits, 0);

    // One more instance: its observation is attributed, the instance is not tracked.
    let extra = &procs[MAX_INSTANCES_PER_APP];
    let d = poll(&mut book, extra, T0 + 1);
    assert_eq!(d.app.as_ref(), Some(&key));
    assert_eq!(book.get(&key).unwrap().running_instances() as usize, MAX_INSTANCES_PER_APP);
    assert_eq!(book.app_of(&extra.key), None);
    assert_eq!(book.stats().instance_cap_hits, 1);
    assert_eq!(book.get(&key).unwrap().capability(Capability::KbdPoll).unwrap().count(), 257);
    // Without an identity it cannot be resolved later.
    assert_eq!(book.apply(&obs(T0 + 2, poll_kind(extra.key)), None).skipped, Some(SkipReason::UnknownProcess));

    // When a tracked instance exits there is room again.
    exit(&mut book, &procs[0], T0 + 3);
    poll(&mut book, extra, T0 + 4);
    assert_eq!(book.app_of(&extra.key), Some(&key));
    assert_eq!(book.get(&key).unwrap().running_instances() as usize, MAX_INSTANCES_PER_APP);
}

#[test]
fn live_instances_in_the_book_are_capped() {
    let mut book = DossierBook::new();
    let apps = MAX_LIVE_INSTANCES / MAX_INSTANCES_PER_APP;
    let mut pid = 0u32;
    for app in 0..apps as u32 {
        for _ in 0..MAX_INSTANCES_PER_APP {
            pid += 4;
            poll(&mut book, &process(pid, &app_path(app)), T0);
        }
    }
    assert_eq!(book.stats().live_instances, MAX_LIVE_INSTANCES);
    assert_eq!(book.stats().instance_cap_hits, 0);

    // A new application is admitted, but its instance cannot be tracked.
    let late = process(pid + 4, &app_path(5000));
    let d = poll(&mut book, &late, T0 + 1);
    assert!(d.new_app);
    assert_eq!(book.get(&late.app.key).unwrap().running_instances(), 0);
    assert_eq!(book.stats().live_instances, MAX_LIVE_INSTANCES);
    assert_eq!(book.stats().instance_cap_hits, 1);

    // Reconciling with reality frees the table.
    assert_eq!(book.retain_instances(|_| false), MAX_LIVE_INSTANCES);
    poll(&mut book, &late, T0 + 2);
    assert_eq!(book.get(&late.app.key).unwrap().running_instances(), 1);
}

// ---- summaries and recorded risk ----------------------------------------------------------------

fn keys(rows: &AppRows) -> Vec<&str> {
    rows.rows.iter().map(|row| row.app.key.as_str()).collect()
}

#[test]
fn summaries_describe_every_application() {
    let mut book = DossierBook::new();
    assert_eq!(book.summaries(T0, 10), AppRows { rows: Vec::new(), total: 0 });
    let notes = process(4, NOTES);
    let chrome = process(8, CHROME);
    poll(&mut book, &notes, T0);
    write(&mut book, &chrome, T0 + 10);
    read(&mut book, &notes, Some(chrome.key), 1, T0 + 20);
    exit(&mut book, &chrome, T0 + 30);

    let AppRows { rows, total } = book.summaries(T0 + 100, 10);
    assert_eq!((rows.len(), total), (2, 2));
    assert_eq!(rows[0].app, chrome.app, "most recently seen first");
    assert_eq!((rows[0].first_seen_utc_ms, rows[0].last_seen_utc_ms), (T0 + 10, T0 + 30));
    assert_eq!(rows[0].running_instances, 0);
    assert_eq!(
        rows[0].activity,
        [CapabilityCount { capability: Capability::ClipWrite, count: 1, last_utc_ms: T0 + 10 }]
    );
    assert_eq!(rows[0].risk, None);

    assert_eq!(rows[1].app, notes.app);
    assert_eq!((rows[1].first_seen_utc_ms, rows[1].last_seen_utc_ms), (T0, T0 + 20));
    assert_eq!(rows[1].running_instances, 1);
    assert_eq!(
        rows[1].activity,
        [
            CapabilityCount { capability: Capability::ClipRead, count: 1, last_utc_ms: T0 + 20 },
            CapabilityCount { capability: Capability::KbdPoll, count: 1, last_utc_ms: T0 },
        ]
    );
    assert_eq!(rows[1], book.get(&notes.app.key).unwrap().summary(T0 + 100));
}

#[test]
fn summaries_rank_by_recent_risk_then_last_seen_then_key() {
    let mut book = DossierBook::new();
    let [a, b, c] = [(8, r"C:\a.exe"), (4, r"C:\b.exe"), (12, r"C:\c.exe")].map(|(pid, path)| process(pid, path));
    for p in [&b, &a, &c] {
        poll(&mut book, p, T0);
    }
    // Equal times, no risk: by application key.
    assert_eq!(keys(&book.summaries(T0, 10)), [r"c:\a.exe", r"c:\b.exe", r"c:\c.exe"]);
    // More recently seen first.
    poll(&mut book, &b, T0 + 5);
    assert_eq!(keys(&book.summaries(T0 + 5, 10)), [r"c:\b.exe", r"c:\a.exe", r"c:\c.exe"]);

    // A recorded risk outranks recency; a higher level outranks a lower one.
    assert!(book.record_risk(&c.app.key, &risk(10), T0 + 6));
    assert_eq!(keys(&book.summaries(T0 + 6, 10)), [r"c:\c.exe", r"c:\b.exe", r"c:\a.exe"], "info before none");
    assert!(book.record_risk(&a.app.key, &risk(45), T0 + 6));
    assert_eq!(keys(&book.summaries(T0 + 6, 10)), [r"c:\a.exe", r"c:\c.exe", r"c:\b.exe"], "attention before info");
    assert!(book.record_risk(&c.app.key, &risk(80), T0 + 7));
    assert_eq!(keys(&book.summaries(T0 + 7, 10)), [r"c:\c.exe", r"c:\a.exe", r"c:\b.exe"], "suspicious first");
    // The level decides, not the score: two attention-level applications fall back to last seen, then key.
    assert!(book.record_risk(&b.app.key, &risk(31), T0 + 7));
    assert_eq!(keys(&book.summaries(T0 + 7, 10)), [r"c:\c.exe", r"c:\b.exe", r"c:\a.exe"]);

    // The limit cuts from the bottom of that order.
    assert_eq!(keys(&book.summaries(T0 + 7, 2)), [r"c:\c.exe", r"c:\b.exe"]);
    assert_eq!(keys(&book.summaries(T0 + 7, 1)), [r"c:\c.exe"]);
    assert_eq!(book.summaries(T0 + 7, 0), AppRows { rows: Vec::new(), total: 3 });

    // Once the recorded risk is older than a day the order is by last seen and key again.
    let later = T0 + 7 + RECENT_RISK_WINDOW_MS as i64 + 1;
    let rows = book.summaries(later, 10);
    assert_eq!(keys(&rows), [r"c:\b.exe", r"c:\a.exe", r"c:\c.exe"]);
    assert!(rows.rows.iter().all(|row| row.risk.is_none()));
    // The same call gives the same rows.
    assert_eq!(book.summaries(later, 10), rows);
}

#[test]
fn summaries_are_capped_and_say_how_many_applications_there_are() {
    let mut book = DossierBook::new();
    let apps = MAX_APP_SUMMARIES as u32 + 88;
    for n in 0..apps {
        let p = process(4 + n * 4, &app_path(n));
        poll(&mut book, &p, T0 + i64::from(n));
    }
    let now = T0 + i64::from(apps);
    let key_of = |n: u32| AppKey::from_path(&app_path(n));

    let all = book.summaries(now, usize::MAX);
    assert_eq!((all.rows.len(), all.total), (MAX_APP_SUMMARIES, apps as usize));
    assert_eq!(all.rows[0].app.key, key_of(apps - 1), "the most recently seen application leads");
    assert_eq!(all.rows[MAX_APP_SUMMARIES - 1].app.key, key_of(88), "the 88 least recently seen are left out");
    assert_eq!(book.summaries(now, MAX_APP_SUMMARIES + 1), all);
    assert_eq!(book.summaries(now, MAX_APP_SUMMARIES), all);
    let three = book.summaries(now, 3);
    assert_eq!((three.rows.as_slice(), three.total), (&all.rows[..3], apps as usize));

    // The cap never hides an application with a recorded risk behind quiet ones:
    // the least recently seen application of all becomes the first row.
    assert!(book.record_risk(&key_of(0), &risk(70), now));
    assert!(book.record_risk(&key_of(1), &risk(30), now));
    let ranked = book.summaries(now, usize::MAX);
    assert_eq!(ranked.rows.len(), MAX_APP_SUMMARIES);
    assert_eq!(ranked.rows[0].app.key, key_of(0));
    assert_eq!(ranked.rows[1].app.key, key_of(1));
    assert_eq!(ranked.rows[2].app.key, key_of(apps - 1));
    assert_eq!(ranked.rows[MAX_APP_SUMMARIES - 1].app.key, key_of(90));
}

#[test]
fn the_capped_rows_of_typical_applications_fit_one_frame() {
    let mut book = DossierBook::new();
    for n in 0..MAX_APP_SUMMARIES as u32 {
        let path = format!(r"C:\Program Files\Vendor Number {n}\Some Product\bin\application-{n}.exe");
        let mut p = process(4 + n * 4, &path);
        p.app.set_checked_signer(Some(Signer { subject: format!("Vendor Number {n} Software Ltd"), trusted: true }));
        p.app.file_version = Some("10.0.26100.1234".into());
        let at = T0 + i64::from(n);
        poll(&mut book, &p, at);
        write(&mut book, &p, at);
        read(&mut book, &p, None, n, at);
        hook(&mut book, &p, hook::WH_KEYBOARD_LL, true, at);
        let d = net_out(&mut book, &p, at);
        let summary = assess(&RiskInput {
            app: &p.app,
            kind: &hook_kind(p.key, hook::WH_KEYBOARD_LL, true),
            context: ProcessContext { has_visible_window: Some(false), file_age_days: Some(0), session_zero: false },
            history: d.history(),
        })
        .expect("scored");
        assert!(summary.reasons.len() >= 5);
        assert!(book.record_risk(&p.app.key, &summary, at));
    }
    let rows = book.summaries(T0 + HOUR, usize::MAX);
    assert_eq!(rows.rows.len(), MAX_APP_SUMMARIES);
    let encoded = serde_json::to_vec(&rows.rows).unwrap().len();
    // Room is left for the message envelope: three quarters of a frame at most.
    assert!(encoded < MAX_FRAME_BYTES / 4 * 3, "{encoded} bytes");
    // The figure quoted in the documentation of `MAX_APP_SUMMARIES`.
    let per_row = encoded / MAX_APP_SUMMARIES;
    assert!((1000..1500).contains(&per_row), "{per_row} bytes per row");
}

#[test]
fn summaries_show_the_highest_recent_recorded_risk() {
    let mut book = DossierBook::new();
    let p = process(4, NOTES);
    let key = p.app.key.clone();
    assert!(!book.record_risk(&key, &risk(40), T0), "unknown application");
    poll(&mut book, &p, T0);
    let shown = |book: &DossierBook, now: i64| book.summaries(now, 1).rows[0].risk.as_ref().map(|r| r.score);
    assert_eq!(shown(&book, T0), None);

    assert!(book.record_risk(&key, &risk(40), T0));
    assert_eq!(shown(&book, T0 + 1), Some(40));
    // A lower one does not replace the peak; a higher one does.
    assert!(book.record_risk(&key, &risk(20), T0 + SECOND));
    assert_eq!(shown(&book, T0 + 2 * SECOND), Some(40));
    assert!(book.record_risk(&key, &risk(70), T0 + 2 * SECOND));
    assert_eq!(shown(&book, T0 + 3 * SECOND), Some(70));
    assert_eq!(book.get(&key).unwrap().recent_risk(T0 + 3 * SECOND).map(|r| r.level), Some(RiskLevel::Suspicious));

    // The peak is recent for exactly 24 hours.
    let day = RECENT_RISK_WINDOW_MS as i64;
    assert_eq!(shown(&book, T0 + 2 * SECOND + day), Some(70));
    assert_eq!(shown(&book, T0 + 2 * SECOND + day + 1), None);

    // Once the peak is old, the latest lower one is shown while it is recent.
    assert!(book.record_risk(&key, &risk(20), T0 + 23 * HOUR));
    assert_eq!(shown(&book, T0 + 23 * HOUR + 1), Some(70));
    assert_eq!(shown(&book, T0 + 2 * SECOND + day + 1), Some(20));
    assert_eq!(shown(&book, T0 + 23 * HOUR + day + 1), None);
    // A new summary after the peak expired becomes the peak, whatever its score.
    assert!(book.record_risk(&key, &risk(10), T0 + 30 * HOUR));
    assert_eq!(shown(&book, T0 + 30 * HOUR), Some(10));
    // A summary stamped after `now` (clock adjustment) counts as recent.
    assert_eq!(shown(&book, T0), Some(10));
}

#[test]
fn oversized_risk_summaries_are_not_stored() {
    let mut book = DossierBook::new();
    let p = process(4, NOTES);
    poll(&mut book, &p, T0);

    let mut many_reasons = risk(50);
    many_reasons.reasons = vec![RiskReason { code: "x".into(), weight: 1 }; MAX_RISK_REASONS + 1];
    assert!(!book.record_risk(&p.app.key, &many_reasons, T0));
    many_reasons.reasons.truncate(MAX_RISK_REASONS);
    assert!(book.record_risk(&p.app.key, &many_reasons, T0));

    let mut many_alternatives = risk(60);
    many_alternatives.alternatives = vec!["a".into(); MAX_RISK_REASONS + 1];
    assert!(!book.record_risk(&p.app.key, &many_alternatives, T0));

    let mut long_code = risk(90);
    long_code.reasons[0].code = "c".repeat(MAX_RISK_BYTES);
    assert!(!book.record_risk(&p.app.key, &long_code, T0), "code plus alternatives exceed the byte limit");
    assert_eq!(book.summaries(T0, 1).rows[0].risk.as_ref().map(|r| r.score), Some(50));
}

// ---- rebuilding from the journal ----------------------------------------------------------------

/// One thing the service does with the book while it runs.
#[derive(Clone, Debug)]
enum Step {
    /// An observation and the identity the service resolved for it.
    Observe(Observation, Option<AppIdentity>),
    /// The service starts (again).
    ServiceStart,
    /// A record that says nothing about any application.
    Other(RecordBody),
}

/// A fixed pseudo-random script over a handful of processes, with every kind of observation.
fn script(steps: usize) -> Vec<Step> {
    let paths = [CHROME, POWERSHELL, NOTES, CLIP, r"C:\Windows\System32\cmd.exe"];
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(steps);
    let mut at = T0;
    for step in 0..steps {
        if step % 700 == 699 {
            out.push(Step::Other(RecordBody::ServiceStop { reason: reason::SERVICE_STOP_REQUESTED.into() }));
            out.push(Step::ServiceStart);
            continue;
        }
        at += (next() % 3_000) as i64;
        let who = (next() % 12) as u32;
        let p = process(4 + who * 4, paths[(who % 5) as usize]);
        let other = ProcessKey::new(4 + ((next() % 12) as u32) * 4, 1_000_000 + 4 + (next() % 12) * 4);
        let class = [WRITE, WRITE, WRITE, RENDER, SYNTHESIZED, REWRITE, DENIED][(next() % 7) as usize];
        let kind = match next() % 16 {
            0 | 1 => write_kind(p.key, class),
            2 => read_kind(p.key, Some(other), (next() % 6) as u32),
            3 => read_kind(p.key, None, (next() % 6) as u32),
            4 => read_kind(p.key, Some(p.key), 1),
            5 => net_kind(Some(p.key), NetDirection::Outbound, false),
            6 => net_kind(Some(p.key), NetDirection::Inbound, false),
            7 => net_kind(Some(p.key), NetDirection::Outbound, next() % 2 == 0),
            8 => net_kind(None, NetDirection::Outbound, false),
            9 => poll_kind(if next() % 5 == 0 { ProcessKey::weak(p.key.pid) } else { p.key }),
            10 => hook_kind(p.key, [0, 2, 3, 13, 14][(next() % 5) as usize], next() % 3 != 0),
            11 => raw_kind(p.key, [2, 6][(next() % 2) as usize], raw_input::RIDEV_INPUTSINK, next() % 3 != 0),
            12 => exit_kind(p.key),
            13 => start_kind(&p),
            14 => seen_kind(&p),
            _ => match next() % 3 {
                0 => write_kind(ProcessKey::new(9_999, 1), WRITE),
                1 => ObservationKind::SelfTest { source: SourceId::Win32kClipboard, passed: true },
                _ => ObservationKind::SessionChanged {
                    session: 2,
                    state: SessionState::Active,
                    remote: true,
                    client_address: None,
                    seen_at_start: false,
                    user_changed: false,
                    client_name_changed: false,
                },
            },
        };
        // The service resolves the identity for most observations, not for all of them.
        let app = (next() % 4 != 0).then(|| p.app.clone());
        out.push(Step::Observe(obs(at, kind), app));
        if step % 500 == 250 {
            out.push(Step::Other(RecordBody::Checkpoint { records: step as u64, head: GENESIS_HASH.into() }));
            out.push(Step::Other(RecordBody::Policy { change: PolicyChange::RuleExpired { id: RuleId(7) } }));
        }
        // Findings about inbound traffic and a system-setting change, which
        // touch no application (they draw no random numbers, so the rest of
        // the script is the same as without them).
        if step % 400 == 125 {
            out.push(Step::Observe(obs(at, port_scan_kind(NetScope::Lan)), None));
            out.push(Step::Observe(obs(at, inbound_summary_kind()), Some(p.app.clone())));
            out.push(Step::Other(setting_changed()));
        }
    }
    out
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

/// What the live service does: apply, score, remember the score, and write the journal record.
fn live_run(steps: &[Step]) -> (DossierBook, Vec<JournalRecord>, Vec<DossierDelta>) {
    let mut book = DossierBook::new();
    let mut journal = Vec::new();
    let mut deltas = Vec::new();
    let mut at = T0;
    for step in steps {
        let seq = journal.len() as u64 + 1;
        match step {
            Step::Observe(observation, app) => {
                at = observation.at.utc_ms;
                let delta = book.apply(observation, app.as_ref());
                let risk = delta.app.as_ref().and_then(|key| {
                    let identity = book.get(key)?.identity().clone();
                    assess(&RiskInput {
                        app: &identity,
                        kind: &observation.kind,
                        context: ProcessContext { has_visible_window: Some(false), ..ProcessContext::default() },
                        history: delta.history(),
                    })
                });
                if let (Some(key), Some(risk)) = (&delta.app, &risk) {
                    assert!(book.record_risk(key, risk, at));
                }
                let body = RecordBody::Observation {
                    observation: observation.clone(),
                    app: app.clone(),
                    session: None,
                    verdict: None,
                    risk,
                };
                journal.push(record(seq, at, body));
                deltas.push(delta);
            }
            Step::ServiceStart => {
                book.service_started();
                let body = RecordBody::ServiceStart {
                    version: "0.1.0".into(),
                    previous_run_closed_cleanly: true,
                    gap_from_utc_ms: None,
                    reason: None,
                };
                journal.push(record(seq, at, body));
            }
            Step::Other(body) => journal.push(record(seq, at, body.clone())),
        }
    }
    (book, journal, deltas)
}

#[test]
fn replaying_the_journal_rebuilds_the_same_book() {
    let steps = script(6000);
    let (live, journal, live_deltas) = live_run(&steps);
    let now = journal.last().unwrap().at.utc_ms;

    // The script is rich enough to matter.
    let codes: BTreeSet<&str> = live_deltas.iter().flat_map(|d| d.patterns.iter().map(Pattern::code)).collect();
    assert_eq!(
        codes.into_iter().collect::<Vec<_>>(),
        ["clipboard_to_shell", "clipper_suspect", "first_network_after_collection", "repeated_background_read"]
    );
    let bases: BTreeSet<String> = live_deltas
        .iter()
        .flat_map(|d| d.patterns.iter())
        .filter_map(|pattern| match pattern {
            Pattern::ClipperSuspect { basis, .. } => Some(format!("{basis:?}")),
            _ => None,
        })
        .collect();
    assert_eq!(bases.len(), 2, "both clipper inputs occur: {bases:?}");
    let skips: BTreeSet<String> = live_deltas.iter().filter_map(|d| d.skipped).map(|s| format!("{s:?}")).collect();
    assert_eq!(skips.into_iter().collect::<Vec<_>>(), ["NoIdentity", "NoSubject", "UnknownProcess", "WeakProcessKey"]);
    assert!(live.summaries(now, usize::MAX).rows.iter().any(|row| row.risk.is_some()));

    // The journal as it comes back from disk: through its JSON form.
    let stored: Vec<String> = journal.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
    let read_back: Vec<JournalRecord> = stored.iter().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(read_back, journal);

    let mut rebuilt = DossierBook::new();
    let stats = rebuilt.replay(&read_back);

    // The same summaries, in the same order ...
    assert_eq!(rebuilt.summaries(now, usize::MAX), live.summaries(now, usize::MAX));
    assert_eq!(
        rebuilt.summaries(now + 2 * RECENT_RISK_WINDOW_MS as i64, 3),
        live.summaries(now + 2 * RECENT_RISK_WINDOW_MS as i64, 3)
    );
    // ... the same counters and clipboard state ...
    assert_eq!(rebuilt.stats(), live.stats());
    assert_eq!(rebuilt.last_clipboard_write(), live.last_clipboard_write());
    // ... and the same complete internal state: rings, instance table, eviction order.
    assert_eq!(format!("{rebuilt:?}"), format!("{live:?}"));

    // The replay statistics describe the journal.
    let observations = steps.iter().filter(|step| matches!(step, Step::Observe(..))).count() as u64;
    let restarts = steps.iter().filter(|step| matches!(step, Step::ServiceStart)).count() as u64;
    assert_eq!(stats.records, journal.len() as u64);
    assert_eq!(stats.observations, observations);
    assert_eq!(stats.attributed, live_deltas.iter().filter(|d| d.app.is_some()).count() as u64);
    assert_eq!(stats.service_starts, restarts);
    assert!(restarts >= 2 && stats.records > observations + restarts);
    let with_risk =
        journal.iter().filter(|r| matches!(&r.body, RecordBody::Observation { risk: Some(_), .. })).count() as u64;
    assert_eq!(stats.risks_recorded, with_risk);
    assert!(with_risk > 0 && with_risk < observations);

    // Record by record, the replay yields the deltas the live run saw, so what follows
    // a restart in the middle of the journal is decided exactly as it was decided live.
    let mut stepwise = DossierBook::new();
    let replayed: Vec<DossierDelta> = read_back.iter().filter_map(|r| stepwise.apply_record(r)).collect();
    assert_eq!(replayed, live_deltas);
    assert_eq!(format!("{stepwise:?}"), format!("{live:?}"));

    // Replaying on continues a book: the first half, then the second, is the whole.
    let (first, second) = read_back.split_at(read_back.len() / 2);
    let mut halves = DossierBook::new();
    let a = halves.replay(first);
    let b = halves.replay(second);
    assert_eq!(a.records + b.records, stats.records);
    assert_eq!(a.attributed + b.attributed, stats.attributed);
    assert_eq!(format!("{halves:?}"), format!("{live:?}"));
}

#[test]
fn records_without_an_observation_change_nothing_except_a_service_start() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    write(&mut book, &p, T0);
    let before = format!("{book:?}");
    for body in [
        RecordBody::ServiceStop { reason: reason::SERVICE_STOP_REQUESTED.into() },
        RecordBody::Checkpoint { records: 1, head: GENESIS_HASH.into() },
        RecordBody::Policy { change: PolicyChange::RuleExpired { id: RuleId(1) } },
        setting_changed(),
    ] {
        assert_eq!(book.apply_record(&record(2, T0 + 1, body)), None);
    }
    assert_eq!(format!("{book:?}"), before);

    let start = RecordBody::ServiceStart {
        version: "0.1.0".into(),
        previous_run_closed_cleanly: false,
        gap_from_utc_ms: Some(T0),
        reason: Some(r13_model::reason::SERVICE_UNCLEAN_STOP.to_string()),
    };
    assert_eq!(book.apply_record(&record(3, T0 + 2, start.clone())), None);
    assert_eq!(book.stats().live_instances, 0);
    assert_eq!(book.last_clipboard_write(), None);
    assert_eq!(book.len(), 1);
    assert_eq!(book.get(&p.app.key).unwrap().capability(Capability::ClipWrite).unwrap().count(), 1);

    let stats = book.replay([&record(4, T0 + 3, start)]);
    assert_eq!(stats, ReplayStats { records: 1, service_starts: 1, ..ReplayStats::default() });
    assert_eq!(DossierBook::new().replay(std::iter::empty()), ReplayStats::default());
}

#[test]
fn an_observation_record_applies_its_identity_and_its_risk() {
    let mut book = DossierBook::new();
    let p = process(100, NOTES);
    let observation = obs(T0 + 5, poll_kind(p.key));
    let body = |app: Option<AppIdentity>, risk: Option<RiskSummary>| RecordBody::Observation {
        observation: observation.clone(),
        app,
        session: None,
        verdict: None,
        risk,
    };

    // No identity and an unknown process: skipped, and the stored risk has nowhere to go.
    let d = book.apply_record(&record(1, T0 + 9, body(None, Some(risk(70))))).expect("an observation");
    assert_eq!(d.skipped, Some(SkipReason::UnknownProcess));
    assert!(book.is_empty());

    // With the identity: attributed, and the risk is recorded at the observation's time, not the record's.
    let d = book.apply_record(&record(2, T0 + 9 * HOUR, body(Some(p.app.clone()), Some(risk(70))))).unwrap();
    assert_eq!(d.app.as_ref(), Some(&p.app.key));
    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(dossier.last_seen_utc_ms(), T0 + 5);
    assert_eq!(dossier.peak_risk.as_ref().map(|(at, risk)| (*at, risk.score)), Some((T0 + 5, 70)));

    // An oversized stored risk is not recorded and is not counted.
    let mut huge = risk(90);
    huge.alternatives = vec!["a".into(); MAX_RISK_REASONS + 1];
    let records = [
        record(3, T0 + 6, body(None, Some(huge))),
        record(4, T0 + 7, body(None, None)),
        record(5, T0 + 8, body(None, Some(risk(20)))),
    ];
    let stats = book.replay(&records);
    assert_eq!(stats, ReplayStats { records: 3, observations: 3, attributed: 3, risks_recorded: 1, service_starts: 0 });
    assert_eq!(book.get(&p.app.key).unwrap().recent_risk(T0 + 8).map(|r| r.score), Some(70));
}

// ---- robustness ----------------------------------------------------------------------------

#[test]
fn extreme_times_do_not_panic() {
    let mut book = DossierBook::new();
    let p = process(4, NOTES);
    let q = process(8, CHROME);
    let s = process(12, POWERSHELL);
    for at in [i64::MIN, i64::MAX, 0, -1, i64::MAX, i64::MIN, 1] {
        start(&mut book, &p, at);
        seen(&mut book, &q, at);
        write(&mut book, &q, at);
        for class in [WRITE, RENDER, SYNTHESIZED, REWRITE, DENIED] {
            write_as(&mut book, &p, class, at);
        }
        read(&mut book, &s, Some(q.key), 1, at);
        read(&mut book, &p, None, u32::MAX, at);
        poll(&mut book, &p, at);
        hook(&mut book, &p, i32::MIN, true, at);
        raw(&mut book, &p, u16::MAX, u32::MAX, true, at);
        net_out(&mut book, &p, at);
        net(&mut book, &p, NetDirection::Inbound, at);
        net_cut(&mut book, &p, at);
        net_by_image(&mut book, Some(&p.app), at);
        book.record_risk(&p.app.key, &risk(100), at);
        let _ = book.summaries(at, usize::MAX);
        book.service_started();
    }
    exit(&mut book, &p, i64::MIN);
    let dossier = book.get(&p.app.key).unwrap();
    assert_eq!(dossier.first_seen_utc_ms(), i64::MIN);
    assert_eq!(dossier.last_seen_utc_ms(), i64::MAX);
    assert_eq!(book.stats().skipped, 0);
}

#[test]
fn the_same_sequence_gives_the_same_result() {
    let steps = script(3000);
    let (first_book, first_journal, first_deltas) = live_run(&steps);
    let (second_book, second_journal, second_deltas) = live_run(&steps);
    assert_eq!(first_deltas, second_deltas);
    assert_eq!(first_journal, second_journal);
    assert_eq!(format!("{first_book:?}"), format!("{second_book:?}"));
    assert_eq!(first_book.summaries(T0, 100), second_book.summaries(T0, 100));
}

// ---- wire shape ---------------------------------------------------------------------------------

#[test]
fn patterns_and_deltas_serialise_like_the_model() {
    let pattern = Pattern::ClipboardToShell {
        writer: AppKey::from_path(CHROME),
        reader: AppKey::from_path(POWERSHELL),
        within_ms: 5000,
    };
    let json = serde_json::to_value(&pattern).unwrap();
    assert_eq!(json["type"], "clipboard_to_shell");
    assert_eq!(json["writer"], AppKey::from_path(CHROME).0);
    assert_eq!(json["within_ms"], 5000);
    assert_eq!(serde_json::from_value::<Pattern>(json).unwrap(), pattern);

    let pattern = Pattern::CollectedThenFirstNetwork {
        capabilities: vec![Capability::ClipRead, Capability::KbdPoll],
        quiet_ms: None,
    };
    let json = serde_json::to_value(&pattern).unwrap();
    assert_eq!(json["type"], "first_network_after_collection");
    assert_eq!(json["type"], pattern.code());
    assert_eq!(json["capabilities"][0], "clip.read");
    assert!(json["quiet_ms"].is_null());

    let delta = DossierDelta {
        app: Some(AppKey::from_path(NOTES)),
        skipped: None,
        new_app: true,
        content_changed: false,
        first_time_capability: Some(Capability::KbdHook),
        same_capability_last_hour: 3,
        patterns: vec![pattern, Pattern::RepeatedBackgroundRead { count: 5, window_ms: 9 }],
    };
    let json = serde_json::to_value(&delta).unwrap();
    assert_eq!(json["first_time_capability"], "kbd.hook");
    assert_eq!(json["patterns"][1]["type"], "repeated_background_read");
    assert_eq!(serde_json::from_value::<DossierDelta>(json).unwrap(), delta);
    assert_eq!(serde_json::to_value(SkipReason::BookFull).unwrap(), "book_full");
    assert_eq!(serde_json::to_value(SkipReason::NoIdentity).unwrap(), "no_identity");

    let victim = process(10, NOTES);
    let rewrite = rewrite_pattern(None, None, 1);
    assert_eq!(
        serde_json::to_string(&rewrite).unwrap(),
        r#"{"type":"clipper_suspect","basis":"read_then_rewrite","victim_writer":null,"within_ms":null,"repeats":1}"#
    );
    let follow_up = follow_up_pattern(&victim, 40, 2);
    let json = serde_json::to_value(&follow_up).unwrap();
    assert_eq!(json["basis"], "follow_up_write");
    assert_eq!(json["victim_writer"], victim.app.key.0);
    assert_eq!(json["within_ms"], 40);
    for pattern in [rewrite, follow_up, Pattern::RepeatedBackgroundRead { count: 5, window_ms: 1 }] {
        let json = serde_json::to_value(&pattern).unwrap();
        assert_eq!(json["type"], pattern.code());
        assert_eq!(serde_json::from_value::<Pattern>(json).unwrap(), pattern);
    }

    for basis in ClipperBasis::ALL {
        assert_eq!(serde_json::to_value(basis).unwrap(), basis.code());
    }

    let rows = AppRows { rows: Vec::new(), total: 7 };
    assert_eq!(serde_json::to_string(&rows).unwrap(), r#"{"rows":[],"total":7}"#);
    let stats = ReplayStats { records: 5, observations: 4, attributed: 3, risks_recorded: 2, service_starts: 1 };
    assert_eq!(serde_json::from_value::<ReplayStats>(serde_json::to_value(stats).unwrap()).unwrap(), stats);
}
