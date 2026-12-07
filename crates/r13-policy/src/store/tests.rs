//! Unit tests of [`super`]: the rule store, its evaluation and its snapshot.

use r13_model::Signer;

use super::*;

/// 2026-12-06T00:00:00Z.
const NOW: i64 = 1_796_515_200_000;
const APP: &str = r"C:\Program Files\Contoso\tool.exe";
const CAP: Capability = Capability::ClipRead;
const ENF: Enforcement = Enforcement::Warn;

fn boot() -> BootId {
    BootId("boot-a".to_string())
}

fn other_boot() -> BootId {
    BootId("boot-b".to_string())
}

/// The creator of most rules of these tests. Elevated, so its rules have the
/// machine scope and every evaluation sees them; the user scope has tests
/// of its own (*scopes* below, with [`person`]).
fn user() -> Actor {
    Actor { sid: "S-1-5-21-1-2-3-1001".to_string(), session: 1, elevated: true }
}

/// A client that is not elevated: its rules have the user scope.
fn person(rid: u32) -> Actor {
    Actor { sid: format!("S-1-5-21-1-2-3-{rid}"), session: 1, elevated: false }
}

fn admin() -> Actor {
    Actor { sid: "S-1-5-21-1-2-3-500".to_string(), session: 1, elevated: true }
}

fn hash(digit: char) -> String {
    digit.to_string().repeat(SHA256_HEX_CHARS)
}

/// A signed, hashed program in Program Files.
fn app(path: &str) -> AppIdentity {
    with_signer(
        AppIdentity { sha256: Some(hash('a')), ..AppIdentity::from_path_only(path, PathClass::ProgramFiles) },
        Some(Signer { subject: "Contoso Ltd".to_string(), trusted: true }),
    )
}

/// `identity` after a completed signature check that found `signer`.
fn with_signer(mut identity: AppIdentity, signer: Option<Signer>) -> AppIdentity {
    identity.set_checked_signer(signer);
    identity
}

fn subject(path: &str) -> SubjectMatch {
    SubjectMatch { app: AppKey::from_path(path), sha256: None, signer: None, service: None }
}

fn new_rule(subject: SubjectMatch, capability: Capability, decision: Decision, term: Term) -> NewRule {
    NewRule { subject, capability, decision, term, origin_seq: None, note: None }
}

fn simple(decision: Decision) -> NewRule {
    new_rule(subject(APP), CAP, decision, Term::Forever)
}

/// Adds a rule that must be accepted and returns its id.
fn add(store: &mut PolicyStore, new: NewRule) -> RuleId {
    let changes = store.add_rule(new, &user(), NOW, &boot(), PathClass::ProgramFiles).expect("rule accepted");
    added_rule_id(&changes).expect("RuleAdded emitted")
}

fn eval(store: &PolicyStore, app: &AppIdentity) -> Verdict {
    store.evaluate(app, CAP, NOW, &boot(), ENF)
}

/// Checks every structural invariant of a store.
fn assert_consistent(store: &PolicyStore) {
    assert!(store.rules.len() <= MAX_RULES);
    assert!(store.version >= store.next_id, "version {} below next_id {}", store.version, store.next_id);
    assert!(store.rules.windows(2).all(|pair| pair[0].id < pair[1].id), "ids not ascending");
    assert!(store.rules.iter().all(|rule| rule.id.0 >= 1 && rule.id.0 < store.next_id));
    let mut pairs = HashSet::new();
    for rule in &store.rules {
        assert!(pairs.insert((&rule.subject, rule.capability, owner_key(rule))), "duplicate subject+capability+owner");
    }
    assert_eq!(store.by_app, index_rules(&store.rules), "index out of sync");
    assert!(store.by_app.values().all(|ids| !ids.is_empty()));
    store.snapshot().validate().expect("snapshot of a live store is valid");
}

// ---------------------------------------------------------------- state

#[test]
fn new_store_is_empty_at_version_one() {
    for mode in [Mode::Learning, Mode::Ask, Mode::Strict] {
        let store = PolicyStore::new(mode);
        assert_eq!(store.mode(), mode);
        assert_eq!(store.version(), 1);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(store.rules().is_empty());
        assert_consistent(&store);
    }
}

#[test]
fn add_rule_records_everything_and_steps_the_version_once() {
    let mut store = PolicyStore::new(Mode::Ask);
    let new = NewRule {
        subject: SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a'))),
        capability: Capability::Net,
        decision: Decision::Allow,
        term: Term::Until { utc_ms: NOW + 60_000 },
        origin_seq: Some(42),
        note: Some("trusted updater".to_string()),
    };
    let changes = store.add_rule(new.clone(), &admin(), NOW, &boot(), PathClass::ProgramFiles).unwrap();
    let expected = Rule {
        id: RuleId(1),
        subject: new.subject,
        capability: Capability::Net,
        decision: Decision::Allow,
        term: new.term,
        created_utc_ms: NOW,
        created_by: admin(),
        origin_seq: Some(42),
        note: Some("trusted updater".to_string()),
        scope: RuleScope::Machine,
    };
    assert_eq!(changes, vec![PolicyChange::RuleAdded { rule: expected.clone() }]);
    assert_eq!(added_rule_id(&changes), Some(RuleId(1)));
    assert_eq!(store.version(), 2);
    assert_eq!(store.rules(), std::slice::from_ref(&expected));
    assert_eq!(store.rule(RuleId(1)), Some(&expected));
    assert_eq!(store.rule(RuleId(2)), None);
    assert_eq!(store.len(), 1);
    assert_consistent(&store);
}

#[test]
fn ids_grow_by_one_and_are_never_reused() {
    let mut store = PolicyStore::new(Mode::Ask);
    let first = add(&mut store, new_rule(subject(APP), Capability::Net, Decision::Deny, Term::Forever));
    let second = add(&mut store, new_rule(subject(APP), Capability::Screen, Decision::Deny, Term::Forever));
    assert_eq!((first, second), (RuleId(1), RuleId(2)));
    store.revoke(second, &user()).unwrap();
    store.revoke(first, &user()).unwrap();
    assert!(store.is_empty());
    let third = add(&mut store, new_rule(subject(APP), Capability::Net, Decision::Deny, Term::Forever));
    assert_eq!(third, RuleId(3));
    assert_consistent(&store);
}

#[test]
fn version_grows_by_one_per_change_and_only_on_change() {
    let mut store = PolicyStore::new(Mode::Ask);
    let mut seen = vec![store.version()];
    let id = add(&mut store, simple(Decision::Deny));
    seen.push(store.version());
    add(&mut store, simple(Decision::Allow)); // replacement: two changes, one step
    seen.push(store.version());
    store.set_mode(Mode::Strict, &admin()).unwrap();
    seen.push(store.version());
    add(&mut store, new_rule(subject(APP), Capability::Net, Decision::Deny, Term::Until { utc_ms: NOW + 1 }));
    seen.push(store.version());
    assert_eq!(store.expire(NOW + 1, &boot()).unwrap().len(), 1);
    seen.push(store.version());
    assert_eq!(seen, vec![1, 2, 3, 4, 5, 6]);

    // Calls that change nothing leave the version alone.
    assert!(store.set_mode(Mode::Strict, &admin()).unwrap().is_empty());
    assert!(store.expire(NOW + 1, &boot()).unwrap().is_empty());
    assert!(store.revoke(id, &user()).is_err()); // replaced earlier, unknown now
    assert!(store.add_rule(simple(Decision::Allow), &user(), NOW, &boot(), PathClass::Temp).is_err());
    assert_eq!(store.version(), 6);
    assert_consistent(&store);
}

// ----------------------------------------------------------- evaluation

#[test]
fn mode_default_without_rules() {
    let app = app(APP);
    let all = [
        Enforcement::None,
        Enforcement::Observe,
        Enforcement::Warn,
        Enforcement::RestrictAfter,
        Enforcement::PreventBefore,
    ];
    for enforcement in all {
        let verdict = |mode| PolicyStore::new(mode).evaluate(&app, CAP, NOW, &boot(), enforcement);
        let expect = |decision| Verdict {
            decision,
            rule: None,
            reason: VerdictReason::ModeDefault,
            enforcement,
            not_asked: None,
        };
        assert_eq!(verdict(Mode::Learning), expect(Decision::Allow));
        assert_eq!(verdict(Mode::Ask), expect(Decision::Ask));
        let strict = if enforcement == Enforcement::PreventBefore { Decision::Deny } else { Decision::Ask };
        assert_eq!(verdict(Mode::Strict), expect(strict));
    }
}

#[test]
fn matching_rule_decides_in_every_mode() {
    for mode in [Mode::Learning, Mode::Ask] {
        for decision in [Decision::Allow, Decision::Ask, Decision::Deny] {
            let mut store = PolicyStore::new(mode);
            let id = add(&mut store, simple(decision));
            let verdict = store.evaluate(&app(APP), CAP, NOW, &boot(), Enforcement::Observe);
            assert_eq!(
                verdict,
                Verdict {
                    decision,
                    rule: Some(id),
                    reason: VerdictReason::Rule,
                    enforcement: Enforcement::Observe,
                    not_asked: None,
                }
            );
        }
    }
}

#[test]
fn rule_for_another_capability_or_application_does_not_apply() {
    let mut store = PolicyStore::new(Mode::Ask);
    add(&mut store, new_rule(subject(APP), Capability::Net, Decision::Deny, Term::Forever));
    add(&mut store, new_rule(subject(r"C:\Program Files\Other\x.exe"), CAP, Decision::Deny, Term::Forever));
    let verdict = eval(&store, &app(APP));
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Ask, None, VerdictReason::ModeDefault));
    // The right capability does match.
    assert_eq!(store.evaluate(&app(APP), Capability::Net, NOW, &boot(), ENF).decision, Decision::Deny);
}

#[test]
fn application_key_is_the_normalised_path() {
    let mut store = PolicyStore::new(Mode::Ask);
    let id = add(&mut store, simple(Decision::Deny));
    let same_program = app(r"\\?\c:/PROGRAM FILES/contoso/TOOL.EXE");
    assert_eq!(eval(&store, &same_program).rule, Some(id));
}

#[test]
fn until_term_ends_exactly_at_its_moment() {
    let mut store = PolicyStore::new(Mode::Ask);
    let end = NOW + 5_000;
    let id = add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::Until { utc_ms: end }));
    let at = |now| store.evaluate(&app(APP), CAP, now, &boot(), ENF);
    assert_eq!(at(end - 1).rule, Some(id));
    assert_eq!(at(end - 1).decision, Decision::Allow);
    for now in [end, end + 1, i64::MAX] {
        let verdict = at(now);
        assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Ask, None, VerdictReason::RuleExpired));
    }
}

#[test]
fn until_reboot_term_ends_with_the_boot() {
    let mut store = PolicyStore::new(Mode::Strict);
    let id = add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::UntilReboot { boot: boot() }));
    assert_eq!(store.evaluate(&app(APP), CAP, NOW, &boot(), ENF).rule, Some(id));
    let after_reboot = store.evaluate(&app(APP), CAP, NOW, &other_boot(), Enforcement::PreventBefore);
    assert_eq!(
        (after_reboot.decision, after_reboot.rule, after_reboot.reason),
        (Decision::Deny, None, VerdictReason::RuleExpired)
    );
}

#[test]
fn term_has_ended_table() {
    assert!(!term_has_ended(&Term::Forever, i64::MAX, &boot()));
    assert!(!term_has_ended(&Term::Until { utc_ms: 10 }, 9, &boot()));
    assert!(term_has_ended(&Term::Until { utc_ms: 10 }, 10, &boot()));
    assert!(term_has_ended(&Term::Until { utc_ms: i64::MIN }, i64::MIN, &boot()));
    assert!(!term_has_ended(&Term::UntilReboot { boot: boot() }, i64::MAX, &boot()));
    assert!(term_has_ended(&Term::UntilReboot { boot: boot() }, 0, &other_boot()));
}

#[test]
fn content_pin_matches_only_the_same_content() {
    let mut store = PolicyStore::new(Mode::Ask);
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')));
    let id = add(&mut store, new_rule(pinned, CAP, Decision::Allow, Term::Forever));

    assert_eq!(eval(&store, &app(APP)).rule, Some(id));

    // The sensor contract says lower case; an upper-case digest is still the same digest.
    let upper = AppIdentity { sha256: Some(hash('A')), ..app(APP) };
    assert_eq!(eval(&store, &upper).rule, Some(id));

    let replaced = AppIdentity { sha256: Some(hash('b')), ..app(APP) };
    let verdict = eval(&store, &replaced);
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Ask, None, VerdictReason::ContentChanged));

    // The content could not be established: the pin is not applied, and the
    // reason says "unknown", not "changed".
    let unreadable = AppIdentity { sha256: None, ..app(APP) };
    let verdict = eval(&store, &unreadable);
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Ask, None, VerdictReason::ContentUnknown));
}

#[test]
fn unknown_content_never_applies_a_pinned_rule_in_any_mode() {
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')));
    let unreadable = AppIdentity { sha256: None, ..app(APP) };
    for mode in [Mode::Learning, Mode::Ask, Mode::Strict] {
        for decision in [Decision::Allow, Decision::Ask, Decision::Deny] {
            let mut store = PolicyStore::new(Mode::Ask);
            add(&mut store, new_rule(pinned.clone(), CAP, decision, Term::Forever));
            store.set_mode(mode, &admin()).expect("mode set");
            for enforcement in [Enforcement::Warn, Enforcement::RestrictAfter, Enforcement::PreventBefore] {
                let verdict = store.evaluate(&unreadable, CAP, NOW, &boot(), enforcement);
                assert_eq!(
                    verdict,
                    Verdict {
                        decision: mode_default(mode, enforcement),
                        rule: None,
                        reason: VerdictReason::ContentUnknown,
                        enforcement,
                        not_asked: None,
                    },
                    "{mode:?} {decision:?} {enforcement:?}"
                );
            }
        }
    }
}

#[test]
fn unknown_content_does_not_hide_an_unpinned_rule() {
    let mut store = PolicyStore::new(Mode::Ask);
    let broad = add(&mut store, simple(Decision::Allow));
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')));
    add(&mut store, new_rule(pinned, CAP, Decision::Deny, Term::Forever));
    let unreadable = AppIdentity { sha256: None, ..app(APP) };
    let verdict = eval(&store, &unreadable);
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Allow, Some(broad), VerdictReason::Rule));
}

#[test]
fn signer_pin_needs_a_trusted_signature_with_the_same_subject() {
    let mut store = PolicyStore::new(Mode::Ask);
    let by_signer = SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..subject(APP) };
    let id = add(&mut store, new_rule(by_signer, CAP, Decision::Allow, Term::Forever));

    assert_eq!(eval(&store, &app(APP)).rule, Some(id));
    // The content may change under a signer rule.
    let updated = AppIdentity { sha256: Some(hash('b')), ..app(APP) };
    assert_eq!(eval(&store, &updated).rule, Some(id));

    let signer = |subject: &str, trusted: bool| Some(Signer { subject: subject.to_string(), trusted });
    let unsigned = with_signer(app(APP), None);
    let untrusted = with_signer(app(APP), signer("Contoso Ltd", false));
    let other = with_signer(app(APP), signer("Fabrikam", true));
    let case = with_signer(app(APP), signer("contoso ltd", true));
    // Inconsistent checked identities fail closed: the state and the signer
    // must both say "trusted".
    let state_says_untrusted = AppIdentity { signature: SignatureState::Untrusted, ..app(APP) };
    let state_says_unsigned = AppIdentity { signature: SignatureState::Unsigned, ..app(APP) };
    let state_says_trusted_without_signer = AppIdentity { signer: None, ..app(APP) };
    let state_says_trusted_signer_says_not = AppIdentity { signature: SignatureState::Trusted, ..untrusted.clone() };
    for identity in [
        unsigned,
        untrusted,
        other,
        case,
        state_says_untrusted,
        state_says_unsigned,
        state_says_trusted_without_signer,
        state_says_trusted_signer_says_not,
    ] {
        let verdict = eval(&store, &identity);
        assert_eq!(
            (verdict.decision, verdict.rule, verdict.reason),
            (Decision::Ask, None, VerdictReason::SignerChanged),
            "{:?} {:?}",
            identity.signature,
            identity.signer
        );
    }

    // Not checked (or the check failed): the state is `Unknown`. The rule is
    // not applied, and the reason says "unknown", not "changed", whatever
    // the signer field carries.
    let unchecked =
        AppIdentity { sha256: Some(hash('a')), ..AppIdentity::from_path_only(APP, PathClass::ProgramFiles) };
    let state_says_unknown = AppIdentity { signature: SignatureState::Unknown, ..app(APP) };
    let unknown_with_untrusted =
        AppIdentity { signature: SignatureState::Unknown, ..with_signer(app(APP), signer("Contoso Ltd", false)) };
    for identity in [unchecked, state_says_unknown, unknown_with_untrusted] {
        let verdict = eval(&store, &identity);
        assert_eq!(
            (verdict.decision, verdict.rule, verdict.reason),
            (Decision::Ask, None, VerdictReason::SignerUnknown),
            "{:?} {:?}",
            identity.signature,
            identity.signer
        );
    }
}

#[test]
fn unknown_signature_never_applies_a_signer_pinned_rule_in_any_mode() {
    let by_signer = SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..subject(APP) };
    let unchecked = AppIdentity { signature: SignatureState::Unknown, ..app(APP) };
    for mode in [Mode::Learning, Mode::Ask, Mode::Strict] {
        for decision in [Decision::Allow, Decision::Ask, Decision::Deny] {
            let mut store = PolicyStore::new(Mode::Ask);
            add(&mut store, new_rule(by_signer.clone(), CAP, decision, Term::Forever));
            store.set_mode(mode, &admin()).expect("mode set");
            for enforcement in [Enforcement::Warn, Enforcement::RestrictAfter, Enforcement::PreventBefore] {
                let verdict = store.evaluate(&unchecked, CAP, NOW, &boot(), enforcement);
                assert_eq!(
                    verdict,
                    Verdict {
                        decision: mode_default(mode, enforcement),
                        rule: None,
                        reason: VerdictReason::SignerUnknown,
                        enforcement,
                        not_asked: None,
                    },
                    "{mode:?} {decision:?} {enforcement:?}"
                );
            }
        }
    }
}

#[test]
fn unknown_signature_does_not_hide_an_unpinned_rule() {
    let mut store = PolicyStore::new(Mode::Ask);
    let broad = add(&mut store, simple(Decision::Allow));
    let by_signer = SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..subject(APP) };
    add(&mut store, new_rule(by_signer, CAP, Decision::Deny, Term::Forever));
    let unchecked = AppIdentity { signature: SignatureState::Unknown, ..app(APP) };
    let verdict = eval(&store, &unchecked);
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Allow, Some(broad), VerdictReason::Rule));
}

#[test]
fn service_rule_applies_to_that_service_only_and_gives_no_reason_elsewhere() {
    let host = r"C:\Windows\System32\svchost.exe";
    let mut store = PolicyStore::new(Mode::Ask);
    let for_dns = SubjectMatch { service: Some("Dnscache".to_string()), sha256: Some(hash('a')), ..subject(host) };
    let id = add(&mut store, new_rule(for_dns, CAP, Decision::Deny, Term::Until { utc_ms: NOW + 10 }));

    let dns = AppIdentity { service: Some("Dnscache".to_string()), ..app(host) };
    let bits = AppIdentity { service: Some("BITS".to_string()), sha256: Some(hash('b')), ..app(host) };
    let bare = AppIdentity { service: None, sha256: Some(hash('b')), ..app(host) };

    assert_eq!(eval(&store, &dns).rule, Some(id));
    // Another service (even with other content, even after the term ended)
    // never had a rule: the honest reason is the mode default.
    for identity in [&bits, &bare] {
        for now in [NOW, NOW + 10] {
            let verdict = store.evaluate(identity, CAP, now, &boot(), ENF);
            assert_eq!((verdict.rule, verdict.reason), (None, VerdictReason::ModeDefault));
        }
    }
    // For the service itself the reasons are reported.
    let dns_changed = AppIdentity { sha256: Some(hash('b')), ..dns.clone() };
    assert_eq!(eval(&store, &dns_changed).reason, VerdictReason::ContentChanged);
    assert_eq!(store.evaluate(&dns, CAP, NOW + 10, &boot(), ENF).reason, VerdictReason::RuleExpired);
}

#[test]
fn rule_without_service_covers_every_service_of_the_host() {
    let host = r"C:\Windows\System32\svchost.exe";
    let mut store = PolicyStore::new(Mode::Ask);
    let id = add(&mut store, new_rule(subject(host), CAP, Decision::Deny, Term::Forever));
    let dns = AppIdentity { service: Some("Dnscache".to_string()), ..app(host) };
    assert_eq!(eval(&store, &dns).rule, Some(id));
    assert_eq!(eval(&store, &app(host)).rule, Some(id));
}

#[test]
fn reason_priority_is_content_then_signer_then_expired() {
    let key = AppKey::from_path(APP);
    let content_rule = new_rule(SubjectMatch::pinned(key, Some(hash('c'))), CAP, Decision::Allow, Term::Forever);
    let signer_rule = new_rule(
        SubjectMatch { signer: Some("Fabrikam".to_string()), ..subject(APP) },
        CAP,
        Decision::Allow,
        Term::Forever,
    );
    let expiring = new_rule(
        SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..subject(APP) },
        CAP,
        Decision::Allow,
        Term::Until { utc_ms: NOW + 1 },
    );
    let later = NOW + 1;
    let reason_with = |rules: &[&NewRule]| {
        let mut store = PolicyStore::new(Mode::Ask);
        for rule in rules {
            add(&mut store, (*rule).clone());
        }
        let verdict = store.evaluate(&app(APP), CAP, later, &boot(), ENF);
        assert_eq!((verdict.decision, verdict.rule), (Decision::Ask, None));
        verdict.reason
    };
    assert_eq!(reason_with(&[]), VerdictReason::ModeDefault);
    assert_eq!(reason_with(&[&expiring]), VerdictReason::RuleExpired);
    assert_eq!(reason_with(&[&signer_rule]), VerdictReason::SignerChanged);
    assert_eq!(reason_with(&[&content_rule]), VerdictReason::ContentChanged);
    assert_eq!(reason_with(&[&expiring, &signer_rule]), VerdictReason::SignerChanged);
    assert_eq!(reason_with(&[&expiring, &content_rule]), VerdictReason::ContentChanged);
    assert_eq!(reason_with(&[&signer_rule, &content_rule]), VerdictReason::ContentChanged);
    assert_eq!(reason_with(&[&expiring, &signer_rule, &content_rule]), VerdictReason::ContentChanged);

    // The same rules against a file whose content could not be read.
    let unknown_with = |rules: &[&NewRule]| {
        let mut store = PolicyStore::new(Mode::Ask);
        for rule in rules {
            add(&mut store, (*rule).clone());
        }
        let unreadable = AppIdentity { sha256: None, ..app(APP) };
        let verdict = store.evaluate(&unreadable, CAP, later, &boot(), ENF);
        assert_eq!((verdict.decision, verdict.rule), (Decision::Ask, None));
        verdict.reason
    };
    assert_eq!(unknown_with(&[&content_rule]), VerdictReason::ContentUnknown);
    assert_eq!(unknown_with(&[&expiring, &signer_rule, &content_rule]), VerdictReason::ContentUnknown);
    assert_eq!(unknown_with(&[&expiring, &signer_rule]), VerdictReason::SignerChanged);

    // The same rules against a file whose signature could not be checked.
    let unsigned_unknown_with = |rules: &[&NewRule], sha256: Option<String>| {
        let mut store = PolicyStore::new(Mode::Ask);
        for rule in rules {
            add(&mut store, (*rule).clone());
        }
        let unchecked = AppIdentity { signature: SignatureState::Unknown, sha256, ..app(APP) };
        let verdict = store.evaluate(&unchecked, CAP, later, &boot(), ENF);
        assert_eq!((verdict.decision, verdict.rule), (Decision::Ask, None));
        verdict.reason
    };
    let known = || Some(hash('a'));
    assert_eq!(unsigned_unknown_with(&[&signer_rule], known()), VerdictReason::SignerUnknown);
    assert_eq!(unsigned_unknown_with(&[&expiring, &signer_rule], known()), VerdictReason::SignerUnknown);
    // An ended rule is set aside before the signer is looked at.
    assert_eq!(unsigned_unknown_with(&[&expiring], known()), VerdictReason::RuleExpired);
    // Content is named before the signer, unknown or changed.
    assert_eq!(unsigned_unknown_with(&[&signer_rule, &content_rule], known()), VerdictReason::ContentChanged);
    assert_eq!(unsigned_unknown_with(&[&signer_rule, &content_rule], None), VerdictReason::ContentUnknown);
    assert_eq!(
        unsigned_unknown_with(&[&expiring, &signer_rule, &content_rule], known()),
        VerdictReason::ContentChanged
    );
}

#[test]
fn every_reason_in_the_documented_order() {
    // One fixture per position of the order ContentUnknown > ContentChanged
    // > SignerUnknown > SignerChanged > RuleExpired > ModeDefault: each
    // store holds one rule that produces exactly the reason at that position
    // and every rule that produces a later one, so the reason shown is the
    // earliest.
    let key = AppKey::from_path(APP);
    let content_rule = new_rule(SubjectMatch::pinned(key, Some(hash('c'))), CAP, Decision::Allow, Term::Forever);
    let signer_rule = new_rule(
        SubjectMatch { signer: Some("Fabrikam".to_string()), ..subject(APP) },
        CAP,
        Decision::Allow,
        Term::Forever,
    );
    let expiring = new_rule(subject(APP), CAP, Decision::Deny, Term::Until { utc_ms: NOW + 1 });
    let later = NOW + 1;
    let all = [&content_rule, &signer_rule, &expiring];
    let reason_for = |rules: &[&NewRule], identity: &AppIdentity| {
        let mut store = PolicyStore::new(Mode::Ask);
        for rule in rules {
            add(&mut store, (*rule).clone());
        }
        store.evaluate(identity, CAP, later, &boot(), ENF).reason
    };
    let unreadable_unchecked = AppIdentity { sha256: None, signature: SignatureState::Unknown, ..app(APP) };
    let unchecked = AppIdentity { signature: SignatureState::Unknown, ..app(APP) };
    assert_eq!(reason_for(&all, &unreadable_unchecked), VerdictReason::ContentUnknown);
    assert_eq!(reason_for(&all, &unchecked), VerdictReason::ContentChanged);
    assert_eq!(reason_for(&all[1..], &unchecked), VerdictReason::SignerUnknown);
    assert_eq!(reason_for(&all[1..], &app(APP)), VerdictReason::SignerChanged);
    assert_eq!(reason_for(&all[2..], &unchecked), VerdictReason::RuleExpired);
    assert_eq!(reason_for(&[], &unchecked), VerdictReason::ModeDefault);
}

#[test]
fn one_rule_failing_both_checks_reports_content_first() {
    let mut store = PolicyStore::new(Mode::Ask);
    let both = SubjectMatch { sha256: Some(hash('c')), signer: Some("Fabrikam".to_string()), ..subject(APP) };
    add(&mut store, new_rule(both, CAP, Decision::Allow, Term::Forever));
    assert_eq!(eval(&store, &app(APP)).reason, VerdictReason::ContentChanged);
}

#[test]
fn a_failed_pin_does_not_hide_a_broader_matching_rule() {
    let mut store = PolicyStore::new(Mode::Ask);
    let broad = add(&mut store, simple(Decision::Deny));
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('c')));
    add(&mut store, new_rule(pinned, CAP, Decision::Allow, Term::Forever));
    let verdict = eval(&store, &app(APP));
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Deny, Some(broad), VerdictReason::Rule));
}

#[test]
fn the_most_specific_match_wins_over_strictness_and_age() {
    let key = AppKey::from_path(APP);
    let mut store = PolicyStore::new(Mode::Ask);
    // Specificity 2 (Ask) is added first, then 1 (Allow), then 0 (Deny).
    let two = add(
        &mut store,
        new_rule(
            SubjectMatch {
                signer: Some("Contoso Ltd".to_string()),
                ..SubjectMatch::pinned(key.clone(), Some(hash('a')))
            },
            CAP,
            Decision::Ask,
            Term::Forever,
        ),
    );
    let one =
        add(&mut store, new_rule(SubjectMatch::pinned(key, Some(hash('a'))), CAP, Decision::Allow, Term::Forever));
    let zero = add(&mut store, simple(Decision::Deny));

    assert_eq!(eval(&store, &app(APP)).rule, Some(two));
    assert_eq!(eval(&store, &app(APP)).decision, Decision::Ask);

    store.revoke(two, &user()).unwrap();
    assert_eq!(eval(&store, &app(APP)).rule, Some(one));
    store.revoke(one, &user()).unwrap();
    assert_eq!(eval(&store, &app(APP)).rule, Some(zero));
    assert_consistent(&store);
}

#[test]
fn service_counts_towards_specificity() {
    let host = r"C:\Windows\System32\svchost.exe";
    let mut store = PolicyStore::new(Mode::Ask);
    let for_service = SubjectMatch { service: Some("Dnscache".to_string()), ..subject(host) };
    let narrow = add(&mut store, new_rule(for_service, CAP, Decision::Allow, Term::Forever));
    add(&mut store, new_rule(subject(host), CAP, Decision::Deny, Term::Forever));
    let dns = AppIdentity { service: Some("Dnscache".to_string()), ..app(host) };
    assert_eq!(eval(&store, &dns).rule, Some(narrow));
}

#[test]
fn equal_specificity_ties_go_deny_then_allow_then_ask_then_newest() {
    let by_hash = |decision| {
        new_rule(SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a'))), CAP, decision, Term::Forever)
    };
    let by_signer = |decision| {
        new_rule(SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..subject(APP) }, CAP, decision, Term::Forever)
    };
    // Both subjects have specificity 1 and both match `app(APP)`.
    let winner = |first: NewRule, second: NewRule| {
        let mut store = PolicyStore::new(Mode::Ask);
        let first_id = add(&mut store, first);
        let second_id = add(&mut store, second);
        let verdict = eval(&store, &app(APP));
        assert_eq!(verdict.reason, VerdictReason::Rule);
        (verdict.decision, verdict.rule == Some(first_id), verdict.rule == Some(second_id))
    };
    // The stricter rank wins regardless of insertion order.
    assert_eq!(winner(by_hash(Decision::Deny), by_signer(Decision::Allow)), (Decision::Deny, true, false));
    assert_eq!(winner(by_hash(Decision::Allow), by_signer(Decision::Deny)), (Decision::Deny, false, true));
    assert_eq!(winner(by_hash(Decision::Allow), by_signer(Decision::Ask)), (Decision::Allow, true, false));
    assert_eq!(winner(by_hash(Decision::Ask), by_signer(Decision::Allow)), (Decision::Allow, false, true));
    assert_eq!(winner(by_hash(Decision::Deny), by_signer(Decision::Ask)), (Decision::Deny, true, false));
    // Same decision: the newest rule (highest id) wins.
    for decision in [Decision::Allow, Decision::Ask, Decision::Deny] {
        assert_eq!(winner(by_hash(decision), by_signer(decision)), (decision, false, true));
    }
}

#[test]
fn evaluation_does_not_change_the_store() {
    let mut store = PolicyStore::new(Mode::Strict);
    add(&mut store, new_rule(subject(APP), CAP, Decision::Deny, Term::Until { utc_ms: NOW + 1 }));
    let before = store.snapshot();
    for now in [NOW, NOW + 1, NOW + 2] {
        let _ = store.evaluate(&app(APP), CAP, now, &other_boot(), Enforcement::PreventBefore);
    }
    assert_eq!(store.snapshot(), before);
}

// ------------------------------------------------------------ add_rule

#[test]
fn until_term_must_lie_in_the_future() {
    let mut store = PolicyStore::new(Mode::Ask);
    for utc_ms in [NOW, NOW - 1, 0, i64::MIN] {
        let new = new_rule(subject(APP), CAP, Decision::Allow, Term::Until { utc_ms });
        assert_eq!(
            store.add_rule(new, &user(), NOW, &boot(), PathClass::ProgramFiles),
            Err(PolicyError::TermNotInFuture { until_utc_ms: utc_ms, now_utc_ms: NOW })
        );
    }
    assert_eq!(store.version(), 1);
    assert!(store.is_empty());
    add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::Until { utc_ms: NOW + 1 }));
}

#[test]
fn until_reboot_term_must_name_the_current_boot() {
    let mut store = PolicyStore::new(Mode::Ask);
    let stale = new_rule(subject(APP), CAP, Decision::Allow, Term::UntilReboot { boot: other_boot() });
    assert_eq!(
        store.add_rule(stale, &user(), NOW, &boot(), PathClass::ProgramFiles),
        Err(PolicyError::TermForAnotherBoot)
    );
    assert!(store.is_empty());
    add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::UntilReboot { boot: boot() }));
}

#[test]
fn ask_rules_are_accepted_and_pin_the_question() {
    let mut store = PolicyStore::new(Mode::Learning);
    let id = add(&mut store, simple(Decision::Ask));
    // Learning mode would allow by default; the pin keeps asking.
    let verdict = eval(&store, &app(APP));
    assert_eq!((verdict.decision, verdict.rule), (Decision::Ask, Some(id)));
}

#[test]
fn strict_mode_refuses_permanent_trust_on_writable_paths() {
    let writable =
        [PathClass::UserProfile, PathClass::Temp, PathClass::ProgramData, PathClass::Other, PathClass::Unknown];
    let protected = [PathClass::System, PathClass::ProgramFiles];
    let pinned =
        new_rule(SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a'))), CAP, Decision::Allow, Term::Forever);

    for class in writable {
        assert!(class.user_writable());
        let mut strict = PolicyStore::new(Mode::Strict);
        // Refused with and without a content pin, also for an elevated actor.
        for new in [simple(Decision::Allow), pinned.clone()] {
            assert_eq!(
                strict.add_rule(new.clone(), &admin(), NOW, &boot(), class),
                Err(PolicyError::PermanentTrustOnWritablePath)
            );
            assert_eq!(
                strict.check_add_rule(&new, &admin(), NOW, &boot(), class),
                Err(PolicyError::PermanentTrustOnWritablePath)
            );
        }
        assert!(strict.is_empty());
        assert_eq!(strict.version(), 1);

        // Temporary trust, and permanent restrictions, are fine.
        let temporary = [
            new_rule(subject(APP), CAP, Decision::Allow, Term::UntilReboot { boot: boot() }),
            new_rule(subject(APP), Capability::Net, Decision::Allow, Term::Until { utc_ms: NOW + 1 }),
            new_rule(subject(APP), Capability::Screen, Decision::Deny, Term::Forever),
            new_rule(subject(APP), Capability::KbdHook, Decision::Ask, Term::Forever),
        ];
        for new in temporary {
            strict.add_rule(new, &user(), NOW, &boot(), class).unwrap();
        }

        // The other modes do not have this rule.
        for mode in [Mode::Learning, Mode::Ask] {
            let mut store = PolicyStore::new(mode);
            store.add_rule(simple(Decision::Allow), &user(), NOW, &boot(), class).unwrap();
        }
    }
    for class in protected {
        assert!(!class.user_writable());
        let mut strict = PolicyStore::new(Mode::Strict);
        strict.add_rule(simple(Decision::Allow), &admin(), NOW, &boot(), class).unwrap();
    }
}

#[test]
fn text_fields_are_validated() {
    let mut store = PolicyStore::new(Mode::Ask);
    let invalid = |field, problem| PolicyError::InvalidField { field, problem };
    let mut refuse = |new: NewRule, actor: &Actor, expected: PolicyError| {
        assert_eq!(store.check_add_rule(&new, actor, NOW, &boot(), PathClass::ProgramFiles), Err(expected.clone()));
        assert_eq!(store.add_rule(new, actor, NOW, &boot(), PathClass::ProgramFiles), Err(expected));
        assert!(store.is_empty());
        assert_eq!(store.version(), 1);
    };
    let with_subject = |s: SubjectMatch| new_rule(s, CAP, Decision::Deny, Term::Forever);

    // subject.app
    refuse(
        with_subject(SubjectMatch { app: AppKey(String::new()), ..subject(APP) }),
        &user(),
        invalid(RuleField::App, FieldProblem::Empty),
    );
    refuse(
        with_subject(SubjectMatch { app: AppKey("x".repeat(MAX_APP_KEY_BYTES + 1)), ..subject(APP) }),
        &user(),
        invalid(RuleField::App, FieldProblem::TooLong { max_bytes: MAX_APP_KEY_BYTES }),
    );
    refuse(
        with_subject(SubjectMatch { app: AppKey("c:\\a\nb.exe".to_string()), ..subject(APP) }),
        &user(),
        invalid(RuleField::App, FieldProblem::ControlCharacter),
    );

    // subject.sha256
    let bad_hashes = [
        String::new(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        format!("{} ", "a".repeat(63)),
        "\u{430}".repeat(32), // 64 bytes, not hex
    ];
    for bad in bad_hashes {
        refuse(
            with_subject(SubjectMatch { sha256: Some(bad), ..subject(APP) }),
            &user(),
            invalid(RuleField::Sha256, FieldProblem::NotSha256Hex),
        );
    }

    // subject.signer / subject.service
    refuse(
        with_subject(SubjectMatch { signer: Some(String::new()), ..subject(APP) }),
        &user(),
        invalid(RuleField::Signer, FieldProblem::Empty),
    );
    refuse(
        with_subject(SubjectMatch { signer: Some("s".repeat(MAX_SIGNER_BYTES + 1)), ..subject(APP) }),
        &user(),
        invalid(RuleField::Signer, FieldProblem::TooLong { max_bytes: MAX_SIGNER_BYTES }),
    );
    refuse(
        with_subject(SubjectMatch { service: Some(String::new()), ..subject(APP) }),
        &user(),
        invalid(RuleField::Service, FieldProblem::Empty),
    );
    refuse(
        with_subject(SubjectMatch { service: Some("s".repeat(MAX_SERVICE_BYTES + 1)), ..subject(APP) }),
        &user(),
        invalid(RuleField::Service, FieldProblem::TooLong { max_bytes: MAX_SERVICE_BYTES }),
    );
    refuse(
        with_subject(SubjectMatch { service: Some("a\u{7f}".to_string()), ..subject(APP) }),
        &user(),
        invalid(RuleField::Service, FieldProblem::ControlCharacter),
    );

    // note
    refuse(
        NewRule { note: Some("n".repeat(MAX_NOTE_BYTES + 1)), ..simple(Decision::Deny) },
        &user(),
        invalid(RuleField::Note, FieldProblem::TooLong { max_bytes: MAX_NOTE_BYTES }),
    );
    refuse(
        NewRule { note: Some("line one\r\nline two".to_string()), ..simple(Decision::Deny) },
        &user(),
        invalid(RuleField::Note, FieldProblem::ControlCharacter),
    );

    // term boot id (checked before the "current boot" comparison)
    refuse(
        new_rule(subject(APP), CAP, Decision::Deny, Term::UntilReboot { boot: BootId(String::new()) }),
        &user(),
        invalid(RuleField::TermBoot, FieldProblem::Empty),
    );
    refuse(
        new_rule(
            subject(APP),
            CAP,
            Decision::Deny,
            Term::UntilReboot { boot: BootId("b".repeat(MAX_BOOT_ID_BYTES + 1)) },
        ),
        &user(),
        invalid(RuleField::TermBoot, FieldProblem::TooLong { max_bytes: MAX_BOOT_ID_BYTES }),
    );

    // actor
    refuse(
        simple(Decision::Deny),
        &Actor { sid: String::new(), ..user() },
        invalid(RuleField::ActorSid, FieldProblem::Empty),
    );
    refuse(
        simple(Decision::Deny),
        &Actor { sid: "S".repeat(MAX_SID_BYTES + 1), ..user() },
        invalid(RuleField::ActorSid, FieldProblem::TooLong { max_bytes: MAX_SID_BYTES }),
    );
}

#[test]
fn text_fields_at_their_caps_are_accepted() {
    let mut store = PolicyStore::new(Mode::Ask);
    let long_boot = BootId("b".repeat(MAX_BOOT_ID_BYTES));
    let new = NewRule {
        subject: SubjectMatch {
            app: AppKey("x".repeat(MAX_APP_KEY_BYTES)),
            sha256: Some(hash('0')),
            signer: Some("s".repeat(MAX_SIGNER_BYTES)),
            service: Some("v".repeat(MAX_SERVICE_BYTES)),
        },
        capability: CAP,
        decision: Decision::Deny,
        term: Term::UntilReboot { boot: long_boot.clone() },
        origin_seq: None,
        note: Some("n".repeat(MAX_NOTE_BYTES)),
    };
    let actor = Actor { sid: "S".repeat(MAX_SID_BYTES), ..user() };
    store.add_rule(new, &actor, NOW, &long_boot, PathClass::ProgramFiles).unwrap();
    // An empty note is allowed, non-ASCII text is allowed.
    let note = NewRule { note: Some(String::new()), ..simple(Decision::Deny) };
    store.add_rule(note, &user(), NOW, &boot(), PathClass::ProgramFiles).unwrap();
    let cyrillic = new_rule(subject("C:\\Программы\\утилита.exe"), CAP, Decision::Deny, Term::Forever);
    store.add_rule(cyrillic, &user(), NOW, &boot(), PathClass::ProgramFiles).unwrap();
    assert_consistent(&store);
}

#[test]
fn identical_subject_and_capability_is_replaced() {
    let mut store = PolicyStore::new(Mode::Ask);
    let old = add(&mut store, simple(Decision::Deny));
    let other_capability = add(&mut store, new_rule(subject(APP), Capability::Net, Decision::Deny, Term::Forever));
    let version = store.version();

    let changes = store.add_rule(simple(Decision::Allow), &admin(), NOW + 5, &boot(), PathClass::ProgramFiles).unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0], PolicyChange::RuleRevoked { id: old, by: admin() });
    let PolicyChange::RuleAdded { rule } = &changes[1] else { panic!("RuleAdded expected last: {changes:?}") };
    assert_eq!((rule.id, rule.decision, rule.created_utc_ms), (RuleId(3), Decision::Allow, NOW + 5));

    assert_eq!(store.version(), version + 1);
    assert_eq!(store.len(), 2);
    assert_eq!(store.rule(old), None);
    assert!(store.rule(other_capability).is_some());
    assert_eq!(eval(&store, &app(APP)).rule, Some(RuleId(3)));
    assert_consistent(&store);
}

#[test]
fn a_different_subject_is_not_a_replacement() {
    let mut store = PolicyStore::new(Mode::Ask);
    add(&mut store, simple(Decision::Deny));
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')));
    let changes = store
        .add_rule(new_rule(pinned, CAP, Decision::Allow, Term::Forever), &user(), NOW, &boot(), PathClass::ProgramFiles)
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(store.len(), 2);
    assert_consistent(&store);
}

#[test]
fn replacing_an_ended_rule_reports_it_as_expired() {
    let mut store = PolicyStore::new(Mode::Ask);
    let timed = add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::Until { utc_ms: NOW + 10 }));
    let changes = store.add_rule(simple(Decision::Deny), &user(), NOW + 10, &boot(), PathClass::ProgramFiles).unwrap();
    assert_eq!(changes[0], PolicyChange::RuleExpired { id: timed });
    assert!(matches!(changes[1], PolicyChange::RuleAdded { .. }));

    // The same for a rule of a previous boot.
    let mut store = PolicyStore::new(Mode::Ask);
    let booted = add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::UntilReboot { boot: boot() }));
    let changes = store.add_rule(simple(Decision::Deny), &user(), NOW, &other_boot(), PathClass::ProgramFiles).unwrap();
    assert_eq!(changes[0], PolicyChange::RuleExpired { id: booted });
    assert_eq!(store.len(), 1);
    assert_consistent(&store);
}

#[test]
fn rule_cap_refuses_new_rules_but_allows_replacement() {
    let mut store = PolicyStore::new(Mode::Ask);
    for index in 0..MAX_RULES {
        add(&mut store, new_rule(subject(&format!(r"C:\apps\{index}.exe")), CAP, Decision::Deny, Term::Forever));
    }
    assert_eq!(store.len(), MAX_RULES);
    let version = store.version();

    let one_more = new_rule(subject(r"C:\apps\one-more.exe"), CAP, Decision::Deny, Term::Forever);
    let full = PolicyError::TooManyRules { limit: MAX_RULES };
    assert_eq!(store.check_add_rule(&one_more, &user(), NOW, &boot(), PathClass::ProgramFiles), Err(full.clone()));
    assert_eq!(store.add_rule(one_more.clone(), &user(), NOW, &boot(), PathClass::ProgramFiles), Err(full));
    // A second capability of a known application is a new rule too.
    let known_app = new_rule(subject(r"C:\apps\0.exe"), Capability::Net, Decision::Deny, Term::Forever);
    assert!(matches!(
        store.add_rule(known_app, &user(), NOW, &boot(), PathClass::ProgramFiles),
        Err(PolicyError::TooManyRules { .. })
    ));
    assert_eq!((store.len(), store.version()), (MAX_RULES, version));

    // Replacing keeps the count and is accepted.
    let replacement = new_rule(subject(r"C:\apps\7.exe"), CAP, Decision::Allow, Term::Forever);
    assert_eq!(store.add_rule(replacement, &user(), NOW, &boot(), PathClass::ProgramFiles).unwrap().len(), 2);
    assert_eq!(store.len(), MAX_RULES);

    // Room made by a revocation is usable.
    store.revoke(RuleId(1), &user()).unwrap();
    store.add_rule(one_more, &user(), NOW, &boot(), PathClass::ProgramFiles).unwrap();
    assert_eq!(store.len(), MAX_RULES);
    assert_consistent(&store);

    // A full store survives the JSON round trip.
    let json = store.snapshot().to_json().unwrap();
    let restored = PolicyStore::restore(PolicySnapshot::from_json(&json).unwrap()).unwrap();
    assert_eq!(restored.snapshot(), store.snapshot());
}

// ------------------------------------------- revoke / set_mode / expire

#[test]
fn revoke_removes_the_rule_and_reports_who_did_it() {
    let mut store = PolicyStore::new(Mode::Ask);
    let id = add(&mut store, simple(Decision::Deny));
    let version = store.version();
    assert_eq!(store.revoke(id, &admin()), Ok(vec![PolicyChange::RuleRevoked { id, by: admin() }]));
    assert_eq!(store.version(), version + 1);
    assert!(store.is_empty());
    assert_eq!(eval(&store, &app(APP)).reason, VerdictReason::ModeDefault);
    assert_consistent(&store);
}

#[test]
fn revoking_an_unknown_rule_is_an_error_and_changes_nothing() {
    let mut store = PolicyStore::new(Mode::Ask);
    let id = add(&mut store, simple(Decision::Deny));
    let version = store.version();
    for unknown in [RuleId(0), RuleId(2), RuleId(u64::MAX)] {
        assert_eq!(store.revoke(unknown, &user()), Err(PolicyError::UnknownRule { id: unknown }));
    }
    store.revoke(id, &user()).unwrap();
    assert_eq!(store.revoke(id, &user()), Err(PolicyError::UnknownRule { id }));
    assert_eq!(store.version(), version + 1);
}

#[test]
fn set_mode_reports_the_change_and_ignores_a_repeat() {
    let mut store = PolicyStore::new(Mode::Learning);
    assert_eq!(
        store.set_mode(Mode::Strict, &admin()),
        Ok(vec![PolicyChange::ModeChanged { from: Mode::Learning, to: Mode::Strict, by: admin() }])
    );
    assert_eq!((store.mode(), store.version()), (Mode::Strict, 2));
    assert_eq!(store.set_mode(Mode::Strict, &admin()), Ok(Vec::new()));
    assert_eq!((store.mode(), store.version()), (Mode::Strict, 2));
}

#[test]
fn switching_to_strict_keeps_existing_rules() {
    // Documented limit: strict mode is not retroactive.
    let mut store = PolicyStore::new(Mode::Ask);
    let id = store
        .add_rule(simple(Decision::Allow), &user(), NOW, &boot(), PathClass::Temp)
        .map(|changes| added_rule_id(&changes))
        .unwrap();
    store.set_mode(Mode::Strict, &admin()).unwrap();
    assert_eq!(eval(&store, &app(APP)).rule, id);
}

#[test]
fn expire_removes_ended_rules_in_id_order() {
    let mut store = PolicyStore::new(Mode::Ask);
    let path = |index: u32| format!(r"C:\apps\{index}.exe");
    let timed_late =
        add(&mut store, new_rule(subject(&path(1)), CAP, Decision::Allow, Term::Until { utc_ms: NOW + 20 }));
    let booted = add(&mut store, new_rule(subject(&path(2)), CAP, Decision::Allow, Term::UntilReboot { boot: boot() }));
    let forever = add(&mut store, new_rule(subject(&path(3)), CAP, Decision::Deny, Term::Forever));
    let timed_soon =
        add(&mut store, new_rule(subject(&path(4)), CAP, Decision::Allow, Term::Until { utc_ms: NOW + 10 }));
    let same_app = add(&mut store, new_rule(subject(&path(4)), Capability::Net, Decision::Deny, Term::Forever));
    let version = store.version();

    assert_eq!(store.expire(NOW + 9, &boot()), Ok(Vec::new()));
    assert_eq!(store.version(), version);

    assert_eq!(store.expire(NOW + 10, &boot()), Ok(vec![PolicyChange::RuleExpired { id: timed_soon }]));
    assert_eq!(store.version(), version + 1);
    assert!(store.rule(same_app).is_some());
    assert_consistent(&store);

    // A reboot and a later time: both remaining temporary rules end in one step.
    assert_eq!(
        store.expire(NOW + 20, &other_boot()),
        Ok(vec![PolicyChange::RuleExpired { id: timed_late }, PolicyChange::RuleExpired { id: booted }])
    );
    assert_eq!(store.version(), version + 2);
    assert_eq!(store.rules().iter().map(|rule| rule.id).collect::<Vec<_>>(), vec![forever, same_app]);
    assert_consistent(&store);

    // After the sweep the verdict no longer mentions the expired rule.
    let verdict = store.evaluate(&app(&path(1)), CAP, NOW + 20, &other_boot(), ENF);
    assert_eq!(verdict.reason, VerdictReason::ModeDefault);
}

// -------------------------------------------------------------- authz glue

#[test]
fn add_action_reports_the_strictest_rule_it_would_override() {
    let key = AppKey::from_path(APP);
    let pinned = SubjectMatch::pinned(key.clone(), Some(hash('a')));
    let other_pin = SubjectMatch::pinned(key, Some(hash('b')));
    let by_signer = SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..subject(APP) };
    let overrides = |store: &PolicyStore, subject: &SubjectMatch| match store.action_for_add(
        subject,
        CAP,
        Decision::Ask,
        NOW,
        &boot(),
    ) {
        PolicyAction::AddRule { decision: Decision::Ask, overrides } => overrides,
        other => panic!("unexpected action {other:?}"),
    };

    let mut store = PolicyStore::new(Mode::Strict);
    assert_eq!(overrides(&store, &pinned), None);

    // A broader rule is shadowed by a more specific addition.
    let broad = add(&mut store, simple(Decision::Deny));
    assert_eq!(overrides(&store, &pinned), Some(Decision::Deny));
    assert_eq!(overrides(&store, &subject(APP)), Some(Decision::Deny)); // identical: replaced
    // Another capability is not affected.
    assert_eq!(
        store.action_for_add(&pinned, Capability::Net, Decision::Ask, NOW, &boot()),
        PolicyAction::AddRule { decision: Decision::Ask, overrides: None }
    );

    // A narrower rule, or one narrowed by another field, keeps applying: not counted.
    store.revoke(broad, &user()).unwrap();
    add(&mut store, new_rule(pinned.clone(), CAP, Decision::Deny, Term::Forever));
    assert_eq!(overrides(&store, &subject(APP)), None);
    assert_eq!(overrides(&store, &other_pin), None);
    assert_eq!(overrides(&store, &by_signer), None);
    assert_eq!(overrides(&store, &pinned), Some(Decision::Deny));

    // The strictest of several counts; ended rules do not.
    add(&mut store, new_rule(subject(APP), CAP, Decision::Allow, Term::Until { utc_ms: NOW + 10 }));
    assert_eq!(overrides(&store, &pinned), Some(Decision::Deny));
    let both = SubjectMatch { signer: Some("Contoso Ltd".to_string()), ..pinned.clone() };
    assert_eq!(overrides(&store, &both), Some(Decision::Deny));
    let mut store = PolicyStore::new(Mode::Strict);
    add(&mut store, new_rule(subject(APP), CAP, Decision::Deny, Term::Until { utc_ms: NOW + 10 }));
    assert_eq!(overrides(&store, &pinned), Some(Decision::Deny));
    assert_eq!(
        store.action_for_add(&pinned, CAP, Decision::Ask, NOW + 10, &boot()),
        PolicyAction::AddRule { decision: Decision::Ask, overrides: None }
    );
}

#[test]
fn strict_mode_needs_elevation_to_downgrade_a_deny_rule_to_ask() {
    use crate::authz::authorize;
    let mut store = PolicyStore::new(Mode::Strict);
    add(&mut store, simple(Decision::Deny));
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')));
    let action = store.action_for_add(&pinned, CAP, Decision::Ask, NOW, &boot());
    assert_eq!(authorize(store.mode(), &person(1001), &action), Err(IpcErrorCode::ElevationRequired));
    assert_eq!(authorize(store.mode(), &admin(), &action), Ok(()));
    // Tightening the same subject stays open to the user.
    let deny = store.action_for_add(&pinned, CAP, Decision::Deny, NOW, &boot());
    assert_eq!(authorize(store.mode(), &person(1001), &deny), Ok(()));
}

#[test]
fn revoke_action_reports_the_decision_of_the_rule() {
    let mut store = PolicyStore::new(Mode::Ask);
    let deny = add(&mut store, simple(Decision::Deny));
    let allow = add(&mut store, new_rule(subject(APP), Capability::Net, Decision::Allow, Term::Forever));
    assert_eq!(store.action_for_revoke(deny), Some(PolicyAction::RevokeRule { decision: Decision::Deny }));
    assert_eq!(store.action_for_revoke(allow), Some(PolicyAction::RevokeRule { decision: Decision::Allow }));
    assert_eq!(store.action_for_revoke(RuleId(99)), None);
}

#[test]
fn match_subject_reports_the_first_difference() {
    let identity = AppIdentity { service: Some("Dnscache".to_string()), ..app(APP) };
    let full = SubjectMatch {
        app: AppKey::from_path(APP),
        sha256: Some(hash('a')),
        signer: Some("Contoso Ltd".to_string()),
        service: Some("Dnscache".to_string()),
    };
    assert_eq!(match_subject(&full, &identity), Ok(()));
    assert_eq!(match_subject(&subject(APP), &identity), Ok(()));
    let other_app = SubjectMatch { app: AppKey::from_path(r"C:\x.exe"), ..full.clone() };
    assert_eq!(match_subject(&other_app, &identity), Err(SubjectMismatch::App));
    let other_service = SubjectMatch { service: Some("BITS".to_string()), sha256: Some(hash('b')), ..full.clone() };
    assert_eq!(match_subject(&other_service, &identity), Err(SubjectMismatch::Service));
    let other_content = SubjectMatch { sha256: Some(hash('b')), signer: Some("X".to_string()), ..full.clone() };
    assert_eq!(match_subject(&other_content, &identity), Err(SubjectMismatch::Content));
    let unreadable = AppIdentity { sha256: None, ..identity.clone() };
    assert_eq!(match_subject(&full, &unreadable), Err(SubjectMismatch::Content));
    let other_signer = SubjectMatch { signer: Some("X".to_string()), ..full };
    assert_eq!(match_subject(&other_signer, &identity), Err(SubjectMismatch::Signer));
}

#[test]
fn errors_map_to_ipc_codes_and_have_messages() {
    let cases = [
        (PolicyError::UnknownRule { id: RuleId(7) }, IpcErrorCode::UnknownReference),
        (PolicyError::TooManyRules { limit: MAX_RULES }, IpcErrorCode::StoreFull),
        (PolicyError::CounterExhausted, IpcErrorCode::Internal),
        (PolicyError::PermanentTrustOnWritablePath, IpcErrorCode::PolicyRefused),
        (PolicyError::TermForAnotherBoot, IpcErrorCode::PolicyRefused),
        (PolicyError::TermNotInFuture { until_utc_ms: 1, now_utc_ms: 2 }, IpcErrorCode::PolicyRefused),
        (
            PolicyError::InvalidField { field: RuleField::Sha256, problem: FieldProblem::NotSha256Hex },
            IpcErrorCode::NotOffered,
        ),
    ];
    for (error, code) in cases {
        assert_eq!(error.ipc_code(), code);
        assert!(!error.to_string().is_empty());
    }
    let nested = SnapshotError::InvalidRule { id: RuleId(3), error: PolicyError::TermForAnotherBoot };
    assert!(std::error::Error::source(&nested).is_some());
    assert!(nested.to_string().contains("rule 3"));
}

// ------------------------------------------------------------- snapshot

/// A store with one rule of every shape.
fn varied_store() -> PolicyStore {
    let mut store = PolicyStore::new(Mode::Strict);
    let key = AppKey::from_path(APP);
    add(&mut store, simple(Decision::Deny));
    add(
        &mut store,
        NewRule {
            subject: SubjectMatch {
                app: key.clone(),
                sha256: Some(hash('a')),
                signer: Some("Contoso \"Ltd\"".to_string()),
                service: Some("Dnscache".to_string()),
            },
            capability: Capability::Net,
            decision: Decision::Allow,
            term: Term::UntilReboot { boot: boot() },
            origin_seq: Some(u64::MAX),
            note: Some("заметка".to_string()),
        },
    );
    add(
        &mut store,
        new_rule(SubjectMatch::pinned(key, Some(hash('b'))), CAP, Decision::Ask, Term::Until { utc_ms: NOW + 1 }),
    );
    store.revoke(RuleId(1), &admin()).unwrap();
    store
}

#[test]
fn snapshot_round_trips_through_json() {
    let store = varied_store();
    let snapshot = store.snapshot();
    assert_eq!((snapshot.schema, snapshot.version, snapshot.next_id), (SNAPSHOT_SCHEMA, 5, 4));
    let json = snapshot.to_json().unwrap();
    let parsed = PolicySnapshot::from_json(&json).unwrap();
    assert_eq!(parsed, snapshot);

    let restored = PolicyStore::restore(parsed).unwrap();
    assert_eq!(restored.snapshot(), snapshot);
    assert_eq!((restored.mode(), restored.version(), restored.len()), (Mode::Strict, 5, 2));
    assert_consistent(&restored);

    // The restored store evaluates like the original and continues its counters.
    let dns = AppIdentity { service: Some("Dnscache".to_string()), ..app(APP) };
    let dns = AppIdentity { signer: Some(Signer { subject: "Contoso \"Ltd\"".to_string(), trusted: true }), ..dns };
    for capability in Capability::ALL {
        assert_eq!(
            restored.evaluate(&dns, capability, NOW, &boot(), ENF),
            store.evaluate(&dns, capability, NOW, &boot(), ENF)
        );
    }
    assert_eq!(restored.evaluate(&dns, Capability::Net, NOW, &boot(), ENF).rule, Some(RuleId(2)));
    let mut restored = restored;
    assert_eq!(add(&mut restored, simple(Decision::Deny)), RuleId(4));
    assert_eq!(restored.version(), 6);
}

#[test]
fn snapshot_json_has_the_documented_shape() {
    let json = PolicyStore::new(Mode::Ask).snapshot().to_json().unwrap();
    assert_eq!(json, r#"{"schema":1,"version":1,"mode":"ask","next_id":1,"rules":[]}"#);
}

#[test]
fn empty_snapshot_restores_to_an_empty_store() {
    let json = r#"{"schema":1,"version":1,"mode":"learning","next_id":1,"rules":[]}"#;
    let store = PolicyStore::restore(PolicySnapshot::from_json(json).unwrap()).unwrap();
    assert_eq!((store.mode(), store.version(), store.len()), (Mode::Learning, 1, 0));
}

fn base_snapshot() -> PolicySnapshot {
    varied_store().snapshot()
}

/// Serialises without validating, to build hostile input.
fn raw_json(snapshot: &PolicySnapshot) -> String {
    serde_json::to_string(snapshot).unwrap()
}

fn rejected(snapshot: &PolicySnapshot) -> SnapshotError {
    let from_json = PolicySnapshot::from_json(&raw_json(snapshot)).expect_err("from_json must refuse");
    let restore = PolicyStore::restore(snapshot.clone()).expect_err("restore must refuse");
    let to_json = snapshot.to_json().expect_err("to_json must refuse");
    assert_eq!(from_json, restore);
    assert_eq!(from_json, to_json);
    from_json
}

#[test]
fn snapshot_with_bad_header_values_is_refused() {
    let base = base_snapshot();
    for schema in [0, 2, u32::MAX] {
        let snapshot = PolicySnapshot { schema, ..base.clone() };
        assert_eq!(rejected(&snapshot), SnapshotError::UnsupportedSchema { found: schema });
    }
    for version in [0, MAX_COUNTER + 1, u64::MAX] {
        let snapshot = PolicySnapshot { version, ..base.clone() };
        assert_eq!(rejected(&snapshot), SnapshotError::VersionOutOfRange { version });
    }
    for next_id in [0, MAX_COUNTER + 1, u64::MAX] {
        let snapshot = PolicySnapshot { next_id, version: MAX_COUNTER, ..base.clone() };
        assert_eq!(rejected(&snapshot), SnapshotError::NextIdOutOfRange { next_id });
    }
    // A version that was rolled back below the rule counter.
    let rolled_back = PolicySnapshot { version: 3, ..base.clone() };
    assert_eq!(rejected(&rolled_back), SnapshotError::VersionBehindNextId { version: 3, next_id: 4 });
    // The largest legal counters are accepted.
    let at_cap = PolicySnapshot { version: MAX_COUNTER, next_id: MAX_COUNTER, ..base };
    assert_eq!(PolicySnapshot::from_json(&raw_json(&at_cap)), Ok(at_cap));
}

#[test]
fn snapshot_with_bad_rule_ids_is_refused() {
    let base = base_snapshot();
    assert_eq!(base.rules.iter().map(|rule| rule.id.0).collect::<Vec<_>>(), vec![2, 3]);

    let mut duplicate = base.clone();
    duplicate.rules[1].id = RuleId(2);
    assert_eq!(rejected(&duplicate), SnapshotError::RuleIdsNotAscending { index: 1 });

    let mut unordered = base.clone();
    unordered.rules.swap(0, 1);
    assert_eq!(rejected(&unordered), SnapshotError::RuleIdsNotAscending { index: 1 });

    let mut zero = base.clone();
    zero.rules[0].id = RuleId(0);
    assert_eq!(rejected(&zero), SnapshotError::RuleIdsNotAscending { index: 0 });

    let mut at_next = base.clone();
    at_next.rules[1].id = RuleId(4);
    assert_eq!(rejected(&at_next), SnapshotError::RuleIdNotBelowNextId { id: RuleId(4), next_id: 4 });

    let mut above_next = base;
    above_next.rules[1].id = RuleId(u64::MAX);
    assert_eq!(rejected(&above_next), SnapshotError::RuleIdNotBelowNextId { id: RuleId(u64::MAX), next_id: 4 });
}

#[test]
fn snapshot_with_duplicate_subject_or_invalid_rule_is_refused() {
    let base = base_snapshot();

    let mut duplicate = base.clone();
    duplicate.rules[1].subject = duplicate.rules[0].subject.clone();
    duplicate.rules[1].capability = duplicate.rules[0].capability;
    assert_eq!(rejected(&duplicate), SnapshotError::DuplicateSubject { id: RuleId(3) });
    // The same subject and capability for another owner is not a duplicate;
    // for the same account it is, whatever the case of its SID.
    let mut owned = duplicate.clone();
    owned.rules[1].scope = RuleScope::User;
    owned.rules[1].created_by = person(1002);
    owned.validate().expect("a user rule beside a machine rule");
    let mut twice = owned.clone();
    twice.rules[0].scope = RuleScope::User;
    twice.rules[0].created_by = Actor { sid: person(1002).sid.to_lowercase(), ..person(1002) };
    assert_eq!(rejected(&twice), SnapshotError::DuplicateSubject { id: RuleId(3) });

    let invalid = |field, problem| PolicyError::InvalidField { field, problem };
    let mut upper_hash = base.clone();
    upper_hash.rules[0].subject.sha256 = Some(hash('A'));
    assert_eq!(
        rejected(&upper_hash),
        SnapshotError::InvalidRule { id: RuleId(2), error: invalid(RuleField::Sha256, FieldProblem::NotSha256Hex) }
    );

    let mut long_note = base.clone();
    long_note.rules[1].note = Some("n".repeat(MAX_NOTE_BYTES + 1));
    assert_eq!(
        rejected(&long_note),
        SnapshotError::InvalidRule {
            id: RuleId(3),
            error: invalid(RuleField::Note, FieldProblem::TooLong { max_bytes: MAX_NOTE_BYTES })
        }
    );

    let mut empty_app = base.clone();
    empty_app.rules[0].subject.app = AppKey(String::new());
    assert!(matches!(rejected(&empty_app), SnapshotError::InvalidRule { id: RuleId(2), .. }));

    let mut empty_sid = base.clone();
    empty_sid.rules[0].created_by.sid = String::new();
    assert!(matches!(rejected(&empty_sid), SnapshotError::InvalidRule { id: RuleId(2), .. }));

    let mut bad_boot = base;
    bad_boot.rules[0].term = Term::UntilReboot { boot: BootId("x\u{0}".to_string()) };
    assert!(matches!(rejected(&bad_boot), SnapshotError::InvalidRule { id: RuleId(2), .. }));
}

#[test]
fn snapshot_with_ended_rules_is_accepted() {
    // Terms are not judged when reading: `expire` deals with them.
    let mut snapshot = base_snapshot();
    snapshot.rules[1].term = Term::Until { utc_ms: 0 };
    snapshot.rules[0].term = Term::UntilReboot { boot: other_boot() };
    let mut store = PolicyStore::restore(PolicySnapshot::from_json(&raw_json(&snapshot)).unwrap()).unwrap();
    assert_eq!(store.expire(NOW, &boot()).unwrap().len(), 2);
    assert!(store.is_empty());
}

#[test]
fn snapshot_over_the_rule_cap_is_refused() {
    let mut snapshot = PolicyStore::new(Mode::Ask).snapshot();
    let template = base_snapshot().rules.remove(0);
    let count = MAX_RULES + 1;
    snapshot.rules = (1..=count as u64)
        .map(|id| Rule {
            id: RuleId(id),
            subject: subject(&format!(r"C:\apps\{id}.exe")),
            capability: CAP,
            ..template.clone()
        })
        .collect();
    snapshot.next_id = count as u64 + 1;
    snapshot.version = count as u64 + 1;
    assert_eq!(rejected(&snapshot), SnapshotError::TooManyRules { count, limit: MAX_RULES });

    // Exactly at the cap it is accepted.
    snapshot.rules.pop();
    assert!(PolicySnapshot::from_json(&raw_json(&snapshot)).is_ok());
}

#[test]
fn malformed_snapshot_text_is_refused() {
    let good = raw_json(&base_snapshot());
    assert!(PolicySnapshot::from_json(&good).is_ok());
    let is_json_error = |text: &str| matches!(PolicySnapshot::from_json(text), Err(SnapshotError::Json { .. }));

    assert!(is_json_error(""));
    assert!(is_json_error("null"));
    assert!(is_json_error("[]"));
    assert!(is_json_error("{}"));
    assert!(is_json_error("not json"));
    assert!(is_json_error(&good[..good.len() - 1])); // truncated
    assert!(is_json_error(&format!("{good}{good}"))); // two documents
    assert!(is_json_error(&format!("{good} trailing")));
    assert!(is_json_error(&format!("\u{feff}{good}"))); // byte order mark
    // Missing, unknown, duplicated and mistyped top-level fields.
    assert!(is_json_error(r#"{"schema":1,"version":1,"mode":"ask","next_id":1}"#));
    assert!(is_json_error(r#"{"schema":1,"version":1,"mode":"ask","next_id":1,"rules":[],"extra":0}"#));
    assert!(is_json_error(r#"{"schema":1,"schema":1,"version":1,"mode":"ask","next_id":1,"rules":[]}"#));
    assert!(is_json_error(r#"{"schema":1,"version":"1","mode":"ask","next_id":1,"rules":[]}"#));
    assert!(is_json_error(r#"{"schema":1,"version":-1,"mode":"ask","next_id":1,"rules":[]}"#));
    assert!(is_json_error(r#"{"schema":1,"version":1.5,"mode":"ask","next_id":1,"rules":[]}"#));
    // Unknown enum values.
    assert!(is_json_error(r#"{"schema":1,"version":1,"mode":"off","next_id":1,"rules":[]}"#));
    assert!(is_json_error(&good.replace(r#""decision":"allow""#, r#""decision":"permit""#)));
    assert!(is_json_error(&good.replace(r#""type":"until_reboot""#, r#""type":"once""#)));
    assert!(is_json_error(&good.replace(r#""capability":"net""#, r#""capability":"everything""#)));
    // Trailing whitespace is still one document.
    assert!(PolicySnapshot::from_json(&format!("{good}\n")).is_ok());
}

#[test]
fn nested_unknown_fields_in_a_snapshot_rule_follow_the_model() {
    // Edits the first rule of a valid snapshot as a JSON value.
    let with_rule_edit = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value: serde_json::Value = serde_json::from_str(&raw_json(&base_snapshot())).unwrap();
        edit(&mut value["rules"][0]);
        serde_json::to_string(&value).unwrap()
    };
    // Refused as a whole: an unknown field inside `subject` or `term`
    // (every term shape) would otherwise be dropped and widen the rule.
    let in_subject = with_rule_edit(&|rule| rule["subject"]["extra"] = serde_json::json!(1));
    assert!(matches!(PolicySnapshot::from_json(&in_subject), Err(SnapshotError::Json { .. })));
    for term in [Term::Forever, Term::UntilReboot { boot: boot() }, Term::Until { utc_ms: NOW + 1 }] {
        let in_term = with_rule_edit(&|rule| {
            rule["term"] = serde_json::to_value(&term).unwrap();
            rule["term"]["extra"] = serde_json::json!(true);
        });
        assert!(matches!(PolicySnapshot::from_json(&in_term), Err(SnapshotError::Json { .. })), "{term:?}");
        let clean = with_rule_edit(&|rule| rule["term"] = serde_json::to_value(&term).unwrap());
        assert!(PolicySnapshot::from_json(&clean).is_ok(), "{term:?}");
    }
    // Ignored, as documented under *Limits*: at the rule level and in
    // `created_by` (those model types do not refuse unknown fields).
    let at_rule = with_rule_edit(&|rule| rule["extra"] = serde_json::json!(0));
    let in_actor = with_rule_edit(&|rule| rule["created_by"]["extra"] = serde_json::json!(0));
    for text in [at_rule, in_actor] {
        assert_eq!(PolicySnapshot::from_json(&text).unwrap(), base_snapshot());
    }
}

#[test]
fn deeply_nested_snapshot_text_is_an_error_not_a_stack_overflow() {
    let nested = format!(
        r#"{{"schema":1,"version":1,"mode":"ask","next_id":1,"rules":{}{}}}"#,
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert!(matches!(PolicySnapshot::from_json(&nested), Err(SnapshotError::Json { .. })));
    assert!(matches!(PolicySnapshot::from_json(&"[".repeat(1_000_000)), Err(SnapshotError::Json { .. })));
}

#[test]
fn json_error_reason_is_bounded() {
    let hostile = format!(r#"{{"schema":1,"version":1,"mode":"{}","next_id":1,"rules":[]}}"#, "x".repeat(100_000));
    let Err(SnapshotError::Json { reason, .. }) = PolicySnapshot::from_json(&hostile) else {
        panic!("a JSON error was expected");
    };
    assert!(reason.chars().count() <= crate::MAX_REASON_CHARS + 3, "{}", reason.len());
}

#[test]
fn oversized_snapshot_text_is_refused_before_parsing() {
    let over = " ".repeat(MAX_SNAPSHOT_BYTES + 1);
    // At the limit the text is parsed (and is, being blank, not JSON).
    assert!(matches!(PolicySnapshot::from_json(&over[..MAX_SNAPSHOT_BYTES]), Err(SnapshotError::Json { .. })));
    assert_eq!(
        PolicySnapshot::from_json(&over),
        Err(SnapshotError::TooLarge { bytes: MAX_SNAPSHOT_BYTES + 1, limit: MAX_SNAPSHOT_BYTES })
    );
}

#[test]
fn worst_case_rule_fits_the_documented_json_bound() {
    // Every string at its cap, made of characters that double in JSON.
    let slashes = |count: usize| "\\".repeat(count);
    let rule = Rule {
        id: RuleId(MAX_COUNTER - 1),
        subject: SubjectMatch {
            app: AppKey(slashes(MAX_APP_KEY_BYTES)),
            sha256: Some(hash('f')),
            signer: Some("\"".repeat(MAX_SIGNER_BYTES)),
            service: Some(slashes(MAX_SERVICE_BYTES)),
        },
        capability: Capability::ClipWrite,
        decision: Decision::Allow,
        term: Term::UntilReboot { boot: BootId(slashes(MAX_BOOT_ID_BYTES)) },
        created_utc_ms: i64::MIN,
        created_by: Actor { sid: slashes(MAX_SID_BYTES), session: u32::MAX, elevated: false },
        origin_seq: Some(u64::MAX),
        note: Some(slashes(MAX_NOTE_BYTES)),
        scope: RuleScope::User,
    };
    check_stored_rule(&rule).expect("the worst case is a valid rule");
    let json = serde_json::to_string(&rule).unwrap();
    assert!(json.len() <= MAX_RULE_JSON_BYTES, "worst-case rule is {} bytes", json.len());
    // And no other capability or decision name is longer.
    assert!(Capability::ALL.iter().all(|c| c.as_str().len() <= Capability::ClipWrite.as_str().len()));
}

// -------------------------------------------------------------- counters

#[test]
fn exhausted_version_refuses_every_change_without_wrapping() {
    let mut snapshot = base_snapshot();
    snapshot.version = MAX_COUNTER;
    snapshot.rules[1].term = Term::Until { utc_ms: 0 }; // something to expire
    let mut store = PolicyStore::restore(snapshot.clone()).unwrap();
    let exhausted = Err(PolicyError::CounterExhausted);

    assert_eq!(store.add_rule(simple(Decision::Deny), &user(), NOW, &boot(), PathClass::ProgramFiles), exhausted);
    assert_eq!(
        store.check_add_rule(&simple(Decision::Deny), &user(), NOW, &boot(), PathClass::ProgramFiles),
        Err(PolicyError::CounterExhausted)
    );
    assert_eq!(store.revoke(RuleId(2), &user()), exhausted);
    assert_eq!(store.set_mode(Mode::Ask, &admin()), exhausted);
    assert_eq!(store.expire(NOW, &boot()), exhausted);
    assert_eq!(store.snapshot(), snapshot);
    // Calls that change nothing still succeed, and the ended rule still does not match.
    assert_eq!(store.set_mode(Mode::Strict, &admin()), Ok(Vec::new()));
    let identity = AppIdentity { sha256: Some(hash('b')), ..app(APP) };
    assert_eq!(eval(&store, &identity).reason, VerdictReason::RuleExpired);
}

#[test]
fn exhausted_rule_ids_refuse_additions() {
    let mut store =
        PolicyStore::restore(PolicySnapshot { version: MAX_COUNTER - 1, next_id: MAX_COUNTER - 1, ..base_snapshot() })
            .unwrap();
    assert_eq!(add(&mut store, simple(Decision::Deny)), RuleId(MAX_COUNTER - 1));
    assert_eq!((store.version(), store.snapshot().next_id), (MAX_COUNTER, MAX_COUNTER));
    assert_eq!(
        store.add_rule(simple(Decision::Allow), &user(), NOW, &boot(), PathClass::ProgramFiles),
        Err(PolicyError::CounterExhausted)
    );
    assert_consistent(&store);
}

// ---------------------------------------------------------- differential

/// A direct transcription of the evaluation specification over a plain
/// rule list, written without the index and without incremental state.
#[expect(clippy::too_many_arguments, reason = "the arguments of `evaluate_for` plus the rule list and the mode")]
fn reference_evaluate(
    mode: Mode,
    rules: &[Rule],
    app: &AppIdentity,
    user: Option<&str>,
    capability: Capability,
    now: i64,
    boot: &BootId,
    enforcement: Enforcement,
) -> Verdict {
    let candidates: Vec<&Rule> = rules
        .iter()
        .filter(|rule| rule.capability == capability && rule.subject.app == app.key)
        .filter(|rule| rule.subject.service.is_none() || rule.subject.service == app.service)
        .filter(|rule| match rule.scope {
            RuleScope::Machine => true,
            RuleScope::User => user.is_some_and(|sid| sid.to_uppercase() == rule.created_by.sid.to_uppercase()),
        })
        .collect();
    let (ended, live): (Vec<&Rule>, Vec<&Rule>) = candidates.into_iter().partition(|rule| match &rule.term {
        Term::Until { utc_ms } => *utc_ms <= now,
        Term::UntilReboot { boot: bound } => bound != boot,
        Term::Forever => false,
    });
    let content_unknown = |rule: &Rule| rule.subject.sha256.is_some() && app.sha256.is_none();
    let content_changed = |rule: &Rule| match (&rule.subject.sha256, &app.sha256) {
        (Some(wanted), Some(actual)) => wanted.to_lowercase() != actual.to_lowercase(),
        _ => false,
    };
    let signer_unknown = |rule: &Rule| rule.subject.signer.is_some() && app.signature == SignatureState::Unknown;
    let signer_changed = |rule: &Rule| match (&rule.subject.signer, &app.signer) {
        (None, _) => false,
        _ if app.signature == SignatureState::Unknown => false,
        (Some(wanted), Some(actual)) => {
            !(app.signature == SignatureState::Trusted && actual.trusted && &actual.subject == wanted)
        }
        (Some(_), None) => true,
    };
    let mut matches: Vec<&Rule> = live
        .iter()
        .copied()
        .filter(|rule| {
            !content_unknown(rule) && !content_changed(rule) && !signer_unknown(rule) && !signer_changed(rule)
        })
        .collect();
    matches.sort_by_key(|rule| {
        let fields = [rule.subject.sha256.is_some(), rule.subject.signer.is_some(), rule.subject.service.is_some()];
        let rank = match rule.decision {
            Decision::Deny => 2,
            Decision::Allow => 1,
            Decision::Ask => 0,
        };
        (rule.scope == RuleScope::Machine, fields.iter().filter(|set| **set).count(), rank, rule.id)
    });
    if let Some(winner) = matches.last() {
        return Verdict {
            decision: winner.decision,
            rule: Some(winner.id),
            reason: VerdictReason::Rule,
            enforcement,
            not_asked: None,
        };
    }
    let reason = if live.iter().any(|rule| content_unknown(rule)) {
        VerdictReason::ContentUnknown
    } else if live.iter().any(|rule| content_changed(rule)) {
        VerdictReason::ContentChanged
    } else if live.iter().any(|rule| signer_unknown(rule)) {
        VerdictReason::SignerUnknown
    } else if live.iter().any(|rule| signer_changed(rule)) {
        VerdictReason::SignerChanged
    } else if !ended.is_empty() {
        VerdictReason::RuleExpired
    } else {
        VerdictReason::ModeDefault
    };
    let decision = match (mode, enforcement) {
        (Mode::Learning, _) => Decision::Allow,
        (Mode::Strict, Enforcement::PreventBefore) => Decision::Deny,
        (Mode::Ask | Mode::Strict, _) => Decision::Ask,
    };
    Verdict { decision, rule: None, reason, enforcement, not_asked: None }
}

/// xorshift64*: a fixed-seed generator, so the test is deterministic.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize].clone()
    }
}

#[test]
fn store_agrees_with_the_specification_on_random_histories() {
    let paths = [r"C:\a.exe", r"C:\b.exe", r"C:\Windows\System32\svchost.exe"];
    let capabilities = [Capability::Net, Capability::ClipRead, Capability::KbdHook];
    let hashes = [None, Some(hash('a')), Some(hash('b'))];
    let signers = [None, Some("Contoso".to_string()), Some("Fabrikam".to_string())];
    let services = [None, Some("Dnscache".to_string()), Some("BITS".to_string())];
    let decisions = [Decision::Allow, Decision::Ask, Decision::Deny];
    let modes = [Mode::Learning, Mode::Ask, Mode::Strict];
    let enforcements = [Enforcement::Warn, Enforcement::RestrictAfter, Enforcement::PreventBefore];
    let boots = [boot(), other_boot()];
    let states =
        [SignatureState::Unknown, SignatureState::Unsigned, SignatureState::Untrusted, SignatureState::Trusted];
    // Rules of both scopes, by an administrator and by two accounts, and
    // evaluations for every account and for an unknown one.
    let creators = [user(), person(1002), person(1003)];
    let accounts = [None, Some(user().sid), Some(person(1002).sid), Some(person(1003).sid.to_lowercase())];
    let mut reasons_seen = HashSet::new();
    let mut user_rule_decided = false;

    for seed in 1..=8_u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut store = PolicyStore::new(Mode::Ask);
        let mut now = NOW;
        let mut current_boot = boot();
        let mut last_version = store.version();

        for _ in 0..600 {
            now += rng.below(40) as i64;
            match rng.below(20) {
                0..=11 => {
                    let term = match rng.below(3) {
                        0 => Term::Forever,
                        1 => Term::Until { utc_ms: now + 1 + rng.below(200) as i64 },
                        _ => Term::UntilReboot { boot: current_boot.clone() },
                    };
                    let new = new_rule(
                        SubjectMatch {
                            app: AppKey::from_path(rng.pick(&paths)),
                            sha256: rng.pick(&hashes),
                            signer: rng.pick(&signers),
                            service: rng.pick(&services),
                        },
                        rng.pick(&capabilities),
                        rng.pick(&decisions),
                        term,
                    );
                    match store.add_rule(new, &rng.pick(&creators), now, &current_boot, PathClass::ProgramFiles) {
                        Ok(_) | Err(PolicyError::DecidedForEveryUser { .. }) => {}
                        Err(error) => panic!("seed {seed}: {error}"),
                    }
                }
                12..=14 => {
                    if !store.is_empty() {
                        let id = store.rules()[rng.below(store.len() as u64) as usize].id;
                        store.revoke(id, &user()).unwrap();
                    }
                }
                15..=16 => {
                    store.expire(now, &current_boot).unwrap();
                }
                17 => {
                    store.set_mode(rng.pick(&modes), &admin()).unwrap();
                }
                18 => current_boot = rng.pick(&boots),
                _ => {
                    let json = store.snapshot().to_json().unwrap();
                    store = PolicyStore::restore(PolicySnapshot::from_json(&json).unwrap()).unwrap();
                }
            }
            assert!(store.version() >= last_version, "version went backwards");
            last_version = store.version();
            assert_consistent(&store);

            for _ in 0..6 {
                let mut identity = AppIdentity {
                    sha256: rng.pick(&hashes),
                    service: rng.pick(&services),
                    ..AppIdentity::from_path_only(rng.pick(&paths), PathClass::ProgramFiles)
                };
                let signer = rng.pick(&signers).map(|subject| Signer { subject, trusted: rng.below(4) != 0 });
                if rng.below(4) == 0 {
                    // Not checked, or an identity whose fields disagree.
                    identity.signer = signer;
                    identity.signature = rng.pick(&states);
                } else {
                    identity.set_checked_signer(signer);
                }
                let capability = rng.pick(&capabilities);
                let enforcement = rng.pick(&enforcements);
                let account = rng.pick(&accounts);
                let account = account.as_deref();
                let actual = store.evaluate_for(&identity, account, capability, now, &current_boot, enforcement);
                let expected = reference_evaluate(
                    store.mode(),
                    store.rules(),
                    &identity,
                    account,
                    capability,
                    now,
                    &current_boot,
                    enforcement,
                );
                assert_eq!(actual, expected, "seed {seed}, identity {identity:?}, rules {:#?}", store.rules());
                assert_eq!(actual.rule.is_some(), actual.reason == VerdictReason::Rule);
                if account.is_none() {
                    assert_eq!(actual, store.evaluate(&identity, capability, now, &current_boot, enforcement));
                }
                user_rule_decided |=
                    actual.rule.and_then(|id| store.rule(id)).is_some_and(|r| r.scope == RuleScope::User);
                reasons_seen.insert(actual.reason);
            }
        }
    }
    assert!(user_rule_decided, "no history let a user rule decide");
    // The random histories reach every reason (all 7 of the model), so the
    // comparison above is not vacuous for any of them.
    assert_eq!(VerdictReason::ALL.len(), 7);
    for reason in VerdictReason::ALL {
        assert!(reasons_seen.contains(&reason), "no history produced {reason:?}");
    }
}

// ---------------------------------------------------------------- scopes

fn eval_as(store: &PolicyStore, app: &AppIdentity, account: Option<&str>) -> Verdict {
    store.evaluate_for(app, account, CAP, NOW, &boot(), ENF)
}

fn add_as(store: &mut PolicyStore, new: NewRule, actor: &Actor) -> Result<RuleId, PolicyError> {
    store.add_rule(new, actor, NOW, &boot(), PathClass::ProgramFiles).map(|changes| added_rule_id(&changes).unwrap())
}

#[test]
fn a_rule_without_elevation_reaches_only_its_creators_account() {
    let mut store = PolicyStore::new(Mode::Ask);
    let me = person(1002);
    let id = add_as(&mut store, simple(Decision::Deny), &me).unwrap();
    let rule = store.rule(id).unwrap();
    assert_eq!((rule.scope, &rule.created_by), (RuleScope::User, &me));
    assert_eq!(scope_for(&me), RuleScope::User);
    assert_eq!(scope_for(&admin()), RuleScope::Machine);

    assert_eq!(eval_as(&store, &app(APP), Some(&me.sid)).rule, Some(id));
    assert_eq!(eval_as(&store, &app(APP), Some(&me.sid.to_lowercase())).rule, Some(id), "SIDs without case");
    for other in [None, Some(person(1003).sid.as_str()), Some(admin().sid.as_str())] {
        let verdict = eval_as(&store, &app(APP), other);
        assert_eq!((verdict.rule, verdict.reason), (None, VerdictReason::ModeDefault), "{other:?}");
    }
    assert_eq!(eval(&store, &app(APP)), eval_as(&store, &app(APP), None));
    assert!(reaches(store.rule(id).unwrap(), Some(&me.sid)) && !reaches(store.rule(id).unwrap(), None));
    assert_consistent(&store);
}

#[test]
fn a_machine_rule_decides_before_any_user_rule() {
    let mut store = PolicyStore::new(Mode::Ask);
    let me = person(1002);
    // The user rule is more specific (pinned to the content) and newer.
    let machine = add_as(&mut store, simple(Decision::Allow), &admin()).unwrap();
    let pinned =
        new_rule(SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a'))), CAP, Decision::Allow, Term::Forever);
    let mine = add_as(&mut store, pinned, &me).unwrap();
    assert_eq!(eval_as(&store, &app(APP), Some(&me.sid)).rule, Some(machine));
    store.revoke(machine, &admin()).unwrap();
    assert_eq!(eval_as(&store, &app(APP), Some(&me.sid)).rule, Some(mine), "the user rule applies where none decides");
}

#[test]
fn owners_have_one_rule_each_per_subject_and_capability() {
    let mut store = PolicyStore::new(Mode::Ask);
    let (me, other) = (person(1002), person(1003));
    let a = add_as(&mut store, simple(Decision::Deny), &me).unwrap();
    let b = add_as(&mut store, simple(Decision::Allow), &other).unwrap();
    let c = add_as(&mut store, simple(Decision::Deny), &admin()).unwrap();
    assert_eq!(store.len(), 3, "three owners, three rules");
    // The same account replaces its own rule only.
    let same = Actor { sid: me.sid.to_lowercase(), ..me.clone() };
    let changes = store.add_rule(simple(Decision::Ask), &same, NOW, &boot(), PathClass::ProgramFiles);
    // A machine `Deny` with another decision covers the subject: refused.
    assert_eq!(changes, Err(PolicyError::DecidedForEveryUser { id: c }));
    store.revoke(c, &admin()).unwrap();
    let changes = store.add_rule(simple(Decision::Ask), &same, NOW, &boot(), PathClass::ProgramFiles).unwrap();
    assert!(matches!(&changes[0], PolicyChange::RuleRevoked { id, .. } if *id == a), "{changes:?}");
    assert!(store.rule(b).is_some(), "another account's rule stays");
    assert_consistent(&store);
}

#[test]
fn a_user_rule_that_a_rule_for_everyone_would_always_overrule_is_refused() {
    let mut store = PolicyStore::new(Mode::Ask);
    let me = person(1002);
    let machine = add_as(&mut store, simple(Decision::Deny), &admin()).unwrap();
    let pinned = |decision| {
        new_rule(SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a'))), CAP, decision, Term::Forever)
    };
    let refused = PolicyError::DecidedForEveryUser { id: machine };
    assert_eq!(
        store.check_add_rule(&pinned(Decision::Allow), &me, NOW, &boot(), PathClass::ProgramFiles),
        Err(refused.clone())
    );
    assert_eq!(refused.ipc_code(), IpcErrorCode::ElevationRequired);
    assert!(refused.to_string().contains("for every user"));
    // The same decision is accepted; an administrator is never refused.
    add_as(&mut store, pinned(Decision::Deny), &me).unwrap();
    add_as(&mut store, pinned(Decision::Allow), &admin()).unwrap();
    // A narrower or ended machine rule does not decide everything the subject covers.
    let mut store = PolicyStore::new(Mode::Ask);
    add_as(&mut store, pinned(Decision::Deny), &admin()).unwrap();
    add_as(&mut store, simple(Decision::Allow), &me).unwrap();
    let mut store = PolicyStore::new(Mode::Ask);
    let ending = new_rule(subject(APP), CAP, Decision::Deny, Term::Until { utc_ms: NOW + 10 });
    add_as(&mut store, ending, &admin()).unwrap();
    let later = store.add_rule(simple(Decision::Allow), &me, NOW + 10, &boot(), PathClass::ProgramFiles);
    assert!(later.is_ok(), "{later:?}");
}

#[test]
fn an_additions_overrides_without_elevation_are_the_accounts_own_rules() {
    let mut store = PolicyStore::new(Mode::Ask);
    let (me, other) = (person(1002), person(1003));
    add_as(&mut store, simple(Decision::Deny), &other).unwrap();
    let pinned = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')));
    let action = |store: &PolicyStore, actor: &Actor| {
        store.action_for_add_by(&pinned, CAP, Decision::Allow, actor, NOW, &boot())
    };
    assert_eq!(action(&store, &me), PolicyAction::AddRule { decision: Decision::Allow, overrides: None });
    add_as(&mut store, simple(Decision::Ask), &me).unwrap();
    assert_eq!(
        action(&store, &me),
        PolicyAction::AddRule { decision: Decision::Allow, overrides: Some(Decision::Ask) }
    );
    // An administrator's rule is described as before: every rule counts.
    assert_eq!(action(&store, &admin()), store.action_for_add(&pinned, CAP, Decision::Allow, NOW, &boot()));
    assert_eq!(
        action(&store, &admin()),
        PolicyAction::AddRule { decision: Decision::Allow, overrides: Some(Decision::Deny) }
    );
}
