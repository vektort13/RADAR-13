//! Unit tests of [`super`]: issuing prompts, validating answers, sweeping.

use r13_model::{AppKey, BootId, RiskLevel, Signer, SourceId};

use super::*;

/// 2026-12-06T00:00:00Z.
const NOW: i64 = 1_796_515_200_000;
const TTL: u64 = 30_000;
const EXPIRES: i64 = NOW + TTL as i64;
const VERSION: u64 = 7;
const APP: &str = r"C:\Users\me\AppData\Local\Temp\grabber.exe";

fn hash(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn app() -> AppIdentity {
    AppIdentity { sha256: Some(hash('a')), ..AppIdentity::from_path_only(APP, PathClass::Temp) }
}

fn subject() -> SubjectMatch {
    SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('a')))
}

fn nonce(index: u64) -> String {
    format!("nonce-{index:026}")
}

fn offer(capability: Capability, decision: Decision, term: Term) -> Offer {
    Offer { capability, decision, term }
}

fn boot() -> BootId {
    BootId("boot-a".to_string())
}

/// The choices of a typical "this program read the clipboard" prompt.
fn offers() -> Vec<Offer> {
    vec![
        offer(Capability::ClipRead, Decision::Allow, Term::Forever),
        offer(Capability::ClipRead, Decision::Allow, Term::UntilReboot { boot: boot() }),
        offer(Capability::Net, Decision::Deny, Term::Forever),
        offer(Capability::Net, Decision::Deny, Term::Until { utc_ms: NOW + 3_600_000 }),
    ]
}

/// Clipboard reads can only be reported; the network can be blocked.
fn capabilities() -> Vec<CapabilityStatus> {
    let status = |capability, enforcement| CapabilityStatus { capability, enforcement, sources: vec![SourceId::Wfp] };
    vec![
        status(Capability::ClipRead, Enforcement::Warn),
        status(Capability::KbdHook, Enforcement::Observe),
        status(Capability::Screen, Enforcement::None),
        status(Capability::Remote, Enforcement::RestrictAfter),
        status(Capability::Net, Enforcement::PreventBefore),
    ]
}

fn request(seq: u64, nonce_index: u64) -> IssueRequest {
    IssueRequest {
        seq,
        nonce: nonce(nonce_index),
        now_utc_ms: NOW,
        ttl_ms: TTL,
        policy_version: VERSION,
        timing: PromptTiming::After,
        capability: Capability::ClipRead,
        app: app(),
        subject: subject(),
        risk: None,
        offers: offers(),
        on_timeout: Decision::Ask,
    }
}

/// A request about a capability that can be held back (the network, which
/// the table can prevent), with `Deny` on timeout.
fn holding(seq: u64, nonce_index: u64) -> IssueRequest {
    IssueRequest { capability: Capability::Net, on_timeout: Decision::Deny, ..request(seq, nonce_index) }
}

fn issue(book: &mut PromptBook, seq: u64, nonce_index: u64) -> Prompt {
    book.issue(request(seq, nonce_index), &capabilities()).expect("prompt issued")
}

/// The honest answer to a prompt: its first offer.
fn answer(prompt: &Prompt) -> DecisionCommand {
    answer_with(prompt, &prompt.offers[0])
}

fn answer_with(prompt: &Prompt, offer: &Offer) -> DecisionCommand {
    DecisionCommand {
        seq: prompt.seq,
        nonce: prompt.nonce.clone(),
        policy_version: prompt.policy_version,
        subject: prompt.subject.clone(),
        capability: offer.capability,
        decision: offer.decision,
        term: offer.term.clone(),
    }
}

fn code(result: Result<ValidatedDecision, IpcError>) -> IpcErrorCode {
    result.expect_err("the answer must be refused").code
}

fn unanswered(seq: u64, on_timeout: Decision, cause: PromptEnd) -> Unanswered {
    Unanswered { seq, on_timeout, cause }
}

// ---------------------------------------------------------------- issue

#[test]
fn issue_returns_the_prompt_as_requested() {
    let mut book = PromptBook::new();
    assert!(book.is_empty());
    let risk = RiskSummary { score: 70, level: RiskLevel::Suspicious, reasons: vec![], alternatives: vec![] };
    let asked = IssueRequest { risk: Some(risk.clone()), timing: PromptTiming::Suspicion, ..request(41, 1) };
    let prompt = book.issue(asked, &capabilities()).unwrap();
    assert_eq!(
        prompt,
        Prompt {
            seq: 41,
            nonce: nonce(1),
            expires_utc_ms: EXPIRES,
            policy_version: VERSION,
            timing: PromptTiming::Suspicion,
            capability: Capability::ClipRead,
            app: app(),
            subject: subject(),
            risk: Some(risk),
            offers: offers(),
            withheld: Vec::new(),
            on_timeout: Decision::Ask,
            scope: None,
        }
    );
    assert_eq!(book.len(), 1);
    assert!(!book.is_empty());
}

#[test]
fn timeout_must_not_allow() {
    let mut book = PromptBook::new();
    let allow = IssueRequest { on_timeout: Decision::Allow, ..request(1, 1) };
    assert_eq!(book.issue(allow, &capabilities()), Err(PromptError::TimeoutWouldAllow));
    assert!(book.is_empty());
    for on_timeout in [Decision::Ask, Decision::Deny] {
        let ok =
            IssueRequest { on_timeout, capability: Capability::Net, ..request(on_timeout as u64, on_timeout as u64) };
        assert_eq!(book.issue(ok, &capabilities()).unwrap().on_timeout, on_timeout);
    }
}

#[test]
fn deny_on_timeout_needs_something_behind_it() {
    let mut book = PromptBook::new();
    let mut next_nonce = 100;
    // Clipboard reads can only be reported, keyboard hooks only observed,
    // the screen not at all, and the camera is not in the table.
    let unenforceable = [
        (Capability::ClipRead, Enforcement::Warn),
        (Capability::KbdHook, Enforcement::Observe),
        (Capability::Screen, Enforcement::None),
        (Capability::Camera, Enforcement::None),
    ];
    for timing in [PromptTiming::Before, PromptTiming::After, PromptTiming::Suspicion, PromptTiming::ProtectionProblem]
    {
        for (capability, enforcement) in unenforceable {
            let asked = IssueRequest { capability, timing, ..holding(1, 1) };
            assert_eq!(
                book.issue(asked, &capabilities()),
                Err(PromptError::TimeoutDenyNotEnforceable { capability, enforcement }),
                "{timing:?} {capability:?}"
            );
            // The refusal burned nothing: nonce 1 is offered again on the
            // next round. Asking again on timeout is honest for every
            // capability.
            next_nonce += 1;
            let ask = IssueRequest { capability, timing, on_timeout: Decision::Ask, ..request(2, next_nonce) };
            assert_eq!(book.issue(ask, &capabilities()).unwrap().capability, capability);
        }
    }
    // The boundary: RestrictAfter is enough; the weakest entry counts.
    let table = |enforcement| vec![CapabilityStatus { capability: Capability::Net, enforcement, sources: Vec::new() }];
    let mut book = PromptBook::new();
    assert_eq!(
        book.issue(holding(1, 1), &table(Enforcement::Warn)),
        Err(PromptError::TimeoutDenyNotEnforceable { capability: Capability::Net, enforcement: Enforcement::Warn })
    );
    assert!(book.is_empty());
    // The offers carry a Net Deny too, so the table must back it as well.
    let prompt = book.issue(holding(1, 1), &table(Enforcement::RestrictAfter)).unwrap();
    assert_eq!((prompt.capability, prompt.on_timeout), (Capability::Net, Decision::Deny));
}

#[test]
fn the_prompt_carries_the_capability_of_the_record_not_of_the_offers() {
    let mut book = PromptBook::new();
    // A clipboard read where the only restriction on offer is the network.
    let asked = IssueRequest { offers: vec![offer(Capability::Net, Decision::Deny, Term::Forever)], ..request(41, 1) };
    let prompt = book.issue(asked, &capabilities()).unwrap();
    assert_eq!(prompt.capability, Capability::ClipRead);
    assert_eq!(prompt.offers[0].capability, Capability::Net);
    let json = serde_json::to_value(&prompt).unwrap();
    assert_eq!(json["capability"], "clip.read");
}

fn withheld(capability: Capability, decision: Decision, reason: &str) -> WithheldOffer {
    WithheldOffer { capability, decision, reason: reason.to_string() }
}

#[test]
fn withheld_choices_are_carried_in_order_and_cannot_be_answered() {
    let mut book = PromptBook::new();
    // The network block is withheld (the filtering platform is down); only
    // the clipboard choices are offered.
    let allow_only = vec![offers().remove(0), offers().remove(1)];
    let held = vec![
        withheld(Capability::Net, Decision::Deny, r13_model::reason::WFP_ENGINE_UNAVAILABLE),
        withheld(Capability::ClipRead, Decision::Deny, r13_model::reason::OFFER_NOT_ENFORCEABLE),
    ];
    let asked = IssueRequest { offers: allow_only.clone(), ..request(41, 1) };
    let prompt = book.issue_withholding(asked, held.clone(), &capabilities()).unwrap();
    assert_eq!(prompt.offers, allow_only);
    assert_eq!(prompt.withheld, held);
    let json = serde_json::to_value(&prompt).unwrap();
    assert_eq!(json["withheld"][0]["reason"], "wfp.engine_unavailable");

    // A `Decide` naming a withheld choice is not an offer.
    let named = answer_with(&prompt, &offer(Capability::Net, Decision::Deny, Term::Forever));
    assert_eq!(code(book.validate(&named, NOW, VERSION)), IpcErrorCode::NotOffered);

    // `issue` withholds nothing.
    assert!(issue(&mut book, 42, 2).withheld.is_empty());
}

#[test]
fn withheld_choices_are_checked_before_anything_is_recorded() {
    let net_deny = || withheld(Capability::Net, Decision::Deny, r13_model::reason::WFP_ENGINE_UNAVAILABLE);
    let clip_only = || IssueRequest { offers: vec![offers().remove(0)], ..request(1, 1) };
    let cases: Vec<(IssueRequest, Vec<WithheldOffer>, PromptError)> = vec![
        // Too many: one more than could be offered.
        (
            clip_only(),
            (0..=MAX_WITHHELD).map(|_| net_deny()).collect(),
            PromptError::TooManyWithheld { count: MAX_WITHHELD + 1 },
        ),
        // Not a code of the vocabulary: free text, a suffix, an empty string.
        (
            clip_only(),
            vec![net_deny(), withheld(Capability::Screen, Decision::Deny, "WFP is down")],
            PromptError::UnknownWithheldReason { index: 1 },
        ),
        (
            clip_only(),
            vec![withheld(Capability::Net, Decision::Deny, "wfp.engine_unavailable (5)")],
            PromptError::UnknownWithheldReason { index: 0 },
        ),
        (
            clip_only(),
            vec![withheld(Capability::Net, Decision::Deny, "")],
            PromptError::UnknownWithheldReason { index: 0 },
        ),
        // Offered with any term and withheld at the same time.
        (request(1, 1), vec![net_deny()], PromptError::WithheldIsOffered { index: 0 }),
        (
            request(1, 1),
            vec![withheld(Capability::ClipRead, Decision::Allow, r13_model::reason::OFFER_NOT_ENFORCEABLE)],
            PromptError::WithheldIsOffered { index: 0 },
        ),
        // The same choice twice, even with another reason.
        (
            clip_only(),
            vec![net_deny(), withheld(Capability::Net, Decision::Deny, r13_model::reason::OFFER_NOT_ENFORCEABLE)],
            PromptError::DuplicateWithheld { index: 1 },
        ),
    ];
    for (asked, held, error) in cases {
        let mut book = PromptBook::new();
        assert_eq!(book.issue_withholding(asked, held, &capabilities()), Err(error.clone()), "{error}");
        assert!(book.is_empty());
        // The refusal burned nothing: the same nonce is accepted afterwards.
        assert!(book.issue(request(1, 1), &capabilities()).is_ok());
    }

    // At the cap, distinct choices with known reasons are accepted.
    let distinct: Vec<WithheldOffer> = Capability::ALL
        .iter()
        .flat_map(|capability| [Decision::Deny, Decision::Ask].map(|decision| (*capability, decision)))
        .filter(|(capability, _)| *capability != Capability::ClipRead)
        .take(MAX_WITHHELD)
        .map(|(capability, decision)| withheld(capability, decision, r13_model::reason::OFFER_NOT_ENFORCEABLE))
        .collect();
    assert_eq!(distinct.len(), MAX_WITHHELD);
    let mut book = PromptBook::new();
    let prompt = book.issue_withholding(clip_only(), distinct.clone(), &capabilities()).unwrap();
    assert_eq!(prompt.withheld, distinct);
}

#[test]
fn ttl_must_be_between_one_second_and_ten_minutes() {
    let mut book = PromptBook::new();
    for ttl_ms in [0, 1, MIN_TTL_MS - 1, MAX_TTL_MS + 1, u64::MAX] {
        let bad = IssueRequest { ttl_ms, ..request(1, 1) };
        assert_eq!(book.issue(bad, &capabilities()), Err(PromptError::TtlOutOfRange { ttl_ms }));
    }
    assert!(book.is_empty());
    let shortest = book.issue(IssueRequest { ttl_ms: MIN_TTL_MS, ..request(1, 1) }, &capabilities()).unwrap();
    assert_eq!(shortest.expires_utc_ms, NOW + 1_000);
    let longest = book.issue(IssueRequest { ttl_ms: MAX_TTL_MS, ..request(2, 2) }, &capabilities()).unwrap();
    assert_eq!(longest.expires_utc_ms, NOW + 600_000);
}

#[test]
fn expiry_overflow_is_refused() {
    let mut book = PromptBook::new();
    let late = IssueRequest { now_utc_ms: i64::MAX - 500, offers: vec![offers().remove(0)], ..request(1, 1) };
    assert_eq!(book.issue(late, &capabilities()), Err(PromptError::ClockOutOfRange));
    // Negative clocks are odd but representable.
    let early = IssueRequest { now_utc_ms: i64::MIN, ..request(1, 1) };
    assert_eq!(book.issue(early, &capabilities()).unwrap().expires_utc_ms, i64::MIN + TTL as i64);
}

#[test]
fn nonce_shape_is_checked() {
    let mut book = PromptBook::new();
    let bad = [
        String::new(),
        "x".repeat(MIN_NONCE_BYTES - 1),
        "x".repeat(MAX_NONCE_BYTES + 1),
        format!("{} ", "x".repeat(MIN_NONCE_BYTES)),      // space
        format!("{}\n", "x".repeat(MIN_NONCE_BYTES)),     // control character
        "\u{43d}".repeat(MIN_NONCE_BYTES),                // not ASCII
        format!("{}\u{7f}", "x".repeat(MIN_NONCE_BYTES)), // DEL
    ];
    for nonce in bad {
        let len = nonce.len();
        let asked = IssueRequest { nonce, ..request(1, 1) };
        assert_eq!(book.issue(asked, &capabilities()), Err(PromptError::BadNonce { len }));
    }
    assert!(book.is_empty());
    for (seq, nonce) in ["x".repeat(MIN_NONCE_BYTES), "~".repeat(MAX_NONCE_BYTES)].into_iter().enumerate() {
        book.issue(IssueRequest { nonce, ..request(seq as u64, 0) }, &capabilities()).unwrap();
    }
}

#[test]
fn offers_must_exist_be_few_and_distinct() {
    let mut book = PromptBook::new();
    let none = IssueRequest { offers: Vec::new(), ..request(1, 1) };
    assert_eq!(book.issue(none, &capabilities()), Err(PromptError::NoOffers));

    let many = |count: usize| -> Vec<Offer> {
        (0..count as i64)
            .map(|index| offer(Capability::Net, Decision::Allow, Term::Until { utc_ms: EXPIRES + 1 + index }))
            .collect()
    };
    let too_many = IssueRequest { offers: many(MAX_OFFERS + 1), ..request(1, 1) };
    assert_eq!(book.issue(too_many, &capabilities()), Err(PromptError::TooManyOffers { count: MAX_OFFERS + 1 }));

    let mut repeated = offers();
    repeated.push(offers().remove(1));
    let duplicate = IssueRequest { offers: repeated, ..request(1, 1) };
    assert_eq!(book.issue(duplicate, &capabilities()), Err(PromptError::DuplicateOffer { index: 4 }));

    assert!(book.is_empty());
    let full = IssueRequest { offers: many(MAX_OFFERS), ..request(1, 1) };
    assert_eq!(book.issue(full, &capabilities()).unwrap().offers.len(), MAX_OFFERS);
    // Offers that differ in one component only are distinct.
    let near = vec![
        offer(Capability::Net, Decision::Allow, Term::Forever),
        offer(Capability::Net, Decision::Deny, Term::Forever),
        offer(Capability::Remote, Decision::Deny, Term::Forever),
        offer(Capability::Net, Decision::Ask, Term::Forever),
    ];
    book.issue(IssueRequest { offers: near, ..request(2, 2) }, &capabilities()).unwrap();
}

#[test]
fn deny_is_not_offered_for_what_cannot_be_prevented_or_restricted() {
    let mut book = PromptBook::new();
    let timings = [PromptTiming::After, PromptTiming::Suspicion, PromptTiming::Before, PromptTiming::ProtectionProblem];
    let unenforceable = [
        (Capability::ClipRead, Enforcement::Warn),
        (Capability::KbdHook, Enforcement::Observe),
        (Capability::Screen, Enforcement::None),
        (Capability::Camera, Enforcement::None), // not in the table at all
    ];
    for timing in timings {
        for (capability, enforcement) in unenforceable {
            for term in [Term::Forever, Term::UntilReboot { boot: boot() }] {
                let asked = IssueRequest {
                    timing,
                    offers: vec![
                        offer(Capability::Net, Decision::Deny, Term::Forever),
                        offer(capability, Decision::Deny, term),
                    ],
                    ..request(1, 1)
                };
                assert_eq!(
                    book.issue(asked, &capabilities()),
                    Err(PromptError::DenyNotEnforceable { capability, enforcement }),
                    "{timing:?} {capability:?}"
                );
            }
        }
    }
    assert!(book.is_empty());

    // Allow and Ask for the same capabilities are honest and accepted, and
    // so is Deny for capabilities that can be restricted or prevented.
    let honest = vec![
        offer(Capability::ClipRead, Decision::Allow, Term::Forever),
        offer(Capability::ClipRead, Decision::Ask, Term::Forever),
        offer(Capability::Camera, Decision::Allow, Term::Forever),
        offer(Capability::Remote, Decision::Deny, Term::Forever),
        offer(Capability::Net, Decision::Deny, Term::Forever),
    ];
    for (index, timing) in timings.into_iter().enumerate() {
        let asked = IssueRequest { timing, offers: honest.clone(), ..request(index as u64, index as u64) };
        book.issue(asked, &capabilities()).unwrap();
    }
}

#[test]
fn enforcement_table_is_read_pessimistically() {
    let status = |capability, enforcement| CapabilityStatus { capability, enforcement, sources: Vec::new() };
    let deny_net =
        IssueRequest { offers: vec![offer(Capability::Net, Decision::Deny, Term::Forever)], ..request(1, 1) };

    // An empty table knows nothing: nothing can be denied.
    let mut book = PromptBook::new();
    assert_eq!(
        book.issue(deny_net.clone(), &[]),
        Err(PromptError::DenyNotEnforceable { capability: Capability::Net, enforcement: Enforcement::None })
    );
    // Contradicting entries: the weakest counts, in either order.
    let contradicting =
        [status(Capability::Net, Enforcement::PreventBefore), status(Capability::Net, Enforcement::Warn)];
    let reversed = [contradicting[1].clone(), contradicting[0].clone()];
    for table in [&contradicting, &reversed] {
        assert_eq!(
            book.issue(deny_net.clone(), table),
            Err(PromptError::DenyNotEnforceable { capability: Capability::Net, enforcement: Enforcement::Warn })
        );
    }
    // The boundary: RestrictAfter is enough.
    book.issue(deny_net, &[status(Capability::Net, Enforcement::RestrictAfter)]).unwrap();
}

#[test]
fn offered_until_terms_must_outlive_the_prompt() {
    let mut book = PromptBook::new();
    for utc_ms in [EXPIRES, EXPIRES - 1, NOW, 0] {
        let asked = IssueRequest {
            offers: vec![offers().remove(0), offer(Capability::Net, Decision::Allow, Term::Until { utc_ms })],
            ..request(1, 1)
        };
        assert_eq!(book.issue(asked, &capabilities()), Err(PromptError::OfferEndsBeforePrompt { index: 1 }));
    }
    let just_after = IssueRequest {
        offers: vec![offer(Capability::Net, Decision::Allow, Term::Until { utc_ms: EXPIRES + 1 })],
        ..request(1, 1)
    };
    let prompt = book.issue(just_after, &capabilities()).unwrap();
    // Answered at the last valid moment the term is still in the future.
    let validated = book.validate(&answer(&prompt), EXPIRES - 1, VERSION).unwrap();
    assert!(!store::term_has_ended(&validated.term, EXPIRES - 1, &boot()));
}

#[test]
fn subject_and_terms_must_be_acceptable_to_the_policy_store() {
    let mut book = PromptBook::new();
    let upper = SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('A')));
    let asked = IssueRequest { subject: upper, ..request(1, 1) };
    assert!(matches!(
        book.issue(asked, &capabilities()),
        Err(PromptError::InvalidRule(PolicyError::InvalidField { .. }))
    ));

    let bad_boot = offer(Capability::Net, Decision::Allow, Term::UntilReboot { boot: BootId(String::new()) });
    let asked = IssueRequest { offers: vec![bad_boot], ..request(1, 1) };
    let error = book.issue(asked, &capabilities()).unwrap_err();
    assert!(matches!(error, PromptError::InvalidRule(PolicyError::InvalidField { .. })));
    assert!(std::error::Error::source(&error).is_some());
    assert!(book.is_empty());
}

#[test]
fn subject_must_apply_to_the_application_shown() {
    let mut book = PromptBook::new();
    let mut signed = AppIdentity { service: Some("Dnscache".to_string()), ..app() };
    signed.set_checked_signer(Some(Signer { subject: "Contoso".to_string(), trusted: true }));
    let cases = [
        (SubjectMatch { app: AppKey::from_path(r"C:\other.exe"), ..subject() }, SubjectMismatch::App),
        (SubjectMatch::pinned(AppKey::from_path(APP), Some(hash('b'))), SubjectMismatch::Content),
        (SubjectMatch { signer: Some("Fabrikam".to_string()), ..subject() }, SubjectMismatch::Signer),
        (SubjectMatch { service: Some("BITS".to_string()), ..subject() }, SubjectMismatch::Service),
    ];
    for (subject, mismatch) in cases {
        let asked = IssueRequest { app: signed.clone(), subject, ..request(1, 1) };
        assert_eq!(book.issue(asked, &capabilities()), Err(PromptError::SubjectNotForApp(mismatch)));
    }
    // A subject pinned to content cannot be shown for a file that could not be hashed.
    let unreadable = AppIdentity { sha256: None, ..app() };
    let asked = IssueRequest { app: unreadable.clone(), ..request(1, 1) };
    assert_eq!(book.issue(asked, &capabilities()), Err(PromptError::SubjectNotForApp(SubjectMismatch::Content)));
    assert!(book.is_empty());

    // Broader and fully matching subjects are accepted.
    let by_path = SubjectMatch::pinned(AppKey::from_path(APP), None);
    book.issue(IssueRequest { app: unreadable, subject: by_path, ..request(1, 1) }, &capabilities()).unwrap();
    let full = SubjectMatch { signer: Some("Contoso".to_string()), service: Some("Dnscache".to_string()), ..subject() };
    // A signer pin cannot be shown for a signature that was not checked, or
    // whose state does not say "trusted".
    let unchecked = AppIdentity { signature: r13_model::SignatureState::Unknown, ..signed.clone() };
    assert_eq!(
        book.issue(IssueRequest { app: unchecked, subject: full.clone(), ..request(2, 2) }, &capabilities(),),
        Err(PromptError::SubjectNotForApp(SubjectMismatch::Signer))
    );
    book.issue(IssueRequest { app: signed, subject: full, ..request(2, 2) }, &capabilities()).unwrap();
}

#[test]
fn a_known_nonce_is_refused() {
    let mut book = PromptBook::new();
    let first = issue(&mut book, 1, 1);
    // Live.
    assert_eq!(book.issue(request(2, 1), &capabilities()), Err(PromptError::NonceReused));
    assert_eq!(book.issue(request(1, 1), &capabilities()), Err(PromptError::NonceReused));
    assert_eq!(book.len(), 1);
    // Used.
    book.validate(&answer(&first), NOW, VERSION).unwrap();
    assert_eq!(book.issue(request(2, 1), &capabilities()), Err(PromptError::NonceReused));
    // Expired.
    issue(&mut book, 3, 3);
    assert_eq!(book.sweep(EXPIRES).len(), 1);
    assert_eq!(book.issue(request(4, 3), &capabilities()), Err(PromptError::NonceReused));
    // Replaced.
    issue(&mut book, 5, 5);
    issue(&mut book, 5, 6);
    assert_eq!(book.issue(request(7, 5), &capabilities()), Err(PromptError::NonceReused));
    // Withdrawn.
    assert!(book.withdraw(5));
    assert_eq!(book.issue(request(8, 6), &capabilities()), Err(PromptError::NonceReused));
    // Burned by an altered answer.
    let burned = issue(&mut book, 9, 9);
    let altered = DecisionCommand { seq: 10, ..answer(&burned) };
    assert_eq!(code(book.validate(&altered, NOW, VERSION)), IpcErrorCode::Mismatch);
    assert_eq!(book.issue(request(11, 9), &capabilities()), Err(PromptError::NonceReused));
    assert!(book.is_empty());
}

#[test]
fn dead_nonces_are_remembered_up_to_the_memory_size() {
    let mut book = PromptBook::new();
    // Nonce i dies when prompt i + 1 replaces prompt i for the same record.
    for index in 0..=RETIRED_NONCE_MEMORY as u64 {
        issue(&mut book, 1, index);
    }
    assert_eq!(book.retired_order.len(), RETIRED_NONCE_MEMORY);
    assert_eq!(book.retired.len(), RETIRED_NONCE_MEMORY);
    // All of them are still refused; nothing has been forgotten yet.
    assert_eq!(book.issue(request(2, 0), &capabilities()), Err(PromptError::NonceReused));
    assert_eq!(book.issue(request(2, RETIRED_NONCE_MEMORY as u64 - 1), &capabilities()), Err(PromptError::NonceReused));
    // One more death pushes the oldest out of the memory.
    issue(&mut book, 1, RETIRED_NONCE_MEMORY as u64 + 1);
    assert_eq!(book.retired_order.len(), RETIRED_NONCE_MEMORY);
    assert_eq!(book.retired.len(), RETIRED_NONCE_MEMORY);
    assert_eq!(book.issue(request(2, 1), &capabilities()), Err(PromptError::NonceReused));
    book.issue(request(2, 0), &capabilities()).expect("the oldest dead nonce was forgotten");
}

#[test]
fn a_new_prompt_for_the_same_record_replaces_the_old_one() {
    let mut book = PromptBook::new();
    let old = issue(&mut book, 5, 1);
    let other = issue(&mut book, 6, 2);
    let new = issue(&mut book, 5, 3);
    assert_eq!(book.len(), 2);

    assert_eq!(code(book.validate(&answer(&old), NOW, VERSION)), IpcErrorCode::Replay);
    assert_eq!(book.validate(&answer(&new), NOW, VERSION).unwrap().seq, 5);
    assert_eq!(book.validate(&answer(&other), NOW, VERSION).unwrap().seq, 6);
    // A replaced prompt is not an unanswered one.
    assert_eq!(book.sweep(EXPIRES), Vec::new());
}

#[test]
fn the_oldest_prompt_is_evicted_at_capacity() {
    let mut book = PromptBook::new();
    let prompts: Vec<Prompt> =
        (0..MAX_LIVE_PROMPTS as u64).map(|index| book.issue(holding(index, index), &capabilities()).unwrap()).collect();
    assert_eq!(book.len(), MAX_LIVE_PROMPTS);
    assert_eq!(book.sweep(NOW), Vec::new());

    let extra = issue(&mut book, 5_000, 5_000);
    assert_eq!(book.len(), MAX_LIVE_PROMPTS);

    // The oldest is gone: its answer is a replay and it is reported once.
    assert_eq!(code(book.validate(&answer(&prompts[0]), NOW, VERSION)), IpcErrorCode::Replay);
    assert_eq!(book.sweep(NOW), vec![unanswered(0, Decision::Deny, PromptEnd::Evicted)]);
    assert_eq!(book.sweep(NOW), Vec::new());

    // Everything else, including the second oldest and the newcomer, still works.
    assert_eq!(book.validate(&answer(&prompts[1]), NOW, VERSION).unwrap().seq, 1);
    assert_eq!(book.validate(&answer(&prompts[MAX_LIVE_PROMPTS - 1]), NOW, VERSION).unwrap().seq, 1023);
    assert_eq!(book.validate(&answer(&extra), NOW, VERSION).unwrap().seq, 5_000);
    assert_eq!(book.len(), MAX_LIVE_PROMPTS - 3);

    // Replacing a prompt at capacity does not evict anybody.
    for index in 0..3 {
        issue(&mut book, 6_000 + index, 6_000 + index);
    }
    assert_eq!(book.len(), MAX_LIVE_PROMPTS);
    issue(&mut book, 6_000, 7_000);
    assert_eq!(book.len(), MAX_LIVE_PROMPTS);
    assert_eq!(book.sweep(NOW), Vec::new());
}

#[test]
fn issue_refuses_when_too_many_endings_are_uncollected() {
    let mut book = PromptBook::new();
    // Fill the book, then keep issuing: every further prompt evicts one.
    for index in 0..(MAX_LIVE_PROMPTS + MAX_UNREPORTED) as u64 {
        issue(&mut book, index, index);
    }
    assert_eq!(book.unreported.len(), MAX_UNREPORTED);
    assert_eq!(book.issue(request(9_000, 9_000), &capabilities()), Err(PromptError::SweepOverdue));
    assert_eq!(book.len(), MAX_LIVE_PROMPTS);

    // Validation still works and can only add what was live: the list stays bounded.
    assert!(book.sweep(NOW - 1).len() == MAX_UNREPORTED);
    for index in 0..MAX_UNREPORTED as u64 {
        issue(&mut book, 10_000 + index, 10_000 + index);
    }
    assert_eq!(book.unreported.len(), MAX_UNREPORTED);
    let late = DecisionCommand { nonce: nonce(10_000), ..answer(&request_prompt(10_000)) };
    assert_eq!(code(book.validate(&late, EXPIRES, VERSION)), IpcErrorCode::Expired);
    assert_eq!(book.unreported.len(), MAX_UNREPORTED + 1);
    assert!(book.unreported.len() <= MAX_UNREPORTED + MAX_LIVE_PROMPTS);

    // After a sweep prompts can be issued again.
    let ended = book.sweep(EXPIRES);
    assert_eq!(ended.len(), MAX_UNREPORTED + MAX_LIVE_PROMPTS);
    assert!(book.is_empty());
    issue(&mut book, 9_000, 9_000);
}

/// The prompt `request(seq, seq)` would produce, without a book.
fn request_prompt(seq: u64) -> Prompt {
    PromptBook::new().issue(request(seq, seq), &capabilities()).unwrap()
}

// ------------------------------------------------------------- validate

#[test]
fn a_valid_answer_is_accepted_once() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    for (index, offer) in prompt.offers.clone().iter().enumerate() {
        let prompt = if index == 0 { prompt.clone() } else { issue(&mut book, 41, 100 + index as u64) };
        let command = answer_with(&prompt, offer);
        assert_eq!(
            book.validate(&command, NOW, VERSION),
            Ok(ValidatedDecision {
                seq: 41,
                subject: subject(),
                capability: offer.capability,
                decision: offer.decision,
                term: offer.term.clone(),
                timing: PromptTiming::After,
                app_path_class: PathClass::Temp,
            })
        );
        // Replay of the very same, valid answer.
        let replay = book.validate(&command, NOW, VERSION).unwrap_err();
        assert_eq!(replay.code, IpcErrorCode::Replay);
        assert!(!replay.message.contains(&prompt.nonce));
        assert!(book.is_empty());
    }
    // Accepted answers are not "unanswered".
    assert_eq!(book.sweep(EXPIRES), Vec::new());
}

#[test]
fn validated_decision_becomes_a_rule_request() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    let validated = book.validate(&answer_with(&prompt, &prompt.offers[3]), NOW, VERSION).unwrap();
    assert_eq!(
        validated.new_rule(Some("from prompt".to_string())),
        NewRule {
            subject: subject(),
            capability: Capability::Net,
            decision: Decision::Deny,
            term: Term::Until { utc_ms: NOW + 3_600_000 },
            origin_seq: Some(41),
            note: Some("from prompt".to_string()),
        }
    );
}

#[test]
fn unknown_nonces_are_replays() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 1, 1);
    let guesses = [
        nonce(2),
        String::new(),
        prompt.nonce[..prompt.nonce.len() - 1].to_string(),
        format!("{}0", prompt.nonce),
        prompt.nonce.to_uppercase(),
        "x".repeat(MAX_NONCE_BYTES + 1),
        "x".repeat(1 << 20),
    ];
    for guess in guesses {
        let command = DecisionCommand { nonce: guess, ..answer(&prompt) };
        assert_eq!(code(book.validate(&command, NOW, VERSION)), IpcErrorCode::Replay);
    }
    // Wrong guesses cost the real prompt nothing.
    assert!(book.validate(&answer(&prompt), NOW, VERSION).is_ok());
    assert_eq!(code(PromptBook::new().validate(&answer(&prompt), NOW, VERSION)), IpcErrorCode::Replay);
}

#[test]
fn an_answer_at_or_after_expiry_is_refused_and_the_prompt_is_gone() {
    // One millisecond before expiry is in time.
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 1, 1);
    assert!(book.validate(&answer(&prompt), EXPIRES - 1, VERSION).is_ok());

    for late in [EXPIRES, EXPIRES + 1, i64::MAX] {
        let mut book = PromptBook::new();
        let prompt = book.issue(holding(1, 1), &capabilities()).unwrap();
        assert_eq!(code(book.validate(&answer(&prompt), late, VERSION)), IpcErrorCode::Expired);
        assert!(book.is_empty());
        // Gone for good: even if the clock jumps back, the answer is a replay.
        assert_eq!(code(book.validate(&answer(&prompt), NOW, VERSION)), IpcErrorCode::Replay);
        // The timeout decision is reported exactly once.
        assert_eq!(book.sweep(NOW), vec![unanswered(1, Decision::Deny, PromptEnd::Expired)]);
        assert_eq!(book.sweep(late), Vec::new());
    }
}

#[test]
fn an_answer_for_another_record_is_a_mismatch_and_burns_the_nonce() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    let other = issue(&mut book, 42, 2);
    // The nonce of prompt 41 presented for record 42.
    let altered = DecisionCommand { seq: 42, ..answer(&prompt) };
    assert_eq!(code(book.validate(&altered, NOW, VERSION)), IpcErrorCode::Mismatch);
    // Fail closed: the honest answer no longer works either.
    assert_eq!(code(book.validate(&answer(&prompt), NOW, VERSION)), IpcErrorCode::Replay);
    // The other prompt is untouched.
    assert!(book.validate(&answer(&other), NOW, VERSION).is_ok());
    assert_eq!(book.sweep(NOW), vec![unanswered(41, Decision::Ask, PromptEnd::Rejected)]);
}

#[test]
fn an_answer_with_a_different_subject_is_a_mismatch_and_burns_the_nonce() {
    let key = AppKey::from_path(APP);
    let altered_subjects = [
        SubjectMatch::pinned(AppKey::from_path(r"C:\Windows\System32\cmd.exe"), Some(hash('a'))),
        SubjectMatch::pinned(key.clone(), None), // broader: would cover any content at that path
        SubjectMatch::pinned(key.clone(), Some(hash('b'))),
        SubjectMatch { signer: Some("Contoso".to_string()), ..subject() },
        SubjectMatch { service: Some("Dnscache".to_string()), ..subject() },
        SubjectMatch { app: AppKey(APP.to_string()), ..subject() }, // same path, not normalised
    ];
    for altered in altered_subjects {
        let mut book = PromptBook::new();
        let prompt = issue(&mut book, 41, 1);
        let command = DecisionCommand { subject: altered, ..answer(&prompt) };
        assert_eq!(code(book.validate(&command, NOW, VERSION)), IpcErrorCode::Mismatch);
        assert_eq!(code(book.validate(&answer(&prompt), NOW, VERSION)), IpcErrorCode::Replay);
        assert_eq!(book.sweep(NOW), vec![unanswered(41, Decision::Ask, PromptEnd::Rejected)]);
    }
}

#[test]
fn a_choice_that_was_not_offered_is_refused_and_burns_the_nonce() {
    // Offered: ClipRead Allow Forever / ClipRead Allow UntilReboot(boot-a) /
    //          Net Deny Forever / Net Deny Until(NOW + 1 h).
    let not_offered = [
        // A term that was not offered for this capability and decision.
        (Capability::ClipRead, Decision::Allow, Term::Until { utc_ms: NOW + 3_600_000 }),
        (Capability::Net, Decision::Deny, Term::UntilReboot { boot: boot() }),
        // An offered term, changed slightly.
        (Capability::Net, Decision::Deny, Term::Until { utc_ms: NOW + 3_600_001 }),
        (Capability::ClipRead, Decision::Allow, Term::UntilReboot { boot: BootId("boot-b".to_string()) }),
        // The decision flipped.
        (Capability::Net, Decision::Allow, Term::Forever),
        (Capability::ClipRead, Decision::Deny, Term::Forever),
        (Capability::ClipRead, Decision::Ask, Term::Forever),
        // Another capability.
        (Capability::Screen, Decision::Allow, Term::Forever),
        (Capability::KbdHook, Decision::Deny, Term::Forever),
    ];
    for (capability, decision, term) in not_offered {
        let mut book = PromptBook::new();
        let prompt = issue(&mut book, 41, 1);
        let command = DecisionCommand { capability, decision, term, ..answer(&prompt) };
        assert_eq!(code(book.validate(&command, NOW, VERSION)), IpcErrorCode::NotOffered, "{command:?}");
        assert_eq!(code(book.validate(&answer(&prompt), NOW, VERSION)), IpcErrorCode::Replay);
        assert_eq!(book.sweep(NOW), vec![unanswered(41, Decision::Ask, PromptEnd::Rejected)]);
    }
}

#[test]
fn a_stale_policy_version_keeps_the_prompt_for_a_retry() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    // The policy moved on to version 8 after the prompt was issued at 7.
    let current = VERSION + 1;
    for _ in 0..3 {
        assert_eq!(code(book.validate(&answer(&prompt), NOW, current)), IpcErrorCode::StalePolicy);
        assert_eq!(book.len(), 1);
    }
    // A version from the future is just as stale.
    let ahead = DecisionCommand { policy_version: current + 1, ..answer(&prompt) };
    assert_eq!(code(book.validate(&ahead, NOW, current)), IpcErrorCode::StalePolicy);

    // The UI refreshes and answers again with the same nonce.
    let refreshed = DecisionCommand { policy_version: current, ..answer(&prompt) };
    assert_eq!(book.validate(&refreshed, NOW + 1_000, current).unwrap().seq, 41);
    assert_eq!(code(book.validate(&refreshed, NOW + 1_000, current)), IpcErrorCode::Replay);
    assert_eq!(book.sweep(EXPIRES), Vec::new());
}

#[test]
fn a_stale_answer_does_not_outlive_the_prompt() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    assert_eq!(code(book.validate(&answer(&prompt), NOW, VERSION + 1)), IpcErrorCode::StalePolicy);
    let refreshed = DecisionCommand { policy_version: VERSION + 1, ..answer(&prompt) };
    assert_eq!(code(book.validate(&refreshed, EXPIRES, VERSION + 1)), IpcErrorCode::Expired);
}

#[test]
fn checks_run_in_the_documented_order() {
    // A command that is wrong in every way at once: each fix reveals the next check.
    let wrong_everything = |prompt: &Prompt| DecisionCommand {
        seq: prompt.seq + 1,
        nonce: prompt.nonce.clone(),
        policy_version: VERSION + 1,
        subject: SubjectMatch::pinned(AppKey::from_path(APP), None),
        capability: Capability::Screen,
        decision: Decision::Allow,
        term: Term::Forever,
    };
    let run = |fix: fn(DecisionCommand, &Prompt) -> DecisionCommand, now: i64| {
        let mut book = PromptBook::new();
        let prompt = issue(&mut book, 41, 1);
        let command = fix(wrong_everything(&prompt), &prompt);
        (book.validate(&command, now, VERSION).unwrap_err(), book.len())
    };

    // 1. Unknown nonce beats everything, and touches nothing.
    let (error, live) = run(|command, _| DecisionCommand { nonce: nonce(2), ..command }, EXPIRES);
    assert_eq!((error.code, live), (IpcErrorCode::Replay, 1));
    // 2. Expiry beats the content checks.
    let (error, live) = run(|command, _| command, EXPIRES);
    assert_eq!((error.code, live), (IpcErrorCode::Expired, 0));
    // 3. The sequence number.
    let (error, live) = run(|command, _| command, NOW);
    assert_eq!((error.code, live), (IpcErrorCode::Mismatch, 0));
    assert!(error.message.contains("sequence"));
    // 4. The subject.
    let (error, live) = run(|command, prompt| DecisionCommand { seq: prompt.seq, ..command }, NOW);
    assert_eq!((error.code, live), (IpcErrorCode::Mismatch, 0));
    assert!(error.message.contains("subject"));
    // 5. The offer.
    let (error, live) =
        run(|command, prompt| DecisionCommand { seq: prompt.seq, subject: prompt.subject.clone(), ..command }, NOW);
    assert_eq!((error.code, live), (IpcErrorCode::NotOffered, 0));
    // 6. The policy version, last, and the only one that keeps the prompt.
    let (error, live) =
        run(|command, prompt| DecisionCommand { policy_version: command.policy_version, ..answer(prompt) }, NOW);
    assert_eq!((error.code, live), (IpcErrorCode::StalePolicy, 1));
}

#[test]
fn a_refusing_gate_keeps_the_prompt_and_an_accepting_gate_consumes_it() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    let command = answer_with(&prompt, &prompt.offers[2]);
    let needs_elevation = refusal(IpcErrorCode::ElevationRequired, "weakening needs elevation in strict mode");

    // Refused twice: the error is passed on and the prompt stays open.
    let mut shown_to_gate = Vec::new();
    for _ in 0..2 {
        let result = book.validate_with(&command, NOW, VERSION, |decision| {
            shown_to_gate.push(decision.clone());
            Err(needs_elevation.clone())
        });
        assert_eq!(result, Err(needs_elevation.clone()));
        assert_eq!(book.len(), 1);
    }
    assert_eq!(book.sweep(NOW), Vec::new());

    // The retry (over the elevated path) with the same nonce is accepted, once.
    let accepted = book.validate_with(&command, NOW + 5, VERSION, |_| Ok(())).unwrap();
    assert_eq!((accepted.seq, accepted.capability, accepted.decision), (41, Capability::Net, Decision::Deny));
    // The gate saw exactly the decision that was then accepted.
    assert_eq!(shown_to_gate, vec![accepted.clone(), accepted]);
    assert!(book.is_empty());
    let replay = book.validate_with(&command, NOW + 5, VERSION, |_| panic!("no gate for a replay"));
    assert_eq!(code(replay), IpcErrorCode::Replay);
}

#[test]
fn the_gate_is_not_consulted_for_answers_the_book_refuses() {
    let calls = std::cell::Cell::new(0_u32);
    let gate = |_: &ValidatedDecision| {
        calls.set(calls.get() + 1);
        Ok(())
    };
    type Alter = fn(&Prompt) -> DecisionCommand;
    let refused: [(Alter, i64, IpcErrorCode); 6] = [
        (|prompt| DecisionCommand { nonce: nonce(99), ..answer(prompt) }, NOW, IpcErrorCode::Replay),
        (|prompt| answer(prompt), EXPIRES, IpcErrorCode::Expired),
        (|prompt| DecisionCommand { seq: 7, ..answer(prompt) }, NOW, IpcErrorCode::Mismatch),
        (
            |prompt| DecisionCommand { subject: SubjectMatch::pinned(AppKey::from_path(APP), None), ..answer(prompt) },
            NOW,
            IpcErrorCode::Mismatch,
        ),
        (
            |prompt| DecisionCommand { term: Term::Until { utc_ms: NOW + 1 }, ..answer(prompt) },
            NOW,
            IpcErrorCode::NotOffered,
        ),
        (|prompt| DecisionCommand { policy_version: VERSION - 1, ..answer(prompt) }, NOW, IpcErrorCode::StalePolicy),
    ];
    for (alter, now, expected) in refused {
        let mut book = PromptBook::new();
        let prompt = issue(&mut book, 41, 1);
        assert_eq!(code(book.validate_with(&alter(&prompt), now, VERSION, gate)), expected);
    }
    assert_eq!(calls.get(), 0);

    // And it is consulted exactly once for an answer that passes.
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    assert!(book.validate_with(&answer(&prompt), NOW, VERSION, gate).is_ok());
    assert_eq!(calls.get(), 1);
}

#[test]
fn a_gate_refusal_does_not_outlive_the_prompt() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    let refuse = |_: &ValidatedDecision| Err(refusal(IpcErrorCode::ElevationRequired, "no"));
    assert_eq!(
        code(book.validate_with(&answer(&prompt), EXPIRES - 1, VERSION, refuse)),
        IpcErrorCode::ElevationRequired
    );
    // Still unanswered when the time is up: it expires like any other prompt.
    assert_eq!(book.sweep(EXPIRES), vec![unanswered(41, Decision::Ask, PromptEnd::Expired)]);
    assert_eq!(code(book.validate(&answer(&prompt), EXPIRES, VERSION)), IpcErrorCode::Replay);
}

// ------------------------------------------------------- sweep / withdraw

#[test]
fn sweep_reports_expired_prompts_with_their_timeout_decision() {
    let mut book = PromptBook::new();
    let short = IssueRequest { ttl_ms: 1_000, ..holding(1, 1) };
    let medium = IssueRequest { ttl_ms: 5_000, on_timeout: Decision::Ask, ..request(2, 2) };
    let long = IssueRequest { ttl_ms: 60_000, ..holding(3, 3) };
    let short = book.issue(short, &capabilities()).unwrap();
    book.issue(medium, &capabilities()).unwrap();
    let long = book.issue(long, &capabilities()).unwrap();

    assert_eq!(book.sweep(NOW + 999), Vec::new());
    assert_eq!(book.len(), 3);
    assert_eq!(book.sweep(NOW + 1_000), vec![unanswered(1, Decision::Deny, PromptEnd::Expired)]);
    assert_eq!(book.len(), 2);
    assert_eq!(code(book.validate(&answer(&short), NOW, VERSION)), IpcErrorCode::Replay);

    // The long prompt is still answerable after the others are gone.
    assert_eq!(book.sweep(NOW + 59_999), vec![unanswered(2, Decision::Ask, PromptEnd::Expired)]);
    assert!(book.validate(&answer(&long), NOW + 59_999, VERSION).is_ok());
    assert_eq!(book.sweep(i64::MAX), Vec::new());
    assert!(book.is_empty());
}

#[test]
fn sweep_reports_several_endings_in_the_order_they_happened() {
    let mut book = PromptBook::new();
    let first = issue(&mut book, 1, 1);
    issue(&mut book, 2, 2);
    let third = issue(&mut book, 3, 3);
    issue(&mut book, 4, 4);

    let altered = DecisionCommand { capability: Capability::Screen, ..answer(&third) };
    assert_eq!(code(book.validate(&altered, NOW, VERSION)), IpcErrorCode::NotOffered);
    assert_eq!(code(book.validate(&answer(&first), EXPIRES, VERSION)), IpcErrorCode::Expired);
    assert_eq!(
        book.sweep(EXPIRES),
        vec![
            unanswered(3, Decision::Ask, PromptEnd::Rejected),
            unanswered(1, Decision::Ask, PromptEnd::Expired),
            unanswered(2, Decision::Ask, PromptEnd::Expired),
            unanswered(4, Decision::Ask, PromptEnd::Expired),
        ]
    );
    assert_eq!(book.sweep(EXPIRES), Vec::new());
}

#[test]
fn a_reissued_record_is_not_reported_as_unanswered() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    let altered = DecisionCommand { seq: 0, ..answer(&prompt) };
    assert_eq!(code(book.validate(&altered, NOW, VERSION)), IpcErrorCode::Mismatch);
    // The service asks again before it swept: the question is open, not timed out.
    let again = issue(&mut book, 41, 2);
    assert_eq!(book.sweep(NOW), Vec::new());
    assert!(book.validate(&answer(&again), NOW, VERSION).is_ok());
}

#[test]
fn withdraw_removes_the_prompt_silently() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 41, 1);
    issue(&mut book, 42, 2);
    assert!(book.withdraw(41));
    assert!(!book.withdraw(41));
    assert!(!book.withdraw(99));
    assert_eq!(book.len(), 1);
    assert_eq!(code(book.validate(&answer(&prompt), NOW, VERSION)), IpcErrorCode::Replay);
    assert_eq!(book.sweep(EXPIRES), vec![unanswered(42, Decision::Ask, PromptEnd::Expired)]);
}

// -------------------------------------------------------------- closing

/// Every reason of the model, matched without a wildcard so that a new
/// variant does not compile until it is listed here.
fn every_closed_reason() -> [PromptClosedReason; 5] {
    let all = [
        PromptClosedReason::Answered,
        PromptClosedReason::Expired,
        PromptClosedReason::Withdrawn,
        PromptClosedReason::Evicted,
        PromptClosedReason::Rejected,
    ];
    for reason in all {
        match reason {
            PromptClosedReason::Answered
            | PromptClosedReason::Expired
            | PromptClosedReason::Withdrawn
            | PromptClosedReason::Evicted
            | PromptClosedReason::Rejected => {}
        }
    }
    all
}

#[test]
fn every_ending_maps_to_its_own_closed_reason_and_back() {
    let reasons: Vec<PromptClosedReason> = PromptEnd::ALL.iter().map(|end| end.closed_reason()).collect();
    let distinct: HashSet<PromptClosedReason> = reasons.iter().copied().collect();
    assert_eq!(distinct.len(), PromptEnd::ALL.len(), "two endings share a reason");
    for reason in every_closed_reason() {
        assert!(reasons.contains(&reason), "no ending maps to {reason:?}");
    }
    // The names agree, so the table in the module documentation is literal.
    for end in PromptEnd::ALL {
        let wire = serde_json::to_value(end.closed_reason()).unwrap();
        assert_eq!(wire.as_str().unwrap(), format!("{end:?}").to_lowercase(), "{end:?}");
    }
}

#[test]
fn the_closing_message_has_the_wire_shape_of_the_model() {
    let json = serde_json::to_value(PromptEnd::Rejected.closed_message(9)).unwrap();
    assert_eq!(json, serde_json::json!({"type": "prompt_closed", "seq": 9, "reason": "rejected"}));
    let ended = unanswered(41, Decision::Deny, PromptEnd::Evicted);
    assert_eq!(ended.closed_message(), ServerMessage::PromptClosed { seq: 41, reason: PromptClosedReason::Evicted });
}

#[test]
fn the_timeout_decision_applies_exactly_to_the_endings_without_an_answer() {
    let applies: Vec<PromptEnd> = PromptEnd::ALL.into_iter().filter(|end| end.timeout_applies()).collect();
    assert_eq!(applies, vec![PromptEnd::Expired, PromptEnd::Evicted, PromptEnd::Rejected]);
}

#[test]
fn every_way_a_prompt_ends_yields_exactly_one_closing_message() {
    let mut book = PromptBook::new();
    let mut issued: HashSet<u64> = HashSet::new();
    let mut pushed: Vec<ServerMessage> = Vec::new();
    let mut ask = |book: &mut PromptBook, seq: u64, nonce_index: u64| {
        issued.insert(seq);
        issue(book, seq, nonce_index)
    };

    // Record 1 is answered.
    let first = ask(&mut book, 1, 1);
    let accepted = book.validate(&answer(&first), NOW, VERSION).unwrap();
    pushed.push(PromptEnd::Answered.closed_message(accepted.seq));
    // Record 2 is withdrawn.
    ask(&mut book, 2, 2);
    assert!(book.withdraw(2));
    pushed.push(PromptEnd::Withdrawn.closed_message(2));
    // Record 3 receives a tampered answer.
    let third = ask(&mut book, 3, 3);
    let altered = DecisionCommand { seq: 99, ..answer(&third) };
    assert_eq!(code(book.validate(&altered, NOW, VERSION)), IpcErrorCode::Mismatch);
    // Record 4 is asked twice: the first prompt is replaced, which is not a
    // closing, and the replacement is then the oldest live prompt.
    ask(&mut book, 4, 4);
    ask(&mut book, 4, 5);
    // Fill the book; one more prompt evicts record 4.
    for seq in 10..(10 + MAX_LIVE_PROMPTS as u64) {
        ask(&mut book, seq, seq);
    }
    assert_eq!(book.len(), MAX_LIVE_PROMPTS);
    // Everything still open expires.
    for ended in book.sweep(EXPIRES) {
        assert!(ended.cause.timeout_applies(), "{ended:?}");
        pushed.push(ended.closed_message());
    }
    assert!(book.is_empty());

    // Every record that was asked about is closed exactly once.
    let mut closed: Vec<u64> = pushed
        .iter()
        .map(|message| match message {
            ServerMessage::PromptClosed { seq, .. } => *seq,
            other => panic!("not a closing: {other:?}"),
        })
        .collect();
    closed.sort_unstable();
    let mut expected: Vec<u64> = issued.into_iter().collect();
    expected.sort_unstable();
    assert_eq!(closed, expected);
    // And every reason occurred.
    let reason_of = |seq: u64| {
        pushed.iter().find_map(|message| match message {
            ServerMessage::PromptClosed { seq: s, reason } if *s == seq => Some(*reason),
            _ => None,
        })
    };
    assert_eq!(reason_of(1), Some(PromptClosedReason::Answered));
    assert_eq!(reason_of(2), Some(PromptClosedReason::Withdrawn));
    assert_eq!(reason_of(3), Some(PromptClosedReason::Rejected));
    assert_eq!(reason_of(4), Some(PromptClosedReason::Evicted));
    assert_eq!(reason_of(10), Some(PromptClosedReason::Expired));
}

// ----------------------------------------------------------------- misc

#[test]
fn debug_output_does_not_contain_nonces() {
    let mut book = PromptBook::new();
    let prompt = issue(&mut book, 1, 1);
    issue(&mut book, 1, 2); // retires the first nonce
    let text = format!("{book:?}");
    assert!(!text.contains(&prompt.nonce) && !text.contains(&nonce(2)), "{text}");
    assert!(text.contains("live: 1") && text.contains("retired_nonces: 1"), "{text}");
}

#[test]
fn nonce_comparison_is_exact() {
    assert!(nonce_eq("abc", "abc"));
    assert!(nonce_eq("", ""));
    assert!(!nonce_eq("abc", "abd"));
    assert!(!nonce_eq("abc", "ab"));
    assert!(!nonce_eq("abc", "Abc"));
    assert!(!nonce_eq("abc", "bbc"));
}

#[test]
fn errors_have_messages() {
    let errors = [
        PromptError::TimeoutWouldAllow,
        PromptError::TimeoutDenyNotEnforceable { capability: Capability::Screen, enforcement: Enforcement::None },
        PromptError::TtlOutOfRange { ttl_ms: 5 },
        PromptError::ClockOutOfRange,
        PromptError::BadNonce { len: 3 },
        PromptError::NonceReused,
        PromptError::NoOffers,
        PromptError::TooManyOffers { count: 17 },
        PromptError::DuplicateOffer { index: 1 },
        PromptError::OfferEndsBeforePrompt { index: 0 },
        PromptError::DenyNotEnforceable { capability: Capability::ClipRead, enforcement: Enforcement::Warn },
        PromptError::TooManyWithheld { count: 17 },
        PromptError::UnknownWithheldReason { index: 0 },
        PromptError::WithheldIsOffered { index: 0 },
        PromptError::DuplicateWithheld { index: 1 },
        PromptError::InvalidRule(PolicyError::TermForAnotherBoot),
        PromptError::SubjectNotForApp(SubjectMismatch::Content),
        PromptError::SweepOverdue,
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
    }
    let deny = PromptError::DenyNotEnforceable { capability: Capability::ClipRead, enforcement: Enforcement::Warn };
    assert!(deny.to_string().contains("clip.read"));
}
