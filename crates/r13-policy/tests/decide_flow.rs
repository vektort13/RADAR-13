//! The crate used the way the service is meant to use it, through the public
//! API only: frames in, an authorized and validated decision, a rule, a
//! verdict, frames out.

use r13_model::{
    Actor, AppIdentity, AppKey, BootId, Capability, CapabilityStatus, ClientMessage, Decision, DecisionCommand,
    Enforcement, IpcError, IpcErrorCode, Mode, Offer, PathClass, PolicyChange, Prompt, PromptClosedReason,
    PromptTiming, RuleId, ServerMessage, SourceId, SubjectMatch, Term, VerdictReason,
};
use r13_policy::frame::FrameDecoder;
use r13_policy::prompts::IssueRequest;
use r13_policy::{
    PolicyAction, PolicyStore, PromptBook, PromptEnd, added_rule_id, authorize, decode, decode_client_message, encode,
};

/// 2026-12-06T00:00:00Z.
const NOW: i64 = 1_796_515_200_000;
const APP_PATH: &str = r"C:\Users\me\AppData\Local\Temp\grabber.exe";
const HASH: &str = "3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855e";

fn boot() -> BootId {
    BootId("boot-2026-12-06".to_string())
}

fn user() -> Actor {
    Actor { sid: "S-1-5-21-1-2-3-1001".to_string(), session: 1, elevated: false }
}

fn admin() -> Actor {
    Actor { elevated: true, ..user() }
}

/// The verdict for a process of [`user`]'s account: the rules the user
/// created without elevation reach it (user scope), and so do the
/// administrator's (machine scope).
fn evaluate_as_user(
    store: &PolicyStore,
    app: &AppIdentity,
    capability: Capability,
    now: i64,
    boot: &BootId,
    enforcement: Enforcement,
) -> r13_model::Verdict {
    store.evaluate_for(app, Some(&user().sid), capability, now, boot, enforcement)
}

fn app() -> AppIdentity {
    AppIdentity { sha256: Some(HASH.to_string()), ..AppIdentity::from_path_only(APP_PATH, PathClass::Temp) }
}

fn capabilities() -> Vec<CapabilityStatus> {
    vec![
        CapabilityStatus {
            capability: Capability::ClipRead,
            enforcement: Enforcement::Warn,
            sources: vec![SourceId::Win32kClipboard],
        },
        CapabilityStatus {
            capability: Capability::Net,
            enforcement: Enforcement::PreventBefore,
            sources: vec![SourceId::Wfp],
        },
    ]
}

/// The service side of one connection: everything a `Decide` touches.
struct Service {
    store: PolicyStore,
    prompts: PromptBook,
    journal: Vec<PolicyChange>,
    /// Messages pushed to every client (here: `PromptClosed` only).
    pushed: Vec<ServerMessage>,
}

impl Service {
    fn new(mode: Mode) -> Self {
        Self { store: PolicyStore::new(mode), prompts: PromptBook::new(), journal: Vec::new(), pushed: Vec::new() }
    }

    /// The periodic work: prompts that ended unanswered are closed on every
    /// client, and their timeout decisions returned.
    fn tick(&mut self, now: i64) -> Vec<(u64, Decision)> {
        let mut timeouts = Vec::new();
        for ended in self.prompts.sweep(now) {
            self.pushed.push(ended.closed_message());
            timeouts.push((ended.seq, ended.on_timeout));
        }
        timeouts
    }

    /// The program behind record `seq` exited: the question is taken back.
    fn withdraw(&mut self, seq: u64) {
        if self.prompts.withdraw(seq) {
            self.pushed.push(PromptEnd::Withdrawn.closed_message(seq));
        }
    }

    /// Issues the "this program read the clipboard" prompt for record `seq`.
    fn ask(&mut self, seq: u64, nonce: &str) -> Prompt {
        let request = IssueRequest {
            seq,
            nonce: nonce.to_string(),
            now_utc_ms: NOW,
            ttl_ms: 60_000,
            policy_version: self.store.version(),
            timing: PromptTiming::After,
            capability: Capability::ClipRead,
            app: app(),
            subject: SubjectMatch::pinned(AppKey::from_path(APP_PATH), Some(HASH.to_string())),
            risk: None,
            offers: vec![
                Offer { capability: Capability::ClipRead, decision: Decision::Allow, term: Term::Forever },
                Offer {
                    capability: Capability::ClipRead,
                    decision: Decision::Allow,
                    term: Term::UntilReboot { boot: boot() },
                },
                Offer { capability: Capability::Net, decision: Decision::Deny, term: Term::Forever },
            ],
            on_timeout: Decision::Ask,
        };
        self.prompts.issue(request, &capabilities()).expect("prompt issued")
    }

    /// Handles one frame body from a client whose token gave `actor`.
    fn handle(&mut self, actor: &Actor, body: &[u8]) -> ServerMessage {
        let message = match decode_client_message(body) {
            Ok(message) => message,
            Err(error) => {
                let error = IpcError { code: error.ipc_code(), message: error.to_string() };
                return ServerMessage::Error { request: None, error };
            }
        };
        match message {
            ClientMessage::Decide { request, command } => {
                let result = self.decide(actor, &command);
                ServerMessage::DecisionResult {
                    request,
                    policy_version: self.store.version(),
                    rule: result.as_ref().ok().copied(),
                    scope: result.as_ref().ok().map(|_| r13_policy::scope_for(actor)),
                    error: result.err(),
                }
            }
            ClientMessage::RevokeRule { request, rule, policy_version } => {
                let result = self.revoke(actor, rule, policy_version);
                ServerMessage::DecisionResult {
                    request,
                    policy_version: self.store.version(),
                    rule: None,
                    error: result.err(),
                    scope: None,
                }
            }
            _ => ServerMessage::Error {
                request: None,
                error: IpcError { code: IpcErrorCode::Internal, message: "not part of this test".to_string() },
            },
        }
    }

    fn decide(&mut self, actor: &Actor, command: &DecisionCommand) -> Result<RuleId, IpcError> {
        let store = &self.store;
        let decision = self.prompts.validate_with(command, NOW, store.version(), |decision| {
            let action =
                store.action_for_add_by(&decision.subject, decision.capability, decision.decision, actor, NOW, &boot());
            authorize(store.mode(), actor, &action)
                .map_err(|code| IpcError { code, message: "elevation required".to_string() })?;
            store
                .check_add_rule(&decision.new_rule(None), actor, NOW, &boot(), decision.app_path_class)
                .map_err(|error| IpcError { code: error.ipc_code(), message: error.to_string() })
        })?;
        // The nonce is consumed: the prompt is closed on every client.
        self.pushed.push(PromptEnd::Answered.closed_message(decision.seq));
        let changes = self
            .store
            .add_rule(decision.new_rule(None), actor, NOW, &boot(), decision.app_path_class)
            .map_err(|error| IpcError { code: error.ipc_code(), message: error.to_string() })?;
        let id = added_rule_id(&changes).expect("add_rule reports the new rule");
        self.journal.extend(changes);
        Ok(id)
    }

    fn revoke(&mut self, actor: &Actor, rule: RuleId, policy_version: u64) -> Result<(), IpcError> {
        let refuse = |code, message: &str| IpcError { code, message: message.to_string() };
        if policy_version != self.store.version() {
            return Err(refuse(IpcErrorCode::StalePolicy, "policy changed"));
        }
        let action =
            self.store.action_for_revoke(rule).ok_or_else(|| refuse(IpcErrorCode::UnknownReference, "no such rule"))?;
        authorize(self.store.mode(), actor, &action).map_err(|code| refuse(code, "elevation required"))?;
        let changes = self.store.revoke(rule, actor).map_err(|error| refuse(error.ipc_code(), &error.to_string()))?;
        self.journal.extend(changes);
        Ok(())
    }
}

/// What the UI sends: the answer to `prompt` choosing its offer `choice`.
fn decide_frame(prompt: &Prompt, choice: usize, request: u64) -> Vec<u8> {
    let offer = &prompt.offers[choice];
    let command = DecisionCommand {
        seq: prompt.seq,
        nonce: prompt.nonce.clone(),
        policy_version: prompt.policy_version,
        subject: prompt.subject.clone(),
        capability: offer.capability,
        decision: offer.decision,
        term: offer.term.clone(),
    };
    encode(&ClientMessage::Decide { request, command }).expect("the answer fits a frame")
}

/// Sends frames through a decoder to the service and returns its replies,
/// themselves passed through encode and decode.
fn exchange(service: &mut Service, actor: &Actor, frames: &[u8]) -> Vec<ServerMessage> {
    let mut decoder = FrameDecoder::new();
    let mut replies = Vec::new();
    for chunk in frames.chunks(7) {
        decoder.push(chunk);
        while let Some(body) = decoder.next_frame().expect("well-formed stream") {
            let reply = service.handle(actor, &body);
            let frame = encode(&reply).expect("the reply fits a frame");
            replies.push(decode::<ServerMessage>(&frame[4..]).expect("the reply decodes"));
        }
    }
    decoder.finish().expect("stream ends between frames");
    replies
}

fn result_of(reply: &ServerMessage) -> (Option<RuleId>, Option<IpcErrorCode>) {
    match reply {
        ServerMessage::DecisionResult { rule, error, .. } => (*rule, error.as_ref().map(|error| error.code)),
        other => panic!("DecisionResult expected, got {other:?}"),
    }
}

#[test]
fn ask_mode_answer_becomes_a_rule_and_changes_the_verdict() {
    let mut service = Service::new(Mode::Ask);
    let before = evaluate_as_user(&service.store, &app(), Capability::ClipRead, NOW, &boot(), Enforcement::Warn);
    assert_eq!((before.decision, before.reason), (Decision::Ask, VerdictReason::ModeDefault));

    let prompt = service.ask(100, "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OQ");
    let frame = decide_frame(&prompt, 0, 1);
    // The same frame twice in one stream: the second is a replay.
    let replies = exchange(&mut service, &user(), &[frame.clone(), frame].concat());
    assert_eq!(result_of(&replies[0]), (Some(RuleId(1)), None));
    assert_eq!(result_of(&replies[1]), (None, Some(IpcErrorCode::Replay)));

    let after = evaluate_as_user(&service.store, &app(), Capability::ClipRead, NOW, &boot(), Enforcement::Warn);
    assert_eq!((after.decision, after.rule, after.reason), (Decision::Allow, Some(RuleId(1)), VerdictReason::Rule));
    // New content at the same path does not inherit the trust.
    let replaced = AppIdentity { sha256: Some("0".repeat(64)), ..app() };
    let verdict = evaluate_as_user(&service.store, &replaced, Capability::ClipRead, NOW, &boot(), Enforcement::Warn);
    assert_eq!((verdict.decision, verdict.reason), (Decision::Ask, VerdictReason::ContentChanged));

    assert_eq!(service.journal.len(), 1);
    assert!(matches!(&service.journal[0], PolicyChange::RuleAdded { rule } if rule.origin_seq == Some(100)));
    assert!(service.prompts.sweep(NOW + 60_000).is_empty());
}

#[test]
fn strict_mode_sends_weakening_through_elevation_without_losing_the_prompt() {
    let mut service = Service::new(Mode::Strict);
    let prompt = service.ask(100, "c3RyaWN0LW1vZGUtbm9uY2UtMDAwMQ");

    // "Allow until reboot" from the plain UI: refused, nonce intact.
    let allow_until_reboot = decide_frame(&prompt, 1, 1);
    let replies = exchange(&mut service, &user(), &allow_until_reboot);
    assert_eq!(result_of(&replies[0]), (None, Some(IpcErrorCode::ElevationRequired)));
    assert!(service.store.is_empty());
    assert_eq!(service.prompts.len(), 1);

    // "Allow forever" for a program in a temporary directory: refused by
    // the policy even when elevated, and the prompt is still there for
    // another choice.
    let replies = exchange(&mut service, &admin(), &decide_frame(&prompt, 0, 2));
    assert_eq!(result_of(&replies[0]), (None, Some(IpcErrorCode::PolicyRefused)));
    assert_eq!(service.prompts.len(), 1);
    assert!(service.pushed.is_empty(), "a refused answer closes nothing");

    // The first command again, now over the elevated path: accepted.
    let replies = exchange(&mut service, &admin(), &allow_until_reboot);
    assert_eq!(result_of(&replies[0]), (Some(RuleId(1)), None));
    assert!(service.prompts.is_empty());
    assert_eq!(service.pushed, vec![ServerMessage::PromptClosed { seq: 100, reason: PromptClosedReason::Answered }]);
    let verdict = evaluate_as_user(&service.store, &app(), Capability::ClipRead, NOW, &boot(), Enforcement::Warn);
    assert_eq!(verdict.decision, Decision::Allow);
    // After a reboot the rule is over.
    let next_boot = BootId("boot-2026-12-07".to_string());
    let verdict = evaluate_as_user(&service.store, &app(), Capability::ClipRead, NOW, &next_boot, Enforcement::Warn);
    assert_eq!((verdict.decision, verdict.reason), (Decision::Ask, VerdictReason::RuleExpired));
}

#[test]
fn strict_mode_lets_the_user_tighten_but_not_undo_it() {
    let mut service = Service::new(Mode::Strict);
    let prompt = service.ask(100, "dGlnaHRlbi1ub25jZS0wMDAwMDAwMQ");

    // "Block its network" is tightening: no elevation needed.
    let replies = exchange(&mut service, &user(), &decide_frame(&prompt, 2, 1));
    assert_eq!(result_of(&replies[0]), (Some(RuleId(1)), None));
    let verdict = evaluate_as_user(&service.store, &app(), Capability::Net, NOW, &boot(), Enforcement::PreventBefore);
    assert_eq!((verdict.decision, verdict.rule), (Decision::Deny, Some(RuleId(1))));

    // Removing that restriction is weakening.
    let version = service.store.version();
    let revoke = |request, rule, policy_version| {
        encode(&ClientMessage::RevokeRule { request, rule, policy_version }).expect("fits a frame")
    };
    let replies = exchange(&mut service, &user(), &revoke(2, RuleId(1), version));
    assert_eq!(result_of(&replies[0]).1, Some(IpcErrorCode::ElevationRequired));
    let replies = exchange(&mut service, &admin(), &revoke(3, RuleId(1), version - 1));
    assert_eq!(result_of(&replies[0]).1, Some(IpcErrorCode::StalePolicy));
    let replies = exchange(&mut service, &admin(), &revoke(4, RuleId(9), version));
    assert_eq!(result_of(&replies[0]).1, Some(IpcErrorCode::UnknownReference));
    let replies = exchange(&mut service, &admin(), &revoke(5, RuleId(1), version));
    assert_eq!(result_of(&replies[0]).1, None);
    assert!(service.store.is_empty());
    assert_eq!(service.store.version(), version + 1);
    assert!(matches!(service.journal.last(), Some(PolicyChange::RuleRevoked { id: RuleId(1), by }) if by.elevated));

    // A mode change is administrative in every mode.
    let to_ask = PolicyAction::SetMode { to: Mode::Ask };
    assert_eq!(authorize(service.store.mode(), &user(), &to_ask), Err(IpcErrorCode::ElevationRequired));
    assert_eq!(authorize(service.store.mode(), &admin(), &to_ask), Ok(()));
}

#[test]
fn an_altered_answer_closes_the_prompt_and_the_timeout_decision_applies() {
    let mut service = Service::new(Mode::Ask);
    let prompt = service.ask(100, "YWx0ZXJlZC1hbnN3ZXItbm9uY2UtMQ");

    // The answer names a broader subject than the prompt offered.
    let mut altered = prompt.clone();
    altered.subject = SubjectMatch::pinned(AppKey::from_path(APP_PATH), None);
    let replies = exchange(&mut service, &user(), &decide_frame(&altered, 0, 1));
    assert_eq!(result_of(&replies[0]), (None, Some(IpcErrorCode::Mismatch)));
    // The honest answer comes too late: the nonce is gone.
    let replies = exchange(&mut service, &user(), &decide_frame(&prompt, 0, 2));
    assert_eq!(result_of(&replies[0]), (None, Some(IpcErrorCode::Replay)));
    assert!(service.store.is_empty());

    let ended = service.prompts.sweep(NOW);
    assert_eq!(ended.len(), 1);
    assert_eq!((ended[0].seq, ended[0].on_timeout, ended[0].cause), (100, Decision::Ask, PromptEnd::Rejected));
    assert_eq!(
        ended[0].closed_message(),
        ServerMessage::PromptClosed { seq: 100, reason: PromptClosedReason::Rejected }
    );
}

#[test]
fn every_prompt_is_closed_on_the_clients_exactly_once() {
    let mut service = Service::new(Mode::Ask);
    let answered = service.ask(100, "Y2xvc2luZy1ub25jZS0wMDAwMDAwMQ");
    service.ask(101, "Y2xvc2luZy1ub25jZS0wMDAwMDAwMg");
    service.ask(102, "Y2xvc2luZy1ub25jZS0wMDAwMDAwMw");
    // Record 102 is asked again: a replacement, not a closing.
    service.ask(102, "Y2xvc2luZy1ub25jZS0wMDAwMDAwNA");
    assert!(service.pushed.is_empty());

    let replies = exchange(&mut service, &user(), &decide_frame(&answered, 0, 1));
    assert_eq!(result_of(&replies[0]), (Some(RuleId(1)), None));
    service.withdraw(101);
    service.withdraw(101); // already gone: nothing more to close
    let timeouts = service.tick(NOW + 60_000);
    assert_eq!(timeouts, vec![(102, Decision::Ask)]);
    assert!(service.tick(NOW + 120_000).is_empty());

    // The pushed messages survive the wire unchanged.
    let wire: Vec<ServerMessage> = service
        .pushed
        .iter()
        .map(|message| {
            let frame = encode(message).expect("fits a frame");
            decode::<ServerMessage>(&frame[4..]).expect("decodes")
        })
        .collect();
    assert_eq!(
        wire,
        vec![
            ServerMessage::PromptClosed { seq: 100, reason: PromptClosedReason::Answered },
            ServerMessage::PromptClosed { seq: 101, reason: PromptClosedReason::Withdrawn },
            ServerMessage::PromptClosed { seq: 102, reason: PromptClosedReason::Expired },
        ]
    );
}

#[test]
fn an_unreadable_file_does_not_inherit_a_content_pinned_rule() {
    let mut service = Service::new(Mode::Ask);
    let prompt = service.ask(100, "dW5yZWFkYWJsZS1ub25jZS0wMDAwMQ");
    let replies = exchange(&mut service, &user(), &decide_frame(&prompt, 0, 1));
    assert_eq!(result_of(&replies[0]), (Some(RuleId(1)), None));
    let unreadable = AppIdentity { sha256: None, ..app() };
    let verdict = evaluate_as_user(&service.store, &unreadable, Capability::ClipRead, NOW, &boot(), Enforcement::Warn);
    assert_eq!((verdict.decision, verdict.rule, verdict.reason), (Decision::Ask, None, VerdictReason::ContentUnknown));
}

#[test]
fn garbage_on_the_pipe_is_answered_with_bad_frame() {
    let mut service = Service::new(Mode::Ask);
    for body in [
        &b"{\"type\":\"run_command\",\"cmd\":\"calc\"}"[..],
        b"[\"get_apps\",1]",
        b"{\"type\":\"get_apps\",\"request\":1,\"extra\":true}",
        b"{\"type\":\"get_events\",\"request\":1,\"before_seq\":null,\"limit\":1,\"filter\":[null,null,null]}",
        b"42",
        b"\"get_apps\"",
        b"null",
        b"\xff\xfe",
        b"{",
    ] {
        match service.handle(&user(), body) {
            ServerMessage::Error { error, .. } => assert_eq!(error.code, IpcErrorCode::BadFrame),
            other => panic!("an error reply was expected, got {other:?}"),
        }
    }
}
