// RADAR-13 · English dictionary: prompt cards.
//
// Buttons are built ONLY from the service's offers (prompt.offers) and are
// named by (timing, capability, decision, term). Honesty rule: after the
// action has happened there is no "forbid" — only "restrict from now on"
// and "don't ask again".

export default {
  "prompt.region": "RADAR-13 questions",
  "prompt.band.before": "Connection blocked",
  "prompt.band.before_unconfirmed": "Before the action · hold not confirmed",
  "prompt.band.after": "Event recorded",
  "prompt.band.suspicion": "Suspicion",
  "prompt.band.protection_problem": "Protection problem",
  "prompt.band.unknown": "Service question",

  "prompt.title.generic": "{app}: your decision is needed",
  "prompt.title.noapp": "Your decision is needed",
  "prompt.title.generic.info": "{app}: a message from the service",
  "prompt.title.noapp.info": "A message from the service",

  "prompt.say.before.net": "Allow network access for this app?",
  "prompt.say.before": "Allow the action?",
  "prompt.say.before_unconfirmed": "Block status unconfirmed.",
  "prompt.say.after.clip": "Clipboard access recorded. Choose a rule.",
  "prompt.say.after.kbd": "Keyboard access recorded. Choose a rule.",
  "prompt.say.after": "Event recorded. Choose a rule.",
  // the same facts when the service offered nothing to choose (every choice withheld)
  "prompt.say.before.net.info": "Connection blocked.",
  "prompt.say.before.info": "Action stopped.",
  "prompt.say.after.clip.info": "Clipboard access recorded.",
  "prompt.say.after.kbd.info": "Keyboard access recorded.",
  "prompt.say.after.info": "Event recorded.",
  "prompt.say.suspicion": "Choose a rule for this app.",
  "prompt.say.protection_problem": "Check sensor status.",
  "prompt.say.unknown": "The service sent a question of a kind this interface version does not know.",

  "prompt.why": "Why we ask",
  "prompt.alt": "Or it may be",
  "prompt.record": "Record No. {seq}",
  "prompt.open_record": "Open record No. {seq}",

  // ---- network notes next to the buttons (decision 0010)
  "prompt.net.cut": "Open connections will be closed.",
  "prompt.net.reconnect": "The app will need to reconnect.",

  // ---- buttons
  "offer.term.until": "until {time}",
  "offer.term.until_reboot": "until restart",
  "offer.allow.before": "Allow",
  "offer.allow.before.forever": "Always allow",
  "offer.allow.before_cap": "Allow {cap}",
  "offer.allow.before.forever_cap": "Always allow {cap}",
  "offer.trust": "Don't ask",
  "offer.trust.forever": "Don't ask again",
  "offer.trust_cap": "Don't ask about {cap}",
  "offer.trust.forever_cap": "Don't ask about {cap} again",
  "offer.keep_block": "Deny",
  "offer.keep_block.forever": "Always deny",
  "offer.restrict": "Restrict {cap} from now on",
  "offer.restrict_net": "Cut the program off the network",
  "offer.ask": "Ask every time",
  "offer.warn_always": "Always warn: {cap}",
  "offer.none": "No actions available.",
  "offer.none_withheld": "No actions available. See reasons below.",

  // ---- what the service cannot do right now (Prompt.withheld)
  "prompt.withheld.title": "Decisions not available now",
  "prompt.withheld.why": "not available: {reason}",

  // ---- what the decision is recorded for (SubjectMatch)
  "prompt.scope.lead": "For file",
  "prompt.scope.hash": "only for this file content — after an update RADAR-13 asks again",
  "prompt.scope.signer": "only while signed by",
  "prompt.scope.service": "only for the service",
  // whose processes the rule will reach (model v5, Prompt.scope), said under the buttons: it holds for every offer
  "prompt.account.user": "Any answer creates a rule for your account only: it does not touch the programs of other users of this computer.",
  "prompt.account.machine": "Any answer creates a rule for every user of this computer: you are answering as an administrator.",

  // ---- answer time
  "prompt.timer.label": "Time to answer",
  "prompt.timeout.deny_before": "Without an answer the block stays in force.",
  "prompt.timeout.deny": "Without an answer a restriction will be applied.",
  "prompt.timeout.ask": "No answer: the rule stays unchanged.",

  // ---- answer states
  "prompt.sending": "Sending the decision to the service…",
  "prompt.accepted.rule": "Accepted. Rule No. {n} created.",
  // model v5, DecisionResult.scope: the service says whose processes the new rule applies to
  "prompt.accepted.rule.scope": "Accepted. Rule No. {n} created — {scope}.",
  "prompt.accepted": "Accepted.",
  "prompt.expired": "The time to answer is over.",
  "prompt.closed": "The question is closed.",
  "prompt.offline": "No connection to the service: you cannot answer now. The question's time keeps running.",
  "prompt.dismiss": "Dismiss",

  // ---- why the service closed a prompt (ServerMessage prompt_closed)
  "prompt.closed.answered": "This question has already been answered — here or in another RADAR-13 window.",
  "prompt.closed.expired": "The time to answer is over.",
  "prompt.closed.withdrawn": "The service withdrew the question: a rule now decides it, or the service is stopping.",
  "prompt.closed.evicted": "Too many questions were open, and the service closed the oldest.",
  "prompt.closed.rejected": "The service received an answer with altered content and closed the question.",
  "prompt.closed.unknown": "The service closed the question (reason {code}).",

  // ---- the stack
  "prompt.more": { one: "{n} more question", other: "{n} more questions" },
  "prompt.next": "Postpone: show the next question",
  "prompt.bring": "Show this question",
  "prompt.collapse": "Collapse questions",
  "prompt.collapsed": { one: "{n} question is waiting", other: "{n} questions are waiting" },
  "prompt.announce": "New RADAR-13 question. {band}. {title}",
  "prompt.announce.many": "New RADAR-13 questions: {n}. The first: {band}. {title}",
  "prompt.popup.title": "RADAR-13 question",
  "prompt.popup.idle.title": "No questions",
  "prompt.popup.idle.text": "This window shows the questions of the RADAR-13 service. The service is not asking anything now.",

  // ---- refusals of the service (IpcErrorCode) and link failures
  "ipc.bad_frame": "The service could not parse the request. The decision was not applied.",
  "ipc.unsupported_protocol": "The service and the interface speak different protocol versions. The decision was not applied.",
  "ipc.unauthorized": "This account has no right to make this decision. The decision was not applied; the question stays open.",
  "ipc.replay": "This question is already closed: it was answered earlier or the service restarted. The decision was not applied.",
  "ipc.expired": "The time to answer ran out before the service received the decision. The decision was not applied.",
  "ipc.stale_policy": "The rules changed while you were deciding. The decision was not sent: look at the question again and answer anew.",
  "ipc.unknown_reference": "The service did not find the record the decision refers to. The decision was not applied.",
  "ipc.mismatch": "The answer did not match the service's question. The decision was not applied and the question is closed.",
  "ipc.not_offered": "The service did not offer this decision. The decision was not applied and the question is closed.",
  "ipc.elevation_required": "This decision weakens protection, so an administrator must confirm it. The decision was not applied; the question stays open. Open RADAR-13 as an administrator and answer again.",
  // model v5: an answer from an account without administrator rights (Prompt.scope "user") can be refused for
  // three reasons; the service sends only the code, so the card names all three
  "ipc.elevation_required.user": "Only an administrator can give this answer. This happens when the program runs under another account, when a rule for every user of this computer already decides this question, or when the decision weakens protection in strict mode. The decision was not applied; the question stays open. Open RADAR-13 as an administrator and answer again.",
  "ipc.policy_refused": "RADAR-13's rules do not permit this decision. For example, in strict mode a program in a folder any program can write to cannot be trusted forever. The decision was not applied; the question stays open — choose another option.",
  "ipc.store_full": "The rule store is full: there is no room for a new rule. The decision was not applied; the question stays open. Revoke rules you no longer need under “Apps and rules”.",
  "ipc.rate_limited": "Too many requests in a row. The decision was not applied: wait a few seconds and answer again.",
  "ipc.internal": "An error occurred in the service. The decision was not applied; you can answer again.",
  "ipc.unavailable": "No answer came from the service: the link is not established, it dropped, or this window is busy right now. Whether the decision was applied is unknown. The question stays open — you can answer again: if the decision was already applied, the service will close the question itself.",
  "ipc.invalid_request": "The service rejected the interface's request as invalid. The decision was not applied.",
  "ipc.no_reply": "The service did not answer within {s} s. Whether the decision was applied is unknown: check the rules or answer again.",
  "ipc.not_connected": "No connection to the service. The decision was not sent.",
  "ipc.bad_request": "The interface could not build the request. The decision was not sent.",
  "ipc.unknown": "The service refused with code {code}. The decision was not applied.",
};
