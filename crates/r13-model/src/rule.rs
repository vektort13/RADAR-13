use serde::{Deserialize, Serialize};

use crate::{AppKey, BootId, Capability, Enforcement, RuleId};

/// What a rule says about one capability of one subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Ask the user (or apply the mode default while nobody answers).
    Ask,
    Allow,
    Deny,
}

/// How long a rule is in force. There is deliberately no "once": for an
/// application that issues several DNS/TCP/UDP requests "once" is ambiguous,
/// so only terms that can be verified are offered.
///
/// Unknown fields are refused, in every variant: a term nested in a client
/// message or a stored rule is read exactly or not at all.
///
/// Serde does not apply `deny_unknown_fields` to a unit variant of an
/// internally tagged enum (`{"type":"forever","x":1}` would be read as
/// `Forever`), so reading goes through a private mirror type in which
/// `forever` is an empty struct variant. The JSON form is the same.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields, from = "TermWire")]
pub enum Term {
    /// Until the given wall-clock moment (Unix milliseconds, UTC).
    Until {
        utc_ms: i64,
    },
    /// Until the operating system is restarted.
    UntilReboot {
        boot: BootId,
    },
    Forever,
}

/// The input form of [`Term`]: identical JSON, but every variant is a
/// struct variant so that serde refuses unknown fields in all of them.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum TermWire {
    Until { utc_ms: i64 },
    UntilReboot { boot: BootId },
    Forever {},
}

impl From<TermWire> for Term {
    fn from(wire: TermWire) -> Self {
        match wire {
            TermWire::Until { utc_ms } => Term::Until { utc_ms },
            TermWire::UntilReboot { boot } => Term::UntilReboot { boot },
            TermWire::Forever {} => Term::Forever,
        }
    }
}

/// Who a rule applies to. `app` is always present; every additional field
/// narrows the match and must equal the observed value.
///
/// Unknown fields are refused: a narrowing field this build does not know
/// must not be dropped silently, which would widen the rule.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectMatch {
    /// Path identity of the program.
    pub app: AppKey,
    /// When set, the rule holds only for this exact file content. New content
    /// at the same path does not inherit the rule.
    pub sha256: Option<String>,
    /// When set, the signing certificate subject must match.
    pub signer: Option<String>,
    /// When set, the rule is for one service, not for the shared host process.
    pub service: Option<String>,
}

impl SubjectMatch {
    /// A match on path and content: the default for rules created from a prompt.
    pub fn pinned(app: AppKey, sha256: Option<String>) -> Self {
        Self { app, sha256, signer: None, service: None }
    }
}

/// The value of [`Actor::sid`] in a reply to a client that is not the
/// account the SID names: "another user". The service gives a user's SID
/// only to that user (since model v5); the journal itself keeps every SID.
/// It is not a SID (every SID starts with `S-`), so it cannot be mistaken
/// for one.
pub const ANOTHER_USER: &str = "another_user";

/// The security principal that caused a policy change, as established by the
/// service from the pipe client token (never from the message body).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Actor {
    /// The account's SID, or [`ANOTHER_USER`] in a reply to a client of
    /// another account.
    pub sid: String,
    pub session: u32,
    /// The client token was elevated (administrator with full token).
    pub elevated: bool,
}

impl Actor {
    /// The actor as a client of the account `viewer_sid` may see it: itself
    /// when the SIDs are equal (compared without regard to ASCII case, as
    /// Windows writes SIDs in upper case), otherwise with `sid` replaced by
    /// [`ANOTHER_USER`].
    pub fn as_seen_by(&self, viewer_sid: &str) -> Actor {
        if self.sid.eq_ignore_ascii_case(viewer_sid) {
            self.clone()
        } else {
            Actor { sid: ANOTHER_USER.to_string(), ..self.clone() }
        }
    }
}

/// Whose processes a rule applies to. Since model v5.
///
/// The service sets it from the token of the client whose answer created
/// the rule, never from the message body: an elevated administrator creates
/// `Machine` rules, every other client `User` rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    /// Every user of the computer. Every rule created before model v5 has
    /// this scope.
    #[default]
    Machine,
    /// Only processes that run as the account that created the rule
    /// (`Rule::created_by.sid`).
    User,
}

impl RuleScope {
    /// Every scope, in declaration order.
    pub const ALL: [RuleScope; 2] = [RuleScope::Machine, RuleScope::User];

    /// Whether this is [`RuleScope::Machine`] (the scope that is not
    /// written in a rule's stored form).
    pub fn is_machine(&self) -> bool {
        *self == RuleScope::Machine
    }
}

/// One policy rule: subject x capability -> decision, for a term.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: RuleId,
    pub subject: SubjectMatch,
    pub capability: Capability,
    pub decision: Decision,
    pub term: Term,
    pub created_utc_ms: i64,
    pub created_by: Actor,
    /// Journal sequence number of the event the rule was created from, if any.
    pub origin_seq: Option<u64>,
    pub note: Option<String>,
    /// Whose processes the rule applies to (since model v5). Not written
    /// when `Machine`, so every rule of that scope has exactly the stored
    /// form it had before; a rule without the field is a `Machine` rule.
    #[serde(default, skip_serializing_if = "RuleScope::is_machine")]
    pub scope: RuleScope,
}

/// Global behaviour when no rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Collect a baseline quietly. Grants nothing permanent.
    Learning,
    /// Ask about new subjects; unanswered questions keep the safe default.
    Ask,
    /// As `Ask`, and every action that weakens a restriction needs elevated confirmation.
    Strict,
}

/// Why a verdict came out the way it did. Shown to the user verbatim (localised).
///
/// `Rule` is given when a rule applies. When none applies, the verdict names
/// the first reason of this order that holds for at least one rule about the
/// same program path, capability and service that was not applied:
///
/// 1. `ContentUnknown`
/// 2. `ContentChanged`
/// 3. `SignerUnknown`
/// 4. `SignerChanged`
/// 5. `RuleExpired`
/// 6. `ModeDefault`: none of the above, in particular when there is no such
///    rule at all.
///
/// The exact evaluation is specified in `r13-policy` (store, *Evaluation*).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictReason {
    /// A rule in force matched.
    Rule,
    /// A rule for this path exists but is pinned to different file content.
    ContentChanged,
    /// A rule for this path is pinned to file content, and the content of the
    /// file could not be established this time (unreadable, too large, gone).
    /// The rule is not applied.
    ContentUnknown,
    /// A rule for this path exists but requires a different signer.
    SignerChanged,
    /// A rule for this path requires a signer, and the file's signature
    /// could not be checked this time (state unknown). The rule is not
    /// applied.
    SignerUnknown,
    /// A matching rule existed but its term has ended.
    RuleExpired,
    /// No applicable rule: the mode default applies.
    ModeDefault,
}

impl VerdictReason {
    /// Every reason, in declaration order (not the precedence order of the
    /// type documentation).
    pub const ALL: [VerdictReason; 7] = [
        VerdictReason::Rule,
        VerdictReason::ContentChanged,
        VerdictReason::ContentUnknown,
        VerdictReason::SignerChanged,
        VerdictReason::SignerUnknown,
        VerdictReason::RuleExpired,
        VerdictReason::ModeDefault,
    ];
}

/// Outcome of evaluating the policy for one subject and capability.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Verdict {
    pub decision: Decision,
    pub rule: Option<RuleId>,
    pub reason: VerdictReason,
    /// What the product can actually do about this capability right now.
    pub enforcement: Enforcement,
    /// Why the service raised no prompt about the observation although it
    /// would otherwise have asked (the decision is `ask`, or the risk is
    /// `suspicious`, and no rule decided it): one of the `prompt.*` codes of
    /// [`crate::reason`] (for example `prompt.attribution_inexact`). `None`
    /// in every other case, including "a prompt was raised" and "nothing
    /// was to be asked". Since model v5.
    ///
    /// Not written when `None`, so every verdict without it has exactly the
    /// stored form it had before model v5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_asked: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_match_refuses_unknown_fields() {
        let good = r#"{"app":"c:\\tools\\x.exe","sha256":null,"signer":"Example Corp","service":null}"#;
        let subject: SubjectMatch = serde_json::from_str(good).unwrap();
        assert_eq!(subject.signer.as_deref(), Some("Example Corp"));
        assert_eq!(serde_json::to_string(&subject).unwrap(), good);
        let extra = r#"{"app":"c:\\tools\\x.exe","sha256":null,"signer":null,"service":null,"publisher":"x"}"#;
        assert!(serde_json::from_str::<SubjectMatch>(extra).is_err());
    }

    #[test]
    fn term_refuses_unknown_fields_in_every_variant() {
        let cases = [
            (r#"{"type":"until","utc_ms":1796515800000}"#, r#"{"type":"until","utc_ms":1796515800000,"x":1}"#),
            (r#"{"type":"until_reboot","boot":"b1"}"#, r#"{"type":"until_reboot","boot":"b1","x":1}"#),
            (r#"{"type":"forever"}"#, r#"{"type":"forever","x":1}"#),
        ];
        for (good, extra) in cases {
            let term: Term = serde_json::from_str(good).unwrap();
            assert_eq!(serde_json::to_string(&term).unwrap(), good);
            assert!(serde_json::from_str::<Term>(extra).is_err(), "{extra} must be refused");
        }
        // A term nested in a rule is refused the same way.
        let rule = r#"{"id":7,"subject":{"app":"c:\\x.exe","sha256":null,"signer":null,"service":null},"capability":"net","decision":"deny","term":{"type":"forever","until":1},"created_utc_ms":1,"created_by":{"sid":"S-1-5-18","session":0,"elevated":true},"origin_seq":null,"note":null}"#;
        assert!(serde_json::from_str::<Rule>(rule).is_err());
        assert!(serde_json::from_str::<Rule>(&rule.replace(r#","until":1"#, "")).is_ok());
    }

    #[test]
    fn a_machine_rule_keeps_its_stored_form_and_a_user_rule_says_its_scope() {
        let stored = r#"{"id":7,"subject":{"app":"c:\\x.exe","sha256":null,"signer":null,"service":null},"capability":"net","decision":"deny","term":{"type":"forever"},"created_utc_ms":1,"created_by":{"sid":"S-1-5-21-1-2-3-1001","session":1,"elevated":false},"origin_seq":null,"note":null}"#;
        let rule: Rule = serde_json::from_str(stored).unwrap();
        assert_eq!(rule.scope, RuleScope::Machine, "a rule without the field is a machine rule");
        assert_eq!(serde_json::to_string(&rule).unwrap(), stored, "a machine rule is written as before");
        let user = Rule { scope: RuleScope::User, ..rule };
        let json = serde_json::to_string(&user).unwrap();
        assert!(json.ends_with(r#","scope":"user"}"#), "{json}");
        assert_eq!(serde_json::from_str::<Rule>(&json).unwrap(), user);
        let words: Vec<String> =
            RuleScope::ALL.iter().map(|s| serde_json::to_value(s).unwrap().as_str().unwrap().to_string()).collect();
        assert_eq!(words, ["machine", "user"]);
        assert!(serde_json::from_str::<RuleScope>(r#""everyone""#).is_err());
    }

    #[test]
    fn an_actor_shows_its_sid_only_to_its_own_account() {
        let actor = Actor { sid: "S-1-5-21-1-2-3-1001".to_string(), session: 1, elevated: false };
        assert_eq!(actor.as_seen_by("S-1-5-21-1-2-3-1001"), actor);
        assert_eq!(actor.as_seen_by("s-1-5-21-1-2-3-1001"), actor, "SIDs are compared without case");
        let other = actor.as_seen_by("S-1-5-21-1-2-3-1002");
        assert_eq!(other, Actor { sid: ANOTHER_USER.to_string(), session: 1, elevated: false });
        assert!(!ANOTHER_USER.starts_with("S-"));
        assert_eq!(actor.as_seen_by(""), other, "an unknown viewer sees no SID");
    }

    #[test]
    fn verdict_reasons_have_snake_case_words() {
        let words: Vec<String> =
            VerdictReason::ALL.iter().map(|r| serde_json::to_value(r).unwrap().as_str().unwrap().to_string()).collect();
        assert_eq!(
            words,
            [
                "rule",
                "content_changed",
                "content_unknown",
                "signer_changed",
                "signer_unknown",
                "rule_expired",
                "mode_default"
            ]
        );
        for reason in VerdictReason::ALL {
            // Exhaustive: a new reason must be added to `ALL`.
            match reason {
                VerdictReason::Rule
                | VerdictReason::ContentChanged
                | VerdictReason::ContentUnknown
                | VerdictReason::SignerChanged
                | VerdictReason::SignerUnknown
                | VerdictReason::RuleExpired
                | VerdictReason::ModeDefault => {}
            }
        }
    }
}
