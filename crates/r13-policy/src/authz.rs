//! Who may change the policy: classification of policy actions and the
//! elevation rule.
//!
//! # Algorithm
//!
//! Every change of policy is described as a [`PolicyAction`] and falls into
//! exactly one [`ActionClass`] ([`classify`]):
//!
//! 1. `SetMode` is **Administrative**, whatever the direction of the change.
//! 2. `AddRule { decision, overrides }`:
//!    * `decision == Allow` is **Weakening**;
//!    * otherwise, when `overrides` is `Some(old)` and `old` is stricter than
//!      `decision` (see [`strictness`]: `Allow` < `Ask` < `Deny`), the action
//!      is **Weakening**: the new rule would replace or shadow a stricter rule
//!      in force, which is an implicit revocation of that rule;
//!    * otherwise (`Deny`, or `Ask` that overrides nothing stricter) it is
//!      **Tightening**.
//! 3. `RevokeRule { decision }`: revoking an `Allow` rule is **Tightening**;
//!    revoking a `Deny` rule or an `Ask` pin is **Weakening**.
//!
//! [`authorize`] then applies the elevation rule:
//!
//! | class          | `Mode::Learning` | `Mode::Ask` | `Mode::Strict` |
//! |----------------|------------------|-------------|----------------|
//! | Tightening     | anyone           | anyone      | anyone         |
//! | Weakening      | anyone           | anyone      | elevated only  |
//! | Administrative | elevated only    | elevated only | elevated only |
//!
//! "anyone" means any client the pipe let in; "elevated only" means
//! `actor.elevated` must be true, otherwise the result is
//! `IpcErrorCode::ElevationRequired`.
//!
//! `overrides` is computed by [`crate::PolicyStore::action_for_add_by`]; it is
//! the strictest decision among the rules in force that the new rule would
//! replace (same subject and owner) or shadow (same application and
//! capability, a subject that is equal or broader). With `overrides: None`
//! the classification is the plain one: adding `Deny` or `Ask` tightens,
//! adding `Allow` weakens.
//!
//! # Whose processes a change reaches
//!
//! The elevation rule above is about the *direction* of a change. Its
//! *reach* is decided by the scope of the rule ([`crate::store`], *Scopes*):
//!
//! 1. A rule created by a client that is not elevated is of the user scope:
//!    it applies only to processes that run as that client's account. A
//!    network restriction of the user scope is a filter for that account
//!    alone. An elevated administrator's rule is of the machine scope and
//!    applies to every user.
//! 2. A machine rule decides before every user rule, so a user rule cannot
//!    change what a machine rule decides. A user rule that a machine rule in
//!    force would always overrule with another decision is refused
//!    (`PolicyError::DecidedForEveryUser`, sent as `ElevationRequired`).
//! 3. Removing a rule without elevation is limited to the client's own
//!    account's user rules ([`may_revoke_without_elevation`]); a machine rule
//!    or another account's rule needs an elevated client, in whichever
//!    direction the removal goes, and [`authorize`] still applies.
//!
//! # Limits and residual risk
//!
//! * **Same-user programs in `Ask` and `Learning` mode.** There, weakening
//!   needs no elevation. A program running as the same user in the same
//!   session can click the real UI or drive it through UI automation, and —
//!   if the pipe ACL admits it — speak the protocol itself. The prompt nonce
//!   ([`crate::prompts`]) stops replayed and altered answers; it does not
//!   prove that a human decided. Only `Mode::Strict` moves weakening behind
//!   an elevated caller.
//! * **Elevation is taken on trust.** `Actor::elevated` must be established
//!   by the service from the pipe client token. This module cannot verify it,
//!   and a malicious program that already runs elevated passes every check.
//! * **Tightening is open to everyone admitted to the pipe, for their own
//!   account.** A hostile same-user program can add `Deny` rules or revoke
//!   the account's own `Allow` rules and so break legitimate applications
//!   of that account (denial of service). That is visible in the journal,
//!   and undoing it in strict mode needs elevation. It no longer reaches
//!   other users: a rule created without elevation is of the user scope,
//!   and a network restriction of that scope is a filtering-platform filter
//!   with the account's SID as a second condition (`r13_wfp`), which does
//!   not match the processes of other accounts.
//! * **An administrator's restriction reaches every user of the
//!   computer.** A rule an elevated client creates is of the machine scope;
//!   its network restriction matches every process started from the
//!   program's path, whoever runs it. The client cannot choose a narrower
//!   scope in this version.
//! * **One account, every session.** A user rule follows the account's
//!   SID: the same person signed in twice, or a program started under the
//!   same account in another session, is the same user. A process running
//!   as another account (a service as `SYSTEM`, "run as") is not reached by
//!   it; the service therefore refuses a non-elevated answer to a prompt
//!   about a process of another known account (`ElevationRequired`) instead
//!   of creating a rule that would not apply to it.
//! * **Classification is per action, not per effect.** Revoking an `Ask` pin
//!   is always treated as weakening, although the mode default that takes
//!   over may be just as strict; the rule errs on the side of asking for
//!   elevation. Conversely an `Ask` rule added in strict mode replaces the
//!   strict default (`Deny` where prevention is possible) by a question; the
//!   answer `Allow` to that question is itself a weakening action and needs
//!   elevation.

use r13_model::{Actor, Decision, IpcErrorCode, Mode, Rule, RuleScope};

/// The class of a policy action, which decides whether elevation is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionClass {
    /// Makes the policy stricter or leaves it as strict as before.
    Tightening,
    /// May let through something that was denied or asked about before.
    Weakening,
    /// Changes how the whole product behaves (the mode).
    Administrative,
}

/// A change of policy somebody asks for, reduced to what matters for
/// authorization. Build it with [`crate::PolicyStore::action_for_add`] and
/// [`crate::PolicyStore::action_for_revoke`] so that `overrides` and `decision`
/// come from the store and not from the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyAction {
    /// Adding a rule.
    AddRule {
        /// Decision of the new rule.
        decision: Decision,
        /// Strictest decision among the rules in force that the new rule
        /// would replace or shadow; `None` when there is none.
        overrides: Option<Decision>,
    },
    /// Removing a rule.
    RevokeRule {
        /// Decision of the rule being removed.
        decision: Decision,
    },
    /// Changing the mode.
    SetMode {
        /// The requested mode.
        to: Mode,
    },
}

/// Orders decisions by how much they restrict: `Allow` (0) < `Ask` (1) <
/// `Deny` (2). This is the order used for authorization; it is deliberately
/// different from the tie-break order of rule evaluation
/// (see [`crate::store`]).
pub const fn strictness(decision: Decision) -> u8 {
    match decision {
        Decision::Allow => 0,
        Decision::Ask => 1,
        Decision::Deny => 2,
    }
}

/// Classifies an action. See the [module documentation](self) for the rules.
pub const fn classify(action: &PolicyAction) -> ActionClass {
    match *action {
        PolicyAction::SetMode { .. } => ActionClass::Administrative,
        PolicyAction::AddRule { decision, overrides } => {
            if matches!(decision, Decision::Allow) {
                return ActionClass::Weakening;
            }
            match overrides {
                Some(old) if strictness(old) > strictness(decision) => ActionClass::Weakening,
                _ => ActionClass::Tightening,
            }
        }
        PolicyAction::RevokeRule { decision } => match decision {
            Decision::Allow => ActionClass::Tightening,
            Decision::Deny | Decision::Ask => ActionClass::Weakening,
        },
    }
}

/// Decides whether `actor` may perform `action` while the store is in `mode`.
///
/// Returns `Ok(())` or `Err(IpcErrorCode::ElevationRequired)`; no other error
/// is produced. Administrative actions always need `actor.elevated`;
/// weakening actions need it in `Mode::Strict`; everything else is allowed.
///
/// Guaranteed: the answer depends only on the three arguments. Not
/// guaranteed: that `actor` is who it claims to be, or that a human made the
/// request — see the limits in the [module documentation](self).
pub const fn authorize(mode: Mode, actor: &Actor, action: &PolicyAction) -> Result<(), IpcErrorCode> {
    let needs_elevation = match classify(action) {
        ActionClass::Administrative => true,
        ActionClass::Weakening => matches!(mode, Mode::Strict),
        ActionClass::Tightening => false,
    };
    if needs_elevation && !actor.elevated { Err(IpcErrorCode::ElevationRequired) } else { Ok(()) }
}

/// Whether `actor` may remove `rule` as far as its reach is concerned
/// (module documentation, *Whose processes a change reaches*, rule 3): an
/// elevated actor any rule, any other actor only a rule of the user scope
/// that its own account (the same SID, without regard to ASCII case)
/// created. [`authorize`] decides the direction independently.
pub fn may_revoke_without_elevation(rule: &Rule, actor: &Actor) -> bool {
    actor.elevated || (rule.scope == RuleScope::User && rule.created_by.sid.eq_ignore_ascii_case(&actor.sid))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECISIONS: [Decision; 3] = [Decision::Allow, Decision::Ask, Decision::Deny];
    const MODES: [Mode; 3] = [Mode::Learning, Mode::Ask, Mode::Strict];

    fn actor(elevated: bool) -> Actor {
        Actor { sid: "S-1-5-21-1-2-3-1001".to_string(), session: 1, elevated }
    }

    #[test]
    fn strictness_orders_allow_ask_deny() {
        assert!(strictness(Decision::Allow) < strictness(Decision::Ask));
        assert!(strictness(Decision::Ask) < strictness(Decision::Deny));
    }

    #[test]
    fn plain_additions_follow_the_decision() {
        let add = |decision| classify(&PolicyAction::AddRule { decision, overrides: None });
        assert_eq!(add(Decision::Deny), ActionClass::Tightening);
        assert_eq!(add(Decision::Ask), ActionClass::Tightening);
        assert_eq!(add(Decision::Allow), ActionClass::Weakening);
    }

    #[test]
    fn additions_that_override_a_stricter_rule_are_weakening() {
        // The full table: new decision x overridden decision.
        let expect = |decision, overrides| {
            if decision == Decision::Allow || strictness(overrides) > strictness(decision) {
                ActionClass::Weakening
            } else {
                ActionClass::Tightening
            }
        };
        for decision in DECISIONS {
            for overrides in DECISIONS {
                let action = PolicyAction::AddRule { decision, overrides: Some(overrides) };
                assert_eq!(classify(&action), expect(decision, overrides), "{action:?}");
            }
        }
        // The cases that differ from the plain classification, spelled out.
        let ask_over_deny = PolicyAction::AddRule { decision: Decision::Ask, overrides: Some(Decision::Deny) };
        assert_eq!(classify(&ask_over_deny), ActionClass::Weakening);
        let ask_over_allow = PolicyAction::AddRule { decision: Decision::Ask, overrides: Some(Decision::Allow) };
        assert_eq!(classify(&ask_over_allow), ActionClass::Tightening);
        let deny_over_deny = PolicyAction::AddRule { decision: Decision::Deny, overrides: Some(Decision::Deny) };
        assert_eq!(classify(&deny_over_deny), ActionClass::Tightening);
    }

    #[test]
    fn revocations_follow_the_revoked_decision() {
        let revoke = |decision| classify(&PolicyAction::RevokeRule { decision });
        assert_eq!(revoke(Decision::Allow), ActionClass::Tightening);
        assert_eq!(revoke(Decision::Deny), ActionClass::Weakening);
        assert_eq!(revoke(Decision::Ask), ActionClass::Weakening);
    }

    #[test]
    fn mode_changes_are_administrative_in_every_direction() {
        for to in MODES {
            assert_eq!(classify(&PolicyAction::SetMode { to }), ActionClass::Administrative);
        }
    }

    #[test]
    fn administrative_always_needs_elevation() {
        for mode in MODES {
            for to in MODES {
                let action = PolicyAction::SetMode { to };
                assert_eq!(authorize(mode, &actor(false), &action), Err(IpcErrorCode::ElevationRequired));
                assert_eq!(authorize(mode, &actor(true), &action), Ok(()));
            }
        }
    }

    #[test]
    fn weakening_needs_elevation_only_in_strict_mode() {
        let weakening = [
            PolicyAction::AddRule { decision: Decision::Allow, overrides: None },
            PolicyAction::AddRule { decision: Decision::Ask, overrides: Some(Decision::Deny) },
            PolicyAction::RevokeRule { decision: Decision::Deny },
            PolicyAction::RevokeRule { decision: Decision::Ask },
        ];
        for action in weakening {
            assert_eq!(classify(&action), ActionClass::Weakening);
            assert_eq!(authorize(Mode::Strict, &actor(false), &action), Err(IpcErrorCode::ElevationRequired));
            assert_eq!(authorize(Mode::Strict, &actor(true), &action), Ok(()));
            for mode in [Mode::Learning, Mode::Ask] {
                assert_eq!(authorize(mode, &actor(false), &action), Ok(()));
                assert_eq!(authorize(mode, &actor(true), &action), Ok(()));
            }
        }
    }

    #[test]
    fn without_elevation_only_the_own_accounts_user_rules_may_be_removed() {
        let rule = |scope: RuleScope, sid: &str| -> Rule {
            serde_json::from_value(serde_json::json!({
                "id": 1,
                "subject": {"app": "c:\\x.exe", "sha256": null, "signer": null, "service": null},
                "capability": "net", "decision": "deny", "term": {"type": "forever"},
                "created_utc_ms": 1, "created_by": {"sid": sid, "session": 1, "elevated": scope == RuleScope::Machine},
                "origin_seq": null, "note": null, "scope": scope,
            }))
            .unwrap()
        };
        let me = actor(false);
        let own = rule(RuleScope::User, "S-1-5-21-1-2-3-1001");
        assert!(may_revoke_without_elevation(&own, &me));
        assert!(may_revoke_without_elevation(&rule(RuleScope::User, "s-1-5-21-1-2-3-1001"), &me), "SID case");
        assert!(!may_revoke_without_elevation(&rule(RuleScope::User, "S-1-5-21-1-2-3-1002"), &me), "another account");
        assert!(!may_revoke_without_elevation(&rule(RuleScope::Machine, "S-1-5-21-1-2-3-1001"), &me), "for everyone");
        for scope in RuleScope::ALL {
            assert!(may_revoke_without_elevation(&rule(scope, "S-1-5-21-1-2-3-1002"), &actor(true)));
        }
    }

    #[test]
    fn tightening_is_allowed_for_everyone_in_every_mode() {
        let tightening = [
            PolicyAction::AddRule { decision: Decision::Deny, overrides: None },
            PolicyAction::AddRule { decision: Decision::Deny, overrides: Some(Decision::Allow) },
            PolicyAction::AddRule { decision: Decision::Ask, overrides: None },
            PolicyAction::RevokeRule { decision: Decision::Allow },
        ];
        for action in tightening {
            assert_eq!(classify(&action), ActionClass::Tightening);
            for mode in MODES {
                assert_eq!(authorize(mode, &actor(false), &action), Ok(()));
                assert_eq!(authorize(mode, &actor(true), &action), Ok(()));
            }
        }
    }
}
