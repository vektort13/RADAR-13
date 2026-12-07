//! Removing a persistent object set from the engine: [`purge`] and
//! [`Engine::purge`].
//!
//! The objects of the Installed and Lab sets ([`WfpMode`]) stay in the
//! engine's store until RADAR-13 deletes them. [`Engine::set_blocked_apps`]
//! with an empty list removes the filters but keeps the provider and the
//! sublayer (the service will add filters again). Purging removes
//! everything of one set: it is what the uninstaller and the service's
//! `ctl wfp purge` command are meant to call for the Installed set, and what
//! every lab run does for the Lab set before it ends.
//!
//! # Algorithm of [`Engine::purge`]
//!
//! 1. **Persistent sets only.** For [`WfpMode::Dev`] the call fails with
//!    [`WfpError::NotPersistent`] before any engine call: Dev objects belong
//!    to their session and end with it; another session could not delete
//!    them anyway (`FWP_E_WRONG_SESSION`).
//! 2. **Begin** one read/write transaction. Everything below happens inside
//!    it; any failure aborts it and nothing is deleted.
//! 3. **Scan** every filter of the engine once: keep the run-time ids of the
//!    filters whose provider key is the set's ([`WfpMode::provider_key`]),
//!    in any layer and any sublayer (at most [`crate::MAX_LISTED_FILTERS`];
//!    more fails the call with [`WfpError::TooManyFilters`]), and count the
//!    filters of **other** providers that sit in the set's sublayer.
//! 4. **Read** the set's sublayer (whether it exists, which provider it
//!    names) and the set's provider (whether it exists).
//! 5. **Plan** (a pure function, unit-tested): delete every own filter in
//!    ascending id order; **then** the sublayer, when it exists, names the
//!    set's provider and no filter of another provider sits in it; **then**
//!    the provider, when it exists and no kept sublayer names it. The order
//!    is the engine's: a sublayer that still holds filters, and a provider
//!    that a sublayer still names, cannot be deleted (`FWP_E_IN_USE`).
//! 6. **Apply** in that order. Each filter is read back first and deleted
//!    only if its provider key is the set's (the same check as
//!    [`crate::Transaction::remove_filter`]); a filter that has vanished
//!    since step 3 is counted in [`Purged::filters_vanished`], not as an
//!    error. A sublayer or provider that has vanished is reported
//!    [`ObjectFate::Absent`].
//! 7. **Commit.** On an engine of the set, the session's bookkeeping is reset
//!    ([`Engine::is_owner`] is false; the next [`Engine::set_blocked_apps`]
//!    creates the provider and the sublayer again and reports drift against
//!    the requested set).
//!
//! # Ownership
//!
//! Only objects whose provider key is the set's are deleted, and only after
//! reading them back. Filters of other providers, including the other two
//! RADAR-13 sets, are never touched. A filter of another product that sits
//! in the set's sublayer keeps the sublayer (and the provider it names) in
//! place: the result says [`ObjectFate::Kept`] and counts those filters. So
//! does a sublayer with the set's key that names another provider (never
//! produced by RADAR-13; reported in
//! [`Purged::sublayer_names_other_provider`]).
//!
//! # Idempotence
//!
//! A purge of a set that has nothing left deletes nothing and reports
//! `filters_deleted: 0` and both objects [`ObjectFate::Absent`]
//! ([`Purged::is_noop`]). Purging twice is always safe.
//!
//! # Limits and what the result does not prove
//!
//! * **A running service of the set re-adds its filters.** A purge does not
//!   stop the service: its next [`Engine::set_blocked_apps`] reports drift
//!   (everything missing against its last commit) and creates the objects
//!   again. Stop the service first (the uninstaller does).
//! * **Objects that name the provider and are not looked for.** Callouts,
//!   provider contexts and sublayers under other keys that name the set's
//!   provider are not searched (RADAR-13 adds none). If one exists, deleting
//!   the provider fails with `FWP_E_IN_USE` ([`WfpError::Api`]) and, the
//!   transaction being aborted, nothing at all is deleted.
//! * **Not a statement about the network.** The result says which engine
//!   objects were deleted. That a program blocked by the set can connect
//!   again follows from the engine's semantics; the lab experiment
//!   `examples/wfp_persistent_lab.rs` measured it for its own simulator
//!   (build 26200.9974, `lab/results/26200.9974/wfp-persistent-lab.json`):
//!   the purge of 4 filters, the sublayer and the provider took about 50 ms,
//!   most of it the scan of every filter of the engine; a fresh session then
//!   counted zero Lab objects, and the simulator's next connect succeeded.
//!   A second purge reported nothing to do.
//! * **Privileges.** Deleting needs an elevated administrator (or SYSTEM);
//!   otherwise [`WfpError::AccessDenied`] and nothing is deleted.

use serde::Serialize;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{FwpmProviderDeleteByKey0, FwpmSubLayerDeleteByKey0};

use crate::engine::{Engine, FilterId, MAX_LISTED_FILTERS, provider_of};
use crate::error::{WfpError, check, code};
use crate::guid::Guid;
use crate::mode::WfpMode;

/// What happened to the provider or to the sublayer of the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectFate {
    /// It did not exist (or vanished during the purge).
    Absent,
    /// It existed and was deleted.
    Deleted,
    /// It exists and was left in place: objects of another provider still
    /// need it (see *Ownership* in the [module documentation](self)).
    Kept,
}

/// The result of a purge: what was deleted and what was left, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Purged {
    /// The set that was purged.
    pub mode: WfpMode,
    /// Filters of the set deleted by this call.
    pub filters_deleted: usize,
    /// Filters of the set found by the scan that had vanished by the time
    /// they were to be deleted (someone else deleted them meanwhile).
    pub filters_vanished: usize,
    /// The set's sublayer.
    pub sublayer: ObjectFate,
    /// The set's provider.
    pub provider: ObjectFate,
    /// Filters of other providers that sit in the set's sublayer; never
    /// touched. When non-zero the sublayer is [`ObjectFate::Kept`].
    pub foreign_filters_in_sublayer: usize,
    /// The sublayer with the set's key names another provider; it is then
    /// [`ObjectFate::Kept`] and never touched.
    pub sublayer_names_other_provider: bool,
}

impl Purged {
    /// Whether the call found nothing of the set and deleted nothing.
    pub fn is_noop(&self) -> bool {
        self.filters_deleted == 0 && self.sublayer != ObjectFate::Deleted && self.provider != ObjectFate::Deleted
    }

    /// Whether nothing of the set is left in the engine after the call
    /// (neither object [`ObjectFate::Kept`]; every own filter is deleted when
    /// the call succeeds).
    pub fn nothing_left(&self) -> bool {
        self.sublayer != ObjectFate::Kept && self.provider != ObjectFate::Kept
    }
}

/// Deletes every object of the persistent set `mode` through a session
/// opened for this call: [`Engine::open`]`(mode)` then [`Engine::purge`]. The
/// session adds nothing and is closed before the function returns.
///
/// # Errors
/// [`WfpError::NotPersistent`] for [`WfpMode::Dev`] (no session is opened);
/// otherwise as for [`Engine::open`] and [`Engine::purge`].
pub fn purge(mode: WfpMode) -> Result<Purged, WfpError> {
    if !mode.is_persistent() {
        return Err(WfpError::NotPersistent { mode });
    }
    Engine::open(mode)?.purge()
}

/// What step 3 and 4 of the [module documentation](self) found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PurgeScan {
    /// Ids of the set's filters, ascending.
    own_filters: Vec<FilterId>,
    /// Filters of other providers in the set's sublayer.
    foreign_filters_in_sublayer: usize,
    /// `None`: no sublayer with the set's key. `Some(provider)`: it exists
    /// and names `provider`.
    sublayer: Option<Option<Guid>>,
    /// The set's provider exists.
    provider_present: bool,
}

/// One deletion, in the order it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PurgeStep {
    Filter(FilterId),
    Sublayer,
    Provider,
}

/// Step 5: the deletions, and the fate of each object if they all succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PurgePlan {
    steps: Vec<PurgeStep>,
    sublayer: ObjectFate,
    provider: ObjectFate,
    sublayer_names_other_provider: bool,
}

/// Step 5 of the [module documentation](self). Pure.
fn plan_purge(mode: WfpMode, scan: &PurgeScan) -> PurgePlan {
    let mut own = scan.own_filters.clone();
    own.sort_unstable();
    own.dedup();
    let mut steps: Vec<PurgeStep> = own.into_iter().map(PurgeStep::Filter).collect();

    let names_other = matches!(scan.sublayer, Some(provider) if provider != Some(mode.provider_key()));
    let sublayer = match scan.sublayer {
        None => ObjectFate::Absent,
        Some(_) if names_other || scan.foreign_filters_in_sublayer > 0 => ObjectFate::Kept,
        Some(_) => ObjectFate::Deleted,
    };
    if sublayer == ObjectFate::Deleted {
        steps.push(PurgeStep::Sublayer);
    }
    // A kept sublayer that names the set's provider keeps the provider too.
    let provider = match (scan.provider_present, sublayer) {
        (false, _) => ObjectFate::Absent,
        (true, ObjectFate::Kept) if !names_other => ObjectFate::Kept,
        (true, _) => ObjectFate::Deleted,
    };
    if provider == ObjectFate::Deleted {
        steps.push(PurgeStep::Provider);
    }
    PurgePlan { steps, sublayer, provider, sublayer_names_other_provider: names_other }
}

impl Engine {
    /// Deletes every object of the engine's persistent set
    /// ([`Engine::mode`]): every filter whose provider key is the set's,
    /// then the sublayer, then the provider, in one transaction. The
    /// numbered algorithm, the ownership rules and the limits are in the
    /// [module documentation](self).
    ///
    /// Must be called outside any open [`crate::Transaction`] of this
    /// session. Idempotent: a second call reports [`Purged::is_noop`].
    ///
    /// # Errors
    /// Nothing is deleted when the call fails.
    /// * [`WfpError::NotPersistent`] on a Dev engine;
    /// * [`WfpError::AccessDenied`] without elevation;
    /// * [`WfpError::TransactionInProgress`] inside an open transaction;
    /// * [`WfpError::TooManyFilters`] when more than
    ///   [`crate::MAX_LISTED_FILTERS`] filters of the set exist;
    /// * [`WfpError::Api`] for any other engine failure, including
    ///   `FWP_E_IN_USE` when an object the scan does not look for still names
    ///   the provider.
    pub fn purge(&self) -> Result<Purged, WfpError> {
        let mode = self.mode();
        if !mode.is_persistent() {
            return Err(WfpError::NotPersistent { mode });
        }
        let transaction = self.begin_transaction()?;
        let scan = self.purge_scan(mode)?;
        let plan = plan_purge(mode, &scan);
        let mut purged = Purged {
            mode,
            filters_deleted: 0,
            filters_vanished: 0,
            sublayer: plan.sublayer,
            provider: plan.provider,
            foreign_filters_in_sublayer: scan.foreign_filters_in_sublayer,
            sublayer_names_other_provider: plan.sublayer_names_other_provider,
        };
        for step in &plan.steps {
            match step {
                PurgeStep::Filter(id) => match self.remove_own_filter(*id) {
                    Ok(()) => purged.filters_deleted += 1,
                    Err(WfpError::FilterNotFound { .. }) => purged.filters_vanished += 1,
                    Err(error) => return Err(error),
                },
                PurgeStep::Sublayer => {
                    if !self.delete_sublayer(mode.sublayer_key())? {
                        purged.sublayer = ObjectFate::Absent;
                    }
                }
                PurgeStep::Provider => {
                    if !self.delete_provider(mode.provider_key())? {
                        purged.provider = ObjectFate::Absent;
                    }
                }
            }
        }
        transaction.commit()?;
        self.forget_state();
        Ok(purged)
    }

    /// Steps 3 and 4 of the [module documentation](self).
    fn purge_scan(&self, mode: WfpMode) -> Result<PurgeScan, WfpError> {
        let provider_key = mode.provider_key();
        let sublayer_key = mode.sublayer_key().to_windows();
        let mut scan = PurgeScan::default();
        self.walk_filters(|filter| {
            // SAFETY: `walk_filters` hands out filters written by the WFP
            // client library, whose provider key is null or readable.
            let provider: Option<Guid> = unsafe { provider_of(filter) };
            if provider == Some(provider_key) {
                if scan.own_filters.len() >= MAX_LISTED_FILTERS {
                    return Err(WfpError::TooManyFilters { limit: MAX_LISTED_FILTERS });
                }
                scan.own_filters.push(FilterId(filter.filterId));
            } else if filter.subLayerKey == sublayer_key {
                scan.foreign_filters_in_sublayer += 1;
            }
            Ok(())
        })?;
        scan.sublayer = self.sublayer_info(mode.sublayer_key())?.map(|info| info.provider);
        scan.provider_present = self.provider_flags(provider_key)?.is_some();
        Ok(scan)
    }

    /// Deletes the sublayer with this key. `Ok(false)` when it does not
    /// exist.
    fn delete_sublayer(&self, key: Guid) -> Result<bool, WfpError> {
        let key = key.to_windows();
        // SAFETY: the handle is open and `key` is a valid GUID for the call.
        let result = unsafe { FwpmSubLayerDeleteByKey0(self.raw_handle(), &key) };
        deleted_or_absent("FwpmSubLayerDeleteByKey0", result, code::SUBLAYER_NOT_FOUND)
    }

    /// Deletes the provider with this key. `Ok(false)` when it does not
    /// exist.
    fn delete_provider(&self, key: Guid) -> Result<bool, WfpError> {
        let key = key.to_windows();
        // SAFETY: the handle is open and `key` is a valid GUID for the call.
        let result = unsafe { FwpmProviderDeleteByKey0(self.raw_handle(), &key) };
        deleted_or_absent("FwpmProviderDeleteByKey0", result, code::PROVIDER_NOT_FOUND)
    }
}

/// Interprets the result of a "delete by key" call: `Ok(true)` deleted,
/// `Ok(false)` not found.
fn deleted_or_absent(call: &'static str, result: u32, not_found: u32) -> Result<bool, WfpError> {
    if result == not_found {
        return Ok(false);
    }
    check(call, result).map(|()| true)
}

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(own: &[u64], foreign: usize, sublayer: Option<Option<Guid>>, provider: bool) -> PurgeScan {
        PurgeScan {
            own_filters: own.iter().copied().map(FilterId).collect(),
            foreign_filters_in_sublayer: foreign,
            sublayer,
            provider_present: provider,
        }
    }

    #[test]
    fn filters_go_first_then_the_sublayer_then_the_provider() {
        for mode in [WfpMode::Installed, WfpMode::Lab] {
            let ours = Some(Some(mode.provider_key()));
            let plan = plan_purge(mode, &scan(&[30, 10, 20, 10], 0, ours, true));
            assert_eq!(
                plan.steps,
                vec![
                    PurgeStep::Filter(FilterId(10)),
                    PurgeStep::Filter(FilterId(20)),
                    PurgeStep::Filter(FilterId(30)),
                    PurgeStep::Sublayer,
                    PurgeStep::Provider,
                ],
                "{mode}: ascending ids, each once, then the sublayer, then the provider"
            );
            assert_eq!((plan.sublayer, plan.provider), (ObjectFate::Deleted, ObjectFate::Deleted));
            assert!(!plan.sublayer_names_other_provider);
        }
    }

    #[test]
    fn a_second_purge_has_nothing_to_do() {
        let plan = plan_purge(WfpMode::Lab, &scan(&[], 0, None, false));
        assert!(plan.steps.is_empty());
        assert_eq!((plan.sublayer, plan.provider), (ObjectFate::Absent, ObjectFate::Absent));
        let purged = Purged {
            mode: WfpMode::Lab,
            filters_deleted: 0,
            filters_vanished: 0,
            sublayer: plan.sublayer,
            provider: plan.provider,
            foreign_filters_in_sublayer: 0,
            sublayer_names_other_provider: false,
        };
        assert!(purged.is_noop());
        assert!(purged.nothing_left());
    }

    #[test]
    fn partial_leftovers_are_purged_in_the_same_order() {
        let mode = WfpMode::Installed;
        let ours = Some(Some(mode.provider_key()));
        // Filters only (their provider and sublayer are gone): only the filters.
        assert_eq!(plan_purge(mode, &scan(&[5], 0, None, false)).steps, vec![PurgeStep::Filter(FilterId(5))]);
        // A provider alone.
        let plan = plan_purge(mode, &scan(&[], 0, None, true));
        assert_eq!(plan.steps, vec![PurgeStep::Provider]);
        assert_eq!((plan.sublayer, plan.provider), (ObjectFate::Absent, ObjectFate::Deleted));
        // A sublayer without its provider.
        let plan = plan_purge(mode, &scan(&[], 0, ours, false));
        assert_eq!(plan.steps, vec![PurgeStep::Sublayer]);
        assert_eq!((plan.sublayer, plan.provider), (ObjectFate::Deleted, ObjectFate::Absent));
    }

    #[test]
    fn another_providers_filter_in_the_sublayer_keeps_the_sublayer_and_the_provider() {
        let mode = WfpMode::Installed;
        let plan = plan_purge(mode, &scan(&[7, 8], 1, Some(Some(mode.provider_key())), true));
        assert_eq!(plan.steps, vec![PurgeStep::Filter(FilterId(7)), PurgeStep::Filter(FilterId(8))]);
        assert_eq!((plan.sublayer, plan.provider), (ObjectFate::Kept, ObjectFate::Kept));
        let purged = Purged {
            mode,
            filters_deleted: 2,
            filters_vanished: 0,
            sublayer: plan.sublayer,
            provider: plan.provider,
            foreign_filters_in_sublayer: 1,
            sublayer_names_other_provider: false,
        };
        assert!(!purged.is_noop());
        assert!(!purged.nothing_left());
    }

    #[test]
    fn a_sublayer_naming_another_provider_is_never_touched() {
        let mode = WfpMode::Lab;
        for named in [Some(Guid(0x1234)), None, Some(WfpMode::Installed.provider_key())] {
            let plan = plan_purge(mode, &scan(&[1], 0, Some(named), true));
            assert!(plan.sublayer_names_other_provider, "{named:?}");
            assert_eq!(plan.sublayer, ObjectFate::Kept);
            // It does not name the set's provider, so the provider can go.
            assert_eq!(plan.provider, ObjectFate::Deleted);
            assert_eq!(plan.steps, vec![PurgeStep::Filter(FilterId(1)), PurgeStep::Provider]);
        }
    }

    #[test]
    fn the_dev_set_is_never_purged() {
        assert_eq!(purge(WfpMode::Dev), Err(WfpError::NotPersistent { mode: WfpMode::Dev }));
        assert!(WfpError::NotPersistent { mode: WfpMode::Dev }.is_usage_error());
    }

    #[test]
    fn delete_results_are_mapped() {
        let not_found = code::SUBLAYER_NOT_FOUND;
        assert_eq!(deleted_or_absent("X", 0, not_found), Ok(true));
        assert_eq!(deleted_or_absent("X", not_found, not_found), Ok(false));
        assert_eq!(deleted_or_absent("X", 5, not_found), Err(WfpError::AccessDenied { call: "X" }));
        assert_eq!(
            deleted_or_absent("X", code::IN_USE, not_found),
            Err(WfpError::Api { call: "X", code: code::IN_USE })
        );
    }

    #[test]
    fn the_result_serialises_with_snake_case_fates() {
        let purged = Purged {
            mode: WfpMode::Lab,
            filters_deleted: 4,
            filters_vanished: 0,
            sublayer: ObjectFate::Deleted,
            provider: ObjectFate::Deleted,
            foreign_filters_in_sublayer: 0,
            sublayer_names_other_provider: false,
        };
        let json = serde_json::to_value(&purged).unwrap();
        assert_eq!(json["mode"], "lab");
        assert_eq!(json["sublayer"], "deleted");
        assert_eq!(json["filters_deleted"], 4);
        assert_eq!(serde_json::to_value(ObjectFate::Kept).unwrap(), "kept");
        assert!(purged.nothing_left() && !purged.is_noop());
    }
}
