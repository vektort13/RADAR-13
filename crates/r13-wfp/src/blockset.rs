//! The block set: "these applications, and only these, are blocked, each for
//! these users".
//!
//! The service keeps the list of programs that must ask before they use the
//! network (and of those the user has denied). It does not want to track
//! filter ids across "deny", "allow" and "retry"; it wants to say what the
//! list is now. [`Engine::set_blocked`] does that in one transaction, and
//! [`resolve_apps`] turns the Win32 paths of the list into application
//! identifiers and reports the paths for which that is impossible.
//!
//! # Targets and their scope
//!
//! An element of the list is a [`BlockTarget`]: an application and a scope.
//!
//! * **Machine-wide** (`user: None`): the filters reach every process
//!   started from the image, whoever runs it.
//! * **One user** (`user: Some(sid)`): every filter also carries the user
//!   condition of the [`crate::user`] module, so it reaches only processes
//!   whose token carries that SID; the same program run by another user is
//!   not touched. This is the scope of a restriction asked for by a user
//!   without elevation (the service decides which scope a rule has; this
//!   crate only applies it).
//!
//! The identity of a target is the pair (application, scope): the same
//! application machine-wide and for a user, or for two users, are different
//! targets with their own four filters. Both may be in force together; the
//! machine-wide one then already covers the user's processes.
//! [`Engine::set_blocked_apps`] is [`Engine::set_blocked`] with every
//! application machine-wide.
//!
//! # Deny / allow / retry with a block set
//!
//! 1. At start: [`Engine::open_dynamic`] (developer console) or
//!    [`Engine::open`] with a persistent set (installed service), subscribe
//!    to net events ([`crate::NetEventSubscription`]), then
//!    [`Engine::set_blocked`] with every target that must ask first. In a
//!    persistent set the result's drift says how the store differed from
//!    that list at start.
//! 2. A blocked program tries to connect: the attempt fails at once, and up
//!    to about a second later a [`crate::NetDrop`] arrives. It is "ours"
//!    when [`BlockSet::app_of_filter`] knows its filter id (the entry also
//!    names the scope); the model observation comes from
//!    [`crate::NetDrop::attribute`].
//! 3. **Allow**: call [`Engine::set_blocked`] again without that target.
//!    **Deny**: nothing to do, the target stays in the set. **Retry** is up
//!    to the program or the user; the refused attempt is gone.
//! 4. A rule is added, removed, or a file appears or disappears: resolve
//!    again and call [`Engine::set_blocked`] with the new list. Calling it
//!    with an unchanged list changes nothing in the engine.
//!
//! # What "blocked" means here
//!
//! A target is blocked when the engine holds, for its application identifier
//! and its scope, one filter of the engine's object set ([`crate::WfpMode`])
//! in the canonical form at each of the four layers [`Layer::ALL`]: outbound
//! IPv4 and IPv6 (connect) and inbound IPv4 and IPv6 (receive/accept). The
//! canonical form is: action [`Action::Block`], in the set's sublayer, the
//! application condition and, for a user scope, the user condition and no
//! other condition (one condition machine-wide, two for a user), weight
//! [`BLOCK_FILTER_WEIGHT`], persistent exactly when the set is (Installed,
//! Lab; never in Dev), never boot-time.
//!
//! # Algorithm of [`Engine::set_blocked`]
//!
//! "Own" below means "provider key of the engine's set"
//! ([`crate::WfpMode::provider_key`]); the same steps run for every set.
//!
//! 1. **Cap.** If more than [`MAX_BLOCKED_APPS`] targets are given the call
//!    fails with [`WfpError::TooManyApps`] before any engine call.
//! 2. **Lab guard.** In the Lab set, a target whose application path has no
//!    `target` directory ([`crate::lab_path_allowed`]) fails the call with
//!    [`WfpError::LabAppRefused`] before any engine call.
//! 3. **Unique.** Targets that are equal (same identifier, same scope) are
//!    counted once.
//! 4. **Begin** one read/write transaction. Everything below happens inside
//!    it; any failure aborts it and the engine is left exactly as it was.
//! 5. **Own the objects.** Add the set's provider and sublayer if they do
//!    not exist (persistent in a persistent set). **Dev:** if they exist and
//!    this session did not create them, another live RADAR-13 session owns
//!    them (dynamic objects are private to their session): the call fails
//!    with [`WfpError::OwnedByAnotherSession`] (reason code
//!    `wfp.owned_by_another_session`). This is checked even when there is
//!    nothing to add, so the service learns at once that another process
//!    holds the filters. **Installed, Lab:** existing objects were left by an
//!    earlier session and are adopted.
//! 6. **Read** every own filter ([`Engine::list_own_filters`]), in ascending
//!    order of filter id. This is the store as it is, whatever the service
//!    believes it holds.
//! 7. **Plan** (a pure function, unit-tested without an engine). Each own
//!    filter names the target (application path, user) that its conditions
//!    name, as [`FilterInfo::app_path`] and [`FilterInfo::user`] read them; a
//!    second condition that is not a recognised user condition leaves the
//!    user empty, and the filter is then not canonical. For each own filter,
//!    in that order:
//!    * it is *kept* when it is in the canonical form, names a target of the
//!      new set (path and user both equal), and no filter has been kept yet
//!      for that target at that layer;
//!    * otherwise it is *removed*: it names a target outside the set (another
//!      application, or the same application with another scope), or it is a
//!      duplicate, or it has another shape (a permit, another weight, another
//!      sublayer, the wrong persistence, a condition too many), for example
//!      because it was added through [`crate::Transaction::add_app_filter`].
//!
//!    Then, for each target of the set and each of the four layers without a
//!    kept filter, a filter is *added* (with the target's user condition).
//! 8. **Drift** (persistent sets only; pure, unit-tested): compare what step
//!    6 read with what this session expected the store to hold. See *Drift*
//!    below.
//! 9. **Apply**: delete the filters to remove (each is read back first and
//!    deleted only if its provider key is the set's), add the missing ones
//!    (persistent in a persistent set).
//! 10. **Commit.** The network stack sees all of it at once. In a persistent
//!     set the committed block set becomes the baseline of the next drift
//!     report.
//!
//! After a successful call the own filters in the engine are exactly four
//! canonical block filters per target of the set, and nothing else. The
//! call never touches a filter of another provider, including another
//! RADAR-13 set: it reads only filters whose provider key is the set's and
//! the deletion checks that key again.
//!
//! The result ([`BlockChange`]) says what changed and what is in force:
//!
//! * `targets_added`: targets of the set that had no own filter before;
//! * `targets_removed`: targets named by own filters that are no longer in
//!   the set (that scope of that application is no longer restricted by this
//!   set);
//! * `targets_repaired`: targets of the set whose filters were incomplete or
//!   in another shape and were put right;
//! * `added`, `repaired`: the application paths of `targets_added` and
//!   `targets_repaired`; `removed`: the application paths of
//!   `targets_removed` that no target of the new set names in any scope
//!   (applications this set no longer restricts for anyone). With
//!   machine-wide targets only, these three are exactly the target lists'
//!   paths;
//! * `filters_added`, `filters_removed`: the number of engine objects
//!   touched; both zero means the call was a no-op;
//! * `blocked`: the whole set with the four filter ids of each target;
//! * `drift`: `None` in the Dev set; in a persistent set, what the store held
//!   that this session did not expect (below).
//!
//! # Drift (Installed and Lab)
//!
//! Persistent filters outlive the service, so the store can differ from what
//! the service believes: a restriction whose end passed while the service was
//! down is still there; an administrator or another product deleted or added
//! filters under RADAR-13's keys; a crash happened between two applies. The
//! call never repairs such a difference silently: it repairs it (steps 7 and
//! 9) **and** reports it in [`BlockChange::drift`], so that the service can
//! journal it with counts and a reason.
//!
//! The baseline ([`DriftBaseline`]) is what this session expected:
//!
//! 1. **The first successful call after the engine was opened** (and the
//!    first after [`Engine::purge`]): nothing is known about the store, so the
//!    expectation is the requested set in canonical form.
//!    [`DriftBaseline::RequestedSet`]: `missing_filters` = the filters step 7
//!    adds, `extra_filters` = the filters step 7 removes. At the start of the
//!    service this is exactly "the store against the policy".
//! 2. **Every later call**: the expectation is the block set this session
//!    committed last, filter by filter (run-time ids).
//!    [`DriftBaseline::LastCommit`]: `missing_filters` = committed filters
//!    the store no longer has, `extra_filters` = own filters in the store
//!    that the commit did not have. Changes the caller asks for (a new
//!    application, an allowed one) are not drift. Normally both are zero.
//!
//! `missing_apps` and `extra_apps` name the applications (NT paths, sorted,
//! each once) of those filters; a filter without an application condition is
//! counted but not named. The scope is not named in a drift report: a
//! missing user-scoped filter counts like a missing machine-wide one and
//! names its application only (no SID enters the report). A failed call
//! changes no baseline.
//!
//! What a drift report does **not** prove: who changed the store, or when.
//! An empty report proves only that the own filters at the moment of step 6
//! were the expected ones; a filter deleted and re-added by someone else with
//! the same shape gets a new run-time id and shows as one missing and one
//! extra filter against the last commit, but as nothing at a first call.
//!
//! # Constants
//!
//! * [`MAX_BLOCKED_APPS`] = 10 000 targets (an application in one scope is
//!   one target). Four filters each gives 40 000 filters, below
//!   [`crate::MAX_LISTED_FILTERS`] (65 536), so the set can always be read
//!   back. This covers the service policy's full rule capacity while
//!   bounding the time one transaction holds the engine's write lock.
//! * [`BLOCK_FILTER_WEIGHT`] = 1000. The weight only orders filters inside
//!   the RADAR-13 sublayer. All filters of a block set are blocks, so where
//!   two match one attempt (the same application machine-wide and for the
//!   user) the outcome is the same whichever decides; one value serves all.
//!   It is a constant so that a filter left by other code with another
//!   weight is recognised and replaced.
//!
//! # What the result does not prove
//!
//! * **Not that the program is cut off.** The filter matches the image that
//!   owns the socket. Other images acting for the program (the DNS Client
//!   service, a helper executable, a browser it opens) are not covered, and
//!   neither is a copy of the program under another path. See "Limits of
//!   this algorithm" in the crate documentation.
//! * **Not that it stays so.** In the Dev set the session is dynamic: when
//!   the process that holds the [`Engine`] ends, Windows deletes every filter
//!   (fail-open). In a persistent set the filters stay, but anyone who may
//!   write to the engine can delete them; the next call reports that as
//!   drift. [`Engine::own_filter`] checks one filter id cheaply.
//! * **Not that the path still names the same file.** The identifier is the
//!   NT device path at the moment [`resolve_apps`] ran. In a persistent set
//!   the filter keeps naming that device path across reboots; if the volume
//!   comes back under another device name the filter silently stops matching
//!   (see [`AppId`]) until the service resolves the path again.
//!
//! # Limits
//!
//! * **A user scope is an access check, not a person.** It reaches every
//!   process of that account, in every session, including programs the user
//!   did not start by hand; it does not reach the same program run by
//!   another account, by a service account or by `SYSTEM`. Processes with a
//!   restricted token or in an AppContainer were not measured and may not be
//!   matched by a user-scoped filter (see the [`crate::user`] module). A
//!   group SID given as the scope matches every member.
//! * **Do not mix with hand-made filters.** Every own filter that is not
//!   part of the new set is removed, including filters added through
//!   [`crate::Transaction::add_app_filter`] on the same session (in a
//!   persistent set they also show as drift). A session uses either the
//!   block set or the low-level calls.
//! * **Bounds of the drift report.** Its lists come from the own filters
//!   read in step 6 (at most [`crate::MAX_LISTED_FILTERS`]; more fails the
//!   call with [`WfpError::TooManyFilters`]) and from the last commit (at
//!   most [`MAX_BLOCKED_APPS`] applications), so they are bounded by those
//!   caps.
//! * **A new block reaches existing connections**, in two different ways
//!   (both measured on loopback TCP; details in the crate documentation).
//!   Connections the program *opened* are cut at their next packet and do
//!   not come back when the block is removed. Connections the program
//!   *accepted* are held back, not reset: what the program sends is dropped
//!   and retransmitted, a message from the peer was still delivered to the
//!   program, and when the block is removed the connection resumes.
//!   Applications that stay in the set are not touched by a later call:
//!   their filters are kept, not re-created.
//! * **An inbound refusal is reported several times.** The peer's SYN is
//!   dropped without an answer and the peer retries; the engine reports each
//!   one (measured: two reports for an attempt that gave up after 3 s). Use
//!   [`crate::NetDrop::same_flow`] to count them as one attempt.
//! * **File names that are not valid UTF-16.** The engine reports a filter's
//!   application as text. For a path with an unpaired surrogate the text is
//!   lossy (U+FFFD), so an existing filter cannot be recognised with
//!   certainty; such an application is re-installed on every call (its
//!   filters are removed and added again) instead of being trusted. The
//!   result is still correct, the call is just not a no-op for it (and at a
//!   first call in a persistent set its filters show as drift).
//! * **Cost.** Each call walks all filters of the engine once inside the
//!   transaction (measured: about 50 ms for 843 filters) and holds the
//!   engine's write lock meanwhile.
//! * **What was run.** The plan and the drift report are covered by unit
//!   tests. Live tests (`#[ignore]`, elevated) cover, in the Dev set: a
//!   first call, a repeated call that changes nothing, replacing one
//!   application by another, emptying the set, the take-over of hand-made
//!   filters, the effect on a real TCP connect over IPv4 and IPv6, and the
//!   refusal in a second session; in the Lab set: blocks that outlive their
//!   session, drift at a first call and after an outside deletion, and the
//!   coexistence with a Dev session. Phase H of
//!   `examples/wfp_deny_retry.rs` runs deny, allow and retry through the
//!   block set in both directions with a second image as the peer, and its
//!   phase I runs user scopes: scoped to the running user the program is
//!   refused, scoped to another account it is not, scoped to the
//!   Administrators group the elevated program is refused;
//!   `examples/wfp_persistent_lab.rs` runs the Lab set with a killed owner
//!   process and, in its phase U, with a user-scoped target that a new
//!   session adopts unchanged and that replaces the machine-wide filters of
//!   the same program (reported as drift at that session's first call). A
//!   set near the cap was not
//!   installed in the lab, and the Installed set was never used live. A
//!   second interactive account was not used: that a user-scoped filter
//!   spares another person's processes is shown with service accounts as the
//!   "other user", not with a process of another person.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::appid::AppId;
use crate::engine::{Engine, FilterId, FilterInfo};
use crate::error::WfpError;
use crate::layer::{Action, Layer};
use crate::mode::{WfpMode, lab_path_allowed};
use crate::user::UserSid;

/// Largest number of targets (an application in one scope) one block set
/// may hold; see the [module documentation](self) for why.
/// [`Engine::set_blocked`] and [`Engine::set_blocked_apps`] refuse a longer
/// list with [`WfpError::TooManyApps`] and change nothing; [`resolve_apps`]
/// reports every path beyond the cap as unresolved.
pub const MAX_BLOCKED_APPS: usize = 10_000;

/// Weight of every filter of a block set inside the RADAR-13 sublayer.
pub const BLOCK_FILTER_WEIGHT: u64 = 1_000;

/// Display name of a block-set filter at `layer`, as system tools show it
/// (`netsh wfp show filters`). Fixed texts: no part of a name comes from a
/// path or from any other outside input.
pub const fn block_filter_name(layer: Layer) -> &'static str {
    match layer {
        Layer::ConnectV4 => "RADAR-13 block: outbound IPv4",
        Layer::ConnectV6 => "RADAR-13 block: outbound IPv6",
        Layer::RecvAcceptV4 => "RADAR-13 block: inbound IPv4",
        Layer::RecvAcceptV6 => "RADAR-13 block: inbound IPv6",
    }
}

/// One value per layer, addressed by [`Layer`] without indexing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PerLayer<T> {
    connect_v4: T,
    connect_v6: T,
    recv_accept_v4: T,
    recv_accept_v6: T,
}

impl<T> PerLayer<T> {
    fn get(&self, layer: Layer) -> &T {
        match layer {
            Layer::ConnectV4 => &self.connect_v4,
            Layer::ConnectV6 => &self.connect_v6,
            Layer::RecvAcceptV4 => &self.recv_accept_v4,
            Layer::RecvAcceptV6 => &self.recv_accept_v6,
        }
    }

    fn get_mut(&mut self, layer: Layer) -> &mut T {
        match layer {
            Layer::ConnectV4 => &mut self.connect_v4,
            Layer::ConnectV6 => &mut self.connect_v6,
            Layer::RecvAcceptV4 => &mut self.recv_accept_v4,
            Layer::RecvAcceptV6 => &mut self.recv_accept_v6,
        }
    }
}

/// The four filters that block one application, one per layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct LayerFilters {
    /// The filter at [`Layer::ConnectV4`] (outbound IPv4).
    pub connect_v4: FilterId,
    /// The filter at [`Layer::ConnectV6`] (outbound IPv6).
    pub connect_v6: FilterId,
    /// The filter at [`Layer::RecvAcceptV4`] (inbound IPv4).
    pub recv_accept_v4: FilterId,
    /// The filter at [`Layer::RecvAcceptV6`] (inbound IPv6).
    pub recv_accept_v6: FilterId,
}

impl LayerFilters {
    /// The filter at `layer`.
    pub const fn get(&self, layer: Layer) -> FilterId {
        match layer {
            Layer::ConnectV4 => self.connect_v4,
            Layer::ConnectV6 => self.connect_v6,
            Layer::RecvAcceptV4 => self.recv_accept_v4,
            Layer::RecvAcceptV6 => self.recv_accept_v6,
        }
    }

    /// All four, in the order of [`Layer::ALL`].
    pub const fn all(&self) -> [FilterId; 4] {
        [self.connect_v4, self.connect_v6, self.recv_accept_v4, self.recv_accept_v6]
    }

    /// The layer at which `id` is one of the four, if it is.
    pub fn layer_of(&self, id: FilterId) -> Option<Layer> {
        Layer::ALL.into_iter().find(|layer| self.get(*layer) == id)
    }
}

/// One element of a block set: an application and the scope of its block.
/// The pair is the target's identity (see *Targets and their scope* in the
/// [module documentation](self)).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlockTarget {
    /// The application.
    pub app: AppId,
    /// `None`: machine-wide, every process started from the image, whoever
    /// runs it. `Some(user)`: only processes whose token carries this SID
    /// (the [`crate::user`] module says what that match covers).
    pub user: Option<UserSid>,
}

impl BlockTarget {
    /// The application blocked for every user of the computer.
    pub fn machine_wide(app: AppId) -> BlockTarget {
        BlockTarget { app, user: None }
    }

    /// The application blocked for the processes of one user only.
    pub fn for_user(app: AppId, user: UserSid) -> BlockTarget {
        BlockTarget { app, user: Some(user) }
    }
}

impl From<AppId> for BlockTarget {
    /// The same as [`BlockTarget::machine_wide`].
    fn from(app: AppId) -> BlockTarget {
        BlockTarget::machine_wide(app)
    }
}

/// A target as the engine's filters name it: the application's NT path (as
/// WFP spells it) and the scope. Lists of these in [`BlockChange`] are
/// sorted by path, then machine-wide before users, users by SID text.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct BlockTargetName {
    /// NT device path of the image.
    pub nt_path: String,
    /// `None` for machine-wide. Left out of the JSON form when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserSid>,
}

/// One blocked target as it stands in the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlockedApp {
    /// NT device path of the image, as WFP spells it (lower case); the value
    /// a [`crate::NetDrop`] carries in `app_path`.
    pub nt_path: String,
    /// The scope: `None` machine-wide, otherwise the user whose processes
    /// the four filters reach. Left out of the JSON form when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserSid>,
    /// The run-time ids of its four block filters.
    pub filters: LayerFilters,
}

/// The targets blocked after a call to [`Engine::set_blocked`] (or
/// [`Engine::set_blocked_apps`]), sorted by NT path, then machine-wide
/// before users, users by SID text.
///
/// It is a description of the engine at the moment the call committed. It
/// does not watch the engine: keep the latest one and drop older ones.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BlockSet {
    apps: Vec<BlockedApp>,
    /// Filter id -> position in `apps`.
    #[serde(skip)]
    by_filter: BTreeMap<FilterId, usize>,
}

impl BlockSet {
    fn new(mut apps: Vec<BlockedApp>) -> BlockSet {
        apps.sort_by(|a, b| (&a.nt_path, &a.user).cmp(&(&b.nt_path, &b.user)));
        let mut by_filter = BTreeMap::new();
        for (position, app) in apps.iter().enumerate() {
            for id in app.filters.all() {
                by_filter.insert(id, position);
            }
        }
        BlockSet { apps, by_filter }
    }

    /// The blocked targets, in the order of the type's documentation.
    pub fn apps(&self) -> &[BlockedApp] {
        &self.apps
    }

    /// Number of blocked targets.
    pub fn len(&self) -> usize {
        self.apps.len()
    }

    /// Whether nothing is blocked.
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    /// The first entry for an application, by NT path (case ignored, like
    /// [`AppId::matches_nt_path`]): its machine-wide entry when it has one,
    /// otherwise the entry of the user whose SID text sorts first. Use
    /// [`BlockSet::target`] to ask for one scope.
    pub fn app(&self, nt_path: &str) -> Option<&BlockedApp> {
        let wanted = nt_path.to_lowercase();
        self.apps.iter().find(|app| app.nt_path.to_lowercase() == wanted)
    }

    /// The entry for one target: NT path (case ignored) and scope (`None`
    /// for machine-wide).
    pub fn target(&self, nt_path: &str, user: Option<&UserSid>) -> Option<&BlockedApp> {
        let wanted = nt_path.to_lowercase();
        self.apps.iter().find(|app| app.user.as_ref() == user && app.nt_path.to_lowercase() == wanted)
    }

    /// The target whose block filter has this run-time id: the way to tell
    /// that a [`crate::NetDrop`] was caused by this block set
    /// (`set.app_of_filter(drop.filter_id)`), and for which application and
    /// scope. `None` for a drop by any other filter, RADAR-13's or not.
    pub fn app_of_filter(&self, id: FilterId) -> Option<&BlockedApp> {
        self.by_filter.get(&id).and_then(|position| self.apps.get(*position))
    }

    /// Whether `id` is one of the filters of this block set.
    pub fn owns(&self, id: FilterId) -> bool {
        self.by_filter.contains_key(&id)
    }
}

/// What a call to [`Engine::set_blocked`] (or [`Engine::set_blocked_apps`])
/// changed, and what is in force now. Paths are NT device paths as WFP
/// spells them; every list is sorted and holds each entry once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlockChange {
    /// The application paths of [`BlockChange::targets_added`]. Their
    /// existing connections (in that scope) are cut at the next packet.
    pub added: Vec<String>,
    /// The application paths of [`BlockChange::targets_removed`] that no
    /// target of the new set names in any scope: this set no longer
    /// restricts them for anyone.
    pub removed: Vec<String>,
    /// The application paths of [`BlockChange::targets_repaired`].
    pub repaired: Vec<String>,
    /// Targets of the new set that had no filter of this object set before
    /// the call.
    pub targets_added: Vec<BlockTargetName>,
    /// Targets named by filters of this object set before the call that are
    /// not in the new set (a filter's target is its application path and
    /// its user, as [`FilterInfo`] reads them; a filter whose extra
    /// condition is not a recognised user condition counts as its path's
    /// machine-wide target).
    pub targets_removed: Vec<BlockTargetName>,
    /// Targets of the new set that had filters of this object set before,
    /// but not exactly the four canonical ones; the difference was put
    /// right.
    pub targets_repaired: Vec<BlockTargetName>,
    /// Number of filters added to the engine by this call.
    pub filters_added: usize,
    /// Number of filters deleted from the engine by this call.
    pub filters_removed: usize,
    /// Everything blocked after the call.
    pub blocked: BlockSet,
    /// `None` in the Dev set (a dynamic session's objects cannot be changed
    /// by anyone else and end with it). In a persistent set: what the store
    /// held that this session did not expect. See *Drift* in the
    /// [module documentation](self).
    pub drift: Option<Drift>,
}

impl BlockChange {
    /// Whether the call found the engine already in the requested state and
    /// touched no filter.
    pub fn is_noop(&self) -> bool {
        self.filters_added == 0 && self.filters_removed == 0
    }
}

/// What the store was compared with to find drift. See *Drift* in the
/// [module documentation](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftBaseline {
    /// The first successful call after the engine was opened (or purged):
    /// the store against the requested set.
    RequestedSet,
    /// A later call: the store against the block set this session
    /// committed last.
    LastCommit,
}

/// What the persistent store held that the session did not expect. See
/// *Drift* in the [module documentation](self) for both baselines and what a
/// report does not prove.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Drift {
    /// What the store was compared with.
    pub baseline: DriftBaseline,
    /// Applications with expected filters the store did not have (NT paths,
    /// sorted, each once).
    pub missing_apps: Vec<String>,
    /// Expected filters the store did not have.
    pub missing_filters: usize,
    /// Applications named by own filters in the store that were not
    /// expected (NT paths, sorted, each once).
    pub extra_apps: Vec<String>,
    /// Own filters in the store that were not expected, including
    /// duplicates, filters in another shape and filters without an
    /// application condition.
    pub extra_filters: usize,
}

impl Drift {
    /// Whether the store held exactly what was expected.
    pub fn is_empty(&self) -> bool {
        self.missing_filters == 0 && self.extra_filters == 0
    }
}

/// One Win32 path that was converted into an application identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedApp {
    /// Position of the path in the list given to [`resolve_apps`].
    pub index: usize,
    /// The path as given (lossily converted to text if it is not valid
    /// Unicode; `index` identifies it exactly).
    pub path: String,
    /// Its application identifier.
    pub app: AppId,
}

/// One Win32 path that could not be converted, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedApp {
    /// Position of the path in the list given to [`resolve_apps`].
    pub index: usize,
    /// The path as given (lossily converted to text if it is not valid
    /// Unicode).
    pub path: String,
    /// Why no identifier could be derived: [`WfpError::InvalidPath`] (empty,
    /// relative, NUL, too long), [`WfpError::ImageNotFound`] (no such file
    /// or directory), [`WfpError::AccessDenied`], [`WfpError::TooManyApps`]
    /// (the path is beyond [`MAX_BLOCKED_APPS`] and was not looked at), or
    /// another failure of `FwpmGetAppIdFromFileName0`.
    pub error: WfpError,
}

/// The outcome of [`resolve_apps`]: every input path is in exactly one of
/// the two lists, in input order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedApps {
    /// The paths that have an application identifier.
    pub apps: Vec<ResolvedApp>,
    /// The paths that have none. A program in this list is **not blocked**:
    /// the service must show its rule as not enforced, not as active.
    pub unresolved: Vec<UnresolvedApp>,
}

impl ResolvedApps {
    /// The identifiers, in input order, ready for
    /// [`Engine::set_blocked_apps`] (which counts equal ones once).
    pub fn app_ids(&self) -> Vec<AppId> {
        self.apps.iter().map(|resolved| resolved.app.clone()).collect()
    }

    /// The Win32 paths (as given) that resolved to this NT path. Several
    /// spellings of one file (a `subst` drive, a junction, another case)
    /// resolve to the same identifier.
    pub fn paths_of<'a>(&'a self, nt_path: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.apps
            .iter()
            .filter(move |resolved| resolved.app.matches_nt_path(nt_path))
            .map(|resolved| resolved.path.as_str())
    }
}

/// Converts Win32 paths of executables into application identifiers, and
/// reports the paths that cannot be converted instead of failing as a whole.
///
/// For one path use [`AppId::from_file`]; this function applies it to a list
/// and keeps going:
///
/// 1. the first [`MAX_BLOCKED_APPS`] paths are passed to
///    [`AppId::from_file`] one by one; a path that yields an identifier goes
///    to [`ResolvedApps::apps`], any other to [`ResolvedApps::unresolved`]
///    with its error;
/// 2. every path beyond the cap goes to `unresolved` with
///    [`WfpError::TooManyApps`] without being looked at.
///
/// A path must be absolute and the file must exist, because Windows opens
/// the file to find its device path (following links, junctions and `subst`
/// drives at that moment). So a rule for a program that is not installed (or
/// whose removable volume is absent) cannot be enforced until the file
/// exists: the path stays in `unresolved`, and the caller must resolve again
/// later. No engine session and no elevation are needed.
///
/// What the result does not prove: that the path will still name the same
/// file, or the same device path, later (see [`AppId`]).
pub fn resolve_apps<P: AsRef<Path>>(paths: &[P]) -> ResolvedApps {
    resolve_capped(paths, MAX_BLOCKED_APPS)
}

fn resolve_capped<P: AsRef<Path>>(paths: &[P], cap: usize) -> ResolvedApps {
    let mut resolved = ResolvedApps::default();
    for (index, path) in paths.iter().enumerate() {
        let path = path.as_ref();
        let text = path.display().to_string();
        let outcome = if index < cap { AppId::from_file(path) } else { Err(WfpError::TooManyApps { limit: cap }) };
        match outcome {
            Ok(app) => resolved.apps.push(ResolvedApp { index, path: text, app }),
            Err(error) => resolved.unresolved.push(UnresolvedApp { index, path: text, error }),
        }
    }
    resolved
}

/// What has to be done to the engine to reach a block set. Indexes refer to
/// the list of unique targets the plan was made for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Plan {
    /// Own filters to delete, in ascending id order.
    remove: Vec<FilterId>,
    /// Filters to add: (target index, layer).
    add: Vec<(usize, Layer)>,
    /// Per target, the filters that are kept.
    kept: Vec<PerLayer<Option<FilterId>>>,
    /// Targets that had no own filter at all.
    added: Vec<usize>,
    /// Targets that had own filters, but not exactly the canonical four.
    repaired: Vec<usize>,
    /// Targets named by removed filters that are not in the set, sorted,
    /// each once.
    removed_targets: Vec<BlockTargetName>,
}

/// Whether an own filter of the set `mode` has the shape this module gives
/// its filters in that set (`in_own_sublayer` is relative to the set the
/// filter was listed for): one condition machine-wide, two (application and
/// a recognised user) for a user.
fn is_canonical(filter: &FilterInfo, mode: WfpMode) -> bool {
    filter.in_own_sublayer
        && filter.action == Some(Action::Block)
        && filter.layer.is_some()
        && filter.conditions == 1 + u32::from(filter.user.is_some())
        && filter.weight == Some(BLOCK_FILTER_WEIGHT)
        && filter.persistent == mode.is_persistent()
        && !filter.boot_time
}

/// Removes equal targets, keeping the first occurrence and the order.
fn unique_targets(desired: &[BlockTarget]) -> Vec<&BlockTarget> {
    let mut seen = std::collections::HashSet::with_capacity(desired.len());
    desired.iter().filter(|target| seen.insert(*target)).collect()
}

/// Step 7 of the algorithm in the [module documentation](self). Pure:
/// `own` is what the engine reported for the set `mode`, `desired` the
/// unique targets.
fn plan_block_set(own: &[FilterInfo], desired: &[&BlockTarget], mode: WfpMode) -> Plan {
    // (NT path, user) -> target index. An existing filter can be recognised
    // as "a filter of this target" only through the path text and the user
    // it reads back, so a target whose text is ambiguous (two identifiers
    // decode to the same text in the same scope, or the text is lossy)
    // never reuses a filter.
    let mut index_of: BTreeMap<(&str, Option<&UserSid>), usize> = BTreeMap::new();
    let mut reusable: Vec<bool> = desired.iter().map(|target| !target.app.nt_path().contains('\u{FFFD}')).collect();
    for (index, target) in desired.iter().enumerate() {
        if let Some(earlier) = index_of.insert((target.app.nt_path(), target.user.as_ref()), index) {
            for ambiguous in [earlier, index] {
                if let Some(flag) = reusable.get_mut(ambiguous) {
                    *flag = false;
                }
            }
        }
    }

    let mut plan = Plan { kept: vec![PerLayer::default(); desired.len()], ..Plan::default() };
    let mut had_filters = vec![false; desired.len()];
    let mut disturbed = vec![false; desired.len()];
    let mut removed_targets = BTreeSet::new();

    let mut ordered: Vec<&FilterInfo> = own.iter().collect();
    ordered.sort_by_key(|filter| filter.id);
    for filter in ordered {
        let target = filter.app_path.as_deref().and_then(|path| index_of.get(&(path, filter.user.as_ref())).copied());
        let Some(index) = target else {
            plan.remove.push(filter.id);
            if let Some(path) = &filter.app_path {
                removed_targets.insert(BlockTargetName { nt_path: path.clone(), user: filter.user.clone() });
            }
            continue;
        };
        if let Some(flag) = had_filters.get_mut(index) {
            *flag = true;
        }
        let slot = match (filter.layer, plan.kept.get_mut(index)) {
            (Some(layer), Some(slots)) if is_canonical(filter, mode) && reusable.get(index) == Some(&true) => {
                Some(slots.get_mut(layer))
            }
            _ => None,
        };
        match slot {
            Some(slot) if slot.is_none() => *slot = Some(filter.id),
            _ => {
                plan.remove.push(filter.id);
                if let Some(flag) = disturbed.get_mut(index) {
                    *flag = true;
                }
            }
        }
    }

    for (index, slots) in plan.kept.iter().enumerate() {
        let mut missing = 0;
        for layer in Layer::ALL {
            if slots.get(layer).is_none() {
                plan.add.push((index, layer));
                missing += 1;
            }
        }
        let had = had_filters.get(index) == Some(&true);
        let touched = missing > 0 || disturbed.get(index) == Some(&true);
        match (had, touched) {
            (false, _) => plan.added.push(index),
            (true, true) => plan.repaired.push(index),
            (true, false) => {}
        }
    }
    plan.removed_targets = removed_targets.into_iter().collect();
    plan
}

/// Sorted, de-duplicated copies of `paths`.
fn sorted_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    paths.into_iter().collect::<BTreeSet<&str>>().into_iter().map(str::to_string).collect()
}

/// The names of the targets at `indexes` of `desired`, sorted, each once.
fn target_names(indexes: &[usize], desired: &[&BlockTarget]) -> Vec<BlockTargetName> {
    indexes
        .iter()
        .filter_map(|index| desired.get(*index))
        .map(|target| BlockTargetName { nt_path: target.app.nt_path().to_string(), user: target.user.clone() })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The application-level lists of a [`BlockChange`] from its target lists
/// (see the field documentation): `(added, removed, repaired)`.
fn app_projection(
    added: &[BlockTargetName],
    removed: &[BlockTargetName],
    repaired: &[BlockTargetName],
    desired: &[&BlockTarget],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let still_named: BTreeSet<&str> = desired.iter().map(|target| target.app.nt_path()).collect();
    let paths = |names: &[BlockTargetName]| sorted_paths(names.iter().map(|name| name.nt_path.as_str()));
    let gone =
        sorted_paths(removed.iter().map(|name| name.nt_path.as_str()).filter(|path| !still_named.contains(path)));
    (paths(added), gone, paths(repaired))
}

/// Step 8, first baseline: the store (`own`) against the requested set, as
/// the plan for that set already measures it. Pure.
fn drift_against_request(own: &[FilterInfo], plan: &Plan, desired: &[&BlockTarget]) -> Drift {
    let removed: BTreeSet<FilterId> = plan.remove.iter().copied().collect();
    Drift {
        baseline: DriftBaseline::RequestedSet,
        missing_apps: sorted_paths(
            plan.add.iter().filter_map(|(index, _)| desired.get(*index)).map(|target| target.app.nt_path()),
        ),
        missing_filters: plan.add.len(),
        extra_apps: sorted_paths(
            own.iter().filter(|filter| removed.contains(&filter.id)).filter_map(|filter| filter.app_path.as_deref()),
        ),
        extra_filters: plan.remove.len(),
    }
}

/// Step 8, later baseline: the store (`own`) against the block set this
/// session committed last, by run-time filter id. Pure.
fn drift_against_commit(own: &[FilterInfo], last: &BlockSet) -> Drift {
    let in_store: BTreeSet<FilterId> = own.iter().map(|filter| filter.id).collect();
    let mut missing_apps = BTreeSet::new();
    let mut missing_filters = 0;
    for app in last.apps() {
        for id in app.filters.all() {
            if !in_store.contains(&id) {
                missing_filters += 1;
                missing_apps.insert(app.nt_path.as_str());
            }
        }
    }
    let extra: Vec<&FilterInfo> = own.iter().filter(|filter| !last.owns(filter.id)).collect();
    Drift {
        baseline: DriftBaseline::LastCommit,
        missing_apps: sorted_paths(missing_apps),
        missing_filters,
        extra_apps: sorted_paths(extra.iter().filter_map(|filter| filter.app_path.as_deref())),
        extra_filters: extra.len(),
    }
}

impl Engine {
    /// [`Engine::set_blocked`] with every application machine-wide
    /// ([`BlockTarget::machine_wide`]): the call for a policy without user
    /// scopes. Same result, errors and guarantees.
    pub fn set_blocked_apps(&self, desired: &[AppId]) -> Result<BlockChange, WfpError> {
        if desired.len() > MAX_BLOCKED_APPS {
            return Err(WfpError::TooManyApps { limit: MAX_BLOCKED_APPS });
        }
        let targets: Vec<BlockTarget> = desired.iter().cloned().map(BlockTarget::machine_wide).collect();
        self.set_blocked(&targets)
    }

    /// Makes the set of targets blocked by the engine's object set
    /// ([`Engine::mode`]) equal to `desired`, in one transaction, and reports
    /// what changed and, in a persistent set, what the store held that this
    /// session did not expect ([`BlockChange::drift`]).
    ///
    /// After a successful call the own filters in the engine are exactly one
    /// [`Action::Block`] filter per target of `desired` at each of the four
    /// layers (outbound and inbound, IPv4 and IPv6), with the target's user
    /// condition when it has a user, persistent in a persistent set, and no
    /// other. Filters of other providers, including the other RADAR-13 sets,
    /// are never read as candidates and never touched. Calling it again with
    /// the same set touches nothing ([`BlockChange::is_noop`]); calling it
    /// with an empty slice removes every own filter (the provider and the
    /// sublayer stay; [`Engine::purge`] removes them). The numbered
    /// algorithm, the drift report, the constants and the limits are in the
    /// [module documentation](self).
    ///
    /// Must be called outside any open [`crate::Transaction`] of this
    /// session.
    ///
    /// # Errors
    /// Nothing is changed when the call fails.
    /// * [`WfpError::TooManyApps`] for more than [`MAX_BLOCKED_APPS`]
    ///   targets;
    /// * [`WfpError::LabAppRefused`] in the Lab set for an executable that is
    ///   not under a `target` directory;
    /// * [`WfpError::OwnedByAnotherSession`] (Dev only) when another live
    ///   RADAR-13 session owns the provider and sublayer (or its filters);
    /// * [`WfpError::AccessDenied`] without elevation;
    /// * [`WfpError::TransactionInProgress`] inside an open transaction;
    /// * [`WfpError::TooManyFilters`] when more than
    ///   [`crate::MAX_LISTED_FILTERS`] own filters exist;
    /// * [`WfpError::Api`] for any other engine failure.
    pub fn set_blocked(&self, desired: &[BlockTarget]) -> Result<BlockChange, WfpError> {
        if desired.len() > MAX_BLOCKED_APPS {
            return Err(WfpError::TooManyApps { limit: MAX_BLOCKED_APPS });
        }
        let mode = self.mode();
        if mode == WfpMode::Lab
            && let Some(refused) = desired.iter().find(|target| !lab_path_allowed(target.app.nt_path()))
        {
            return Err(WfpError::LabAppRefused { path: refused.app.nt_path().to_string() });
        }
        let desired = unique_targets(desired);

        let transaction = self.begin_transaction()?;
        let ensured = self.ensure_in_transaction()?;
        let created_both = ensured.provider_created && ensured.sublayer_created;
        if !mode.is_persistent() && !created_both && !self.is_owner() {
            // Dev: the objects exist and this session did not create them.
            return Err(WfpError::OwnedByAnotherSession { call: "FwpmSubLayerAdd0" });
        }
        let own = self.list_own_filters()?;
        let plan = plan_block_set(&own, &desired, mode);
        let drift = if mode.is_persistent() {
            Some(match self.applied().borrow().as_ref() {
                None => drift_against_request(&own, &plan, &desired),
                Some(last) => drift_against_commit(&own, last),
            })
        } else {
            None
        };

        for id in &plan.remove {
            transaction.remove_filter(*id)?;
        }
        let mut slots = plan.kept.clone();
        for (index, layer) in &plan.add {
            let (Some(target), Some(slot)) = (desired.get(*index), slots.get_mut(*index)) else {
                continue;
            };
            let id = transaction.add_scoped_app_filter(
                *layer,
                &target.app,
                target.user.as_ref(),
                Action::Block,
                BLOCK_FILTER_WEIGHT,
                block_filter_name(*layer),
            )?;
            *slot.get_mut(*layer) = Some(id);
        }

        // Build the report before committing, so that a (theoretical)
        // inconsistency aborts the transaction instead of leaving a state
        // that cannot be described.
        let mut blocked = Vec::with_capacity(desired.len());
        for (target, slot) in desired.iter().zip(&slots) {
            let filters = complete(slot).ok_or(WfpError::MalformedReply { call: "FwpmFilterAdd0" })?;
            blocked.push(BlockedApp { nt_path: target.app.nt_path().to_string(), user: target.user.clone(), filters });
        }
        let targets_added = target_names(&plan.added, &desired);
        let targets_repaired = target_names(&plan.repaired, &desired);
        let targets_removed = plan.removed_targets.clone();
        let (added, removed, repaired) = app_projection(&targets_added, &targets_removed, &targets_repaired, &desired);
        let change = BlockChange {
            added,
            removed,
            repaired,
            targets_added,
            targets_removed,
            targets_repaired,
            filters_added: plan.add.len(),
            filters_removed: plan.remove.len(),
            blocked: BlockSet::new(blocked),
            drift,
        };

        transaction.commit()?;
        if mode.is_persistent() || created_both {
            self.mark_owner();
        }
        if mode.is_persistent() {
            self.applied().replace(Some(change.blocked.clone()));
        }
        Ok(change)
    }
}

/// All four filter ids, when every layer has one.
fn complete(slots: &PerLayer<Option<FilterId>>) -> Option<LayerFilters> {
    Some(LayerFilters {
        connect_v4: slots.connect_v4?,
        connect_v6: slots.connect_v6?,
        recv_accept_v4: slots.recv_accept_v4?,
        recv_accept_v6: slots.recv_accept_v6?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appid::blob_for_tests;
    use crate::guid::Guid;

    const APP_A: &str = r"\device\harddiskvolume3\lab\a.exe";
    const APP_B: &str = r"\device\harddiskvolume3\lab\b.exe";
    const APP_C: &str = r"\device\harddiskvolume3\lab\c.exe";

    fn app(nt_path: &str) -> AppId {
        AppId::from_blob(blob_for_tests(nt_path)).unwrap()
    }

    /// A canonical block filter for `nt_path` at `layer`.
    fn filter(id: u64, nt_path: &str, layer: Layer) -> FilterInfo {
        FilterInfo {
            id: FilterId(id),
            key: Guid(u128::from(id)),
            name: block_filter_name(layer).to_string(),
            layer: Some(layer),
            layer_key: layer.key(),
            action: Some(Action::Block),
            app_path: Some(nt_path.to_string()),
            user: None,
            conditions: 1,
            weight: Some(BLOCK_FILTER_WEIGHT),
            in_own_sublayer: true,
            persistent: false,
            boot_time: false,
        }
    }

    /// The four canonical filters of `nt_path`, ids `first..first + 4` in `Layer::ALL` order.
    fn four(first: u64, nt_path: &str) -> Vec<FilterInfo> {
        Layer::ALL.into_iter().zip(first..).map(|(layer, id)| filter(id, nt_path, layer)).collect()
    }

    /// Made-up local account SIDs.
    fn user(rid: u32) -> UserSid {
        UserSid::parse(&format!("S-1-5-21-1111111111-2222222222-3333333333-{rid}")).unwrap()
    }

    /// The four canonical filters of `nt_path` scoped to `user`.
    fn four_for(first: u64, nt_path: &str, user: &UserSid) -> Vec<FilterInfo> {
        let mut filters = four(first, nt_path);
        for filter in &mut filters {
            filter.user = Some(user.clone());
            filter.conditions = 2;
        }
        filters
    }

    /// `nt_path` machine-wide.
    fn wide(nt_path: &str) -> BlockTarget {
        BlockTarget::machine_wide(app(nt_path))
    }

    /// `nt_path` for `user`.
    fn scoped(nt_path: &str, user: &UserSid) -> BlockTarget {
        BlockTarget::for_user(app(nt_path), user.clone())
    }

    fn plan(own: &[FilterInfo], desired: &[AppId]) -> Plan {
        let targets: Vec<BlockTarget> = desired.iter().cloned().map(BlockTarget::from).collect();
        plan_block_set(own, &unique_targets(&targets), WfpMode::Dev)
    }

    fn plan_targets(own: &[FilterInfo], desired: &[BlockTarget]) -> Plan {
        plan_block_set(own, &unique_targets(desired), WfpMode::Dev)
    }

    /// The paths of the plan's removed targets (the tests that use it have
    /// machine-wide targets only).
    fn removed_paths(plan: &Plan) -> Vec<String> {
        plan.removed_targets.iter().map(|name| name.nt_path.clone()).collect()
    }

    fn name(nt_path: &str, user: Option<&UserSid>) -> BlockTargetName {
        BlockTargetName { nt_path: nt_path.to_string(), user: user.cloned() }
    }

    fn blocked(nt_path: &str, filters: LayerFilters) -> BlockedApp {
        BlockedApp { nt_path: nt_path.to_string(), user: None, filters }
    }

    /// The canonical filter of a persistent set.
    fn persistent(mut filters: Vec<FilterInfo>) -> Vec<FilterInfo> {
        for filter in &mut filters {
            filter.persistent = true;
        }
        filters
    }

    fn ids(first: u64) -> LayerFilters {
        LayerFilters {
            connect_v4: FilterId(first),
            connect_v6: FilterId(first + 1),
            recv_accept_v4: FilterId(first + 2),
            recv_accept_v6: FilterId(first + 3),
        }
    }

    #[test]
    fn constants_keep_a_full_set_listable() {
        assert_eq!(MAX_BLOCKED_APPS, 10_000);
        assert!(MAX_BLOCKED_APPS * Layer::ALL.len() <= crate::MAX_LISTED_FILTERS);
        assert_eq!(BLOCK_FILTER_WEIGHT, 1000);
        for layer in Layer::ALL {
            let name = block_filter_name(layer);
            assert!(name.starts_with("RADAR-13 block: "));
            assert!(name.encode_utf16().count() <= crate::MAX_NAME_UNITS);
        }
        let names: std::collections::BTreeSet<_> = Layer::ALL.into_iter().map(block_filter_name).collect();
        assert_eq!(names.len(), 4);
    }

    #[test]
    fn growing_past_the_old_4096_target_cap_keeps_existing_filter_ids() {
        let targets: Vec<_> =
            (0..4097).map(|index| wide(&format!(r"\device\harddiskvolume3\lab\{index:05}.exe"))).collect();
        let original = four(10, targets[0].app.nt_path());
        for count in [4096, 4097] {
            let plan = plan_targets(&original, &targets[..count]);
            assert!(plan.remove.is_empty(), "growing the set must retain the existing restriction");
            assert_eq!(plan.add.len(), (count - 1) * Layer::ALL.len());
            assert_eq!(complete(&plan.kept[0]), Some(ids(10)));
        }
    }

    #[test]
    fn an_empty_engine_gets_four_filters_per_application() {
        let plan = plan(&[], &[app(APP_A), app(APP_B)]);
        assert!(plan.remove.is_empty());
        assert_eq!(plan.add.len(), 8);
        for index in 0..2 {
            for layer in Layer::ALL {
                assert!(plan.add.contains(&(index, layer)));
            }
        }
        assert_eq!(plan.added, vec![0, 1]);
        assert!(plan.repaired.is_empty());
        assert!(removed_paths(&plan).is_empty());
        assert_eq!(plan.kept, vec![PerLayer::default(); 2]);
    }

    #[test]
    fn the_same_set_again_is_a_no_op() {
        let mut own = four(10, APP_A);
        own.extend(four(20, APP_B));
        let plan = plan(&own, &[app(APP_B), app(APP_A)]);
        assert!(plan.remove.is_empty());
        assert!(plan.add.is_empty());
        assert!(plan.added.is_empty());
        assert!(plan.repaired.is_empty());
        assert!(removed_paths(&plan).is_empty());
        // Desired order is B, A: index 0 keeps B's filters.
        assert_eq!(complete(&plan.kept[0]).unwrap().all(), [FilterId(20), FilterId(21), FilterId(22), FilterId(23)]);
        assert_eq!(complete(&plan.kept[1]).unwrap().all(), [FilterId(10), FilterId(11), FilterId(12), FilterId(13)]);
    }

    #[test]
    fn an_application_leaving_the_set_loses_all_its_filters_and_only_those() {
        let mut own = four(10, APP_A);
        own.extend(four(20, APP_B));
        let plan = plan(&own, &[app(APP_A)]);
        assert_eq!(plan.remove, vec![FilterId(20), FilterId(21), FilterId(22), FilterId(23)]);
        assert!(plan.add.is_empty());
        assert_eq!(removed_paths(&plan), vec![APP_B.to_string()]);
        assert!(plan.added.is_empty());
        assert!(plan.repaired.is_empty());
    }

    #[test]
    fn replacing_one_application_by_another() {
        let plan = plan(&four(10, APP_A), &[app(APP_C)]);
        assert_eq!(plan.remove.len(), 4);
        assert_eq!(plan.add.len(), 4);
        assert_eq!(plan.added, vec![0]);
        assert_eq!(removed_paths(&plan), vec![APP_A.to_string()]);
    }

    #[test]
    fn an_empty_set_removes_every_own_filter() {
        let mut own = four(10, APP_A);
        let mut nameless = filter(99, APP_B, Layer::ConnectV4);
        nameless.app_path = None;
        own.push(nameless);
        let plan = plan(&own, &[]);
        assert_eq!(plan.remove.len(), 5);
        assert!(plan.add.is_empty());
        // A filter without an application is removed but names nothing.
        assert_eq!(removed_paths(&plan), vec![APP_A.to_string()]);
    }

    #[test]
    fn a_missing_layer_is_repaired_without_touching_the_others() {
        let mut own = four(10, APP_A);
        own.retain(|filter| filter.layer != Some(Layer::RecvAcceptV6));
        let plan = plan(&own, &[app(APP_A)]);
        assert!(plan.remove.is_empty());
        assert_eq!(plan.add, vec![(0, Layer::RecvAcceptV6)]);
        assert_eq!(plan.repaired, vec![0]);
        assert!(plan.added.is_empty());
    }

    #[test]
    fn filters_in_another_shape_are_replaced() {
        type Spoil = fn(&mut FilterInfo);
        let spoil: [(&str, Spoil); 7] = [
            ("permit", |f| f.action = Some(Action::Permit)),
            ("unknown action", |f| f.action = None),
            ("other weight", |f| f.weight = Some(BLOCK_FILTER_WEIGHT + 1)),
            ("no weight", |f| f.weight = None),
            ("other sublayer", |f| f.in_own_sublayer = false),
            ("two conditions", |f| f.conditions = 2),
            ("persistent", |f| f.persistent = true),
        ];
        for (what, change) in spoil {
            let mut own = four(10, APP_A);
            change(&mut own[1]);
            let plan = plan(&own, &[app(APP_A)]);
            assert_eq!(plan.remove, vec![FilterId(11)], "{what}");
            assert_eq!(plan.add, vec![(0, Layer::ConnectV6)], "{what}");
            assert_eq!(plan.repaired, vec![0], "{what}");
            assert!(plan.added.is_empty(), "{what}");
            assert!(removed_paths(&plan).is_empty(), "{what}");
        }
        // Boot-time and an unknown layer likewise.
        let mut own = four(10, APP_A);
        own[0].boot_time = true;
        own[2].layer = None;
        let plan = plan(&own, &[app(APP_A)]);
        assert_eq!(plan.remove, vec![FilterId(10), FilterId(12)]);
        assert_eq!(plan.add, vec![(0, Layer::ConnectV4), (0, Layer::RecvAcceptV4)]);
    }

    #[test]
    fn a_duplicate_is_removed_and_the_lowest_id_is_kept() {
        let mut own = four(10, APP_A);
        own.insert(0, filter(50, APP_A, Layer::ConnectV4));
        let plan = plan(&own, &[app(APP_A)]);
        assert_eq!(plan.remove, vec![FilterId(50)]);
        assert!(plan.add.is_empty());
        assert_eq!(plan.kept[0].connect_v4, Some(FilterId(10)));
        assert_eq!(plan.repaired, vec![0]);
    }

    #[test]
    fn hand_made_filters_of_a_desired_application_do_not_count_as_a_block() {
        // Only a permit exists for A: it is removed and A gets its four blocks.
        let mut permit = filter(7, APP_A, Layer::ConnectV4);
        permit.action = Some(Action::Permit);
        permit.weight = Some(5_000);
        let plan = plan(&[permit], &[app(APP_A)]);
        assert_eq!(plan.remove, vec![FilterId(7)]);
        assert_eq!(plan.add.len(), 4);
        assert_eq!(plan.repaired, vec![0]);
        assert!(plan.added.is_empty());
    }

    #[test]
    fn path_comparison_is_exact() {
        // WFP spells paths in lower case; a filter that names another spelling is not trusted.
        let own = four(10, &APP_A.to_uppercase());
        let plan = plan(&own, &[app(APP_A)]);
        assert_eq!(plan.remove.len(), 4);
        assert_eq!(plan.add.len(), 4);
        assert_eq!(plan.added, vec![0]);
        assert_eq!(removed_paths(&plan), vec![APP_A.to_uppercase()]);
    }

    #[test]
    fn equal_identifiers_are_counted_once() {
        let desired = [wide(APP_A), wide(APP_B), wide(APP_A)];
        let unique = unique_targets(&desired);
        assert_eq!(unique.len(), 2);
        assert_eq!(unique[0].app.nt_path(), APP_A);
        assert_eq!(unique[1].app.nt_path(), APP_B);
        assert_eq!(plan(&[], &[app(APP_A), app(APP_B), app(APP_A)]).add.len(), 8);
        // The same application in two scopes is two targets; the same scope twice is one.
        let me = user(1001);
        let scopes = [wide(APP_A), scoped(APP_A, &me), scoped(APP_A, &me), scoped(APP_A, &user(1002))];
        assert_eq!(unique_targets(&scopes).len(), 3);
        assert_eq!(plan_targets(&[], &scopes).add.len(), 12);
    }

    #[test]
    fn a_target_is_its_application_and_its_scope() {
        let me = user(1001);
        let other = user(1002);
        // The store: A machine-wide (10..14), A for me (20..24), B for the other user (30..34).
        let mut own = four(10, APP_A);
        own.extend(four_for(20, APP_A, &me));
        own.extend(four_for(30, APP_B, &other));

        // The same set again: nothing to do, each scope keeps its own filters.
        let same = plan_targets(&own, &[wide(APP_A), scoped(APP_A, &me), scoped(APP_B, &other)]);
        assert!(same.remove.is_empty() && same.add.is_empty(), "{same:?}");
        assert!(same.added.is_empty() && same.repaired.is_empty() && same.removed_targets.is_empty());
        assert_eq!(complete(&same.kept[1]).map(|kept| kept.all()), Some(ids(20).all()));

        // A narrowed from everyone to me: the machine-wide filters go, mine stay.
        let narrowed = plan_targets(&own, &[scoped(APP_A, &me), scoped(APP_B, &other)]);
        assert_eq!(narrowed.remove, ids(10).all().to_vec());
        assert!(narrowed.add.is_empty());
        assert_eq!(narrowed.removed_targets, vec![name(APP_A, None)]);

        // B moved from the other user to me: four removed, four added, both named.
        let moved = plan_targets(&own, &[wide(APP_A), scoped(APP_A, &me), scoped(APP_B, &me)]);
        assert_eq!(moved.remove, ids(30).all().to_vec());
        assert_eq!(moved.add.iter().map(|(index, _)| *index).collect::<Vec<_>>(), vec![2; 4]);
        assert_eq!(moved.added, vec![2]);
        assert_eq!(moved.removed_targets, vec![name(APP_B, Some(&other))]);

        // A scoped filter never stands in for a machine-wide one, nor the reverse.
        let only_mine = four_for(20, APP_A, &me);
        let widened = plan_targets(&only_mine, &[wide(APP_A)]);
        assert_eq!((widened.remove.len(), widened.add.len()), (4, 4));
        assert_eq!(widened.added, vec![0], "machine-wide A had no filter before");
        assert_eq!(widened.removed_targets, vec![name(APP_A, Some(&me))]);
    }

    #[test]
    fn a_scoped_filter_in_another_shape_is_replaced() {
        let me = user(1001);
        // Two conditions but no recognised user: not a filter of "A for me", and not
        // a canonical machine-wide filter of A either.
        let mut unknown = four(10, APP_A);
        unknown[1].conditions = 2;
        let plan = plan_targets(&unknown, &[wide(APP_A)]);
        assert_eq!(plan.remove, vec![FilterId(11)]);
        assert_eq!(plan.add, vec![(0, Layer::ConnectV6)]);
        assert_eq!(plan.repaired, vec![0]);

        // A recognised user but a third condition: replaced, the target repaired.
        let mut three = four_for(20, APP_A, &me);
        three[3].conditions = 3;
        let plan = plan_targets(&three, &[scoped(APP_A, &me)]);
        assert_eq!(plan.remove, vec![FilterId(23)]);
        assert_eq!(plan.add, vec![(0, Layer::RecvAcceptV6)]);
        assert_eq!(plan.repaired, vec![0]);

        // A user filter that reads back with one condition only is not canonical.
        let mut one = four_for(20, APP_A, &me);
        one[0].conditions = 1;
        let plan = plan_targets(&one, &[scoped(APP_A, &me)]);
        assert_eq!(plan.remove, vec![FilterId(20)]);
    }

    #[test]
    fn the_change_report_projects_targets_on_applications() {
        let me = user(1001);
        let other = user(1002);
        let desired = [scoped(APP_A, &me), wide(APP_C)];
        let unique = unique_targets(&desired);
        let added = vec![name(APP_A, Some(&me))];
        // A for the other user and B machine-wide were removed; A is still named (for me).
        let removed = vec![name(APP_A, Some(&other)), name(APP_B, None)];
        let repaired = vec![name(APP_C, None)];
        let (apps_added, apps_removed, apps_repaired) = app_projection(&added, &removed, &repaired, &unique);
        assert_eq!(apps_added, vec![APP_A.to_string()]);
        assert_eq!(apps_removed, vec![APP_B.to_string()], "A is still restricted for one user");
        assert_eq!(apps_repaired, vec![APP_C.to_string()]);
        // Names come out sorted and once, machine-wide first.
        let names = target_names(&[1, 0, 1], &[&scoped(APP_A, &me), &wide(APP_A)]);
        assert_eq!(names, vec![name(APP_A, None), name(APP_A, Some(&me))]);
        // JSON: the user is left out when machine-wide.
        let json = serde_json::to_value(&names).unwrap();
        assert!(json[0].get("user").is_none());
        assert_eq!(json[1]["user"], me.as_str());
    }

    #[test]
    fn drift_counts_scoped_filters_and_names_only_applications() {
        let me = user(1001);
        let mode = WfpMode::Installed;
        // The store: A for me, complete; A for another user, left behind.
        let mut store = persistent(four_for(10, APP_A, &me));
        store.extend(persistent(four_for(20, APP_A, &user(1002))));
        let desired = [scoped(APP_A, &me), scoped(APP_B, &me)];
        let unique = unique_targets(&desired);
        let plan = plan_block_set(&store, &unique, mode);
        let drift = drift_against_request(&store, &plan, &unique);
        assert_eq!((drift.missing_filters, drift.extra_filters), (4, 4));
        assert_eq!(drift.missing_apps, vec![APP_B.to_string()]);
        assert_eq!(drift.extra_apps, vec![APP_A.to_string()]);
        assert!(!serde_json::to_string(&drift).unwrap().contains("S-1-"), "no SID in a drift report");

        let last = BlockSet::new(vec![BlockedApp { nt_path: APP_A.to_string(), user: Some(me), filters: ids(10) }]);
        let drift = drift_against_commit(&store[..3], &last);
        assert_eq!((drift.missing_filters, drift.extra_filters), (1, 0));
        assert_eq!(drift.missing_apps, vec![APP_A.to_string()]);
    }

    #[test]
    fn a_lossy_path_never_reuses_a_filter() {
        // An unpaired surrogate in the file name decodes to U+FFFD.
        let lossy: Vec<u8> = r"\device\harddiskvolume3\lab\"
            .encode_utf16()
            .chain([0xD800, u16::from(b'x'), 0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let lossy = AppId::from_blob(lossy).unwrap();
        assert!(lossy.nt_path().contains('\u{FFFD}'));
        let own = four(10, lossy.nt_path());
        let alone = plan(&own, std::slice::from_ref(&lossy));
        assert_eq!(alone.remove.len(), 4);
        assert_eq!(alone.add.len(), 4);
        assert_eq!(alone.repaired, vec![0]);
        assert!(removed_paths(&alone).is_empty());

        // Two different identifiers with the same text: neither reuses, both get filters.
        let other: Vec<u8> = r"\device\harddiskvolume3\lab\"
            .encode_utf16()
            .chain([0xD801, u16::from(b'x'), 0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let other = AppId::from_blob(other).unwrap();
        assert_eq!(other.nt_path(), lossy.nt_path());
        assert_ne!(other, lossy);
        let both = plan(&own, &[lossy, other]);
        assert_eq!(both.remove.len(), 4);
        assert_eq!(both.add.len(), 8);
    }

    #[test]
    fn in_a_persistent_set_only_persistent_filters_are_canonical() {
        for mode in [WfpMode::Installed, WfpMode::Lab] {
            // The store left by an earlier session of the set: nothing to do.
            let a = wide(APP_A);
            let stored = persistent(four(10, APP_A));
            let again = plan_block_set(&stored, &[&a], mode);
            assert!(again.remove.is_empty() && again.add.is_empty(), "{mode}");
            assert!(again.added.is_empty() && again.repaired.is_empty(), "{mode}");
            assert_eq!(complete(&again.kept[0]).map(|kept| kept.all()), Some(ids(10).all()));

            // Filters without the persistent flag would vanish with the engine: replaced.
            let fleeting = plan_block_set(&four(10, APP_A), &[&a], mode);
            assert_eq!(fleeting.remove.len(), 4, "{mode}");
            assert_eq!(fleeting.add.len(), 4, "{mode}");
            assert_eq!(fleeting.repaired, vec![0], "{mode}");

            // One of them alone is replaced, the others kept.
            let mut mixed = persistent(four(10, APP_A));
            mixed[2].persistent = false;
            let plan = plan_block_set(&mixed, &[&a], mode);
            assert_eq!(plan.remove, vec![FilterId(12)], "{mode}");
            assert_eq!(plan.add, vec![(0, Layer::RecvAcceptV4)], "{mode}");

            // The same holds for a user scope.
            let me = user(1001);
            let mine = scoped(APP_A, &me);
            let stored = persistent(four_for(10, APP_A, &me));
            let again = plan_block_set(&stored, &[&mine], mode);
            assert!(again.remove.is_empty() && again.add.is_empty(), "{mode}");
        }
        // And the reverse: a persistent filter is not a Dev block-set filter.
        let plan = plan_block_set(&persistent(four(10, APP_A)), &[&wide(APP_A)], WfpMode::Dev);
        assert_eq!((plan.remove.len(), plan.add.len()), (4, 4));
    }

    #[test]
    fn drift_at_a_first_call_is_the_store_against_the_request() {
        let mode = WfpMode::Installed;
        // The store: A complete, B complete, A's IPv6 inbound filter missing
        // and one filter without an application.
        let mut store = persistent(four(10, APP_A));
        store.retain(|filter| filter.layer != Some(Layer::RecvAcceptV6));
        store.extend(persistent(four(20, APP_B)));
        let mut nameless = persistent(vec![filter(30, APP_C, Layer::ConnectV4)]).remove(0);
        nameless.app_path = None;
        store.push(nameless);
        // The policy: A and C (B's rule ended while the service was down).
        let desired = [wide(APP_A), wide(APP_C)];
        let unique = unique_targets(&desired);
        let plan = plan_block_set(&store, &unique, mode);
        let drift = drift_against_request(&store, &plan, &unique);
        assert_eq!(drift.baseline, DriftBaseline::RequestedSet);
        assert_eq!(drift.missing_filters, 5, "A's missing layer and C's four");
        assert_eq!(drift.missing_apps, vec![APP_A.to_string(), APP_C.to_string()]);
        assert_eq!(drift.extra_filters, 5, "B's four and the nameless one");
        assert_eq!(drift.extra_apps, vec![APP_B.to_string()], "the nameless filter is counted, not named");
        assert!(!drift.is_empty());
        // The drift of a first call is exactly what the call changes.
        assert_eq!((drift.missing_filters, drift.extra_filters), (plan.add.len(), plan.remove.len()));

        // A store that holds exactly the policy has no drift.
        let mut exact = persistent(four(10, APP_A));
        exact.extend(persistent(four(40, APP_C)));
        let plan = plan_block_set(&exact, &unique, mode);
        let drift = drift_against_request(&exact, &plan, &unique);
        assert!(drift.is_empty(), "{drift:?}");
        assert!(drift.missing_apps.is_empty() && drift.extra_apps.is_empty());

        // An empty store and an empty policy: nothing either way.
        let plan = plan_block_set(&[], &[], mode);
        assert!(drift_against_request(&[], &plan, &[]).is_empty());
    }

    #[test]
    fn drift_after_a_commit_is_the_store_against_that_commit() {
        let last = BlockSet::new(vec![blocked(APP_A, ids(10)), blocked(APP_B, ids(20))]);
        // Unchanged store: no drift, whatever the caller asks for next.
        let mut store = persistent(four(10, APP_A));
        store.extend(persistent(four(20, APP_B)));
        let drift = drift_against_commit(&store, &last);
        assert_eq!(drift.baseline, DriftBaseline::LastCommit);
        assert!(drift.is_empty(), "{drift:?}");

        // Someone deleted one of B's filters and added a filter for C under the set's key.
        store.retain(|filter| filter.id != FilterId(22));
        store.extend(persistent(vec![filter(99, APP_C, Layer::ConnectV6)]));
        let drift = drift_against_commit(&store, &last);
        assert_eq!(drift.missing_filters, 1);
        assert_eq!(drift.missing_apps, vec![APP_B.to_string()]);
        assert_eq!(drift.extra_filters, 1);
        assert_eq!(drift.extra_apps, vec![APP_C.to_string()]);

        // A filter re-added with the same shape has a new id: one missing, one extra.
        let mut readded = persistent(four(10, APP_A));
        readded[0].id = FilterId(50);
        let only_a = BlockSet::new(vec![blocked(APP_A, ids(10))]);
        let drift = drift_against_commit(&readded, &only_a);
        assert_eq!((drift.missing_filters, drift.extra_filters), (1, 1));
        assert_eq!(drift.missing_apps, drift.extra_apps);

        // Everything gone (the store was purged behind the session's back).
        let drift = drift_against_commit(&[], &last);
        assert_eq!((drift.missing_filters, drift.extra_filters), (8, 0));
        assert_eq!(drift.missing_apps, vec![APP_A.to_string(), APP_B.to_string()]);
        // An empty commit and an empty store.
        assert!(drift_against_commit(&[], &BlockSet::default()).is_empty());
    }

    #[test]
    fn drift_serialises_with_snake_case_baselines() {
        let drift = Drift {
            baseline: DriftBaseline::RequestedSet,
            missing_apps: vec![APP_A.to_string()],
            missing_filters: 4,
            extra_apps: Vec::new(),
            extra_filters: 0,
        };
        let json = serde_json::to_value(&drift).unwrap();
        assert_eq!(json["baseline"], "requested_set");
        assert_eq!(json["missing_filters"], 4);
        assert_eq!(serde_json::to_value(DriftBaseline::LastCommit).unwrap(), "last_commit");
    }

    #[test]
    fn block_set_lookups() {
        let set = BlockSet::new(vec![blocked(APP_B, ids(20)), blocked(APP_A, ids(10))]);
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
        // Sorted by path.
        assert_eq!(set.apps()[0].nt_path, APP_A);
        assert_eq!(set.app_of_filter(FilterId(22)).map(|app| app.nt_path.as_str()), Some(APP_B));
        assert_eq!(set.app_of_filter(FilterId(10)).map(|app| app.nt_path.as_str()), Some(APP_A));
        assert_eq!(set.app_of_filter(FilterId(14)), None);
        assert!(set.owns(FilterId(13)));
        assert!(!set.owns(FilterId(0)));
        assert_eq!(set.app(&APP_A.to_uppercase()).map(|app| app.filters), Some(ids(10)));
        assert_eq!(set.app(APP_C), None);

        let filters = ids(10);
        assert_eq!(filters.get(Layer::RecvAcceptV4), FilterId(12));
        assert_eq!(filters.layer_of(FilterId(11)), Some(Layer::ConnectV6));
        assert_eq!(filters.layer_of(FilterId(99)), None);
        assert_eq!(filters.all(), [FilterId(10), FilterId(11), FilterId(12), FilterId(13)]);

        let empty = BlockSet::default();
        assert!(empty.is_empty());
        assert_eq!(empty.app_of_filter(FilterId(1)), None);

        // JSON carries the applications, not the index; no user key for machine-wide entries.
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!(json["apps"][0]["nt_path"], APP_A);
        assert_eq!(json["apps"][0]["filters"]["connect_v6"], 11);
        assert!(json["apps"][0].get("user").is_none());
        assert!(json.get("by_filter").is_none());
    }

    #[test]
    fn block_set_lookups_by_scope() {
        let me = user(1001);
        let other = user(1002);
        let set = BlockSet::new(vec![
            BlockedApp { nt_path: APP_A.to_string(), user: Some(other.clone()), filters: ids(30) },
            BlockedApp { nt_path: APP_A.to_string(), user: Some(me.clone()), filters: ids(20) },
            blocked(APP_A, ids(10)),
        ]);
        // Sorted: machine-wide first, then users by SID text.
        let order: Vec<Option<&UserSid>> = set.apps().iter().map(|app| app.user.as_ref()).collect();
        assert_eq!(order, vec![None, Some(&me), Some(&other)]);
        assert_eq!(set.app(APP_A).map(|app| app.filters), Some(ids(10)), "machine-wide first");
        assert_eq!(set.target(APP_A, Some(&me)).map(|app| app.filters), Some(ids(20)));
        assert_eq!(set.target(&APP_A.to_uppercase(), Some(&other)).map(|app| app.filters), Some(ids(30)));
        assert_eq!(set.target(APP_A, None).map(|app| app.filters), Some(ids(10)));
        assert_eq!(set.target(APP_B, Some(&me)), None);
        assert_eq!(set.app_of_filter(FilterId(21)).and_then(|app| app.user.as_ref()), Some(&me));
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!(json["apps"][1]["user"], me.as_str());

        // Without a machine-wide entry, `app` gives the first user's.
        let scoped_only =
            BlockSet::new(vec![BlockedApp { nt_path: APP_A.to_string(), user: Some(me), filters: ids(20) }]);
        assert_eq!(scoped_only.app(APP_A).map(|app| app.filters), Some(ids(20)));
        assert_eq!(scoped_only.target(APP_A, None), None);
    }

    #[test]
    fn change_report_is_a_no_op_only_without_filter_changes() {
        let mut change = BlockChange {
            added: Vec::new(),
            removed: Vec::new(),
            repaired: Vec::new(),
            targets_added: Vec::new(),
            targets_removed: Vec::new(),
            targets_repaired: Vec::new(),
            filters_added: 0,
            filters_removed: 0,
            blocked: BlockSet::default(),
            drift: None,
        };
        assert!(change.is_noop());
        assert!(serde_json::to_value(&change).unwrap()["drift"].is_null(), "Dev reports no drift");
        change.filters_removed = 1;
        assert!(!change.is_noop());
        change.filters_removed = 0;
        change.filters_added = 4;
        assert!(!change.is_noop());
    }

    #[test]
    fn incomplete_slots_are_not_reported_as_blocked() {
        let mut slots = PerLayer::<Option<FilterId>>::default();
        assert_eq!(complete(&slots), None);
        for (layer, id) in Layer::ALL.into_iter().zip(1u64..) {
            assert_eq!(complete(&slots), None);
            *slots.get_mut(layer) = Some(FilterId(id));
            assert_eq!(*slots.get(layer), Some(FilterId(id)));
        }
        assert_eq!(complete(&slots).unwrap().all(), [FilterId(1), FilterId(2), FilterId(3), FilterId(4)]);
    }

    // The tests below call FwpmGetAppIdFromFileName0, which only opens the
    // file to resolve its path: no engine session, no elevation.

    #[test]
    fn resolving_reports_each_path_once_and_keeps_going() {
        let exe = std::env::current_exe().unwrap();
        let missing = std::env::temp_dir().join("r13-wfp-no-such-dir-5d1c0e7a").join("nothing.exe");
        let paths = [exe.clone(), missing.clone(), "relative.exe".into(), exe.clone(), "".into()];
        let resolved = resolve_apps(&paths);

        assert_eq!(resolved.apps.len(), 2);
        assert_eq!(resolved.apps[0].index, 0);
        assert_eq!(resolved.apps[1].index, 3);
        assert_eq!(resolved.apps[0].app, AppId::from_file(&exe).unwrap());
        assert_eq!(resolved.apps[0].path, exe.display().to_string());
        // Both spellings of the one file map back from its NT path.
        let nt_path = resolved.apps[0].app.nt_path().to_string();
        assert_eq!(resolved.paths_of(&nt_path).count(), 2);
        assert_eq!(resolved.paths_of(r"\device\nothing").count(), 0);
        assert_eq!(resolved.app_ids().len(), 2);

        assert_eq!(resolved.unresolved.len(), 3);
        assert_eq!(resolved.unresolved[0].index, 1);
        assert!(matches!(resolved.unresolved[0].error, WfpError::ImageNotFound { .. }));
        assert!(resolved.unresolved[0].path.ends_with("nothing.exe"));
        assert_eq!(resolved.unresolved[1].index, 2);
        assert_eq!(resolved.unresolved[1].error, WfpError::InvalidPath { reason: crate::PathProblem::NotAbsolute });
        assert_eq!(resolved.unresolved[2].error, WfpError::InvalidPath { reason: crate::PathProblem::Empty });
        // None of these says anything about the engine.
        assert!(resolved.unresolved.iter().all(|entry| entry.error.is_usage_error()));

        assert_eq!(resolve_apps::<&str>(&[]), ResolvedApps::default());
    }

    #[test]
    fn paths_beyond_the_cap_are_reported_not_resolved() {
        let exe = std::env::current_exe().unwrap();
        let paths = [exe.clone(), exe.clone(), exe.clone(), exe];
        let resolved = resolve_capped(&paths, 2);
        assert_eq!(resolved.apps.len(), 2);
        assert_eq!(resolved.unresolved.len(), 2);
        for (entry, index) in resolved.unresolved.iter().zip(2..) {
            assert_eq!(entry.index, index);
            assert_eq!(entry.error, WfpError::TooManyApps { limit: 2 });
        }
        assert_eq!(resolve_capped(&paths, 0).unresolved.len(), 4);
        // The public function uses the documented cap: one relative path too many.
        let many = vec!["x.exe"; MAX_BLOCKED_APPS + 1];
        let resolved = resolve_apps(&many);
        assert!(resolved.apps.is_empty());
        assert_eq!(resolved.unresolved.len(), MAX_BLOCKED_APPS + 1);
        assert_eq!(
            resolved.unresolved.last().map(|entry| entry.error.clone()),
            Some(WfpError::TooManyApps { limit: MAX_BLOCKED_APPS })
        );
        assert_eq!(
            resolved.unresolved[MAX_BLOCKED_APPS - 1].error,
            WfpError::InvalidPath { reason: crate::PathProblem::NotAbsolute }
        );
    }
}
