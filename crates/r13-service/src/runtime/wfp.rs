//! The filtering platform: one engine session that carries out
//! `SetNetworkBlocked`, reports drops of its own filters (source `wfp`) and
//! routes drops of every other filter (source `wfp_inbound`).
//!
//! # Two object sets
//!
//! | | developer console (`run --dev`) | installed service (`run --service`) |
//! |---|---|---|
//! | set (`r13_wfp::WfpMode`) | `Dev`: a dynamic session, the developer provider key | `Installed`: a session that is not dynamic, the installed provider key; provider, sublayer and every filter persistent |
//! | when the service stops, crashes or is killed | every filter disappears with the session (**fail-open**; the journal shows the gap) | every filter stays in force (**fail-closed**); the Base Filtering Engine loads them again at boot, before the service starts |
//! | a temporary restriction whose end passes while the service is down | gone with the session anyway | stays in force until the service runs again and its first apply removes it |
//! | store drift (below) | not possible: nobody else can change a dynamic session's objects | reported at every apply |
//! | `ctl wfp purge` | refused (`dev_mode`) | deletes every object of the set and withdraws enforcement until the next start (below) |
//!
//! The two sets have different keys, so a developer run and the installed
//! service never touch each other's objects. Boot-time filters (in force
//! before the Base Filtering Engine starts) are not used by either.
//!
//! # One run ([`run_wfp`])
//!
//! 1. `Engine::open` with the set, then `ensure_provider_and_sublayer`. Dev:
//!    if the RADAR-13 provider already belongs to another live session
//!    (`is_owner() == false`) the run fails with
//!    `wfp.owned_by_another_session`: that session's filters cannot be
//!    changed from here. Installed: objects left by an earlier run are
//!    adopted. If enforcement was withdrawn by `ctl wfp purge` during this
//!    service run, source `wfp` is reported `Stopped` (`stopped`) instead of
//!    subscribed and no block set is ever applied; net events still feed
//!    `wfp_inbound`. A persistent set (Installed) then applies the current
//!    block request at once (step 5, first bullet): its filters need no net
//!    events, so nothing below can keep a restriction from taking effect or
//!    from ending.
//! 2. `check_net_events`: net-event collection must be on (it is the
//!    engine's option; this service never changes it). The net-event
//!    keywords are read (`Engine::net_event_keywords`) and sent as
//!    `Sensor { WfpInbound, NetEventKeywords }`: bit `0x20` decides whether
//!    `wfp_inbound` is `working` or `partial` (`wfp.scan_events_off`). The
//!    service only reads the keywords here; it never writes them.
//! 3. Subscribe to net events into a bounded queue of
//!    [`NET_DROP_QUEUE_CAPACITY`] drops. A new [`DropClassifier`] is made
//!    for the run (the engine session is new, so cached filter ids from an
//!    earlier run could name other filters).
//!
//!    If step 2 or 3 fails: Dev ends the run (its filters end with the
//!    session anyway). A persistent set becomes **enforce-only**
//!    (`observe_or_enforce`): `wfp_inbound`, and `wfp` unless enforcement
//!    was withdrawn, are reported failed once with the reason, a
//!    `wfp_enforce_only` event and a diagnostic are printed, block requests
//!    keep being applied every [`super::supervise::POLL`], and steps 2 and
//!    3 are tried again every [`NET_EVENTS_CHECK`] = 10 s; when they succeed
//!    the run goes on with step 4 as if it had just started.
//! 4. Send `Subscribed` for `wfp`, then for `wfp_inbound`: the one
//!    subscription serves both, and a failed run is reported for both with
//!    the same reason (`supervise::supervise_all`).
//! 5. Loop, waking at least every [`super::supervise::POLL`]:
//!    * a newer block request ([`BlockRequests`]) is applied: the
//!      lower-case Win32 paths of its blocks are resolved with
//!      `resolve_apps`, then `Engine::set_blocked` makes the set's filters
//!      equal to the request in one transaction; the result is printed as a
//!      `wfp_block_set` event, and a non-empty drift of a persistent set as a
//!      `wfp_store_drift` event (below). After `ctl wfp purge` the request is
//!      not applied and only counted (`wfp_block_withheld`).
//!
//!      *Targets and accounts* ([`block_targets`]). A block without an
//!      account (a rule of the machine scope) becomes a machine-wide target
//!      (`BlockTarget::machine_wide`): every process started from the path,
//!      whoever runs it. A block for an account (a rule of the user scope)
//!      becomes a target for that account only (`BlockTarget::for_user`): the
//!      filters carry the account's SID as a second condition and match no
//!      process of another account. A block whose account does not parse as
//!      a SID is left out and counted (`invalid_accounts`, a diagnostic):
//!      it is never widened to every user.
//!
//!      *Paths that do not resolve.* A path whose file cannot be opened now
//!      (missing while its program is updated, locked, its volume not yet
//!      mounted: every error but a malformed path or one beyond the cap,
//!      [`may_resolve_later`]) keeps the filter it had ([`kept_for`]): the
//!      NT path it resolved to earlier in this service process
//!      ([`KnownApps`], at most [`MAX_KNOWN_APPS`]), else, in a persistent
//!      set, the store's filters for `\device\<volume>` plus the same path
//!      below its drive. Such paths are listed in `kept_unresolved`, and the
//!      request is applied again every [`RESOLVE_AGAIN`] = 10 s while any
//!      path is unresolved, so a program that comes back gets the filter of
//!      its fresh identifier. A path with no earlier identifier and no
//!      matching filter is not blocked until it resolves (it is listed in
//!      `unresolved`);
//!    * the ids of filters that the new block set no longer has are
//!      remembered for [`REMOVED_FILTER_GRACE`] = 5 s ([`RemovedFilters`], at
//!      most [`MAX_REMOVED_FILTERS`] = 16 384): a drop by a filter that was
//!      deleted a moment before its net event arrived is still RADAR-13's;
//!    * every queued drop is classified by origin
//!      (`DropClassifier::classify`, with "the id is in the current block
//!      set, or left it within the grace period" as the caller's knowledge; a
//!      lookup that fails counts in [`OtherDrops::origin_errors`] and the
//!      drop is taken as another filter's) and routed ([`route`]). A drop of
//!      a removed filter whose event arrives later than the grace period is
//!      taken as another filter's (the engine no longer has the filter):
//!      inbound it would count in a summary, outbound it is only counted.
//!      1. **own filter**: a drop of the same flow as one forwarded within
//!         [`FLOW_DEDUP_MS`] = 10 s is a retransmission of the same attempt
//!         and is counted, not forwarded (at most [`MAX_RECENT_FLOWS`] = 256
//!         flows remembered). Otherwise it becomes `Observation { source:
//!         Wfp, kind: NetworkAttempt { process: None, image: Some(nt path),
//!         blocked: true, .. } }` (a field the report lacks is `None`; no
//!         drop is discarded for it); the core names the process when exactly
//!         one instance of the image is known at the drop's time, and when
//!         none is known yet it waits up to the identity deadline (2 s) for
//!         the process sensor to report one (crate documentation,
//!         *Attribution*);
//!      2. **another filter, inbound unicast from another machine**
//!         (`NetDrop::inbound_unicast_remote`): an `InboundDrop` with the
//!         event time, the canonical remote address, remote port, protocol,
//!         local port and `PortScanPrevention` or `OtherFilter` (the core
//!         decides from the ports whether the drop is reply-shaped and stays
//!         out of port-scan detection). The drops of one wake-up
//!         go to the core as one `Sensor { WfpInbound, InboundDrops }` (at
//!         most the queue's capacity plus one); a batch the full channel
//!         refuses counts all its drops as lost events of `wfp_inbound`;
//!      3. **another filter, outbound**: counted only
//!         ([`OtherDrops::outbound`], [`OtherDrops::outbound_scan_prevention`]),
//!         printed in `wfp_closed`; never journaled;
//!      4. **another filter, anything else** (inbound multicast, broadcast,
//!         loopback, no direction or no address): counted only
//!         ([`OtherDrops::not_unicast`]);
//!    * every [`NET_EVENTS_CHECK`] = 10 s collection is checked again and
//!      the keywords are read again; a value that differs from the previous
//!      one is printed as a `wfp_keywords_changed` event (before and after,
//!      as hex) and sent to the core. A change made by someone else is
//!      reported this way and by the state of `wfp_inbound`; it is never
//!      corrected;
//!    * every [`LOSS_REPORT_INTERVAL`] = 500 ms the loss counters are sent as
//!      `EventsLost { total }`, changed or not: for `wfp` the drops refused
//!      by the full queue plus own observations refused by the full channel;
//!      for `wfp_inbound` the drops refused by the full queue (the queue is
//!      shared, and a refused drop's origin is unknown) plus the inbound
//!      drops of refused batches. Each report is a loss check of the health
//!      monitor: growth N since the previous report makes the source
//!      `partial` (`events_lost`) and journals a `CoverageGap` with
//!      `lost_events: Some(N)` from the previous check to this one. A report
//!      the full channel refuses is not retried; the next one carries the
//!      grown total.
//! 6. On stop: unsubscribe, then close the engine. Dev: closing the dynamic
//!    session deletes every filter, the sublayer and the provider it added:
//!    **when the developer service stops or dies, every restriction
//!    disappears** (fail-open; the journal shows the gap). Installed: closing
//!    deletes nothing; the restrictions stay in force. The counters of the
//!    run are printed as `wfp_closed` (counts only, never an address).
//!
//! The requested set survives a failed run: the next run applies it.
//!
//! # Store drift (installed service)
//!
//! Persistent filters outlive the service, so the store can differ from what
//! the service expects: a restriction that ended while the service was down,
//! filters someone deleted or added under the installed key, a crash between
//! two applies. `set_blocked` repairs the difference and reports it
//! (`r13_wfp::Drift`: against the requested set at the first apply of an
//! engine session, i.e. at every start, and against the last commit later).
//! A non-empty drift is never fixed silently: it is printed as one
//! `wfp_store_drift` event with the baseline, the counts of missing and
//! extra filters and the **file names** of the applications concerned (never
//! a directory), and as a diagnostic. In the installed service both go to
//! the service log.
//!
//! What this does NOT do: journal the drift. The journal's record kinds and
//! reason codes are the model's closed vocabulary, which has no record and
//! no code for it yet; the service log is outside the hash chain. What a
//! drift report proves is in `r13_wfp`'s block-set documentation (not who
//! changed the store, nor when).
//!
//! # `ctl wfp purge` ([`purge_installed`], installed service only)
//!
//! 1. The control pipe has admitted the client (an elevated administrator).
//! 2. Under the gate of [`BlockRequests`] (the lock this thread also holds
//!    for every apply, so no apply can run between the steps):
//!    `r13_wfp::purge(Installed)` through an engine session of its own
//!    deletes every filter, the sublayer and the provider of the installed
//!    key (own objects only, read back by provider key); on success
//!    enforcement is **withdrawn** for the rest of this service run.
//! 3. Source `wfp` is reported `Stopped` (`stopped`) to the core, so prompts
//!    no longer offer "restrict network" as if it worked; the board shows it
//!    disabled; a `wfp_purged` event with the counts is printed.
//!
//! The rules stay in the policy: at the next start of the service its first
//! apply creates the objects again and blocks what the policy blocks. To end
//! a restriction for good, revoke its rule; to remove everything, uninstall.
//! A failed purge changes nothing (one transaction) and withdraws nothing.
//! The purge is not journaled (no record kind for it; see *Store drift*).
//!
//! # Limits
//!
//! * Of the programs of this computer, only connections of blocked programs
//!   are observed. Of other filters' drops only inbound unicast ones feed a
//!   source; accepted connections are never seen.
//! * The engine may delay net events by about a second and may coalesce or
//!   drop them under load before they reach the subscriber; that loss is not
//!   observable.
//! * A program whose file was replaced keeps the filter of its path; a
//!   renamed copy is not blocked.
//! * A block for an account matches the processes whose token user is that
//!   account (the `r13_wfp` `user` module says what that match covers), in
//!   every session of the account.
//! * The keywords are read every 10 s: a change and its reversal within one
//!   interval are not seen.
//! * A net-event failure after the run started (collection switched off
//!   later) ends the run; until the supervisor's next run (1 to 30 s later)
//!   applies the block request first and goes enforce-only, a new request
//!   waits. The persistent filters stay in force meanwhile.
//! * The store match for an unresolved path guesses from the path below
//!   the drive: a `subst` drive, a junction or a UNC path finds nothing,
//!   and a filter for the same path on another volume is kept too.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::{Duration, Instant};

use r13_etw::EventClock;
use r13_model::{Evidence, NetDirection, Observation, SourceId, reason, setting_value_hex};
use r13_wfp::{
    AppId, BlockChange, BlockSet, BlockTarget, Drift, DriftBaseline, DropClassifier, DropOrigin, Engine, FilterId,
    MAX_BLOCKED_APPS, NetDrop, NetDropQueue, NetEventSubscription, ObjectFate, Purged, UnresolvedApp, UserSid,
    WfpError, WfpMode, resolve_apps,
};
use serde::{Deserialize, Serialize};

use super::etw::RunCounters;
use super::supervise::{Board, BoardState, POLL, RunEnd, SensorContext};
use crate::core::{InboundDrop, InboundFilter, Input, NetBlock, PORT_SCAN_BIT, SensorSignal};

/// Capacity of the net-drop queue.
pub const NET_DROP_QUEUE_CAPACITY: usize = 4_096;
/// Drops of one flow within this window are one attempt.
pub const FLOW_DEDUP_MS: i64 = 10_000;
/// Most flows remembered for the deduplication.
pub const MAX_RECENT_FLOWS: usize = 256;
/// Interval of the net-event collection check.
pub const NET_EVENTS_CHECK: Duration = Duration::from_secs(10);
/// Interval of the loss reports: the same as the ETW sensors' watch loop, so
/// a loss gap of any sensor is at most about this wide.
pub const LOSS_REPORT_INTERVAL: Duration = Duration::from_millis(500);

/// State behind the gate of [`BlockRequests`].
#[derive(Debug, Default)]
struct Gate {
    /// `ctl wfp purge` succeeded during this service run.
    withdrawn: bool,
    /// Block requests not applied because of that.
    withheld: u64,
}

/// The latest requested block set, shared between the coordinator and the
/// filtering-platform thread (only the newest request matters), and the gate
/// that `ctl wfp purge` closes (module documentation).
#[derive(Debug, Default)]
pub struct BlockRequests {
    inner: Mutex<(u64, Option<Vec<NetBlock>>)>,
    gate: Mutex<Gate>,
    /// What the requested paths resolved to, kept across the runs of the
    /// filtering-platform thread.
    known: Mutex<KnownApps>,
}

impl BlockRequests {
    /// No request yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// What the requested paths resolved to in this process.
    pub fn known_apps(&self) -> std::sync::MutexGuard<'_, KnownApps> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `apply` under the gate unless enforcement was withdrawn; `None`
    /// (and one more withheld request) when it was.
    pub fn apply_unless_withdrawn<T>(&self, apply: impl FnOnce() -> T) -> Option<T> {
        let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if gate.withdrawn {
            gate.withheld = gate.withheld.saturating_add(1);
            return None;
        }
        Some(apply())
    }

    /// Runs `purge` under the gate; withdraws enforcement when it succeeds.
    pub fn withdraw_with<T, E>(&self, purge: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let result = purge();
        if result.is_ok() {
            gate.withdrawn = true;
        }
        result
    }

    /// Whether enforcement was withdrawn.
    pub fn is_withdrawn(&self) -> bool {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner).withdrawn
    }

    /// Block requests not applied since enforcement was withdrawn.
    pub fn withheld(&self) -> u64 {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner).withheld
    }

    /// Replaces the requested set.
    pub fn set(&self, targets: Vec<NetBlock>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.0 = inner.0.saturating_add(1);
        inner.1 = Some(targets);
    }

    /// The requested set if it is newer than `seen` (which is updated).
    pub fn take_newer(&self, seen: &mut u64) -> Option<Vec<NetBlock>> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.0 > *seen {
            *seen = inner.0;
            inner.1.clone()
        } else {
            None
        }
    }
}

/// Recently forwarded flows (step 5 of the module documentation).
#[derive(Debug, Default)]
pub struct FlowMemory {
    recent: VecDeque<(NetDrop, i64)>,
    duplicates: u64,
}

impl FlowMemory {
    /// Whether `drop` starts a new attempt; remembers it if so.
    pub fn is_new(&mut self, drop: &NetDrop) -> bool {
        let at = drop.utc_ms();
        // A late batch must not evict flows observed at a newer event time.
        self.recent.retain(|(_, seen)| at.saturating_sub(*seen) < FLOW_DEDUP_MS);
        if self.recent.iter().any(|(known, seen)| known.same_flow(drop) && at.abs_diff(*seen) < FLOW_DEDUP_MS as u64) {
            self.duplicates = self.duplicates.saturating_add(1);
            return false;
        }
        if self.recent.len() >= MAX_RECENT_FLOWS {
            self.recent.pop_front();
        }
        self.recent.push_back((drop.clone(), at));
        true
    }

    /// A full coordinator queue refused this new flow: its retry still needs
    /// to be forwarded instead of being suppressed as an observed attempt.
    fn withdraw(&mut self, drop: &NetDrop) {
        self.recent.retain(|(known, _)| known.at_filetime != drop.at_filetime || !known.same_flow(drop));
    }

    /// Drops not forwarded as duplicates.
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Flows remembered.
    pub fn len(&self) -> usize {
        self.recent.len()
    }

    /// Whether nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.recent.is_empty()
    }
}

fn forward_own_drop(
    tx: &SyncSender<Input>,
    counters: &RunCounters,
    flows: &mut FlowMemory,
    clock: &EventClock,
    drop: &NetDrop,
) {
    if !flows.is_new(drop) {
        return;
    }
    let observation = Observation {
        at: clock.timestamp(drop.at_filetime),
        source: SourceId::Wfp,
        evidence: Evidence::Observed,
        kind: drop.to_network_attempt(None),
    };
    match tx.try_send(Input::Sensor { source: SourceId::Wfp, signal: SensorSignal::Observation(observation) }) {
        Ok(()) => {
            counters.delivered.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            flows.withdraw(drop);
            if matches!(error, TrySendError::Full(_)) {
                counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// How long the id of a filter that left the block set still counts as
/// RADAR-13's (step 5 of the module documentation): net events arrive about
/// one second after the drop (1.02 s at most in the lab), so 5 s leaves room
/// for a busy engine.
pub const REMOVED_FILTER_GRACE: Duration = Duration::from_secs(5);
/// Most removed filter ids remembered: every filter of a full block set (4
/// per application, `MAX_BLOCKED_APPS` applications).
pub const MAX_REMOVED_FILTERS: usize = 4 * r13_wfp::MAX_BLOCKED_APPS;

/// Ids of RADAR-13 filters that left the block set within the last
/// [`REMOVED_FILTER_GRACE`] (step 5 of the module documentation). At most
/// [`MAX_REMOVED_FILTERS`]; beyond that the oldest is forgotten first.
#[derive(Debug, Default)]
pub struct RemovedFilters {
    order: VecDeque<(FilterId, Instant)>,
    ids: BTreeMap<FilterId, Instant>,
}

impl RemovedFilters {
    /// Remembers `ids` as removed at `now`.
    pub fn remember(&mut self, ids: impl IntoIterator<Item = FilterId>, now: Instant) {
        for id in ids {
            self.ids.insert(id, now);
            self.order.push_back((id, now));
            while self.order.len() > MAX_REMOVED_FILTERS {
                if let Some((old, at)) = self.order.pop_front() {
                    self.forget(old, at);
                }
            }
        }
    }

    /// Forgets the ids removed [`REMOVED_FILTER_GRACE`] or longer before `now`.
    pub fn expire(&mut self, now: Instant) {
        while let Some(&(id, at)) = self.order.front() {
            if now.saturating_duration_since(at) < REMOVED_FILTER_GRACE {
                break;
            }
            self.order.pop_front();
            self.forget(id, at);
        }
    }

    fn forget(&mut self, id: FilterId, at: Instant) {
        if self.ids.get(&id) == Some(&at) {
            self.ids.remove(&id);
        }
    }

    /// Whether `id` is remembered.
    pub fn contains(&self, id: FilterId) -> bool {
        self.ids.contains_key(&id)
    }

    /// Ids remembered.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether none is remembered.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// The filter ids of `old` that `new` does not have.
pub fn removed_filters(old: &BlockSet, new: &BlockSet) -> Vec<FilterId> {
    old.apps().iter().flat_map(|app| app.filters.all()).filter(|id| !new.owns(*id)).collect()
}

/// The file name of a path, for logs (never the directory: it may hold a user name).
pub fn file_name_of(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or_default().to_string()
}

/// Most Win32 paths remembered with the NT path they resolved to: one per
/// application a block set can hold.
pub const MAX_KNOWN_APPS: usize = MAX_BLOCKED_APPS;
const _: () = assert!(MAX_BLOCKED_APPS >= r13_policy::store::MAX_RULES);
/// How often the paths of the current block request that did not resolve
/// (and may later) are resolved again and the request applied again.
pub const RESOLVE_AGAIN: Duration = Duration::from_secs(10);

/// What each requested Win32 path resolved to in this service process (step
/// 5, *Paths that do not resolve*): lower-case Win32 path → NT device path.
/// At most [`MAX_KNOWN_APPS`] paths; at the cap a new path is not remembered
/// (an entry already there is still updated), and a path that leaves the
/// request is forgotten at the next apply.
#[derive(Debug, Default)]
pub struct KnownApps {
    by_path: BTreeMap<String, String>,
}

impl KnownApps {
    /// Remembers that `path` resolved to `nt_path`; `false` when the cap
    /// kept a new path out.
    pub fn learn(&mut self, path: &str, nt_path: &str) -> bool {
        if let Some(known) = self.by_path.get_mut(path) {
            nt_path.clone_into(known);
            return true;
        }
        if self.by_path.len() >= MAX_KNOWN_APPS {
            return false;
        }
        self.by_path.insert(path.to_string(), nt_path.to_string());
        true
    }

    /// What `path` resolved to before, in this process.
    pub fn get(&self, path: &str) -> Option<&str> {
        self.by_path.get(path).map(String::as_str)
    }

    /// Forgets every path that is not in `paths` (its rule ended).
    pub fn keep_only(&mut self, paths: &[String]) {
        let wanted: std::collections::BTreeSet<&str> = paths.iter().map(String::as_str).collect();
        self.by_path.retain(|path, _| wanted.contains(path.as_str()));
    }

    /// Paths remembered.
    pub fn len(&self) -> usize {
        self.by_path.len()
    }

    /// Whether nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }
}

/// Whether a failed resolve may pass by itself (the file is being replaced,
/// cannot be opened now, or its volume is not mounted yet), so the filter
/// the path had is kept. A malformed path, or one beyond the cap, never
/// resolves. Pure.
pub fn may_resolve_later(error: &WfpError) -> bool {
    !matches!(error, WfpError::InvalidPath { .. } | WfpError::TooManyApps { .. })
}

/// The part of a drive-letter Win32 path below its drive, lower case
/// (`c:\tools\x.exe` → `\tools\x.exe`, also behind `\\?\`); `None` for any
/// other form (UNC, relative). Pure.
pub fn path_below_drive(path: &str) -> Option<String> {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = path.as_bytes();
    let drive = bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    drive.then(|| path[2..].to_lowercase())
}

/// The NT paths whose filters are kept for `path`, which did not resolve
/// now but may later (step 5, *Paths that do not resolve*). Pure.
///
/// 1. The NT path `path` resolved to earlier in this process, if any.
/// 2. Otherwise every NT path of `stored` (the applications of the
///    persistent set's own filters in the store) that is exactly
///    `\device\<volume>` followed by the part of `path` below its drive,
///    case ignored. Several volumes can match; all are kept (a stale extra
///    filter blocks more, a missing one less).
/// 3. Otherwise nothing: the path is not blocked until it resolves.
pub fn kept_for(path: &str, known: &KnownApps, stored: &[String]) -> Vec<String> {
    if let Some(nt_path) = known.get(path) {
        return vec![nt_path.to_string()];
    }
    let Some(below) = path_below_drive(path) else {
        return Vec::new();
    };
    stored
        .iter()
        .filter(|nt_path| {
            let lower = nt_path.to_lowercase();
            lower
                .strip_suffix(below.as_str())
                .and_then(|volume| volume.strip_prefix(r"\device\"))
                .is_some_and(|volume| !volume.is_empty() && !volume.contains('\\'))
        })
        .cloned()
        .collect()
}

/// The engine's targets for the requested `targets` (step 5, *Targets and
/// accounts*): for each requested block, one target per application
/// identifier its path has in `ids_of` (by position in `paths`, which is
/// sorted), machine-wide when the block names no account, for the account
/// otherwise. A block whose account is not a valid SID is left out, never
/// widened to every user; the second value counts them. Equal targets are
/// kept once. A set beyond [`MAX_BLOCKED_APPS`] is refused whole, before
/// any filtering-platform transaction can remove existing restrictions.
pub fn block_targets(
    targets: &[NetBlock],
    paths: &[String],
    ids_of: &[Vec<AppId>],
) -> Result<(Vec<BlockTarget>, usize), WfpError> {
    let mut desired = Vec::new();
    let mut unique = std::collections::BTreeSet::new();
    let mut invalid_accounts = 0usize;
    for target in targets {
        let Ok(index) = paths.binary_search(&target.path) else { continue };
        let user = match target.user_sid.as_deref().map(UserSid::parse) {
            None => None,
            Some(Ok(user)) => Some(user),
            Some(Err(_)) => {
                invalid_accounts = invalid_accounts.saturating_add(1);
                continue;
            }
        };
        for app in ids_of.get(index).into_iter().flatten() {
            if unique.insert((app.nt_path().to_lowercase(), user.clone())) {
                if desired.len() >= MAX_BLOCKED_APPS {
                    return Err(WfpError::TooManyApps { limit: MAX_BLOCKED_APPS });
                }
                desired.push(BlockTarget { app: app.clone(), user: user.clone() });
            }
        }
    }
    Ok((desired, invalid_accounts))
}

/// Applies `targets` (step 5): resolves their paths, keeps the filters of
/// paths that did not resolve but may later ([`kept_for`]), and makes the
/// set's filters equal to the result ([`block_targets`]) in one transaction.
/// Returns the change and whether some path should be resolved again
/// ([`RESOLVE_AGAIN`]).
fn apply(engine: &Engine, targets: &[NetBlock], known: &mut KnownApps) -> Result<(BlockChange, bool), WfpError> {
    if targets.len() > MAX_BLOCKED_APPS {
        return Err(WfpError::TooManyApps { limit: MAX_BLOCKED_APPS });
    }
    let mut paths: Vec<String> = targets.iter().map(|target| target.path.clone()).collect();
    paths.sort_unstable();
    paths.dedup();
    let paths = paths.as_slice();
    let resolved = resolve_apps(paths);
    known.keep_only(paths);
    for app in &resolved.apps {
        known.learn(&app.path, app.app.nt_path());
    }
    let later: Vec<&UnresolvedApp> =
        resolved.unresolved.iter().filter(|unresolved| may_resolve_later(&unresolved.error)).collect();
    let stored: Vec<String> =
        if engine.mode().is_persistent() && later.iter().any(|unresolved| known.get(&unresolved.path).is_none()) {
            let mut stored: Vec<String> =
                engine.list_own_filters()?.into_iter().filter_map(|filter| filter.app_path).collect();
            stored.sort_unstable();
            stored.dedup();
            stored
        } else {
            Vec::new()
        };
    let mut ids_of: Vec<Vec<AppId>> = vec![Vec::new(); paths.len()];
    for app in &resolved.apps {
        if let Some(ids) = ids_of.get_mut(app.index) {
            ids.push(app.app.clone());
        }
    }
    let mut kept = Vec::new();
    for unresolved in &later {
        let nt_paths = kept_for(&unresolved.path, known, &stored);
        if !nt_paths.is_empty() {
            kept.push(file_name_of(&unresolved.path));
        }
        if let Some(ids) = ids_of.get_mut(unresolved.index) {
            ids.extend(nt_paths.iter().filter_map(|nt_path| AppId::from_nt_path(nt_path)));
        }
    }
    let (desired, invalid_accounts) = block_targets(targets, paths, &ids_of)?;
    if invalid_accounts > 0 {
        diag!("radar13-service: {invalid_accounts} network restriction(s) name an account that is not a valid SID");
    }
    let change = engine.set_blocked(&desired)?;
    super::emit(
        "wfp_block_set",
        serde_json::json!({
            "requested": paths.iter().map(|p| file_name_of(p)).collect::<Vec<_>>(),
            "for_accounts": targets.iter().filter(|target| target.user_sid.is_some()).count(),
            "invalid_accounts": invalid_accounts,
            "unresolved": resolved.unresolved.iter().map(|u| file_name_of(&u.path)).collect::<Vec<_>>(),
            "kept_unresolved": kept,
            "added": change.added.iter().map(|p| file_name_of(p)).collect::<Vec<_>>(),
            "removed": change.removed.iter().map(|p| file_name_of(p)).collect::<Vec<_>>(),
            "repaired": change.repaired.iter().map(|p| file_name_of(p)).collect::<Vec<_>>(),
            "filters_added": change.filters_added,
            "filters_removed": change.filters_removed,
            "blocked_apps": change.blocked.len(),
            "set": engine.mode(),
        }),
    );
    if let Some(drift) = change.drift.as_ref().filter(|drift| !drift.is_empty()) {
        let fields = drift_json(drift);
        diag!(
            "radar13-service: the persistent filter store differed from what was expected ({} missing, {} extra \
             filter(s), against the {}); it was repaired",
            drift.missing_filters,
            drift.extra_filters,
            baseline_word(drift.baseline)
        );
        super::emit("wfp_store_drift", fields);
    }
    Ok((change, !later.is_empty()))
}

/// A stable word for a drift baseline.
pub const fn baseline_word(baseline: DriftBaseline) -> &'static str {
    match baseline {
        DriftBaseline::RequestedSet => "requested_set",
        DriftBaseline::LastCommit => "last_commit",
    }
}

/// The fields of a `wfp_store_drift` event: counts and file names only
/// (module documentation, *Store drift*). Pure.
pub fn drift_json(drift: &Drift) -> serde_json::Value {
    serde_json::json!({
        "baseline": baseline_word(drift.baseline),
        "missing_filters": drift.missing_filters,
        "extra_filters": drift.extra_filters,
        "missing_apps": drift.missing_apps.iter().map(|p| file_name_of(p)).collect::<Vec<_>>(),
        "extra_apps": drift.extra_apps.iter().map(|p| file_name_of(p)).collect::<Vec<_>>(),
    })
}

/// What `ctl wfp purge` did, as the control pipe answers it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpPurgeReport {
    /// Filters of the installed set deleted.
    pub filters_deleted: usize,
    /// Filters found and gone before they were deleted (someone else).
    pub filters_vanished: usize,
    /// `absent`, `deleted` or `kept`.
    pub sublayer: String,
    /// `absent`, `deleted` or `kept`.
    pub provider: String,
    /// Filters of other providers in the installed sublayer (never touched).
    pub foreign_filters_in_sublayer: usize,
    /// Whether nothing of the installed set is left.
    pub nothing_left: bool,
    /// Whether enforcement is withdrawn until the next start of the service.
    pub enforcement_withdrawn: bool,
}

fn fate_word(fate: ObjectFate) -> &'static str {
    match fate {
        ObjectFate::Absent => "absent",
        ObjectFate::Deleted => "deleted",
        ObjectFate::Kept => "kept",
    }
}

impl WfpPurgeReport {
    /// The report of a successful purge. Pure.
    pub fn of(purged: &Purged, withdrawn: bool) -> Self {
        Self {
            filters_deleted: purged.filters_deleted,
            filters_vanished: purged.filters_vanished,
            sublayer: fate_word(purged.sublayer).to_string(),
            provider: fate_word(purged.provider).to_string(),
            foreign_filters_in_sublayer: purged.foreign_filters_in_sublayer,
            nothing_left: purged.nothing_left(),
            enforcement_withdrawn: withdrawn,
        }
    }
}

/// `ctl wfp purge` (module documentation): purges the installed set under
/// the gate of `requests`, then reports source `wfp` stopped. Returns the
/// report, or the WFP reason code and text of a failure.
pub fn purge_installed(
    requests: &BlockRequests,
    board: &Board,
    tx: &SyncSender<Input>,
) -> Result<WfpPurgeReport, (String, String)> {
    let purged = requests
        .withdraw_with(|| r13_wfp::purge(WfpMode::Installed))
        .map_err(|error| (error.reason().to_string(), error.to_string()))?;
    let report = WfpPurgeReport::of(&purged, true);
    board.set(SourceId::Wfp, BoardState::Disabled("ctl wfp purge"));
    let _ = tx.send(Input::Sensor {
        source: SourceId::Wfp,
        signal: SensorSignal::Stopped { reason: reason::STOPPED.into() },
    });
    super::emit("wfp_purged", serde_json::to_value(&report).unwrap_or_default());
    Ok(report)
}

/// Where one drop goes (step 5 of the module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// A drop of a RADAR-13 filter: a `NetworkAttempt` of source `wfp`.
    Own,
    /// An inbound unicast packet from another machine, dropped by another
    /// filter: an `InboundDrop` of source `wfp_inbound`.
    Inbound {
        /// The canonical remote address.
        remote: IpAddr,
        /// Which kind of filter.
        filter: InboundFilter,
    },
    /// An outbound drop of another filter: counted only.
    Outbound {
        /// By the port-scanning prevention filter (a suppressed ICMP error).
        scan_prevention: bool,
    },
    /// Any other drop of another filter: counted only.
    NotUnicast,
}

/// Routes a drop by its origin (step 5 of the module documentation). Pure.
pub fn route(drop: &NetDrop, origin: DropOrigin) -> Route {
    let filter = match origin {
        DropOrigin::Own => return Route::Own,
        DropOrigin::PortScanPrevention => InboundFilter::PortScanPrevention,
        DropOrigin::OtherFilter => InboundFilter::OtherFilter,
    };
    if let Some(remote) = drop.inbound_unicast_remote() {
        return Route::Inbound { remote, filter };
    }
    if drop.direction == Some(NetDirection::Outbound) {
        return Route::Outbound { scan_prevention: filter == InboundFilter::PortScanPrevention };
    }
    Route::NotUnicast
}

/// Counters of drops by filters that are not RADAR-13's, for one run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OtherDrops {
    /// Inbound unicast drops handed to the core.
    pub inbound_sent: u64,
    /// Inbound unicast drops in batches the full channel refused.
    pub inbound_lost: u64,
    /// Of the inbound drops seen, those by the port-scanning prevention filter.
    pub inbound_scan_prevention: u64,
    /// Outbound drops of other filters.
    pub outbound: u64,
    /// Of those, by the port-scanning prevention filter.
    pub outbound_scan_prevention: u64,
    /// Other drops of other filters (multicast, broadcast, loopback, no direction or address).
    pub not_unicast: u64,
    /// Drops whose filter lookup failed (taken as another filter's).
    pub origin_errors: u64,
}

impl OtherDrops {
    fn to_json(self) -> serde_json::Value {
        serde_json::json!({
            "inbound_sent": self.inbound_sent,
            "inbound_lost": self.inbound_lost,
            "inbound_scan_prevention": self.inbound_scan_prevention,
            "outbound": self.outbound,
            "outbound_scan_prevention": self.outbound_scan_prevention,
            "not_unicast": self.not_unicast,
            "origin_errors": self.origin_errors,
        })
    }
}

/// The board detail of `wfp_inbound` for the keywords.
fn inbound_detail(keywords: u32) -> String {
    let bit = if keywords & PORT_SCAN_BIT != 0 { "set" } else { "clear" };
    format!("net events of other filters; port-scanning drop keyword 0x20 {bit}")
}

/// Sends the keywords to the core and notes them on the board.
fn report_keywords(ctx: &SensorContext, keywords: u32) {
    ctx.signal(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords });
    ctx.board.set(SourceId::WfpInbound, BoardState::Working { detail: inbound_detail(keywords) });
}

/// The board detail of `wfp` for a set.
fn wfp_detail(mode: WfpMode) -> &'static str {
    match mode {
        WfpMode::Dev => "dynamic WFP session with net events",
        WfpMode::Installed => "persistent WFP set (installed key) with net events",
        WfpMode::Lab => "persistent WFP set (lab key) with net events",
    }
}

/// The end of a run that failed with `error`.
fn failed(error: &WfpError) -> RunEnd {
    diag!("radar13-service: filtering platform: {error}");
    RunEnd::Failed(error.reason().into())
}

/// The enforcing half of a run (step 5, first bullet): the newest block
/// request, applied; the block set in force; the paths to resolve again.
struct Enforcer<'a> {
    engine: &'a Engine,
    requests: &'a BlockRequests,
    seen: u64,
    blocked: BlockSet,
    removed: RemovedFilters,
    /// The targets applied last, and when to apply them again because some
    /// paths did not resolve and may later.
    current: Option<Vec<NetBlock>>,
    resolve_again_at: Option<Instant>,
}

impl<'a> Enforcer<'a> {
    fn new(engine: &'a Engine, requests: &'a BlockRequests) -> Self {
        Self {
            engine,
            requests,
            seen: 0,
            blocked: BlockSet::default(),
            removed: RemovedFilters::default(),
            current: None,
            resolve_again_at: None,
        }
    }

    /// Applies a newer request, or the current one again when its
    /// unresolved paths are due ([`RESOLVE_AGAIN`]). `Err` ends the run.
    fn step(&mut self) -> Result<(), WfpError> {
        let (engine, requests) = (self.engine, self.requests);
        let targets = if let Some(targets) = requests.take_newer(&mut self.seen) {
            targets
        } else if let (Some(targets), Some(at)) = (&self.current, self.resolve_again_at)
            && Instant::now() >= at
            && !requests.is_withdrawn()
        {
            targets.clone()
        } else {
            return Ok(());
        };
        match requests.apply_unless_withdrawn(|| apply(engine, &targets, &mut requests.known_apps())) {
            Some(Ok((change, later))) => {
                self.removed.remember(removed_filters(&self.blocked, &change.blocked), Instant::now());
                self.blocked = change.blocked;
                self.current = Some(targets);
                self.resolve_again_at = later.then(|| Instant::now() + RESOLVE_AGAIN);
                Ok(())
            }
            Some(Err(error)) => Err(error),
            None => {
                super::emit(
                    "wfp_block_withheld",
                    serde_json::json!({ "requested": targets.len(), "withheld_total": requests.withheld() }),
                );
                Ok(())
            }
        }
    }
}

/// Steps 2 and 3 for an open engine (module documentation): starts the net
/// events with `start`. Dev set: a failure ends the run. Persistent set
/// (`persistent`; its block request was applied before this call): while
/// `start` fails the run is **enforce-only**. Both sources are reported
/// failed once, with the reason of the first failure (`wfp` only while
/// enforcement is not withdrawn, `withdrawn`), `enforce` is called every
/// [`POLL`] (at most every `retry`), and `start` is tried again every
/// `retry`, until it succeeds, `enforce` fails or a stop is requested
/// (`Err(RunEnd::Stopped)`).
fn observe_or_enforce<T>(
    ctx: &SensorContext,
    persistent: bool,
    withdrawn: impl Fn() -> bool,
    retry: Duration,
    mut enforce: impl FnMut() -> Result<(), WfpError>,
    mut start: impl FnMut() -> Result<T, WfpError>,
) -> Result<T, RunEnd> {
    let mut reported = false;
    loop {
        let error = match start() {
            Ok(started) => return Ok(started),
            Err(error) if !persistent => return Err(failed(&error)),
            Err(error) => error,
        };
        if !reported {
            reported = true;
            let reason = error.reason().to_string();
            diag!(
                "radar13-service: filtering platform: net events unavailable ({error}); the persistent block set is \
                 still applied; trying again every {} s",
                retry.as_secs()
            );
            super::emit("wfp_enforce_only", serde_json::json!({ "reason": reason, "retry_s": retry.as_secs() }));
            let mut sources = vec![SourceId::WfpInbound];
            if !withdrawn() {
                sources.push(SourceId::Wfp);
            }
            for source in sources {
                ctx.board.set(source, BoardState::Failed { reason: reason.clone() });
                ctx.signal(source, SensorSignal::Failed { reason: reason.clone() });
            }
        }
        let deadline = Instant::now() + retry;
        loop {
            if let Err(error) = enforce() {
                return Err(failed(&error));
            }
            if ctx.sleep(POLL.min(retry)) {
                return Err(RunEnd::Stopped);
            }
            if Instant::now() >= deadline {
                break;
            }
        }
    }
}

/// Net-event collection checked, the keywords read, the subscription made.
fn start_observing(engine: &Engine) -> Result<(NetEventSubscription<'_>, NetDropQueue, u32), WfpError> {
    engine.check_net_events()?;
    let keywords = engine.net_event_keywords()?;
    let (subscription, queue) = NetEventSubscription::subscribe_queue(engine, NET_DROP_QUEUE_CAPACITY)?;
    Ok((subscription, queue, keywords))
}

/// One run of the filtering-platform sensor on the object set `mode`
/// (module documentation).
pub fn run_wfp(ctx: &SensorContext, requests: &BlockRequests, mode: WfpMode) -> RunEnd {
    let engine = match Engine::open(mode) {
        Ok(engine) => engine,
        Err(error) => return failed(&error),
    };
    if let Err(error) = engine.ensure_provider_and_sublayer() {
        return failed(&error);
    }
    if !engine.is_owner() {
        return RunEnd::Failed(reason::WFP_OWNED_BY_ANOTHER_SESSION.into());
    }
    let mut enforcer = Enforcer::new(&engine, requests);
    // A persistent set is enforced first: its filters do not need net events.
    if mode.is_persistent()
        && let Err(error) = enforcer.step()
    {
        return failed(&error);
    }
    let (subscription, queue, mut keywords) = match observe_or_enforce(
        ctx,
        mode.is_persistent(),
        || requests.is_withdrawn(),
        NET_EVENTS_CHECK,
        || enforcer.step(),
        || start_observing(&engine),
    ) {
        Ok(started) => started,
        Err(end) => {
            if matches!(end, RunEnd::Stopped) {
                let left_in_force = if requests.is_withdrawn() { 0 } else { enforcer.blocked.len() };
                super::emit(
                    "wfp_closed",
                    serde_json::json!({ "set": mode, "apps_left_blocked": left_in_force, "net_events": "unavailable" }),
                );
            }
            return end;
        }
    };
    let clock = EventClock::new(r13_winsec::clock::filetime_now(), r13_winsec::clock::monotonic_ns());
    let mut classifier = DropClassifier::new();
    ctx.signal(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords });
    if requests.is_withdrawn() {
        ctx.signal(SourceId::Wfp, SensorSignal::Stopped { reason: reason::STOPPED.into() });
        ctx.board.set(SourceId::Wfp, BoardState::Disabled("ctl wfp purge"));
    } else {
        ctx.signal(SourceId::Wfp, SensorSignal::Subscribed);
        ctx.board.set(SourceId::Wfp, BoardState::Working { detail: wfp_detail(mode).into() });
    }
    ctx.signal(SourceId::WfpInbound, SensorSignal::Subscribed);
    ctx.board.set(SourceId::WfpInbound, BoardState::Working { detail: inbound_detail(keywords) });

    let counters = RunCounters::default();
    let mut other = OtherDrops::default();
    let mut flows = FlowMemory::default();
    let mut last_check = Instant::now();
    let mut last_loss_report = Instant::now();
    let end = loop {
        if ctx.stopping() {
            break RunEnd::Stopped;
        }
        if let Err(error) = enforcer.step() {
            break failed(&error);
        }
        if let Some(first) = queue.pop_timeout(POLL) {
            let mut inbound = Vec::new();
            enforcer.removed.expire(Instant::now());
            for drop in std::iter::once(first).chain(queue.drain()) {
                let own = enforcer.blocked.owns(drop.filter_id) || enforcer.removed.contains(drop.filter_id);
                let origin = classifier.classify(&engine, &drop, own).unwrap_or_else(|_| {
                    other.origin_errors = other.origin_errors.saturating_add(1);
                    DropOrigin::OtherFilter
                });
                match route(&drop, origin) {
                    Route::Own => {
                        forward_own_drop(&ctx.tx, &counters, &mut flows, &clock, &drop);
                    }
                    Route::Inbound { remote, filter } => {
                        if filter == InboundFilter::PortScanPrevention {
                            other.inbound_scan_prevention = other.inbound_scan_prevention.saturating_add(1);
                        }
                        inbound.push(InboundDrop {
                            at: clock.timestamp(drop.at_filetime),
                            remote,
                            remote_port: drop.remote_port,
                            protocol: drop.protocol,
                            local_port: drop.local_port,
                            filter,
                        });
                    }
                    Route::Outbound { scan_prevention } => {
                        other.outbound = other.outbound.saturating_add(1);
                        if scan_prevention {
                            other.outbound_scan_prevention = other.outbound_scan_prevention.saturating_add(1);
                        }
                    }
                    Route::NotUnicast => other.not_unicast = other.not_unicast.saturating_add(1),
                }
            }
            if !inbound.is_empty() {
                let count = u64::try_from(inbound.len()).unwrap_or(u64::MAX);
                let batch = Input::Sensor {
                    source: SourceId::WfpInbound,
                    signal: SensorSignal::InboundDrops { drops: inbound },
                };
                match ctx.tx.try_send(batch) {
                    Ok(()) => other.inbound_sent = other.inbound_sent.saturating_add(count),
                    Err(TrySendError::Full(_)) => other.inbound_lost = other.inbound_lost.saturating_add(count),
                    Err(TrySendError::Disconnected(_)) => {}
                }
            }
        }
        if last_check.elapsed() >= NET_EVENTS_CHECK {
            last_check = Instant::now();
            if let Err(error) = engine.check_net_events() {
                break failed(&error);
            }
            match engine.net_event_keywords() {
                Ok(now) if now != keywords => {
                    super::emit(
                        "wfp_keywords_changed",
                        serde_json::json!({ "before": setting_value_hex(keywords), "after": setting_value_hex(now) }),
                    );
                    keywords = now;
                    report_keywords(ctx, keywords);
                }
                Ok(_) => {}
                Err(error) => break failed(&error),
            }
        }
        if last_loss_report.elapsed() >= LOSS_REPORT_INTERVAL {
            last_loss_report = Instant::now();
            let refused = queue.stats().refused;
            let total = refused.saturating_add(counters.dropped.load(Ordering::Relaxed));
            let _ =
                ctx.tx.try_send(Input::Sensor { source: SourceId::Wfp, signal: SensorSignal::EventsLost { total } });
            let total = refused.saturating_add(other.inbound_lost);
            let _ = ctx
                .tx
                .try_send(Input::Sensor { source: SourceId::WfpInbound, signal: SensorSignal::EventsLost { total } });
        }
    };
    if let Err(error) = subscription.unsubscribe() {
        diag!("radar13-service: net-event unsubscribe failed ({error}); the session close cancels it");
    }
    // Dev: the session close deleted the filters. Persistent: they stay.
    let left_in_force = if mode.is_persistent() && !requests.is_withdrawn() { enforcer.blocked.len() } else { 0 };
    drop(enforcer);
    drop(engine);
    let classified = classifier.stats();
    super::emit(
        "wfp_closed",
        serde_json::json!({
            "set": mode,
            "apps_left_blocked": left_in_force,
            "duplicates_suppressed": flows.duplicates(),
            "other_filters": other.to_json(),
            "classifier": {
                "classified": classified.classified,
                "lookups": classified.lookups,
                "gone": classified.gone,
                "errors": classified.errors,
                "cached": classified.cached,
            },
            "keywords": setting_value_hex(keywords),
        }),
    );
    end
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_wfp::FilterId;
    use std::net::Ipv4Addr;

    fn drop_at(utc_ms: i64, local_port: u16) -> NetDrop {
        NetDrop {
            at_filetime: r13_model::unix_ms_to_filetime(utc_ms),
            app_path: Some(r"\device\harddiskvolume3\x\r13-sim.exe".into()),
            direction: Some(r13_model::NetDirection::Outbound),
            protocol: Some(6),
            local_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            local_port: Some(local_port),
            remote_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            remote_port: Some(9),
            scope_id: None,
            filter_id: FilterId(7),
            layer_id: 0,
            is_loopback: true,
            reauth_reason: None,
        }
    }

    fn inbound_from(remote: IpAddr, local: IpAddr) -> NetDrop {
        NetDrop {
            direction: Some(r13_model::NetDirection::Inbound),
            app_path: None,
            local_address: Some(local),
            remote_address: Some(remote),
            is_loopback: false,
            ..drop_at(1_796_515_200_000, 445)
        }
    }

    /// A program whose file cannot be opened now (being updated, its volume
    /// not mounted) keeps the filter it had: the NT path it resolved to in
    /// this process, else the persistent store's filter for the same path
    /// below the drive. A malformed path keeps nothing.
    #[test]
    fn a_path_that_does_not_resolve_now_keeps_its_filter() {
        let stored = vec![
            r"\device\harddiskvolume3\tools\app.exe".to_string(),
            r"\device\harddiskvolume3\other\tools\app.exe".to_string(),
            r"\device\harddiskvolume7\tools\app.exe".to_string(),
            r"\device\mup\server\tools\app.exe".to_string(),
        ];
        let mut known = KnownApps::default();
        assert_eq!(
            kept_for(r"c:\tools\app.exe", &known, &stored),
            vec![stored[0].clone(), stored[2].clone()],
            "only `\\device\\<volume>` + the path below the drive; every volume that matches"
        );
        assert_eq!(kept_for(r"\\?\C:\Tools\App.exe", &known, &stored).len(), 2, "case and the long-path prefix");
        assert!(kept_for(r"c:\tools\other.exe", &known, &stored).is_empty());
        assert!(kept_for(r"\\server\tools\app.exe", &known, &stored).is_empty(), "UNC paths are not guessed");
        assert!(known.learn(r"c:\tools\app.exe", r"\device\harddiskvolume9\tools\app.exe"));
        assert_eq!(
            kept_for(r"c:\tools\app.exe", &known, &stored),
            vec![r"\device\harddiskvolume9\tools\app.exe".to_string()],
            "what it resolved to in this process wins"
        );

        assert!(may_resolve_later(&WfpError::ImageNotFound { path: "x".into() }));
        assert!(may_resolve_later(&WfpError::AccessDenied { call: "FwpmGetAppIdFromFileName0" }));
        assert!(!may_resolve_later(&WfpError::InvalidPath { reason: r13_wfp::PathProblem::NotAbsolute }));
        assert!(!may_resolve_later(&WfpError::TooManyApps { limit: 1 }));
        assert_eq!(path_below_drive(r"c:\"), None);
        assert_eq!(path_below_drive("relative.exe"), None);
    }

    #[test]
    fn known_apps_are_capped_and_follow_the_request() {
        let mut known = KnownApps::default();
        for index in 0..MAX_KNOWN_APPS {
            assert!(known.learn(&format!(r"c:\a\{index}.exe"), r"\device\harddiskvolume1\a.exe"));
        }
        assert!(!known.learn(r"c:\a\new.exe", r"\device\x"), "a new path at the cap is not remembered");
        assert!(known.learn(r"c:\a\0.exe", r"\device\harddiskvolume2\a.exe"), "a known one is still updated");
        assert_eq!(known.get(r"c:\a\0.exe"), Some(r"\device\harddiskvolume2\a.exe"));
        assert_eq!(known.len(), MAX_KNOWN_APPS);
        known.keep_only(&[r"c:\a\1.exe".to_string()]);
        assert_eq!(known.len(), 1, "a path whose rule ended is forgotten");
        known.keep_only(&[]);
        assert!(known.is_empty());
    }

    fn context() -> (SensorContext, std::sync::mpsc::Receiver<Input>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let ctx = SensorContext {
            tx,
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            board: std::sync::Arc::new(super::super::supervise::Board::new()),
        };
        (ctx, rx)
    }

    fn failures(rx: &std::sync::mpsc::Receiver<Input>) -> Vec<SourceId> {
        rx.try_iter()
            .filter_map(|input| match input {
                Input::Sensor { source, signal: SensorSignal::Failed { reason } } => {
                    assert_eq!(reason, "wfp.net_events_disabled");
                    Some(source)
                }
                _ => None,
            })
            .collect()
    }

    /// A persistent set whose net events cannot start keeps applying block
    /// requests (enforce-only), reports both sources failed once and tries
    /// the net events again; the developer set fails at once.
    #[test]
    fn without_net_events_a_persistent_set_is_still_enforced() {
        let (ctx, rx) = context();
        let (mut starts, mut enforced) = (0, 0);
        let started = observe_or_enforce(
            &ctx,
            true,
            || false,
            Duration::from_millis(1),
            || {
                enforced += 1;
                Ok(())
            },
            || {
                starts += 1;
                if starts < 3 { Err(WfpError::NetEventsDisabled) } else { Ok("observing") }
            },
        );
        assert!(matches!(started, Ok("observing")));
        assert_eq!((starts, enforced), (3, 2), "one enforcing pass per failed start");
        assert_eq!(failures(&rx), vec![SourceId::WfpInbound, SourceId::Wfp], "reported once, not per retry");
        assert!(matches!(
            ctx.board.snapshot().get(&SourceId::Wfp).map(|entry| entry.state.clone()),
            Some(BoardState::Failed { .. })
        ));

        let (ctx, rx) = context();
        let mut enforced = 0;
        let started: Result<(), RunEnd> = observe_or_enforce(
            &ctx,
            false,
            || false,
            Duration::from_millis(1),
            || {
                enforced += 1;
                Ok(())
            },
            || Err(WfpError::NetEventsDisabled),
        );
        assert!(matches!(started, Err(RunEnd::Failed(reason)) if reason == "wfp.net_events_disabled"));
        assert_eq!(enforced, 0, "a dynamic session's filters would end with the failed run anyway");
        assert!(failures(&rx).is_empty(), "the supervisor reports the failed run");
    }

    #[test]
    fn enforce_only_ends_on_a_stop_or_an_enforcing_failure_and_spares_a_withdrawn_wfp() {
        let (ctx, rx) = context();
        let stop = std::sync::Arc::clone(&ctx.stop);
        let started: Result<(), RunEnd> = observe_or_enforce(
            &ctx,
            true,
            || true,
            Duration::from_secs(60),
            || {
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            || Err(WfpError::NetEventsDisabled),
        );
        assert!(matches!(started, Err(RunEnd::Stopped)));
        assert_eq!(failures(&rx), vec![SourceId::WfpInbound], "`wfp` stays as `ctl wfp purge` left it");

        let (ctx, _rx) = context();
        let started: Result<(), RunEnd> = observe_or_enforce(
            &ctx,
            true,
            || false,
            Duration::from_secs(60),
            || Err(WfpError::AccessDenied { call: "FwpmFilterAdd0" }),
            || Err(WfpError::NetEventsDisabled),
        );
        assert!(matches!(started, Err(RunEnd::Failed(reason)) if reason == "wfp.access_denied"));
    }

    #[test]
    fn removed_filters_stay_ours_for_the_grace_period_only() {
        let start = Instant::now();
        let mut removed = RemovedFilters::default();
        removed.remember([FilterId(7), FilterId(8)], start);
        assert!(removed.contains(FilterId(7)) && removed.contains(FilterId(8)));
        assert!(!removed.contains(FilterId(9)));
        removed.expire(start + REMOVED_FILTER_GRACE - Duration::from_millis(1));
        assert_eq!(removed.len(), 2, "a late event within the grace is still ours");
        removed.remember([FilterId(9)], start + Duration::from_secs(1));
        removed.expire(start + REMOVED_FILTER_GRACE);
        assert!(!removed.contains(FilterId(7)), "after the grace a drop is another filter's");
        assert!(removed.contains(FilterId(9)));
        removed.expire(start + REMOVED_FILTER_GRACE + Duration::from_secs(1));
        assert!(removed.is_empty());
        // Nothing was blocked, nothing is removed.
        assert!(removed_filters(&BlockSet::default(), &BlockSet::default()).is_empty());
    }

    #[test]
    fn removed_filters_are_capped_and_the_oldest_is_forgotten() {
        let start = Instant::now();
        let mut removed = RemovedFilters::default();
        removed.remember((0..MAX_REMOVED_FILTERS as u64 + 3).map(FilterId), start);
        assert_eq!(removed.len(), MAX_REMOVED_FILTERS);
        assert!(!removed.contains(FilterId(2)));
        assert!(removed.contains(FilterId(3)));
        // The same id removed again later is kept until its newer time expires.
        removed.remember([FilterId(3)], start + Duration::from_secs(4));
        removed.expire(start + REMOVED_FILTER_GRACE);
        assert!(removed.contains(FilterId(3)));
        assert_eq!(removed.len(), 1);
    }

    #[test]
    fn drops_are_routed_by_origin_and_shape() {
        let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let local = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 20));
        let inbound = inbound_from(remote, local);
        assert_eq!(route(&inbound, DropOrigin::Own), Route::Own, "own drops always become attempts");
        assert_eq!(
            route(&inbound, DropOrigin::PortScanPrevention),
            Route::Inbound { remote, filter: InboundFilter::PortScanPrevention }
        );
        assert_eq!(
            route(&inbound, DropOrigin::OtherFilter),
            Route::Inbound { remote, filter: InboundFilter::OtherFilter }
        );
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());
        assert_eq!(
            route(&inbound_from(mapped, local), DropOrigin::OtherFilter),
            Route::Inbound { remote, filter: InboundFilter::OtherFilter },
            "the remote is canonical"
        );
        let outbound = NetDrop { direction: Some(r13_model::NetDirection::Outbound), ..inbound.clone() };
        assert_eq!(route(&outbound, DropOrigin::PortScanPrevention), Route::Outbound { scan_prevention: true });
        assert_eq!(route(&outbound, DropOrigin::OtherFilter), Route::Outbound { scan_prevention: false });
        let multicast = inbound_from(remote, IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)));
        assert_eq!(route(&multicast, DropOrigin::OtherFilter), Route::NotUnicast);
        let loopback = NetDrop { is_loopback: true, ..inbound.clone() };
        assert_eq!(route(&loopback, DropOrigin::OtherFilter), Route::NotUnicast);
        let undirected = NetDrop { direction: None, ..inbound };
        assert_eq!(route(&undirected, DropOrigin::OtherFilter), Route::NotUnicast);
    }

    #[test]
    fn the_board_detail_names_the_bit_state() {
        assert!(inbound_detail(PORT_SCAN_BIT).ends_with("0x20 set"));
        assert!(inbound_detail(0x03).ends_with("0x20 clear"));
    }

    #[test]
    fn retransmissions_of_one_flow_are_one_attempt() {
        let mut flows = FlowMemory::default();
        let t = 1_796_515_200_000;
        assert!(flows.is_new(&drop_at(t, 50_000)));
        assert!(!flows.is_new(&drop_at(t + 1_000, 50_000)));
        assert!(flows.is_new(&drop_at(t + 1_000, 50_001)), "another local port is another attempt");
        assert!(flows.is_new(&drop_at(t + FLOW_DEDUP_MS, 50_000)), "outside the window");
        assert_eq!(flows.duplicates(), 1);
    }

    #[test]
    fn flow_memory_is_bounded() {
        let mut flows = FlowMemory::default();
        let t = 1_796_515_200_000;
        for port in 0..(MAX_RECENT_FLOWS as u16 + 10) {
            assert!(flows.is_new(&drop_at(t, port)));
        }
        assert_eq!(flows.len(), MAX_RECENT_FLOWS);
        assert!(flows.is_new(&drop_at(t, 0)), "the oldest flow was forgotten at the cap");
    }

    #[test]
    fn late_drops_do_not_evict_newer_flows_or_suppress_a_different_attempt() {
        let mut flows = FlowMemory::default();
        let t = 1_796_515_200_000;
        assert!(flows.is_new(&drop_at(t + 60_000, 50_000)));
        assert!(flows.is_new(&drop_at(t, 50_001)));
        assert!(!flows.is_new(&drop_at(t + 61_000, 50_000)), "the recent flow survives a late batch");
        assert!(flows.is_new(&drop_at(t, 50_000)), "an older attempt outside the window is distinct");
        assert_eq!(flows.duplicates(), 1);
    }

    #[test]
    fn a_refused_flow_is_retried_after_the_coordinator_queue_recovers() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        tx.send(Input::Tick).unwrap();
        let counters = RunCounters::default();
        let mut flows = FlowMemory::default();
        let first = drop_at(1_796_515_200_000, 50_000);
        let clock = EventClock::new(first.at_filetime, 1_000_000_000);
        forward_own_drop(&tx, &counters, &mut flows, &clock, &first);
        assert_eq!(counters.dropped.load(Ordering::Relaxed), 1);
        assert!(flows.is_empty(), "a refused event must not silence the retry");
        assert!(matches!(rx.try_recv(), Ok(Input::Tick)));

        let retry = NetDrop { at_filetime: first.at_filetime + 10_000, ..first.clone() };
        forward_own_drop(&tx, &counters, &mut flows, &clock, &retry);
        let Ok(Input::Sensor { source: SourceId::Wfp, signal: SensorSignal::Observation(observation) }) = rx.try_recv()
        else {
            panic!("retry was not forwarded");
        };
        assert_eq!(observation.at, clock.timestamp(retry.at_filetime));
        assert_eq!(counters.delivered.load(Ordering::Relaxed), 1);
        forward_own_drop(&tx, &counters, &mut flows, &clock, &retry);
        assert!(rx.try_recv().is_err(), "only a delivered flow suppresses retransmissions");
        assert_eq!(flows.duplicates(), 1);
    }

    #[test]
    fn only_newer_block_requests_are_taken() {
        let requests = BlockRequests::new();
        let mut seen = 0;
        assert_eq!(requests.take_newer(&mut seen), None);
        requests.set(vec![block("a", None)]);
        requests.set(vec![block("b", Some(SID_A))]);
        assert_eq!(requests.take_newer(&mut seen), Some(vec![block("b", Some(SID_A))]));
        assert_eq!(requests.take_newer(&mut seen), None);
        let mut fresh = 0;
        assert_eq!(
            requests.take_newer(&mut fresh),
            Some(vec![block("b", Some(SID_A))]),
            "a new run applies the last set"
        );
    }

    const SID_A: &str = "S-1-5-21-1-2-3-1001";
    const SID_B: &str = "S-1-5-21-1-2-3-1002";

    fn block(path: &str, user_sid: Option<&str>) -> NetBlock {
        NetBlock { path: path.to_string(), user_sid: user_sid.map(str::to_string) }
    }

    fn app(nt_path: &str) -> AppId {
        AppId::from_nt_path(nt_path).expect("a valid NT path")
    }

    #[test]
    fn blocks_become_machine_wide_or_account_targets_and_never_wider() {
        let paths = vec![r"c:\tools\a.exe".to_string(), r"c:\tools\b.exe".to_string(), r"c:\tools\c.exe".to_string()];
        let a = app(r"\device\harddiskvolume3\tools\a.exe");
        let b = app(r"\device\harddiskvolume3\tools\b.exe");
        // c.exe did not resolve and has no filter to keep: no identifier.
        let ids_of = vec![vec![a.clone()], vec![b.clone()], Vec::new()];
        let requested = vec![
            block(r"c:\tools\a.exe", None),
            block(r"c:\tools\b.exe", Some(SID_A)),
            block(r"c:\tools\b.exe", Some(SID_B)),
            block(r"c:\tools\b.exe", Some("not a sid")),
            block(r"c:\tools\c.exe", Some(SID_A)),
            block(r"c:\tools\missing.exe", None),
        ];
        let (targets, invalid) = block_targets(&requested, &paths, &ids_of).expect("within capacity");
        let sid = |text: &str| UserSid::parse(text).expect("a valid SID");
        assert_eq!(
            targets,
            vec![
                BlockTarget::machine_wide(a.clone()),
                BlockTarget::for_user(b.clone(), sid(SID_A)),
                BlockTarget::for_user(b.clone(), sid(SID_B)),
            ]
        );
        assert_eq!(invalid, 1, "an account that is not a SID is counted and left out, not widened");
        assert!(!targets.contains(&BlockTarget::machine_wide(b.clone())));
        // The same block twice is one target.
        let twice = vec![block(r"c:\tools\a.exe", None), block(r"c:\tools\a.exe", None)];
        assert_eq!(
            block_targets(&twice, &paths, &ids_of).expect("duplicates fit").0,
            vec![BlockTarget::machine_wide(a)]
        );
    }

    #[test]
    fn every_policy_rule_fits_and_oversize_targets_are_never_silently_truncated() {
        let paths = vec![r"c:\tools\a.exe".to_string()];
        let ids_of = vec![vec![app(r"\device\harddiskvolume3\tools\a.exe")]];
        let requested: Vec<_> = (0..=MAX_BLOCKED_APPS)
            .map(|index| block(&paths[0], Some(&format!("S-1-5-21-1-2-3-{}", index + 1000))))
            .collect();
        for count in [4096, 4097, r13_policy::store::MAX_RULES] {
            let (targets, invalid) = block_targets(&requested[..count], &paths, &ids_of).expect("policy fits");
            assert_eq!(targets.len(), count);
            assert_eq!(invalid, 0);
        }
        assert_eq!(
            block_targets(&requested, &paths, &ids_of),
            Err(WfpError::TooManyApps { limit: MAX_BLOCKED_APPS }),
            "a request that cannot be applied whole must never replace the old set with a prefix"
        );
        let repeated = vec![requested[0].clone(); MAX_BLOCKED_APPS + 1];
        assert_eq!(block_targets(&repeated, &paths, &ids_of).expect("one unique target").0.len(), 1);
    }

    #[test]
    fn a_purge_closes_the_gate_only_when_it_succeeds() {
        let requests = BlockRequests::new();
        assert_eq!(requests.apply_unless_withdrawn(|| 7), Some(7));
        let failed: Result<(), &str> = requests.withdraw_with(|| Err("access denied"));
        assert!(failed.is_err());
        assert!(!requests.is_withdrawn(), "a failed purge withdraws nothing");
        assert_eq!(requests.apply_unless_withdrawn(|| 8), Some(8));
        let done: Result<u32, ()> = requests.withdraw_with(|| Ok(4));
        assert_eq!(done, Ok(4));
        assert!(requests.is_withdrawn());
        assert_eq!(requests.apply_unless_withdrawn(|| panic!("never applied after a purge")), None::<()>);
        assert_eq!(requests.apply_unless_withdrawn(|| 9), None);
        assert_eq!(requests.withheld(), 2);
        // The requested set is still kept (the next start applies the policy anyway).
        requests.set(vec![block("a", None)]);
        let mut seen = 0;
        assert_eq!(requests.take_newer(&mut seen), Some(vec![block("a", None)]));
    }

    #[test]
    fn drift_events_carry_counts_and_file_names_only() {
        let drift = Drift {
            baseline: DriftBaseline::RequestedSet,
            missing_apps: vec![r"\device\harddiskvolume3\users\someone\app\a.exe".into()],
            missing_filters: 4,
            extra_apps: vec![r"\device\harddiskvolume3\tools\b.exe".into()],
            extra_filters: 5,
        };
        let json = drift_json(&drift);
        assert_eq!(
            json,
            serde_json::json!({
                "baseline": "requested_set",
                "missing_filters": 4,
                "extra_filters": 5,
                "missing_apps": ["a.exe"],
                "extra_apps": ["b.exe"],
            })
        );
        assert!(!json.to_string().contains("someone"), "never a directory");
        assert_eq!(baseline_word(DriftBaseline::LastCommit), "last_commit");
    }

    #[test]
    fn the_purge_report_names_the_fate_of_each_object() {
        let purged = Purged {
            mode: WfpMode::Installed,
            filters_deleted: 8,
            filters_vanished: 1,
            sublayer: ObjectFate::Kept,
            provider: ObjectFate::Kept,
            foreign_filters_in_sublayer: 2,
            sublayer_names_other_provider: false,
        };
        let report = WfpPurgeReport::of(&purged, true);
        assert_eq!((report.sublayer.as_str(), report.provider.as_str()), ("kept", "kept"));
        assert!(!report.nothing_left && report.enforcement_withdrawn);
        let clean = Purged { sublayer: ObjectFate::Deleted, provider: ObjectFate::Absent, ..purged };
        let report = WfpPurgeReport::of(&clean, true);
        assert_eq!((report.sublayer.as_str(), report.provider.as_str()), ("deleted", "absent"));
        assert!(report.nothing_left);
        assert_eq!(wfp_detail(WfpMode::Installed), "persistent WFP set (installed key) with net events");
    }

    #[test]
    fn logs_name_files_not_directories() {
        assert_eq!(file_name_of(r"c:\users\someone\x\r13-sim.exe"), "r13-sim.exe");
        assert_eq!(file_name_of("plain"), "plain");
    }
}
