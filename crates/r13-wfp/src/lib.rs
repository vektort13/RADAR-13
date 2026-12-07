//! RADAR-13 Windows Filtering Platform adapter (user mode only).
//!
//! The crate talks to the Base Filtering Engine through the management API
//! in `fwpuclnt.dll`. It loads no driver and registers no callout. It does
//! eight things:
//!
//! * adds and removes **per-application** filters (block or permit) at the
//!   four ALE authorisation layers ([`Engine`], [`Transaction`], [`AppId`],
//!   [`Layer`], [`Action`]), in one of three **object sets** ([`WfpMode`]):
//!   Dev, whose objects end with the session (fail-open), and Installed and
//!   Lab, whose objects are persistent and stay in force when the process
//!   that added them is gone (fail-closed; the keys, lifetimes and limits are
//!   in the [`mode`] module);
//! * keeps "the set of blocked applications" equal to a list the service
//!   gives it, in one transaction, and says what changed and, for a
//!   persistent set, what had drifted in the engine's store
//!   ([`Engine::set_blocked`], [`Engine::set_blocked_apps`],
//!   [`resolve_apps`], [`BlockChange`], [`BlockSet`], [`Drift`]; the
//!   algorithm is in the [`blockset`] module). Each entry is machine-wide or
//!   scoped to one user's processes ([`BlockTarget`], [`UserSid`]; the
//!   condition is in the [`user`] module);
//! * removes every object of a persistent set, for uninstalling and for the
//!   end of every lab run ([`purge()`], [`Engine::purge`], [`Purged`]; the
//!   algorithm is in the [`purge`](mod@purge) module);
//! * reports refused connection attempts as metadata ([`NetDrop`],
//!   [`NetEventSubscription`], [`NetDropQueue`]);
//! * converts every such report into
//!   `r13_model::ObservationKind::NetworkAttempt { blocked: true, .. }`: with
//!   the process when the caller's process table names exactly one instance
//!   of the image, otherwise without a process and with the image path the
//!   engine reported; and with `existing_connection` set when the engine cut
//!   a connection that already existed ([`NetDrop::attribute`]; the rules
//!   and the evidence are in the [`events`] module);
//! * since model v4, tells which kind of filter dropped a packet (RADAR-13's
//!   own, the built-in port-scanning prevention, or another) and whether the
//!   packet was unicast sent by another machine to this one
//!   ([`DropClassifier`], [`NetDrop::inbound_unicast_remote`],
//!   [`AddressClass`]; the rules are in the [`inbound`] module);
//! * since model v4, reads the engine's net-event keywords and, on an
//!   explicit request only, switches the one system-wide setting RADAR-13
//!   may change: the port-scanning drop keyword
//!   ([`Engine::set_port_scan_drop_events`]; see the [`options`] module);
//! * names every failure with a source-health reason code of
//!   `r13_model::reason` ([`WfpError::reason`]; the table is in the
//!   [`error`] module), and tells whether the engine collects net events at
//!   all ([`Engine::net_events_collected`]).
//!
//! It never reads packet payload: a filter sees who connects where, and a
//! [`NetDrop`] carries time, image path, protocol, addresses, ports and the
//! ids of the filter and layer. Nothing else.
//!
//! "Measured" below means: observed by the unit tests marked `#[ignore]` and
//! by `examples/wfp_deny_retry.rs`, `examples/wfp_inbound_watch.rs` and
//! `examples/wfp_persistent_lab.rs` on one machine, Windows 11 build
//! 26200.9974, elevated. Such statements describe that build, not a contract
//! of Windows.
//!
//! # Safety rules built into the API
//!
//! * **The lifetime is chosen by the object set, never per object.** An
//!   [`Engine`] is opened for one [`WfpMode`] ([`Engine::open`];
//!   [`Engine::open_dynamic`] is the Dev set). The session flags and the
//!   flags of the provider, the sublayer and every filter follow from the
//!   set alone: Dev passes `FWPM_SESSION_FLAG_DYNAMIC` and marks nothing
//!   persistent, so Windows deletes everything when the [`Engine`] is dropped
//!   or the process dies; Installed and Lab open a plain session and mark
//!   every object `PERSISTENT`, so nothing of theirs is left half-dynamic. No
//!   set uses boot-time filters. The flags are pinned per set by unit tests.
//! * **One executable per filter, optionally one user.** The only functions
//!   that add a filter are [`Transaction::add_app_filter`] and
//!   [`Transaction::add_scoped_app_filter`]; they take an [`AppId`] and
//!   produce the condition `FWPM_CONDITION_ALE_APP_ID == app`, optionally
//!   followed by exactly one user condition (`FWPM_CONDITION_ALE_USER_ID`
//!   matching one [`UserSid`]; see the [`user`] module), and no other. Every
//!   filter has the application condition; a filter without it cannot be
//!   expressed, and a user condition only narrows a filter. The Lab set
//!   further refuses any executable outside a directory named `target`
//!   ([`lab_path_allowed`], [`WfpError::LabAppRefused`]).
//! * **Own objects only.** The objects of a set carry its provider key and
//!   live in its sublayer ([`WfpMode::provider_key`],
//!   [`WfpMode::sublayer_key`]). [`Transaction::remove_filter`],
//!   [`Engine::set_blocked_apps`] and [`Engine::purge`] delete a filter only
//!   after reading it back and seeing the provider key of the engine's own
//!   set; a session of one set never deletes an object of another set. The
//!   crate modifies no object of anyone else and never touches Windows
//!   Firewall rules or profiles.
//! * **One system-wide setting, one bit, on request.** The only engine
//!   option the crate writes is `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`,
//!   and only its bit [`PORT_SCANNING_DROP_KEYWORD`] (`0x20`), through
//!   [`Engine::set_port_scan_drop_events`]: every other bit is copied, the
//!   result is read back, and nothing in the crate calls it by itself. The
//!   bit outlives the process (it is a setting of the engine, not of a
//!   session); the [`options`] module says what it costs and who else it
//!   affects. Net-event collection itself is never switched.
//!
//! # Arbitration: restrictions only, never a hole in the firewall
//!
//! From Microsoft's "Filter Arbitration" documentation
//! (learn.microsoft.com/windows/win32/fwp/filter-arbitration):
//!
//! 1. A layer is divided into sublayers. Sublayers are evaluated from the
//!    highest weight to the lowest.
//! 2. Inside a sublayer the matching filters are tried from the highest
//!    weight down; the first one that returns Permit or Block decides for
//!    that sublayer.
//! 3. Across sublayers, "Block overrides Permit", and a Block "is final
//!    (cannot be overridden) and stops the evaluation".
//! 4. By default a filter's Permit is a *soft* permit (a later sublayer may
//!    still block) and a filter's Block is a *hard* block. Only
//!    `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` turns a permit into a hard one.
//!
//! This crate never sets `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` (the filter
//! flags are zero for the Dev set and `FWPM_FILTER_FLAG_PERSISTENT` alone for
//! the persistent sets, pinned by unit tests). Therefore:
//!
//! * [`Action::Permit`] in the RADAR-13 sublayer **cannot override a Block of
//!   the Windows Firewall sublayer or of any other sublayer**. It only
//!   decides between RADAR-13's own filters (a permit with a higher weight
//!   shadows a RADAR-13 block with a lower one). The traffic then still has
//!   to pass every other sublayer.
//! * [`Action::Block`] refuses the traffic whatever a soft permit elsewhere
//!   says.
//!
//! So this crate can only add restrictions. It cannot punch a hole in the
//! system firewall, and no caller mistake can make it do so.
//!
//! How far this was checked: a live test adds two scratch sublayers, one
//! above and one below (weights around [`SUBLAYER_WEIGHT`]), and shows that a
//! Block wins over a Permit in both orders, and that inside one sublayer the
//! higher weight wins. It was **not** checked against a real Windows Firewall
//! block rule, because creating one would change system configuration. One
//! case is outside the guarantee in the other direction: a *hard* permit
//! issued by another product in a sublayer of higher weight than ours could,
//! per the same documentation, prevail over a RADAR-13 Block. Not observed,
//! not tested.
//!
//! The RADAR-13 sublayers ask for weights [`SUBLAYER_WEIGHT`] (`0x9113`, Dev),
//! [`SUBLAYER_WEIGHT_INSTALLED`] (`0x9110`) and [`SUBLAYER_WEIGHT_LAB`]
//! (`0x9120`), above the Windows Firewall sublayer (weight 2 on the measured
//! build). That does not change the outcome, only the bookkeeping: when both
//! would block, the net event names the RADAR-13 filter.
//!
//! # The deny / retry algorithm
//!
//! The engine cannot hold a connection attempt and wait for a human: an ALE
//! filter answers at once. "Ask the user" is therefore built from a refusal
//! followed by a retry.
//!
//! 1. **Prepare.** [`Engine::open`] (or [`Engine::open_dynamic`]), then
//!    [`Engine::ensure_provider_and_sublayer`], then
//!    [`NetEventSubscription::subscribe_queue`] (subscribe first, so that no
//!    refusal goes unreported).
//! 2. **Restrict in advance.** For each program that must ask first, resolve
//!    its path with [`AppId::from_file`] and, in one [`Transaction`], add a
//!    [`Action::Block`] filter at [`Layer::ConnectV4`] *and*
//!    [`Layer::ConnectV6`] (plus the two receive/accept layers if inbound
//!    connections are to be refused as well). Keep the returned
//!    [`FilterId`]s. Commit.
//! 3. **The attempt fails.** From the moment `commit` returns, a new
//!    connection attempt of that image is refused during authorisation. A TCP
//!    `connect` returns `WSAEACCES` (10013) immediately and nothing reaches
//!    the peer. Measured: a connect started less than 20 microseconds after
//!    the commit returned was already refused; a refusal took about a
//!    millisecond or less (one probe took 15 ms).
//! 4. **The report arrives.** Up to about one second later the subscriber
//!    receives a [`NetDrop`] naming the image path, protocol, addresses,
//!    ports and [`NetDrop::filter_id`]. Measured: 0.08 s to 1.02 s after the
//!    engine's time stamp, because the engine hands events over in batches.
//!    A drop is "ours" when the filter id is one of the ids kept in step 2;
//!    drops of other products are delivered too and must be ignored for this
//!    purpose.
//! 5. **Decide.** The caller shows the attempt to the user. This crate has no
//!    user interface and keeps no decision.
//! 6. **Allow.** In one transaction, [`Transaction::remove_filter`] for the
//!    program's block filters (both address families) and commit. Measured:
//!    a connect started immediately after that commit returned succeeded
//!    (completed about 0.3 ms after the commit). **Deny** needs no action:
//!    the filters stay.
//! 7. **Retry.** The original attempt is gone; the program got an error.
//!    Whether the user's "allow" helps depends on the program trying again
//!    (or on the user repeating the action).
//!
//! Steps 2 and 6 are what [`Engine::set_blocked`] does for a whole list at
//! once: the service passes the targets (application and scope) that must be
//! blocked *now*, and the call adds and removes exactly the RADAR-13 filters
//! that differ (all four layers per target, one transaction).
//! [`Engine::set_blocked_apps`] is the same for machine-wide targets only. A
//! drop is "ours" when [`BlockSet::app_of_filter`] knows its filter id. The
//! service can use either the block set or the individual calls of this
//! list on one session, not both: the block set removes every RADAR-13
//! filter it did not plan.
//!
//! # Object sets and the installed service
//!
//! Which set to open, and what the service does with it at each point of its
//! life (the keys, the lifetimes and their limits are in the [`mode`] module):
//!
//! 1. **Developer console** (`run --dev`): [`Engine::open`]`(`[`WfpMode::Dev`]`)`.
//!    Unchanged behaviour: fail-open, nothing left behind, a second Dev
//!    session is refused ([`WfpError::OwnedByAnotherSession`]).
//! 2. **Installed service, start:** [`Engine::open`]`(`[`WfpMode::Installed`]`)`,
//!    then [`Engine::set_blocked`] with the policy's current list. The
//!    objects already in the store (left by the previous run, kept in force
//!    while the service was down) are adopted, not recreated; the call adds
//!    and deletes only the difference, in one transaction. Its
//!    [`BlockChange::drift`] compares the store with the requested list; a
//!    non-empty [`Drift`] (filters deleted or added by someone else while the
//!    service was down, or a policy that changed meanwhile) deserves a
//!    journal entry. Every later call compares the store with the previous
//!    commit of this session.
//! 3. **Installed service, stop or crash:** nothing to do. The restrictions
//!    stay in force (fail-closed) until the service runs again. A temporary
//!    restriction that expires meanwhile stays in force too (see the [`mode`]
//!    module).
//! 4. **Uninstall, or `ctl wfp purge`:** stop the service, then
//!    [`purge()`]`(`[`WfpMode::Installed`]`)`. It deletes every filter, the
//!    sublayer and the provider of the set and says what it did
//!    ([`Purged`]); calling it again is harmless.
//! 5. **Laboratory:** [`WfpMode::Lab`] for experiments only, on RADAR-13's
//!    own test executables; every run ends with
//!    [`purge()`]`(`[`WfpMode::Lab`]`)` and a count from a fresh session
//!    ([`Engine::objects_of`]).
//!
//! Drops of any set's filters are RADAR-13's ([`FilterFacts::is_own`],
//! [`DropOrigin::Own`]), whichever session added them.
//!
//! # Source health
//!
//! The service reports the state of the `wfp` source with a code from
//! `r13_model::reason`. Every error of this crate maps to one through
//! [`WfpError::reason`]:
//!
//! * `wfp.access_denied`: the token may not do this (not elevated);
//! * `wfp.engine_unavailable`: no engine session could be opened, or the
//!   engine went away ([`WfpError::EngineUnavailable`]);
//! * `wfp.net_events_disabled`: the engine does not collect net events, so
//!   refusals happen unreported. Ask with [`Engine::net_events_collected`]
//!   (or [`Engine::check_net_events`], which returns the error form) at start
//!   and whenever health is reported; subscribing also fails with it;
//! * `wfp.owned_by_another_session`: another RADAR-13 process holds the
//!   provider, the sublayer and the filters of the Dev set (persistent sets
//!   belong to no session and are never reported so);
//! * `wfp.os_error`: anything else.
//!
//! Errors about the request itself (a path, a name, a filter id) are told
//! apart by [`WfpError::is_usage_error`] and are not a health state.
//!
//! # Limits of this algorithm
//!
//! These are properties of the design, not bugs to be fixed quietly.
//!
//! * **The answer comes after the failure.** The program has already seen
//!   the error when the question can be asked: the report reaches the
//!   subscriber up to a second after the refusal. Programs that do not retry
//!   stay broken until the user repeats the action or restarts them.
//! * **Path identity.** An [`AppId`] is the NT device path of an image file,
//!   not its content and not a process (see [`AppId`]). A copy of the program
//!   under another path is not covered; a different file placed at the same
//!   path is. Every process started from the path is covered alike, or,
//!   for a user-scoped filter, every such process of that user.
//! * **A user scope is an access check.** A user-scoped filter matches the
//!   processes whose token carries the SID: all of that account's
//!   processes in every session, and none of another account, a service
//!   account or `SYSTEM`. A group SID matches every member. Restricted and
//!   AppContainer tokens were not measured and may escape a user-scoped
//!   filter (see the [`user`] module). Measured: a filter scoped to the
//!   running user refused its program, one scoped to another account did
//!   not; a second interactive account was not used.
//! * **Only programs named in advance.** A program without a filter is not
//!   restricted and produces no question. "Ask about every unknown program"
//!   would need a filter without an application condition, which this
//!   version makes impossible on purpose.
//! * **Existing connections are cut, not spared.** A filter change makes the
//!   engine re-authorise flows that already exist, at their next packet.
//!   Measured: after a Block at the connect layers was committed, three
//!   established TCP connections opened by the blocked program (two IPv4, one
//!   IPv6, loopback) were cut at their first packet in either direction: the
//!   data was not delivered and the program's socket failed with
//!   `WSAECONNRESET` (10054). The engine reported each as a classify drop
//!   with [`NetDrop::reauth_reason`] set (value 5), naming the new block
//!   filter. They did not recover when the block was removed. So "block" also
//!   means "disconnect", and "allow" does not reconnect. A connection that
//!   carries no packet is expected to stay open until its next one; that,
//!   and connections over a real network interface, were not measured.
//! * **Accepted connections are held back, not reset.** Measured with a
//!   block at all four layers ([`Engine::set_blocked_apps`]) and a peer under
//!   another image path, IPv4 and IPv6 loopback, one connection each: on a
//!   connection the blocked program had *accepted* earlier, a message from
//!   the peer was still delivered to the blocked program; the program's
//!   reply was not (the peer waited 3 s in vain) although its `send`
//!   reported success. The engine reported one re-authorisation drop at the
//!   receive/accept layer, then one ordinary-looking drop per TCP
//!   retransmission. Nothing was reset: when the block was removed the
//!   withheld reply arrived and the connection carried data in both
//!   directions again. So a block does not stop data from reaching the
//!   program over a connection it already accepted (at least the first
//!   message; no more was tried), and "allow" does resume such a connection.
//! * **A refused inbound attempt is silent for the peer.** Measured: a peer
//!   connecting to a blocked program's listener got no answer and timed out
//!   (3 s in the experiment); nothing reached the listener; the engine
//!   reported one drop per SYN at the receive/accept layer. One attempt is
//!   therefore several reports ([`NetDrop::same_flow`]).
//! * **Other processes acting for the program.** The filter matches the
//!   image that owns the socket. Name resolution is normally performed by the
//!   DNS Client service (`svchost.exe`), so a blocked program can still
//!   cause DNS queries, and the queried name leaves the machine. The same
//!   holds for anything delegated to another image: system services (BITS,
//!   WinHTTP auto-proxy), a browser opened by the program, helper or child
//!   executables with their own path, script hosts. Conversely, a filter on a
//!   host image (`svchost.exe`, `powershell.exe`, a browser) covers
//!   everything that runs inside it. None of this is exercised by the lab
//!   experiment; it follows from how the condition is defined.
//! * **Loopback is filtered too.** Measured: connections to `127.0.0.1` and
//!   `::1` are classified at the ALE connect layers, refused by the block
//!   and reported with [`NetDrop::is_loopback`]. A blocked program therefore
//!   also loses TCP connections to local services (local proxies, debuggers,
//!   development servers).
//! * **IPv6 is a separate layer.** A filter at [`Layer::ConnectV4`] does not
//!   affect IPv6 and the reverse; block both or the program falls back to
//!   the other family. Measured for `127.0.0.1` and `::1`. How IPv4-mapped
//!   addresses on dual-stack sockets are classified was not measured.
//! * **Scope of the layers.** Only the four ALE connect and receive/accept
//!   layers are offered. Listening, binding, and traffic that is not
//!   authorised per application are out of reach. Live measurements used TCP
//!   on loopback in both directions (plus one refused outbound attempt to a
//!   non-loopback address); UDP was not measured, and neither was an inbound
//!   connection arriving over a real network interface.
//! * **Dev fails open, the persistent sets fail closed.** In the Dev set,
//!   if the process holding the [`Engine`] exits, crashes or is killed,
//!   Windows deletes every filter of the set and the previously blocked
//!   programs can connect again. Measured: the filters of a killed owner
//!   process were gone at the first check, under a millisecond after the
//!   kill, and the next connect succeeded. The Installed and Lab sets keep
//!   their filters when the owner process dies. Measured with the Lab set
//!   (`examples/wfp_persistent_lab.rs`): after the owner was killed, a fresh
//!   session found every filter still there, still persistent, and the
//!   blocked program's connect was still refused with `WSAEACCES` until the
//!   set was purged. Not measured: a restart of the Base Filtering Engine or
//!   of Windows (documented to keep persistent objects), and the interval
//!   during boot before the engine has loaded its store (no boot-time
//!   filters are used; see the [`mode`] module).
//! * **Persistent objects can be changed behind the service's back.**
//!   Anyone allowed to write to the engine can delete or add objects under
//!   RADAR-13's keys while no RADAR-13 session looks. The service learns it
//!   only when it reconciles ([`BlockChange::drift`]), and repairs it then.
//! * **One Dev session per machine.** Dynamic objects belong to the session
//!   that created them. Measured: a second session can list them but can
//!   neither add a filter under the first session's provider and sublayer nor
//!   delete its filters ([`WfpError::OwnedByAnotherSession`]). Persistent
//!   objects belong to no session; two processes of one persistent set would
//!   overwrite each other's lists, so only one process (the service) may use
//!   the Installed set.
//! * **No process in the event.** A net event names an image path, never a
//!   PID. With several instances of one image running, the attempt cannot be
//!   pinned on one of them: the observation is still produced, without a
//!   process and with the image path ([`Attribution::Ambiguous`]). With
//!   exactly one known instance the process is named, as a deduction
//!   (`Evidence::Derived`), not as something the engine said.
//! * **"Existing connection" rests on one flag.** `existing_connection` is
//!   the re-authorisation flag of the net event. Measured on one build, for
//!   TCP: every connection that existed carried it in its first drop (5 of
//!   5) and no first drop of a new attempt did (10 of 10). But the
//!   retransmissions on a held-back accepted connection were reported
//!   without it, so its absence proves "new" only for the first event of a
//!   flow; see the [`events`] module for the counts and for what was not
//!   measured.
//! * **Reports can be missing.** Net events exist only while the engine
//!   collects them ([`Engine::net_events_collected`]; the crate does not
//!   switch collection on). The engine may drop events under load without
//!   telling the subscriber. Drops refused by a full [`BoundedQueue`] are
//!   counted and handled as the [`queue`] module's *Lost events* describes. A
//!   report that lacks a field (direction, protocol, an address or a port)
//!   is not lost: it becomes an observation with `None` in exactly that
//!   field. The refusal itself does not depend on the report.
//! * **Privileges.** Adding filters and subscribing require an elevated
//!   administrator ([`WfpError::AccessDenied`] otherwise).
//!
//! # Example
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use r13_wfp::{Action, AppId, Engine, Layer, NetEventSubscription, WfpError};
//!
//! fn main() -> Result<(), WfpError> {
//!     let engine = Engine::open_dynamic()?;
//!     engine.ensure_provider_and_sublayer()?;
//!     let (subscription, drops) = NetEventSubscription::subscribe_queue(&engine, 1024)?;
//!
//!     let app = AppId::from_file(r"C:\Tools\example.exe")?;
//!     let transaction = engine.begin_transaction()?;
//!     let v4 = transaction.add_app_filter(Layer::ConnectV4, &app, Action::Block, 1000, "example.exe: ask first (IPv4)")?;
//!     let v6 = transaction.add_app_filter(Layer::ConnectV6, &app, Action::Block, 1000, "example.exe: ask first (IPv6)")?;
//!     transaction.commit()?;
//!
//!     // example.exe now gets WSAEACCES; the report follows within about a second.
//!     if let Some(drop) = drops.pop_timeout(Duration::from_secs(60)) {
//!         if drop.filter_id == v4 || drop.filter_id == v6 {
//!             // Ask the user. If they allow it:
//!             let transaction = engine.begin_transaction()?;
//!             transaction.remove_filter(v4)?;
//!             transaction.remove_filter(v6)?;
//!             transaction.commit()?;
//!         }
//!     }
//!
//!     subscription.unsubscribe()?;
//!     Ok(())
//!     // Dropping `engine` (a Dev session) removes whatever is left.
//! }
//! ```
//!
//! The installed service, at start and at uninstall (one rule for every
//! user, one for the user who asked without elevation):
//!
//! ```no_run
//! use r13_wfp::{AppId, BlockTarget, Engine, UserSid, WfpError, WfpMode, purge};
//!
//! fn start(everyone: AppId, asked: AppId, client_sid: &str) -> Result<Engine, WfpError> {
//!     let engine = Engine::open(WfpMode::Installed)?;
//!     let policy = [BlockTarget::machine_wide(everyone), BlockTarget::for_user(asked, UserSid::parse(client_sid)?)];
//!     let change = engine.set_blocked(&policy)?;
//!     if let Some(drift) = change.drift.as_ref().filter(|drift| !drift.is_empty()) {
//!         // Journal it: the store differed from the policy before this call.
//!         let _ = (drift.missing_filters, drift.extra_filters);
//!     }
//!     Ok(engine) // Dropping it later keeps the restrictions in force.
//! }
//!
//! fn uninstall() -> Result<(), WfpError> {
//!     let purged = purge(WfpMode::Installed)?;
//!     assert!(purged.nothing_left());
//!     Ok(())
//! }
//! ```

#![warn(missing_docs)]

// The modules are public so that their module-level documentation (the
// precise algorithms) is part of the rendered documentation. Every public
// item is also re-exported from the crate root, which is the intended path.
pub mod appid;
pub mod blockset;
pub mod engine;
pub mod error;
pub mod events;
mod ffi;
pub mod guid;
pub mod inbound;
pub mod layer;
pub mod mode;
pub mod options;
pub mod purge;
pub mod queue;
pub mod user;

pub use appid::{AppId, MAX_APP_ID_BYTES, MAX_PATH_UNITS};
pub use blockset::{
    BLOCK_FILTER_WEIGHT, BlockChange, BlockSet, BlockTarget, BlockTargetName, BlockedApp, Drift, DriftBaseline,
    LayerFilters, MAX_BLOCKED_APPS, ResolvedApp, ResolvedApps, UnresolvedApp, block_filter_name, resolve_apps,
};
pub use engine::{
    Engine, Ensured, FilterId, FilterInfo, MAX_LISTED_FILTERS, MAX_NAME_UNITS, NetEventOptions, OwnObjects,
    SublayerWeights, TXN_WAIT_TIMEOUT_MS, Transaction,
};
pub use error::{NameProblem, PathProblem, SidProblem, WfpError, code_name};
pub use events::{Attribution, NET_EVENT_TYPE_SLOTS, NetDrop, NetDropQueue, NetEventSubscription, SubscriptionStats};
pub use guid::{
    Guid, PROVIDER_KEY, PROVIDER_KEY_INSTALLED, PROVIDER_KEY_LAB, PROVIDER_NAME, PROVIDER_NAME_INSTALLED,
    PROVIDER_NAME_LAB, SUBLAYER_KEY, SUBLAYER_KEY_INSTALLED, SUBLAYER_KEY_LAB, SUBLAYER_NAME, SUBLAYER_NAME_INSTALLED,
    SUBLAYER_NAME_LAB, SUBLAYER_WEIGHT, SUBLAYER_WEIGHT_INSTALLED, SUBLAYER_WEIGHT_LAB,
};
pub use inbound::{
    AddressClass, ClassifierStats, DropClassifier, DropOrigin, FilterFacts, MAX_CACHED_FILTERS,
    WINDOWS_FIREWALL_PROVIDER, classify_origin,
};
pub use layer::{Action, BUILTIN_LAYERS, BuiltinLayer, IpVersion, Layer, builtin_layer};
pub use mode::{WfpMode, lab_path_allowed};
pub use options::{KeywordChange, PORT_SCANNING_DROP_KEYWORD, port_scan_keywords};
pub use purge::{ObjectFate, Purged, purge};
pub use queue::{BoundedQueue, MAX_QUEUE_CAPACITY, QueueStats};
pub use user::{
    MATCH_FILTER_RIGHT, MAX_DESCRIPTOR_BYTES, MAX_SID_BYTES, MAX_SID_TEXT_CHARS, MAX_SUB_AUTHORITIES, UserSid,
    user_descriptor, user_of_descriptor,
};
