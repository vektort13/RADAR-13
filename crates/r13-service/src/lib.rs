//! The RADAR-13 service: what it does with what the sensors report and what
//! the user interface asks.
//!
//! This documentation is the specification of the service's [`core`]: a
//! deterministic, single-threaded state machine. The core calls no Windows
//! API, starts no thread, reads no clock and draws no randomness of its own.
//! The [`runtime`] (the developer console process and the installed service
//! under the service control manager; its documentation lists how they
//! differ and what was not tested) runs the sensors, the pipe and
//! the filtering platform, turns what happens into [`core::Input`]s, calls
//! [`core::Core::handle`] with the time, and carries out the returned
//! [`core::Effect`]s in order. Persistence goes through
//! [`core::RecordSink`] (append, which seals the record) and
//! [`core::RecordSource`] (older records), randomness through
//! [`core::RandomSource`].
//!
//! # Inputs
//!
//! | input | meaning |
//! |---|---|
//! | `Sensor { source, Subscribed }` | a sensor started; the clipboard normaliser starts a new period; the first self-test of the source is due at once |
//! | `Sensor { Win32kClipboard, ClipboardCall }` | one raw clipboard call; the normaliser folds calls into records |
//! | `Sensor { source, Observation }` | a finished observation (process, keyboard, WTS, filtering-platform drop) |
//! | `Sensor { source, EventsLost { total } }` | the sensor's cumulative loss counter; every report is a loss check (see *Lost events*) |
//! | `Sensor { source, Failed / Stopped { reason } }` | the sensor failed or stopped |
//! | `Sensor { source, NotImplemented }` | the build has no such sensor |
//! | `Sensor { source, SelfTest { test, canaries, report } }` | the canary of a self-test ran, with the process instances it used |
//! | `Sensor { WfpInbound, InboundDrops { drops } }` | a batch of inbound unicast packets that filters other than RADAR-13's own dropped (see *Inbound drops*) |
//! | `Sensor { WfpInbound, NetEventKeywords { keywords } }` | the filtering engine's net-event keywords as read now (at the sensor's start and every 10 s) |
//! | `IdentityResolved { query, resolution }` | the answer to `ResolveIdentity`: identity, session, user, visible window (`Some(true)`, `Some(false)`, `None` = unknown), service, file age |
//! | `Sessions { sessions }` | a complete WTS snapshot |
//! | `Gateways { addresses }` | the default gateways (next hops of the default routes), at start and every 5 minutes: the port-scan allowlist |
//! | `ScanEvents { request }` | `ctl scan-events status/enable/disable` from the control pipe, with the requester's actor (step 1 of 3, see *The one system-wide setting*) |
//! | `SettingRead { request, facts }` | the answer to `ReadSetting` (step 2) |
//! | `SettingApplied { request, facts, plan, applied }` | the answer to `ApplySetting` (step 3) |
//! | `Tick` | one second passed |
//! | `ClientConnected { client, token }` | a pipe client with the facts of its token (session, integrity, elevation, AppContainer), read by the runtime from the pipe |
//! | `ClientMessage { client, body }` | one frame body |
//! | `ClientBacklog { client, frames, bytes }` | the runtime's outbound queue towards a client |
//! | `ClientGone { client }` | the connection closed |
//! | `Shutdown { reason }` | stop; `reason` is a [`core::StopReason`] and its code (`service.stop_requested`, `service.stop_console`, `service.stop_scm`, `service.stop_system_shutdown`, `service.stop_fatal`) is journaled in `ServiceStop` |
//!
//! A network drop by one of RADAR-13's own filters arrives as an
//! observation of source `Wfp` with `NetworkAttempt { process: None, image:
//! Some(path) }`: the platform names the program file only. The core names
//! the process as step 4 of the life of an observation says. Drops by other
//! filters never become `NetworkAttempt`s (see *Inbound drops*).
//!
//! # Effects
//!
//! | effect | the runtime must |
//! |---|---|
//! | `Send { client, message }` | encode the message as one frame and queue it for the client |
//! | `Disconnect { client, reason }` | close the connection; nothing more is sent to it |
//! | `ResolveIdentity { query }` | resolve the process or image (path, hash, signature, session, window) and answer with `IdentityResolved` |
//! | `SetNetworkBlocked { targets }` | make the set of network blocks exactly `targets`: each a program path, for every user or for one account (its SID) |
//! | `RunSelfTest { source, test }` | run the harmless canary for the source and answer with `SelfTest` |
//! | `PersistPolicy { snapshot, journaled }` | replace the stored policy snapshot atomically; confirm journal durability if the snapshot write fails |
//! | `ReadSetting { request }` | read the net-event keywords and the saved original value; answer with `SettingRead` before any other input |
//! | `ApplySetting { request, facts, plan }` | carry out the plan's steps in order (save the original once, set or clear bit `0x20` only, delete the saved file), stopping at the first failure; answer with `SettingApplied` before any other input |
//! | `ReplyControl { control, reply }` | send the answer to the waiting control connection |
//! | `Stop` | end the service |
//!
//! # The life of one observation
//!
//! 1. **Health.** The sensor's health monitor notes the event; transitions
//!    and closed gaps are journaled as `SourceStateChanged` and
//!    `CoverageGap` (system records) and feed the coverage log.
//! 2. **Process table.** `ProcessStarted`, `ProcessSeen` and
//!    `ProcessExited` update the bounded process table (live instances,
//!    recently exited ones; a reused process id is told apart by the
//!    creation time; a weak key, creation time 0, never enters it).
//! 3. **Self-test recognition.** An observation whose subject is a canary
//!    (a process the service created, or one the runtime named in a
//!    `SelfTest` report) confirms the self-test and is never journaled as a
//!    user event; the self-test result is journaled as `SelfTest`.
//! 4. **Attribution.** A weak key is replaced by the one instance that had
//!    that id when the act happened, if the table knows exactly one: at the
//!    time of a hook; for a key-state polling report, which arrives at the
//!    next key event, over the time since the previous key event (at most
//!    120 s), so a poller that already exited is still found and a PID that
//!    changed hands in between is no answer. Such an attribution may lead to
//!    a prompt only while the process sensor proves it (working, nothing lost
//!    since it reported the instance); otherwise the record says
//!    `not_asked: prompt.attribution_inexact` (see *Prompts*).
//!    A network drop (`process: None`) gets the process when exactly one
//!    instance of its image (compared lower-cased) existed at the drop's
//!    time. When the table knows none, the drop **waits** in the pending
//!    queue up to the identity deadline (2 s, `IDENTITY_WAIT_MS`; at most
//!    `MAX_AWAITING_PROCESS` = 256 such drops, the oldest is released when
//!    full): every `ProcessStarted` or `ProcessSeen` of that image settles
//!    the drops that now have an instance, and at the deadline it is looked
//!    up once more. Exactly one exact instance attributes it (and its
//!    identity is then awaited until the same deadline); none or several
//!    leave it with `process: None`, journaled with the image's identity.
//!    Two or more instances never make a drop wait. A weak key is never
//!    guessed.
//! 5. **Flood limit.** Each subject has a budget (64 observations, 2 per
//!    second); observations over it are dropped and reported later as one
//!    `CoverageGap` with the number dropped.
//! 6. **Identity.** A known identity is used at once. Otherwise the core
//!    emits `ResolveIdentity` and holds the observation for up to 2 s
//!    (`IDENTITY_WAIT_MS`) in a bounded queue; other observations go on. On
//!    the answer, or when the time is up, the observation is journaled with
//!    the resolved identity, or with a path-only identity (signature
//!    unknown), or with none. A weak key is strengthened by the answer only
//!    when the instance found was created before the act (before the
//!    interval of a key-state polling report).
//!
//!    A repeated hook of a type that cannot see keystrokes is counted into
//!    the group of its first call instead of being journaled; the group is
//!    journaled as one summary record when it closes ([`core`]'s `hooks`
//!    module).
//! 7. **Policy.** The verdict is evaluated with the enforcement the
//!    capability table states right now.
//! 8. **Dossier and risk.** The application dossier takes the observation;
//!    the risk summary is computed from the identity, the process context
//!    and the dossier's history. While the journal is failing the dossier is
//!    left alone and the risk is scored without history (see *Only stored
//!    records change memory* in [`core`]'s `observe` module).
//! 9. **Session.** The record's `session` is set: the session of a process
//!    record, of the exact subject otherwise (resolution, process table,
//!    session directory), `None` for system records and for observations
//!    without an exact subject.
//! 10. **Journal.** The record is appended; then the activity index, the
//!     ring of recent records and the session directory take it in. If the
//!     append fails, none of them changes and the dossier is rebuilt from the
//!     journal; the journal source turns `unavailable` with the store's
//!     reason code.
//! 11. **Push.** `Event` goes to every greeted client that may see the
//!     record (see *Visibility*).
//! 12. **Grouping.** For a stored observation that warrants a question (see
//!     *Prompts*), the incident grouper decides whether it opens a new
//!     prompt or joins an existing incident.
//! 13. **Prompt.** The prompt book issues the prompt, with the choices it
//!     withholds; it is pushed to the clients that may see the record and
//!     may decide.
//!
//! # Prompts: only what the build can do
//!
//! * **After** (the action already happened): clipboard reads and keyboard
//!   capability use of a resolved program with no rule, in `ask` and
//!   `strict` mode. Offers: allow this action until reboot, allow it always,
//!   and *restrict this program's network* only while network restriction
//!   works. Nothing offered claims to undo what happened.
//! * **Suspicion**: the same, for an observation scored `suspicious`; the
//!   prompt carries the risk summary with its reasons and alternative
//!   explanations.
//! * **Before**: a connection the filtering platform blocked for a
//!   restricted program. Offers: keep the block, allow for 10 minutes, allow
//!   until reboot, allow always. Unanswered, the block stays. Nothing is
//!   withheld from a Before prompt.
//! * **Withheld choices** (`Prompt.withheld`): an After or Suspicion prompt
//!   about a program whose network is not restricted yet lists *restrict
//!   this program's network* (`net` / `deny`) as withheld when the network
//!   restriction cannot be carried out now. The reason is the filtering
//!   platform's own reason code when that source is the cause (it does not
//!   deliver: e.g. `not_subscribed` under `--no-wfp`,
//!   `wfp.engine_unavailable`), and `offer.not_enforceable` when the
//!   enforcement is too weak for another reason.
//! * Permanent trust for a program in a user-writable location is refused
//!   by the policy in strict mode; the answer carries `PolicyRefused` and the
//!   prompt stays open, so the user sees why and may choose again. A
//!   weakening answer from a non-elevated client in strict mode gets
//!   `ElevationRequired` the same way.
//! * **Whose processes an answer reaches.** The rule a non-elevated client
//!   creates is of the user scope: it applies to the processes of that
//!   client's account only, and its network restriction is a filter for that
//!   account alone. An elevated administrator's rule is of the machine scope
//!   and applies to every user. Each client is sent a prompt with the scope
//!   its own answer would have (`Prompt.scope`), and `DecisionResult.scope`
//!   says the scope of the rule created (or revoked). A non-elevated client
//!   gets `ElevationRequired` (the prompt stays open) for a prompt about a
//!   process of another account, and for a rule that a machine rule in force
//!   would always overrule.
//! * No prompt about an act that uses no capability: a hook of a type that
//!   cannot see keystrokes (the `WH_CALLWNDPROC` of a user-interface
//!   automation client, for example) and a raw-input registration that does
//!   not deliver keyboard input (a mouse, a gamepad, a removal). They are
//!   journaled with risk level `info`.
//! * **Not asked**: a prompt the rules above would issue is withheld, and the
//!   record's verdict names the reason in `not_asked`: `prompt.own_component`
//!   (the program is RADAR-13's own service or window host, matched by the
//!   exact image path in the running service's directory, never by name),
//!   `prompt.own_data` (a clipboard read of data the reader itself owns),
//!   `prompt.attribution_inexact` (step 4).
//! * No `ProtectionProblem` prompt is issued: a failing sensor has nothing
//!   to decide. Heartbeat, `SourceStateChanged` and coverage report it.
//! * No prompt about inbound traffic: a `PortScan` or `InboundSummary` is
//!   about a remote address, not a program of this computer, and Windows
//!   already dropped the packets. A `lan` scan (risk `suspicious`) is pushed
//!   as an `Event` to every client; showing it as a notification is the
//!   user interface's part.
//!
//! A decision is validated by the prompt book (nonce, record, subject,
//! offer, expiry, policy version) with authorization and the store's dry run
//! as its last gate, so a refused decision does not use up the nonce. Then:
//! rule added, change journaled, policy persisted, block list recomputed,
//! `DecisionResult`, `PromptClosed { answered }` to the other clients that
//! were shown the prompt. Details: [`core`]'s `decide` module.
//!
//! # Visibility
//!
//! A record's scope is decided from the record alone (since model v3), so a
//! replay of the journal gives every record the scope it had live: process
//! records belong to the session stored with them, `SessionChanged` to its
//! session; health, coverage and self-test records, `PortScan` and
//! `InboundSummary`, policy changes, `SystemSettingChanged`, service start
//! and stop and checkpoints are system records; any other observation
//! belongs to the session stored in its `session` field, and is
//! *restricted* when that field is `None`.
//!
//! * A client sees the records of its own session and system records.
//! * A client with an elevated token sees everything, restricted records
//!   included.
//! * A client in an AppContainer or below medium integrity may only say
//!   `Hello` and ask `GetStatus`; it receives heartbeats and nothing else.
//!
//! The same rule decides who receives a pushed `Event` or `Prompt`, which
//! records `GetEvents` returns, whose activity counts and applications
//! `GetActivity` and `GetApps` return (the session's own; everything for an
//! elevated client), and which prompts a client may answer. Rules are listed
//! to every client that may send commands, each with its scope; a rule of
//! the user scope applies only to its creator's account, and only that
//! account and elevated clients see it (in `Rules`, and its `RuleAdded`
//! record in `Events` and pushed `Event`s): its subject is a path that may
//! name the account's profile. A revoked or expired rule's record names its
//! id only. A SID is sent only to its own account: elsewhere an `Actor`
//! carries `another_user`. A `NetBlockChanged` record belongs to the session
//! stored with it.
//!
//! # The capability table
//!
//! Every heartbeat states, per capability, what the product can do right
//! now and through which sources:
//!
//! | capability | enforcement |
//! |---|---|
//! | `clip.read`, `clip.write` | `restrict_after` while the clipboard sensor and the filtering platform deliver; `warn` while only the sensor does; `none` otherwise |
//! | `kbd.hook`, `kbd.poll`, `kbd.raw` | the same with the keyboard sensor |
//! | `net` | `prevent_before` while the filtering platform delivers; `none` otherwise |
//! | `remote` | `observe` while WTS delivers; `none` otherwise |
//! | `screen`, `cam`, `mic`, `autorun` | `none` |
//!
//! "Delivers" means the source is `working` or `partial`. `restrict_after`
//! for the clipboard and keyboard means: after the fact, the program's
//! network can be restricted; the read itself cannot be stopped. **`net` is
//! `prevent_before` only for restricted programs**: the filtering platform
//! blocks connections of programs on the block list before they are made;
//! connections of every other program are neither blocked nor reported.
//!
//! # Heartbeat
//!
//! Every tick every greeted client gets a heartbeat; `Welcome` and `Status`
//! carry one too. `generation` is a random value in `1..=2^53-1` drawn at
//! start; `beat` grows by one for every heartbeat built, so it is strictly
//! increasing on every connection. It also carries the journal head, the
//! policy version and mode, the health of every source and the capability
//! table.
//!
//! # Requests
//!
//! `Hello` (protocol check, challenge echoed in `Welcome`, then a `Prompt`
//! for every open prompt the client may see), `GetStatus` (challenge echoed
//! in `Status`; `digest_pending`: the incidents of the last 24 hours the
//! client may see that went to the digest instead of a pop-up and were not
//! shown since; `counters`: what the service did not record, attribute, ask
//! or track since it started), `GetEvents` (newest first, `before_seq`,
//! filter, at most `MAX_EVENTS_PER_REPLY` records and one frame; served from
//! the ring of recent records and then from the journal), `GetActivity`
//! (minute buckets with the coverage spans of the range: time a source did
//! not observe is shown as such; refused with `InvalidRequest` unless the
//! bucket is whole minutes, `from` is on a minute, `to > from` and at most
//! `MAX_ACTIVITY_BUCKETS` buckets are needed; a range starting before the
//! retained history is clipped; `journal_start`, the first record the
//! journal holds, and `downtime`, each time the service did not run within
//! the range, with whether it began with a clean stop and why),
//! `GetApps` (with `total`, the number of applications known for the
//! viewer), `GetRules` (paged: ids above `after`, at most `min(limit,
//! MAX_RULES_PER_REPLY)` and one frame, `more`; `limit` 0 is
//! `InvalidRequest`), `GetSessions` (`more` when the frame budget cut the
//! list), `Decide`, `RevokeRule` (the reply names the revoked rule and its
//! scope; without elevation only the client's own account's rules of the
//! user scope can be removed). Every refusal carries its `IpcErrorCode`; the
//! order of checks is in [`core`]'s `requests` module.
//! Each client has a rate limit (64 messages, 16 per second); a client whose
//! outbound queue passes 1 024 frames or 16 MiB is disconnected, so a slow
//! client never stalls the core.
//!
//! # Inbound drops (since model v4)
//!
//! The filtering-platform sensor classifies every dropped packet by the
//! filter that dropped it. RADAR-13's own filters: `NetworkAttempt` of
//! source `wfp`. Other filters (Windows Firewall rules, the built-in
//! port-scanning prevention filter): inbound unicast packets from a
//! non-loopback remote go in batches to source `wfp_inbound`; outbound and
//! non-unicast ones are only counted by the runtime. In the core
//! ([`core`]'s `inbound` module):
//!
//! 1. every drop is counted in the summary of its wall-clock minute, one
//!    `InboundSummary` system record per minute with a drop, written 5 s
//!    after the minute ends (at most 3 minutes open; all open minutes at
//!    shutdown). A drop of a minute that already has its record (the last
//!    1 440 summarised, also those of the previous run) is late and counted
//!    in none. A drop is never journaled on its own;
//! 2. drops with protocol and local port feed the port-scan detector
//!    (`r13_analytics::scan`), except reply-shaped ones (since model v4b:
//!    TCP or UDP from remote port 1 to 1023, 3478, 5349 or 19302 to a local
//!    port from 49152 to 65535, the shape of a late reply to this computer's
//!    own traffic), which are only counted in the minute's
//!    `reply_shaped_drops`. The price: a scanner sending from such a source
//!    port to ports 49152 to 65535 only is not reported; probes of lower
//!    ports are, whatever the source port. An alert becomes a `PortScan` system record:
//!    scope `lan` at most 120 in any hour (risk `suspicious`), scope
//!    `internet` at most 60 in any hour (risk `info`); suppressed ones are
//!    counted in the minute's `suppressed_alerts`. An alert whose record
//!    the journal refused is withdrawn, so the next refused port raises it
//!    again;
//! 3. the default gateways are on the detector's allowlist (at most 256);
//! 4. `wfp_inbound` is `working` while the subscription is live and bit
//!    `0x20` of the net-event keywords is set, `partial` with
//!    `wfp.scan_events_off` while it is clear (firewall-rule drops still
//!    arrive; the drops of the port-scanning prevention filter do not), and
//!    `unavailable` with the reason of the `wfp` source when the
//!    subscription is down.
//!
//! # The one system-wide setting (since model v4)
//!
//! Bit `0x20` of the engine's net-event keywords is changed only on an
//! explicit `ctl scan-events enable|disable` of a client the control pipe
//! admits (developer console: the elevated user who runs it; installed
//! service: any elevated administrator), in three steps (`ScanEvents`, `ReadSetting` /
//! `SettingRead`, `ApplySetting` / `SettingApplied`, then `ReplyControl`).
//! The core plans and journals; the runtime reads and writes the engine and
//! `system-settings.json` (read and written without following links).
//! `enable` saves the original keywords once (never overwritten) before it
//! sets the bit; `disable` clears the bit only when a saved original exists
//! (one without the bit) **and** the journal or this run shows that
//! RADAR-13 set the bit standing now (otherwise `no_saved_original` or
//! `not_set_by_radar13`). Every change that was read back is journaled as
//! `SystemSettingChanged` with the requester's actor; a write the engine
//! accepted but nobody could read back (`read_back_failed`) is journaled
//! when a later read finds the value written. The decision table is in
//! [`core`]'s `settings` module.
//!
//! # Lost events (since model v3)
//!
//! Every `EventsLost { total }` is a loss check of the source's health
//! monitor (the runtime sends one every 500 ms per sensor). When the total
//! grew by N since the previous check:
//!
//! 1. the source is `partial` with reason `etw.events_lost` (ETW sensors) or
//!    `events_lost` (the others) for the freshness window;
//! 2. a `CoverageGap { source, from, to, lost_events: Some(N), reason }` is
//!    journaled, from the previous loss check (or the last delivered event,
//!    or the subscription) to the moment the loss was detected;
//! 3. the coverage log shows that interval as `partial`, not `unavailable`:
//!    events were delivered, some were lost.
//!
//! Observations the flood limit drops are reported the same way, as a
//! `CoverageGap` with `events_lost` and the number dropped.
//!
//! # Housekeeping and start
//!
//! The tick ages source health, releases clipboard records, journals
//! observations whose identity did not arrive, reports dropped
//! observations, schedules self-tests (the first right after subscription,
//! then every 60 s; a test counts as delivered within 6 s, which covers the
//! 1–2 s ETW delay), expires rules (`RuleExpired`), closes expired prompts,
//! writes a checkpoint every 15 minutes, summarises the minutes of inbound
//! drops that are over, and sends heartbeats. At start the
//! dossiers, scopes, ring and activity counts are rebuilt from the journal,
//! the policy snapshot is restored and rolled forward with newer journaled
//! changes, `ServiceStart` is journaled (with the gap since the last record
//! when the previous run did not end with `ServiceStop`), and the time before
//! the start is reported as `unavailable` in coverage. At shutdown
//! `ServiceStop` is journaled with the stop reason, after the summaries of
//! the open groups of repeated hooks. A WTS snapshot journals a
//! `SessionChanged` for each new session (in the first snapshot of a run
//! flagged `seen_at_start`: it already existed, it is not a new logon) and
//! for each session whose state, protocol, client address, user or client
//! name changed (a changed user or client name is a flag; names are never
//! journaled); one that no longer lists a session of the previous one
//! journals `SessionChanged` with state `ended` for it, evidence `derived`.
//!
//! # Limits
//!
//! * **A program of the same user can use the pipe.** Any client the pipe
//!   admits at medium integrity can read its session's events and answer
//!   prompts; it can click the real UI too. The nonce stops replayed and
//!   altered answers, not a program that answers for the user. Only strict
//!   mode puts weakening decisions behind an elevated client. Tightening
//!   (adding a restriction, revoking the account's own allow) is open to
//!   every such client, for its own account: a rule a client creates
//!   without elevation applies only to processes of its account, and a
//!   network restriction of that kind blocks only that account's processes
//!   (`r13_policy::store`, *Scopes*; `r13_policy::authz`).
//! * **Fail-open when the service stops.** The block list lives in a dynamic
//!   filtering-platform session: when the service stops or crashes, every
//!   restriction disappears and programs connect freely; nothing is
//!   observed until it runs again. The journal shows the gap.
//! * **Not observed:** screen capture, camera, microphone and autorun have
//!   no sensor in this build (`none`). Network connections of programs that
//!   are not restricted are not observed. Clipboard content, keystrokes, key
//!   state, screen pixels and audio are never read, logged or stored.
//! * **Identity is best effort.** A program that exits before the runtime
//!   resolves it is journaled with a path-only identity (signature unknown)
//!   or without one; a path-only identity of a network drop carries the
//!   platform's NT device path, whose key differs from the resolved Win32
//!   path; no prompt is issued for such a record.
//! * **A failed journal append** loses that record (counted, the journal
//!   source turns `unavailable` with the store's reason). Memory follows the
//!   journal: the dossier is rebuilt from the stored records; while the
//!   journal keeps failing, risk is scored without the dossier's history.
//!   If the journal can be neither written nor read, the rebuild fails and
//!   the dossier keeps the lost observation. A policy change is in force
//!   even when its record could not be stored (the snapshot persists it).
//!   A `PortScan` whose record was refused is withdrawn from the detector
//!   and its rate-cap token returned, so the scan is reported once the
//!   journal works again (if it goes on).
//! * **A network drop of a program that exits at once** may be journaled
//!   with `process: None` and no session (restricted): its process must be
//!   reported by the process sensor within 2 s of the drop (the platform
//!   itself delays drops by about a second), and a program with two or more
//!   instances is never attributed.
//! * **Rules are listed to everyone.** Every client that may send commands
//!   can read every rule; the SID of the user who created it only when it is
//!   the client's own account (otherwise `another_user`, since model v5; the
//!   same for the actor of the policy records in `GetEvents` and `Event`).
//!   Session and elevation of the creator stay visible.
//! * **Ended sessions** are inferred from two consecutive WTS snapshots
//!   (every 2 s, on change): a session that logs off and a new one that gets
//!   the same id within one interval is seen as one changed session (with
//!   `user_changed` when the user differs). "Seen at start" means "in the
//!   first non-empty snapshot of the run": a snapshot with no session at all
//!   (WTS always lists session 0) would make the next one look like a start.
//! * **Keyboard attribution by process id** (hooks; key-state polling on
//!   builds that report no creation time) is as good as the process
//!   sensor's picture: a poller started after the previous key event is not
//!   attributed (an instance before it may have had the id), and the
//!   sensor's events arrive 1–2 s late, so an id that changed hands in the
//!   last moments before the event is attributed to the instance that had it
//!   before.
//! * **Repeated hooks** that cannot see keystrokes are counted in memory: a
//!   service that ends without its shutdown loses the counts of the groups
//!   still open (their first calls are journaled).
//! * **Inbound traffic is seen only when Windows drops it.** Accepted
//!   connections are never reported; without bit `0x20` the drops of the
//!   port-scanning prevention filter are not reported either (`partial`).
//!   A scan by the default gateway's address is hidden by the allowlist.
//!   Internet scans beyond 60 an hour and local-network scans beyond 120 an
//!   hour are counted, not journaled. RADAR-13 blocks no remote address.

pub mod core;
pub mod runtime;
