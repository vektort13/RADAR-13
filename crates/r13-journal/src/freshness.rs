//! Refusing a false "green" on the UI side of the service link.
//!
//! The UI shows what the service last said about itself. Three things must
//! never make it show "everything is fine": a service that fell silent, an
//! old healthy message that somebody replays, and a message that was not
//! produced for this connection. [`FreshnessGuard`] decides, for every
//! `Welcome`, `Status` and `Heartbeat`, whether it may be believed, and tells
//! the UI the state of the link at any moment.
//!
//! The guard is pure: it has no clock and no randomness. The caller passes
//! the local receive time (a **monotonic** millisecond counter) and the
//! challenge it sent.
//!
//! # Rules
//!
//! *Handshake* means a `Welcome` (answer to `Hello`) or a `Status` (answer
//! to `GetStatus`); both echo a one-time challenge chosen by the UI.
//!
//! 1. A handshake is accepted only if the echoed challenge equals the one
//!    the caller sent for that very request. Otherwise the link becomes
//!    [`Untrusted`](LinkState::Untrusted) with
//!    [`UntrustedReason::ChallengeMismatch`]. A handshake nobody asked for
//!    (no expected challenge) is a mismatch.
//! 2. The expected challenge itself must be usable: not empty, at most
//!    [`MAX_CHALLENGE_BYTES`] long ([`UntrustedReason::ChallengeUnusable`]),
//!    and different from the last challenge the guard accepted
//!    ([`UntrustedReason::ChallengeReused`]) — a constant challenge would
//!    make rule 1 worthless.
//! 3. The numbers of the embedded heartbeat must be the documented ones
//!    (`r13_model::Heartbeat`): `generation` within
//!    `1..=`[`MAX_SAFE_JSON_INT`] (else
//!    [`UntrustedReason::UnverifiedGeneration`]: 0 is never a generation, and
//!    above 2^53-1 a JavaScript reader could not tell two generations apart)
//!    and `beat` within `1..=`[`MAX_SAFE_JSON_INT`] (else
//!    [`UntrustedReason::Replay`]: the counter starts at 1, so 0 is never
//!    newer than anything, and a value above the limit could never be
//!    followed by a newer one).
//! 4. An accepted handshake establishes the service *identity* (`boot`,
//!    `generation`) and the heartbeat counter. If the identity differs from
//!    the previously established one, the handshake is reported as
//!    [`Accepted::ServiceRestarted`] so the UI can show that there was a gap;
//!    the heartbeat counter starts anew.
//! 5. Within the same identity the counter never goes back, and **on one
//!    connection it is strictly increasing across `Welcome`, `Status` and
//!    `Heartbeat`**:
//!    * a handshake on a connection on which a handshake was already
//!      accepted must carry a `beat` **strictly greater** than the last
//!      accepted one, else [`UntrustedReason::Replay`] — the correct
//!      challenge does not excuse an old heartbeat;
//!    * the first handshake on a new connection (after
//!      [`on_connected`](FreshnessGuard::on_connected) or
//!      [`on_disconnected`](FreshnessGuard::on_disconnected)) may carry any
//!      `beat` of the documented range: the rule of the model is per
//!      connection, and the challenge is what proves this message fresh. The
//!      counter becomes the larger of the old and the new `beat`, so
//!      heartbeats recorded on the earlier connection stay replays.
//! 6. A pushed `Heartbeat` is accepted only when the link is trusted, its
//!    `boot` and `generation` are the established ones
//!    (else [`UntrustedReason::UnverifiedGeneration`]: a generation change is
//!    never taken from an unsolicited message) and its `beat` is **strictly
//!    greater** than the last accepted one and at most
//!    [`MAX_SAFE_JSON_INT`] (else [`UntrustedReason::Replay`]: duplicates and
//!    out-of-order beats are replays). Gaps in `beat` are fine. A heartbeat
//!    before any handshake is [`UntrustedReason::NoHandshake`].
//! 7. `Untrusted` is sticky: no heartbeat can clear it. Only a new accepted
//!    handshake does, or the end of the connection.
//!
//! # Link state
//!
//! [`FreshnessGuard::link_state`] at local time `now`:
//!
//! * [`Disconnected`](LinkState::Disconnected) — no connection (initially,
//!   and after [`on_disconnected`](FreshnessGuard::on_disconnected));
//! * [`Untrusted`](LinkState::Untrusted) — a rule above was violated, or
//!   the caller announced a connection with
//!   [`on_connected`](FreshnessGuard::on_connected) and no handshake has been
//!   accepted on it yet (reason [`UntrustedReason::NoHandshake`]);
//! * [`Stale`](LinkState::Stale) — the newest accepted message is **more
//!   than** `stale_after_ms` old (at exactly `stale_after_ms` the link is
//!   still fresh);
//! * [`Fresh`](LinkState::Fresh) — otherwise.
//!
//! Only `Fresh` may be rendered as live data.
//!
//! # Summary for a JavaScript front-end
//!
//! [`FreshnessGuard::summary`] reduces the link state to a [`LinkSummary`],
//! which serialises as `{"fresh":…,"reason":"…","age_ms":…}`. The `reason`
//! words are the model's [`r13_model::LinkFreshness`] (re-exported here as
//! [`LinkReason`]); the rustdoc of each variant there is the **normative
//! definition** of the word, and this table is how the guard meets it:
//!
//! | Link state | `fresh` | `reason` |
//! |---|---|---|
//! | `Fresh` | `true` | `ok` |
//! | `Stale` | `false` | `stale_heartbeat` |
//! | `Disconnected` | `false` | `disconnected` |
//! | `Untrusted`: `ChallengeMismatch`, `ChallengeUnusable`, `ChallengeReused` | `false` | `challenge_failed` |
//! | `Untrusted`: `UnverifiedGeneration` | `false` | `generation_changed` |
//! | `Untrusted`: `Replay` | `false` | `stale_heartbeat` |
//! | `Untrusted`: `NoHandshake` | `false` | `no_heartbeat` |
//!
//! 1. `fresh` is `true` for `ok` and for nothing else: a front-end may test
//!    either.
//! 2. `age_ms` is the time since the newest message accepted **on the
//!    current connection**, or `null` when there is none (disconnected, or
//!    nothing accepted yet). It is reported for an untrusted link too: it is
//!    then the age of the last data that could be believed. It is capped at
//!    [`MAX_SAFE_JSON_INT`].
//! 3. The summary is coarser than [`LinkState`] on purpose: six words a
//!    front-end can localise. A replayed heartbeat and a silent service both
//!    read `stale_heartbeat` — in both cases what is on screen is old. Use
//!    [`UntrustedReason::code`] where the exact reason matters (diagnostics).
//! 4. Checked against the model's definitions, word by word: `ok` needs a
//!    verified handshake and an age of at most `stale_after_ms` (*Link
//!    state*); `no_heartbeat` is a connection announced with
//!    [`on_connected`](FreshnessGuard::on_connected) and nothing verified on
//!    it, or a pushed heartbeat before any verified handshake (rules 6 and 7);
//!    `stale_heartbeat` is silence for more than `stale_after_ms`, or a
//!    `beat` that is not strictly greater than the last one accepted or lies
//!    outside `1..=2^53-1` (rules 3, 5 and 6). The model's *beat* is strictly
//!    increasing per connection, so the first handshake of a new connection
//!    is judged by its challenge alone. Every later message on the
//!    connection (handshake or pushed heartbeat) the guard holds to a
//!    stricter bar than "the last one accepted on this connection": it must
//!    pass the largest `beat` accepted from the same service instance on any
//!    connection. The two readings differ only when the first handshake of a
//!    new connection carries a smaller `beat` than the instance sent before,
//!    which a service that keeps one counter per instance (as the model
//!    defines *beat*) never does; the guard then refuses the first later
//!    message that does not pass the old value as a replay, and the link
//!    reads `stale_heartbeat` until the next verified handshake (tests
//!    `reconnect_to_the_same_instance_keeps_the_beat_counter` and
//!    `the_strict_rule_is_per_connection`).
//!    `generation_changed` is a pushed heartbeat of another (`boot`,
//!    `generation`) or a handshake generation outside the range (rules 3
//!    and 6); `challenge_failed` is a mismatched,
//!    unrequested, unusable (empty or over [`MAX_CHALLENGE_BYTES`] = 256) or
//!    reused challenge (rules 1 and 2); `disconnected` is no connection. The
//!    sticky words end exactly where the model says: with a verified
//!    handshake or with the connection (rule 7).
//!
//! # What the service must do for the link to stay trusted
//!
//! * Number heartbeats with one counter per generation, starting at 1, and
//!   take a **new, greater number for every heartbeat it sends on a
//!   connection** — the pushed ones and the ones inside a `Welcome` or
//!   `Status` alike. Putting the most recently pushed heartbeat into a
//!   `Status` reply unchanged breaks the rule and is refused as a replay.
//! * Choose `generation` within `1..=2^53-1`.
//! * Push no heartbeat on a connection before its `Welcome`.
//! * Preserve message order on the connection.
//!
//! A service that breaks one of these looks exactly like a replay and is
//! treated as one.
//!
//! # Limits
//!
//! * The guard checks freshness and ordering. It does not authenticate the
//!   service: that is the job of the named-pipe security (who may create the
//!   pipe, who is on the other end), outside this crate.
//! * Challenge quality is the caller's business: the guard only refuses
//!   empty, over-long and immediately repeated challenges. Use a
//!   cryptographically random value per request.
//! * Only the last accepted challenge is remembered, so reuse of an older
//!   one is not noticed.
//! * The content of a heartbeat is not judged: neither its `utc_ms` against
//!   the local clock, nor `journal_seq` moving backwards, nor the reported
//!   source states. An accepted heartbeat is *fresh*, not necessarily *good*.
//! * The receive times must come from a monotonic clock. With a clock that
//!   jumps back, a silent link is reported `Fresh` for longer than
//!   `stale_after_ms`.
//! * Rule 5 is per connection, and the guard learns about connections only
//!   from `on_connected` / `on_disconnected`. A host that reconnects without
//!   telling the guard gets the strict rule across the two connections: a
//!   `Welcome` whose `beat` is not newer is then refused.
//! * Across connections a handshake with an older `beat` is accepted (rule
//!   5); what protects it is the challenge alone.

use std::fmt;

use r13_model::wire::MAX_SAFE_JSON_INT;
use r13_model::{BootId, Heartbeat, ServerMessage, reason};
use serde::{Deserialize, Serialize};

/// Default of [`FreshnessConfig::stale_after_ms`]: five missed heartbeats at
/// the service's 1000 ms heartbeat interval.
pub const DEFAULT_STALE_AFTER_MS: u64 = 5_000;

/// Longest challenge the guard accepts and remembers.
pub const MAX_CHALLENGE_BYTES: usize = 256;

/// Settings of a [`FreshnessGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FreshnessConfig {
    /// The link is stale when no acceptable message arrived for more than
    /// this many milliseconds.
    pub stale_after_ms: u64,
}

impl Default for FreshnessConfig {
    fn default() -> Self {
        Self { stale_after_ms: DEFAULT_STALE_AFTER_MS }
    }
}

/// Why the link cannot be believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UntrustedReason {
    /// A `Welcome`/`Status` echoed a challenge other than the one sent, or
    /// arrived although none was requested.
    ChallengeMismatch,
    /// The challenge the caller says it sent is empty or longer than
    /// [`MAX_CHALLENGE_BYTES`]: it proves nothing.
    ChallengeUnusable,
    /// The caller sent the same challenge as for the last accepted
    /// handshake: the reply could be a recording of that one.
    ChallengeReused,
    /// A heartbeat whose `beat` is not strictly greater than the last
    /// accepted one: a duplicate, an out-of-order or a replayed message.
    /// Also a `beat` outside `1..=2^53-1`, and a `Welcome`/`Status` whose
    /// `beat` is not newer than one already accepted on the same connection.
    Replay,
    /// A heartbeat that names another `generation` or `boot` than the
    /// established one (a service restart is believed only from a
    /// handshake), or a handshake whose `generation` is outside
    /// `1..=2^53-1`.
    UnverifiedGeneration,
    /// No handshake has been accepted on this connection: a heartbeat
    /// arrived before one, or the connection was only just announced with
    /// [`FreshnessGuard::on_connected`].
    NoHandshake,
}

impl UntrustedReason {
    /// Every reason, for tests and tables.
    pub const ALL: [UntrustedReason; 6] = [
        UntrustedReason::ChallengeMismatch,
        UntrustedReason::ChallengeUnusable,
        UntrustedReason::ChallengeReused,
        UntrustedReason::Replay,
        UntrustedReason::UnverifiedGeneration,
        UntrustedReason::NoHandshake,
    ];

    /// Stable machine-readable code from [`r13_model::reason`], e.g.
    /// `link.replay`.
    pub const fn code(&self) -> &'static str {
        match self {
            UntrustedReason::ChallengeMismatch => reason::LINK_CHALLENGE_MISMATCH,
            UntrustedReason::ChallengeUnusable => reason::LINK_CHALLENGE_UNUSABLE,
            UntrustedReason::ChallengeReused => reason::LINK_CHALLENGE_REUSED,
            UntrustedReason::Replay => reason::LINK_REPLAY,
            UntrustedReason::UnverifiedGeneration => reason::LINK_UNVERIFIED_GENERATION,
            UntrustedReason::NoHandshake => reason::LINK_NO_HANDSHAKE,
        }
    }

    /// The word a front-end gets for this reason; see the table in the
    /// [module documentation](self).
    pub const fn link_reason(&self) -> LinkReason {
        match self {
            UntrustedReason::ChallengeMismatch
            | UntrustedReason::ChallengeUnusable
            | UntrustedReason::ChallengeReused => LinkReason::ChallengeFailed,
            UntrustedReason::Replay => LinkReason::StaleHeartbeat,
            UntrustedReason::UnverifiedGeneration => LinkReason::GenerationChanged,
            UntrustedReason::NoHandshake => LinkReason::NoHeartbeat,
        }
    }
}

impl fmt::Display for UntrustedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UntrustedReason::ChallengeMismatch => "the reply does not carry the challenge that was sent",
            UntrustedReason::ChallengeUnusable => "the challenge is empty or too long",
            UntrustedReason::ChallengeReused => "the challenge was already used",
            UntrustedReason::Replay => "the heartbeat is not newer than the last accepted one",
            UntrustedReason::UnverifiedGeneration => {
                "the heartbeat comes from another service generation than the verified one"
            }
            UntrustedReason::NoHandshake => "a heartbeat arrived before any verified handshake",
        })
    }
}

impl std::error::Error for UntrustedReason {}

/// What an accepted message meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Accepted {
    /// The first verified handshake this guard has seen.
    Connected,
    /// A verified handshake with the same service instance as before (a
    /// status refresh, a reconnect, or recovery from `Untrusted`).
    Verified,
    /// A verified handshake with a different service instance: the service
    /// (or the computer) restarted. Between the two instances nothing was
    /// observed; the UI should show that gap.
    ServiceRestarted {
        /// Generation established before.
        previous_generation: u64,
        /// Generation established now.
        generation: u64,
        /// The boot identifier changed as well (the computer restarted).
        boot_changed: bool,
    },
    /// A pushed heartbeat, strictly newer than the last accepted one.
    Heartbeat,
}

/// State of the link as the UI must present it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkState {
    /// No connection to the service.
    Disconnected,
    /// The newest accepted message is recent enough: data may be shown as live.
    Fresh,
    /// Nothing acceptable arrived for more than `stale_after_ms`. Data may
    /// be shown only as old.
    Stale {
        /// Milliseconds since the newest accepted message.
        age_ms: u64,
    },
    /// A message violated the freshness rules, or a connection was
    /// announced and nothing has been verified on it yet. Nothing may be
    /// shown as current until a new handshake is verified.
    Untrusted {
        /// The first violation since the last verified handshake.
        reason: UntrustedReason,
    },
}

/// Why the link is, or is not, fresh — the six words a front-end shows.
///
/// The words are model vocabulary: this is
/// [`r13_model::LinkFreshness`] under its earlier name, kept so that users
/// of this crate keep compiling. The rustdoc of each word there is the
/// normative definition; the table in the [module documentation](self) is
/// how this guard produces them.
pub use r13_model::LinkFreshness as LinkReason;

/// The link state in the form a host hands to a JavaScript front-end:
/// `{"fresh":false,"reason":"stale_heartbeat","age_ms":5001}`.
///
/// Produced by [`FreshnessGuard::summary`]; the mapping is the table in the
/// [module documentation](self). What each `reason` word means is defined
/// by the model, in the rustdoc of [`r13_model::LinkFreshness`]; texts shown
/// to people (dictionaries, page wording, documentation) take it from there.
/// Every number is at most [`MAX_SAFE_JSON_INT`], so JavaScript reads it
/// exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkSummary {
    /// Data may be shown as live. `true` exactly when `reason` is `ok`.
    pub fresh: bool,
    /// Why: one [`r13_model::LinkFreshness`] word, as defined there.
    pub reason: LinkReason,
    /// Milliseconds since the newest message accepted on the current
    /// connection; `None` (JSON `null`) when there is none.
    pub age_ms: Option<u64>,
}

impl LinkSummary {
    /// The summary of `state`, with `age_ms` as given (capped at
    /// [`MAX_SAFE_JSON_INT`]). For [`LinkState::Stale`] the age of the state
    /// itself is used.
    pub const fn of(state: LinkState, age_ms: Option<u64>) -> Self {
        let (reason, age_ms) = match state {
            LinkState::Disconnected => (LinkReason::Disconnected, None),
            LinkState::Fresh => (LinkReason::Ok, age_ms),
            LinkState::Stale { age_ms } => (LinkReason::StaleHeartbeat, Some(age_ms)),
            LinkState::Untrusted { reason } => (reason.link_reason(), age_ms),
        };
        let age_ms = match age_ms {
            Some(age) if age > MAX_SAFE_JSON_INT => Some(MAX_SAFE_JSON_INT),
            other => other,
        };
        Self { fresh: matches!(reason, LinkReason::Ok), reason, age_ms }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    boot: BootId,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Disconnected,
    /// A connection was announced; nothing has been verified on it.
    Awaiting,
    Trusted {
        last_accept_ms: u64,
    },
    Untrusted(UntrustedReason),
}

/// Decides which service messages the UI may believe. See the
/// [module documentation](self) for the rules.
///
/// One guard serves one UI process across reconnects: it remembers the last
/// verified service identity so that a restart is recognised after a
/// reconnect.
#[derive(Clone, Debug)]
pub struct FreshnessGuard {
    config: FreshnessConfig,
    link: Link,
    identity: Option<Identity>,
    /// Last accepted `beat` of `identity`.
    last_beat: u64,
    /// The challenge of the last accepted handshake.
    last_challenge: Option<String>,
    /// A handshake was accepted on the current connection.
    handshake_on_connection: bool,
    /// Local time of the newest message accepted on the current connection.
    /// Unlike `Link::Trusted` it survives the link becoming untrusted.
    last_accept_ms: Option<u64>,
}

impl Default for FreshnessGuard {
    fn default() -> Self {
        Self::new(FreshnessConfig::default())
    }
}

/// Whether `value` is a number the wire format allows for a counter that
/// starts at 1.
const fn in_documented_range(value: u64) -> bool {
    value >= 1 && value <= MAX_SAFE_JSON_INT
}

impl FreshnessGuard {
    /// A guard in the `Disconnected` state.
    pub fn new(config: FreshnessConfig) -> Self {
        Self {
            config,
            link: Link::Disconnected,
            identity: None,
            last_beat: 0,
            last_challenge: None,
            handshake_on_connection: false,
            last_accept_ms: None,
        }
    }

    fn distrust(&mut self, reason: UntrustedReason) -> UntrustedReason {
        // Sticky: the first violation is the one that is kept. Waiting for
        // the first handshake is not a violation and is replaced.
        match self.link {
            Link::Untrusted(first) => first,
            Link::Disconnected | Link::Awaiting | Link::Trusted { .. } => {
                self.link = Link::Untrusted(reason);
                reason
            }
        }
    }

    /// Records the violation of the message being fed and returns it. The
    /// link keeps the first violation; the caller gets this one.
    fn refuse(&mut self, reason: UntrustedReason) -> UntrustedReason {
        self.distrust(reason);
        reason
    }

    /// A new connection to the service was opened. Until a handshake is
    /// accepted on it the link is `Untrusted` with
    /// [`UntrustedReason::NoHandshake`] (summary `no_heartbeat`) instead of
    /// `Disconnected`.
    ///
    /// Calling it is optional but recommended: it is what tells "connected,
    /// waiting for the `Welcome`" from "no connection", and it starts a new
    /// connection for rule 5 of the module documentation. If the previous
    /// connection was not ended with
    /// [`on_disconnected`](Self::on_disconnected), this call ends it.
    pub fn on_connected(&mut self) {
        self.on_disconnected();
        self.link = Link::Awaiting;
    }

    /// Feeds a `Welcome` or `Status`.
    ///
    /// * `expected_challenge` — the challenge the caller sent in the `Hello`
    ///   or `GetStatus` this message answers (match replies to requests by
    ///   their `request` number; a `Welcome` answers the `Hello`).
    /// * `echoed_challenge` — the `challenge` field of the received message.
    /// * `heartbeat` — its `heartbeat` field.
    /// * `now_local_ms` — local receive time on a monotonic clock.
    ///
    /// On success the link is trusted and fresh as of `now_local_ms`, also
    /// when it was `Untrusted` or `Disconnected` before. On failure the link
    /// is (or stays) `Untrusted`, the returned reason is this message's
    /// violation, and nothing of the message is taken over.
    pub fn on_handshake(
        &mut self,
        expected_challenge: &str,
        echoed_challenge: &str,
        heartbeat: &Heartbeat,
        now_local_ms: u64,
    ) -> Result<Accepted, UntrustedReason> {
        if expected_challenge.is_empty() || expected_challenge.len() > MAX_CHALLENGE_BYTES {
            return Err(self.refuse(UntrustedReason::ChallengeUnusable));
        }
        if echoed_challenge != expected_challenge {
            return Err(self.refuse(UntrustedReason::ChallengeMismatch));
        }
        if self.last_challenge.as_deref() == Some(expected_challenge) {
            return Err(self.refuse(UntrustedReason::ChallengeReused));
        }
        if !in_documented_range(heartbeat.generation) {
            return Err(self.refuse(UntrustedReason::UnverifiedGeneration));
        }
        if !in_documented_range(heartbeat.beat) {
            return Err(self.refuse(UntrustedReason::Replay));
        }
        let same_instance = self
            .identity
            .as_ref()
            .is_some_and(|known| known.generation == heartbeat.generation && known.boot == heartbeat.boot);
        if same_instance && self.handshake_on_connection && heartbeat.beat <= self.last_beat {
            // On one connection the counter is strictly increasing across
            // Welcome, Status and Heartbeat.
            return Err(self.refuse(UntrustedReason::Replay));
        }

        let accepted = match &self.identity {
            None => {
                self.last_beat = heartbeat.beat;
                Accepted::Connected
            }
            Some(_) if same_instance => {
                self.last_beat = self.last_beat.max(heartbeat.beat);
                Accepted::Verified
            }
            Some(known) => {
                let restarted = Accepted::ServiceRestarted {
                    previous_generation: known.generation,
                    generation: heartbeat.generation,
                    boot_changed: known.boot != heartbeat.boot,
                };
                self.last_beat = heartbeat.beat;
                restarted
            }
        };
        if !matches!(accepted, Accepted::Verified) {
            self.identity = Some(Identity { boot: heartbeat.boot.clone(), generation: heartbeat.generation });
        }
        self.last_challenge = Some(expected_challenge.to_string());
        self.handshake_on_connection = true;
        self.last_accept_ms = Some(now_local_ms);
        self.link = Link::Trusted { last_accept_ms: now_local_ms };
        Ok(accepted)
    }

    /// Feeds a pushed `Heartbeat` received at `now_local_ms` (monotonic).
    ///
    /// Accepted only on a trusted link, from the established service
    /// instance, with a strictly greater `beat`; then the link is fresh as
    /// of `now_local_ms`. Otherwise the link becomes `Untrusted` — or, if it
    /// already is, stays so and the original reason is returned: a heartbeat
    /// never restores trust.
    pub fn on_heartbeat(&mut self, heartbeat: &Heartbeat, now_local_ms: u64) -> Result<Accepted, UntrustedReason> {
        match self.link {
            Link::Untrusted(reason) => return Err(reason),
            Link::Disconnected | Link::Awaiting => return Err(self.distrust(UntrustedReason::NoHandshake)),
            Link::Trusted { .. } => {}
        }
        let same_instance = self
            .identity
            .as_ref()
            .is_some_and(|known| known.generation == heartbeat.generation && known.boot == heartbeat.boot);
        if !same_instance {
            return Err(self.distrust(UntrustedReason::UnverifiedGeneration));
        }
        if heartbeat.beat <= self.last_beat || heartbeat.beat > MAX_SAFE_JSON_INT {
            return Err(self.distrust(UntrustedReason::Replay));
        }
        self.last_beat = heartbeat.beat;
        self.last_accept_ms = Some(now_local_ms);
        self.link = Link::Trusted { last_accept_ms: now_local_ms };
        Ok(Accepted::Heartbeat)
    }

    /// Feeds any server message. `Welcome` and `Status` go through
    /// [`on_handshake`](Self::on_handshake) with `expected_challenge` (pass
    /// `None` when no request is outstanding: the message is then refused as
    /// a mismatch); `Heartbeat` goes through
    /// [`on_heartbeat`](Self::on_heartbeat). Every other message says
    /// nothing about freshness and yields `None`.
    pub fn observe(
        &mut self,
        expected_challenge: Option<&str>,
        message: &ServerMessage,
        now_local_ms: u64,
    ) -> Option<Result<Accepted, UntrustedReason>> {
        match message {
            ServerMessage::Welcome { challenge, heartbeat, .. }
            | ServerMessage::Status { challenge, heartbeat, .. } => Some(match expected_challenge {
                Some(expected) => self.on_handshake(expected, challenge, heartbeat, now_local_ms),
                None => Err(self.refuse(UntrustedReason::ChallengeMismatch)),
            }),
            ServerMessage::Heartbeat { heartbeat } => Some(self.on_heartbeat(heartbeat, now_local_ms)),
            _ => None,
        }
    }

    /// The connection ended. The link is `Disconnected` (also if it was
    /// `Untrusted`: there is no link left to distrust). The verified service
    /// identity, its heartbeat counter and the last challenge are kept, so
    /// that after a reconnect a restart is recognised and old heartbeats are
    /// still replays. What belonged to the connection is forgotten: the next
    /// handshake is the first of a new connection (rule 5), and
    /// [`LinkSummary::age_ms`] is `None` until it is accepted.
    pub fn on_disconnected(&mut self) {
        self.link = Link::Disconnected;
        self.handshake_on_connection = false;
        self.last_accept_ms = None;
    }

    /// The state of the link at local time `now_local_ms` (same monotonic
    /// clock as the receive times). A `now` earlier than the last accepted
    /// message counts as age 0.
    pub fn link_state(&self, now_local_ms: u64) -> LinkState {
        match self.link {
            Link::Disconnected => LinkState::Disconnected,
            Link::Awaiting => LinkState::Untrusted { reason: UntrustedReason::NoHandshake },
            Link::Untrusted(reason) => LinkState::Untrusted { reason },
            Link::Trusted { last_accept_ms } => {
                let age_ms = now_local_ms.saturating_sub(last_accept_ms);
                if age_ms > self.config.stale_after_ms { LinkState::Stale { age_ms } } else { LinkState::Fresh }
            }
        }
    }

    /// The link state at `now_local_ms` as `{ fresh, reason, age_ms }` for a
    /// JavaScript front-end; see the table in the
    /// [module documentation](self).
    pub fn summary(&self, now_local_ms: u64) -> LinkSummary {
        let age_ms = self.last_accept_ms.map(|accepted| now_local_ms.saturating_sub(accepted));
        LinkSummary::of(self.link_state(now_local_ms), age_ms)
    }

    /// Generation of the last verified service instance, if any. It is
    /// remembered across disconnects.
    pub fn generation(&self) -> Option<u64> {
        self.identity.as_ref().map(|known| known.generation)
    }

    /// The last accepted `beat` of that instance (0 before any).
    pub fn last_beat(&self) -> u64 {
        self.last_beat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::Mode;

    fn heartbeat_of(boot: &str, generation: u64, beat: u64) -> Heartbeat {
        Heartbeat {
            generation,
            beat,
            utc_ms: 1_796_515_200_000 + beat as i64 * 1_000,
            boot: BootId(boot.to_string()),
            journal_seq: beat,
            journal_head: "0".repeat(64),
            policy_version: 1,
            mode: Mode::Ask,
            sources: Vec::new(),
            capabilities: Vec::new(),
            os_security: Default::default(),
        }
    }

    fn hb(generation: u64, beat: u64) -> Heartbeat {
        heartbeat_of("boot-a", generation, beat)
    }

    /// A guard that has completed a handshake with generation 7 at beat 10,
    /// local time 1000.
    fn connected() -> FreshnessGuard {
        let mut guard = FreshnessGuard::default();
        assert_eq!(guard.on_handshake("c-1", "c-1", &hb(7, 10), 1_000), Ok(Accepted::Connected));
        guard
    }

    fn untrusted(reason: UntrustedReason) -> LinkState {
        LinkState::Untrusted { reason }
    }

    #[test]
    fn starts_disconnected_and_a_handshake_makes_it_fresh() {
        let mut guard = FreshnessGuard::new(FreshnessConfig::default());
        assert_eq!(guard.link_state(0), LinkState::Disconnected);
        assert_eq!(guard.generation(), None);
        assert_eq!(guard.last_beat(), 0);
        assert_eq!(FreshnessConfig::default().stale_after_ms, 5_000);

        assert_eq!(guard.on_handshake("c-1", "c-1", &hb(7, 10), 1_000), Ok(Accepted::Connected));
        assert_eq!(guard.link_state(1_000), LinkState::Fresh);
        assert_eq!(guard.generation(), Some(7));
        assert_eq!(guard.last_beat(), 10);
    }

    #[test]
    fn silent_link_goes_stale_exactly_after_the_threshold() {
        let mut guard = connected();
        assert_eq!(guard.link_state(1_000 + 4_999), LinkState::Fresh);
        assert_eq!(guard.link_state(1_000 + 5_000), LinkState::Fresh, "exactly at the threshold is still fresh");
        assert_eq!(guard.link_state(1_000 + 5_001), LinkState::Stale { age_ms: 5_001 });
        assert_eq!(guard.link_state(1_000_000), LinkState::Stale { age_ms: 999_000 });

        // Every accepted heartbeat moves the reference point.
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 3_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.link_state(8_000), LinkState::Fresh);
        assert_eq!(guard.link_state(8_001), LinkState::Stale { age_ms: 5_001 });

        // A stale link becomes fresh again with the next newer heartbeat:
        // staleness is not a violation.
        assert_eq!(guard.on_heartbeat(&hb(7, 12), 60_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.link_state(60_000), LinkState::Fresh);

        // A local clock that reads earlier than the receive time is age 0.
        assert_eq!(guard.link_state(0), LinkState::Fresh);
    }

    #[test]
    fn custom_threshold() {
        let mut guard = FreshnessGuard::new(FreshnessConfig { stale_after_ms: 0 });
        guard.on_handshake("c", "c", &hb(1, 1), 10).unwrap();
        assert_eq!(guard.link_state(10), LinkState::Fresh);
        assert_eq!(guard.link_state(11), LinkState::Stale { age_ms: 1 });
    }

    #[test]
    fn replay_of_an_old_healthy_heartbeat_is_refused_and_sticks() {
        let mut guard = connected();
        let old = hb(7, 11);
        assert_eq!(guard.on_heartbeat(&old, 2_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.on_heartbeat(&hb(7, 12), 3_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.on_heartbeat(&hb(7, 13), 4_000), Ok(Accepted::Heartbeat));

        // The recorded healthy heartbeat is played again.
        assert_eq!(guard.on_heartbeat(&old, 5_000), Err(UntrustedReason::Replay));
        assert_eq!(guard.link_state(5_000), untrusted(UntrustedReason::Replay));
        assert_eq!(guard.last_beat(), 13, "nothing of the refused message is taken over");

        // Sticky: a perfectly good newer heartbeat does not restore trust …
        assert_eq!(guard.on_heartbeat(&hb(7, 14), 6_000), Err(UntrustedReason::Replay));
        assert_eq!(guard.link_state(6_000), untrusted(UntrustedReason::Replay));
        assert_eq!(guard.last_beat(), 13);
        // … and time does not either.
        assert_eq!(guard.link_state(10_000_000), untrusted(UntrustedReason::Replay));

        // Only a verified handshake does.
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 15), 7_000), Ok(Accepted::Verified));
        assert_eq!(guard.link_state(7_000), LinkState::Fresh);
        assert_eq!(guard.on_heartbeat(&hb(7, 16), 8_000), Ok(Accepted::Heartbeat));
    }

    #[test]
    fn out_of_order_and_duplicate_beats_are_replays_but_gaps_are_fine() {
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 2_000), Ok(Accepted::Heartbeat));
        // Beat 12 was missed: fine.
        assert_eq!(guard.on_heartbeat(&hb(7, 13), 3_000), Ok(Accepted::Heartbeat));
        // Beat 12 arriving now is out of order.
        assert_eq!(guard.on_heartbeat(&hb(7, 12), 3_100), Err(UntrustedReason::Replay));

        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 2_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 2_100), Err(UntrustedReason::Replay), "duplicate");

        // The beat of the handshake itself cannot be pushed again either.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 10), 2_000), Err(UntrustedReason::Replay));

        // Beat 0 is never newer than anything.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 0), 2_000), Err(UntrustedReason::Replay));
    }

    #[test]
    fn challenge_mismatch_is_untrusted_even_on_a_healthy_link() {
        let mut guard = connected();
        assert_eq!(guard.on_handshake("c-2", "c-1", &hb(7, 11), 2_000), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.link_state(2_000), untrusted(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.last_beat(), 10);
        // Heartbeats cannot repair it.
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 2_500), Err(UntrustedReason::ChallengeMismatch));
        // A proper handshake can.
        assert_eq!(guard.on_handshake("c-3", "c-3", &hb(7, 12), 3_000), Ok(Accepted::Verified));
        assert_eq!(guard.link_state(3_000), LinkState::Fresh);

        // The very first handshake with a wrong echo: untrusted, no identity.
        let mut guard = FreshnessGuard::default();
        assert_eq!(guard.on_handshake("mine", "other", &hb(7, 1), 0), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.link_state(0), untrusted(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.generation(), None);
    }

    #[test]
    fn the_first_violation_is_the_one_reported_by_the_link_state() {
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 10), 2_000), Err(UntrustedReason::Replay));
        // A later, different violation is returned for that message but does
        // not rewrite history.
        assert_eq!(guard.on_handshake("c-2", "wrong", &hb(7, 11), 2_100), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.link_state(2_100), untrusted(UntrustedReason::Replay));
    }

    #[test]
    fn unusable_and_reused_challenges_are_refused() {
        let mut guard = FreshnessGuard::default();
        // An empty challenge would be "echoed" by any empty reply.
        assert_eq!(guard.on_handshake("", "", &hb(7, 1), 0), Err(UntrustedReason::ChallengeUnusable));
        assert_eq!(guard.link_state(0), untrusted(UntrustedReason::ChallengeUnusable));
        let long = "x".repeat(MAX_CHALLENGE_BYTES + 1);
        assert_eq!(guard.on_handshake(&long, &long, &hb(7, 1), 0), Err(UntrustedReason::ChallengeUnusable));
        let longest = "x".repeat(MAX_CHALLENGE_BYTES);
        assert_eq!(guard.on_handshake(&longest, &longest, &hb(7, 1), 0), Ok(Accepted::Connected));

        // The same challenge twice: the second reply could be a recording.
        let mut guard = connected();
        assert_eq!(guard.on_handshake("c-1", "c-1", &hb(7, 11), 2_000), Err(UntrustedReason::ChallengeReused));
        assert_eq!(guard.link_state(2_000), untrusted(UntrustedReason::ChallengeReused));
        assert_eq!(guard.last_beat(), 10);
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 11), 2_100), Ok(Accepted::Verified));
    }

    #[test]
    fn heartbeat_before_any_handshake_is_untrusted() {
        let mut guard = FreshnessGuard::default();
        assert_eq!(guard.on_heartbeat(&hb(7, 1), 100), Err(UntrustedReason::NoHandshake));
        assert_eq!(guard.link_state(100), untrusted(UntrustedReason::NoHandshake));
        assert_eq!(guard.generation(), None);
        assert_eq!(guard.on_handshake("c-1", "c-1", &hb(7, 2), 200), Ok(Accepted::Connected));
        assert_eq!(guard.link_state(200), LinkState::Fresh);
    }

    #[test]
    fn generation_change_is_believed_only_from_a_handshake() {
        // A heartbeat claiming a new generation is not believed.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(8, 1), 2_000), Err(UntrustedReason::UnverifiedGeneration));
        assert_eq!(guard.link_state(2_000), untrusted(UntrustedReason::UnverifiedGeneration));
        assert_eq!(guard.generation(), Some(7));

        // The handshake that follows establishes it and reports the restart.
        assert_eq!(
            guard.on_handshake("c-2", "c-2", &hb(8, 1), 3_000),
            Ok(Accepted::ServiceRestarted { previous_generation: 7, generation: 8, boot_changed: false })
        );
        assert_eq!(guard.link_state(3_000), LinkState::Fresh);
        assert_eq!(guard.generation(), Some(8));
        assert_eq!(guard.last_beat(), 1, "the heartbeat counter starts anew with the new generation");
        assert_eq!(guard.on_heartbeat(&hb(8, 2), 4_000), Ok(Accepted::Heartbeat));

        // A healthy heartbeat of the old generation, replayed after the restart.
        assert_eq!(guard.on_heartbeat(&hb(7, 500), 5_000), Err(UntrustedReason::UnverifiedGeneration));
        assert_eq!(guard.link_state(5_000), untrusted(UntrustedReason::UnverifiedGeneration));
    }

    #[test]
    fn restart_across_a_reconnect_is_reported() {
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 2_000), Ok(Accepted::Heartbeat));
        guard.on_disconnected();
        assert_eq!(guard.link_state(2_500), LinkState::Disconnected);
        assert_eq!(guard.generation(), Some(7), "the identity is remembered across the disconnect");

        // Heartbeats on a connection without handshake are not accepted.
        assert_eq!(guard.on_heartbeat(&hb(7, 12), 2_600), Err(UntrustedReason::NoHandshake));
        guard.on_disconnected();
        assert_eq!(guard.link_state(2_700), LinkState::Disconnected, "ending the connection ends the distrust");

        // The new connection reaches a restarted service after a reboot.
        assert_eq!(
            guard.on_handshake("c-2", "c-2", &heartbeat_of("boot-b", 99, 1), 9_000),
            Ok(Accepted::ServiceRestarted { previous_generation: 7, generation: 99, boot_changed: true })
        );
        assert_eq!(guard.link_state(9_000), LinkState::Fresh);
        assert_eq!(guard.on_heartbeat(&heartbeat_of("boot-b", 99, 2), 10_000), Ok(Accepted::Heartbeat));
        // Same generation number, other boot: not the established instance.
        assert_eq!(
            guard.on_heartbeat(&heartbeat_of("boot-a", 99, 3), 11_000),
            Err(UntrustedReason::UnverifiedGeneration)
        );
    }

    #[test]
    fn reconnect_to_the_same_instance_keeps_the_beat_counter() {
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 20), 2_000), Ok(Accepted::Heartbeat));
        guard.on_disconnected();
        // The status answer may carry a beat that is not newer: the
        // challenge is what proves it fresh. The counter does not go back.
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 18), 3_000), Ok(Accepted::Verified));
        assert_eq!(guard.last_beat(), 20);
        assert_eq!(guard.link_state(3_000), LinkState::Fresh);
        // So heartbeats recorded before the reconnect are still replays.
        assert_eq!(guard.on_heartbeat(&hb(7, 19), 3_500), Err(UntrustedReason::Replay));
    }

    #[test]
    fn observe_dispatches_server_messages() {
        let mut guard = FreshnessGuard::default();
        let welcome = ServerMessage::Welcome {
            protocol: 1,
            service_version: "0.1.0".to_string(),
            challenge: "c-1".to_string(),
            heartbeat: hb(7, 1),
            session: 1,
            dev_mode: false,
        };
        assert_eq!(guard.observe(Some("c-1"), &welcome, 100), Some(Ok(Accepted::Connected)));

        let pushed = ServerMessage::Heartbeat { heartbeat: hb(7, 2) };
        assert_eq!(guard.observe(None, &pushed, 200), Some(Ok(Accepted::Heartbeat)));

        let status = ServerMessage::Status {
            request: 5,
            challenge: "c-2".to_string(),
            heartbeat: hb(7, 3),
            digest_pending: 0,
            counters: None,
        };
        assert_eq!(guard.observe(Some("c-2"), &status, 300), Some(Ok(Accepted::Verified)));

        // Messages that say nothing about freshness.
        let other = ServerMessage::Sessions { request: 6, sessions: Vec::new(), more: false };
        assert_eq!(guard.observe(None, &other, 400), None);
        assert_eq!(guard.link_state(400), LinkState::Fresh);

        // A status nobody asked for.
        let unsolicited = ServerMessage::Status {
            request: 7,
            challenge: "c-3".to_string(),
            heartbeat: hb(7, 4),
            digest_pending: 0,
            counters: None,
        };
        assert_eq!(guard.observe(None, &unsolicited, 500), Some(Err(UntrustedReason::ChallengeMismatch)));
        assert_eq!(guard.link_state(500), untrusted(UntrustedReason::ChallengeMismatch));
    }

    #[test]
    fn reasons_have_codes_and_text() {
        let all = UntrustedReason::ALL;
        // `ALL` really is all: adding a variant breaks this match.
        for reason in all {
            match reason {
                UntrustedReason::ChallengeMismatch
                | UntrustedReason::ChallengeUnusable
                | UntrustedReason::ChallengeReused
                | UntrustedReason::Replay
                | UntrustedReason::UnverifiedGeneration
                | UntrustedReason::NoHandshake => {}
            }
        }
        let mut codes: Vec<&str> = all.iter().map(UntrustedReason::code).collect();
        assert!(codes.iter().all(|c| c.starts_with("link.")));
        assert!(codes.iter().all(|c| reason::ALL.contains(c)), "every code is in the model vocabulary");
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
        assert!(all.iter().all(|r| !r.to_string().is_empty()));
        assert_eq!(UntrustedReason::Replay.code(), "link.replay");
    }

    #[test]
    fn on_one_connection_the_beat_is_strictly_increasing_across_welcome_status_and_heartbeat() {
        // Welcome 10, Heartbeat 11, Status 12, Heartbeat 13: the documented order.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 2_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 12), 3_000), Ok(Accepted::Verified));
        assert_eq!(guard.on_heartbeat(&hb(7, 13), 4_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.last_beat(), 13);

        // A Status that repeats the last pushed beat is refused although its
        // challenge is right, and nothing of it is taken over.
        assert_eq!(guard.on_handshake("c-3", "c-3", &hb(7, 13), 5_000), Err(UntrustedReason::Replay));
        assert_eq!(guard.link_state(5_000), untrusted(UntrustedReason::Replay));
        assert_eq!(guard.last_beat(), 13);
        // The refused challenge was not consumed: a proper reply to the same
        // request is still acceptable and restores trust.
        assert_eq!(guard.on_handshake("c-3", "c-3", &hb(7, 14), 5_100), Ok(Accepted::Verified));
        assert_eq!(guard.link_state(5_100), LinkState::Fresh);

        // An older beat in a Status, and the Welcome's own beat again.
        let mut guard = connected();
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 9), 2_000), Err(UntrustedReason::Replay));
        let mut guard = connected();
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 10), 2_000), Err(UntrustedReason::Replay));

        // A Status after a refused heartbeat must still be newer than the
        // last *accepted* beat, not than the refused one.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 10), 2_000), Err(UntrustedReason::Replay));
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 10), 2_100), Err(UntrustedReason::Replay));
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 11), 2_200), Ok(Accepted::Verified));

        // Another instance on the same connection starts its own counter.
        let mut guard = connected();
        assert_eq!(
            guard.on_handshake("c-2", "c-2", &hb(8, 1), 2_000),
            Ok(Accepted::ServiceRestarted { previous_generation: 7, generation: 8, boot_changed: false })
        );
        assert_eq!(guard.on_handshake("c-3", "c-3", &hb(8, 1), 2_100), Err(UntrustedReason::Replay));
    }

    #[test]
    fn the_strict_rule_is_per_connection() {
        // Without a disconnect in between the Status at beat 18 is a replay …
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 20), 2_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 18), 3_000), Err(UntrustedReason::Replay));

        // … with one it is the first handshake of a new connection.
        for announce in [false, true] {
            let mut guard = connected();
            assert_eq!(guard.on_heartbeat(&hb(7, 20), 2_000), Ok(Accepted::Heartbeat));
            if announce {
                guard.on_connected();
            } else {
                guard.on_disconnected();
            }
            assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 18), 3_000), Ok(Accepted::Verified));
            assert_eq!(guard.last_beat(), 20, "the counter does not go back");
            // From here on the new connection is held to the strict rule.
            assert_eq!(guard.on_handshake("c-3", "c-3", &hb(7, 20), 3_100), Err(UntrustedReason::Replay));
            assert_eq!(guard.on_handshake("c-3", "c-3", &hb(7, 21), 3_200), Ok(Accepted::Verified));
        }
    }

    #[test]
    fn numbers_outside_the_documented_range_are_refused() {
        // Generation: 1..=2^53-1.
        for generation in [0, MAX_SAFE_JSON_INT + 1, u64::MAX] {
            let mut guard = FreshnessGuard::default();
            assert_eq!(
                guard.on_handshake("c", "c", &hb(generation, 1), 0),
                Err(UntrustedReason::UnverifiedGeneration),
                "generation {generation}"
            );
            assert_eq!(guard.link_state(0), untrusted(UntrustedReason::UnverifiedGeneration));
            assert_eq!(guard.generation(), None, "nothing of the message is taken over");
        }
        for generation in [1, MAX_SAFE_JSON_INT] {
            let mut guard = FreshnessGuard::default();
            assert_eq!(guard.on_handshake("c", "c", &hb(generation, 1), 0), Ok(Accepted::Connected));
            assert_eq!(guard.generation(), Some(generation));
        }
        // An established instance is not replaced by an impossible one.
        let mut guard = connected();
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(0, 11), 2_000), Err(UntrustedReason::UnverifiedGeneration));
        assert_eq!(guard.generation(), Some(7));

        // Beat: 1..=2^53-1, in a handshake …
        for beat in [0, MAX_SAFE_JSON_INT + 1, u64::MAX] {
            let mut guard = FreshnessGuard::default();
            assert_eq!(guard.on_handshake("c", "c", &hb(7, beat), 0), Err(UntrustedReason::Replay), "beat {beat}");
            assert_eq!(guard.generation(), None);
            assert_eq!(guard.last_beat(), 0);
        }
        // … and in a pushed heartbeat: a huge beat must not be able to make
        // every later heartbeat of the generation a replay.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, MAX_SAFE_JSON_INT + 1), 2_000), Err(UntrustedReason::Replay));
        assert_eq!(guard.last_beat(), 10);
        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 11), 2_100), Ok(Accepted::Verified));

        // The last usable beat is usable; nothing can follow it.
        let mut guard = connected();
        assert_eq!(guard.on_heartbeat(&hb(7, MAX_SAFE_JSON_INT), 2_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.on_heartbeat(&hb(7, MAX_SAFE_JSON_INT), 2_100), Err(UntrustedReason::Replay));

        // The challenge is judged first: a wrong echo is reported as such
        // whatever the numbers are.
        let mut guard = FreshnessGuard::default();
        assert_eq!(guard.on_handshake("mine", "other", &hb(0, 0), 0), Err(UntrustedReason::ChallengeMismatch));
    }

    #[test]
    fn an_announced_connection_waits_for_its_handshake() {
        let mut guard = FreshnessGuard::default();
        guard.on_connected();
        assert_eq!(guard.link_state(0), untrusted(UntrustedReason::NoHandshake));
        assert_eq!(
            guard.link_state(10_000_000),
            untrusted(UntrustedReason::NoHandshake),
            "waiting never becomes fresh"
        );

        // Waiting is not a violation: the first real violation is the one kept.
        assert_eq!(guard.on_handshake("mine", "other", &hb(7, 1), 10), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.link_state(10), untrusted(UntrustedReason::ChallengeMismatch));

        // A heartbeat before the handshake is the violation it always was.
        let mut guard = FreshnessGuard::default();
        guard.on_connected();
        assert_eq!(guard.on_heartbeat(&hb(7, 1), 10), Err(UntrustedReason::NoHandshake));
        assert_eq!(guard.on_handshake("mine", "other", &hb(7, 2), 20), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.link_state(20), untrusted(UntrustedReason::NoHandshake), "sticky from the heartbeat on");

        // The handshake ends the waiting.
        let mut guard = FreshnessGuard::default();
        guard.on_connected();
        assert_eq!(guard.on_handshake("c-1", "c-1", &hb(7, 1), 100), Ok(Accepted::Connected));
        assert_eq!(guard.link_state(100), LinkState::Fresh);

        // Announcing a connection ends the previous one, whatever its state.
        assert_eq!(guard.on_heartbeat(&hb(7, 1), 200), Err(UntrustedReason::Replay));
        guard.on_connected();
        assert_eq!(guard.link_state(300), untrusted(UntrustedReason::NoHandshake));
        assert_eq!(guard.generation(), Some(7), "the identity is remembered");
        guard.on_disconnected();
        assert_eq!(guard.link_state(400), LinkState::Disconnected);
    }

    fn summary(fresh: bool, reason: LinkReason, age_ms: Option<u64>) -> LinkSummary {
        LinkSummary { fresh, reason, age_ms }
    }

    #[test]
    fn summary_follows_the_link_through_its_life() {
        let mut guard = FreshnessGuard::default();
        assert_eq!(guard.summary(0), summary(false, LinkReason::Disconnected, None));

        guard.on_connected();
        assert_eq!(guard.summary(50), summary(false, LinkReason::NoHeartbeat, None));

        assert_eq!(guard.on_handshake("c-1", "c-1", &hb(7, 10), 1_000), Ok(Accepted::Connected));
        assert_eq!(guard.summary(1_000), summary(true, LinkReason::Ok, Some(0)));
        assert_eq!(guard.summary(1_250), summary(true, LinkReason::Ok, Some(250)));
        assert_eq!(guard.summary(6_000), summary(true, LinkReason::Ok, Some(5_000)), "exactly at the threshold");
        assert_eq!(guard.summary(6_001), summary(false, LinkReason::StaleHeartbeat, Some(5_001)));
        assert_eq!(guard.summary(0), summary(true, LinkReason::Ok, Some(0)), "a clock that reads earlier is age 0");

        assert_eq!(guard.on_heartbeat(&hb(7, 11), 7_000), Ok(Accepted::Heartbeat));
        assert_eq!(guard.summary(7_100), summary(true, LinkReason::Ok, Some(100)));

        // Untrusted: the age is that of the last message that was believed.
        assert_eq!(guard.on_heartbeat(&hb(7, 11), 7_500), Err(UntrustedReason::Replay));
        assert_eq!(guard.summary(7_600), summary(false, LinkReason::StaleHeartbeat, Some(600)));
        assert_eq!(guard.summary(60_000), summary(false, LinkReason::StaleHeartbeat, Some(53_000)));

        assert_eq!(guard.on_handshake("c-2", "c-2", &hb(7, 12), 61_000), Ok(Accepted::Verified));
        assert_eq!(guard.summary(61_010), summary(true, LinkReason::Ok, Some(10)));

        assert_eq!(guard.on_heartbeat(&hb(8, 1), 61_500), Err(UntrustedReason::UnverifiedGeneration));
        assert_eq!(guard.summary(61_600), summary(false, LinkReason::GenerationChanged, Some(600)));

        assert_eq!(guard.on_handshake("c-3", "nope", &hb(7, 13), 61_700), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.summary(61_800), summary(false, LinkReason::GenerationChanged, Some(800)), "first violation");

        // The end of the connection forgets its age.
        guard.on_disconnected();
        assert_eq!(guard.summary(62_000), summary(false, LinkReason::Disconnected, None));
        guard.on_connected();
        assert_eq!(guard.summary(62_100), summary(false, LinkReason::NoHeartbeat, None));
        assert_eq!(guard.on_handshake("c-4", "wrong", &hb(7, 14), 62_200), Err(UntrustedReason::ChallengeMismatch));
        assert_eq!(guard.summary(62_300), summary(false, LinkReason::ChallengeFailed, None));

        // A heartbeat with no handshake at all.
        let mut guard = FreshnessGuard::default();
        assert_eq!(guard.on_heartbeat(&hb(7, 1), 5), Err(UntrustedReason::NoHandshake));
        assert_eq!(guard.summary(10), summary(false, LinkReason::NoHeartbeat, None));
    }

    #[test]
    fn summary_mapping_is_total_and_fresh_means_ok() {
        // Every link state, with and without an age.
        let mut states = vec![LinkState::Disconnected, LinkState::Fresh, LinkState::Stale { age_ms: 9 }];
        states.extend(UntrustedReason::ALL.map(|reason| LinkState::Untrusted { reason }));
        let mut reasons_seen = Vec::new();
        for state in states {
            for age in [None, Some(3)] {
                let s = LinkSummary::of(state, age);
                assert_eq!(s.fresh, state == LinkState::Fresh, "{state:?}");
                assert_eq!(s.fresh, s.reason == LinkReason::Ok, "{state:?}");
                let expected_age = match state {
                    LinkState::Disconnected => None,
                    LinkState::Stale { age_ms } => Some(age_ms),
                    LinkState::Fresh | LinkState::Untrusted { .. } => age,
                };
                assert_eq!(s.age_ms, expected_age, "{state:?}");
                reasons_seen.push(s.reason);
            }
        }
        // Every word of the vocabulary is reachable.
        for reason in LinkReason::ALL {
            assert!(reasons_seen.contains(&reason), "{reason} is never produced");
        }
        // The exact table.
        let of = |reason| LinkSummary::of(LinkState::Untrusted { reason }, None).reason;
        assert_eq!(of(UntrustedReason::ChallengeMismatch), LinkReason::ChallengeFailed);
        assert_eq!(of(UntrustedReason::ChallengeUnusable), LinkReason::ChallengeFailed);
        assert_eq!(of(UntrustedReason::ChallengeReused), LinkReason::ChallengeFailed);
        assert_eq!(of(UntrustedReason::UnverifiedGeneration), LinkReason::GenerationChanged);
        assert_eq!(of(UntrustedReason::Replay), LinkReason::StaleHeartbeat);
        assert_eq!(of(UntrustedReason::NoHandshake), LinkReason::NoHeartbeat);

        // Ages are capped at what JavaScript reads exactly.
        assert_eq!(LinkSummary::of(LinkState::Fresh, Some(u64::MAX)).age_ms, Some(MAX_SAFE_JSON_INT));
        assert_eq!(LinkSummary::of(LinkState::Stale { age_ms: u64::MAX }, None).age_ms, Some(MAX_SAFE_JSON_INT));
        let mut guard = FreshnessGuard::new(FreshnessConfig { stale_after_ms: u64::MAX });
        guard.on_handshake("c", "c", &hb(1, 1), 0).unwrap();
        assert_eq!(guard.summary(u64::MAX), summary(true, LinkReason::Ok, Some(MAX_SAFE_JSON_INT)));
    }

    #[test]
    fn summary_json_form_is_pinned() {
        let json = |s: LinkSummary| serde_json::to_string(&s).unwrap();
        assert_eq!(json(summary(true, LinkReason::Ok, Some(12))), r#"{"fresh":true,"reason":"ok","age_ms":12}"#);
        assert_eq!(
            json(summary(false, LinkReason::StaleHeartbeat, Some(5_001))),
            r#"{"fresh":false,"reason":"stale_heartbeat","age_ms":5001}"#
        );
        assert_eq!(
            json(summary(false, LinkReason::Disconnected, None)),
            r#"{"fresh":false,"reason":"disconnected","age_ms":null}"#
        );
        // The six words, exactly, and `as_str` agrees with serde.
        let words: Vec<String> = LinkReason::ALL.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        assert_eq!(
            words,
            [
                r#""ok""#,
                r#""no_heartbeat""#,
                r#""stale_heartbeat""#,
                r#""generation_changed""#,
                r#""challenge_failed""#,
                r#""disconnected""#
            ]
        );
        for reason in LinkReason::ALL {
            assert_eq!(serde_json::to_string(&reason).unwrap(), format!("\"{}\"", reason.as_str()));
            assert_eq!(reason.to_string(), reason.as_str());
            // Exhaustive: a new word must be added to `ALL` and to the documentation.
            match reason {
                LinkReason::Ok
                | LinkReason::NoHeartbeat
                | LinkReason::StaleHeartbeat
                | LinkReason::GenerationChanged
                | LinkReason::ChallengeFailed
                | LinkReason::Disconnected => {}
            }
        }
        // Round trip, and nothing unknown is accepted on the way back.
        let s = summary(false, LinkReason::ChallengeFailed, None);
        assert_eq!(serde_json::from_str::<LinkSummary>(&json(s)).unwrap(), s);
        assert!(serde_json::from_str::<LinkSummary>(r#"{"fresh":true,"reason":"fine","age_ms":1}"#).is_err());
        assert!(serde_json::from_str::<LinkSummary>(r#"{"fresh":true,"reason":"ok","age_ms":1,"x":1}"#).is_err());
    }
}
