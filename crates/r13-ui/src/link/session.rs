//! The protocol state machine of one host: handshake, challenges, freshness
//! verdict, request-id rewriting and relaying.
//!
//! [`LinkCore`] is pure. The caller passes the time (a monotonic
//! millisecond counter) and a source of challenges (in the product the
//! system CSPRNG, see [`super::worker`]); every input returns the
//! [`Action`]s to perform, in order: messages to send to the service, events
//! for the window side, or the instruction to close the connection.
//!
//! # Per connection
//!
//! 1. [`LinkCore::start`]: the pipe is open and its owner verified. The
//!    guard is told about the new connection (`on_connected`), and `Hello`
//!    goes out with a fresh challenge.
//! 2. The first message must be `Welcome`:
//!    * `protocol != PROTOCOL_VERSION` → close, `protocol_mismatch`;
//!    * the guard refuses it (wrong, reused or unusable challenge, a
//!      generation or beat outside `1..=2^53-1`) → close, `untrusted_service`
//!      with the guard's code;
//!    * accepted → `link connected`, the `Welcome` is relayed to every page,
//!      then the verdict.
//!
//!    An `error` instead closes the link (`protocol_mismatch` for
//!    `unsupported_protocol`, `lost` otherwise); any other message first is
//!    `untrusted_service` with `link.no_handshake`. No `Welcome` within
//!    [`HANDSHAKE_TIMEOUT_MS`] (5 s) is `lost` with `link.no_welcome`.
//! 3. Connected:
//!    * every [`STATUS_INTERVAL_MS`] (4 s), and on demand
//!      ([`LinkCore::status_now`], at most every [`STATUS_MIN_GAP_MS`]),
//!      `GetStatus` goes out with a new challenge under a new request id. At
//!      most [`MAX_OUTSTANDING_STATUS`] (4) are outstanding; beyond that the
//!      oldest is forgotten (a late answer to it is then a mismatch);
//!    * a `Status` must answer an outstanding request and pass the guard
//!      (`on_handshake` with that request's challenge); otherwise
//!      `untrusted_service`. When it passes, it and every older outstanding
//!      request are done, and it is relayed to every page with `request`
//!      set to [`RELAYED_STATUS_REQUEST`] (0): no page request uses 0, so it
//!      can never settle a request of a page;
//!    * a `Heartbeat` must pass the guard (`on_heartbeat`); it is relayed
//!      only when accepted. A heartbeat that names another generation or
//!      boot is not relayed and starts a **generation check**: a `GetStatus`
//!      goes out at once, the verdict reads `generation_changed`, and other
//!      messages are held (at most [`MAX_HELD_MESSAGES`], 256; more closes
//!      the link with `link.held_overflow`). The check ends when the answer
//!      to that very request passes the guard (the held messages are then
//!      relayed in order) or fails after [`GENERATION_CHECK_TIMEOUT_MS`]
//!      (3 s) with `untrusted_service` / `link.unverified_generation`. Any
//!      other refusal of a heartbeat closes the link at once;
//!    * a second `Welcome` is a handshake nobody asked for:
//!      `untrusted_service` / `link.challenge_mismatch`;
//!    * every other message is relayed unchanged except for the request id:
//!      a reply to the page request it answers (see below), a pushed message
//!      (`event`, `prompt`, `prompt_closed`, `error` without request) to
//!      every page. The core does not look inside replies and prompts, so
//!      `Rules.more`, `Apps.total` and `Prompt.withheld` reach the page as
//!      the service sent them; a `prompt` that repeats the `seq` of an open
//!      one replaces it ([`crate::feed`]).
//! 4. [`LinkCore::on_closed`]: whatever ended the connection, every request
//!    still in flight is answered with an `unavailable` error at once, so
//!    the pages do not wait for their timeouts, and the guard is told
//!    (`on_disconnected`). Such a request may already have reached the
//!    service and been carried out (a `decide`, a `revoke_rule`): the
//!    answer says that no reply came, not that nothing happened.
//!
//! # Page requests ([`LinkCore::on_page_request`])
//!
//! Checked in this order, the first failing step answers the page at once
//! with an `error` for its own request id:
//!
//! 1. `hello` or `get_status` (the host owns the handshake and every
//!    challenge) → `bad_frame`, [`HOST_OWNED_TEXT`], whatever the state of
//!    the link;
//! 2. no verified connection (no `Welcome` yet, closing, or between
//!    connections) → `unavailable`, [`NOT_CONNECTED`];
//! 3. [`MAX_PENDING_REQUESTS`] (256) page requests already in flight →
//!    `unavailable`, [`TOO_MANY_REQUESTS_TEXT`];
//! 4. otherwise the request is sent under a new wire id (below).
//!
//! The host does not judge the values of a request (a `limit` of 0, a
//! reversed range): the service answers those with `invalid_request`.
//!
//! # Request ids
//!
//! Pages choose their ids independently (bridge section 5), and the host
//! sends its own `GetStatus`. So the host owns the id space on the wire:
//! each relayed request gets the next id of one counter (1, 2, …, wrapping
//! after 2^53-1), and the reply's id is written back to the page's id before
//! it is relayed to that page load only. A request without a reply is
//! forgotten after [`PENDING_REQUEST_TTL_MS`] (60 s; the page gave up after
//! 10 s). A reply whose id is not in flight is dropped and counted.
//!
//! # The freshness verdict ([`LinkCore::verdict`])
//!
//! The verdict is a `r13_journal::LinkSummary` whose word is a
//! [`LinkFreshness`] of the model (the rustdoc of each word is its
//! definition):
//!
//! * not connected → `{fresh: false, reason: disconnected, age_ms: null}`;
//! * otherwise the guard's summary at `now`;
//! * except that a summary that would be fresh becomes `challenge_failed`
//!   (same age) while the oldest outstanding `GetStatus` is older than
//!   [`STATUS_REPLY_TIMEOUT_MS`] (3 s): a service that keeps pushing
//!   heartbeats but does not answer this host's challenges is not fresh.
//!
//! The verdict is pushed when `fresh` or `reason` changes, at once after a
//! `Welcome`, and otherwise from [`LinkCore::tick`] once
//! [`VERDICT_REPEAT_MS`] (700 ms) have passed since the last push,
//! connected or not. With the worker's 250 ms tick that is a push every
//! 750 ms, so two pushes are less than one second apart even when a tick
//! comes late (the bridge requires at least one per second). After
//! [`LinkCore::on_closed`] the next tick pushes `disconnected` at once.
//!
//! # Unreadable frames
//!
//! A frame whose body is not a `ServerMessage` this host knows (length
//! prefix intact): before `Welcome` it is a `protocol_mismatch`; after it
//! the frame is dropped and counted, and more than
//! [`MAX_UNDECODABLE_FRAMES`] (16) on one connection close the link
//! (`lost` / `link.undecodable_frames`).
//!
//! # What this does not prove
//!
//! See [`super`]: the core believes the owner check the worker made; it
//! adds that each handshake answers this connection and that the service is
//! speaking now. It does not judge what the service reports.

use std::collections::{BTreeMap, VecDeque};

use r13_journal::{FreshnessConfig, FreshnessGuard, LinkSummary, UntrustedReason};
use r13_model::{ClientMessage, IpcErrorCode, LinkFreshness, PROTOCOL_VERSION, ServerMessage, wire::MAX_SAFE_JSON_INT};

use super::failure::Failure;
use super::{Audience, HostEvent, PageAddr};
use crate::bridge::{HOST_OWNED_TEXT, LinkState, LinkUpdate, NOT_CONNECTED, refusal_message};

/// Longest wait for `Welcome` after `Hello`.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
/// Interval of the host's own `GetStatus`.
pub const STATUS_INTERVAL_MS: u64 = 4_000;
/// Age of an unanswered `GetStatus` after which the verdict is `challenge_failed`.
pub const STATUS_REPLY_TIMEOUT_MS: u64 = 3_000;
/// Smallest gap between two `GetStatus` sent on demand.
pub const STATUS_MIN_GAP_MS: u64 = 500;
/// Largest number of outstanding `GetStatus`.
pub const MAX_OUTSTANDING_STATUS: usize = 4;
/// Longest wait for the `Status` that confirms a generation change.
pub const GENERATION_CHECK_TIMEOUT_MS: u64 = 3_000;
/// Largest number of messages held during a generation check.
pub const MAX_HELD_MESSAGES: usize = 256;
/// Largest number of page requests in flight.
pub const MAX_PENDING_REQUESTS: usize = 256;
/// Age after which an unanswered page request is forgotten.
pub const PENDING_REQUEST_TTL_MS: u64 = 60_000;
/// Time after the last verdict from which a tick repeats it.
pub const VERDICT_REPEAT_MS: u64 = 700;
/// Unreadable frames tolerated on one connection.
pub const MAX_UNDECODABLE_FRAMES: u32 = 16;
/// `request` of a `Status` relayed to the pages.
pub const RELAYED_STATUS_REQUEST: u64 = 0;

/// Text of the `unavailable` error that answers a request whose connection
/// ended before the reply.
pub const LINK_LOST_TEXT: &str = "the service link was lost before the reply";
/// Text of the `unavailable` error that answers a request beyond
/// [`MAX_PENDING_REQUESTS`].
pub const TOO_MANY_REQUESTS_TEXT: &str = "too many requests in flight";

/// A source of fresh challenges; `None` when the generator failed.
pub type Challenges<'a> = dyn FnMut() -> Option<String> + 'a;

/// What the caller must do, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::large_enum_variant, reason = "short-lived: built and consumed within one step of the worker")]
pub enum Action {
    /// Send this message to the service.
    Send(ClientMessage),
    /// Hand this event to the window side.
    Event(HostEvent),
    /// Close the connection; the failure says how to report it and when to retry.
    /// Always the last action of a batch.
    Close(Failure),
}

#[derive(Clone, Debug)]
struct OutstandingStatus {
    wire: u64,
    challenge: String,
    sent_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    addr: PageAddr,
    page_request: u64,
    sent_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct GenerationCheck {
    wire: u64,
    deadline_ms: u64,
}

#[derive(Clone, Debug)]
enum Phase {
    /// No connection.
    Idle,
    AwaitingWelcome {
        challenge: String,
        since_ms: u64,
    },
    Connected,
    /// A `Close` was returned; nothing is processed until `on_closed`.
    Closing,
}

/// Counters of things that were dropped or done quietly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub relayed: u64,
    pub unsolicited_replies: u64,
    pub expired_requests: u64,
    pub undecodable_frames: u64,
    pub statuses_sent: u64,
    pub statuses_refused: u64,
    pub heartbeats_dropped: u64,
}

/// See the [module documentation](self).
#[derive(Debug)]
pub struct LinkCore {
    guard: FreshnessGuard,
    phase: Phase,
    next_wire: u64,
    statuses: VecDeque<OutstandingStatus>,
    next_status_ms: u64,
    last_status_ms: Option<u64>,
    pending: BTreeMap<u64, Pending>,
    generation_check: Option<GenerationCheck>,
    held: VecDeque<ServerMessage>,
    last_verdict: Option<(LinkSummary, u64)>,
    undecodable: u32,
    stats: SessionStats,
}

const DISCONNECTED: LinkSummary = LinkSummary { fresh: false, reason: LinkFreshness::Disconnected, age_ms: None };

impl LinkCore {
    pub fn new(config: FreshnessConfig) -> Self {
        Self {
            guard: FreshnessGuard::new(config),
            phase: Phase::Idle,
            next_wire: 1,
            statuses: VecDeque::new(),
            next_status_ms: 0,
            last_status_ms: None,
            pending: BTreeMap::new(),
            generation_check: None,
            held: VecDeque::new(),
            last_verdict: None,
            undecodable: 0,
            stats: SessionStats::default(),
        }
    }

    /// Whether a `Welcome` has been accepted on the current connection.
    pub fn is_connected(&self) -> bool {
        matches!(self.phase, Phase::Connected)
    }

    pub fn stats(&self) -> SessionStats {
        self.stats
    }

    /// Number of page requests in flight.
    #[cfg(test)]
    pub fn pending_requests(&self) -> usize {
        self.pending.len()
    }

    /// A verified pipe is open: send `Hello`. `challenge` is `None` when the
    /// random generator failed; the link is then closed.
    pub fn start(&mut self, now: u64, challenge: Option<String>) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(challenge) = challenge else {
            self.close(Failure::random_failed(), &mut out);
            return out;
        };
        self.guard.on_connected();
        out.push(Action::Send(ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge: challenge.clone() }));
        self.phase = Phase::AwaitingWelcome { challenge, since_ms: now };
        out
    }

    /// One decoded message from the service.
    pub fn on_message(&mut self, message: ServerMessage, now: u64, challenges: &mut Challenges<'_>) -> Vec<Action> {
        let mut out = Vec::new();
        match &self.phase {
            Phase::Idle | Phase::Closing => {}
            Phase::AwaitingWelcome { challenge, .. } => {
                let expected = challenge.clone();
                self.on_first_message(message, &expected, now, &mut out);
            }
            Phase::Connected => self.on_connected_message(message, now, challenges, &mut out),
        }
        out
    }

    /// A frame whose body is not a known `ServerMessage`.
    pub fn on_undecodable(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        self.stats.undecodable_frames = self.stats.undecodable_frames.saturating_add(1);
        match self.phase {
            Phase::AwaitingWelcome { .. } => {
                self.close(Failure::unreadable_welcome(), &mut out);
            }
            Phase::Connected => {
                self.undecodable = self.undecodable.saturating_add(1);
                if self.undecodable > MAX_UNDECODABLE_FRAMES {
                    self.close(Failure::undecodable_frames(), &mut out);
                }
            }
            Phase::Idle | Phase::Closing => {}
        }
        out
    }

    /// A message a page asked to send (already validated by
    /// [`crate::bridge::parse_page_message`]); see "Page requests" in the
    /// [module documentation](self).
    pub fn on_page_request(
        &mut self,
        addr: PageAddr,
        page_request: u64,
        mut message: ClientMessage,
        now: u64,
    ) -> Vec<Action> {
        let refuse = |code: IpcErrorCode, text: &str| {
            vec![Action::Event(HostEvent::Message {
                message: refusal_message(Some(page_request), code, text),
                to: Audience::Page(addr),
            })]
        };
        if matches!(message, ClientMessage::Hello { .. } | ClientMessage::GetStatus { .. }) {
            return refuse(IpcErrorCode::BadFrame, HOST_OWNED_TEXT);
        }
        if !self.is_connected() {
            return refuse(IpcErrorCode::Unavailable, NOT_CONNECTED);
        }
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            return refuse(IpcErrorCode::Unavailable, TOO_MANY_REQUESTS_TEXT);
        }
        let wire = self.take_wire();
        set_client_request(&mut message, wire);
        self.pending.insert(wire, Pending { addr, page_request, sent_ms: now });
        vec![Action::Send(message)]
    }

    /// Asks for a status now (a page became ready). Ignored when not
    /// connected, during a generation check, or within
    /// [`STATUS_MIN_GAP_MS`] of the previous one.
    pub fn status_now(&mut self, now: u64, challenges: &mut Challenges<'_>) -> Vec<Action> {
        let mut out = Vec::new();
        let recent = self.last_status_ms.is_some_and(|sent| now.saturating_sub(sent) < STATUS_MIN_GAP_MS);
        if self.is_connected() && self.generation_check.is_none() && !recent {
            self.send_status(now, challenges, &mut out);
        }
        out
    }

    /// Timers: handshake timeout, periodic status, generation check, request
    /// expiry and the periodic verdict. Call at least every 250 ms.
    pub fn tick(&mut self, now: u64, challenges: &mut Challenges<'_>) -> Vec<Action> {
        let mut out = Vec::new();
        match &self.phase {
            Phase::AwaitingWelcome { since_ms, .. } => {
                if now.saturating_sub(*since_ms) > HANDSHAKE_TIMEOUT_MS {
                    self.close(Failure::no_welcome(), &mut out);
                } else {
                    self.push_verdict(now, false, &mut out);
                }
            }
            Phase::Connected => {
                if self.generation_check.is_some_and(|check| now > check.deadline_ms) {
                    self.close(Failure::guard(UntrustedReason::UnverifiedGeneration), &mut out);
                    return out;
                }
                if now >= self.next_status_ms && self.generation_check.is_none() {
                    self.send_status(now, challenges, &mut out);
                    if !self.is_connected() {
                        return out;
                    }
                }
                let before = self.pending.len();
                self.pending.retain(|_, pending| now.saturating_sub(pending.sent_ms) <= PENDING_REQUEST_TTL_MS);
                let expired = before - self.pending.len();
                self.stats.expired_requests = self.stats.expired_requests.saturating_add(expired as u64);
                self.push_verdict(now, false, &mut out);
            }
            Phase::Idle => self.push_verdict(now, false, &mut out),
            Phase::Closing => {}
        }
        out
    }

    /// The connection ended (for any reason). Answers every request in
    /// flight with `unavailable` ([`LINK_LOST_TEXT`]) and resets everything
    /// that belonged to the connection; the guard keeps the service identity
    /// for the next one.
    pub fn on_closed(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        for pending in std::mem::take(&mut self.pending).into_values() {
            out.push(Action::Event(HostEvent::Message {
                message: refusal_message(Some(pending.page_request), IpcErrorCode::Unavailable, LINK_LOST_TEXT),
                to: Audience::Page(pending.addr),
            }));
        }
        self.statuses.clear();
        self.held.clear();
        self.generation_check = None;
        self.undecodable = 0;
        self.last_verdict = None;
        self.guard.on_disconnected();
        self.phase = Phase::Idle;
        out
    }

    /// The freshness verdict at `now`; see the [module documentation](self).
    pub fn verdict(&self, now: u64) -> LinkSummary {
        if !self.is_connected() {
            return DISCONNECTED;
        }
        let summary = self.guard.summary(now);
        let overdue = self.statuses.front().is_some_and(|s| now.saturating_sub(s.sent_ms) > STATUS_REPLY_TIMEOUT_MS);
        if summary.fresh && overdue {
            LinkSummary { fresh: false, reason: LinkFreshness::ChallengeFailed, age_ms: summary.age_ms }
        } else {
            summary
        }
    }

    fn on_first_message(&mut self, message: ServerMessage, expected: &str, now: u64, out: &mut Vec<Action>) {
        let checked = match &message {
            ServerMessage::Welcome { protocol, .. } if *protocol != PROTOCOL_VERSION => {
                Err(Failure::protocol(*protocol))
            }
            ServerMessage::Welcome { challenge, heartbeat, .. } => {
                self.guard.on_handshake(expected, challenge, heartbeat, now).map_err(Failure::guard)
            }
            ServerMessage::Error { error, .. } => Err(Failure::refused_before_welcome(error.code)),
            _ => Err(Failure::guard(UntrustedReason::NoHandshake)),
        };
        match checked {
            Ok(_) => {
                self.phase = Phase::Connected;
                self.next_status_ms = now.saturating_add(STATUS_INTERVAL_MS);
                out.push(Action::Event(HostEvent::Link(LinkUpdate::new(LinkState::Connected, None))));
                self.emit(message, Audience::All, out);
                self.push_verdict(now, true, out);
            }
            Err(failure) => self.close(failure, out),
        }
    }

    fn on_connected_message(
        &mut self,
        message: ServerMessage,
        now: u64,
        challenges: &mut Challenges<'_>,
        out: &mut Vec<Action>,
    ) {
        match message {
            ServerMessage::Welcome { .. } => self.close(Failure::guard(UntrustedReason::ChallengeMismatch), out),
            ServerMessage::Status { request, challenge, heartbeat, digest_pending, counters } => {
                let Some(expected) = self.statuses.iter().find(|s| s.wire == request).map(|s| s.challenge.clone())
                else {
                    self.close(Failure::guard(UntrustedReason::ChallengeMismatch), out);
                    return;
                };
                if let Err(reason) = self.guard.on_handshake(&expected, &challenge, &heartbeat, now) {
                    self.close(Failure::guard(reason), out);
                    return;
                }
                self.statuses.retain(|s| s.wire > request);
                let relayed = ServerMessage::Status {
                    request: RELAYED_STATUS_REQUEST,
                    challenge,
                    heartbeat,
                    digest_pending,
                    counters,
                };
                self.emit(relayed, Audience::All, out);
                if self.generation_check.is_some_and(|check| check.wire == request) {
                    self.generation_check = None;
                    while let Some(held) = self.held.pop_front() {
                        self.relay(held, out);
                    }
                }
                self.push_verdict(now, false, out);
            }
            ServerMessage::Heartbeat { heartbeat } => {
                if self.generation_check.is_some() {
                    self.stats.heartbeats_dropped = self.stats.heartbeats_dropped.saturating_add(1);
                    return;
                }
                match self.guard.on_heartbeat(&heartbeat, now) {
                    Ok(_) => {
                        self.emit(ServerMessage::Heartbeat { heartbeat }, Audience::All, out);
                        self.push_verdict(now, false, out);
                    }
                    Err(UntrustedReason::UnverifiedGeneration) => {
                        self.stats.heartbeats_dropped = self.stats.heartbeats_dropped.saturating_add(1);
                        let Some(wire) = self.send_status(now, challenges, out) else {
                            return;
                        };
                        self.generation_check = Some(GenerationCheck {
                            wire,
                            deadline_ms: now.saturating_add(GENERATION_CHECK_TIMEOUT_MS),
                        });
                        self.push_verdict(now, false, out);
                    }
                    Err(reason) => self.close(Failure::guard(reason), out),
                }
            }
            other if self.generation_check.is_some() => {
                if self.held.len() >= MAX_HELD_MESSAGES {
                    self.close(Failure::held_overflow(), out);
                } else {
                    self.held.push_back(other);
                }
            }
            other => self.relay(other, out),
        }
    }

    /// Relays a message that is neither a handshake nor a heartbeat.
    fn relay(&mut self, mut message: ServerMessage, out: &mut Vec<Action>) {
        match reply_request(&message) {
            None => self.emit(message, Audience::All, out),
            Some(wire) => {
                if let Some(pending) = self.pending.remove(&wire) {
                    set_server_request(&mut message, pending.page_request);
                    self.emit(message, Audience::Page(pending.addr), out);
                } else if let Some(index) = self.statuses.iter().position(|s| s.wire == wire) {
                    // The service refused one of the host's own `GetStatus`.
                    self.statuses.remove(index);
                    self.stats.statuses_refused = self.stats.statuses_refused.saturating_add(1);
                } else {
                    self.stats.unsolicited_replies = self.stats.unsolicited_replies.saturating_add(1);
                }
            }
        }
    }

    fn emit(&mut self, message: ServerMessage, to: Audience, out: &mut Vec<Action>) {
        self.stats.relayed = self.stats.relayed.saturating_add(1);
        out.push(Action::Event(HostEvent::Message { message, to }));
    }

    /// Sends a `GetStatus`; returns its wire id, or `None` when the link was
    /// closed because no challenge could be made.
    fn send_status(&mut self, now: u64, challenges: &mut Challenges<'_>, out: &mut Vec<Action>) -> Option<u64> {
        let Some(challenge) = challenges() else {
            self.close(Failure::random_failed(), out);
            return None;
        };
        let wire = self.take_wire();
        self.statuses.push_back(OutstandingStatus { wire, challenge: challenge.clone(), sent_ms: now });
        while self.statuses.len() > MAX_OUTSTANDING_STATUS {
            self.statuses.pop_front();
        }
        self.next_status_ms = now.saturating_add(STATUS_INTERVAL_MS);
        self.last_status_ms = Some(now);
        self.stats.statuses_sent = self.stats.statuses_sent.saturating_add(1);
        out.push(Action::Send(ClientMessage::GetStatus { request: wire, challenge }));
        Some(wire)
    }

    fn push_verdict(&mut self, now: u64, force: bool, out: &mut Vec<Action>) {
        let verdict = self.verdict(now);
        let due = match self.last_verdict {
            None => true,
            Some((last, at)) => {
                force
                    || last.fresh != verdict.fresh
                    || last.reason != verdict.reason
                    || now.saturating_sub(at) >= VERDICT_REPEAT_MS
            }
        };
        if due {
            self.last_verdict = Some((verdict, now));
            out.push(Action::Event(HostEvent::Fresh(verdict)));
        }
    }

    fn close(&mut self, failure: Failure, out: &mut Vec<Action>) {
        self.phase = Phase::Closing;
        out.push(Action::Close(failure));
    }

    fn take_wire(&mut self) -> u64 {
        let wire = self.next_wire;
        self.next_wire = if wire >= MAX_SAFE_JSON_INT { 1 } else { wire + 1 };
        wire
    }
}

/// The request a reply answers, for the replies that carry one.
fn reply_request(message: &ServerMessage) -> Option<u64> {
    match message {
        ServerMessage::Status { request, .. }
        | ServerMessage::Events { request, .. }
        | ServerMessage::Activity { request, .. }
        | ServerMessage::Apps { request, .. }
        | ServerMessage::Rules { request, .. }
        | ServerMessage::Sessions { request, .. }
        | ServerMessage::DecisionResult { request, .. } => Some(*request),
        ServerMessage::Error { request, .. } => *request,
        ServerMessage::Welcome { .. }
        | ServerMessage::Heartbeat { .. }
        | ServerMessage::Event { .. }
        | ServerMessage::Prompt { .. }
        | ServerMessage::PromptClosed { .. } => None,
    }
}

fn set_server_request(message: &mut ServerMessage, value: u64) {
    match message {
        ServerMessage::Status { request, .. }
        | ServerMessage::Events { request, .. }
        | ServerMessage::Activity { request, .. }
        | ServerMessage::Apps { request, .. }
        | ServerMessage::Rules { request, .. }
        | ServerMessage::Sessions { request, .. }
        | ServerMessage::DecisionResult { request, .. } => *request = value,
        ServerMessage::Error { request, .. } => *request = Some(value),
        ServerMessage::Welcome { .. }
        | ServerMessage::Heartbeat { .. }
        | ServerMessage::Event { .. }
        | ServerMessage::Prompt { .. }
        | ServerMessage::PromptClosed { .. } => {}
    }
}

fn set_client_request(message: &mut ClientMessage, value: u64) {
    match message {
        ClientMessage::GetStatus { request, .. }
        | ClientMessage::GetEvents { request, .. }
        | ClientMessage::GetActivity { request, .. }
        | ClientMessage::GetApps { request }
        | ClientMessage::GetRules { request, .. }
        | ClientMessage::GetSessions { request }
        | ClientMessage::Decide { request, .. }
        | ClientMessage::RevokeRule { request, .. } => *request = value,
        ClientMessage::Hello { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::PageId;
    use r13_model::{AppSummary, BootId, EventFilter, Heartbeat, IpcError, JournalRecord, Mode, RecordBody, Timestamp};

    const MAIN: PageAddr = PageAddr { page: PageId::Main, epoch: 1 };
    const POPUP: PageAddr = PageAddr { page: PageId::Popup, epoch: 1 };

    fn hb(generation: u64, beat: u64) -> Heartbeat {
        Heartbeat {
            generation,
            beat,
            utc_ms: 1_796_515_200_000,
            boot: BootId("boot-a".to_string()),
            journal_seq: 1,
            journal_head: "0".repeat(64),
            policy_version: 1,
            mode: Mode::Ask,
            sources: Vec::new(),
            capabilities: Vec::new(),
            os_security: Default::default(),
        }
    }

    fn welcome(challenge: &str, beat: u64) -> ServerMessage {
        ServerMessage::Welcome {
            protocol: PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            challenge: challenge.to_string(),
            heartbeat: hb(7, beat),
            session: 1,
            dev_mode: true,
        }
    }

    fn event(seq: u64) -> ServerMessage {
        ServerMessage::Event {
            record: JournalRecord {
                schema: r13_model::JOURNAL_SCHEMA,
                seq,
                boot: BootId("boot-a".to_string()),
                generation: 7,
                at: Timestamp::new(1_796_515_200_000, 1),
                policy_version: 1,
                body: RecordBody::ServiceStop { reason: "test".to_string() },
                prev: "0".repeat(64),
                hash: "0".repeat(64),
            },
        }
    }

    /// A `Status` without a digest or counters.
    fn status(request: u64, challenge: &str, heartbeat: r13_model::Heartbeat) -> ServerMessage {
        ServerMessage::Status {
            request,
            challenge: challenge.to_string(),
            heartbeat,
            digest_pending: 0,
            counters: None,
        }
    }

    /// Challenges c-1, c-2, …
    struct Source(u32);

    impl Source {
        fn next(&mut self) -> Option<String> {
            self.0 += 1;
            Some(format!("c-{}", self.0))
        }
    }

    struct Harness {
        core: LinkCore,
        source: Source,
    }

    impl Harness {
        /// A core with a verified Welcome at t = 1000 (challenge c-1, beat 1).
        fn connected() -> Self {
            let mut harness = Self { core: LinkCore::new(FreshnessConfig::default()), source: Source(0) };
            let hello = harness.core.start(0, harness.source.next());
            assert_eq!(hello, vec![Action::Send(ClientMessage::Hello { protocol: 1, challenge: "c-1".to_string() })]);
            let out = harness.message(welcome("c-1", 1), 1_000);
            assert_eq!(out.len(), 3, "{out:?}");
            harness
        }

        fn message(&mut self, message: ServerMessage, now: u64) -> Vec<Action> {
            let source = &mut self.source;
            self.core.on_message(message, now, &mut || source.next())
        }

        fn tick(&mut self, now: u64) -> Vec<Action> {
            let source = &mut self.source;
            self.core.tick(now, &mut || source.next())
        }

        fn status_now(&mut self, now: u64) -> Vec<Action> {
            let source = &mut self.source;
            self.core.status_now(now, &mut || source.next())
        }
    }

    fn fresh(reason: LinkFreshness, age_ms: Option<u64>) -> Action {
        Action::Event(HostEvent::Fresh(LinkSummary { fresh: reason == LinkFreshness::Ok, reason, age_ms }))
    }

    fn to_all(message: ServerMessage) -> Action {
        Action::Event(HostEvent::Message { message, to: Audience::All })
    }

    fn closed(out: &[Action]) -> Option<&Failure> {
        match out.last() {
            Some(Action::Close(failure)) => Some(failure),
            _ => None,
        }
    }

    fn sent_status(out: &[Action]) -> (u64, String) {
        out.iter()
            .find_map(|action| match action {
                Action::Send(ClientMessage::GetStatus { request, challenge }) => Some((*request, challenge.clone())),
                _ => None,
            })
            .expect("a GetStatus was sent")
    }

    #[test]
    fn a_verified_welcome_connects_and_is_relayed() {
        let mut core = LinkCore::new(FreshnessConfig::default());
        assert_eq!(core.verdict(0), DISCONNECTED);
        let mut source = Source(0);
        core.start(0, source.next());
        assert!(!core.is_connected());
        let out = core.on_message(welcome("c-1", 1), 1_000, &mut || source.next());
        assert_eq!(
            out,
            vec![
                Action::Event(HostEvent::Link(LinkUpdate::new(LinkState::Connected, None))),
                to_all(welcome("c-1", 1)),
                fresh(LinkFreshness::Ok, Some(0)),
            ]
        );
        assert!(core.is_connected());
    }

    #[test]
    fn the_first_message_must_be_a_matching_welcome() {
        let cases: Vec<(ServerMessage, Failure)> = vec![
            (welcome("c-9", 1), Failure::untrusted("link.challenge_mismatch")),
            (
                ServerMessage::Welcome {
                    protocol: 2,
                    service_version: "9".to_string(),
                    challenge: "c-1".to_string(),
                    heartbeat: hb(7, 1),
                    session: 1,
                    dev_mode: false,
                },
                Failure::mismatch("service 2, interface 1"),
            ),
            (
                ServerMessage::Welcome {
                    protocol: 1,
                    service_version: "9".to_string(),
                    challenge: "c-1".to_string(),
                    heartbeat: hb(0, 1),
                    session: 1,
                    dev_mode: false,
                },
                Failure::untrusted("link.unverified_generation"),
            ),
            (ServerMessage::Heartbeat { heartbeat: hb(7, 1) }, Failure::untrusted("link.no_handshake")),
            (event(1), Failure::untrusted("link.no_handshake")),
            (
                ServerMessage::Error {
                    request: None,
                    error: IpcError { code: IpcErrorCode::UnsupportedProtocol, message: String::new() },
                },
                Failure::mismatch("service refused interface 1"),
            ),
            (
                ServerMessage::Error {
                    request: None,
                    error: IpcError { code: IpcErrorCode::Unauthorized, message: String::new() },
                },
                Failure::lost("link.refused.unauthorized"),
            ),
        ];
        for (message, expected) in cases {
            let mut core = LinkCore::new(FreshnessConfig::default());
            let mut source = Source(0);
            core.start(0, source.next());
            let out = core.on_message(message.clone(), 10, &mut || source.next());
            assert_eq!(out, vec![Action::Close(expected.clone())], "{message:?}");
            assert!(!core.is_connected());
            // Nothing is processed until the connection is closed.
            assert!(core.on_message(welcome("c-1", 2), 20, &mut || source.next()).is_empty());
            assert!(core.on_closed().is_empty());
        }
    }

    #[test]
    fn no_welcome_in_time_is_lost() {
        let mut core = LinkCore::new(FreshnessConfig::default());
        let mut source = Source(0);
        core.start(100, source.next());
        let waiting = core.tick(100 + HANDSHAKE_TIMEOUT_MS, &mut || source.next());
        assert_eq!(waiting, vec![fresh(LinkFreshness::Disconnected, None)], "only the verdict while waiting");
        let out = core.tick(100 + HANDSHAKE_TIMEOUT_MS + 1, &mut || source.next());
        assert_eq!(out, vec![Action::Close(Failure::lost("link.no_welcome"))]);
    }

    #[test]
    fn random_failure_closes_the_link() {
        let mut core = LinkCore::new(FreshnessConfig::default());
        assert_eq!(core.start(0, None), vec![Action::Close(Failure::lost("link.random_failed"))]);

        let mut harness = Harness::connected();
        let out = harness.core.tick(1_000 + STATUS_INTERVAL_MS, &mut || None);
        assert_eq!(closed(&out), Some(&Failure::lost("link.random_failed")));
    }

    #[test]
    fn periodic_status_is_verified_and_relayed_with_request_zero() {
        let mut harness = Harness::connected();
        assert!(harness.tick(1_000 + STATUS_INTERVAL_MS - 1).iter().all(|a| !matches!(a, Action::Send(_))));
        let out = harness.tick(1_000 + STATUS_INTERVAL_MS);
        let (wire, challenge) = sent_status(&out);
        assert_eq!(challenge, "c-2");
        // The relayed status keeps what the service said besides the beat.
        let counters = r13_model::ServiceCounters { prompts_refused: 2, ..r13_model::ServiceCounters::default() };
        let reply = ServerMessage::Status {
            request: wire,
            challenge: "c-2".to_string(),
            heartbeat: hb(7, 2),
            digest_pending: 3,
            counters: Some(counters),
        };
        let out = harness.message(reply, 5_100);
        let relayed = ServerMessage::Status {
            request: 0,
            challenge: "c-2".to_string(),
            heartbeat: hb(7, 2),
            digest_pending: 3,
            counters: Some(counters),
        };
        assert_eq!(out[0], to_all(relayed));
        assert_eq!(
            harness.core.verdict(5_100),
            LinkSummary { fresh: true, reason: LinkFreshness::Ok, age_ms: Some(0) }
        );
    }

    #[test]
    fn a_status_that_fails_any_check_makes_the_link_untrusted() {
        // Wrong challenge.
        let mut harness = Harness::connected();
        let (wire, _) = sent_status(&harness.status_now(2_000));
        let out = harness.message(status(wire, "other", hb(7, 2)), 2_100);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.challenge_mismatch"))]);

        // A status nobody asked for.
        let mut harness = Harness::connected();
        let out = harness.message(status(99, "c-1", hb(7, 2)), 2_000);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.challenge_mismatch"))]);

        // The right challenge with an old beat is a replay.
        let mut harness = Harness::connected();
        let (wire, challenge) = sent_status(&harness.status_now(2_000));
        let out = harness.message(status(wire, &challenge, hb(7, 1)), 2_100);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.replay"))]);

        // A second Welcome.
        let mut harness = Harness::connected();
        let out = harness.message(welcome("c-1", 5), 2_000);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.challenge_mismatch"))]);
    }

    #[test]
    fn an_unanswered_status_turns_the_verdict_to_challenge_failed() {
        let mut harness = Harness::connected();
        // Heartbeats keep coming, so the guard alone would say fresh.
        let (wire, challenge) = sent_status(&harness.status_now(2_000));
        harness.message(ServerMessage::Heartbeat { heartbeat: hb(7, 2) }, 4_000);
        assert!(harness.core.verdict(2_000 + STATUS_REPLY_TIMEOUT_MS).fresh);
        let late = harness.core.verdict(2_000 + STATUS_REPLY_TIMEOUT_MS + 1);
        assert_eq!(late.reason, LinkFreshness::ChallengeFailed);
        assert!(!late.fresh);
        assert_eq!(late.age_ms, Some(1_001));
        let out = harness.tick(5_001);
        assert!(out.contains(&fresh(LinkFreshness::ChallengeFailed, Some(1_001))), "{out:?}");
        // A late but correct answer restores it.
        let out = harness.message(status(wire, &challenge, hb(7, 3)), 5_100);
        assert!(out.contains(&fresh(LinkFreshness::Ok, Some(0))), "{out:?}");
    }

    #[test]
    fn silence_is_stale_before_anything_else() {
        let mut harness = Harness::connected();
        harness.status_now(2_000);
        // Both the heartbeat and the status are overdue: the guard decides.
        let verdict = harness.core.verdict(1_000 + 5_001);
        assert_eq!(verdict, LinkSummary { fresh: false, reason: LinkFreshness::StaleHeartbeat, age_ms: Some(5_001) });
    }

    #[test]
    fn heartbeats_are_relayed_only_when_accepted() {
        let mut harness = Harness::connected();
        let out = harness.message(ServerMessage::Heartbeat { heartbeat: hb(7, 2) }, 1_500);
        assert_eq!(out, vec![to_all(ServerMessage::Heartbeat { heartbeat: hb(7, 2) })]);
        let out = harness.message(ServerMessage::Heartbeat { heartbeat: hb(7, 2) }, 1_600);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.replay"))]);
    }

    #[test]
    fn a_generation_change_is_verified_and_holds_messages_meanwhile() {
        let mut harness = Harness::connected();
        let out = harness.message(ServerMessage::Heartbeat { heartbeat: hb(8, 1) }, 2_000);
        let (wire, challenge) = sent_status(&out);
        assert!(out.contains(&fresh(LinkFreshness::GenerationChanged, Some(1_000))), "{out:?}");
        assert!(out.iter().all(|a| !matches!(a, Action::Event(HostEvent::Message { .. }))), "nothing relayed");

        // Pushed messages wait; heartbeats are dropped.
        assert!(harness.message(event(5), 2_100).is_empty());
        assert!(harness.message(ServerMessage::Heartbeat { heartbeat: hb(8, 2) }, 2_200).is_empty());
        assert!(harness.status_now(2_300).is_empty(), "no second status during the check");

        let out = harness.message(status(wire, &challenge, hb(8, 3)), 2_400);
        assert_eq!(out, vec![to_all(status(0, "c-2", hb(8, 3))), to_all(event(5)), fresh(LinkFreshness::Ok, Some(0)),]);
        // The new generation's heartbeats are accepted from here on.
        assert_eq!(harness.message(ServerMessage::Heartbeat { heartbeat: hb(8, 4) }, 2_500).len(), 1);
    }

    #[test]
    fn an_unconfirmed_generation_change_is_untrusted() {
        let mut harness = Harness::connected();
        harness.message(ServerMessage::Heartbeat { heartbeat: hb(8, 1) }, 2_000);
        assert!(closed(&harness.tick(2_000 + GENERATION_CHECK_TIMEOUT_MS)).is_none());
        let out = harness.tick(2_000 + GENERATION_CHECK_TIMEOUT_MS + 1);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.unverified_generation"))]);
    }

    #[test]
    fn held_messages_are_capped() {
        let mut harness = Harness::connected();
        harness.message(ServerMessage::Heartbeat { heartbeat: hb(8, 1) }, 2_000);
        for seq in 0..MAX_HELD_MESSAGES as u64 {
            assert!(harness.message(event(seq + 1), 2_001).is_empty());
        }
        let out = harness.message(event(9_999), 2_002);
        assert_eq!(out, vec![Action::Close(Failure::lost("link.held_overflow"))]);
    }

    #[test]
    fn replies_go_to_the_page_that_asked_with_its_own_id() {
        let mut harness = Harness::connected();
        let out = harness.core.on_page_request(MAIN, 7, ClientMessage::GetApps { request: 7 }, 1_100);
        let Action::Send(ClientMessage::GetApps { request: main_wire }) = out[0] else { panic!("{out:?}") };
        let out = harness.core.on_page_request(POPUP, 7, ClientMessage::GetApps { request: 7 }, 1_100);
        let Action::Send(ClientMessage::GetApps { request: popup_wire }) = out[0] else { panic!("{out:?}") };
        assert_ne!(main_wire, popup_wire, "two pages using the same id get different wire ids");
        assert_eq!(harness.core.pending_requests(), 2);

        let out = harness
            .message(ServerMessage::Apps { request: popup_wire, apps: Vec::<AppSummary>::new(), total: 0 }, 1_200);
        assert_eq!(
            out,
            vec![Action::Event(HostEvent::Message {
                message: ServerMessage::Apps { request: 7, apps: Vec::new(), total: 0 },
                to: Audience::Page(POPUP),
            })]
        );
        let refused = ServerMessage::Error {
            request: Some(main_wire),
            error: IpcError { code: IpcErrorCode::RateLimited, message: "slow down".to_string() },
        };
        let out = harness.message(refused, 1_300);
        let Action::Event(HostEvent::Message { message: ServerMessage::Error { request, .. }, to }) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!((*request, *to), (Some(7), Audience::Page(MAIN)));
        assert_eq!(harness.core.pending_requests(), 0);

        // A reply nobody waits for is dropped and counted.
        assert!(
            harness.message(ServerMessage::Apps { request: main_wire, apps: Vec::new(), total: 0 }, 1_400).is_empty()
        );
        assert_eq!(harness.core.stats().unsolicited_replies, 1);
        // Pushed messages and errors without a request go to every page.
        assert_eq!(harness.message(event(3), 1_500), vec![to_all(event(3))]);
    }

    #[test]
    fn paged_and_counted_replies_are_relayed_unchanged_but_for_the_id() {
        let mut harness = Harness::connected();
        let after = Some(r13_model::RuleId(41));
        let out =
            harness.core.on_page_request(MAIN, 21, ClientMessage::GetRules { request: 21, after, limit: 0 }, 1_100);
        // The host does not judge values: a limit of 0 goes to the service,
        // which answers it with `invalid_request`.
        let Action::Send(ClientMessage::GetRules { request: rules_wire, after: sent_after, limit: 0 }) = out[0] else {
            panic!("{out:?}")
        };
        assert_eq!(sent_after, after);
        let out = harness.core.on_page_request(POPUP, 22, ClientMessage::GetApps { request: 22 }, 1_100);
        let Action::Send(ClientMessage::GetApps { request: apps_wire }) = out[0] else { panic!("{out:?}") };

        let rules = |request, more| ServerMessage::Rules {
            request,
            policy_version: 9,
            mode: Mode::Ask,
            rules: Vec::new(),
            more,
        };
        let out = harness.message(rules(rules_wire, true), 1_200);
        assert_eq!(out, vec![Action::Event(HostEvent::Message { message: rules(21, true), to: Audience::Page(MAIN) })]);
        let out = harness.message(ServerMessage::Apps { request: apps_wire, apps: Vec::new(), total: 1_234 }, 1_300);
        assert_eq!(
            out,
            vec![Action::Event(HostEvent::Message {
                message: ServerMessage::Apps { request: 22, apps: Vec::new(), total: 1_234 },
                to: Audience::Page(POPUP),
            })]
        );
    }

    #[test]
    fn prompts_are_relayed_to_every_page_unchanged() {
        let mut harness = Harness::connected();
        let mut prompt = crate::testing::sample_prompt();
        prompt.withheld = vec![r13_model::WithheldOffer {
            capability: r13_model::Capability::Net,
            decision: r13_model::Decision::Deny,
            reason: r13_model::reason::WFP_ENGINE_UNAVAILABLE.to_string(),
        }];
        let first = ServerMessage::Prompt { prompt: prompt.clone() };
        assert_eq!(harness.message(first.clone(), 1_100), vec![to_all(first)]);
        // The same seq again (a replacement) is relayed too; the feed replaces it.
        let replacement = ServerMessage::Prompt { prompt: r13_model::Prompt { nonce: "n-0002".to_string(), ..prompt } };
        assert_eq!(harness.message(replacement.clone(), 1_200), vec![to_all(replacement)]);
    }

    #[test]
    fn wire_ids_skip_the_hosts_own_statuses() {
        let mut harness = Harness::connected();
        let (status_wire, _) = sent_status(&harness.status_now(2_000));
        let out = harness.core.on_page_request(
            MAIN,
            1,
            ClientMessage::GetRules { request: 1, after: None, limit: 10 },
            2_000,
        );
        let Action::Send(ClientMessage::GetRules { request: page_wire, .. }) = out[0] else { panic!("{out:?}") };
        assert_ne!(status_wire, page_wire);
        // An error answering the host's status is not relayed to any page.
        let refused = ServerMessage::Error {
            request: Some(status_wire),
            error: IpcError { code: IpcErrorCode::RateLimited, message: String::new() },
        };
        assert!(harness.message(refused, 2_100).is_empty());
        assert_eq!(harness.core.stats().statuses_refused, 1);
    }

    #[test]
    fn page_requests_are_refused_when_they_cannot_be_sent() {
        let refusal = |out: Vec<Action>| match out.as_slice() {
            [Action::Event(HostEvent::Message { message: ServerMessage::Error { request, error }, to })] => {
                (*request, error.code, *to)
            }
            other => panic!("{other:?}"),
        };
        let get_status = |request| ClientMessage::GetStatus { request, challenge: "chosen-by-page".to_string() };
        // Not connected: before any connection, and while waiting for Welcome.
        let mut core = LinkCore::new(FreshnessConfig::default());
        let out = core.on_page_request(MAIN, 3, ClientMessage::GetApps { request: 3 }, 0);
        assert_eq!(refusal(out), (Some(3), IpcErrorCode::Unavailable, Audience::Page(MAIN)));
        // A host-owned type is the page's error whatever the link does.
        let out = core.on_page_request(MAIN, 5, get_status(5), 0);
        assert_eq!(refusal(out), (Some(5), IpcErrorCode::BadFrame, Audience::Page(MAIN)));
        core.start(0, Some("c-1".to_string()));
        let out = core.on_page_request(POPUP, 6, ClientMessage::GetSessions { request: 6 }, 10);
        assert_eq!(refusal(out), (Some(6), IpcErrorCode::Unavailable, Audience::Page(POPUP)));

        let mut harness = Harness::connected();
        // Host-owned types, even if they got this far.
        let out = harness.core.on_page_request(MAIN, 4, get_status(4), 1_100);
        assert_eq!(refusal(out), (Some(4), IpcErrorCode::BadFrame, Audience::Page(MAIN)));
        let out =
            harness.core.on_page_request(MAIN, 8, ClientMessage::Hello { protocol: 1, challenge: "x".into() }, 1_100);
        assert_eq!(refusal(out), (Some(8), IpcErrorCode::BadFrame, Audience::Page(MAIN)));

        // The cap on requests in flight.
        for id in 1..=MAX_PENDING_REQUESTS as u64 {
            let out = harness.core.on_page_request(MAIN, id, ClientMessage::GetSessions { request: id }, 1_100);
            assert!(matches!(out[0], Action::Send(_)));
        }
        let out = harness.core.on_page_request(MAIN, 9_999, ClientMessage::GetSessions { request: 9_999 }, 1_100);
        let Action::Event(HostEvent::Message { message: ServerMessage::Error { error, .. }, .. }) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!(error.message, TOO_MANY_REQUESTS_TEXT);
        assert_eq!(refusal(out), (Some(9_999), IpcErrorCode::Unavailable, Audience::Page(MAIN)));
        assert_eq!(harness.core.pending_requests(), MAX_PENDING_REQUESTS, "the refused one is not pending");
        // Requests without a reply expire, which frees the cap.
        harness.tick(1_100 + PENDING_REQUEST_TTL_MS);
        assert_eq!(harness.core.pending_requests(), MAX_PENDING_REQUESTS);
        harness.tick(1_101 + PENDING_REQUEST_TTL_MS);
        assert_eq!(harness.core.pending_requests(), 0);
        assert_eq!(harness.core.stats().expired_requests, MAX_PENDING_REQUESTS as u64);
    }

    #[test]
    fn closing_answers_every_request_in_flight() {
        let mut harness = Harness::connected();
        let filter = EventFilter::default();
        harness.core.on_page_request(
            MAIN,
            11,
            ClientMessage::GetEvents { request: 11, before_seq: None, limit: 5, filter },
            1_100,
        );
        harness.core.on_page_request(POPUP, 12, ClientMessage::GetRules { request: 12, after: None, limit: 10 }, 1_100);
        let out = harness.core.on_closed();
        assert_eq!(out.len(), 2);
        for action in &out {
            let Action::Event(HostEvent::Message { message: ServerMessage::Error { request, error }, to }) = action
            else {
                panic!("{action:?}")
            };
            assert_eq!(error.code, IpcErrorCode::Unavailable);
            assert_eq!(error.message, LINK_LOST_TEXT);
            assert!(matches!((request, to), (Some(11), Audience::Page(MAIN)) | (Some(12), Audience::Page(POPUP))));
        }
        assert!(!harness.core.is_connected());
        assert_eq!(harness.core.verdict(2_000), DISCONNECTED);

        // The next connection starts over, and the service identity is kept:
        // a Welcome with an older beat is accepted on a new connection.
        let mut source = Source(10);
        harness.core.start(3_000, source.next());
        let out = harness.core.on_message(welcome("c-11", 1), 3_100, &mut || source.next());
        assert_eq!(out.len(), 3, "{out:?}");
    }

    #[test]
    fn the_verdict_is_pushed_on_change_and_every_second() {
        let mut harness = Harness::connected();
        let pushes = |out: &[Action]| out.iter().filter(|a| matches!(a, Action::Event(HostEvent::Fresh(_)))).count();
        assert_eq!(pushes(&harness.tick(1_250)), 0);
        assert_eq!(pushes(&harness.tick(1_699)), 0);
        assert_eq!(pushes(&harness.tick(1_700)), 1, "700 ms after the last push");
        assert_eq!(pushes(&harness.tick(1_950)), 0);
        assert_eq!(pushes(&harness.tick(2_450)), 1);
        // The change to stale is pushed at once.
        let out = harness.tick(1_000 + 5_001);
        assert!(out.contains(&fresh(LinkFreshness::StaleHeartbeat, Some(5_001))), "{out:?}");
    }

    #[test]
    fn unreadable_frames() {
        let mut core = LinkCore::new(FreshnessConfig::default());
        let mut source = Source(0);
        core.start(0, source.next());
        assert_eq!(core.on_undecodable(), vec![Action::Close(Failure::mismatch("unreadable welcome, interface 1"))]);

        let mut harness = Harness::connected();
        for _ in 0..MAX_UNDECODABLE_FRAMES {
            assert!(harness.core.on_undecodable().is_empty());
        }
        assert_eq!(harness.core.on_undecodable(), vec![Action::Close(Failure::lost("link.undecodable_frames"))]);
    }

    #[test]
    fn outstanding_statuses_are_capped() {
        let mut harness = Harness::connected();
        let mut sent = Vec::new();
        for step in 0..=MAX_OUTSTANDING_STATUS as u64 {
            sent.push(sent_status(&harness.status_now(2_000 + step * STATUS_MIN_GAP_MS)));
        }
        // The oldest was forgotten: its late answer is a mismatch.
        let (wire, challenge) = sent[0].clone();
        let out = harness.message(status(wire, &challenge, hb(7, 2)), 5_000);
        assert_eq!(out, vec![Action::Close(Failure::untrusted("link.challenge_mismatch"))]);
    }

    #[test]
    fn status_on_demand_is_rate_limited() {
        let mut harness = Harness::connected();
        assert_eq!(harness.status_now(2_000).len(), 1);
        assert!(harness.status_now(2_000 + STATUS_MIN_GAP_MS - 1).is_empty());
        assert_eq!(harness.status_now(2_000 + STATUS_MIN_GAP_MS).len(), 1);
    }

    #[test]
    fn wire_ids_wrap_within_the_safe_range() {
        let mut core = LinkCore::new(FreshnessConfig::default());
        core.next_wire = MAX_SAFE_JSON_INT;
        assert_eq!(core.take_wire(), MAX_SAFE_JSON_INT);
        assert_eq!(core.take_wire(), 1);
    }
}
