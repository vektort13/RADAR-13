//! Pipe clients: who they are, what they may do, how fast they may ask.
//!
//! # What a client may do
//!
//! | client | may send | receives pushed |
//! |---|---|---|
//! | not yet greeted | `Hello` only | nothing |
//! | AppContainer token, or integrity below medium | `Hello`, `GetStatus` | heartbeats |
//! | any other token | every message | heartbeats, events and prompts it may see |
//!
//! "May see" is the visibility rule of [`super::history::Scope`]: the
//! client's own session plus system records; an elevated administrator
//! ([`r13_winsec::TokenInfo::elevated`]) sees everything.
//!
//! # Rate limit
//!
//! Each client has a token bucket of [`CLIENT_BURST`] = 64 messages,
//! refilled at [`CLIENT_REFILL_PER_SEC`] = 16 per second on the monotonic
//! clock. A message without a token is answered with `RateLimited` and not
//! processed. The UI sends a handful of requests per user action and one
//! status request per second; 16 per second leaves room for a burst of
//! paging.
//!
//! # Back-pressure
//!
//! The runtime reports the length of each client's outbound queue
//! ([`super::io::Input::ClientBacklog`]). Above [`MAX_BACKLOG_FRAMES`] =
//! 1 024 frames or [`MAX_BACKLOG_BYTES`] = 16 MiB the client is disconnected:
//! a client that does not read never makes the core wait and never makes the
//! runtime buffer without bound.
//!
//! # Hello deadline
//!
//! A client has [`HELLO_TIMEOUT_MS`] = 10 s on the monotonic clock, from its
//! `ClientConnected`, to have a `Hello` accepted. A client that has not been
//! greeted by then is disconnected at the next tick
//! ([`super::io::DisconnectReason::HelloTimeout`]; ticks come once a second,
//! so the deadline is enforced between 10 and about 11 s). Messages other
//! than an accepted `Hello` (refused hellos, other requests, frames that do
//! not decode) do not extend the deadline. Why: a pipe instance is held for
//! as long as its connection exists, and the instances are capped (8 per
//! pipe, one of them listening), so silent connections would otherwise lock
//! every other client out. 10 s is far above what a real client needs (the
//! UI and `ctl` send `Hello` as their first frame, within milliseconds of
//! connecting) and short enough that a few silent connections only delay
//! others briefly. What it does not prevent: a client that sends `Hello` and
//! then nothing holds its instance like any idle, greeted client (the UI does
//! exactly that between requests).
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | clients | [`MAX_CLIENTS`] = 64 | a further client is disconnected at once |
//! | challenge echoed | [`MAX_CHALLENGE_BYTES`] = 256 bytes | the message is refused with `BadFrame` |
//! | time to a greeting | [`HELLO_TIMEOUT_MS`] = 10 s | the client is disconnected at the next tick |

use std::collections::BTreeMap;

use r13_model::Actor;
use r13_winsec::TokenInfo;
use r13_winsec::token::CommandRefusal;

use super::history::Viewer;
use super::io::ClientId;

/// Largest number of connected clients.
pub const MAX_CLIENTS: usize = 64;
/// Messages a client may send in a burst.
pub const CLIENT_BURST: u64 = 64;
/// Messages a client may send per second on average.
pub const CLIENT_REFILL_PER_SEC: u64 = 16;
/// Largest outbound queue in frames before the client is disconnected.
pub const MAX_BACKLOG_FRAMES: u32 = 1_024;
/// Largest outbound queue in bytes before the client is disconnected.
pub const MAX_BACKLOG_BYTES: u64 = 16 * 1024 * 1024;
/// Longest challenge the service echoes.
pub const MAX_CHALLENGE_BYTES: usize = 256;
/// Time a client has, from its connection, to have a `Hello` accepted
/// (module documentation, *Hello deadline*).
pub const HELLO_TIMEOUT_MS: u64 = 10_000;

const SCALE: u64 = 1_000;
const NS_PER_MS: u64 = 1_000_000;

/// One connected client.
#[derive(Clone, Debug)]
pub struct Client {
    /// The principal, from the token.
    pub actor: Actor,
    /// Why the client may only read its status, if it may.
    pub refusal: Option<CommandRefusal>,
    /// `Hello` was accepted.
    pub greeted: bool,
    tokens: u64,
    refilled_mono_ns: u64,
    connected_mono_ns: u64,
}

impl Client {
    /// What the client may see.
    pub fn viewer(&self) -> Viewer {
        Viewer { session: self.actor.session, admin: self.actor.elevated }
    }

    /// Whether the client may receive events and prompts and send commands.
    pub fn may_command(&self) -> bool {
        self.refusal.is_none()
    }

    /// Whether events and prompts are pushed to the client.
    pub fn receives_events(&self) -> bool {
        self.greeted && self.may_command()
    }

    /// Takes one message token.
    fn take_token(&mut self, now_mono_ns: u64) -> bool {
        let elapsed_ms = now_mono_ns.saturating_sub(self.refilled_mono_ns) / 1_000_000;
        if elapsed_ms > 0 {
            self.tokens =
                self.tokens.saturating_add(elapsed_ms.saturating_mul(CLIENT_REFILL_PER_SEC)).min(CLIENT_BURST * SCALE);
            self.refilled_mono_ns = now_mono_ns;
        }
        if self.tokens >= SCALE {
            self.tokens -= SCALE;
            true
        } else {
            false
        }
    }
}

/// What [`Clients::connect`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The client is registered.
    Admitted,
    /// [`MAX_CLIENTS`] are connected.
    Full,
    /// The id is in use.
    Duplicate,
}

/// The connected clients.
#[derive(Clone, Debug, Default)]
pub struct Clients {
    map: BTreeMap<ClientId, Client>,
}

impl Clients {
    /// No clients.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a client.
    pub fn connect(&mut self, id: ClientId, token: &TokenInfo, now_mono_ns: u64) -> Admission {
        if self.map.contains_key(&id) {
            return Admission::Duplicate;
        }
        if self.map.len() >= MAX_CLIENTS {
            return Admission::Full;
        }
        self.map.insert(
            id,
            Client {
                actor: token.to_actor(),
                refusal: token.command_refusal(),
                greeted: false,
                tokens: CLIENT_BURST * SCALE,
                refilled_mono_ns: now_mono_ns,
                connected_mono_ns: now_mono_ns,
            },
        );
        Admission::Admitted
    }

    /// The clients that are not greeted [`HELLO_TIMEOUT_MS`] or longer after
    /// they connected, in id order (module documentation, *Hello deadline*).
    pub fn hello_overdue(&self, now_mono_ns: u64) -> Vec<ClientId> {
        let limit = HELLO_TIMEOUT_MS * NS_PER_MS;
        self.map
            .iter()
            .filter(|(_, client)| !client.greeted && now_mono_ns.saturating_sub(client.connected_mono_ns) >= limit)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Forgets a client; returns whether it was known.
    pub fn remove(&mut self, id: ClientId) -> bool {
        self.map.remove(&id).is_some()
    }

    /// A client.
    pub fn get(&self, id: ClientId) -> Option<&Client> {
        self.map.get(&id)
    }

    /// A client, mutable.
    pub fn get_mut(&mut self, id: ClientId) -> Option<&mut Client> {
        self.map.get_mut(&id)
    }

    /// Takes a message token of a client; `false` when it has none (or is unknown).
    pub fn take_token(&mut self, id: ClientId, now_mono_ns: u64) -> bool {
        self.map.get_mut(&id).is_some_and(|client| client.take_token(now_mono_ns))
    }

    /// Every client, in id order.
    pub fn iter(&self) -> impl Iterator<Item = (ClientId, &Client)> {
        self.map.iter().map(|(id, client)| (*id, client))
    }

    /// Number of clients.
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// Whether a backlog report means the client must be disconnected.
pub const fn backlog_too_long(queued_frames: u32, queued_bytes: u64) -> bool {
    queued_frames > MAX_BACKLOG_FRAMES || queued_bytes > MAX_BACKLOG_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_winsec::token::{INTEGRITY_LOW, INTEGRITY_MEDIUM};

    const MS: u64 = 1_000_000;

    fn token(session: u32, integrity_rid: u32, is_app_container: bool) -> TokenInfo {
        TokenInfo {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            logon_sid: None,
            session,
            elevated: false,
            integrity_rid,
            is_system: false,
            is_app_container,
        }
    }

    #[test]
    fn restricted_tokens_may_not_command() {
        let mut clients = Clients::new();
        clients.connect(ClientId(1), &token(1, INTEGRITY_MEDIUM, false), 0);
        clients.connect(ClientId(2), &token(1, INTEGRITY_MEDIUM, true), 0);
        clients.connect(ClientId(3), &token(1, INTEGRITY_LOW, false), 0);
        clients.connect(ClientId(4), &token(1, INTEGRITY_MEDIUM - 1, false), 0);
        let may = |id| clients.get(ClientId(id)).is_some_and(Client::may_command);
        assert!(may(1));
        assert!(!may(2));
        assert!(!may(3));
        assert!(!may(4), "just below medium");
    }

    #[test]
    fn the_client_table_is_bounded() {
        let mut clients = Clients::new();
        for id in 0..MAX_CLIENTS as u64 {
            assert_eq!(clients.connect(ClientId(id), &token(1, INTEGRITY_MEDIUM, false), 0), Admission::Admitted);
        }
        assert_eq!(clients.connect(ClientId(999), &token(1, INTEGRITY_MEDIUM, false), 0), Admission::Full);
        assert_eq!(clients.connect(ClientId(0), &token(1, INTEGRITY_MEDIUM, false), 0), Admission::Duplicate);
        assert_eq!(clients.len(), MAX_CLIENTS);
    }

    #[test]
    fn rate_limit_allows_a_burst_then_the_refill_rate() {
        let mut clients = Clients::new();
        clients.connect(ClientId(1), &token(1, INTEGRITY_MEDIUM, false), 0);
        for _ in 0..CLIENT_BURST {
            assert!(clients.take_token(ClientId(1), 0));
        }
        assert!(!clients.take_token(ClientId(1), 0));
        // 16 per second: one token per 62.5 ms.
        assert!(!clients.take_token(ClientId(1), 62 * MS));
        assert!(clients.take_token(ClientId(1), 63 * MS));
        assert!(!clients.take_token(ClientId(1), 63 * MS));
        assert!(!clients.take_token(ClientId(2), 0), "unknown client");
    }

    #[test]
    fn the_hello_deadline_is_inclusive_and_ends_with_the_greeting() {
        let mut clients = Clients::new();
        let start = 5_000 * MS;
        clients.connect(ClientId(1), &token(1, INTEGRITY_MEDIUM, false), start);
        clients.connect(ClientId(2), &token(1, INTEGRITY_MEDIUM, false), start);
        clients.connect(ClientId(3), &token(1, INTEGRITY_MEDIUM, false), start + 1_000 * MS);
        if let Some(greeted) = clients.get_mut(ClientId(2)) {
            greeted.greeted = true;
        }
        let deadline = start + HELLO_TIMEOUT_MS * MS;
        assert!(clients.hello_overdue(deadline - 1).is_empty(), "one nanosecond before the deadline");
        assert_eq!(clients.hello_overdue(deadline), vec![ClientId(1)], "at the deadline; the greeted client stays");
        assert_eq!(clients.hello_overdue(deadline + 1_000 * MS), vec![ClientId(1), ClientId(3)]);
        assert!(clients.hello_overdue(0).is_empty(), "a clock before the connection overdues nobody");
    }

    #[test]
    fn backlog_limits_are_exclusive_bounds() {
        assert!(!backlog_too_long(MAX_BACKLOG_FRAMES, MAX_BACKLOG_BYTES));
        assert!(backlog_too_long(MAX_BACKLOG_FRAMES + 1, 0));
        assert!(backlog_too_long(0, MAX_BACKLOG_BYTES + 1));
    }
}
