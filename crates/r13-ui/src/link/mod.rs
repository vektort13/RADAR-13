//! The pipe side of the host: one connection to the service at a time,
//! verified, kept fresh, relayed to the pages.
//!
//! # Parts
//!
//! | part | what | where |
//! |---|---|---|
//! | [`session::LinkCore`] | the protocol state machine: handshake, challenges, freshness verdict, request-id rewriting, relaying. Pure: no clock, no randomness, no I/O | `session.rs` |
//! | [`failure`] | how every way of failing maps to a link state and a retry delay. Pure | `failure.rs` |
//! | [`worker`] | the I/O shell: the worker thread, the reader thread, the pipe client, the queues | `worker.rs` |
//!
//! # The link state machine
//!
//! The page sees six states ([`crate::bridge::LinkState`]). The worker
//! moves between them like this (every arrow is one `link` envelope; a
//! state is announced only when it or its detail changes):
//!
//! ```text
//!              start
//!                |
//!                v
//!   +------> connecting ----(pipe missing, busy, access denied)----> no_service --+
//!   |            |                                                                |
//!   |            +----(not a privileged owner / owner unreadable)--> untrusted_service --+
//!   |            |                                                                |      |
//!   |            +----(Welcome: protocol != 1, or unsupported_protocol)--> protocol_mismatch
//!   |            |                                                                |      |
//!   |            +----(Welcome: wrong/reused challenge, bad numbers,              |      |
//!   |            |      any other message first)-----------> untrusted_service    |      |
//!   |            |                                                                |      |
//!   |            +----(no Welcome in 5 s, pipe closed, frame error)--> lost       |      |
//!   |            |                                                   |            |      |
//!   |            v                                                   |            |      |
//!   |        connected --(pipe closed, read/write failure, frame     |            |      |
//!   |            |         error, too many unreadable frames)------> lost         |      |
//!   |            |                                                   |            |      |
//!   |            +--(Status or Heartbeat refused by the guard; a     |            |      |
//!   |                 generation change not confirmed in 3 s)--> untrusted_service       |
//!   |                                                                |            |      |
//!   +---------------------- retry after the back-off ----------------+------------+------+
//! ```
//!
//! Retry delays ([`failure::retry_delay`]): after `lost` 250 ms, then as
//! after `no_service`: 0.5 s doubling to at most 5 s; after
//! `untrusted_service` 10 s doubling to at most 60 s; after
//! `protocol_mismatch` 30 s doubling to at most 120 s. A verified `Welcome`
//! resets the sequence. While retrying after `untrusted_service` or
//! `protocol_mismatch` the host does not announce `connecting`: the loud
//! state stays on screen until something else is established.
//!
//! # What the host checks before it believes anything
//!
//! 1. **The pipe's owner** (`r13_winsec::pipe::client::PipeClient::verify_server`
//!    with `ServerExpectation::privileged_service`): LocalSystem or
//!    `BUILTIN\Administrators`, which an unelevated program cannot assign.
//!    The client connects with `SECURITY_IDENTIFICATION`: the server may read
//!    the host's token but cannot act as the host.
//! 2. **The handshake**: `Hello` carries a fresh challenge of 16 bytes from
//!    the system CSPRNG (`BCryptGenRandom`, 32 hex characters);
//!    `Welcome` must carry `PROTOCOL_VERSION` and echo it.
//! 3. **Freshness** (`r13_journal::FreshnessGuard`, fed with a monotonic
//!    millisecond clock): every `Welcome`, `Status` and `Heartbeat`.
//!    `GetStatus` with a new challenge goes out every 4 s, at once when a
//!    page becomes ready, and when a heartbeat names another generation.
//!    The verdict the page gets is one word of [`r13_model::LinkFreshness`];
//!    the rustdoc of each word there is its normative definition.
//!
//! The detail of every failure is a reason code of the model
//! (`r13_model::reason`, `link.*` and `pipe.*`) except for
//! `protocol_mismatch`, whose detail names the two versions; see
//! [`failure`].
//!
//! # Limits
//!
//! * The owner check authenticates a class of principals (system or an
//!   elevated administrator), not the RADAR-13 binary: any elevated program
//!   can create a pipe that passes. Checking the server's image would fail
//!   closed for an unelevated host, which usually cannot open a LocalSystem
//!   process, so it is not done.
//! * Developer mode uses another pipe name ([`r13_model::DEV_PIPE_NAME`])
//!   with the same owner rule; the service decides whether it serves.
//! * Freshness proves that the service answered *this* connection recently,
//!   not that what it says about its sensors is true.

pub mod failure;
pub mod session;
pub mod worker;

use r13_journal::LinkSummary;
use r13_model::ServerMessage;

use crate::bridge::LinkUpdate;

/// Which page a reply belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PageId {
    /// The main window (`index.html`).
    Main,
    /// The stand-alone prompt window (`popup.html`).
    Popup,
}

/// One load of one page. A reload starts a new epoch, so a reply to a
/// request of the previous load is not delivered to the new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PageAddr {
    pub page: PageId,
    pub epoch: u32,
}

/// Who receives a relayed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    /// Every page that is ready: pushed messages.
    All,
    /// The page load that sent the request: replies.
    Page(PageAddr),
}

/// What the pipe side tells the window side, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "messages are the common case and own heap data already; a box per message buys nothing"
)]
pub enum HostEvent {
    Link(LinkUpdate),
    Fresh(LinkSummary),
    Message { message: ServerMessage, to: Audience },
}
