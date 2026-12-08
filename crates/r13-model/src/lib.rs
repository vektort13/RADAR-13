//! Shared vocabulary of RADAR-13.
//!
//! This crate is the contract between every other part of the product: the
//! sensors that produce [`Observation`]s, the policy engine that turns them
//! into [`Verdict`]s, the journal that stores [`JournalRecord`]s, and the
//! service/UI channel that carries [`ClientMessage`]s and [`ServerMessage`]s.
//!
//! It contains data only: no I/O, no Windows API, no algorithms beyond trivial
//! conversions and fixed classifications that every peer must agree on
//! (for example [`NetScope::of`]). Every type serialises to JSON with `snake_case` field names;
//! enums with payload use an internal `"type"` tag. The JavaScript front-end
//! consumes exactly this JSON.
//!
//! Design rules that the types encode:
//!
//! * A process is identified by an *instance* key ([`ProcessKey`]): PID plus
//!   creation time. A bare PID is never treated as identity.
//! * An observed fact, a derived fact and a hypothesis are different things
//!   ([`Evidence`]). The UI must render them differently.
//! * What the product can actually do about a capability is explicit
//!   ([`Enforcement`]) and is reported by the service, never assumed by the UI.
//! * Sensor health is part of the data ([`SourceState`], [`Heartbeat`]):
//!   "no events" and "no observation" must never look the same.
//!
//! Vocabularies (closed lists of words the UI localises) are exported to
//! `lab/results/catalog/vocabulary.json` by the example `dump_vocabulary`;
//! see [`vocabulary`].

mod app;
mod capability;
mod health;
mod ids;
mod ipc;
mod journal;
pub mod link;
mod observation;
pub mod reason;
mod rule;
mod security;
mod time;
pub mod vocabulary;
pub mod wire;

pub use app::*;
pub use capability::*;
pub use health::*;
pub use ids::*;
pub use ipc::*;
pub use journal::*;
pub use link::LinkFreshness;
pub use observation::*;
pub use rule::*;
pub use security::*;
pub use time::*;
