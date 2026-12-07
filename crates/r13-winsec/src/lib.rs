//! Windows security plumbing of RADAR-13: the local control channel and the
//! helpers that establish *who* and *what* a process or file is.
//!
//! RADAR-13 is a defensive local security monitor. Its privileged service
//! (LocalSystem when installed; an elevated console process in developer
//! mode) talks to a per-user UI process over a named pipe. This crate
//! provides that pipe as a secured byte stream with verified facts about the
//! peer, plus the identity primitives the rest of the product builds on.
//! The message protocol on top of the stream is another crate's job.
//!
//! # Modules
//!
//! | module | provides |
//! |--------|----------|
//! | [`pipe`] | [`pipe::PipePolicy`] (who may connect), [`pipe::server::PipeServer`] (anti-squatting creation, bounded accept, client identification, [`pipe::server::PipeServer::serve`] for several clients, `shutdown_all`), [`pipe::client::PipeClient`] (identification-only connect, server verification), whole-message `send` under a deadline |
//! | [`token`] | [`token::TokenInfo`]: user SID, logon SID, session, elevation, integrity, AppContainer; the model's `Actor` and who may send commands |
//! | [`process`] | instance keys `(pid, creation time)`, image paths, the initial process table, window visibility for a set of PIDs from one scan ([`process::window_visibility`]) |
//! | [`mod@file`] | SHA-256 with a size cap, NT→Win32 path translation, location class, Authenticode (embedded and catalog), the file version, [`file::identify`] |
//! | [`boot`] | [`boot::boot_id`]: an identifier that is stable within one boot |
//! | [`clock`] | [`clock::now`]: wall clock and monotonic clock together |
//! | [`random`] | nonces from the system CSPRNG, with no fallback |
//! | [`wts`] | Terminal Services sessions and whether they are remote |
//! | [`security`] | string SIDs, security descriptors from SDDL, DACL inspection |
//! | [`handle`] | RAII ownership of kernel handles and `LocalAlloc` blocks |
//! | [`eventlog`] | the Windows Event Log as a witness of journal checkpoints: [`eventlog::report_checkpoint`], [`eventlog::read_checkpoints`] (newest first, bounded, strictly parsed), [`eventlog::channel_facts`] |
//! | [`error`] | [`WinError`], the error type of every fallible function here except those of [`eventlog`], which return [`eventlog::EventLogError`] |
//!
//! # Invariants this crate keeps
//!
//! * **Privacy.** Nothing here reads, logs or stores clipboard content,
//!   keystrokes, key states, screen pixels or audio. Errors carry API names
//!   and numeric codes only, never payload bytes.
//! * **Honesty.** A fact that could not be established is absent (`None`) or
//!   an error; it is never replaced by a default. Every module states in its
//!   documentation what its results do *not* prove.
//! * **Bounded resources.** Every buffer, list and cache that grows from
//!   outside input has a named cap constant.
//! * **No panics on outside input.** Paths, pipe data, file content, tokens
//!   and system-returned structures are validated; malformed input yields an
//!   error value or `None`.
//! * **Unsafe is narrow.** Each `unsafe` block states why it is sound; raw
//!   handles never leave their RAII wrappers.
//!
//! # Privileges
//!
//! The crate works at any privilege level but sees more with more: an
//! unelevated caller cannot open most service processes, and the built-in
//! pipe policies can only be *served* by LocalSystem or an elevated
//! administrator. Nothing here changes system configuration.
//! [`eventlog::report_checkpoint`] adds one event to the Application log;
//! it writes no registry value and registers no event source.

pub mod boot;
pub mod clock;
pub mod error;
pub mod eventlog;
pub mod file;
pub mod handle;
pub mod pipe;
pub mod process;
pub mod random;
pub mod security;
pub mod self_protection;
pub mod token;
mod util;
pub mod wts;

pub use error::WinError;
pub use handle::OwnedHandle;
pub use token::TokenInfo;
