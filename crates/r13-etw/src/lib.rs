//! RADAR-13 ETW adapter.
//!
//! This crate turns Event Tracing for Windows into RADAR-13 observations. It
//! is the only place in the product that talks to ETW.
//!
//! ```text
//!  provider (kernel)          this crate                                   service
//!  ─────────────────   ───────────────────────────────────────────────   ──────────
//!  Win32k, Kernel-  →  TraceSession  →  Consumer thread  →  RawEvent  →  handler
//!  Process             (session.rs)     (consumer.rs)       (event.rs)      │
//!                                                                           ▼
//!                      Win32kAdapter / KernelProcessAdapter  ←──────────  translate()
//!                      (win32k.rs, kernel_process.rs)            │
//!                            │  uses                             ├─ ObservationKind ──────→ Observation
//!                            ▼                                   │
//!                      tdh::Decoder                              └─ ClipboardCall (raw)
//!                      (schema cache +                                 │ push()/tick()
//!                       bounds-checked                                 ▼
//!                       payload walk)                            ClipboardNormalizer ─────→ Observation
//!                                                                (clipboard.rs, pure)       (folded records)
//! ```
//!
//! * [`session`]: start/stop a real-time session, enable providers with level,
//!   keywords and an optional event-id filter, read loss counters.
//! * [`consumer`]: a thread that pumps the session's events into a handler,
//!   with panics contained and counted.
//! * [`tdh`]: schema-driven payload decoding; fields are accessed by name only.
//! * [`win32k`], [`kernel_process`]: provider adapters. Kernel-Process yields
//!   `r13_model::ObservationKind` directly; Win32k yields a [`Win32kEvent`]:
//!   an `ObservationKind` for hooks, key-state polling and message filters,
//!   or a raw [`ClipboardCall`] for the clipboard events 459, 460 and 463.
//! * [`clipboard`]: the [`ClipboardNormalizer`], a pure state machine (no
//!   Windows API, no clock) that folds raw clipboard calls into
//!   `ClipboardRead` and `ClipboardWrite` records with write classes and the
//!   suspected-rewrite rule. Its module documentation is the specification.
//! * [`canary`]: harmless self-test actions that prove a sensor delivers.
//!
//! Each module's documentation states its algorithm and its limits.
//!
//! # Privacy
//!
//! The crate handles event *metadata* only: who called which API, when. The
//! providers it has adapters for do not put clipboard content, keystrokes or
//! key states into their events, and the adapters copy out only process
//! identities, API parameters and counters. `RawEvent`'s `Debug` output never
//! includes payload bytes.
//!
//! # Privileges
//!
//! Sessions and consumers need the right to control ETW sessions: an elevated
//! administrator, a member of *Performance Log Users*, or a system service
//! account. Without it every call fails with the typed `ElevationRequired`
//! error ([`SessionError`], [`ConsumerError`]). Decoding, translating and the
//! pure parts need nothing.
//!
//! # Lost events
//!
//! ETW can lose events, and this crate can only count what ETW tells it:
//!
//! * [`SessionStats::events_lost`]: events that never reached a buffer;
//!   [`SessionStats::real_time_buffers_lost`]: buffers that could not be
//!   handed to the consumer, each holding an unknown number of events (both
//!   from [`TraceSession::stats`], cumulative since the session started);
//! * [`ConsumerStats::lost_event_notices`] and
//!   [`ConsumerStats::lost_buffer_notices`]: the real-time loss
//!   notifications, when ETW sends them.
//!
//! The crate decides nothing about health. The product applies one rule to
//! every source (since model v3), and the three ETW sources follow it like
//! the others:
//!
//! 1. When a source reports N lost events, the source is `partial` with the
//!    reason `etw.events_lost` (`r13_model::reason::ETW_EVENTS_LOST`) for
//!    the freshness window.
//! 2. The service appends `CoverageGap { source, from_utc_ms, to_utc_ms,
//!    lost_events: Some(N), reason }`, where the interval runs from the
//!    previous loss check (or the last delivered event) to the moment the
//!    loss was detected.
//! 3. The coverage log shows that interval as `partial`, not `unavailable`:
//!    events were delivered, some were lost.
//!
//! How N is formed from the counters above is the service's choice (a lost
//! buffer counted as one event gives a lower bound). A loss never says
//! which events were lost: which process, which call, which key. The
//! consequences for the clipboard rules are listed in [`clipboard`]
//! (*Limits*), those for the process table in [`kernel_process`].
//!
//! # Typical use
//!
//! ```no_run
//! use r13_etw::{win32k, Consumer, SessionConfig, TraceSession, Win32kAdapter};
//! use std::time::Duration;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let name = "RADAR13-example";
//! let mut session = TraceSession::start(name, &SessionConfig::default())?;
//! session.enable_provider(win32k::PROVIDER, win32k::LEVEL, win32k::KEYWORDS_KEYBOARD, Some(&win32k::KEYBOARD_EVENT_IDS))?;
//!
//! let mut adapter = Win32kAdapter::new();
//! let consumer = Consumer::spawn(name, move |event| {
//!     // Runs on the consumer thread: translate, then hand over through a bounded queue.
//!     // A Win32kEvent: an observation, or a raw clipboard call for a ClipboardNormalizer.
//!     if let Ok(Some(translated)) = adapter.translate(event) {
//!         let _ = translated;
//!     }
//! })?;
//!
//! // ... later: stop the consumer first, then the session.
//! let report = consumer.stop(Duration::from_secs(5));
//! let stats = session.stop()?;
//! assert!(report.ended && !stats.any_loss());
//! # Ok(())
//! # }
//! ```
//!
//! # What was verified on a live system
//!
//! On Windows 11 25H2 (build 26200.9974), from an elevated process in the
//! interactive session, with the ignored tests of this crate and the
//! `etw_tail` example:
//!
//! * session start/query/flush/stop, the event-id filter being accepted for
//!   Win32k and Kernel-Process, replacement of a session with the same name,
//!   and the typed errors for a taken name, a replaced session, a missing
//!   session and missing rights;
//! * consumer attach, delivery, end of stream on `CloseTrace` and on session
//!   stop (both `ProcessTrace` status 0), and a handler panic inside the real
//!   callback being contained and counted while delivery continues;
//! * Win32k events 460, 463, 1001 and 1002 and Kernel-Process events 1, 2 and
//!   15 decoded by name and translated, with process identities equal to what
//!   `GetProcessTimes` reports; the `creator` of a started process taken from
//!   the event header (exact when the creator is in the adapter's table) and
//!   every rundown event 15 turned into `ProcessSeen`;
//! * both canaries ([`canary`]), with the interactive clipboard's sequence
//!   number unchanged across the clipboard canary;
//! * the clipboard sequence-number semantics the [`clipboard`] rules rest on
//!   (the ignored test `live_clipboard_sequence_semantics`, run on a private
//!   window station), and the [`ClipboardNormalizer`] run over the raw calls
//!   of both the canary and that test: one `Write` and one read record for
//!   the canary; for the test, `Write`, `SynthesizedByRead` and exactly one
//!   `SuspectedRewrite` naming the rewriting child.
//!
//! Not verified live: Win32k events 459 and 1003 (schema checked only), the
//! `Render` and `Denied` write classes outside replayed lab sequences, the
//! fallback for a refused event-id filter (no provider refused it), event
//! loss under load and the loss notifications, 32-bit event sources, running
//! as a service in session 0, and any other Windows build.

mod adapter;
pub mod canary;
pub mod clipboard;
mod clock;
pub mod consumer;
mod event;
mod fifo;
mod guid;
pub mod kernel_process;
pub mod session;
pub mod tdh;
pub mod win32k;

pub use adapter::AdapterError;
pub use clipboard::{ClipboardCall, ClipboardNormalizer, NormalizerStats, SessionOf};
pub use clock::EventClock;
pub use consumer::{Consumer, ConsumerError, ConsumerHandle, ConsumerStats, ExitCause, StopReport};
pub use event::{EventHeader, PointerSize, RawEvent};
pub use guid::{Guid, GuidParseError};
pub use kernel_process::KernelProcessAdapter;
pub use session::{
    FilterOutcome, ListedSession, MAX_LISTED_SESSIONS, OnExisting, ProviderEnabled, SessionConfig, SessionError,
    SessionListing, SessionStats, SessionWarning, TraceSession, session_exists, sessions_with_prefix,
    stop_listed_session, stop_session_by_name,
};
pub use win32k::{Win32kAdapter, Win32kEvent};
