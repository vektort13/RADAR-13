//! Application dossier: per-application history and the correlations drawn
//! from it.
//!
//! A [`DossierBook`] keeps one [`AppDossier`] per [`AppKey`], so history
//! survives the exit of a process and the start of the next instance of the
//! same program. It holds metadata only: who called which API and when.
//! Nothing here reads, receives or stores clipboard content, keystrokes or
//! key states.
//!
//! The book performs no I/O and reads no clock. Its state is a deterministic
//! function of the sequence of calls made on it, and every call takes exactly
//! what a journal record stores, so the book can be rebuilt after a restart
//! (see [Rebuilding after a restart](#rebuilding-after-a-restart)).
//!
//! # Attribution
//!
//! [`DossierBook::apply`] takes an observation and, when the caller could
//! resolve it, the [`AppIdentity`] of the program behind it: the same two
//! values the service stores in a journal record.
//!
//! 1. An observation that is not about a program (session change, sensor
//!    health, coverage gap, self-test, and since model v4 a port scan or a
//!    minute of inbound drops by other filters) is skipped with
//!    [`SkipReason::NoSubject`]. Such an observation therefore never
//!    completes, triggers or resets a pattern: in particular an inbound port
//!    scan is not a network use of any application and does not take part
//!    in `first_network_after_collection`.
//! 2. A subject process key without creation time is *weak* and is never
//!    attributed, with or without an identity: [`SkipReason::WeakProcessKey`].
//!    The provider reports hooks and key-state polling by process id only;
//!    the service has to resolve the instance and put the exact key into the
//!    observation before it applies and journals it.
//! 3. With an identity, the observation is attributed to the application of
//!    that identity. The book does not check how the identity was resolved.
//! 4. Without an identity, the subject must be an exact key that an earlier
//!    call registered as a live instance; otherwise
//!    [`SkipReason::UnknownProcess`]. The book never guesses an instance from
//!    a PID alone.
//! 5. A network attempt that names no process (the filtering platform names
//!    the program file, never a process) is attributed to the application of
//!    the supplied identity and to no instance. Without an identity it is
//!    not attributed at all: [`SkipReason::NoIdentity`].
//! 6. An identity whose strings exceed [`MAX_IDENTITY_BYTES`] in total is
//!    skipped with [`SkipReason::IdentityTooLarge`]. With the key and the
//!    path both stored, that is a path of roughly 1900 bytes. A program can
//!    choose to run from a longer path and so stay out of the book; the
//!    caller should surface this refusal instead of dropping it.
//! 7. A skipped observation changes no dossier. Two side effects remain: a
//!    skipped clipboard write of class `write` or `suspected_rewrite` still
//!    becomes the book-wide "last write" with an unknown writer (so an older
//!    writer is not blamed for newer content), and a skipped process exit
//!    still removes the instance if it was registered.
//!
//! # What `apply` records
//!
//! For an attributed observation, in this order:
//!
//! 1. The dossier is created if the application is new (`new_app`). At
//!    [`MAX_APPS`] dossiers the least recently seen application *without a
//!    live instance* is evicted first; if every application has a live
//!    instance the observation is skipped with [`SkipReason::BookFull`] and
//!    counted in [`DossierStats::refused_apps`]. A refused program has no
//!    history and completes no pattern, so the caller should report a
//!    growing counter as a protection problem: starting thousands of
//!    programs from distinct paths and keeping them alive is a way to
//!    blind this module.
//! 2. **Content versions.** If the supplied identity carries a SHA-256 that
//!    this dossier has not recorded, it is appended with the observation time
//!    as `first_seen`. `content_changed` is set when the dossier already held
//!    a *different* hash: same path, new content, so trust given to the old
//!    content must be reviewed. At most [`MAX_CONTENT_VERSIONS`] hashes are
//!    kept (oldest dropped). An identity without a hash changes nothing and
//!    is not evidence that the content is unchanged.
//! 3. First/last seen are widened to include the observation time.
//! 4. **Instances.** An exact subject key is registered as a live instance
//!    (`ProcessStarted`, `ProcessSeen` and every other observation alike),
//!    except for `ProcessExited`, which removes it. Registering an instance
//!    removes any other registered instance with the same PID and an older
//!    creation time (the PID was reused, so the older process is gone). Caps:
//!    [`MAX_INSTANCES_PER_APP`] per application and [`MAX_LIVE_INSTANCES`] in
//!    the book; beyond a cap the observation is still attributed but the
//!    instance is not tracked ([`DossierStats::instance_cap_hits`]).
//! 5. **Counters.** If the observation is a use of a capability in the
//!    model's sense (`ObservationKind::capability`), that capability gets
//!    `count + 1`, its time is pushed into a ring of the last
//!    [`TIMESTAMP_RING`] timestamps, and `first_time_capability` is set on the
//!    first one. A hook that cannot see keystrokes and a clipboard write that
//!    Windows synthesised for a reader are not uses of a capability and count
//!    nothing. A network record with `existing_connection` counts nothing
//!    either, although the model files it under `net`: it is not an attempt
//!    and must not become the application's "first network use". Counters
//!    count records, not API calls and not user actions:
//!    the sensor folds the calls of one paste or of one copy into one record.
//!    The `clip.write` counter includes the `render`, `denied` and
//!    `suspected_rewrite` records, as an event filter on that capability
//!    would.
//! 6. **Patterns**, described next.
//!
//! # Patterns
//!
//! Every pattern is a *hypothesis* (`Evidence::Hypothesis` in the model's
//! terms): consistent with the observed facts, with other explanations.
//!
//! Two notions are shared by the clipboard patterns:
//!
//! * A *read of foreign data* is every clipboard read except one whose
//!   reported clipboard owner is the reading process or another live instance
//!   of the reading application. One read record is one *read occasion*: the
//!   sensor already folds the several `GetClipboardData` calls of one paste
//!   into one record.
//! * A clipboard write record *counts as a write* when its class is `write`
//!   or `suspected_rewrite`. Only such a record becomes the book-wide "last
//!   write" and the application's own latest write. A `render` record is the
//!   owner supplying data it promised earlier: part of its earlier copy,
//!   never a new write. A `synthesized_by_read` record is Windows storing a
//!   converted text format under the reader's identity: it is ignored by
//!   every pattern. A `denied` record wrote nothing.
//!
//! ## `CollectedThenFirstNetwork { capabilities, quiet_ms }`
//!
//! State per application: sensitive capabilities and their pending collection
//! timestamps `C`, and the time `L` of the latest outbound network attempt.
//! Up to [`TIMESTAMP_RING`] distinct timestamps per capability are remembered;
//! at the cap the oldest timestamp is dropped.
//!
//! 1. `C` gains `clip.read` on a read of foreign data; `kbd.hook` on a
//!    *successful* hook call that sees keystrokes (the model's
//!    `hook::call_sees_keystrokes`: `WH_KEYBOARD_LL`, `WH_KEYBOARD`,
//!    `WH_GETMESSAGE`, `WH_JOURNALRECORD`, and `WH_CBT`, `WH_MSGFILTER`,
//!    `WH_SYSMSGFILTER`, `WH_DEBUG` from a module outside Windows; the same
//!    calls that carry a keyboard weight in [`crate::risk`]); `kbd.raw` on a *successful*
//!    raw-input registration for which the model's
//!    `raw_input::covers_keyboard` and `raw_input::in_background` both hold;
//!    and `kbd.poll` on key-state polling.
//! 2. A `NetworkAttempt` with `existing_connection` changes nothing: the
//!    platform cut a connection that already existed, which is a consequence
//!    of a restriction and not a new attempt. It never counts as a first
//!    connection and does not end a quiet period.
//! 3. On any other **outbound** `NetworkAttempt` at time `t` (an attempt
//!    whose direction the platform did not report, `direction: None`, is
//!    not outbound): the attempt is
//!    *eligible* when `L` is unset (first outbound attempt this book has
//!    seen from the application) or `t - L >= 10 min`
//!    ([`NETWORK_SILENCE_MS`]). If it is eligible and `C` is not empty, the
//!    pattern is emitted with the capabilities in `C` collected at or before
//!    `t` and `quiet_ms = t - L`
//!    (`None` for the first attempt).
//! 4. An attempt older than `L` changes neither `C` nor `L`. Otherwise,
//!    eligible or not, only collection at or before `t` is removed from `C`
//!    and `L = t`. A delayed collection older than `L` is not added to `C`.
//!    Collection stamped after `t` cannot complete this attempt's pattern.
//! 5. Inbound attempts, attempts with an unreported direction, and
//!    blocked/allowed status change nothing in this logic; a blocked attempt
//!    is still an attempt. A missing remote address, port or protocol does
//!    not matter either: the direction alone decides.
//!
//! This **correlates, it does not prove what data left**, or that any did.
//! Limits:
//!
//! * Only outbound attempts are correlated. Data handed to a program that
//!   connects *in* (a listening helper, a remote-access tool that accepts a
//!   connection) is not covered, and neither is an attempt whose direction
//!   the platform did not report: it may have been outbound.
//! * The filtering platform reports only attempts that a RADAR-13 filter
//!   matched. A program that was never given a filter produces no network
//!   record at all, so for it this pattern cannot fire; and once a program
//!   is restricted, the "attempts" seen are refused ones.
//! * The data can also leave through another process (a helper, a browser,
//!   a system service, a proxy), through a connection opened earlier, or not
//!   at all.
//! * An application that talks to the network at least every ten minutes
//!   never matches after its first attempt. A hook or raw-input registration
//!   is counted when it is made, not for as long as it stays installed, so a
//!   program that registers once and transmits periodically matches only on
//!   its first transmission.
//!
//! ## `ClipboardToShell { writer, reader, within_ms }`
//!
//! The "ClickFix" lure: a web page puts a command on the clipboard and talks
//! the user into pasting it into a shell.
//!
//! 1. The observation is a read of foreign data and the file name of the
//!    reading application is in [`SHELL_HOSTS`]. `conhost.exe` is
//!    deliberately not in the list.
//! 2. The *writer* is the application of the reported clipboard owner
//!    process. If the event reports no owner, the writer is the application
//!    of the book-wide last write. An owner the book cannot map to an
//!    application ends the check.
//! 3. The file name of the writer is in [`BROWSERS`].
//! 4. `within_ms` = read time minus the writer's most recent write (for the
//!    fallback of step 2, the time of that last write), and
//!    `0 <= within_ms <= 120 s` ([`CLIPBOARD_TO_SHELL_WINDOW_MS`]).
//!
//! The pattern is emitted for every read record that satisfies the four
//! steps. It does not prove a lure: a developer who copies a command from
//! documentation and pastes it produces exactly the same events. Programs are
//! recognised by file name only, so a renamed shell is missed and any file
//! called `chrome.exe` counts as a browser. A paste into the Run dialog is
//! read by `explorer.exe`, which is not in the list, so that variant of the
//! lure is not covered here. The reported owner is the process of the owner
//! *window*; the lab saw it name the wrong program when another one appended
//! a format, and name nobody when the owner wrote without a window.
//!
//! ## `ClipperSuspect { basis, victim_writer, within_ms, repeats }`
//!
//! A "clipper" replaces what the user copied (typically a payment address).
//! The pattern has two inputs; each is pushed into the application's ring of
//! the last [`CLIPPER_INPUT_RING`] clipper inputs, and `repeats` is the
//! number of inputs of the application within the last hour
//! ([`CLIPPER_REPEAT_WINDOW_MS`]), this one included.
//!
//! 1. **Read, then rewrite** (`basis = read_then_rewrite`), the strongest
//!    input: a write record of class `suspected_rewrite`. The sensor emits it
//!    when a call it first took for Windows' own format conversion (it came
//!    right after the same program's read of somebody else's data) was
//!    followed by a change of the clipboard that no other program's write
//!    explains. Reading the clipboard and at once replacing it is what a
//!    clipper does, so this input completes the pattern on its own
//!    (`repeats >= 1`). `victim_writer` is the application of the book-wide
//!    last write at or before this record's time, when it is known and is
//!    another application; `within_ms` is the nonnegative time since it.
//! 2. **Follow-up write** (`basis = follow_up_write`): a write record of
//!    class `write` by application `B` at time `t`, while the book-wide last
//!    write is by a known application `A != B` at time `s` with
//!    `0 <= t - s <= 1500 ms` ([`CLIPPER_FOLLOW_UP_MS`]). One follow-up can
//!    be coincidence: the pattern is emitted when `repeats >= 2`
//!    ([`CLIPPER_MIN_REPEATS`]), so the first follow-up is silent unless a
//!    read-then-rewrite input preceded it within the hour. Only class `write`
//!    can be this "second write": a `render`, a `synthesized_by_read` and a
//!    `denied` record never are.
//! 3. The record then becomes the book-wide last write. Consecutive write
//!    records of one application therefore count as one follow-up.
//!
//! It does not prove substitution: the book never sees content, so it cannot
//! tell whether anything was replaced by something else. For input 1 the
//! sensor cannot see `EmptyClipboard`, so another program may have cleared or
//! changed the clipboard invisibly; clipboard managers and remote-desktop
//! clipboard synchronisation read and rewrite the clipboard as their normal
//! work. These three are the alternatives the risk summary lists.
//!
//! ## `RepeatedBackgroundRead { count, window_ms }`
//!
//! 1. Every read of foreign data is one read occasion; its time is pushed
//!    into a ring of [`TIMESTAMP_RING`] occasions.
//! 2. `count` = occasions of the application within the last 10 minutes
//!    ([`REPEATED_READ_WINDOW_MS`]). The pattern is emitted on every read
//!    while `count >= 5` ([`REPEATED_READ_MIN`]); `window_ms` is the age of
//!    the oldest counted occasion.
//!
//! "Background" in the name is the hypothesis, not an observation: the book
//! does not know whether the program was in the foreground or whether the
//! user pasted five times. How many records a program that polls an unchanged
//! clipboard produces is decided by the sensor's folding rule, not here; a
//! record that folds very many requests is scored by
//! `clipboard_read_many_calls` in [`crate::risk`].
//!
//! # Rebuilding after a restart
//!
//! Everything [`DossierBook::apply`] and [`DossierBook::record_risk`] take is
//! stored in a journal record (`RecordBody::Observation` holds the
//! observation, the resolved identity and the risk summary), so the book is
//! rebuilt by feeding the journal back in order:
//!
//! 1. [`DossierBook::replay`] calls [`DossierBook::apply_record`] for every
//!    record. An observation record is applied with its stored identity, and
//!    its stored risk summary, if any, is recorded for the application at the
//!    observation's time. A `ServiceStart` record calls
//!    [`DossierBook::service_started`]: knowledge of which processes are
//!    alive does not survive a restart of the service, and what happened to
//!    the clipboard while the service was not running is unknown, so every
//!    registered instance and the book-wide last write are forgotten. The
//!    processes that are still running come back through the `ProcessSeen`
//!    records the process sensor writes when observation begins. Policy,
//!    stop, checkpoint and system-setting records change nothing.
//! 2. The live service must make the same calls: `apply` with the identity it
//!    journals, `record_risk` with the risk it journals and the observation's
//!    time, and `apply_record` (or `service_started`) for its own
//!    `ServiceStart` record. Then the replay of the journal yields the same
//!    book as the live run, which a test checks on the complete state.
//! 3. [`DossierBook::retain_instances`] remains available to reconcile with
//!    the processes that are actually alive, for example after a coverage gap
//!    of the process sensor.
//!
//! What a rebuilt book does *not* contain: anything older than the journal
//! (pruned segments), and anything the live book had been told outside the
//! two calls above. Refusals at a cap are reproduced only when the replay
//! starts from the same point as the live run.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | applications | [`MAX_APPS`] = 4096 | evict least recently seen without live instance, else refuse |
//! | identity strings per application | [`MAX_IDENTITY_BYTES`] = 4096 bytes | refuse |
//! | live instances per application | [`MAX_INSTANCES_PER_APP`] = 256 | instance not tracked |
//! | live instances in the book | [`MAX_LIVE_INSTANCES`] = 16384 | instance not tracked |
//! | timestamps per capability, read occasions | [`TIMESTAMP_RING`] = 64 | oldest dropped |
//! | pending collection timestamps per sensitive capability | [`TIMESTAMP_RING`] = 64 | earliest timestamp dropped |
//! | clipper inputs | [`CLIPPER_INPUT_RING`] = 16 | oldest dropped |
//! | content versions | [`MAX_CONTENT_VERSIONS`] = 16 | oldest dropped |
//! | stored risk summaries per application | 2, each at most [`MAX_RISK_REASONS`] = 64 entries and [`MAX_RISK_BYTES`] = 4096 bytes | refuse |
//! | rows returned by [`DossierBook::summaries`] | [`MAX_APP_SUMMARIES`] = 512 | lowest-ranked rows left out, total reported |
//!
//! Counts derived from a ring saturate at the ring size. The capability
//! counters saturate at 2^53 - 1 (`r13_model::wire::MAX_SAFE_JSON_INT`), the
//! largest number the JSON contract allows, because they are sent to the
//! interface as `CapabilityCount::count`.
//!
//! # Time
//!
//! All comparisons use the wall-clock field `Timestamp::utc_ms` of the
//! observation, because the history spans reboots and the monotonic clock
//! does not. A wall clock that jumps can therefore hide a pattern or produce
//! one. A negative time difference is always treated as "not within the
//! window". Eviction order follows arrival order, not timestamps.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use r13_model::{
    AppIdentity, AppKey, AppSummary, Capability, CapabilityCount, ClipboardWriteClass, JournalRecord, NetDirection,
    Observation, ObservationKind, ProcessKey, RecordBody, RiskLevel, RiskSummary, hook, raw_input,
    wire::MAX_SAFE_JSON_INT,
};
use serde::{Deserialize, Serialize};

use crate::capset::CapSet;
use crate::elapsed_ms;
use crate::recency::Recency;
use crate::risk::HistoryView;

/// Largest number of applications a book tracks.
pub const MAX_APPS: usize = 4096;
/// Largest total size, in bytes, of the strings of one [`AppIdentity`] the book accepts.
pub const MAX_IDENTITY_BYTES: usize = 4096;
/// Largest number of live process instances tracked per application.
pub const MAX_INSTANCES_PER_APP: usize = 256;
/// Largest number of live process instances tracked by a book.
pub const MAX_LIVE_INSTANCES: usize = 16_384;
/// Size of every ring of recent timestamps.
pub const TIMESTAMP_RING: usize = 64;
/// Size of the ring of clipper inputs kept per application.
pub const CLIPPER_INPUT_RING: usize = 16;
/// Largest number of content hashes remembered per application.
pub const MAX_CONTENT_VERSIONS: usize = 16;
/// Largest number of reasons, and of alternatives, in a risk summary that [`DossierBook::record_risk`] stores.
pub const MAX_RISK_REASONS: usize = 64;
/// Largest total size, in bytes, of the strings of a risk summary that [`DossierBook::record_risk`] stores.
pub const MAX_RISK_BYTES: usize = 4096;
/// Largest number of rows [`DossierBook::summaries`] returns.
///
/// A typical row encodes to roughly 0.7 to 1.5 KB of JSON (a signed program
/// with a long path, five observed capabilities and a recorded risk summary
/// with eight reasons is about 1.3 KB), so 512 rows stay inside one protocol
/// frame of 1 MiB. A row can be far larger (identity strings up to
/// [`MAX_IDENTITY_BYTES`], a stored risk summary up to [`MAX_RISK_BYTES`]),
/// so the cap alone does not guarantee that a reply fits: whoever encodes
/// the rows must still check the encoded size.
pub const MAX_APP_SUMMARIES: usize = 512;

/// Network silence after which an outbound attempt counts as "first again": 10 minutes.
pub const NETWORK_SILENCE_MS: u64 = 10 * 60 * 1000;
/// A shell read counts when it comes at most this long after the browser's write: 120 s.
pub const CLIPBOARD_TO_SHELL_WINDOW_MS: u64 = 120 * 1000;
/// A write is a follow-up write when it comes at most this long after another application's write: 1500 ms.
pub const CLIPPER_FOLLOW_UP_MS: u64 = 1500;
/// Clipper inputs are counted over this window: 1 hour.
pub const CLIPPER_REPEAT_WINDOW_MS: u64 = 60 * 60 * 1000;
/// Number of clipper inputs within the window from which a follow-up write emits `ClipperSuspect`.
pub const CLIPPER_MIN_REPEATS: u32 = 2;
/// Read occasions are counted over this window: 10 minutes.
pub const REPEATED_READ_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Number of read occasions within the window from which `RepeatedBackgroundRead` is emitted.
pub const REPEATED_READ_MIN: u32 = 5;
/// Window of [`DossierDelta::same_capability_last_hour`]: 1 hour.
pub const HISTORY_WINDOW_MS: u64 = 60 * 60 * 1000;
/// How long a recorded risk summary counts as recent for [`DossierBook::summaries`]: 24 hours.
pub const RECENT_RISK_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

/// File names (lower case) of shells and script hosts for `ClipboardToShell`.
/// `wt.exe` is the launcher alias of Windows Terminal and
/// `windowsterminal.exe` its actual process. `conhost.exe` is deliberately
/// absent: it hosts every console program and would match ordinary pastes.
pub const SHELL_HOSTS: [&str; 9] = [
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "bash.exe",
    "wt.exe",
    "windowsterminal.exe",
];

/// File names (lower case) of browsers for `ClipboardToShell`.
/// `browser.exe` is the executable of Yandex Browser.
pub const BROWSERS: [&str; 8] =
    ["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "yandex.exe", "browser.exe"];

/// Which of its two inputs a `ClipperSuspect` pattern rests on this time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipperBasis {
    /// The sensor reported a `suspected_rewrite`: the clipboard changed right
    /// after the application read it and no other program's write explains
    /// the change. The stronger input; one occurrence is enough.
    ReadThenRewrite,
    /// The application wrote the clipboard at most
    /// [`CLIPPER_FOLLOW_UP_MS`] after another application did, and this is at
    /// least its second clipper input within the hour.
    FollowUpWrite,
}

/// A correlation found in an application's history. Always a hypothesis; see
/// the [module documentation](self) for the exact rule behind each variant
/// and for what it does not prove.
///
/// In JSON the `type` tag of every variant is its [`Pattern::code`], the
/// code under which the pattern appears among the reasons of a risk summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Pattern {
    /// An outbound network attempt that is the application's first, or its
    /// first after at least ten minutes of silence, made after it used the
    /// clipboard or the keyboard. Does not prove that data was sent.
    #[serde(rename = "first_network_after_collection")]
    CollectedThenFirstNetwork {
        /// Sensitive capabilities exercised since the previous outbound
        /// attempt, in [`Capability::ALL`] order. Never empty.
        capabilities: Vec<Capability>,
        /// Milliseconds since the previous outbound attempt; `None` when the
        /// book has seen no earlier one from this application.
        quiet_ms: Option<u64>,
    },
    /// A shell or script host read the clipboard shortly after a browser
    /// wrote it.
    ClipboardToShell {
        /// The browser that wrote the clipboard.
        writer: AppKey,
        /// The shell or script host that read it.
        reader: AppKey,
        /// Milliseconds between the write and the read (at most 120000).
        within_ms: u64,
    },
    /// The application appears to have replaced what another application put
    /// on the clipboard. The book never sees content.
    ClipperSuspect {
        /// The input that completed the pattern this time.
        basis: ClipperBasis,
        /// The application whose write came before, when the book can name it.
        /// Always present for [`ClipperBasis::FollowUpWrite`].
        victim_writer: Option<AppKey>,
        /// Milliseconds between that write and this record. For
        /// [`ClipperBasis::FollowUpWrite`] always present and at most 1500;
        /// for [`ClipperBasis::ReadThenRewrite`] present when the earlier
        /// write is known and not later than this record, and not limited.
        within_ms: Option<u64>,
        /// Clipper inputs of the application within the last hour, this one
        /// included (at least 1, at most [`CLIPPER_INPUT_RING`]).
        repeats: u32,
    },
    /// The application read the clipboard on at least five separate
    /// occasions within ten minutes.
    RepeatedBackgroundRead {
        /// Read occasions within the window (at least 5, at most [`TIMESTAMP_RING`]).
        count: u32,
        /// Milliseconds from the oldest counted occasion to this read.
        window_ms: u64,
    },
}

impl Pattern {
    /// Stable code of the pattern kind; equal to the code of its row in
    /// [`crate::risk::WEIGHTS`] and to its JSON `type` tag.
    pub const fn code(&self) -> &'static str {
        match self {
            Pattern::CollectedThenFirstNetwork { .. } => "first_network_after_collection",
            Pattern::ClipboardToShell { .. } => "clipboard_to_shell",
            Pattern::ClipperSuspect { .. } => "clipper_suspect",
            Pattern::RepeatedBackgroundRead { .. } => "repeated_background_read",
        }
    }
}

impl ClipperBasis {
    /// Every basis, in declaration order.
    pub const ALL: [ClipperBasis; 2] = [ClipperBasis::ReadThenRewrite, ClipperBasis::FollowUpWrite];

    /// Stable code of the basis, equal to its JSON form.
    pub const fn code(self) -> &'static str {
        match self {
            ClipperBasis::ReadThenRewrite => "read_then_rewrite",
            ClipperBasis::FollowUpWrite => "follow_up_write",
        }
    }
}

/// Why an observation was not recorded in any dossier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The observation is not about a program.
    NoSubject,
    /// The process key has no creation time; such a key is never attributed.
    WeakProcessKey,
    /// No identity was supplied and the book has not seen this process instance.
    UnknownProcess,
    /// The observation names no process and no identity was supplied
    /// (a network attempt for which the program could not be resolved).
    NoIdentity,
    /// The strings of the supplied identity exceed [`MAX_IDENTITY_BYTES`].
    IdentityTooLarge,
    /// [`MAX_APPS`] applications are tracked and each has a live instance.
    BookFull,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SkipReason::NoSubject => "the observation is not about a program",
            SkipReason::WeakProcessKey => "the process creation time is unknown",
            SkipReason::UnknownProcess => "the process instance is unknown and no application identity was supplied",
            SkipReason::NoIdentity => "the observation names no process and no application identity was supplied",
            SkipReason::IdentityTooLarge => "the application identity exceeds the size limit",
            SkipReason::BookFull => "the dossier book is full and every tracked application is running",
        })
    }
}

impl std::error::Error for SkipReason {}

/// What one [`DossierBook::apply`] call changed and found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierDelta {
    /// The application the observation was attributed to; `None` when it was skipped.
    pub app: Option<AppKey>,
    /// Why the observation was skipped; `None` when it was attributed.
    pub skipped: Option<SkipReason>,
    /// This observation created the dossier of the application.
    pub new_app: bool,
    /// The supplied identity carries a content hash this dossier had not
    /// recorded, while it already held a different one: same path, new
    /// content. Trust given to the old content must be reviewed. `false`
    /// when no hash was supplied, which says nothing about the content.
    pub content_changed: bool,
    /// The capability of the observation, when this is the first observation
    /// of that capability in the dossier.
    pub first_time_capability: Option<Capability>,
    /// Earlier observations of the same capability by the same application
    /// within the last hour ([`HISTORY_WINDOW_MS`]), not counting this one.
    /// For clipboard reads the unit is the read occasion of foreign data
    /// (one record each; reads of the application's own data are not
    /// counted), for every other capability the record. Saturates at
    /// [`TIMESTAMP_RING`].
    pub same_capability_last_hour: u32,
    /// Patterns completed by this observation.
    pub patterns: Vec<Pattern>,
}

impl DossierDelta {
    /// The history view that [`crate::risk::assess`] expects for the same observation.
    pub fn history(&self) -> HistoryView<'_> {
        HistoryView { same_capability_last_hour: self.same_capability_last_hour, patterns: &self.patterns }
    }

    fn not_attributed(reason: SkipReason) -> Self {
        Self { skipped: Some(reason), ..Self::default() }
    }
}

/// One content version of an application file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersion {
    /// Lower-case hex SHA-256 of the file content.
    pub sha256: String,
    /// Time of the first observation that carried this hash.
    pub first_seen_utc_ms: i64,
}

/// Counter and recent timestamps of one capability of one application.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityHistory {
    count: u64,
    last_utc_ms: i64,
    recent: VecDeque<i64>,
}

impl CapabilityHistory {
    /// Number of observations since the dossier was created. Saturates at
    /// [`MAX_SAFE_JSON_INT`], the largest
    /// number the JSON contract of the model allows, because it is sent as
    /// `CapabilityCount::count`.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Latest observation time.
    pub fn last_utc_ms(&self) -> i64 {
        self.last_utc_ms
    }

    /// Times of the last [`TIMESTAMP_RING`] observations, in arrival order.
    pub fn recent(&self) -> impl Iterator<Item = i64> + '_ {
        self.recent.iter().copied()
    }

    /// Number of remembered observations with `0 <= now - time <= window`.
    /// At most [`TIMESTAMP_RING`], because older times are not kept.
    pub fn count_within(&self, now_utc_ms: i64, window_ms: u64) -> u32 {
        count_within(&self.recent, now_utc_ms, window_ms)
    }

    fn record(&mut self, at: i64) {
        self.last_utc_ms = if self.count == 0 { at } else { self.last_utc_ms.max(at) };
        self.count = self.count.saturating_add(1).min(MAX_SAFE_JSON_INT);
        push_capped(&mut self.recent, at, TIMESTAMP_RING);
    }
}

/// The history of one application across its process instances.
#[derive(Clone, Debug)]
pub struct AppDossier {
    identity: AppIdentity,
    versions: Vec<ContentVersion>,
    first_seen_utc_ms: i64,
    last_seen_utc_ms: i64,
    live: BTreeSet<ProcessKey>,
    capabilities: BTreeMap<Capability, CapabilityHistory>,
    first_network_utc_ms: Option<i64>,
    last_outbound_utc_ms: Option<i64>,
    collected: BTreeMap<Capability, BTreeSet<i64>>,
    /// Times of the last read occasions (reads of foreign data).
    read_occasions: VecDeque<i64>,
    last_clipboard_write_utc_ms: Option<i64>,
    /// Times of the last clipper inputs of either basis.
    clipper_inputs: VecDeque<i64>,
    peak_risk: Option<(i64, RiskSummary)>,
    latest_risk: Option<(i64, RiskSummary)>,
    /// Position in the book's recency order.
    tick: u64,
}

impl AppDossier {
    fn new(identity: AppIdentity, at: i64, tick: u64) -> Self {
        Self {
            identity,
            versions: Vec::new(),
            first_seen_utc_ms: at,
            last_seen_utc_ms: at,
            live: BTreeSet::new(),
            capabilities: BTreeMap::new(),
            first_network_utc_ms: None,
            last_outbound_utc_ms: None,
            collected: BTreeMap::new(),
            read_occasions: VecDeque::new(),
            last_clipboard_write_utc_ms: None,
            clipper_inputs: VecDeque::new(),
            peak_risk: None,
            latest_risk: None,
            tick,
        }
    }

    /// The identity most recently supplied for this application.
    pub fn identity(&self) -> &AppIdentity {
        &self.identity
    }

    /// Content hashes seen at this path, oldest first (at most [`MAX_CONTENT_VERSIONS`]).
    pub fn versions(&self) -> &[ContentVersion] {
        &self.versions
    }

    /// Earliest observation time.
    pub fn first_seen_utc_ms(&self) -> i64 {
        self.first_seen_utc_ms
    }

    /// Latest observation time.
    pub fn last_seen_utc_ms(&self) -> i64 {
        self.last_seen_utc_ms
    }

    /// Process instances currently registered as live, in key order.
    pub fn live_instances(&self) -> impl Iterator<Item = ProcessKey> + '_ {
        self.live.iter().copied()
    }

    /// Number of live instances (at most [`MAX_INSTANCES_PER_APP`]).
    pub fn running_instances(&self) -> u32 {
        u32::try_from(self.live.len()).unwrap_or(u32::MAX)
    }

    /// Counter and recent times of one capability; `None` when it was never observed.
    pub fn capability(&self, capability: Capability) -> Option<&CapabilityHistory> {
        self.capabilities.get(&capability)
    }

    /// Time of the first network attempt of any direction, an unreported one
    /// (`direction: None`) included (a cut existing connection is not an
    /// attempt). Only outbound attempts take part in the correlation.
    pub fn first_network_utc_ms(&self) -> Option<i64> {
        self.first_network_utc_ms
    }

    /// Time of the latest outbound network attempt.
    pub fn last_outbound_utc_ms(&self) -> Option<i64> {
        self.last_outbound_utc_ms
    }

    /// Sensitive capabilities exercised since the latest outbound network attempt.
    pub fn collected_since_network(&self) -> Vec<Capability> {
        let mut set = CapSet::default();
        for capability in self.collected.keys() {
            set.insert(*capability);
        }
        set.to_vec()
    }

    /// Time of the application's latest record that counts as a clipboard
    /// write (class `write` or `suspected_rewrite`).
    pub fn last_clipboard_write_utc_ms(&self) -> Option<i64> {
        self.last_clipboard_write_utc_ms
    }

    /// The risk summary shown for this application at time `now`: the
    /// highest-scoring one recorded within [`RECENT_RISK_WINDOW_MS`], as far
    /// as the two stored summaries can tell. The book keeps the peak and the
    /// latest lower one; once the peak is older than the window the latest is
    /// returned, which may not be the highest of what came after the peak.
    pub fn recent_risk(&self, now_utc_ms: i64) -> Option<&RiskSummary> {
        [&self.peak_risk, &self.latest_risk]
            .into_iter()
            .flatten()
            .find(|(at, _)| not_older_than(now_utc_ms, *at, RECENT_RISK_WINDOW_MS))
            .map(|(_, risk)| risk)
    }

    /// The row of this application for the "Applications and rules" view.
    /// `activity` lists the observed capabilities in [`Capability`] order.
    pub fn summary(&self, now_utc_ms: i64) -> AppSummary {
        AppSummary {
            app: self.identity.clone(),
            first_seen_utc_ms: self.first_seen_utc_ms,
            last_seen_utc_ms: self.last_seen_utc_ms,
            running_instances: self.running_instances(),
            running_users: Vec::new(),
            activity: self
                .capabilities
                .iter()
                .map(|(capability, history)| CapabilityCount {
                    capability: *capability,
                    count: history.count,
                    last_utc_ms: history.last_utc_ms,
                })
                .collect(),
            risk: self.recent_risk(now_utc_ms).cloned(),
        }
    }

    fn absorb_identity(&mut self, app: &AppIdentity, at: i64, delta: &mut DossierDelta) {
        if let Some(hash) = &app.sha256
            && !self.versions.iter().any(|version| version.sha256.eq_ignore_ascii_case(hash))
        {
            delta.content_changed = !self.versions.is_empty();
            if self.versions.len() >= MAX_CONTENT_VERSIONS {
                self.versions.remove(0);
            }
            self.versions.push(ContentVersion { sha256: hash.to_ascii_lowercase(), first_seen_utc_ms: at });
        }
        if self.identity != *app {
            self.identity = app.clone();
        }
    }

    fn on_clipboard_read(&mut self, at: i64, context: ClipboardContext, reader: &AppKey, delta: &mut DossierDelta) {
        delta.same_capability_last_hour = count_within(&self.read_occasions, at, HISTORY_WINDOW_MS);
        if context.own_data {
            return;
        }
        self.record_collection(Capability::ClipRead, at);
        push_capped(&mut self.read_occasions, at, TIMESTAMP_RING);

        let (count, window_ms) = window_stats(&self.read_occasions, at, REPEATED_READ_WINDOW_MS);
        if count >= REPEATED_READ_MIN {
            delta.patterns.push(Pattern::RepeatedBackgroundRead { count, window_ms });
        }
        if let Some((writer, within_ms)) = context.browser_write
            && is_shell_host(reader)
        {
            delta.patterns.push(Pattern::ClipboardToShell { writer, reader: reader.clone(), within_ms });
        }
    }

    /// Handles a clipboard write record. Returns whether the record counts
    /// as a write (and so becomes the book-wide last write).
    fn on_clipboard_write(
        &mut self,
        at: i64,
        class: ClipboardWriteClass,
        context: ClipboardContext,
        delta: &mut DossierDelta,
    ) -> bool {
        if !counts_as_write(class) {
            return false;
        }
        if class == ClipboardWriteClass::SuspectedRewrite {
            let repeats = self.clipper_input(at);
            let (victim_writer, within_ms) = match context.previous_writer {
                Some((victim, within_ms)) => (Some(victim), within_ms),
                None => (None, None),
            };
            delta.patterns.push(Pattern::ClipperSuspect {
                basis: ClipperBasis::ReadThenRewrite,
                victim_writer,
                within_ms,
                repeats,
            });
        } else if let Some((victim, Some(within_ms))) = context.previous_writer
            && within_ms <= CLIPPER_FOLLOW_UP_MS
        {
            let repeats = self.clipper_input(at);
            if repeats >= CLIPPER_MIN_REPEATS {
                delta.patterns.push(Pattern::ClipperSuspect {
                    basis: ClipperBasis::FollowUpWrite,
                    victim_writer: Some(victim),
                    within_ms: Some(within_ms),
                    repeats,
                });
            }
        }
        self.last_clipboard_write_utc_ms = Some(self.last_clipboard_write_utc_ms.map_or(at, |last| last.max(at)));
        true
    }

    /// Records one clipper input and returns the inputs within the last hour, this one included.
    fn clipper_input(&mut self, at: i64) -> u32 {
        push_capped(&mut self.clipper_inputs, at, CLIPPER_INPUT_RING);
        count_within(&self.clipper_inputs, at, CLIPPER_REPEAT_WINDOW_MS)
    }

    fn record_collection(&mut self, capability: Capability, at: i64) {
        // An outbound attempt already seen ends collection before it, even
        // when its preceding sensor record was delivered late.
        if self.last_outbound_utc_ms.is_some_and(|last| at < last) {
            return;
        }
        let times = self.collected.entry(capability).or_default();
        times.insert(at);
        if times.len() > TIMESTAMP_RING {
            times.pop_first();
        }
    }

    fn on_network(
        &mut self,
        at: i64,
        direction: Option<NetDirection>,
        existing_connection: bool,
        delta: &mut DossierDelta,
    ) {
        if existing_connection {
            // A consequence of a restriction, not a new attempt: neither a
            // first connection nor the end of a quiet period.
            return;
        }
        self.first_network_utc_ms = Some(self.first_network_utc_ms.map_or(at, |first| first.min(at)));
        // An unreported direction (`None`) is not outbound.
        if direction != Some(NetDirection::Outbound) {
            return;
        }
        let (eligible, quiet_ms) = match self.last_outbound_utc_ms {
            None => (true, None),
            Some(last) => match elapsed_ms(at, last) {
                Some(quiet) => (quiet >= NETWORK_SILENCE_MS, Some(quiet)),
                // The attempt is older than one already seen: not a "first".
                None => (false, None),
            },
        };
        if self.last_outbound_utc_ms.is_some_and(|last| at < last) {
            return;
        }
        let capabilities = self
            .collected
            .iter()
            .filter(|(_, times)| times.first().is_some_and(|collected_at| *collected_at <= at))
            .map(|(capability, _)| *capability)
            .collect::<Vec<_>>();
        if eligible && !capabilities.is_empty() {
            delta.patterns.push(Pattern::CollectedThenFirstNetwork { capabilities, quiet_ms });
        }
        self.collected.retain(|_, times| {
            times.retain(|collected_at| *collected_at > at);
            !times.is_empty()
        });
        self.last_outbound_utc_ms = Some(at);
    }
}

/// Whether a clipboard write record of this class is a write for the
/// patterns: `write` and `suspected_rewrite` are, `render`,
/// `synthesized_by_read` and `denied` are not.
const fn counts_as_write(class: ClipboardWriteClass) -> bool {
    matches!(class, ClipboardWriteClass::Write | ClipboardWriteClass::SuspectedRewrite)
}

/// The capability whose counter an observation increments: the model's
/// `ObservationKind::capability`, except that a network record with
/// `existing_connection` counts nothing. The model files it under `net`, but
/// it is not an attempt, and counting it would make it the application's
/// "first network use".
fn counted_capability(kind: &ObservationKind) -> Option<Capability> {
    match kind {
        ObservationKind::NetworkAttempt { existing_connection: true, .. } => None,
        _ => kind.capability(),
    }
}

/// The most recent clipboard write the book has seen, by any process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardWriteMark {
    /// The writing application; `None` when the write could not be attributed.
    pub app: Option<AppKey>,
    /// The writing process as reported by the sensor.
    pub process: ProcessKey,
    /// Time of the write.
    pub at_utc_ms: i64,
}

/// Counters describing the state of a [`DossierBook`] and what it had to drop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierStats {
    /// Applications currently tracked.
    pub apps: usize,
    /// Live process instances currently tracked.
    pub live_instances: usize,
    /// Observations about a program that were not attributed
    /// (every [`SkipReason`] except `NoSubject`).
    pub skipped: u64,
    /// Dossiers evicted to make room for a new application.
    pub evicted_apps: u64,
    /// New applications refused because the book was full of running ones.
    pub refused_apps: u64,
    /// Times a process instance could not be registered because an instance
    /// cap was reached. Counted per observation, not per instance.
    pub instance_cap_hits: u64,
}

/// Rows of the "Applications and rules" view, as [`DossierBook::summaries`] returns them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRows {
    /// At most the requested number of rows and never more than
    /// [`MAX_APP_SUMMARIES`], best-ranked first.
    pub rows: Vec<AppSummary>,
    /// Applications tracked by the book. When it exceeds `rows.len()` the
    /// lowest-ranked applications were left out and the view is incomplete.
    pub total: usize,
}

/// What [`DossierBook::replay`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayStats {
    /// Records read.
    pub records: u64,
    /// Records that held an observation.
    pub observations: u64,
    /// Observations attributed to an application.
    pub attributed: u64,
    /// Stored risk summaries recorded for their application.
    pub risks_recorded: u64,
    /// `ServiceStart` records, each of which emptied the instance table.
    pub service_starts: u64,
}

#[derive(Clone, Debug)]
struct WriteMark {
    app: Option<Arc<AppKey>>,
    process: ProcessKey,
    at_utc_ms: i64,
}

/// Facts about the clipboard that involve other dossiers, gathered before
/// the subject's dossier is borrowed for writing.
#[derive(Debug, Default)]
struct ClipboardContext {
    /// Read: the reported owner belongs to the reading application.
    own_data: bool,
    /// Read: a browser wrote the clipboard at most 120 s earlier (browser, elapsed ms).
    browser_write: Option<(AppKey, u64)>,
    /// Write: the book-wide last write is by another, known application
    /// (that application, elapsed ms when not negative).
    previous_writer: Option<(AppKey, Option<u64>)>,
}

struct Admitted {
    /// The subject process, when the observation names one (always exact).
    instance: Option<ProcessKey>,
    key: Arc<AppKey>,
    new_app: bool,
}

/// What one journal record did to the book.
struct Replayed {
    delta: Option<DossierDelta>,
    risk_recorded: bool,
    service_start: bool,
}

/// Per-application history for every program the sensors have reported.
/// See the [module documentation](self).
#[derive(Debug, Default)]
pub struct DossierBook {
    apps: BTreeMap<Arc<AppKey>, AppDossier>,
    /// Live process instance -> its application.
    instances: BTreeMap<ProcessKey, Arc<AppKey>>,
    order: Recency<Arc<AppKey>>,
    last_write: Option<WriteMark>,
    skipped: u64,
    evicted_apps: u64,
    refused_apps: u64,
    instance_cap_hits: u64,
}

impl DossierBook {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one observation and returns what it changed and which
    /// patterns it completed.
    ///
    /// `app` is the identity of the program behind the observation when the
    /// caller could resolve it: the value the service stores next to the
    /// observation in the journal record. It is required the first time a
    /// process instance is seen and for a network attempt that names no
    /// process; later observations of a registered instance may pass `None`.
    ///
    /// Never panics and never fails: an observation that cannot be attributed
    /// is reported through [`DossierDelta::skipped`]. The exact rules are in
    /// the [module documentation](self).
    pub fn apply(&mut self, obs: &Observation, app: Option<&AppIdentity>) -> DossierDelta {
        let at = obs.at.utc_ms;
        let Admitted { instance, key, new_app } = match self.admit(&obs.kind, app, at) {
            Ok(admitted) => admitted,
            Err(reason) => return self.skip(&obs.kind, at, reason),
        };
        let mut delta = DossierDelta { app: Some((*key).clone()), new_app, ..DossierDelta::default() };

        let clipboard = self.clipboard_context(&obs.kind, &key, at);
        let exited = matches!(obs.kind, ObservationKind::ProcessExited { .. });
        if let Some(instance) = instance {
            if exited {
                self.forget_instance(&instance);
            } else {
                self.register_instance(instance, &key);
            }
        }

        let Some(dossier) = self.apps.get_mut(&key) else {
            // `admit` returns only keys that have a dossier.
            return self.skip(&obs.kind, at, SkipReason::UnknownProcess);
        };
        if let Some(identity) = app {
            dossier.absorb_identity(identity, at, &mut delta);
        }
        dossier.first_seen_utc_ms = dossier.first_seen_utc_ms.min(at);
        dossier.last_seen_utc_ms = dossier.last_seen_utc_ms.max(at);
        dossier.tick = self.order.touch(Some(dossier.tick), &key);

        if let Some(capability) = counted_capability(&obs.kind) {
            let history = dossier.capabilities.entry(capability).or_default();
            if history.count == 0 {
                delta.first_time_capability = Some(capability);
            }
            delta.same_capability_last_hour = history.count_within(at, HISTORY_WINDOW_MS);
            history.record(at);
        }

        match &obs.kind {
            ObservationKind::ClipboardRead { .. } => dossier.on_clipboard_read(at, clipboard, &key, &mut delta),
            ObservationKind::ClipboardWrite { writer, class, .. } => {
                if dossier.on_clipboard_write(at, *class, clipboard, &mut delta)
                    && self.last_write.as_ref().is_none_or(|mark| at >= mark.at_utc_ms)
                {
                    self.last_write = Some(WriteMark { app: Some(Arc::clone(&key)), process: *writer, at_utc_ms: at });
                }
            }
            ObservationKind::WindowsHook { hook_type, module, succeeded, .. } => {
                if *succeeded && hook::call_sees_keystrokes(*hook_type, module.as_deref()) {
                    dossier.record_collection(Capability::KbdHook, at);
                }
            }
            ObservationKind::RawInputRegistration { usage_page, usage, flags, succeeded, .. } => {
                if *succeeded
                    && raw_input::covers_keyboard(*usage_page, *usage, *flags)
                    && raw_input::in_background(*flags)
                {
                    dossier.record_collection(Capability::KbdRaw, at);
                }
            }
            ObservationKind::KeyStatePolling { .. } => dossier.record_collection(Capability::KbdPoll, at),
            ObservationKind::NetworkAttempt { direction, existing_connection, .. } => {
                dossier.on_network(at, *direction, *existing_connection, &mut delta);
            }
            // Not about a program: `admit` skipped them with `NoSubject`
            // before this point; listed so that a new kind must be placed.
            ObservationKind::PortScan { .. } | ObservationKind::InboundSummary { .. } => {}
            ObservationKind::Security { .. }
            | ObservationKind::ProcessStarted { .. }
            | ObservationKind::ProcessSeen { .. }
            | ObservationKind::ProcessExited { .. }
            | ObservationKind::SessionChanged { .. }
            | ObservationKind::SourceStateChanged { .. }
            | ObservationKind::CoverageGap { .. }
            | ObservationKind::SelfTest { .. } => {}
        }
        delta
    }

    /// Applies one journal record: the replay entry point.
    ///
    /// An observation record is applied with the identity stored in it and
    /// its stored risk summary, if any, is recorded for the application at
    /// the observation's time; the delta is returned. A `ServiceStart` record
    /// calls [`DossierBook::service_started`]. Every other record changes
    /// nothing. `None` is returned for records that hold no observation.
    pub fn apply_record(&mut self, record: &JournalRecord) -> Option<DossierDelta> {
        self.replay_one(record).delta
    }

    /// Applies journal records in the order given (oldest first) and says
    /// what was done. See
    /// [Rebuilding after a restart](self#rebuilding-after-a-restart).
    pub fn replay<'a>(&mut self, records: impl IntoIterator<Item = &'a JournalRecord>) -> ReplayStats {
        let mut stats = ReplayStats::default();
        for record in records {
            let done = self.replay_one(record);
            stats.records = stats.records.saturating_add(1);
            if let Some(delta) = &done.delta {
                stats.observations = stats.observations.saturating_add(1);
                stats.attributed = stats.attributed.saturating_add(u64::from(delta.app.is_some()));
            }
            stats.risks_recorded = stats.risks_recorded.saturating_add(u64::from(done.risk_recorded));
            stats.service_starts = stats.service_starts.saturating_add(u64::from(done.service_start));
        }
        stats
    }

    /// The service (re)started: forgets which process instances are alive
    /// and who wrote the clipboard last, and returns how many instances were
    /// dropped. Histories, counters and recorded risk stay.
    ///
    /// Liveness does not survive a restart of the service: processes may
    /// have exited while nobody was watching, and the clipboard may have
    /// changed. The running processes are registered again by the
    /// `ProcessSeen` observations that follow.
    pub fn service_started(&mut self) -> usize {
        let dropped = self.instances.len();
        self.instances.clear();
        for dossier in self.apps.values_mut() {
            dossier.live.clear();
        }
        self.last_write = None;
        dropped
    }

    /// The dossier of an application, if it is tracked.
    pub fn get(&self, app: &AppKey) -> Option<&AppDossier> {
        self.apps.get(app)
    }

    /// The application of a live process instance registered by an earlier `apply`.
    pub fn app_of(&self, process: &ProcessKey) -> Option<&AppKey> {
        self.instances.get(process).map(|key| key.as_ref())
    }

    /// Number of tracked applications (at most [`MAX_APPS`]).
    pub fn len(&self) -> usize {
        self.apps.len()
    }

    /// Whether no application is tracked.
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    /// The most recent clipboard write seen by the book, attributed or not.
    /// `None` before the first one and after [`DossierBook::service_started`].
    pub fn last_clipboard_write(&self) -> Option<ClipboardWriteMark> {
        self.last_write.as_ref().map(|mark| ClipboardWriteMark {
            app: mark.app.as_deref().cloned(),
            process: mark.process,
            at_utc_ms: mark.at_utc_ms,
        })
    }

    /// Sizes and drop counters.
    pub fn stats(&self) -> DossierStats {
        DossierStats {
            apps: self.apps.len(),
            live_instances: self.instances.len(),
            skipped: self.skipped,
            evicted_apps: self.evicted_apps,
            refused_apps: self.refused_apps,
            instance_cap_hits: self.instance_cap_hits,
        }
    }

    /// The rows for the "Applications and rules" view (`get_apps`): at most
    /// `limit` of them and never more than [`MAX_APP_SUMMARIES`].
    ///
    /// The order is deterministic and decides which applications are left
    /// out when there are more than the limit:
    ///
    /// 1. the level of the application's recent recorded risk, highest first
    ///    (`suspicious`, `attention`, `info`, then applications without a
    ///    recent summary), so the cap never hides an application that
    ///    deserved attention behind quiet ones;
    /// 2. most recently seen first;
    /// 3. application key, ascending.
    ///
    /// `now_utc_ms` only decides which recorded risk summary is still recent
    /// ([`AppDossier::recent_risk`]); `risk` is `None` unless the caller fed
    /// [`DossierBook::record_risk`]. [`AppRows::total`] is the number of
    /// tracked applications, so the caller can say that rows are missing.
    pub fn summaries(&self, now_utc_ms: i64, limit: usize) -> AppRows {
        let mut ranked: Vec<(Option<RiskLevel>, &AppDossier)> = self
            .apps
            .values()
            .map(|dossier| (dossier.recent_risk(now_utc_ms).map(|risk| risk.level), dossier))
            .collect();
        ranked.sort_by(|(level_a, a), (level_b, b)| {
            level_b
                .cmp(level_a)
                .then_with(|| b.last_seen_utc_ms.cmp(&a.last_seen_utc_ms))
                .then_with(|| a.identity.key.cmp(&b.identity.key))
        });
        let rows = ranked
            .into_iter()
            .take(limit.min(MAX_APP_SUMMARIES))
            .map(|(_, dossier)| dossier.summary(now_utc_ms))
            .collect();
        AppRows { rows, total: self.apps.len() }
    }

    /// Remembers a risk summary computed for an observation of `app`, so that
    /// [`DossierBook::summaries`] can show the highest recent one. Pass the
    /// time of the observation, as [`DossierBook::apply_record`] does.
    ///
    /// Returns `false`, storing nothing, when the application is not tracked
    /// or the summary exceeds [`MAX_RISK_REASONS`] / [`MAX_RISK_BYTES`].
    pub fn record_risk(&mut self, app: &AppKey, risk: &RiskSummary, at_utc_ms: i64) -> bool {
        if risk.reasons.len() > MAX_RISK_REASONS
            || risk.alternatives.len() > MAX_RISK_REASONS
            || risk_bytes(risk) > MAX_RISK_BYTES
        {
            return false;
        }
        let Some(dossier) = self.apps.get_mut(app) else {
            return false;
        };
        let replaces_peak = dossier.peak_risk.as_ref().is_none_or(|(peak_at, peak)| {
            risk.score >= peak.score || !not_older_than(at_utc_ms, *peak_at, RECENT_RISK_WINDOW_MS)
        });
        if replaces_peak {
            dossier.peak_risk = Some((at_utc_ms, risk.clone()));
            dossier.latest_risk = None;
        } else {
            dossier.latest_risk = Some((at_utc_ms, risk.clone()));
        }
        true
    }

    /// Drops every registered instance for which `is_alive` returns `false`
    /// and returns how many were dropped.
    ///
    /// Use it after a coverage gap of the process sensor, or periodically: an
    /// exit the book never saw otherwise keeps an instance "live" until its
    /// PID is reused or the service restarts, and an application with a live
    /// instance is never evicted. The call is not stored in the journal, so
    /// a replay does not repeat it.
    pub fn retain_instances(&mut self, mut is_alive: impl FnMut(&ProcessKey) -> bool) -> usize {
        let dead: Vec<ProcessKey> = self.instances.keys().filter(|key| !is_alive(key)).copied().collect();
        for key in &dead {
            self.forget_instance(key);
        }
        dead.len()
    }

    fn replay_one(&mut self, record: &JournalRecord) -> Replayed {
        match &record.body {
            RecordBody::Observation { observation, app, risk, .. } => {
                let delta = self.apply(observation, app.as_ref());
                let risk_recorded = match (&delta.app, risk) {
                    (Some(key), Some(risk)) => self.record_risk(key, risk, observation.at.utc_ms),
                    _ => false,
                };
                Replayed { delta: Some(delta), risk_recorded, service_start: false }
            }
            RecordBody::ServiceStart { .. } => {
                self.service_started();
                Replayed { delta: None, risk_recorded: false, service_start: true }
            }
            RecordBody::Policy { .. }
            | RecordBody::ServiceStop { .. }
            | RecordBody::Checkpoint { .. }
            | RecordBody::SystemSettingChanged { .. }
            | RecordBody::JournalPruned { .. }
            | RecordBody::NetBlockChanged { .. } => {
                Replayed { delta: None, risk_recorded: false, service_start: false }
            }
        }
    }

    /// The attribution rules plus creation of the dossier.
    fn admit(&mut self, kind: &ObservationKind, app: Option<&AppIdentity>, at: i64) -> Result<Admitted, SkipReason> {
        let instance = match kind.subject() {
            Some(subject) if subject.is_exact() => Some(subject),
            Some(_) => return Err(SkipReason::WeakProcessKey),
            // The filtering platform names the program file, not a process.
            None if matches!(kind, ObservationKind::NetworkAttempt { .. }) => None,
            None => return Err(SkipReason::NoSubject),
        };
        let Some(identity) = app else {
            let Some(subject) = instance else {
                return Err(SkipReason::NoIdentity);
            };
            let known = self.instances.get(&subject).cloned();
            return match known {
                Some(key) if self.apps.contains_key(&key) => Ok(Admitted { instance, key, new_app: false }),
                Some(_) => {
                    // Unreachable by construction; drop the dangling entry rather than trust it.
                    self.instances.remove(&subject);
                    Err(SkipReason::UnknownProcess)
                }
                None => Err(SkipReason::UnknownProcess),
            };
        };

        if identity_bytes(identity) > MAX_IDENTITY_BYTES {
            return Err(SkipReason::IdentityTooLarge);
        }
        if let Some((key, _)) = self.apps.get_key_value(&identity.key) {
            return Ok(Admitted { instance, key: Arc::clone(key), new_app: false });
        }
        if self.apps.len() >= MAX_APPS && !self.evict_idle_app() {
            self.refused_apps = self.refused_apps.saturating_add(1);
            return Err(SkipReason::BookFull);
        }
        let key = Arc::new(identity.key.clone());
        let tick = self.order.touch(None, &key);
        self.apps.insert(Arc::clone(&key), AppDossier::new(identity.clone(), at, tick));
        Ok(Admitted { instance, key, new_app: true })
    }

    fn skip(&mut self, kind: &ObservationKind, at: i64, reason: SkipReason) -> DossierDelta {
        if reason != SkipReason::NoSubject {
            self.skipped = self.skipped.saturating_add(1);
        }
        match kind {
            ObservationKind::ClipboardWrite { writer, class, .. } if counts_as_write(*class) => {
                // Someone the book cannot name owns the clipboard now.
                if self.last_write.as_ref().is_none_or(|mark| at >= mark.at_utc_ms) {
                    self.last_write = Some(WriteMark { app: None, process: *writer, at_utc_ms: at });
                }
            }
            ObservationKind::ProcessExited { process, .. } if process.is_exact() => {
                self.forget_instance(process);
            }
            _ => {}
        }
        DossierDelta::not_attributed(reason)
    }

    fn clipboard_context(&self, kind: &ObservationKind, key: &Arc<AppKey>, at: i64) -> ClipboardContext {
        match kind {
            ObservationKind::ClipboardRead { caller, owner, .. } => {
                let owner_app: Option<Arc<AppKey>> = match owner {
                    Some(owner) if owner.is_exact() && owner == caller => Some(Arc::clone(key)),
                    Some(owner) if owner.is_exact() => self.instances.get(owner).cloned(),
                    Some(_) | None => None,
                };
                let own_data = owner_app.as_ref().is_some_and(|app| app == key);
                let writer: Option<(Arc<AppKey>, i64)> = match owner {
                    Some(_) => owner_app.and_then(|app| {
                        let wrote_at = self.apps.get(&app)?.last_clipboard_write_utc_ms?;
                        Some((app, wrote_at))
                    }),
                    None => {
                        self.last_write.as_ref().and_then(|mark| Some((Arc::clone(mark.app.as_ref()?), mark.at_utc_ms)))
                    }
                };
                let browser_write =
                    writer.filter(|(app, _)| app != key && is_browser(app)).and_then(|(app, wrote_at)| {
                        let within =
                            elapsed_ms(at, wrote_at).filter(|elapsed| *elapsed <= CLIPBOARD_TO_SHELL_WINDOW_MS)?;
                        Some(((*app).clone(), within))
                    });
                ClipboardContext { own_data, browser_write, previous_writer: None }
            }
            ObservationKind::ClipboardWrite { class, .. } if counts_as_write(*class) => {
                let previous_writer = self.last_write.as_ref().filter(|mark| mark.at_utc_ms <= at).and_then(|mark| {
                    let previous = mark.app.as_ref()?;
                    (previous != key).then(|| ((**previous).clone(), elapsed_ms(at, mark.at_utc_ms)))
                });
                ClipboardContext { previous_writer, ..ClipboardContext::default() }
            }
            _ => ClipboardContext::default(),
        }
    }

    fn register_instance(&mut self, instance: ProcessKey, key: &Arc<AppKey>) {
        match self.instances.get(&instance).cloned() {
            Some(current) if current == *key => return,
            // The same instance reported under another application key: follow the newer report.
            Some(_) => {
                self.forget_instance(&instance);
            }
            None => {}
        }
        // A PID belongs to one process at a time: an instance with the same
        // PID and an older creation time is gone, even if its exit was missed.
        let same_pid: Vec<ProcessKey> = self
            .instances
            .range(ProcessKey::new(instance.pid, 0)..=ProcessKey::new(instance.pid, u64::MAX))
            .map(|(other, _)| *other)
            .collect();
        for other in same_pid {
            if other.created > instance.created {
                // The incoming event is a late one about the previous holder of the PID.
                return;
            }
            self.forget_instance(&other);
        }
        if self.instances.len() >= MAX_LIVE_INSTANCES {
            self.instance_cap_hits = self.instance_cap_hits.saturating_add(1);
            return;
        }
        let Some(dossier) = self.apps.get_mut(key) else {
            return;
        };
        if dossier.live.len() >= MAX_INSTANCES_PER_APP {
            self.instance_cap_hits = self.instance_cap_hits.saturating_add(1);
            return;
        }
        dossier.live.insert(instance);
        self.instances.insert(instance, Arc::clone(key));
    }

    fn forget_instance(&mut self, instance: &ProcessKey) -> bool {
        let Some(key) = self.instances.remove(instance) else {
            return false;
        };
        if let Some(dossier) = self.apps.get_mut(&key) {
            dossier.live.remove(instance);
        }
        true
    }

    /// Evicts the least recently seen application that has no live instance.
    fn evict_idle_app(&mut self) -> bool {
        let victim = self
            .order
            .oldest_first()
            .find(|key| self.apps.get(*key).is_some_and(|dossier| dossier.live.is_empty()))
            .cloned();
        let Some(key) = victim else {
            return false;
        };
        if let Some(dossier) = self.apps.remove(&key) {
            self.order.remove(dossier.tick);
        }
        self.evicted_apps = self.evicted_apps.saturating_add(1);
        true
    }
}

/// File name component of a normalised application key.
fn file_name(key: &AppKey) -> &str {
    let path = key.as_str();
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn is_shell_host(key: &AppKey) -> bool {
    let name = file_name(key);
    SHELL_HOSTS.iter().any(|shell| name.eq_ignore_ascii_case(shell))
}

fn is_browser(key: &AppKey) -> bool {
    let name = file_name(key);
    BROWSERS.iter().any(|browser| name.eq_ignore_ascii_case(browser))
}

fn identity_bytes(app: &AppIdentity) -> usize {
    let optional = |text: &Option<String>| text.as_ref().map_or(0, String::len);
    app.key.as_str().len()
        + app.path.len()
        + optional(&app.sha256)
        + optional(&app.md5)
        + optional(&app.run_as)
        + app.signer.as_ref().map_or(0, |signer| signer.subject.len())
        + optional(&app.package_family)
        + optional(&app.service)
        + optional(&app.file_version)
}

fn risk_bytes(risk: &RiskSummary) -> usize {
    risk.reasons.iter().map(|reason| reason.code.len()).sum::<usize>()
        + risk.alternatives.iter().map(String::len).sum::<usize>()
}

fn push_capped(ring: &mut VecDeque<i64>, value: i64, cap: usize) {
    while ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(value);
}

fn count_within(ring: &VecDeque<i64>, now: i64, window_ms: u64) -> u32 {
    window_stats(ring, now, window_ms).0
}

/// Number of entries with `0 <= now - entry <= window`, and the largest such difference.
fn window_stats(ring: &VecDeque<i64>, now: i64, window_ms: u64) -> (u32, u64) {
    let mut count = 0u32;
    let mut span = 0u64;
    for entry in ring {
        if let Some(elapsed) = elapsed_ms(now, *entry)
            && elapsed <= window_ms
        {
            count = count.saturating_add(1);
            span = span.max(elapsed);
        }
    }
    (count, span)
}

/// `true` unless `at` lies more than `window_ms` before `now`. A time in the
/// future of `now` (clock adjustment) counts as recent.
fn not_older_than(now: i64, at: i64, window_ms: u64) -> bool {
    elapsed_ms(now, at).is_none_or(|elapsed| elapsed <= window_ms)
}

#[cfg(test)]
mod tests;
