//! Clipboard calls: the raw facts of the Win32k provider and the normaliser
//! that turns them into final observations.
//!
//! This module is pure: it calls no Windows API and reads no clock. Every
//! time is a parameter, so every rule below is tested without a system.
//!
//! # The problem
//!
//! The provider reports three things (laboratory record
//! `lab/results/26200.9974/findings.json`, Windows 11 build 26200.9974):
//!
//! | Event | Raw call | What it means | What it lacks |
//! |-------|----------|---------------|---------------|
//! | 463 | [`ClipboardCall::Read`] | one `GetClipboardData` call, written before data is delivered, also for a call that fails | format, result |
//! | 460 | [`ClipboardCall::Set`] | one `SetClipboardData` call, written at entry, also for a call that fails | format, result, sequence number |
//! | 459 | [`ClipboardCall::SetDenied`] | the call of the preceding 460 was refused by a job object's user-interface restriction | - |
//!
//! One paste is several 463; one copy is several 460 (one per format); a
//! process can produce about a million 463 per second with failing calls.
//! And a 460 is not always a write by the program named in it:
//!
//! * the clipboard owner answers a reader's request for a promised format
//!   with a `SetClipboardData` call (delayed rendering);
//! * Windows converts text for a reader that asks for `CF_TEXT` when only
//!   `CF_UNICODETEXT` is stored, and reports the stored copy as a 460 *of the
//!   reader*;
//! * a refused call is reported like a successful one, followed by a 459.
//!
//! [`ClipboardNormalizer`] folds repeated calls into records with a call
//! count (rule A), gives every 460 a class (rule B) and watches the calls it
//! excused as conversions for signs that they replaced the clipboard after
//! all (rule C).
//!
//! # Input, output, time
//!
//! * Input: [`ClipboardCall`] values in the order the source delivered them,
//!   through [`ClipboardNormalizer::push`]. `at` is the event time in 100 ns
//!   ticks since 1601-01-01 UTC (the time in the ETW event header).
//! * Output: `r13_model::Observation` values appended to the vector the
//!   caller passes: `ClipboardRead` and `ClipboardWrite`, source
//!   `Win32kClipboard`, `at` = the time of the first call folded into the
//!   record, converted by the [`EventClock`] given to
//!   [`ClipboardNormalizer::new`].
//! * The normaliser keeps a *watermark*: the latest time it has been told
//!   about, by a call or by [`ClipboardNormalizer::tick`]. All waiting (rule
//!   A step 3, rule B step 6, the expiry in rule C) is measured against the
//!   watermark, never against a clock. Calls are delivered per processor
//!   buffer, so a call can arrive with a time well behind the watermark (it
//!   is *late*); every late call is counted like any other.
//! * `tick(t)` is a promise by the caller: *every call made before `t` has
//!   already been pushed*. It moves the watermark and also the *promised
//!   time*, the one thing that lets rule B step 6 stop waiting for a 459
//!   exactly. A real-time ETW session delivers a call up to about 2 s after
//!   it was made (flush timer of 1 s), so the caller must tick with a time
//!   that lies behind the present: `now - `[`RECOMMENDED_TICK_LAG`]. A tick
//!   that breaks the promise loses no call, but a burst that straddles two
//!   deliveries is then released in two records, a 460 delivered after its
//!   463 may no longer be paired with it (it is classed `Write`), and a 459
//!   delivered after its released 460 counts one call too many.
//! * Delay: a read record leaves at most [`SETTLE`] (quiet burst) or
//!   [`MAX_HOLD`] (flood) after its calls, plus up to [`SCAN_QUANTUM`] when
//!   later calls drive the release, or plus the lag of the ticks when ticks
//!   drive it. A write record additionally waits until a 459 for its newest
//!   call can no longer come (rule B step 6): with the recommended ticks
//!   that is about [`RECOMMENDED_TICK_LAG`] after the call. A
//!   `SuspectedRewrite` record leaves at once.
//! * Sessions: rule C compares sequence numbers, which are counters of one
//!   window station. The events name no window station and no session, so
//!   the caller supplies a lookup from process to Terminal Services session
//!   ([`SessionOf`]). A process whose session the lookup does not know is a
//!   group of its own. An unknown answer is asked again next time; a known
//!   one is remembered while the process is tracked.
//!
//! # Rule A: reads
//!
//! 1. A 463 is folded into the pending record with the same caller, the same
//!    owner and the same sequence number: its `calls` grows by one. Without
//!    such a record a new one starts with `calls = 1`.
//! 2. The owner is part of the key so that one record never mixes reads of
//!    the process's own data with reads of somebody else's. (The owner
//!    changes at one sequence number only when the owner window goes away.)
//! 3. A pending record is released when the watermark is [`SETTLE`] past its
//!    last call (the burst is over) or [`MAX_HOLD`] past its first call (the
//!    burst does not end: a flood). Calls start the release scan at most once
//!    per [`SCAN_QUANTUM`] of watermark movement; [`ClipboardNormalizer::tick`]
//!    always scans. After a release the next call starts a new record. A
//!    flood of one caller at one sequence number therefore yields one record
//!    per [`MAX_HOLD`], each with the exact number of calls.
//! 4. `calls` never wraps: a record that has reached `u32::MAX` calls is
//!    released at once and the next call starts a new one.
//! 5. A process has at most [`MAX_READ_BURSTS_PER_PROCESS`] pending read
//!    records. One more key releases the oldest pending record of that
//!    process early (it is not dropped).
//! 6. A read of the process's own data (`owner == caller`: `OleFlushClipboard`
//!    does this, and so does any program that pastes what it copied) is
//!    recorded and counted like every other read, so that the record says
//!    exactly what the provider reported. Analytics recognise it from the
//!    record itself: [`is_self_read`] is the test (the caller and the owner
//!    are the same process instance). The evidence level is *not* used for
//!    this: it says how a statement was obtained (this one is `Observed`),
//!    not whether it matters; and no field outside the model would survive
//!    the journal.
//!
//! # Rule B: the class of a `SetClipboardData` call
//!
//! Each process has, besides its pending records, these short-lived notes:
//!
//! * *read credit*: its newest 463, if that read was of somebody else's data
//!   or of a clipboard without an owner window (`owner != caller`). A read
//!   with a later or equal event time replaces the note, a read of its own
//!   data removes it, and a read with an earlier event time (delivered late)
//!   changes nothing.
//! * *render request*: the newest 463 of **another** process that named this
//!   process as the owner (also replaced only by a read that is not older).
//! * *last call*: its most recent 460 that no 459 has claimed yet.
//! * *early denial*: a 459 that was counted without its 460 (step 5).
//!
//! Every note remembers when it *arrived* (the watermark right after the
//! call was pushed). A note is forgotten when the watermark is
//! [`PAIRING_RETENTION`] past the end of its window, counted from the later
//! of its event time and its arrival: a partner delivered with a later
//! buffer still finds it. Pairing itself compares event times only.
//!
//! For a 460 of process P at time `t`, in this order:
//!
//! 1. **Late arrival of a denied call.** If a 459 of P without a 460 before
//!    it was counted (step 5) at a time in `[t, t + PAIR_WINDOW]`, this 460
//!    is the call that 459 belongs to. It is not counted again.
//! 2. **`SynthesizedByRead`** if P has a read credit and
//!    `0 <= t - credit <= `[`PAIR_WINDOW`]. The credit is used up: one read
//!    excuses one call. The call becomes a *candidate* of rule C. When the
//!    read asked for a promised format, the conversion follows the owner's
//!    rendering call, however long that took: a call classed `Render` (step
//!    3) that answers P's read moves the start of P's credit to the time of
//!    that call.
//! 3. **`Render`** if P has a render request and
//!    `0 <= t - request <= `[`RENDER_WINDOW`]. The request is used up: one
//!    read excuses one call.
//! 4. **`Write`** otherwise.
//! 5. **`Denied`**: a 459 of P at time `d` claims P's last call if
//!    `0 <= d - last <= `[`PAIR_WINDOW`]: one call moves from the class it
//!    was given to `Denied`, and a candidate it created is forgotten. A 459
//!    that finds no such call (its 460 was lost or arrives later) is counted
//!    as one `Denied` call of its own.
//! 6. **Folding.** The calls of one process in one class are folded into
//!    one pending record per class (the record starts at its earliest call).
//!    Calls of another class in between do not end the record: a process
//!    that alternates classes yields one record per class per [`MAX_HOLD`],
//!    not one per call. A record is due like a read record (rule A steps 3
//!    and 4), and then:
//!    1. if the record does not hold P's *last call*, or a 459 for that call
//!       can no longer arrive, the record is released;
//!    2. otherwise, if calls are still coming (the last one less than
//!       [`SETTLE`] ago: a flood held for [`MAX_HOLD`]), the record is
//!       released without its newest call, which starts the next record;
//!    3. otherwise the record waits.
//!
//!    "A 459 can no longer arrive" means: a tick has promised a time at or
//!    after `last + PAIR_WINDOW`, or the watermark is [`PAIRING_RETENTION`]
//!    past the later of the call's time and its arrival. The second
//!    condition is no promise, only the delivery delay of a real-time
//!    session; a 459 that comes even later counts one call too many.
//!
//! Evidence: `Write` and `Denied` are `Observed`; `Render` and
//! `SynthesizedByRead` are `Derived` (a rule about neighbouring events
//! decided them).
//!
//! Why these precedences: a denial is stated by the provider itself; the
//! conversion window ([`PAIR_WINDOW`], 5 ms) is ten times narrower than the
//! rendering window ([`RENDER_WINDOW`], 50 ms), so it is the more specific
//! explanation.
//!
//! # Rule C: the suspected rewrite
//!
//! A program that reads the clipboard and replaces it at once (a "clipper"
//! that swaps a copied account number) produces exactly the events of a
//! conversion: its own 463 and, microseconds later, its own 460. The
//! difference shows only in the sequence number: measured on build
//! 26200.9974, a conversion and a rendering leave it unchanged, a
//! replacement raises it (see *Measurements* below).
//!
//! 1. Every call classed `SynthesizedByRead` leaves a candidate: the
//!    process, the sequence number `S` of the read that excused it, the time
//!    of the call and the group of the process (its session, or the process
//!    itself when the session is unknown). One candidate per process: a new
//!    one replaces the old one.
//! 2. A later 463 judges the candidate when its time lies in
//!    `[call, call + CANDIDATE_TTL]` and its caller is the candidate's own
//!    process or a process of the **same group** (the own process always
//!    counts, because its session may have become known only after the
//!    candidate was made). It judges by its sequence number `q`:
//!    * `q == S`: the clipboard did not change, the call was a conversion.
//!      The candidate is forgotten.
//!    * `q < S`: a counter of another window station. Ignored.
//!    * `q > S`: the clipboard changed and nothing visible explains it (step
//!      3 removes the candidates for which something does). One additional
//!      record `ClipboardWrite { class: SuspectedRewrite, calls: 1, rewrite }`
//!      is emitted for the candidate's process, with evidence `Hypothesis`
//!      and the time of the original call. `rewrite` is
//!      `Some(RewriteBasis { judged_by, sequence_before: S, sequence_after: q })`,
//!      where `judged_by` is the caller of the judging 463 (the candidate's
//!      own process or one of its group). The candidate is forgotten.
//!
//!    `rewrite` is `Some` on exactly these records and `None` on every other
//!    `ClipboardWrite` this module emits.
//! 3. A 460 classed `Write` (when it arrives, even if a 459 reclassifies it
//!    later) forgets every candidate whose call is not later than it and
//!    whose group *may share a clipboard* with the writer: every pair of
//!    groups except two different known sessions. This includes a `Write`
//!    by the candidate's own process: the change of the clipboard is then
//!    explained by a call that is reported as that process's write anyway,
//!    and without this an ANSI program that pastes (a conversion) and later
//!    copies something itself would be accused of a rewrite at the paste.
//!    Calls classed `Render` do not forget candidates (a rendering does not
//!    change the sequence number).
//! 4. A candidate expires when the watermark is more than [`CANDIDATE_TTL`]
//!    past its call; the table holds at most [`MAX_CANDIDATES`] (the oldest
//!    is dropped).
//!
//! The record of step 2 is *in addition to* the `SynthesizedByRead` record
//! of the same call, which may already have been released. A consumer that
//! counts calls must not add `SuspectedRewrite` records to the count.
//!
//! # What each record proves and what it does not
//!
//! | Record | Proves | Does not prove |
//! |--------|--------|----------------|
//! | `ClipboardRead` | the process called `GetClipboardData` `calls` times while the clipboard had this sequence number and this owner window | that data was delivered; which format was asked for (a probe for the locale looks like a full read); that the owner produced the data. A self-read (owner = caller) may still be of a format another process appended without taking the ownership |
//! | `Write` | `calls` calls of `SetClipboardData` that no neighbouring event explains otherwise | that the clipboard changed (a failed call looks the same); what was put there; that the user asked for it. It includes promises, renderings that came later than [`RENDER_WINDOW`] and the renderings an owner does when its window is destroyed |
//! | `Render` | the owner called `SetClipboardData` at most 50 ms after another process asked for its data | that the call supplied the promised data and not something new |
//! | `SynthesizedByRead` | a `SetClipboardData` call under the reader's identity at most 5 ms after its own read of data that was not its own: the timing of a text conversion | that the clipboard was left as it was. Rule C exists because of this |
//! | `SuspectedRewrite` | after a call excused as a conversion, the same process or a process of the same session (`rewrite.judged_by`) found a higher sequence number (`rewrite.sequence_after` > `rewrite.sequence_before`), and no call classed `Write` by a process that could share that clipboard was seen in between | who changed the clipboard; how many changes lie between the two numbers (one change can raise the number by more than one, see *Measurements*). `EmptyClipboard` and the OLE ways of clearing are invisible to the provider: a password manager clearing the clipboard, or any program emptying it, produces the same picture. Another window station of the same session has its own counter and can produce it as well |
//! | `Denied` | the call was refused by a job object's user-interface restriction and did not change the clipboard | that the process changed nothing: the lab saw a write-restricted process empty the clipboard successfully, without any event |
//!
//! # Constants
//!
//! | Constant | Value | Why |
//! |----------|-------|-----|
//! | [`SETTLE`] | 300 ms | the calls of one paste or one copy lie microseconds to a few milliseconds apart; 300 ms without a call ends the burst without splitting it, and is shorter than a person needs to paste twice |
//! | [`MAX_HOLD`] | 1 s | bounds the delay of a record and the size of a flood's output: one record per key per second |
//! | [`PAIR_WINDOW`] | 5 ms | the lab saw 0.2 ms between a read and its conversion and 1 µs between a 460 and its 459; 5 ms leaves room for a pre-empted thread and is far below the time a person needs between two actions |
//! | [`RENDER_WINDOW`] | 50 ms | the lab saw 0.5 ms; rendering runs in the owner's message loop and waits for it, so the window is wider. Not measured against a slow owner |
//! | [`PAIRING_RETENTION`] | 2 s | how long past its window a note of rule B is kept, and how long a write record waits for a 459 without a tick, measured on the watermark from the note's arrival, so that calls delivered late (another processor's buffer, flushed at least once per second) still find their partner. It widens no window: pairing compares event times |
//! | [`CANDIDATE_TTL`] | 120 s | long enough for "copy, switch to another program, paste"; short enough that unrelated invisible changes of the clipboard seldom fall inside. A judgement, not a measurement |
//! | [`SCAN_QUANTUM`] | 10 ms | calls trigger the release scan, and the scan before an eviction, at most once per 10 ms of watermark movement, so that a flood does not scan the table at every call |
//! | [`RECOMMENDED_TICK_LAG`] | 3 s | delivery delay of a real-time session (up to about 2 s) plus a margin |
//! | [`MAX_TRACKED_PROCESSES`] | 1024 | processes with pending records or notes |
//! | [`MAX_READ_BURSTS_PER_PROCESS`] | 8 | one paste touches one or two keys |
//! | [`MAX_CANDIDATES`] | 128 | candidates of rule C |
//!
//! # Behaviour at the caps
//!
//! * [`MAX_TRACKED_PROCESSES`]: a process without pending records and
//!   without live notes is forgotten at the next scan. When a new process
//!   finds the table full, a scan runs first (at most once per
//!   [`SCAN_QUANTUM`]); if the table is still full, the process whose last
//!   call is the oldest is evicted: its pending records are released at once
//!   (no call is dropped), its notes are lost. A call that depended on a
//!   lost note is classed `Write`; a 459 for a call released this way counts
//!   one call too many. Finding the evicted process is a linear pass over
//!   the table.
//! * [`MAX_READ_BURSTS_PER_PROCESS`]: rule A step 5.
//! * [`MAX_CANDIDATES`]: the oldest candidate is dropped; a rewrite it stood
//!   for is not suspected any more.
//! * Memory is bounded by these three caps whatever arrives. The number of
//!   *records* is bounded per key (rule A step 3, rule B step 6), not in
//!   total: see the first limit.
//!
//! # Limits and known evasions
//!
//! * **Output is not bounded when the key changes at every call.** A process
//!   that changes the clipboard between its reads gets a new sequence number
//!   each time and thereby one record per call. The model has no way to say
//!   "n reads across several sequence numbers".
//! * **Clearing is invisible.** `EmptyClipboard`, `OleSetClipboard(NULL)` and
//!   `OleUninitialize` change the sequence number without an event. Every
//!   `SuspectedRewrite` has this alternative explanation.
//! * **OLE transfers.** Data taken through `IDataObject::GetData` from a
//!   clipboard that was not flushed travels over COM and produces no 463. A
//!   paste done that way judges no candidate.
//! * **Window stations.** A process on a private window station of the same
//!   session reads another counter: a higher value there produces a false
//!   hypothesis, an equal value a false confirmation.
//! * **Waiting it out.** A rewrite later than [`PAIR_WINDOW`] after the read
//!   is simply a `Write` (reported, with evidence `Observed`). A candidate
//!   that nobody reads after for [`CANDIDATE_TTL`], or that falls out of
//!   the table, is never judged.
//! * **A covering write.** Any call classed `Write` by a process that may
//!   share the clipboard, also a failing one made on purpose, forgets the
//!   candidate. The covering call is itself reported as a write.
//! * **More than one call per read.** One read excuses one call. If Windows
//!   stores more than one converted format for a single read, the second is
//!   classed `Write`. Text conversions were measured with one call each
//!   (*Measurements*); bitmap and metafile conversions were not examined.
//! * **Not distinguishable from a write:** the renderings an owner does when
//!   its window is destroyed (`WM_RENDERALLFORMATS`: no read precedes them),
//!   a rendering later than [`RENDER_WINDOW`] after the request, a second
//!   format rendered for one request, and a conversion later than
//!   [`PAIR_WINDOW`] after the read. All are classed `Write`.
//! * **Not distinguishable from a rendering:** a new copy by the owner at
//!   most 50 ms after another process read its data. Its first call is
//!   classed `Render`.
//! * **Order.** Pairing compares event times; the notes follow the newest
//!   event time, not the order of arrival. A 460 time-stamped before its
//!   463, or delivered before it, is classed `Write`; a 459 delivered before
//!   its 460 is handled (rule B step 1); a 459 delivered after its 460 was
//!   released (rule B step 6) is counted as a call of its own; two threads
//!   of one restricted process whose 460 and 459 interleave can count one
//!   call too many.
//! * **The watermark cannot go back.** One absurd time far in the future
//!   (from a call or from `tick`) makes every later call "late": records are
//!   then released by `tick` and `flush` only, every candidate expires at
//!   once and notes are forgotten only by eviction, until a new normaliser
//!   is created. Memory stays bounded and counts stay exact.
//! * **Lost events.** Calls that ETW lost (crate documentation, *Lost
//!   events*) never reach the normaliser, and it cannot tell. A lost 463 is
//!   a read that is not counted and a judgement of rule C that does not
//!   happen; a lost 460 classed `Write` would have forgotten candidates
//!   (rule C step 3), so its loss can leave a `SuspectedRewrite` that the
//!   visible write would have explained; a lost 459 leaves its call classed
//!   as it was instead of `Denied`. The source's `partial` state and the
//!   coverage gap for the interval are what tell the reader about it.
//! * [`ClipboardNormalizer::flush`] ends an observation period: it releases
//!   every pending record and forgets notes and candidates. A 459 that
//!   arrives after it for a call already released counts one call too many.
//!
//! # Measurements behind the rules
//!
//! Besides the laboratory record, the ignored test
//! `canary::sequence_probe::live_clipboard_sequence_semantics` of this crate
//! measures on a private window station what moves the sequence number
//! (build 26200.9974, one process, one constant text):
//!
//! | Action | Events | Sequence number |
//! |--------|--------|-----------------|
//! | open, `EmptyClipboard`, `SetClipboardData`, close | 460 | +5 |
//! | `GetClipboardData` of a stored format | 463 | unchanged |
//! | `GetClipboardData(CF_TEXT)` with only `CF_UNICODETEXT` stored | 463, then 460 of the reader 0.2 ms later | unchanged |
//! | the same again | 463 | unchanged |
//! | read, `EmptyClipboard`, `SetClipboardData` in one open (a rewrite) | 463, then 460 some 30 µs later | +5 |
//! | `SetClipboardData` replacing a stored format | 460 | +1 |
//! | `EmptyClipboard` alone | none | +1 |
//! | promise a format (`SetClipboardData` with a null handle) | 460 | +5 |
//! | first read of the promised format | 463, then the owner's 460 some 30 µs later | unchanged |
//! | owner window destroyed with a promise outstanding | 460 (from `WM_RENDERALLFORMATS`) | +1 |
//! | owner window destroyed, nothing promised, the owner sets its data again | 460 (from `WM_RENDERALLFORMATS`) | +1 |
//! | owner window destroyed, the owner makes no call | none | unchanged |
//!
//! `WM_RENDERFORMAT` reached the owner once, for the first read of the
//! promised format only; `WM_RENDERALLFORMATS` reached it at every one of
//! the three window destructions, also when nothing was promised. Whether a
//! destruction leaves a trace therefore depends only on what the owner does
//! when asked; a 460 it causes answers no read and is classed `Write`.
//! After the owner window is gone, reads report no owner.
//!
//! The same test replays its recorded calls through the normaliser and
//! checks the classes. Rendering **across two processes** and a rewrite
//! judged by **another** process's read were not produced live by this
//! crate: those sequences are replayed in the unit tests from the laboratory
//! record.

use std::collections::{HashMap, VecDeque};

use r13_model::{ClipboardWriteClass, Evidence, Observation, ObservationKind, ProcessKey, RewriteBasis, SourceId};
use serde::{Deserialize, Serialize};

use crate::clock::EventClock;

/// 100 ns ticks in one millisecond: the unit of every time in this module.
pub const TICKS_PER_MS: u64 = 10_000;

/// A pending record is released when no call was folded into it for this long.
pub const SETTLE: u64 = 300 * TICKS_PER_MS;

/// A pending record is released this long after its first call, whatever follows.
pub const MAX_HOLD: u64 = 1_000 * TICKS_PER_MS;

/// The longest time between a read and the conversion it excuses, and
/// between a `SetClipboardData` call and its denial.
pub const PAIR_WINDOW: u64 = 5 * TICKS_PER_MS;

/// The longest time between a read of somebody's data and the owner's rendering call.
pub const RENDER_WINDOW: u64 = 50 * TICKS_PER_MS;

/// How long past its window a pairing note is kept for calls that are delivered late.
pub const PAIRING_RETENTION: u64 = 2_000 * TICKS_PER_MS;

/// How long a call excused as a conversion stays under watch (rule C).
pub const CANDIDATE_TTL: u64 = 120_000 * TICKS_PER_MS;

/// Calls trigger the release scan at most once per this much event time.
pub const SCAN_QUANTUM: u64 = 10 * TICKS_PER_MS;

/// How far behind the present the time given to [`ClipboardNormalizer::tick`]
/// should lie when the calls come from a real-time ETW session.
pub const RECOMMENDED_TICK_LAG: u64 = 3_000 * TICKS_PER_MS;

/// Cap of the table of processes with pending records or pairing notes.
pub const MAX_TRACKED_PROCESSES: usize = 1024;

/// Cap of the pending read records of one process.
pub const MAX_READ_BURSTS_PER_PROCESS: usize = 8;

/// Cap of the table of calls under watch (rule C).
pub const MAX_CANDIDATES: usize = 128;

/// One clipboard call as the Win32k provider reports it: who and when,
/// nothing about the data.
///
/// `at` is the time in the event header: 100 ns ticks since 1601-01-01 UTC.
/// In JSON it is a decimal string, like every 64-bit value of the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClipboardCall {
    /// Event 463: `caller` called `GetClipboardData`.
    Read {
        caller: ProcessKey,
        /// The process of the clipboard owner window at that moment, if there was one.
        owner: Option<ProcessKey>,
        /// Clipboard sequence number of the caller's window station.
        sequence: u32,
        #[serde(with = "r13_model::wire::u64_decimal")]
        at: u64,
    },
    /// Event 460: `process` called `SetClipboardData`.
    Set {
        process: ProcessKey,
        #[serde(with = "r13_model::wire::u64_decimal")]
        at: u64,
    },
    /// Event 459: the `SetClipboardData` call of `process` was refused by a
    /// job object's user-interface restriction. The call itself was already
    /// reported as [`ClipboardCall::Set`].
    SetDenied {
        process: ProcessKey,
        #[serde(with = "r13_model::wire::u64_decimal")]
        at: u64,
    },
}

impl ClipboardCall {
    /// The process that made the call.
    pub const fn process(&self) -> ProcessKey {
        match self {
            ClipboardCall::Read { caller, .. } => *caller,
            ClipboardCall::Set { process, .. } | ClipboardCall::SetDenied { process, .. } => *process,
        }
    }

    /// Event time of the call (100 ns ticks since 1601-01-01 UTC).
    pub const fn at(&self) -> u64 {
        match self {
            ClipboardCall::Read { at, .. } | ClipboardCall::Set { at, .. } | ClipboardCall::SetDenied { at, .. } => *at,
        }
    }
}

/// The session lookup the caller supplies: the Terminal Services session of
/// a process instance, or `None` when it is not known. The normaliser asks
/// only while a call is under watch (rule C) and remembers a known answer as
/// long as it tracks the process.
pub type SessionOf<'a> = dyn Fn(ProcessKey) -> Option<u32> + 'a;

/// Whether an observation is a read of the reader's own clipboard data
/// (rule A step 6): a `ClipboardRead` whose owner is its caller.
pub fn is_self_read(kind: &ObservationKind) -> bool {
    matches!(kind, ObservationKind::ClipboardRead { caller, owner: Some(owner), .. } if owner == caller)
}

/// Counters of a [`ClipboardNormalizer`] since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NormalizerStats {
    /// 463 pushed.
    pub reads: u64,
    /// 460 pushed.
    pub sets: u64,
    /// 459 pushed.
    pub denials: u64,
    /// 459 that claimed no 460 and were counted as a call of their own.
    pub unpaired_denials: u64,
    /// 460 that arrived after their 459 and were not counted a second time.
    pub late_sets_paired: u64,
    /// Calls with a time before the watermark.
    pub late_calls: u64,
    /// Records emitted, `SuspectedRewrite` records included.
    pub records: u64,
    /// `SuspectedRewrite` records emitted.
    pub hypotheses: u64,
    /// Read records released early at [`MAX_READ_BURSTS_PER_PROCESS`].
    pub early_releases: u64,
    /// Processes evicted at [`MAX_TRACKED_PROCESSES`].
    pub evicted_processes: u64,
    /// Candidates dropped at [`MAX_CANDIDATES`].
    pub candidates_dropped: u64,
    /// Candidates that reached [`CANDIDATE_TTL`] unjudged.
    pub candidates_expired: u64,
}

impl NormalizerStats {
    /// The number of calls the pushed events stand for. The `calls` of all
    /// records except `SuspectedRewrite`, emitted and pending together, add
    /// up to this number.
    pub const fn calls(&self) -> u64 {
        (self.reads + self.sets + self.unpaired_denials).saturating_sub(self.late_sets_paired)
    }
}

/// The classes under which a 460 is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Folded {
    Write,
    Render,
    Synthesized,
    Denied,
}

impl Folded {
    const ALL: [Folded; 4] = [Folded::Write, Folded::Render, Folded::Synthesized, Folded::Denied];

    const fn class(self) -> ClipboardWriteClass {
        match self {
            Folded::Write => ClipboardWriteClass::Write,
            Folded::Render => ClipboardWriteClass::Render,
            Folded::Synthesized => ClipboardWriteClass::SynthesizedByRead,
            Folded::Denied => ClipboardWriteClass::Denied,
        }
    }

    const fn evidence(self) -> Evidence {
        match self {
            Folded::Write | Folded::Denied => Evidence::Observed,
            Folded::Render | Folded::Synthesized => Evidence::Derived,
        }
    }

    /// Position among the records of one process that start at the same time.
    const fn rank(self) -> u8 {
        match self {
            Folded::Write => 1,
            Folded::Render => 2,
            Folded::Synthesized => 3,
            Folded::Denied => 4,
        }
    }
}

/// A pending `ClipboardRead` record.
#[derive(Clone, Copy, Debug)]
struct ReadBurst {
    owner: Option<ProcessKey>,
    sequence: u32,
    first: u64,
    last: u64,
    calls: u32,
}

/// A pending `ClipboardWrite` record.
#[derive(Clone, Copy, Debug)]
struct WriteBurst {
    first: u64,
    last: u64,
    calls: u32,
}

impl WriteBurst {
    const fn one(at: u64) -> Self {
        Self { first: at, last: at, calls: 1 }
    }
}

/// The pending write records of one process, one per class.
#[derive(Debug, Default)]
struct WriteBursts {
    write: Option<WriteBurst>,
    render: Option<WriteBurst>,
    synthesized: Option<WriteBurst>,
    denied: Option<WriteBurst>,
}

impl WriteBursts {
    fn slot(&mut self, class: Folded) -> &mut Option<WriteBurst> {
        match class {
            Folded::Write => &mut self.write,
            Folded::Render => &mut self.render,
            Folded::Synthesized => &mut self.synthesized,
            Folded::Denied => &mut self.denied,
        }
    }

    fn pending(&self) -> impl Iterator<Item = &WriteBurst> {
        [&self.write, &self.render, &self.synthesized, &self.denied].into_iter().flatten()
    }
}

/// Every note of rule B records `arrived`: the watermark right after the
/// call that made the note was pushed. A note is kept, and a 459 is waited
/// for, relative to the later of its event time and its arrival, so that a
/// call delivered late keeps its partner's chance to arrive.
const fn kept_from(at: u64, arrived: u64) -> u64 {
    if at > arrived { at } else { arrived }
}

/// The most recent 460 of a process that no 459 has claimed.
#[derive(Clone, Copy, Debug)]
struct LastSet {
    at: u64,
    arrived: u64,
    class: Folded,
    /// The call created a candidate of rule C.
    candidate: bool,
}

impl LastSet {
    /// A 459 for this call may still arrive (rule B step 6): the caller has
    /// not promised that every call up to the end of its pairing window was
    /// pushed, and the watermark has not moved [`PAIRING_RETENTION`] past
    /// the call's arrival.
    const fn unresolved(&self, now: u64, promised: u64) -> bool {
        promised < self.at.saturating_add(PAIR_WINDOW)
            && now.saturating_sub(kept_from(self.at, self.arrived)) < PAIRING_RETENTION
    }
}

/// The most recent 463 of a process, when it read data that was not its own.
#[derive(Clone, Copy, Debug)]
struct ReadCredit {
    read_at: u64,
    /// Start of the pairing window: the read, or the rendering that answered it.
    pair_from: u64,
    sequence: u32,
    arrived: u64,
}

/// The most recent 463 of another process that named this process as the owner.
#[derive(Clone, Copy, Debug)]
struct RenderRequest {
    at: u64,
    by: ProcessKey,
    arrived: u64,
}

/// A 459 that was counted without its 460.
#[derive(Clone, Copy, Debug)]
struct EarlyDenial {
    at: u64,
    arrived: u64,
}

#[derive(Debug, Default)]
struct ProcessState {
    reads: Vec<ReadBurst>,
    writes: WriteBursts,
    last_set: Option<LastSet>,
    read_credit: Option<ReadCredit>,
    /// Event time of the newest read of the process, of its own data or not
    /// (0 before the first). An older read delivered later changes no note.
    newest_read: u64,
    render_request: Option<RenderRequest>,
    early_denial: Option<EarlyDenial>,
    /// The session, once the lookup knew it.
    session: Option<u32>,
    /// Value of the normaliser's use counter at the last call that touched the process.
    touched: u64,
}

impl ProcessState {
    fn is_idle(&self) -> bool {
        self.reads.is_empty()
            && self.writes.pending().next().is_none()
            && self.last_set.is_none()
            && self.read_credit.is_none()
            && self.render_request.is_none()
            && self.early_denial.is_none()
    }
}

/// The processes whose clipboard sequence numbers are compared with each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    Session(u32),
    /// The session is unknown: the process alone.
    Own(ProcessKey),
}

impl Group {
    /// False only for two different known sessions.
    fn may_share_clipboard_with(self, other: Group) -> bool {
        !matches!((self, other), (Group::Session(a), Group::Session(b)) if a != b)
    }
}

/// A call classed `SynthesizedByRead` that is still under watch.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    process: ProcessKey,
    /// Sequence number of the read that excused the call.
    sequence: u32,
    /// Time of the call.
    set_at: u64,
    group: Group,
}

/// A record on its way out, with what orders it among the records of one release.
#[derive(Debug)]
struct Released {
    order: (u64, u32, u64, u8, u32, u32),
    observation: Observation,
}

fn read_record(clock: &EventClock, caller: ProcessKey, burst: &ReadBurst) -> Released {
    Released {
        order: (burst.first, caller.pid, caller.created, 0, burst.sequence, burst.owner.map_or(0, |owner| owner.pid)),
        observation: Observation {
            at: clock.timestamp(burst.first),
            source: SourceId::Win32kClipboard,
            evidence: Evidence::Observed,
            kind: ObservationKind::ClipboardRead {
                caller,
                owner: burst.owner,
                sequence: burst.sequence,
                calls: burst.calls,
            },
        },
    }
}

fn write_record(clock: &EventClock, writer: ProcessKey, class: Folded, first: u64, calls: u32) -> Released {
    Released {
        order: (first, writer.pid, writer.created, class.rank(), 0, 0),
        observation: Observation {
            at: clock.timestamp(first),
            source: SourceId::Win32kClipboard,
            evidence: class.evidence(),
            kind: ObservationKind::ClipboardWrite { writer, class: class.class(), calls, rewrite: None },
        },
    }
}

/// Rule A step 3: quiet for [`SETTLE`] or held for [`MAX_HOLD`].
const fn is_due(first: u64, last: u64, now: u64) -> bool {
    now.saturating_sub(last) >= SETTLE || now.saturating_sub(first) >= MAX_HOLD
}

/// Counts one call at `at` in a write record. Returns the record to release
/// when it was full (rule A step 4).
fn fold_write(slot: &mut Option<WriteBurst>, at: u64) -> Option<WriteBurst> {
    match slot {
        Some(burst) if burst.calls < u32::MAX => {
            burst.calls += 1;
            burst.first = burst.first.min(at);
            burst.last = burst.last.max(at);
            None
        }
        Some(burst) => Some(std::mem::replace(burst, WriteBurst::one(at))),
        None => {
            *slot = Some(WriteBurst::one(at));
            None
        }
    }
}

/// Takes one call out of a write record. False when there is no pending record.
fn take_one(slot: &mut Option<WriteBurst>) -> bool {
    match slot {
        Some(burst) if burst.calls > 1 => {
            burst.calls -= 1;
            true
        }
        Some(_) => {
            *slot = None;
            true
        }
        None => false,
    }
}

/// Moves every pending record of a process to `released`.
fn drain_state(clock: &EventClock, process: ProcessKey, mut state: ProcessState, released: &mut Vec<Released>) {
    for burst in &state.reads {
        released.push(read_record(clock, process, burst));
    }
    for class in Folded::ALL {
        if let Some(burst) = state.writes.slot(class).take() {
            released.push(write_record(clock, process, class, burst.first, burst.calls));
        }
    }
}

/// Turns raw clipboard calls into final observations. The module
/// documentation is the specification.
#[derive(Debug)]
pub struct ClipboardNormalizer {
    clock: EventClock,
    /// The watermark.
    now: u64,
    /// The latest time given to `tick`: every call made before it has been pushed.
    promised: u64,
    /// Watermark at the last release scan.
    last_scan: u64,
    /// Use counter: orders the processes by their last call.
    touch: u64,
    processes: HashMap<ProcessKey, ProcessState>,
    candidates: VecDeque<Candidate>,
    stats: NormalizerStats,
}

impl ClipboardNormalizer {
    /// A normaliser whose records get their time stamps from `clock`.
    pub fn new(clock: EventClock) -> Self {
        Self {
            clock,
            now: 0,
            promised: 0,
            last_scan: 0,
            touch: 0,
            processes: HashMap::new(),
            candidates: VecDeque::new(),
            stats: NormalizerStats::default(),
        }
    }

    /// Takes one call. Records that become final are appended to `out`:
    /// usually none, because a record waits for the end of its burst.
    ///
    /// `session_of` is asked only while a call is under watch (rule C).
    pub fn push(&mut self, call: &ClipboardCall, session_of: &SessionOf<'_>, out: &mut Vec<Observation>) {
        let at = call.at();
        if at < self.now {
            self.stats.late_calls += 1;
        } else {
            self.now = at;
        }
        match *call {
            ClipboardCall::Read { caller, owner, sequence, at } => {
                self.on_read(caller, owner, sequence, at, session_of, out)
            }
            ClipboardCall::Set { process, at } => self.on_set(process, at, session_of, out),
            ClipboardCall::SetDenied { process, at } => self.on_denied(process, at, out),
        }
        if self.now.saturating_sub(self.last_scan) >= SCAN_QUANTUM {
            self.scan(out);
        }
    }

    /// Moves the watermark to `watermark` (it never moves back) and releases
    /// what is due. The caller promises that every call made before
    /// `watermark` has been pushed: see the module documentation and
    /// [`RECOMMENDED_TICK_LAG`].
    pub fn tick(&mut self, watermark: u64, out: &mut Vec<Observation>) {
        self.now = self.now.max(watermark);
        self.promised = self.promised.max(watermark);
        self.scan(out);
    }

    /// Ends an observation period: releases every pending record at once and
    /// forgets all pairing notes and all candidates.
    pub fn flush(&mut self, out: &mut Vec<Observation>) {
        let mut released = Vec::new();
        for (process, state) in self.processes.drain() {
            drain_state(&self.clock, process, state, &mut released);
        }
        self.candidates.clear();
        self.emit(released, out);
    }

    /// Counters since creation.
    pub const fn stats(&self) -> NormalizerStats {
        self.stats
    }

    /// The latest time the normaliser was told about.
    pub const fn watermark(&self) -> u64 {
        self.now
    }

    /// Processes with pending records or pairing notes (at most [`MAX_TRACKED_PROCESSES`]).
    pub fn tracked_processes(&self) -> usize {
        self.processes.len()
    }

    /// Records waiting for the end of their burst.
    pub fn pending_records(&self) -> usize {
        self.processes.values().map(|state| state.reads.len() + state.writes.pending().count()).sum()
    }

    /// Calls counted in the pending records.
    pub fn pending_calls(&self) -> u64 {
        self.processes
            .values()
            .map(|state| {
                let reads: u64 = state.reads.iter().map(|burst| u64::from(burst.calls)).sum();
                let writes: u64 = state.writes.pending().map(|burst| u64::from(burst.calls)).sum();
                reads + writes
            })
            .sum()
    }

    /// Calls under watch by rule C (at most [`MAX_CANDIDATES`]).
    pub fn open_candidates(&self) -> usize {
        self.candidates.len()
    }

    /// Rule A, the notes of rule B, and the judgement of rule C step 2.
    fn on_read(
        &mut self,
        caller: ProcessKey,
        owner: Option<ProcessKey>,
        sequence: u32,
        at: u64,
        session_of: &SessionOf<'_>,
        out: &mut Vec<Observation>,
    ) {
        self.stats.reads += 1;
        self.make_room(caller, out);
        self.touch += 1;
        let state = self.processes.entry(caller).or_default();
        state.touched = self.touch;
        match state.reads.iter_mut().find(|burst| burst.owner == owner && burst.sequence == sequence) {
            Some(burst) if burst.calls < u32::MAX => {
                burst.calls += 1;
                burst.first = burst.first.min(at);
                burst.last = burst.last.max(at);
            }
            Some(burst) => {
                out.push(read_record(&self.clock, caller, burst).observation);
                self.stats.records += 1;
                *burst = ReadBurst { owner, sequence, first: at, last: at, calls: 1 };
            }
            None => {
                if state.reads.len() >= MAX_READ_BURSTS_PER_PROCESS {
                    let oldest =
                        state.reads.iter().enumerate().min_by_key(|(_, burst)| burst.first).map(|(index, _)| index);
                    if let Some(index) = oldest {
                        let burst = state.reads.remove(index);
                        out.push(read_record(&self.clock, caller, &burst).observation);
                        self.stats.records += 1;
                        self.stats.early_releases += 1;
                    }
                }
                state.reads.push(ReadBurst { owner, sequence, first: at, last: at, calls: 1 });
            }
        }
        // The newest read (by event time) decides whether the next call of
        // this process can be a conversion.
        let arrived = self.now;
        if at >= state.newest_read {
            state.newest_read = at;
            state.read_credit = if owner == Some(caller) {
                None
            } else {
                Some(ReadCredit { read_at: at, pair_from: at, sequence, arrived })
            };
        }

        if let Some(owner) = owner
            && owner != caller
        {
            self.make_room(owner, out);
            self.touch += 1;
            let state = self.processes.entry(owner).or_default();
            state.touched = self.touch;
            if state.render_request.is_none_or(|request| at >= request.at) {
                state.render_request = Some(RenderRequest { at, by: caller, arrived });
            }
        }

        if !self.candidates.is_empty() {
            let group = self.group_of(caller, session_of);
            let clock = self.clock;
            let mut hypotheses = 0u64;
            self.candidates.retain(|candidate| {
                let comparable = candidate.process == caller || candidate.group == group;
                let in_time = at >= candidate.set_at && at - candidate.set_at <= CANDIDATE_TTL;
                if !comparable || !in_time || sequence < candidate.sequence {
                    return true;
                }
                if sequence > candidate.sequence {
                    out.push(Observation {
                        at: clock.timestamp(candidate.set_at),
                        source: SourceId::Win32kClipboard,
                        evidence: Evidence::Hypothesis,
                        kind: ObservationKind::ClipboardWrite {
                            writer: candidate.process,
                            class: ClipboardWriteClass::SuspectedRewrite,
                            calls: 1,
                            // Rule C step 2: the two reads the hypothesis rests on.
                            rewrite: Some(RewriteBasis {
                                judged_by: caller,
                                sequence_before: candidate.sequence,
                                sequence_after: sequence,
                            }),
                        },
                    });
                    hypotheses += 1;
                }
                false
            });
            self.stats.hypotheses += hypotheses;
            self.stats.records += hypotheses;
        }
    }

    /// Rule B steps 1 to 4 and 6, rule C steps 1 and 3.
    fn on_set(&mut self, process: ProcessKey, at: u64, session_of: &SessionOf<'_>, out: &mut Vec<Observation>) {
        self.stats.sets += 1;
        self.make_room(process, out);
        self.touch += 1;
        let state = self.processes.entry(process).or_default();
        state.touched = self.touch;
        let arrived = self.now;

        if let Some(denial) = state.early_denial
            && denial.at >= at
            && denial.at - at <= PAIR_WINDOW
        {
            state.early_denial = None;
            self.stats.late_sets_paired += 1;
            return;
        }

        let mut excused_by_read = None;
        let mut answered_request = None;
        let class = if let Some(credit) = state.read_credit
            && at >= credit.pair_from
            && at - credit.pair_from <= PAIR_WINDOW
        {
            state.read_credit = None;
            excused_by_read = Some(credit.sequence);
            Folded::Synthesized
        } else if let Some(request) = state.render_request
            && at >= request.at
            && at - request.at <= RENDER_WINDOW
        {
            state.render_request = None;
            answered_request = Some(request);
            Folded::Render
        } else {
            Folded::Write
        };
        if let Some(full) = fold_write(state.writes.slot(class), at) {
            out.push(write_record(&self.clock, process, class, full.first, full.calls).observation);
            self.stats.records += 1;
        }
        state.last_set = Some(LastSet { at, arrived, class, candidate: excused_by_read.is_some() });

        if let Some(sequence) = excused_by_read {
            let group = self.group_of(process, session_of);
            self.candidates.retain(|candidate| candidate.process != process);
            if self.candidates.len() >= MAX_CANDIDATES {
                self.candidates.pop_front();
                self.stats.candidates_dropped += 1;
            }
            self.candidates.push_back(Candidate { process, sequence, set_at: at, group });
        } else if let Some(request) = answered_request {
            // The reader's conversion, if one follows, follows this rendering.
            if let Some(reader) = self.processes.get_mut(&request.by)
                && let Some(credit) = reader.read_credit.as_mut()
                && credit.read_at == request.at
                && at >= credit.pair_from
            {
                credit.pair_from = at;
                credit.arrived = credit.arrived.max(arrived);
            }
        } else if !self.candidates.is_empty() {
            let group = self.group_of(process, session_of);
            self.candidates
                .retain(|candidate| at < candidate.set_at || !candidate.group.may_share_clipboard_with(group));
        }
    }

    /// Rule B step 5.
    fn on_denied(&mut self, process: ProcessKey, at: u64, out: &mut Vec<Observation>) {
        self.stats.denials += 1;
        self.make_room(process, out);
        self.touch += 1;
        let state = self.processes.entry(process).or_default();
        state.touched = self.touch;

        let mut forget_candidate = None;
        let denied_at = if let Some(last) = state.last_set
            && at >= last.at
            && at - last.at <= PAIR_WINDOW
            && take_one(state.writes.slot(last.class))
        {
            state.last_set = None;
            if last.candidate {
                forget_candidate = Some(last.at);
            }
            last.at
        } else {
            self.stats.unpaired_denials += 1;
            state.early_denial = Some(EarlyDenial { at, arrived: self.now });
            at
        };
        if let Some(full) = fold_write(state.writes.slot(Folded::Denied), denied_at) {
            out.push(write_record(&self.clock, process, Folded::Denied, full.first, full.calls).observation);
            self.stats.records += 1;
        }
        if let Some(set_at) = forget_candidate {
            self.candidates.retain(|candidate| candidate.process != process || candidate.set_at != set_at);
        }
    }

    /// The group of a process: its session when known (asked once, then
    /// remembered while the process is tracked), otherwise the process itself.
    fn group_of(&mut self, process: ProcessKey, session_of: &SessionOf<'_>) -> Group {
        let state = self.processes.get_mut(&process);
        let known = state.as_ref().and_then(|state| state.session);
        let session = known.or_else(|| session_of(process));
        if let (Some(session), Some(state)) = (session, state) {
            state.session = Some(session);
        }
        session.map_or(Group::Own(process), Group::Session)
    }

    /// Makes sure a new process fits into the table (behaviour at the cap).
    fn make_room(&mut self, process: ProcessKey, out: &mut Vec<Observation>) {
        if self.processes.len() < MAX_TRACKED_PROCESSES || self.processes.contains_key(&process) {
            return;
        }
        // A scan frees the idle processes at once; at most one per scan quantum, so
        // that a stream of new processes against a full table costs one eviction each.
        if self.now.saturating_sub(self.last_scan) >= SCAN_QUANTUM {
            self.scan(out);
            if self.processes.len() < MAX_TRACKED_PROCESSES {
                return;
            }
        }
        let silent_longest = self.processes.iter().min_by_key(|(_, state)| state.touched).map(|(key, _)| *key);
        if let Some(victim) = silent_longest
            && let Some(state) = self.processes.remove(&victim)
        {
            let mut released = Vec::new();
            drain_state(&self.clock, victim, state, &mut released);
            self.stats.evicted_processes += 1;
            self.emit(released, out);
        }
    }

    /// Releases every record that is due, forgets notes that can no longer
    /// be used, processes that have nothing left, and expired candidates.
    fn scan(&mut self, out: &mut Vec<Observation>) {
        let now = self.now;
        let promised = self.promised;
        self.last_scan = now;
        let clock = self.clock;
        let mut released = Vec::new();
        self.processes.retain(|process, state| {
            state.reads.retain(|burst| {
                if !is_due(burst.first, burst.last, now) {
                    return true;
                }
                released.push(read_record(&clock, *process, burst));
                false
            });
            for class in Folded::ALL {
                // The newest call may still be claimed by a 459.
                let unresolved = state.last_set.filter(|last| last.class == class && last.unresolved(now, promised));
                let slot = state.writes.slot(class);
                let Some(burst) = *slot else { continue };
                if !is_due(burst.first, burst.last, now) {
                    continue;
                }
                match unresolved {
                    None => {
                        released.push(write_record(&clock, *process, class, burst.first, burst.calls));
                        *slot = None;
                    }
                    // Still active after the maximum hold (a flood): release all but the newest call.
                    Some(last) if burst.calls > 1 && now.saturating_sub(burst.last) < SETTLE => {
                        released.push(write_record(&clock, *process, class, burst.first, burst.calls - 1));
                        *slot = Some(WriteBurst::one(last.at));
                    }
                    // Quiet: wait for the 459 or for the newest call to be resolved.
                    Some(_) => {}
                }
            }
            let gone = |at: u64, arrived: u64, window: u64| {
                now.saturating_sub(kept_from(at, arrived)) > window + PAIRING_RETENTION
            };
            if state.last_set.is_some_and(|last| gone(last.at, last.arrived, PAIR_WINDOW)) {
                state.last_set = None;
            }
            if state.read_credit.is_some_and(|credit| gone(credit.pair_from, credit.arrived, PAIR_WINDOW)) {
                state.read_credit = None;
            }
            if state.render_request.is_some_and(|request| gone(request.at, request.arrived, RENDER_WINDOW)) {
                state.render_request = None;
            }
            if state.early_denial.is_some_and(|denial| gone(denial.at, denial.arrived, PAIR_WINDOW)) {
                state.early_denial = None;
            }
            !state.is_idle()
        });
        let before = self.candidates.len();
        self.candidates.retain(|candidate| now.saturating_sub(candidate.set_at) <= CANDIDATE_TTL);
        self.stats.candidates_expired += (before - self.candidates.len()) as u64;
        self.emit(released, out);
    }

    /// Appends released records to `out`, oldest first.
    fn emit(&mut self, mut released: Vec<Released>, out: &mut Vec<Observation>) {
        released.sort_by_key(|record| record.order);
        self.stats.records += released.len() as u64;
        out.extend(released.into_iter().map(|record| record.observation));
    }

    /// Test aid: sets the call count of every pending record of a process.
    #[cfg(test)]
    fn preload_calls(&mut self, process: ProcessKey, calls: u32) {
        if let Some(state) = self.processes.get_mut(&process) {
            for burst in &mut state.reads {
                burst.calls = calls;
            }
            for class in Folded::ALL {
                if let Some(burst) = state.writes.slot(class) {
                    burst.calls = calls;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use r13_model::Capability;

    use super::*;

    /// 2025-08-17, an arbitrary event time.
    const T0: u64 = 134_000_000_000_000_000;
    /// Ticks in one microsecond.
    const US: u64 = 10;

    fn key(pid: u32) -> ProcessKey {
        ProcessKey::new(pid, T0 - 1_000_000_000 + u64::from(pid))
    }

    /// What a record says, without its time.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Rec {
        Read { pid: u32, owner: Option<u32>, sequence: u32, calls: u32 },
        Write { pid: u32, class: ClipboardWriteClass, calls: u32 },
    }

    fn rec(observation: &Observation) -> Rec {
        assert_eq!(observation.source, SourceId::Win32kClipboard);
        match &observation.kind {
            ObservationKind::ClipboardRead { caller, owner, sequence, calls } => {
                assert_eq!(observation.evidence, Evidence::Observed);
                Rec::Read { pid: caller.pid, owner: owner.map(|o| o.pid), sequence: *sequence, calls: *calls }
            }
            ObservationKind::ClipboardWrite { writer, class, calls, rewrite } => {
                let evidence = match class {
                    ClipboardWriteClass::Write | ClipboardWriteClass::Denied => Evidence::Observed,
                    ClipboardWriteClass::Render | ClipboardWriteClass::SynthesizedByRead => Evidence::Derived,
                    ClipboardWriteClass::SuspectedRewrite => Evidence::Hypothesis,
                };
                assert_eq!(observation.evidence, evidence, "{observation:?}");
                // The basis is present exactly on a suspected rewrite (rule C step 2).
                assert_eq!(rewrite.is_some(), *class == ClipboardWriteClass::SuspectedRewrite, "{observation:?}");
                Rec::Write { pid: writer.pid, class: *class, calls: *calls }
            }
            other => panic!("not a clipboard record: {other:?}"),
        }
    }

    /// The basis of a suspected rewrite: (pid of `judged_by`, `sequence_before`, `sequence_after`).
    fn basis(observation: &Observation) -> (u32, u32, u32) {
        match observation.kind {
            ObservationKind::ClipboardWrite {
                class: ClipboardWriteClass::SuspectedRewrite,
                rewrite: Some(RewriteBasis { judged_by, sequence_before, sequence_after }),
                ..
            } => (judged_by.pid, sequence_before, sequence_after),
            ref other => panic!("not a suspected rewrite with its basis: {other:?}"),
        }
    }

    /// The full `judged_by` key of a suspected rewrite.
    fn judge(observation: &Observation) -> ProcessKey {
        match observation.kind {
            ObservationKind::ClipboardWrite { rewrite: Some(RewriteBasis { judged_by, .. }), .. } => judged_by,
            ref other => panic!("not a suspected rewrite with its basis: {other:?}"),
        }
    }

    /// Checks the rule C invariants of a record stream: the basis is present
    /// exactly on suspected rewrites, the number grew, and the judging read was
    /// made by the candidate itself or by a process of its group.
    fn check_bases(out: &[Observation], session_of: &SessionOf<'_>) {
        for observation in out {
            if let ObservationKind::ClipboardWrite { writer, class, rewrite, .. } = &observation.kind {
                assert_eq!(rewrite.is_some(), *class == SUSPECTED, "{observation:?}");
                if let Some(basis) = rewrite {
                    assert!(basis.sequence_after > basis.sequence_before, "{observation:?}");
                    let same_group = basis.judged_by == *writer
                        || session_of(basis.judged_by).is_some_and(|s| session_of(*writer) == Some(s));
                    assert!(same_group, "{observation:?}");
                }
            }
        }
    }

    fn read_rec(pid: u32, owner: Option<u32>, sequence: u32, calls: u32) -> Rec {
        Rec::Read { pid, owner, sequence, calls }
    }

    fn write_rec(pid: u32, class: ClipboardWriteClass, calls: u32) -> Rec {
        Rec::Write { pid, class, calls }
    }

    /// Microseconds after `T0` of a record made with the clock of [`Lab`].
    fn micros(observation: &Observation) -> u64 {
        observation.at.mono_ns / 1_000
    }

    /// Sum of `calls` over the records that count calls.
    fn counted_calls(out: &[Observation]) -> u64 {
        out.iter()
            .map(|observation| match observation.kind {
                ObservationKind::ClipboardRead { calls, .. } => u64::from(calls),
                ObservationKind::ClipboardWrite { class: ClipboardWriteClass::SuspectedRewrite, .. } => 0,
                ObservationKind::ClipboardWrite { calls, .. } => u64::from(calls),
                _ => 0,
            })
            .sum()
    }

    fn hypotheses(out: &[Observation]) -> Vec<&Observation> {
        out.iter()
            .filter(|o| {
                matches!(o.kind, ObservationKind::ClipboardWrite { class: ClipboardWriteClass::SuspectedRewrite, .. })
            })
            .collect()
    }

    /// A normaliser, its output, and a session table. Times are microseconds after `T0`.
    struct Lab {
        normalizer: ClipboardNormalizer,
        out: Vec<Observation>,
        sessions: HashMap<ProcessKey, u32>,
    }

    impl Lab {
        fn new() -> Self {
            Self {
                normalizer: ClipboardNormalizer::new(EventClock::new(T0, 0)),
                out: Vec::new(),
                sessions: HashMap::new(),
            }
        }

        /// Every listed process is in `session`.
        fn session(mut self, session: u32, pids: &[u32]) -> Self {
            for pid in pids {
                self.sessions.insert(key(*pid), session);
            }
            self
        }

        fn push(&mut self, call: ClipboardCall) {
            let sessions = &self.sessions;
            self.normalizer.push(&call, &|process| sessions.get(&process).copied(), &mut self.out);
        }

        fn read(&mut self, pid: u32, owner: Option<u32>, sequence: u32, at_us: u64) {
            self.push(ClipboardCall::Read { caller: key(pid), owner: owner.map(key), sequence, at: T0 + at_us * US });
        }

        fn set(&mut self, pid: u32, at_us: u64) {
            self.push(ClipboardCall::Set { process: key(pid), at: T0 + at_us * US });
        }

        fn denied(&mut self, pid: u32, at_us: u64) {
            self.push(ClipboardCall::SetDenied { process: key(pid), at: T0 + at_us * US });
        }

        fn tick(&mut self, at_us: u64) {
            self.normalizer.tick(T0 + at_us * US, &mut self.out);
        }

        /// Lets every burst end: moves the watermark far enough for every pending record.
        fn settle(&mut self) -> Vec<Rec> {
            let later = self.normalizer.watermark().max(T0) + MAX_HOLD + SETTLE;
            self.normalizer.tick(later, &mut self.out);
            assert_eq!(self.normalizer.pending_records(), 0);
            self.recs()
        }

        fn recs(&self) -> Vec<Rec> {
            self.out.iter().map(rec).collect()
        }
    }

    const WRITE: ClipboardWriteClass = ClipboardWriteClass::Write;
    const RENDER: ClipboardWriteClass = ClipboardWriteClass::Render;
    const SYNTHESIZED: ClipboardWriteClass = ClipboardWriteClass::SynthesizedByRead;
    const SUSPECTED: ClipboardWriteClass = ClipboardWriteClass::SuspectedRewrite;
    const DENIED: ClipboardWriteClass = ClipboardWriteClass::Denied;

    const SETTLE_US: u64 = SETTLE / US;
    const MAX_HOLD_US: u64 = MAX_HOLD / US;
    const PAIR_US: u64 = PAIR_WINDOW / US;
    const RENDER_US: u64 = RENDER_WINDOW / US;
    const SCAN_QUANTUM_US: u64 = SCAN_QUANTUM / US;
    const RETENTION_US: u64 = PAIRING_RETENTION / US;

    // ---- the raw call ----

    #[test]
    fn wire_shape_of_a_raw_call() {
        let call = ClipboardCall::Read { caller: key(7), owner: None, sequence: 5, at: T0 };
        let json = serde_json::to_value(call).unwrap();
        assert_eq!(json["type"], "read");
        assert_eq!(json["caller"]["pid"], 7);
        assert_eq!(json["owner"], serde_json::Value::Null);
        assert_eq!(json["sequence"], 5);
        // 64-bit values travel as decimal strings.
        assert_eq!(json["at"], "134000000000000000");
        assert_eq!(serde_json::from_value::<ClipboardCall>(json).unwrap(), call);

        let set = ClipboardCall::Set { process: key(7), at: T0 + 1 };
        assert_eq!(serde_json::to_value(set).unwrap()["type"], "set");
        let denied = ClipboardCall::SetDenied { process: key(7), at: T0 + 2 };
        assert_eq!(serde_json::to_value(denied).unwrap()["type"], "set_denied");
        assert_eq!(
            (set.process(), set.at(), denied.at(), call.process(), call.at()),
            (key(7), T0 + 1, T0 + 2, key(7), T0)
        );
    }

    // ---- rule A ----

    /// Lab q2e: `OleGetClipboard` is two 463, `IDataObject::GetData` after a flush one more.
    #[test]
    fn repeated_reads_of_one_sequence_number_are_one_record() {
        let mut lab = Lab::new();
        lab.read(62800, Some(61920), 9, 0);
        lab.read(62800, Some(61920), 9, 40);
        lab.read(62800, Some(61920), 9, 900);
        assert!(lab.recs().is_empty(), "a record waits for the end of its burst");
        assert_eq!((lab.normalizer.pending_records(), lab.normalizer.pending_calls()), (1, 3));
        assert_eq!(lab.settle(), [read_rec(62800, Some(61920), 9, 3)]);
        assert_eq!(micros(&lab.out[0]), 0, "the record carries the time of its first call");
        assert_eq!(lab.out[0].kind.capability(), Some(Capability::ClipRead));
    }

    #[test]
    fn a_read_record_is_released_when_the_burst_is_quiet_for_the_settle_time() {
        let mut lab = Lab::new();
        lab.read(1, None, 5, 0);
        lab.read(1, None, 5, 1_000);
        lab.tick(1_000 + SETTLE_US - 1);
        assert!(lab.recs().is_empty());
        lab.tick(1_000 + SETTLE_US);
        assert_eq!(lab.recs(), [read_rec(1, None, 5, 2)]);
        // The next call starts a new record.
        lab.read(1, None, 5, 1_000 + SETTLE_US + 1);
        assert_eq!(lab.settle(), [read_rec(1, None, 5, 2), read_rec(1, None, 5, 1)]);
    }

    #[test]
    fn a_read_record_is_released_by_later_calls_of_other_processes_without_a_tick() {
        let mut lab = Lab::new();
        lab.read(1, None, 5, 0);
        lab.read(2, None, 5, SETTLE_US - 1);
        assert!(lab.recs().is_empty());
        // Due now, but calls start a release scan at most once per scan quantum of event time.
        lab.set(3, SETTLE_US);
        assert!(lab.recs().is_empty());
        lab.set(4, SETTLE_US - 1 + SCAN_QUANTUM_US);
        assert_eq!(lab.recs(), [read_rec(1, None, 5, 1)]);
    }

    #[test]
    fn a_burst_that_does_not_end_is_cut_at_the_maximum_hold() {
        let mut lab = Lab::new();
        // One read every 100 ms: never quiet for the settle time.
        for step in 0..=25u64 {
            lab.read(1, Some(2), 5, step * 100_000);
        }
        // Steps 0..=10 (the call at 1.0 s closes the first record), 11..=21, then the rest.
        assert_eq!(lab.recs(), [read_rec(1, Some(2), 5, 11), read_rec(1, Some(2), 5, 11)]);
        assert_eq!((micros(&lab.out[0]), micros(&lab.out[1])), (0, 1_100_000));
        assert_eq!(lab.settle()[2], read_rec(1, Some(2), 5, 4));
    }

    #[test]
    fn another_sequence_number_or_owner_is_another_record() {
        let mut lab = Lab::new();
        lab.read(1, Some(2), 5, 0);
        lab.read(1, Some(2), 6, 10);
        lab.read(1, Some(3), 6, 20);
        lab.read(1, None, 6, 30);
        lab.read(1, Some(2), 5, 40);
        lab.read(9, Some(2), 5, 50);
        assert_eq!(
            lab.settle(),
            [
                read_rec(1, Some(2), 5, 2),
                read_rec(1, Some(2), 6, 1),
                read_rec(1, Some(3), 6, 1),
                read_rec(1, None, 6, 1),
                read_rec(9, Some(2), 5, 1),
            ]
        );
    }

    /// Lab q8: a process makes about a million failing `GetClipboardData` calls per second.
    #[test]
    fn a_million_failed_reads_in_one_second_are_one_record() {
        let mut lab = Lab::new();
        for call in 0..1_000_000u64 {
            lab.read(4242, None, 7, call);
            if call % 100_000 == 0 {
                assert_eq!((lab.normalizer.tracked_processes(), lab.normalizer.pending_records()), (1, 1));
            }
        }
        assert!(lab.recs().is_empty(), "the flood is shorter than the maximum hold");
        assert_eq!(lab.normalizer.pending_calls(), 1_000_000);
        assert_eq!(lab.settle(), [read_rec(4242, None, 7, 1_000_000)]);
        assert_eq!(lab.normalizer.stats().calls(), 1_000_000);
        // The pairing note of the last read is kept for late calls, then the process is forgotten.
        lab.tick(1_000_000 + PAIR_US + RETENTION_US + 1);
        assert_eq!(lab.normalizer.tracked_processes(), 0);
        assert_eq!(lab.out.len(), 1);
    }

    #[test]
    fn a_read_flood_yields_one_record_per_maximum_hold_with_exact_counts() {
        let mut lab = Lab::new();
        // 3.5 s, one call every 20 µs.
        let total = 175_000u64;
        for call in 0..total {
            lab.read(4242, Some(1), 7, call * 20);
            assert!(lab.normalizer.pending_records() <= 1);
        }
        lab.settle();
        assert_eq!(lab.out.len(), 4, "0-1 s, 1-2 s, 2-3 s and the rest");
        assert_eq!(counted_calls(&lab.out), total);
        for pair in lab.out.windows(2) {
            assert!(micros(&pair[1]) - micros(&pair[0]) >= MAX_HOLD_US, "records of one key are a maximum hold apart");
        }
    }

    /// Lab q2e: `OleFlushClipboard` reads the process's own data.
    #[test]
    fn a_read_of_own_data_is_recorded_and_recognisable() {
        let mut lab = Lab::new();
        lab.read(61920, Some(61920), 7, 0);
        lab.read(61920, Some(61920), 7, 30);
        lab.read(62800, Some(61920), 7, 60);
        lab.read(62800, None, 7, 90);
        assert_eq!(
            lab.settle(),
            [read_rec(61920, Some(61920), 7, 2), read_rec(62800, Some(61920), 7, 1), read_rec(62800, None, 7, 1)]
        );
        let flags: Vec<bool> = lab.out.iter().map(|o| is_self_read(&o.kind)).collect();
        assert_eq!(flags, [true, false, false]);
        assert!(!is_self_read(&ObservationKind::ClipboardWrite {
            writer: key(1),
            class: WRITE,
            calls: 1,
            rewrite: None
        }));
    }

    #[test]
    fn a_process_that_alternates_between_own_and_foreign_data_keeps_the_two_apart() {
        let mut lab = Lab::new();
        for step in 0..6u64 {
            lab.read(1, if step % 2 == 0 { Some(1) } else { Some(2) }, 5, step * 10);
        }
        assert_eq!(lab.settle(), [read_rec(1, Some(1), 5, 3), read_rec(1, Some(2), 5, 3)]);
    }

    #[test]
    fn the_call_count_of_a_read_record_never_wraps() {
        let mut lab = Lab::new();
        lab.read(1, None, 5, 0);
        lab.normalizer.preload_calls(key(1), u32::MAX - 1);
        lab.read(1, None, 5, 10);
        assert!(lab.recs().is_empty());
        lab.read(1, None, 5, 20);
        assert_eq!(
            lab.recs(),
            [read_rec(1, None, 5, u32::MAX)],
            "a full record is released, not wrapped and not dropped"
        );
        lab.read(1, None, 5, 30);
        assert_eq!(lab.settle(), [read_rec(1, None, 5, u32::MAX), read_rec(1, None, 5, 2)]);
    }

    #[test]
    fn the_call_count_of_a_write_record_never_wraps() {
        let mut lab = Lab::new();
        lab.set(1, 0);
        lab.normalizer.preload_calls(key(1), u32::MAX);
        lab.set(1, 10);
        assert_eq!(lab.recs(), [write_rec(1, WRITE, u32::MAX)]);
        assert_eq!(lab.settle(), [write_rec(1, WRITE, u32::MAX), write_rec(1, WRITE, 1)]);
    }

    #[test]
    fn pending_read_records_of_one_process_are_capped() {
        let mut lab = Lab::new();
        let keys = MAX_READ_BURSTS_PER_PROCESS as u32 + 3;
        for sequence in 0..keys {
            lab.read(1, None, sequence, u64::from(sequence));
            lab.read(1, None, sequence, u64::from(sequence));
            assert!(lab.normalizer.pending_records() <= MAX_READ_BURSTS_PER_PROCESS);
        }
        // The three oldest left early, complete.
        assert_eq!(lab.recs(), [read_rec(1, None, 0, 2), read_rec(1, None, 1, 2), read_rec(1, None, 2, 2)]);
        assert_eq!(lab.normalizer.stats().early_releases, 3);
        lab.settle();
        assert_eq!(lab.out.len(), keys as usize);
        assert_eq!(counted_calls(&lab.out), u64::from(keys) * 2);
    }

    // ---- rule B ----

    /// Lab q1: one copy is one 460 per format (`CF_UNICODETEXT`, `CF_TEXT`, a registered format).
    #[test]
    fn a_plain_copy_with_several_formats_is_one_write() {
        let mut lab = Lab::new();
        lab.set(61204, 0);
        lab.set(61204, 14);
        lab.set(61204, 31);
        assert_eq!(lab.settle(), [write_rec(61204, WRITE, 3)]);
        assert_eq!(micros(&lab.out[0]), 0);
        assert_eq!(lab.out[0].kind.capability(), Some(Capability::ClipWrite));
        assert_eq!(lab.normalizer.open_candidates(), 0);
    }

    /// Lab q2a step a4: `GetClipboardData(CF_TEXT)` with only `CF_UNICODETEXT`
    /// stored: 463 at +0.219 ms, 460 of the reader at +0.425 ms. Then a5/a6 read
    /// again at the same sequence number.
    #[test]
    fn a_conversion_for_an_ansi_reader_is_not_a_write_and_the_next_read_confirms_it() {
        let mut lab = Lab::new().session(1, &[9404, 62604]);
        lab.set(62604, 0);
        lab.read(9404, Some(62604), 5, 100_219);
        lab.set(9404, 100_425);
        assert_eq!(lab.normalizer.open_candidates(), 1, "the call is under watch");
        lab.read(9404, Some(62604), 5, 150_000);
        assert_eq!(lab.normalizer.open_candidates(), 0, "an unchanged sequence number confirms the conversion");
        assert_eq!(
            lab.settle(),
            [write_rec(62604, WRITE, 1), read_rec(9404, Some(62604), 5, 2), write_rec(9404, SYNTHESIZED, 1)]
        );
        assert_eq!(micros(&lab.out[2]), 100_425);
        assert_eq!(lab.out[2].kind.capability(), None, "not a use of the clipboard-write capability");
        assert!(hypotheses(&lab.out).is_empty());
    }

    /// Lab q2a: two conversions in a row (`CF_TEXT`, then `CF_OEMTEXT`): each read excuses its own call.
    #[test]
    fn every_read_excuses_one_conversion() {
        let mut lab = Lab::new();
        lab.read(9404, Some(62604), 5, 0);
        lab.set(9404, 206);
        lab.read(9404, Some(62604), 5, 150_000);
        lab.set(9404, 150_200);
        assert_eq!(lab.settle(), [read_rec(9404, Some(62604), 5, 2), write_rec(9404, SYNTHESIZED, 2)]);
    }

    #[test]
    fn one_read_excuses_one_call_only() {
        let mut lab = Lab::new();
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 30);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        lab.set(1, 60);
        lab.set(1, 90);
        // The second and third call are writes of that process, reported as such;
        // they also explain a later change of the clipboard (rule C step 3).
        assert_eq!(lab.normalizer.open_candidates(), 0);
        assert_eq!(lab.settle(), [read_rec(1, Some(2), 5, 1), write_rec(1, SYNTHESIZED, 1), write_rec(1, WRITE, 2)]);
    }

    #[test]
    fn the_pairing_window_decides_between_conversion_and_write() {
        let mut lab = Lab::new();
        lab.read(1, None, 5, 0);
        lab.set(1, PAIR_US);
        lab.read(2, None, 5, 1_000_000);
        lab.set(2, 1_000_000 + PAIR_US + 1);
        assert_eq!(
            lab.settle(),
            [read_rec(1, None, 5, 1), write_rec(1, SYNTHESIZED, 1), read_rec(2, None, 5, 1), write_rec(2, WRITE, 1)]
        );
    }

    #[test]
    fn only_the_most_recent_read_counts_and_a_read_of_own_data_excuses_nothing() {
        let mut lab = Lab::new();
        // A read of somebody else's data, then of the process's own data, then a call.
        lab.read(1, Some(2), 5, 0);
        lab.read(1, Some(1), 6, 100);
        lab.set(1, 200);
        // A call of another process right after somebody's read is not excused either.
        lab.read(3, Some(2), 6, 300);
        lab.set(4, 330);
        assert_eq!(
            lab.settle(),
            [
                read_rec(1, Some(2), 5, 1),
                read_rec(1, Some(1), 6, 1),
                write_rec(1, WRITE, 1),
                read_rec(3, Some(2), 6, 1),
                write_rec(4, WRITE, 1),
            ]
        );
        assert_eq!(lab.normalizer.stats().hypotheses, 0);
    }

    /// Lab q2d: W6 promises `CF_UNICODETEXT` (460); d1 the first read (463 naming
    /// W6) is followed by W6's 460 from `WM_RENDERFORMAT`; d2 the second read is a 463 only.
    #[test]
    fn delayed_rendering_on_the_first_read_is_a_render() {
        let mut lab = Lab::new().session(1, &[60516, 62920]);
        lab.set(60516, 0);
        lab.read(62920, Some(60516), 5, 500_000);
        lab.set(60516, 500_500);
        lab.read(62920, Some(60516), 5, 600_000);
        assert_eq!(
            lab.settle(),
            [write_rec(60516, WRITE, 1), read_rec(62920, Some(60516), 5, 2), write_rec(60516, RENDER, 1)]
        );
        assert_eq!(micros(&lab.out[2]), 500_500);
        assert_eq!(lab.normalizer.stats().hypotheses, 0);
    }

    #[test]
    fn the_render_window_decides_between_render_and_write_and_one_read_excuses_one_call() {
        let mut lab = Lab::new();
        lab.read(1, Some(2), 5, 0);
        lab.set(2, RENDER_US);
        lab.set(2, RENDER_US + 10);
        lab.read(1, Some(3), 5, 1_000_000);
        lab.set(3, 1_000_000 + RENDER_US + 1);
        // The owner's own read gives it no render request.
        lab.read(4, Some(4), 5, 2_000_000);
        lab.set(4, 2_000_030);
        let recs = lab.settle();
        assert!(recs.contains(&write_rec(2, RENDER, 1)) && recs.contains(&write_rec(2, WRITE, 1)));
        assert!(recs.contains(&write_rec(3, WRITE, 1)));
        assert!(recs.contains(&write_rec(4, WRITE, 1)));
        assert_eq!(recs.iter().filter(|r| matches!(r, Rec::Write { class: RENDER, .. })).count(), 1);
    }

    /// Lab q2d step d6: reading synthesized `CF_TEXT` from a promised
    /// `CF_UNICODETEXT`: 463 of the reader, 460 of the owner (rendering), 460 of
    /// the reader (conversion). The conversion follows the rendering, however
    /// long the owner took.
    #[test]
    fn a_conversion_of_a_promised_format_is_paired_through_the_rendering() {
        let mut lab = Lab::new();
        lab.read(62920, Some(63104), 5, 0);
        lab.set(63104, 20_000);
        lab.set(62920, 20_150);
        lab.read(62920, Some(63104), 5, 60_000);
        assert_eq!(
            lab.settle(),
            [read_rec(62920, Some(63104), 5, 2), write_rec(63104, RENDER, 1), write_rec(62920, SYNTHESIZED, 1)]
        );
        assert_eq!(lab.normalizer.stats().hypotheses, 0);

        // Without the rendering in between, 20 ms after the read is too late for a conversion.
        let mut lab = Lab::new();
        lab.read(62920, Some(63104), 5, 0);
        lab.set(62920, 20_150);
        assert_eq!(lab.settle(), [read_rec(62920, Some(63104), 5, 1), write_rec(62920, WRITE, 1)]);
    }

    /// Lab q2e, the OLE path, in the order of the laboratory script.
    #[test]
    fn ole_set_get_and_flush() {
        let (owner, reader) = (61920, 62800);
        let mut lab = Lab::new().session(1, &[owner, reader]);
        // OleSetClipboard: three 460.
        lab.set(owner, 0);
        lab.set(owner, 40);
        lab.set(owner, 80);
        // OleGetClipboard, not flushed: two 463 naming the owner. GetData itself is invisible.
        lab.read(reader, Some(owner), 7, 500_000);
        lab.read(reader, Some(owner), 7, 500_050);
        // Raw GetClipboardData while OLE-owned: 463, then a 460 from the owner's GetData callback.
        lab.read(reader, Some(owner), 7, 600_000);
        lab.set(owner, 600_400);
        // OleFlushClipboard: one 463 with caller == owner and two 460.
        lab.read(owner, Some(owner), 7, 1_000_000);
        lab.set(owner, 1_000_100);
        lab.set(owner, 1_000_200);
        assert_eq!(lab.normalizer.open_candidates(), 0, "a flush is no conversion");
        // After the flush: OleGetClipboard and GetData.
        lab.read(reader, Some(owner), 9, 1_500_000);
        lab.read(reader, Some(owner), 9, 1_500_050);
        lab.read(reader, Some(owner), 9, 1_500_400);
        assert_eq!(
            lab.settle(),
            [
                write_rec(owner, WRITE, 3),
                read_rec(reader, Some(owner), 7, 3),
                write_rec(owner, RENDER, 1),
                read_rec(owner, Some(owner), 7, 1),
                write_rec(owner, WRITE, 2),
                read_rec(reader, Some(owner), 9, 3),
            ]
        );
        assert!(is_self_read(&lab.out[3].kind));
        assert_eq!(lab.normalizer.stats().hypotheses, 0);
    }

    /// Lab q1b: child J1 in a job with the write restriction: 460 at +0.985 ms and
    /// 459 at +0.986 ms. Child J2 (read restriction only): 460 alone.
    #[test]
    fn a_denied_write_is_one_denied_call_and_no_write() {
        let mut lab = Lab::new();
        lab.set(64000, 985);
        lab.denied(64000, 986);
        lab.set(60032, 5_000);
        assert_eq!(lab.settle(), [write_rec(64000, DENIED, 1), write_rec(60032, WRITE, 1)]);
        assert_eq!(micros(&lab.out[0]), 985, "the record carries the time of the call, not of the denial");
        let stats = lab.normalizer.stats();
        assert_eq!((stats.sets, stats.denials, stats.unpaired_denials, stats.calls()), (2, 1, 0, 2));
    }

    #[test]
    fn several_denied_calls_fold_and_leave_the_successful_ones_alone() {
        let mut lab = Lab::new();
        lab.set(1, 0);
        for call in 1..=5u64 {
            lab.set(1, call * 100);
            lab.denied(1, call * 100 + 1);
        }
        lab.set(1, 900);
        assert_eq!(lab.settle(), [write_rec(1, WRITE, 2), write_rec(1, DENIED, 5)]);
    }

    #[test]
    fn a_denial_outside_the_pairing_window_or_without_a_call_is_a_denied_call_of_its_own() {
        let mut lab = Lab::new();
        // The 460 of this denial was lost.
        lab.denied(1, 0);
        // Too late to belong to the call before it.
        lab.set(2, 1_000);
        lab.denied(2, 1_000 + PAIR_US + 1);
        assert_eq!(lab.settle(), [write_rec(1, DENIED, 1), write_rec(2, WRITE, 1), write_rec(2, DENIED, 1)]);
        let stats = lab.normalizer.stats();
        assert_eq!((stats.unpaired_denials, stats.calls()), (2, 3));
    }

    #[test]
    fn a_denial_delivered_before_its_call_is_counted_once() {
        let mut lab = Lab::new();
        lab.denied(1, 101);
        lab.set(1, 100);
        // A later call is a new one.
        lab.set(1, 400);
        assert_eq!(lab.settle(), [write_rec(1, DENIED, 1), write_rec(1, WRITE, 1)]);
        let stats = lab.normalizer.stats();
        assert_eq!((stats.late_sets_paired, stats.unpaired_denials, stats.calls()), (1, 1, 2));
    }

    #[test]
    fn a_denied_conversion_candidate_is_forgotten() {
        let mut lab = Lab::new();
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 30);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        lab.denied(1, 31);
        assert_eq!(lab.normalizer.open_candidates(), 0);
        lab.read(1, Some(2), 9, 1_000);
        assert_eq!(lab.settle(), [read_rec(1, Some(2), 5, 1), write_rec(1, DENIED, 1), read_rec(1, Some(2), 9, 1)]);
    }

    #[test]
    fn classes_fold_separately_even_when_they_alternate() {
        let mut lab = Lab::new();
        // Process 1 converts, writes and is denied in turns.
        for round in 0..50u64 {
            let t = round * 1_000;
            lab.read(1, Some(2), 5, t);
            lab.set(1, t + 30);
            lab.set(1, t + 60);
            lab.set(1, t + 90);
            lab.denied(1, t + 91);
        }
        assert_eq!(
            lab.settle(),
            [
                read_rec(1, Some(2), 5, 50),
                write_rec(1, SYNTHESIZED, 50),
                write_rec(1, WRITE, 50),
                write_rec(1, DENIED, 50)
            ]
        );
    }

    #[test]
    fn a_write_flood_yields_one_record_per_maximum_hold_with_exact_counts() {
        let mut lab = Lab::new();
        let total = 125_000u64;
        for call in 0..total {
            lab.set(1, call * 20);
            assert!(lab.normalizer.pending_records() <= 1);
        }
        lab.settle();
        assert_eq!(lab.out.len(), 3, "0-1 s, 1-2 s and the rest");
        assert_eq!(counted_calls(&lab.out), total);
        assert!(lab.out.iter().all(|o| matches!(o.kind, ObservationKind::ClipboardWrite { class: WRITE, .. })));
    }

    #[test]
    fn a_denial_right_after_a_release_at_the_maximum_hold_still_finds_its_call() {
        let mut lab = Lab::new();
        for step in 0..10u64 {
            lab.set(1, step * 100_000);
        }
        // This call arrives when the record is due; a 459 for it can still come.
        lab.set(1, MAX_HOLD_US);
        assert_eq!(lab.recs(), [write_rec(1, WRITE, 10)], "the newest call is kept back");
        lab.denied(1, MAX_HOLD_US + 1);
        assert_eq!(lab.settle(), [write_rec(1, WRITE, 10), write_rec(1, DENIED, 1)]);
        assert_eq!(lab.normalizer.stats().calls(), 11);
    }

    // ---- rule C ----

    /// The clipper: reads what the victim copied and replaces it in the same
    /// breath (live: 463, then 460 some 30 µs later, sequence number +5). The
    /// victim's paste then reads a higher sequence number.
    #[test]
    fn a_clipper_is_suspected_when_the_victim_pastes() {
        let (victim, clipper, target) = (200, 666, 300);
        let mut lab = Lab::new().session(1, &[victim, clipper, target]);
        lab.set(victim, 0);
        lab.set(victim, 15);
        lab.read(clipper, Some(victim), 5, 3_000);
        lab.set(clipper, 3_030);
        assert!(hypotheses(&lab.out).is_empty());
        lab.read(target, None, 10, 2_000_000);
        lab.read(target, None, 10, 2_000_040);
        let suspected = hypotheses(&lab.out);
        assert_eq!(suspected.len(), 1, "reported once, at the first read that shows the change");
        assert_eq!(rec(suspected[0]), write_rec(clipper, SUSPECTED, 1));
        assert_eq!(suspected[0].evidence, Evidence::Hypothesis);
        assert_eq!(micros(suspected[0]), 3_030, "the time of the original call");
        // The basis: the clipper read 5, the target's paste (the judging read) saw 10.
        assert_eq!(basis(suspected[0]), (target, 5, 10));
        assert_eq!(judge(suspected[0]), key(target), "judged_by is the exact key of the judging reader");
        let json = serde_json::to_value(suspected[0]).unwrap();
        assert_eq!(json["kind"]["rewrite"]["judged_by"]["pid"], target);
        assert_eq!(
            (json["kind"]["rewrite"]["sequence_before"].as_u64(), json["kind"]["rewrite"]["sequence_after"].as_u64()),
            (Some(5), Some(10))
        );
        assert_eq!(suspected[0].kind.capability(), Some(Capability::ClipWrite));
        assert_eq!(lab.normalizer.open_candidates(), 0);

        let recs = lab.settle();
        // The call itself stays on record under the class it was given when it happened.
        assert!(recs.contains(&write_rec(clipper, SYNTHESIZED, 1)));
        assert!(recs.contains(&write_rec(victim, WRITE, 2)));
        assert!(recs.contains(&read_rec(clipper, Some(victim), 5, 1)));
        assert!(recs.contains(&read_rec(target, None, 10, 2)));
        assert_eq!(recs.len(), 5);
        let stats = lab.normalizer.stats();
        assert_eq!((stats.hypotheses, stats.records, stats.calls()), (1, 5, 6));
        assert_eq!(counted_calls(&lab.out), 6, "the hypothesis adds no call");
    }

    #[test]
    fn no_accusation_when_another_program_visibly_wrote_in_between() {
        let (victim, reader, other, target) = (200, 666, 400, 300);
        let mut lab = Lab::new().session(1, &[victim, reader, other, target]);
        lab.set(victim, 0);
        lab.read(reader, Some(victim), 5, 3_000);
        lab.set(reader, 3_030);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        // Another program copies something: the change of the clipboard is explained.
        lab.set(other, 1_000_000);
        lab.set(other, 1_000_020);
        assert_eq!(lab.normalizer.open_candidates(), 0);
        lab.read(target, Some(other), 10, 2_000_000);
        let recs = lab.settle();
        assert!(hypotheses(&lab.out).is_empty());
        assert!(recs.contains(&write_rec(reader, SYNTHESIZED, 1)) && recs.contains(&write_rec(other, WRITE, 2)));
    }

    #[test]
    fn a_rendering_in_between_explains_nothing() {
        let (victim, clipper, target) = (200, 666, 300);
        let mut lab = Lab::new().session(1, &[victim, clipper, target]);
        lab.read(clipper, Some(victim), 5, 0);
        lab.set(clipper, 30);
        // The victim answers some reader's request: a rendering leaves the sequence number alone.
        lab.read(target, Some(victim), 5, 10_000);
        // (That read saw the old number and thereby confirmed the call: start over.)
        assert_eq!(lab.normalizer.open_candidates(), 0);
        lab.read(clipper, Some(victim), 5, 20_000);
        lab.set(clipper, 20_030);
        lab.read(777, Some(victim), 4, 30_000);
        lab.set(victim, 30_300);
        assert_eq!(lab.normalizer.open_candidates(), 1, "a call classed Render forgets no candidate");
        lab.read(target, None, 10, 40_000);
        assert_eq!(hypotheses(&lab.out).len(), 1);
        assert_eq!(micros(hypotheses(&lab.out)[0]), 20_030);
        // The read of process 777 at sequence 4 (another counter) is not part of the basis.
        assert_eq!(basis(hypotheses(&lab.out)[0]), (target, 5, 10));
    }

    #[test]
    fn a_smaller_sequence_number_belongs_to_another_window_station() {
        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        lab.read(1, Some(2), 7_186, 0);
        lab.set(1, 200);
        // A process of the same session on a private window station (the lab's own helpers did this).
        lab.read(3, None, 5, 10_000);
        assert_eq!(lab.normalizer.open_candidates(), 1, "neither confirmed nor suspected");
        lab.read(3, None, 7_186, 20_000);
        assert_eq!(lab.normalizer.open_candidates(), 0);
        lab.settle();
        assert!(hypotheses(&lab.out).is_empty());
    }

    #[test]
    fn two_sessions_interleaved_do_not_judge_each_other() {
        // Session 1: processes 10 (owner), 11, 12. Session 2: 20 (owner), 21, 22, 23.
        let mut lab = Lab::new().session(1, &[10, 11, 12]).session(2, &[20, 21, 22, 23]);
        lab.read(11, Some(10), 500, 0);
        lab.set(11, 200);
        lab.read(21, Some(20), 7, 1_000);
        lab.set(21, 1_030);
        assert_eq!(lab.normalizer.open_candidates(), 2);
        // A visible write in session 2 explains changes of session 2's clipboard only.
        lab.set(22, 5_000);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        // A read in session 2 with a number far above session 1's says nothing about session 1.
        lab.read(23, Some(22), 900, 10_000);
        assert!(hypotheses(&lab.out).is_empty());
        assert_eq!(lab.normalizer.open_candidates(), 1);
        // Session 1 reads its unchanged number: the conversion of process 11 is confirmed.
        lab.read(12, Some(10), 500, 20_000);
        assert_eq!(lab.normalizer.open_candidates(), 0);

        // Now process 11 does replace the clipboard of session 1, and session 2 is busy meanwhile.
        lab.read(11, Some(10), 500, 30_000);
        lab.set(11, 30_030);
        lab.set(22, 40_000);
        lab.read(23, Some(22), 905, 45_000);
        assert!(hypotheses(&lab.out).is_empty());
        lab.read(12, None, 505, 50_000);
        let suspected = hypotheses(&lab.out);
        assert_eq!(suspected.len(), 1);
        assert_eq!((rec(suspected[0]), micros(suspected[0])), (write_rec(11, SUSPECTED, 1), 30_030));
        // Judged by session 1's reader; session 2's numbers (905) are not in the basis.
        assert_eq!(basis(suspected[0]), (12, 500, 505));
    }

    #[test]
    fn a_process_without_a_known_session_is_a_group_of_its_own() {
        // Nobody's session is known.
        let mut lab = Lab::new();
        lab.read(666, Some(200), 5, 0);
        lab.set(666, 30);
        // Another process reads a higher number: it may be on another clipboard altogether.
        lab.read(300, None, 10, 10_000);
        assert!(hypotheses(&lab.out).is_empty());
        assert_eq!(lab.normalizer.open_candidates(), 1);
        // The process's own later read is comparable.
        lab.read(666, None, 10, 20_000);
        assert_eq!(hypotheses(&lab.out).len(), 1);
        assert_eq!(basis(hypotheses(&lab.out)[0]), (666, 5, 10), "judged by its own read, not by process 300");

        // A process with a known session does not judge it either.
        let mut lab = Lab::new().session(1, &[300]);
        lab.read(666, Some(200), 5, 0);
        lab.set(666, 30);
        lab.read(300, None, 10, 10_000);
        assert!(hypotheses(&lab.out).is_empty());

        // But any visible write may have been to its clipboard: no accusation after it.
        lab.set(300, 50_000);
        assert_eq!(lab.normalizer.open_candidates(), 0);
        lab.read(666, None, 10, 60_000);
        assert!(hypotheses(&lab.out).is_empty());
        assert!(lab.settle().contains(&write_rec(300, WRITE, 1)));
    }

    /// The session of a process may become known only after its first calls
    /// (the process table learns it later): its own later read still judges
    /// its candidate.
    #[test]
    fn a_process_judges_its_own_candidate_when_its_session_becomes_known() {
        let mut lab = Lab::new();
        lab.read(666, Some(200), 5, 0);
        lab.set(666, 30);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        // An unknown session is not remembered: the lookup is asked again and now knows it.
        lab.sessions.insert(key(666), 1);
        lab.read(666, None, 10, 20_000);
        assert_eq!(hypotheses(&lab.out).len(), 1);
        assert_eq!(basis(hypotheses(&lab.out)[0]), (666, 5, 10));
    }

    #[test]
    fn the_session_is_asked_only_while_a_call_is_under_watch() {
        let asked = std::cell::Cell::new(0u32);
        let lookup = |_: ProcessKey| {
            asked.set(asked.get() + 1);
            Some(1)
        };
        let mut normalizer = ClipboardNormalizer::new(EventClock::new(T0, 0));
        let mut out = Vec::new();
        for step in 0..100u64 {
            normalizer.push(
                &ClipboardCall::Read { caller: key(1), owner: Some(key(1)), sequence: 5, at: T0 + step },
                &lookup,
                &mut out,
            );
            normalizer.push(&ClipboardCall::Set { process: key(1), at: T0 + step }, &lookup, &mut out);
        }
        assert_eq!(asked.get(), 0, "no candidate, no question");
        normalizer.push(
            &ClipboardCall::Read { caller: key(2), owner: Some(key(1)), sequence: 5, at: T0 + 200 },
            &lookup,
            &mut out,
        );
        normalizer.push(&ClipboardCall::Set { process: key(2), at: T0 + 300 }, &lookup, &mut out);
        assert_eq!(asked.get(), 1, "asked when the candidate is made");
        for step in 0..100u64 {
            normalizer.push(
                &ClipboardCall::Read { caller: key(2), owner: Some(key(1)), sequence: 4, at: T0 + 400 + step },
                &lookup,
                &mut out,
            );
        }
        assert_eq!(asked.get(), 1, "and remembered while the process is tracked");
    }

    #[test]
    fn a_later_write_of_the_same_process_explains_the_change() {
        // An ANSI program pastes (one converted read, never read again) and later copies something itself.
        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 200);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        lab.set(1, 5_000_000);
        assert_eq!(lab.normalizer.open_candidates(), 0);
        lab.read(3, Some(1), 10, 9_000_000);
        lab.settle();
        assert!(hypotheses(&lab.out).is_empty());
        assert!(lab.recs().contains(&write_rec(1, WRITE, 1)), "the later call is on record as a write of that process");
    }

    #[test]
    fn a_candidate_expires() {
        let ttl_us = CANDIDATE_TTL / US;
        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 30);
        lab.tick(30 + ttl_us);
        assert_eq!(lab.normalizer.open_candidates(), 1, "still inside its time");
        lab.read(3, None, 10, 30 + ttl_us);
        assert_eq!(hypotheses(&lab.out).len(), 1);
        assert_eq!(basis(hypotheses(&lab.out)[0]), (3, 5, 10));

        // A read later than the time to live does not judge it, even before a scan removed it.
        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 30);
        lab.tick(30 + ttl_us);
        lab.read(3, None, 10, 31 + ttl_us);
        assert!(hypotheses(&lab.out).is_empty());

        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 30);
        lab.tick(31 + ttl_us);
        assert_eq!(lab.normalizer.open_candidates(), 0);
        assert_eq!(lab.normalizer.stats().candidates_expired, 1);
        lab.read(3, None, 10, 32 + ttl_us);
        assert!(hypotheses(&lab.out).is_empty(), "after the expiry the rewrite is not suspected any more");
    }

    #[test]
    fn the_candidate_table_is_capped_and_drops_the_oldest() {
        let extra = 10u32;
        let total = MAX_CANDIDATES as u32 + extra;
        // Every process alone in its session: the candidates do not judge each other.
        let mut lab = Lab::new();
        for pid in 1..=total {
            lab = lab.session(pid, &[pid]);
        }
        for pid in 1..=total {
            let t = u64::from(pid) * 100;
            lab.read(pid, Some(5000), 5, t);
            lab.set(pid, t + 30);
            assert!(lab.normalizer.open_candidates() <= MAX_CANDIDATES);
        }
        assert_eq!(lab.normalizer.open_candidates(), MAX_CANDIDATES);
        assert_eq!(lab.normalizer.stats().candidates_dropped, u64::from(extra));
        // Every process then reads a changed clipboard: only the candidates still held are accused.
        for pid in 1..=total {
            lab.read(pid, None, 6, 1_000_000 + u64::from(pid));
        }
        let accused: HashSet<u32> =
            hypotheses(&lab.out).iter().filter_map(|o| o.kind.subject()).map(|p| p.pid).collect();
        assert_eq!(accused.len(), MAX_CANDIDATES);
        assert!((1..=extra).all(|pid| !accused.contains(&pid)), "the oldest were dropped");
        assert_eq!(lab.normalizer.open_candidates(), 0);
        // Every process was alone in its session: each was judged by its own read.
        for suspected in hypotheses(&lab.out) {
            let writer = suspected.kind.subject().map(|p| p.pid);
            assert_eq!(Some(basis(suspected)), writer.map(|pid| (pid, 5, 6)));
        }
    }

    #[test]
    fn one_process_has_one_candidate() {
        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        for round in 0..100u64 {
            lab.read(1, Some(2), 5, round * 10_000);
            lab.set(1, round * 10_000 + 30);
        }
        assert_eq!(lab.normalizer.open_candidates(), 1);
        lab.read(3, None, 6, 2_000_000);
        let suspected = hypotheses(&lab.out);
        assert_eq!(suspected.len(), 1);
        assert_eq!(micros(suspected[0]), 99 * 10_000 + 30, "the most recent call is the one under watch");
        assert_eq!(basis(suspected[0]), (3, 5, 6));
    }

    /// The calls of the live probe (`canary::sequence_probe`, build 26200.9974),
    /// microsecond for microsecond: one process on a private window station.
    #[test]
    fn replay_of_the_live_probe() {
        const P: u32 = 4711;
        const NONE: Option<u32> = None;
        const OWN: Option<u32> = Some(P);
        let mut lab = Lab::new().session(1, &[P]);
        lab.set(P, 0); // write: sequence 0 -> 5
        lab.read(P, NONE, 5, 40_457); // read
        lab.read(P, NONE, 5, 80_962); // read CF_TEXT ...
        lab.set(P, 81_173); // ... converted: sequence stays 5
        lab.read(P, NONE, 5, 121_600); // read CF_TEXT again: no 460
        assert_eq!(lab.normalizer.open_candidates(), 0, "the conversion is confirmed");
        lab.read(P, NONE, 5, 162_050); // read ...
        lab.set(P, 162_085); // ... and replace in the same breath: 5 -> 10
        assert_eq!(lab.normalizer.open_candidates(), 1);
        lab.read(P, NONE, 10, 202_483); // the next read sees the change
        assert_eq!(hypotheses(&lab.out).len(), 1);
        assert_eq!(micros(hypotheses(&lab.out)[0]), 162_085);
        // Judged by the process's own next read: it read 5 before the call and 10 after it.
        assert_eq!(basis(hypotheses(&lab.out)[0]), (P, 5, 10));
        lab.set(P, 242_609); // replace without EmptyClipboard: 10 -> 11
        lab.set(P, 323_562); // promise: 12 -> 17
        lab.read(P, OWN, 17, 364_045); // first read of the promise ...
        lab.set(P, 364_078); // ... rendered by the same process
        lab.read(P, OWN, 17, 404_536);
        lab.set(P, 444_979); // promise again
        lab.set(P, 485_787); // WM_RENDERALLFORMATS when the owner window goes
        lab.read(P, NONE, 23, 525_968);
        lab.set(P, 566_456);
        lab.read(P, OWN, 28, 606_678);
        lab.set(P, 647_036);
        lab.read(P, NONE, 29, 687_721);
        lab.set(P, 728_167);
        lab.read(P, NONE, 34, 808_968);

        let recs = lab.settle();
        // Records leave as they become due (the hypothesis at once), oldest first within one release.
        assert_eq!(
            recs,
            [
                write_rec(P, SUSPECTED, 1),
                read_rec(P, NONE, 5, 4),
                write_rec(P, SYNTHESIZED, 2),
                read_rec(P, NONE, 10, 1),
                read_rec(P, OWN, 17, 2),
                write_rec(P, WRITE, 9),
                read_rec(P, NONE, 23, 1),
                read_rec(P, OWN, 28, 1),
                read_rec(P, NONE, 29, 1),
                read_rec(P, NONE, 34, 1),
            ]
        );
        assert_eq!(counted_calls(&lab.out), 22);
        assert_eq!(lab.normalizer.stats().hypotheses, 1);
    }

    // ---- order, caps, bookkeeping ----

    #[test]
    fn calls_with_time_stamps_out_of_order_are_counted_and_never_paired_backwards() {
        let mut lab = Lab::new();
        lab.read(1, None, 5, 10_000);
        // Delivered later, stamped earlier: folded into the same record, which then starts earlier.
        lab.read(1, None, 5, 4_000);
        // A 460 stamped before the read it follows in the stream is not excused by it.
        lab.set(1, 9_000);
        // A 460 of the owner stamped before the request is not a rendering.
        lab.read(2, Some(3), 5, 20_000);
        lab.set(3, 19_000);
        // A 459 stamped before the call it follows does not claim it.
        lab.set(4, 30_000);
        lab.denied(4, 29_000);
        let recs = lab.settle();
        assert_eq!(
            recs,
            [
                read_rec(1, None, 5, 2),
                write_rec(1, WRITE, 1),
                write_rec(3, WRITE, 1),
                read_rec(2, Some(3), 5, 1),
                write_rec(4, DENIED, 1),
                write_rec(4, WRITE, 1),
            ]
        );
        assert_eq!(micros(&lab.out[0]), 4_000);
        let stats = lab.normalizer.stats();
        assert_eq!(stats.late_calls, 4);
        assert_eq!((stats.calls(), counted_calls(&lab.out)), (7, 7));
    }

    #[test]
    fn a_pair_delivered_late_is_still_paired() {
        let mut lab = Lab::new();
        // Another processor's buffer was delivered first: the watermark is a second ahead.
        lab.read(9, None, 5, 1_000_000);
        lab.read(1, Some(2), 5, 100);
        // Calls of other processes in between move the watermark on and start release scans.
        lab.read(9, None, 6, 1_000_000 + SCAN_QUANTUM_US);
        lab.set(1, 300);
        lab.read(3, Some(4), 5, 500);
        lab.read(9, None, 7, 1_000_000 + 2 * SCAN_QUANTUM_US);
        lab.set(4, 900);
        lab.set(5, 1_000);
        // The 459 comes with the next buffer: the record of the 460, long quiet, waits for it.
        lab.read(9, None, 8, 1_000_000 + 3 * SCAN_QUANTUM_US);
        assert!(!lab.recs().iter().any(|r| matches!(r, Rec::Write { pid: 5, .. })), "{:?}", lab.recs());
        lab.denied(5, 1_001);
        let recs = lab.settle();
        assert!(recs.contains(&write_rec(1, SYNTHESIZED, 1)), "{recs:?}");
        assert!(recs.contains(&write_rec(4, RENDER, 1)), "{recs:?}");
        assert!(recs.contains(&write_rec(5, DENIED, 1)) && !recs.contains(&write_rec(5, WRITE, 1)), "{recs:?}");
        let stats = lab.normalizer.stats();
        assert_eq!((stats.unpaired_denials, stats.late_calls), (0, 6));
        assert_eq!(stats.calls(), counted_calls(&lab.out));
    }

    /// Without a tick a quiet write record waits until the watermark has moved
    /// [`PAIRING_RETENTION`] past the arrival of its newest call; a tick
    /// releases it as soon as it promises the end of that call's pairing window.
    #[test]
    fn the_newest_call_of_a_write_record_waits_for_its_459() {
        let writes = |lab: &Lab| lab.recs().into_iter().filter(|r| matches!(r, Rec::Write { .. })).collect::<Vec<_>>();
        let mut lab = Lab::new();
        lab.set(1, 0);
        lab.read(9, None, 5, SETTLE_US + SCAN_QUANTUM_US);
        lab.read(9, None, 6, RETENTION_US - 1);
        assert!(writes(&lab).is_empty(), "quiet, but a 459 may still come with a later buffer");
        lab.read(9, None, 7, RETENTION_US + SCAN_QUANTUM_US);
        assert_eq!(writes(&lab), [write_rec(1, WRITE, 1)]);

        let mut lab = Lab::new();
        lab.set(1, 0);
        lab.tick(SETTLE_US);
        assert_eq!(lab.recs(), [write_rec(1, WRITE, 1)], "the tick promised that every call before it was pushed");
    }

    /// A 459 delivered after its 460 was released counts one call too many:
    /// the limit the module documentation states.
    #[test]
    fn a_denial_delivered_after_the_release_of_its_call_is_counted_once_more() {
        let mut lab = Lab::new();
        lab.set(1, 0);
        lab.read(9, None, 5, RETENTION_US + SCAN_QUANTUM_US);
        assert_eq!(lab.recs(), [write_rec(1, WRITE, 1)]);
        lab.denied(1, 1);
        assert_eq!(lab.settle()[1..], [write_rec(1, DENIED, 1), read_rec(9, None, 5, 1)]);
        let stats = lab.normalizer.stats();
        assert_eq!((stats.sets, stats.denials, stats.unpaired_denials, stats.calls()), (1, 1, 1, 3));
    }

    #[test]
    fn records_of_one_release_come_out_oldest_first() {
        let mut lab = Lab::new();
        for pid in (1..=40u32).rev() {
            lab.read(pid, None, 5, u64::from(pid) * 7);
            lab.set(pid, u64::from(pid) * 7 + 1_000);
        }
        lab.settle();
        assert_eq!(lab.out.len(), 80);
        let times: Vec<u64> = lab.out.iter().map(micros).collect();
        assert!(times.windows(2).all(|pair| pair[0] <= pair[1]), "{times:?}");
    }

    #[test]
    fn the_process_table_is_capped_and_an_evicted_process_loses_no_call() {
        let extra = 50u32;
        let total = MAX_TRACKED_PROCESSES as u32 + extra;
        let mut lab = Lab::new();
        for pid in 1..=total {
            // All within 2 ms: nothing is due, nothing is idle.
            lab.read(pid, None, 5, u64::from(pid));
            lab.set(pid, u64::from(pid));
            assert!(lab.normalizer.tracked_processes() <= MAX_TRACKED_PROCESSES);
        }
        assert_eq!(lab.normalizer.tracked_processes(), MAX_TRACKED_PROCESSES);
        assert_eq!(lab.normalizer.stats().evicted_processes, u64::from(extra));
        // The processes that were silent longest went first, each with both of its records.
        let early: Vec<Rec> = lab.recs();
        assert_eq!(early.len(), extra as usize * 2);
        for (index, pair) in early.chunks(2).enumerate() {
            let pid = index as u32 + 1;
            // The 460 followed the process's own read of a clipboard without an owner within the window.
            assert_eq!(pair, [read_rec(pid, None, 5, 1), write_rec(pid, SYNTHESIZED, 1)]);
        }
        lab.settle();
        assert_eq!(counted_calls(&lab.out), u64::from(total) * 2);
        assert_eq!(lab.normalizer.stats().calls(), u64::from(total) * 2);
    }

    #[test]
    fn a_process_with_nothing_pending_is_forgotten() {
        let mut lab = Lab::new();
        lab.read(1, Some(2), 5, 0);
        lab.set(1, 100);
        lab.set(2, 200);
        assert_eq!(lab.normalizer.tracked_processes(), 2);
        lab.tick(MAX_HOLD_US + 1_000);
        assert_eq!(lab.normalizer.pending_records(), 0);
        assert_eq!(lab.normalizer.tracked_processes(), 2, "the pairing notes are kept for late calls");
        lab.tick((RENDER_WINDOW + PAIRING_RETENTION) / US + 1_000);
        assert_eq!(lab.normalizer.tracked_processes(), 0);
    }

    #[test]
    fn flush_releases_everything_and_forgets_notes_and_candidates() {
        let mut lab = Lab::new().session(1, &[1, 2, 3]);
        lab.read(3, Some(2), 5, 0);
        lab.read(1, Some(2), 5, 10);
        // The owner renders for the newest request (process 1), and process 1 converts.
        lab.set(2, 20);
        lab.set(1, 30);
        assert_eq!(lab.normalizer.open_candidates(), 1);
        assert!(lab.normalizer.tracked_processes() == 3 && lab.normalizer.pending_records() == 4);
        lab.normalizer.flush(&mut lab.out);
        assert_eq!(
            lab.recs(),
            [
                read_rec(3, Some(2), 5, 1),
                read_rec(1, Some(2), 5, 1),
                write_rec(2, RENDER, 1),
                write_rec(1, SYNTHESIZED, 1),
            ]
        );
        assert_eq!(
            (lab.normalizer.pending_records(), lab.normalizer.tracked_processes(), lab.normalizer.open_candidates()),
            (0, 0, 0)
        );
        // Nothing comes out twice.
        lab.normalizer.flush(&mut lab.out);
        lab.tick(10_000_000);
        assert_eq!(lab.out.len(), 4);
        // A read after the flush judges nothing: the candidate is gone.
        lab.read(3, None, 10, 20_000_000);
        assert!(hypotheses(&lab.out).is_empty());
    }

    #[test]
    fn a_tick_far_ahead_releases_everything_and_keeps_counting() {
        let mut lab = Lab::new();
        lab.read(1, None, 5, 0);
        lab.normalizer.tick(u64::MAX, &mut lab.out);
        assert_eq!(lab.recs(), [read_rec(1, None, 5, 1)]);
        // Every later call is late; it is still counted and comes out at the next tick.
        lab.read(1, None, 5, 100);
        lab.set(1, 200);
        assert_eq!(lab.out.len(), 1);
        lab.normalizer.tick(0, &mut lab.out);
        assert_eq!(lab.recs()[1..], [read_rec(1, None, 5, 1), write_rec(1, SYNTHESIZED, 1)]);
        assert_eq!(lab.normalizer.stats().late_calls, 2);
    }

    // ---- properties ----

    /// xorshift64: a deterministic source of test traffic.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// The session table of [`random_traffic`]: a third of the processes in
    /// session 0, a third in session 1, the rest unknown.
    fn random_session_of(process: ProcessKey) -> Option<u32> {
        match process.pid % 3 {
            0 => Some(0),
            1 => Some(1),
            _ => None,
        }
    }

    /// Pushes `calls` random calls of `processes` processes and checks after
    /// every one that memory is bounded. Returns the output after a flush and
    /// the number of calls made (a denied call counts once).
    ///
    /// `disorder`: one call in ten is stamped up to 60 ms early, and ticks
    /// run up to 100 ms ahead of the calls (the tick promise is broken on
    /// purpose). `dense`: all calls within 20 µs of each other.
    fn random_traffic(
        seed: u64,
        processes: u64,
        calls: u32,
        disorder: bool,
        dense: bool,
    ) -> (Vec<Observation>, u64, NormalizerStats) {
        let mut rng = Rng(seed);
        let mut normalizer = ClipboardNormalizer::new(EventClock::new(T0, 0));
        let mut out = Vec::new();
        let session_of = random_session_of;
        let mut now = T0;
        let mut sequence = [100u32, 7_000, 40];
        let mut made = 0u64;
        // Calls counted in `out[..checked]`, kept up to date incrementally.
        let (mut counted, mut checked) = (0u64, 0usize);
        for _ in 0..calls {
            now += match (dense, rng.below(100)) {
                (true, _) => rng.below(20 * US),
                (false, 0..=69) => rng.below(200 * US),
                (false, 70..=94) => rng.below(20 * TICKS_PER_MS),
                (false, _) => rng.below(1_500 * TICKS_PER_MS),
            };
            let at =
                if disorder && rng.below(10) == 0 { now.saturating_sub(rng.below(60 * TICKS_PER_MS)) } else { now };
            let pid = 1 + rng.below(processes) as u32;
            let station = (pid % 3) as usize;
            match rng.below(10) {
                0..=4 => {
                    let owner = match rng.below(3) {
                        0 => None,
                        1 => Some(key(pid)),
                        _ => Some(key(1 + rng.below(processes) as u32)),
                    };
                    let call = ClipboardCall::Read { caller: key(pid), owner, sequence: sequence[station], at };
                    normalizer.push(&call, &session_of, &mut out);
                }
                5..=8 => {
                    if rng.below(4) == 0 {
                        sequence[station] += 1 + rng.below(5) as u32;
                    }
                    normalizer.push(&ClipboardCall::Set { process: key(pid), at }, &session_of, &mut out);
                }
                _ => {
                    normalizer.push(&ClipboardCall::Set { process: key(pid), at }, &session_of, &mut out);
                    normalizer.push(
                        &ClipboardCall::SetDenied { process: key(pid), at: at + US },
                        &session_of,
                        &mut out,
                    );
                    now = now.max(at + US);
                }
            }
            made += 1;
            if rng.below(40) == 0 {
                let watermark = if disorder { now + rng.below(100 * TICKS_PER_MS) } else { now };
                normalizer.tick(watermark, &mut out);
                now = now.max(watermark);
            }
            assert!(normalizer.tracked_processes() <= MAX_TRACKED_PROCESSES);
            assert!(normalizer.open_candidates() <= MAX_CANDIDATES);
            // The two sums walk the whole table: with a full table, check them every 64th call only.
            if !dense || made.is_multiple_of(64) {
                assert!(normalizer.pending_records() <= MAX_TRACKED_PROCESSES * (MAX_READ_BURSTS_PER_PROCESS + 4));
                counted += counted_calls(&out[checked..]);
                checked = out.len();
                assert_eq!(
                    counted + normalizer.pending_calls(),
                    normalizer.stats().calls(),
                    "calls in == calls out + pending"
                );
            }
        }
        normalizer.flush(&mut out);
        let emitted = out.len();
        normalizer.flush(&mut out);
        normalizer.tick(now + 100 * MAX_HOLD, &mut out);
        assert_eq!(out.len(), emitted, "nothing comes out after everything came out");
        assert_eq!(
            (normalizer.pending_records(), normalizer.tracked_processes(), normalizer.open_candidates()),
            (0, 0, 0)
        );
        check_bases(&out, &random_session_of);
        (out, made, normalizer.stats())
    }

    #[test]
    fn ordered_random_traffic_conserves_every_call_and_emits_nothing_twice() {
        let mut all_hypotheses = 0u64;
        for (seed, processes) in
            [(0x9E37_79B9_7F4A_7C15u64, 12u64), (0xD1B5_4A32_D192_ED03, 60), (0x2545_F491_4F6C_DD1D, 5)]
        {
            let (out, made, stats) = random_traffic(seed, processes, 30_000, false, false);
            all_hypotheses += stats.hypotheses;
            assert_eq!(counted_calls(&out), made, "seed {seed:#x}");
            assert_eq!(stats.calls(), made);
            assert_eq!((stats.unpaired_denials, stats.late_sets_paired, stats.late_calls), (0, 0, 0));
            assert_eq!(stats.records, out.len() as u64);
            // Every denial claimed exactly its own call.
            let denied: u64 = out
                .iter()
                .map(|o| match o.kind {
                    ObservationKind::ClipboardWrite { class: DENIED, calls, .. } => u64::from(calls),
                    _ => 0,
                })
                .sum();
            assert_eq!(denied, stats.denials);
            // No record appears twice.
            let distinct: HashSet<String> = out.iter().map(|o| serde_json::to_string(o).unwrap()).collect();
            assert_eq!(distinct.len(), out.len());
            // Every record counts at least one call; a hypothesis exactly one.
            assert!(out.iter().all(|o| match o.kind {
                ObservationKind::ClipboardWrite { class: SUSPECTED, calls, .. } => calls == 1,
                ObservationKind::ClipboardRead { calls, .. } | ObservationKind::ClipboardWrite { calls, .. } =>
                    calls >= 1,
                _ => false,
            }));
            assert_eq!(hypotheses(&out).len() as u64, stats.hypotheses);
            assert!(out.len() as u64 <= made + stats.hypotheses);
        }
        // random_traffic checked the basis of every hypothesis (check_bases); make sure there were some.
        assert!(all_hypotheses > 0, "the traffic produced no suspected rewrite to check");
    }

    #[test]
    fn disordered_random_traffic_conserves_the_calls_it_counted_and_stays_bounded() {
        for seed in [0xA076_1D64_78BD_642Fu64, 0xE703_7ED1_A0B4_28DB, 0x8EBC_6AF0_9C88_C6E3] {
            let (out, made, stats) = random_traffic(seed, 25, 30_000, true, false);
            assert_eq!(counted_calls(&out), stats.calls(), "seed {seed:#x}");
            // Disorder can separate a denial from its call (one call too many) but never loses a call.
            assert!(stats.calls() >= made && stats.calls() <= made + stats.unpaired_denials);
            assert!(stats.late_calls > 0);
        }
    }

    #[test]
    fn traffic_of_more_processes_than_the_table_holds_conserves_every_call() {
        let (out, made, stats) = random_traffic(0x1234_5678_9ABC_DEF1, 5_000, 40_000, false, true);
        assert_eq!(counted_calls(&out), made);
        assert_eq!((stats.calls(), stats.unpaired_denials), (made, 0));
        assert!(stats.evicted_processes > 1_000, "the cap was reached many times: {}", stats.evicted_processes);
    }
}
