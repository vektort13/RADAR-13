//! Notification grouping: fatigue control for pop-ups.
//!
//! An [`IncidentGrouper`] decides how one thing worth telling the user is
//! *presented*: as a new pop-up, as an update of a pop-up already shown, or
//! as an entry of the "while you were away" digest.
//!
//! # Presentation is not policy
//!
//! **Nothing in this module changes a policy decision.** The grouper never
//! sees a rule, cannot create, relax or revoke one, and has no output that
//! means "allow". A restriction that was in force before a candidate was
//! offered is in force afterwards, whatever the placement. In particular a
//! `Before` prompt that lands in the digest is still a blocked operation:
//! [`unanswered_default`] states `Deny` for it and nothing for the other
//! timings, and a test checks that on every placement path. Quiet mode
//! silences pop-ups; it lifts no restriction.
//!
//! # Algorithm of [`IncidentGrouper::offer`]
//!
//! An *incident* is a run of candidates with the same key
//! `(app, capability, timing)`.
//!
//! 1. **Join.** If the key has an open incident and the candidate time `t`
//!    satisfies `|t - last| <= 10 min` ([`JOIN_WINDOW_MS`]) and
//!    `|t - first| <= 60 min` ([`MAX_INCIDENT_SPAN_MS`]), the candidate joins
//!    it: `count + 1`, `last = max(last, t)`, `level = max(level, candidate
//!    level)`. Otherwise a new incident is opened for the key (`count = 1`,
//!    `first = last = t`) and the older one, if any, stays stored as closed.
//!    The 60-minute span makes activity that never pauses surface again once
//!    an hour instead of being folded into one pop-up forever.
//! 2. **A joined incident that was already shown** yields
//!    `UpdateExisting { incident, count, escalated }`: no new pop-up.
//!    `escalated` is `true` when the candidate raised the incident's level,
//!    so the interface can draw attention to the existing pop-up.
//! 3. **Otherwise the incident asks for a pop-up** (it is new, or it has so
//!    far lived only in the digest). Whether it gets one, `ShowNew`, or goes
//!    to the digest, `Digest`, is decided by its timing and by its level
//!    *after* step 1, so an incident that has become `Suspicious` asks as a
//!    `Suspicious` one whatever the level of the latest candidate:
//!    1. **A protection problem** (`ProtectionProblem`) ignores the quiet
//!       flag, the mode and the two budgets below, and consumes neither: the
//!       user must learn that the product has stopped seeing. It is bounded
//!       separately, over the rolling hour `(t - 60 min, t]`
//!       ([`PROTECTION_POPUP_WINDOW_MS`]): at most 2 new pop-ups for the
//!       same application key and capability
//!       ([`MAX_PROTECTION_POPUPS_PER_KEY`]) and at most 14 in total
//!       ([`MAX_PROTECTION_POPUPS_PER_HOUR`]). Beyond a bound it goes to the
//!       digest.
//!    2. Otherwise, **suppression**: with the quiet flag every incident goes
//!       to the digest. In `Learning` mode an incident below `Suspicious`
//!       goes to the digest (learning collects a baseline quietly); a
//!       `Suspicious` incident is shown in every mode.
//!    3. Otherwise, **the rate budgets** over the rolling minute
//!       `(t - 60 s, t]` ([`POPUP_RATE_WINDOW_MS`]):
//!       * a `Suspicious` incident gets a pop-up when fewer than 4 pop-ups
//!         *for `Suspicious` incidents* ([`MAX_SUSPICIOUS_POPUPS_PER_MINUTE`])
//!         were granted in that minute. Pop-ups granted to lower levels do
//!         not count, so they can never push a `Suspicious` incident into the
//!         digest;
//!       * an incident below `Suspicious` gets a pop-up when fewer than 4
//!         pop-ups *of any level* ([`MAX_NEW_POPUPS_PER_MINUTE`]) were granted
//!         in that minute. `Suspicious` pop-ups do count here: when the user
//!         is already being shown serious things, minor ones wait.
//!
//!       Hence at most 8 new pop-ups in any minute, at most 4 of them below
//!       `Suspicious`, protection problems aside.
//! 4. An incident that went to the digest stays there until a later candidate
//!    of the same incident passes step 3; then it is promoted with `ShowNew`
//!    and leaves the digest. This includes an `Attention` incident that the
//!    ordinary budget refused and that a later candidate raises to
//!    `Suspicious`.
//! 5. **Storage.** At most [`MAX_INCIDENTS`] incidents are kept. When a new
//!    incident exceeds that, one other incident is evicted (never the one
//!    just created), chosen in this order, the least recently updated first
//!    within each class:
//!    1. an incident that was shown as a pop-up and can no longer be joined
//!       at the candidate's time (step 1): it has served its purpose;
//!    2. an incident that lives only in the digest, lowest level first: the
//!       digest loses an entry, and [`IncidentGrouper::evicted_unshown`] is
//!       incremented so the interface can say that the digest is incomplete;
//!    3. an incident that was shown and can still be joined: its next repeat
//!       will ask for a new pop-up instead of updating the existing one.
//!
//!    [`IncidentGrouper::evicted`] counts all three.
//!
//! [`IncidentGrouper::digest`] lists the incidents that have not been shown
//! as a pop-up and were last updated at or after a given time, highest level
//! first. Entries leave the digest only by promotion (step 4) or eviction
//! (step 5); there is no "mark as read", the caller filters by time.
//!
//! # Why these numbers
//!
//! * [`JOIN_WINDOW_MS`] = 10 minutes: repeats of one activity (a program
//!   that reads the clipboard every few minutes) stay one pop-up.
//! * [`MAX_INCIDENT_SPAN_MS`] = 60 minutes: something that never stops is
//!   brought back to the user's attention once an hour, not once ever.
//! * 4 pop-ups per minute per budget: more than a person reads. The second
//!   budget exists only so that the first cannot be used up on purpose.
//! * Protection problems, 2 per key and hour: a problem that persists is one
//!   incident for up to an hour (step 1) and so asks once an hour; the second
//!   slot lets a source that recovered and failed again say so. A source that
//!   flaps faster is updating the digest, not the screen. 14 per hour in
//!   total is 2 for each of the 7 sources of the model (the constant is
//!   computed from `SourceId::ALL`, so it follows the model): everything
//!   failing at once is still shown, a flood under invented keys is not.
//!
//! # Limits
//!
//! * Within one level class the budgets are first come, first served. Four
//!   `Suspicious` incidents in a minute send a fifth to the digest, and
//!   lower-level incidents wait as well. The digest never drops an incident
//!   silently (the caller receives `Digest` and should show a counter), but a
//!   program that can raise four `Suspicious` incidents under different keys
//!   delays the pop-up about a fifth by up to a minute.
//! * The quiet flag sends `Suspicious` incidents to the digest too. Only
//!   protection problems interrupt a user who asked not to be disturbed (or
//!   who is away, where a pop-up would be read by nobody). Whether
//!   `Suspicious` should break through "do not disturb" is the caller's
//!   decision: it controls the flag.
//! * A program that can make a sensor fail at will can use up the protection
//!   budget of that sensor's key (2 per hour), and with many keys the total
//!   (14 per hour); later problems then appear in the digest only, until the
//!   hour has passed. They are never dropped, and the health state of the
//!   sources is reported to the interface independently of this module.
//! * Times are the caller's wall clock. If the clock steps backwards, pop-ups
//!   recorded "in the future" stop counting against every budget, so each
//!   budget can be spent once more in that window.
//! * Application keys longer than [`MAX_APP_KEY_BYTES`] are cut to that
//!   length for storage; two such keys with the same prefix share an
//!   incident.
//!
//! # Lock screen
//!
//! [`lock_screen_redact`] produces the variant of a notification's text that
//! may be shown while the session is locked: without paths, command lines or
//! host names. Its guarantees and their limits are documented on the
//! function.

use std::collections::{BTreeMap, VecDeque};

use r13_model::{AppKey, Capability, Decision, Mode, PromptTiming, RiskLevel};
use serde::{Deserialize, Serialize};

use crate::elapsed_ms;

/// A candidate joins an incident whose last occurrence is at most this far away: 10 minutes.
pub const JOIN_WINDOW_MS: u64 = 10 * 60 * 1000;
/// An incident accepts candidates at most this long after its first occurrence: 60 minutes.
pub const MAX_INCIDENT_SPAN_MS: u64 = 60 * 60 * 1000;
/// An incident below `Suspicious` gets a new pop-up only while fewer than
/// this many pop-ups, of any level, were granted within [`POPUP_RATE_WINDOW_MS`].
pub const MAX_NEW_POPUPS_PER_MINUTE: usize = 4;
/// A `Suspicious` incident gets a new pop-up only while fewer than this many
/// pop-ups for `Suspicious` incidents were granted within
/// [`POPUP_RATE_WINDOW_MS`]. Pop-ups for lower levels do not count.
pub const MAX_SUSPICIOUS_POPUPS_PER_MINUTE: usize = 4;
/// Length of the rolling window of the two pop-up rate budgets: 60 s.
pub const POPUP_RATE_WINDOW_MS: u64 = 60 * 1000;
/// Length of the rolling window of the protection-problem bounds: 60 minutes.
pub const PROTECTION_POPUP_WINDOW_MS: u64 = 60 * 60 * 1000;
/// Largest number of new pop-ups granted to protection problems with the same
/// application key and capability within [`PROTECTION_POPUP_WINDOW_MS`].
pub const MAX_PROTECTION_POPUPS_PER_KEY: usize = 2;
/// Largest number of new pop-ups granted to protection problems, whatever
/// their key, within [`PROTECTION_POPUP_WINDOW_MS`]: [`MAX_PROTECTION_POPUPS_PER_KEY`]
/// for each source of the model, 2 × 7 = 14.
pub const MAX_PROTECTION_POPUPS_PER_HOUR: usize = MAX_PROTECTION_POPUPS_PER_KEY * r13_model::SourceId::ALL.len();
/// Largest number of incidents stored.
pub const MAX_INCIDENTS: usize = 1024;
/// Longest application key stored in an incident, in bytes.
pub const MAX_APP_KEY_BYTES: usize = 1024;
/// Longest text field [`lock_screen_redact`] examines, in bytes. A longer field is hidden entirely.
pub const LOCK_SCREEN_INPUT_MAX_BYTES: usize = 4096;
/// Longest text field [`lock_screen_redact`] returns, in characters.
pub const LOCK_SCREEN_MAX_CHARS: usize = 160;
/// Placeholder that replaces hidden text.
pub const REDACTED: &str = "[hidden]";

/// Something the service wants to tell the user about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// The application concerned. For a protection problem, a key chosen by
    /// the caller for the affected sensor.
    pub app: AppKey,
    /// The capability concerned.
    pub capability: Capability,
    /// When, relative to the action, the user is being told.
    pub timing: PromptTiming,
    /// Attention level from risk scoring.
    pub level: RiskLevel,
    /// Time of the event, Unix milliseconds.
    pub at_utc_ms: i64,
}

/// How loudly the product may speak right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presentation {
    /// Current policy mode. `Learning` sends incidents below `Suspicious` to the digest.
    pub mode: Mode,
    /// Quiet mode (do not disturb, full-screen application, user away). Sends
    /// every incident except a protection problem to the digest.
    pub quiet: bool,
}

impl Presentation {
    /// Whether an incident of this level, other than a protection problem,
    /// goes to the digest without asking the rate budget: always with the
    /// quiet flag, and in `Learning` mode for every level below `Suspicious`.
    /// A `Suspicious` incident is shown in every mode.
    pub const fn suppresses_popups(self, level: RiskLevel) -> bool {
        self.quiet || (matches!(self.mode, Mode::Learning) && !matches!(level, RiskLevel::Suspicious))
    }
}

/// A run of candidates with the same application, capability and timing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    /// Identifier, unique within one grouper, increasing from 1.
    pub id: u64,
    /// The application concerned (cut to [`MAX_APP_KEY_BYTES`]).
    pub app: AppKey,
    /// The capability concerned.
    pub capability: Capability,
    /// Timing shared by every candidate of the incident.
    pub timing: PromptTiming,
    /// Highest level among the candidates so far.
    pub level: RiskLevel,
    /// Time of the first candidate.
    pub first_utc_ms: i64,
    /// Latest candidate time.
    pub last_utc_ms: i64,
    /// Number of candidates in the incident (saturating).
    pub count: u32,
    /// Whether the incident has been presented as a pop-up. `false` means it
    /// lives only in the digest.
    pub shown: bool,
}

impl Incident {
    /// See [`unanswered_default`].
    pub const fn unanswered_default(&self) -> Option<Decision> {
        unanswered_default(self.timing)
    }
}

/// What stays in force for a notification of this timing while nobody
/// answers it, wherever it is presented.
///
/// `Before` means an operation was stopped by a restriction installed in
/// advance; unanswered, it stays stopped: `Some(Decision::Deny)`. The other
/// timings describe something that already happened or a problem of the
/// product itself, so there is no pending decision: `None`. The function
/// never returns `Allow`. It restates the model's rule so that digest wording
/// ("blocked, still blocked") cannot drift; the authoritative value for a
/// concrete prompt is `Prompt::on_timeout`, issued by the service.
pub const fn unanswered_default(timing: PromptTiming) -> Option<Decision> {
    match timing {
        PromptTiming::Before => Some(Decision::Deny),
        PromptTiming::After | PromptTiming::Suspicion | PromptTiming::ProtectionProblem => None,
    }
}

/// How a candidate is to be presented. Carries a snapshot of the incident
/// after the candidate was added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Placement {
    /// Show a new pop-up for this incident.
    ShowNew {
        /// The incident; `shown` is `true`.
        incident: Incident,
    },
    /// The incident already has a pop-up: update it, do not open another.
    UpdateExisting {
        /// The incident; `shown` is `true`.
        incident: Incident,
        /// Number of candidates in the incident, equal to `incident.count`.
        count: u32,
        /// This candidate raised the level of the incident.
        escalated: bool,
    },
    /// No pop-up: the incident is listed by [`IncidentGrouper::digest`].
    Digest {
        /// The incident; `shown` is `false`.
        incident: Incident,
    },
}

impl Placement {
    /// The incident the candidate belongs to.
    pub const fn incident(&self) -> &Incident {
        match self {
            Placement::ShowNew { incident }
            | Placement::UpdateExisting { incident, .. }
            | Placement::Digest { incident } => incident,
        }
    }

    /// Whether this placement opens a new pop-up.
    pub const fn interrupts(&self) -> bool {
        matches!(self, Placement::ShowNew { .. })
    }
}

type IncidentKey = (AppKey, Capability, u8);

const fn timing_rank(timing: PromptTiming) -> u8 {
    match timing {
        PromptTiming::Before => 0,
        PromptTiming::After => 1,
        PromptTiming::Suspicion => 2,
        PromptTiming::ProtectionProblem => 3,
    }
}

/// Groups repeats, limits the pop-up rate and keeps the digest.
/// See the [module documentation](self) for the rules.
#[derive(Debug, Default)]
pub struct IncidentGrouper {
    incidents: BTreeMap<u64, Incident>,
    /// The incident that currently accepts candidates for a key.
    open: BTreeMap<IncidentKey, u64>,
    budget: PopupBudget,
    next_id: u64,
    evicted: u64,
    evicted_unshown: u64,
}

impl IncidentGrouper {
    /// An empty grouper.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a candidate to its incident and says how to present it.
    ///
    /// The result affects presentation only; see the
    /// [module documentation](self). Never panics.
    pub fn offer(&mut self, candidate: Candidate, presentation: Presentation) -> Placement {
        let Candidate { app, capability, timing, level, at_utc_ms: at } = candidate;
        let key: IncidentKey = (clamp_key(app), capability, timing_rank(timing));

        if let Some(id) = self.open.get(&key).copied()
            && let Some(incident) = self.incidents.get_mut(&id)
            && joins(incident, at)
        {
            incident.count = incident.count.saturating_add(1);
            incident.last_utc_ms = incident.last_utc_ms.max(at);
            let escalated = level > incident.level;
            incident.level = incident.level.max(level);
            if incident.shown {
                return Placement::UpdateExisting { incident: incident.clone(), count: incident.count, escalated };
            }
            // The level after joining decides: an incident that has become
            // suspicious asks as a suspicious one.
            if self.budget.grant(&key, timing, incident.level, presentation, at) {
                incident.shown = true;
                return Placement::ShowNew { incident: incident.clone() };
            }
            return Placement::Digest { incident: incident.clone() };
        }

        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        let shown = self.budget.grant(&key, timing, level, presentation, at);
        let incident = Incident {
            id,
            app: key.0.clone(),
            capability,
            timing,
            level,
            first_utc_ms: at,
            last_utc_ms: at,
            count: 1,
            shown,
        };
        self.incidents.insert(id, incident.clone());
        self.open.insert(key, id);
        if self.incidents.len() > MAX_INCIDENTS {
            self.evict_one(id, at);
        }
        if shown { Placement::ShowNew { incident } } else { Placement::Digest { incident } }
    }

    /// Incidents that were never shown as a pop-up and whose latest candidate
    /// is at or after `since_utc_ms`: the "while you were away" list. Highest
    /// level first, then most recent first.
    ///
    /// The list is complete only while [`IncidentGrouper::evicted_unshown`]
    /// has not grown: an evicted incident is gone from it. At most
    /// [`MAX_INCIDENTS`] entries.
    pub fn digest(&self, since_utc_ms: i64) -> Vec<Incident> {
        let mut list: Vec<Incident> = self
            .incidents
            .values()
            .filter(|incident| !incident.shown && incident.last_utc_ms >= since_utc_ms)
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.level.cmp(&a.level).then_with(|| b.last_utc_ms.cmp(&a.last_utc_ms)).then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    /// A stored incident by identifier.
    pub fn incident(&self, id: u64) -> Option<&Incident> {
        self.incidents.get(&id)
    }

    /// Number of stored incidents (at most [`MAX_INCIDENTS`]).
    pub fn len(&self) -> usize {
        self.incidents.len()
    }

    /// Whether no incident is stored.
    pub fn is_empty(&self) -> bool {
        self.incidents.is_empty()
    }

    /// Number of incidents dropped because [`MAX_INCIDENTS`] was reached,
    /// shown or not.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Number of dropped incidents that had never been shown as a pop-up:
    /// entries that are missing from the digest. While this is 0 the digest
    /// is complete.
    pub fn evicted_unshown(&self) -> u64 {
        self.evicted_unshown
    }

    /// Step 5 of the algorithm: removes one stored incident other than `keep`.
    /// `now` is the time of the candidate that made the store overflow.
    fn evict_one(&mut self, keep: u64, now: i64) {
        let victim = self
            .incidents
            .values()
            .filter(|incident| incident.id != keep)
            .min_by_key(|incident| {
                let (class, level) = match (incident.shown, joins(incident, now)) {
                    (true, false) => (0u8, RiskLevel::Info),
                    (false, _) => (1, incident.level),
                    (true, true) => (2, RiskLevel::Info),
                };
                (class, level, incident.last_utc_ms, incident.id)
            })
            .map(|incident| incident.id);
        let Some(victim) = victim else {
            return;
        };
        if let Some(incident) = self.incidents.remove(&victim) {
            if !incident.shown {
                self.evicted_unshown = self.evicted_unshown.saturating_add(1);
            }
            let key: IncidentKey = (incident.app, incident.capability, timing_rank(incident.timing));
            if self.open.get(&key) == Some(&victim) {
                self.open.remove(&key);
            }
            self.evicted = self.evicted.saturating_add(1);
        }
    }
}

/// Step 1 of the algorithm: whether a candidate at `at` joins `incident`.
fn joins(incident: &Incident, at: i64) -> bool {
    at.abs_diff(incident.last_utc_ms) <= JOIN_WINDOW_MS && at.abs_diff(incident.first_utc_ms) <= MAX_INCIDENT_SPAN_MS
}

/// The pop-ups granted recently: the state behind step 3 of the algorithm.
///
/// Both queues are bounded by construction. `recent` holds at most
/// [`MAX_NEW_POPUPS_PER_MINUTE`] + [`MAX_SUSPICIOUS_POPUPS_PER_MINUTE`]
/// entries: an entry below `Suspicious` is added only while the queue holds
/// fewer than the first constant, a `Suspicious` one only while it holds
/// fewer `Suspicious` entries than the second. `protection` holds at most
/// [`MAX_PROTECTION_POPUPS_PER_HOUR`] entries.
#[derive(Debug, Default)]
struct PopupBudget {
    /// Pop-ups granted to ordinary incidents within the rate window:
    /// (time, whether the incident was `Suspicious`).
    recent: VecDeque<(i64, bool)>,
    /// Pop-ups granted to protection problems within the protection window:
    /// (time, application key, capability).
    protection: VecDeque<(i64, AppKey, Capability)>,
}

impl PopupBudget {
    /// Step 3 of the algorithm for an incident of `level` (its level after
    /// joining). Records the pop-up when it is granted.
    fn grant(
        &mut self,
        key: &IncidentKey,
        timing: PromptTiming,
        level: RiskLevel,
        presentation: Presentation,
        at: i64,
    ) -> bool {
        if timing == PromptTiming::ProtectionProblem {
            return self.grant_protection(key, at);
        }
        if presentation.suppresses_popups(level) {
            return false;
        }
        self.recent.retain(|(shown_at, _)| still_within(at, *shown_at, POPUP_RATE_WINDOW_MS));
        let suspicious = level == RiskLevel::Suspicious;
        let granted = if suspicious {
            self.recent.iter().filter(|(_, was_suspicious)| *was_suspicious).count() < MAX_SUSPICIOUS_POPUPS_PER_MINUTE
        } else {
            self.recent.len() < MAX_NEW_POPUPS_PER_MINUTE
        };
        if granted {
            self.recent.push_back((at, suspicious));
        }
        granted
    }

    /// Step 3.1: a protection problem ignores quiet, mode and the rate
    /// budgets, and is bounded per key and in total over the rolling hour.
    fn grant_protection(&mut self, key: &IncidentKey, at: i64) -> bool {
        self.protection.retain(|(shown_at, ..)| still_within(at, *shown_at, PROTECTION_POPUP_WINDOW_MS));
        if self.protection.len() >= MAX_PROTECTION_POPUPS_PER_HOUR {
            return false;
        }
        let (app, capability, _) = key;
        let for_this_key = self.protection.iter().filter(|(_, a, c)| a == app && c == capability).count();
        if for_this_key >= MAX_PROTECTION_POPUPS_PER_KEY {
            return false;
        }
        self.protection.push_back((at, app.clone(), *capability));
        true
    }
}

/// Whether a pop-up granted at `shown_at` still counts at time `at`: it lies
/// in `(at - window, at]`. A pop-up recorded after `at` (the clock stepped
/// back) does not count.
fn still_within(at: i64, shown_at: i64, window_ms: u64) -> bool {
    elapsed_ms(at, shown_at).is_some_and(|elapsed| elapsed < window_ms)
}

fn clamp_key(app: AppKey) -> AppKey {
    if app.0.len() <= MAX_APP_KEY_BYTES {
        return app;
    }
    AppKey(prefix_at_boundary(&app.0, MAX_APP_KEY_BYTES).to_string())
}

/// The longest prefix of `text` that is at most `max_bytes` long and ends on a character boundary.
fn prefix_at_boundary(text: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// The text of one notification as it would be shown on an unlocked desktop.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationText {
    /// Headline.
    pub title: String,
    /// Explanatory text.
    pub body: String,
    /// Display name of the program, normally its file name.
    pub app_name: String,
    /// Full path of the program.
    pub app_path: Option<String>,
    /// Command line of the process.
    pub command_line: Option<String>,
    /// Remote host name or address.
    pub host: Option<String>,
}

/// The variant of a notification's text that may be shown on the lock
/// screen: without paths, command lines or host names.
///
/// The three typed fields `app_path`, `command_line` and `host` are the
/// *secrets*. A secret is compared after trimming blanks; an empty one is
/// ignored, and so is one that is exactly the program's file name (the last
/// path component of `app_name`), because that name is the one detail the
/// lock screen is meant to show.
///
/// **Guaranteed:**
///
/// 1. `app_path`, `command_line` and `host` are `None` in the result.
/// 2. Every word (run of non-blank characters) of `title`, `body` and
///    `app_name` that contains a verbatim occurrence of a secret is replaced
///    by [`REDACTED`]. "Verbatim" ignores letter case (per character, so
///    `C:\Users\Иван` matches `c:\users\иван`) and nothing else: an
///    occurrence with different blanks, quotes or slashes is not recognised.
///    An occurrence spanning several words takes all of them, and
///    overlapping secrets (a command line that contains the path) are
///    removed together.
/// 3. `app_name` is reduced to its last path component.
/// 4. A `title`, `body` or `app_name` longer than
///    [`LOCK_SCREEN_INPUT_MAX_BYTES`] is replaced by [`REDACTED`] as a whole;
///    every returned field is at most [`LOCK_SCREEN_MAX_CHARS`] characters
///    long.
///
/// **Best effort**, applied to `title` and `body` token by token (a token is
/// a run of non-blank characters; a double-quoted span, blanks included, is
/// one token): a token is replaced by [`REDACTED`] when one of its words
/// contains `\`, `/`, `@` or `%`, starts with a drive designator (`C:`) or
/// with a command-line switch (`-x`, `--x`), contains two or more colons
/// (IPv6), or contains a dot between two letters or digits (host names, IPv4
/// addresses, file names, versions). Neighbouring placeholders are merged
/// and blanks are normalised.
///
/// **Not guaranteed:** a single-label host name (`fileserver`), an unquoted
/// path with blanks whose middle words contain no separator, the argument
/// that follows a command-line switch, or anything the caller already
/// paraphrased into prose cannot be recognised unless it is one of the three
/// typed fields. Callers should build lock-screen text from codes and the
/// program's file name and treat this function as the safety net. The filter
/// errs on the side of hiding: abbreviations such as `e.g.`, version numbers
/// and file names inside `title` and `body` are hidden too, and a very short
/// secret hides every word that contains it.
pub fn lock_screen_redact(text: &NotificationText) -> NotificationText {
    let name = text.app_name.rsplit(['\\', '/']).next().unwrap_or("").trim();
    let secrets: Vec<&str> = [&text.app_path, &text.command_line, &text.host]
        .into_iter()
        .flatten()
        .map(|secret| secret.trim())
        .filter(|secret| !secret.is_empty() && !same_ignoring_case(secret, name))
        .collect();
    let name = if name.len() > LOCK_SCREEN_INPUT_MAX_BYTES {
        REDACTED.to_string()
    } else {
        remove_verbatim(name, &secrets).split_whitespace().collect::<Vec<_>>().join(" ")
    };
    NotificationText {
        title: redact_free_text(&text.title, &secrets),
        body: redact_free_text(&text.body, &secrets),
        app_name: truncate_chars(&name, LOCK_SCREEN_MAX_CHARS),
        app_path: None,
        command_line: None,
        host: None,
    }
}

fn redact_free_text(text: &str, secrets: &[&str]) -> String {
    if text.len() > LOCK_SCREEN_INPUT_MAX_BYTES {
        return REDACTED.to_string();
    }
    let cleaned = remove_verbatim(text, secrets);
    let mut out = String::with_capacity(cleaned.len());
    let mut previous_hidden = false;
    for token in tokens(&cleaned) {
        let hidden = token == REDACTED || looks_sensitive(token);
        if hidden && previous_hidden {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(if hidden { REDACTED } else { token });
        previous_hidden = hidden;
    }
    truncate_chars(&out, LOCK_SCREEN_MAX_CHARS)
}

/// Replaces every word that contains a case-insensitive occurrence of a
/// secret by the placeholder, set off by blanks so that it is a token of its
/// own. All occurrences are located in the original text first and
/// overlapping ones are merged, so the result does not depend on the order
/// of the secrets.
///
/// Cost: at most `chars(text) * chars(secret)` character comparisons per
/// secret. Callers bound `text` by [`LOCK_SCREEN_INPUT_MAX_BYTES`]; a secret
/// with more characters than the text cannot occur in it and is skipped.
fn remove_verbatim(text: &str, secrets: &[&str]) -> String {
    let text_chars = text.chars().count();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for secret in secrets {
        if secret.is_empty() || secret.chars().count() > text_chars {
            continue;
        }
        for (at, _) in text.char_indices() {
            if let Some(length) = text.get(at..).and_then(|rest| prefix_match_len(rest, secret)) {
                let end = at + length;
                ranges.push((word_start(text, at), word_end(text, end)));
            }
        }
    }
    if ranges.is_empty() {
        return text.to_string();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (start, end) in merged {
        out.push_str(text.get(copied..start).unwrap_or(""));
        out.push(' ');
        out.push_str(REDACTED);
        out.push(' ');
        copied = end;
    }
    out.push_str(text.get(copied..).unwrap_or(""));
    out
}

/// Whether two characters are the same letter in different case. Uses the
/// per-character lower-case mapping of Unicode, which covers Latin, Cyrillic
/// and Greek letters. It is neither full case folding (`ß` does not match
/// `SS`) nor the upper-case table Windows uses for file names.
fn same_letter(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

/// Whether two texts are equal apart from letter case ([`same_letter`]).
fn same_ignoring_case(a: &str, b: &str) -> bool {
    let mut left = a.chars();
    let mut right = b.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if same_letter(x, y) => {}
            _ => return false,
        }
    }
}

/// If `text` starts with `secret` apart from letter case, the number of
/// bytes of `text` that the occurrence takes.
fn prefix_match_len(text: &str, secret: &str) -> Option<usize> {
    let mut length = 0;
    let mut found = text.chars();
    for expected in secret.chars() {
        let actual = found.next()?;
        if !same_letter(actual, expected) {
            return None;
        }
        length += actual.len_utf8();
    }
    Some(length)
}

/// Byte index at which the word around `at` begins.
fn word_start(text: &str, at: usize) -> usize {
    text.get(..at)
        .and_then(|before| before.char_indices().rev().find(|(_, ch)| ch.is_whitespace()))
        .map_or(0, |(index, ch)| index + ch.len_utf8())
}

/// Byte index at which the word that reaches `end` stops.
fn word_end(text: &str, end: usize) -> usize {
    text.get(end..).and_then(|after| after.find(char::is_whitespace)).map_or(text.len(), |offset| end + offset)
}

/// Splits on blanks, keeping a double-quoted span (blanks included) as one
/// token. An unterminated quote extends to the end of the text.
fn tokens(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut quoted = false;
    for (index, ch) in text.char_indices() {
        if ch == '"' {
            quoted = !quoted;
        }
        if ch.is_whitespace() && !quoted {
            if let Some(begin) = start.take()
                && let Some(token) = text.get(begin..index)
            {
                out.push(token);
            }
        } else if start.is_none() {
            start = Some(index);
        }
    }
    if let Some(begin) = start
        && let Some(token) = text.get(begin..)
    {
        out.push(token);
    }
    out
}

/// The best-effort token filter of [`lock_screen_redact`]: a token is hidden
/// when any of its words looks sensitive (a quoted span has several words).
fn looks_sensitive(token: &str) -> bool {
    token.split_whitespace().any(word_looks_sensitive)
}

fn word_looks_sensitive(token: &str) -> bool {
    if token.contains(['\\', '/', '@', '%']) {
        return true;
    }
    if token.matches(':').count() >= 2 {
        return true;
    }
    let bare = token.trim_start_matches(['"', '\'', '(', '[', '{', '<']);
    match bare.as_bytes() {
        [letter, b':', ..] if letter.is_ascii_alphabetic() => return true,
        [b'-', next, ..] if next.is_ascii_alphanumeric() || *next == b'-' => return true,
        _ => {}
    }
    let mut before: Option<char> = None;
    let mut chars = token.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '.'
            && before.is_some_and(char::is_alphanumeric)
            && chars.peek().copied().is_some_and(char::is_alphanumeric)
        {
            return true;
        }
        before = Some(ch);
    }
    false
}

/// At most `max_chars` characters of `text`; a cut text ends with an ellipsis.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests;
