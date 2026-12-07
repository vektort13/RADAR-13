//! Record budgets: one process cannot flood the journal, and neither can a
//! storm of process starts.
//!
//! The clipboard normaliser folds a flood at one clipboard sequence number
//! into one record per second, but a process that changes the clipboard
//! between its reads gets one record per read (a limit documented by the
//! normaliser). These token buckets bound the records of one subject
//! process:
//!
//! 1. Each subject has one bucket per [`Lane`]: one per capability it uses
//!    (`clip.read`, `kbd.hook`, `net`, ...) and one for its acts that use no
//!    capability (a hook that cannot see keystrokes, a raw-input
//!    registration for another device or a removal). Each bucket holds
//!    [`FLOOD_BURST`] = 64 tokens and is refilled at
//!    [`FLOOD_REFILL_PER_SEC`] = 2 tokens per second (monotonic clock).
//!    Separate lanes keep one kind of act from spending the budget of
//!    another: a program cannot use up its budget with acts that are never
//!    asked about (reading its own clipboard data, say) and then install a
//!    keyboard hook that is dropped unseen; its first keyboard hook is
//!    dropped only after 64 others it made.
//! 2. An observation of a capability use (one that names a subject process)
//!    takes one token of its capability's lane, at once (before its
//!    identity is asked for). An act without a capability takes one token
//!    of the other lane when it is about to be journaled, after the hook
//!    folding (`super::hooks`): a repeat that is counted into its group's
//!    summary takes none. Without a token an observation is not journaled;
//!    it is counted, with the wall-clock time of the first and the last such
//!    observation.
//! 3. [`FloodLimiter::reports`] returns, per bucket with dropped
//!    observations, a report when nothing was dropped for
//!    [`FLOOD_QUIET_MS`] = 5 s or when the first drop is [`FLOOD_REPORT_MS`]
//!    = 60 s old. The core journals each report as a `CoverageGap` of the
//!    sensor with `lost_events` = the number dropped: the journal says that
//!    it is incomplete there instead of looking quiet. Every lane is fed by
//!    one sensor, so the gap names the sensor that delivered the drops.
//! 4. At most [`MAX_FLOOD_SUBJECTS`] = 1 024 buckets exist (subject and
//!    lane). A new bucket at the cap replaces the least recently used one;
//!    that bucket's unreported drops move to a per-sensor aggregate that is
//!    reported like a bucket.
//! 5. Process records have a bucket of their own, one for the whole process
//!    sensor: [`PROCESS_RECORD_BURST`] = 256 tokens, refilled at
//!    [`PROCESS_RECORD_REFILL_PER_SEC`] = 20 per second. Every
//!    `ProcessStarted` and `ProcessExited` takes one token
//!    ([`FloodLimiter::admit_process_record`]); without one it is dropped
//!    and counted as in rule 2, and reported as in rule 3 under the sensor
//!    that delivered it. A `ProcessSeen` (the snapshot of the processes
//!    already running, delivered at the start of the process sensor) is
//!    never dropped and takes no token: it is one record per running
//!    process, bounded by the snapshot, not a rate, and dropping part of it
//!    would make every start on a busy computer look incomplete. A dropped
//!    process record is not journaled, but the process table has already
//!    taken it in (the core updates the table before it asks for a token),
//!    so attribution does not suffer: the proof that a table attribution is
//!    exact looks at the process sensor's own state, which a drop does not
//!    change (`HealthMonitor::sensor_state`; the `observe` module,
//!    *Attribution*). A storm of process starts therefore withholds no
//!    prompt about a program that was running before it.
//! 6. Every drop also makes its sensor `partial` for the freshness window
//!    (`HealthMonitor::on_suppressed`, the rule for lost events), at once:
//!    the heartbeat says that not everything was recorded while it is so,
//!    and the report of rule 3 later says how much.
//!
//! The numbers are choices, not measurements: 256 covers a burst of process
//! starts of a build or an installer; 20 per second sustained is far above
//! what an interactive computer does, and far below what fills the journal.
//!
//! What it does NOT do: a program that spreads its activity over many
//! processes gets a budget per process and lane; a storm of process starts
//! also spends the budget of the legitimate starts that happen at the same
//! time (they are counted, never silently missing). A dropped act is named
//! by no record: the gap says how many acts of the sensor were dropped, not
//! whose.

use std::collections::BTreeMap;

use r13_model::{Capability, Observation, ObservationKind, ProcessKey, SourceId, Timestamp};

use super::Core;
use super::io::Effect;

/// What one bucket of a subject budgets (rule 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lane {
    /// Uses of one capability.
    Capability(Capability),
    /// Acts that use no capability.
    Other,
}

impl Lane {
    /// The lane of an observation of `kind`.
    pub fn of(kind: &ObservationKind) -> Self {
        kind.capability().map_or(Lane::Other, Lane::Capability)
    }
}

/// Tokens of a full bucket: records one process may produce in a burst.
pub const FLOOD_BURST: u64 = 64;
/// Tokens added per second.
pub const FLOOD_REFILL_PER_SEC: u64 = 2;
/// Largest number of buckets.
pub const MAX_FLOOD_SUBJECTS: usize = 1_024;
/// Drops are reported after this long without a further drop.
pub const FLOOD_QUIET_MS: i64 = 5_000;
/// Drops of a flood that does not stop are reported at least this often.
pub const FLOOD_REPORT_MS: i64 = 60_000;
/// Tokens of the full process-record bucket (rule 5).
pub const PROCESS_RECORD_BURST: u64 = 256;
/// Tokens added to the process-record bucket per second (rule 5).
pub const PROCESS_RECORD_REFILL_PER_SEC: u64 = 20;

/// Fixed-point scale of the token count, so refill is exact per millisecond.
const SCALE: u64 = 1_000;

/// Observations of one sensor that were not journaled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloodReport {
    /// The sensor.
    pub source: SourceId,
    /// Wall clock of the first dropped observation.
    pub from_utc_ms: i64,
    /// Wall clock of the last dropped observation.
    pub to_utc_ms: i64,
    /// How many were dropped.
    pub dropped: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Drops {
    source: SourceId,
    first_utc_ms: i64,
    last_utc_ms: i64,
    count: u64,
}

impl Drops {
    fn add(&mut self, at_utc_ms: i64) {
        self.first_utc_ms = self.first_utc_ms.min(at_utc_ms);
        self.last_utc_ms = self.last_utc_ms.max(at_utc_ms);
        self.count = self.count.saturating_add(1);
    }

    fn report(self) -> FloodReport {
        FloodReport {
            source: self.source,
            from_utc_ms: self.first_utc_ms,
            to_utc_ms: self.last_utc_ms.saturating_add(1),
            dropped: self.count,
        }
    }
}

#[derive(Clone, Debug)]
struct Bucket {
    tokens: u64,
    refilled_mono_ns: u64,
    used: u64,
    drops: Option<Drops>,
}

impl Bucket {
    /// A full bucket of `burst` tokens.
    fn full(burst: u64, now_mono_ns: u64, used: u64) -> Self {
        Self { tokens: burst.saturating_mul(SCALE), refilled_mono_ns: now_mono_ns, used, drops: None }
    }

    /// Refills `refill_per_sec` tokens per second up to `burst`, then takes
    /// one if there is one.
    fn take(&mut self, burst: u64, refill_per_sec: u64, now_mono_ns: u64) -> bool {
        let elapsed_ms = now_mono_ns.saturating_sub(self.refilled_mono_ns) / 1_000_000;
        if elapsed_ms > 0 {
            // `refill_per_sec` tokens per second are as many SCALE units per millisecond.
            let refill = elapsed_ms.saturating_mul(refill_per_sec);
            self.tokens = self.tokens.saturating_add(refill).min(burst.saturating_mul(SCALE));
            self.refilled_mono_ns = now_mono_ns;
        }
        if self.tokens >= SCALE {
            self.tokens -= SCALE;
            return true;
        }
        false
    }
}

/// See the [module documentation](self).
#[derive(Clone, Debug, Default)]
pub struct FloodLimiter {
    buckets: BTreeMap<(ProcessKey, Lane), Bucket>,
    orphans: BTreeMap<SourceId, Drops>,
    /// The process-record bucket (rule 5), created full at its first use.
    process: Option<Bucket>,
    clock: u64,
    dropped_total: u64,
}

impl FloodLimiter {
    /// No buckets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a token of the `lane` of `subject`; `false` means the
    /// observation is dropped (and counted, and reported under `source`).
    pub fn admit(
        &mut self,
        subject: ProcessKey,
        lane: Lane,
        source: SourceId,
        at_utc_ms: i64,
        now_mono_ns: u64,
    ) -> bool {
        self.clock = self.clock.saturating_add(1);
        let clock = self.clock;
        let key = (subject, lane);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_FLOOD_SUBJECTS {
            self.evict_one();
        }
        let bucket = self.buckets.entry(key).or_insert_with(|| Bucket::full(FLOOD_BURST, now_mono_ns, clock));
        bucket.used = clock;
        if bucket.take(FLOOD_BURST, FLOOD_REFILL_PER_SEC, now_mono_ns) {
            return true;
        }
        let fresh = Drops { source, first_utc_ms: at_utc_ms, last_utc_ms: at_utc_ms, count: 1 };
        let moved = match &mut bucket.drops {
            Some(drops) if drops.source == source => {
                drops.add(at_utc_ms);
                None
            }
            // Another sensor's drops in the same lane (never expected):
            // reported on their own, so every gap names its sensor.
            Some(_) => bucket.drops.replace(fresh),
            None => {
                bucket.drops = Some(fresh);
                None
            }
        };
        if let Some(other) = moved {
            self.add_orphan(other);
        }
        self.dropped_total = self.dropped_total.saturating_add(1);
        false
    }

    /// Takes a token of the process-record bucket for a `ProcessStarted` or
    /// `ProcessExited` of `source` (rule 5); `false` means the record is
    /// dropped (and counted, and reported under `source`).
    pub fn admit_process_record(&mut self, source: SourceId, at_utc_ms: i64, now_mono_ns: u64) -> bool {
        let bucket = self.process.get_or_insert_with(|| Bucket::full(PROCESS_RECORD_BURST, now_mono_ns, 0));
        if bucket.take(PROCESS_RECORD_BURST, PROCESS_RECORD_REFILL_PER_SEC, now_mono_ns) {
            return true;
        }
        let fresh = Drops { source, first_utc_ms: at_utc_ms, last_utc_ms: at_utc_ms, count: 1 };
        let moved = match &mut bucket.drops {
            Some(drops) if drops.source == source => {
                drops.add(at_utc_ms);
                None
            }
            // Another sensor's drops (never expected): reported on their own.
            Some(_) => bucket.drops.replace(fresh),
            None => {
                bucket.drops = Some(fresh);
                None
            }
        };
        if let Some(other) = moved {
            self.add_orphan(other);
        }
        self.dropped_total = self.dropped_total.saturating_add(1);
        false
    }

    fn evict_one(&mut self) {
        let Some(victim) = self.buckets.iter().min_by_key(|(_, bucket)| bucket.used).map(|(key, _)| *key) else {
            return;
        };
        if let Some(Bucket { drops: Some(drops), .. }) = self.buckets.remove(&victim) {
            self.add_orphan(drops);
        }
    }

    fn add_orphan(&mut self, drops: Drops) {
        let entry = self.orphans.entry(drops.source).or_insert(Drops { count: 0, ..drops });
        entry.first_utc_ms = entry.first_utc_ms.min(drops.first_utc_ms);
        entry.last_utc_ms = entry.last_utc_ms.max(drops.last_utc_ms);
        entry.count = entry.count.saturating_add(drops.count);
    }

    /// Reports that are due at `now_utc_ms` (rule 3), and every one when
    /// `all` is set (shutdown). Buckets that are full again are forgotten.
    pub fn reports(&mut self, now_utc_ms: i64, all: bool) -> Vec<FloodReport> {
        let mut out = Vec::new();
        let due = |drops: &Drops| {
            all || now_utc_ms.saturating_sub(drops.last_utc_ms) >= FLOOD_QUIET_MS
                || now_utc_ms.saturating_sub(drops.first_utc_ms) >= FLOOD_REPORT_MS
        };
        for bucket in self.buckets.values_mut().chain(self.process.as_mut()) {
            if let Some(drops) = bucket.drops
                && due(&drops)
            {
                out.push(drops.report());
                bucket.drops = None;
            }
        }
        let orphans: Vec<SourceId> = self.orphans.iter().filter(|(_, d)| due(d)).map(|(source, _)| *source).collect();
        for source in orphans {
            if let Some(drops) = self.orphans.remove(&source) {
                out.push(drops.report());
            }
        }
        out
    }

    /// Forgets buckets that are full and have nothing to report.
    pub fn forget_idle(&mut self, now_mono_ns: u64) {
        let full_after_ns = (FLOOD_BURST * SCALE / FLOOD_REFILL_PER_SEC.max(1)).saturating_mul(1_000_000);
        self.buckets.retain(|_, bucket| {
            bucket.drops.is_some() || now_mono_ns.saturating_sub(bucket.refilled_mono_ns) < full_after_ns
        });
    }

    /// Buckets that exist.
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Whether no bucket exists.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Observations dropped since the start, process records included.
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total
    }
}

/// Whether an observation is an act without a capability that takes a
/// token of its subject's other lane just before it is journaled (rule 2):
/// a hook (not a summary) or a raw-input registration that uses no
/// capability.
pub(super) fn budgeted_at_commit(kind: &ObservationKind) -> bool {
    kind.capability().is_none()
        && matches!(
            kind,
            ObservationKind::WindowsHook { repeats: None, .. } | ObservationKind::RawInputRegistration { .. }
        )
}

impl Core {
    /// The flood check of an observation as it arrives (rules 1, 2, 5 and
    /// 6): a capability use takes a token of its capability's lane of
    /// `subject` (the budget key the caller derived), a `ProcessStarted` or
    /// `ProcessExited` a token of the process-record bucket; everything
    /// else, `ProcessSeen` included, is admitted here (an act without a
    /// capability is budgeted later, [`Core::flood_admit_other`]). A drop
    /// makes the source `partial` for the freshness window at once
    /// (`HealthMonitor::on_suppressed`). Returns whether to journal it.
    pub(super) fn flood_admit(
        &mut self,
        obs: &Observation,
        subject: Option<ProcessKey>,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) -> bool {
        let admitted = match (&obs.kind, subject) {
            (ObservationKind::ProcessStarted { .. } | ObservationKind::ProcessExited { .. }, _) => {
                self.flood.admit_process_record(obs.source, obs.at.utc_ms, now.mono_ns)
            }
            (kind, Some(subject)) if kind.capability().is_some() => {
                self.flood.admit(subject, Lane::of(kind), obs.source, obs.at.utc_ms, now.mono_ns)
            }
            _ => true,
        };
        if !admitted {
            self.suppressed(obs.source, now, fx);
        }
        admitted
    }

    /// The flood check of an act without a capability, just before it is
    /// journaled and after the hook folding (rule 2): it takes a token of
    /// the other lane of its subject. Anything else is admitted. Returns
    /// whether to journal it.
    pub(super) fn flood_admit_other(&mut self, obs: &Observation, now: Timestamp, fx: &mut Vec<Effect>) -> bool {
        let Some(subject) = obs.kind.subject().filter(|_| budgeted_at_commit(&obs.kind)) else {
            return true;
        };
        let admitted = self.flood.admit(subject, Lane::Other, obs.source, obs.at.utc_ms, now.mono_ns);
        if !admitted {
            self.suppressed(obs.source, now, fx);
        }
        admitted
    }

    /// One observation of `source` was dropped (rule 6).
    fn suppressed(&mut self, source: SourceId, now: Timestamp, fx: &mut Vec<Effect>) {
        let events = self.monitor.on_suppressed(source, 1, now);
        self.apply_health(events, now, fx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_796_515_200_000;
    const MS: u64 = 1_000_000;
    const CLIP_LANE: Lane = Lane::Capability(Capability::ClipRead);
    const KBD_LANE: Lane = Lane::Capability(Capability::KbdHook);

    fn key(pid: u32) -> ProcessKey {
        ProcessKey::new(pid, 1)
    }

    #[test]
    fn each_lane_of_a_subject_has_its_own_budget() {
        let mut limiter = FloodLimiter::new();
        // The clipboard lane is spent.
        for _ in 0..FLOOD_BURST {
            assert!(limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0));
        }
        assert!(!limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0));
        // The keyboard hook and the acts without a capability are still admitted.
        assert!(limiter.admit(key(1), KBD_LANE, SourceId::Win32kKeyboard, T + 1, 0));
        for _ in 0..FLOOD_BURST {
            assert!(limiter.admit(key(1), Lane::Other, SourceId::Win32kKeyboard, T + 2, 0));
        }
        assert!(!limiter.admit(key(1), Lane::Other, SourceId::Win32kKeyboard, T + 3, 0));
        assert_eq!(limiter.len(), 3, "one bucket per subject and lane");
        // Each drop is reported under the sensor of its own lane.
        let mut reports = limiter.reports(T, true);
        reports.sort_by_key(|r| r.source);
        assert_eq!(
            reports,
            vec![
                FloodReport { source: SourceId::Win32kClipboard, from_utc_ms: T, to_utc_ms: T + 1, dropped: 1 },
                FloodReport { source: SourceId::Win32kKeyboard, from_utc_ms: T + 3, to_utc_ms: T + 4, dropped: 1 },
            ]
        );
        assert_eq!(
            Lane::of(&ObservationKind::WindowsHook {
                process: key(1),
                hook_type: 4,
                module: None,
                succeeded: true,
                repeats: None,
            }),
            Lane::Other
        );
    }

    #[test]
    fn a_burst_is_admitted_and_the_next_one_dropped() {
        let mut limiter = FloodLimiter::new();
        for n in 0..FLOOD_BURST {
            assert!(limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0), "token {n}");
        }
        assert!(!limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T + 7, 0));
        assert!(
            limiter.admit(key(2), CLIP_LANE, SourceId::Win32kClipboard, T, 0),
            "another process has its own bucket"
        );
        // Half a second refills exactly one token at 2 per second.
        assert!(!limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T + 8, 499 * MS));
        assert!(limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T + 9, 500 * MS));
        assert!(!limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T + 10, 500 * MS));
        assert_eq!(limiter.dropped_total(), 3);
    }

    #[test]
    fn drops_are_reported_after_a_quiet_time() {
        let mut limiter = FloodLimiter::new();
        for _ in 0..FLOOD_BURST {
            limiter.admit(key(1), KBD_LANE, SourceId::Win32kKeyboard, T, 0);
        }
        limiter.admit(key(1), KBD_LANE, SourceId::Win32kKeyboard, T + 100, 0);
        limiter.admit(key(1), KBD_LANE, SourceId::Win32kKeyboard, T + 200, 0);
        assert!(limiter.reports(T + 200 + FLOOD_QUIET_MS - 1, false).is_empty());
        let reports = limiter.reports(T + 200 + FLOOD_QUIET_MS, false);
        assert_eq!(
            reports,
            vec![FloodReport {
                source: SourceId::Win32kKeyboard,
                from_utc_ms: T + 100,
                to_utc_ms: T + 201,
                dropped: 2
            }]
        );
        assert!(limiter.reports(T + 1_000_000, false).is_empty(), "reported once");
    }

    #[test]
    fn a_flood_that_never_stops_is_reported_every_minute() {
        let mut limiter = FloodLimiter::new();
        for _ in 0..FLOOD_BURST {
            limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0);
        }
        limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0);
        limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T + FLOOD_REPORT_MS - 1, 0);
        assert!(limiter.reports(T + FLOOD_REPORT_MS - 1, false).is_empty());
        limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T + FLOOD_REPORT_MS, 0);
        assert_eq!(limiter.reports(T + FLOOD_REPORT_MS, false).first().map(|r| r.dropped), Some(3));
    }

    #[test]
    fn the_bucket_table_is_bounded_and_eviction_keeps_the_count() {
        let mut limiter = FloodLimiter::new();
        for _ in 0..=FLOOD_BURST {
            limiter.admit(key(0), CLIP_LANE, SourceId::Win32kClipboard, T, 0);
        }
        for pid in 1..=MAX_FLOOD_SUBJECTS as u32 {
            limiter.admit(key(pid), CLIP_LANE, SourceId::Win32kClipboard, T, 0);
        }
        assert_eq!(limiter.len(), MAX_FLOOD_SUBJECTS);
        let reports = limiter.reports(T, true);
        assert_eq!(reports.iter().map(|r| r.dropped).sum::<u64>(), 1, "the evicted bucket's drop is still reported");
    }

    #[test]
    fn process_records_share_one_bucket_of_their_own() {
        let mut limiter = FloodLimiter::new();
        let kp = SourceId::KernelProcess;
        // The per-process buckets do not touch the process-record budget.
        for _ in 0..=FLOOD_BURST {
            limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0);
        }
        for n in 0..PROCESS_RECORD_BURST {
            assert!(limiter.admit_process_record(kp, T, 0), "token {n}");
        }
        assert!(!limiter.admit_process_record(kp, T + 5, 0));
        assert!(!limiter.admit_process_record(kp, T + 6, 0));
        // 20 per second: one token every 50 ms.
        assert!(!limiter.admit_process_record(kp, T + 7, 49 * MS));
        assert!(limiter.admit_process_record(kp, T + 8, 50 * MS));
        assert!(!limiter.admit_process_record(kp, T + 9, 50 * MS));
        assert_eq!(limiter.dropped_total(), 1 + 4, "one clipboard drop and four process records");
        // No subject bucket was made for process records.
        assert_eq!(limiter.len(), 1);

        // Reported like any other drop, under the process sensor.
        let reports = limiter.reports(T + 9 + FLOOD_QUIET_MS, false);
        assert!(reports.contains(&FloodReport { source: kp, from_utc_ms: T + 5, to_utc_ms: T + 10, dropped: 4 }));
        assert!(limiter.reports(T + 1_000_000, true).is_empty(), "reported once");
        // A second of quiet refills twenty tokens.
        for n in 0..PROCESS_RECORD_REFILL_PER_SEC {
            assert!(limiter.admit_process_record(kp, T + 2_000, 1_050 * MS), "refilled token {n}");
        }
        assert!(!limiter.admit_process_record(kp, T + 2_000, 1_050 * MS));
    }

    #[test]
    fn idle_full_buckets_are_forgotten() {
        let mut limiter = FloodLimiter::new();
        limiter.admit(key(1), CLIP_LANE, SourceId::Win32kClipboard, T, 0);
        limiter.forget_idle(31_999 * MS);
        assert_eq!(limiter.len(), 1);
        limiter.forget_idle(32_000 * MS);
        assert!(limiter.is_empty());
    }
}
