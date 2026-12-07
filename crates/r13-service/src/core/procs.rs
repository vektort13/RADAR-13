//! The process table: which process instances exist or existed recently,
//! their image, session and resolved identity.
//!
//! Built from `ProcessStarted`, `ProcessSeen` and `ProcessExited`, and from
//! identity resolutions. It answers three questions:
//!
//! 1. *Which instance had this PID during `[from, to]`?*
//!    ([`ProcessTable::instance_during`]) For events that name a process by
//!    id only (Win32k 1002, 1003). The candidates are the live and recently
//!    exited instances with that PID whose life overlaps the interval:
//!    created at or before `to` and not known to have exited before `from`.
//!    The answer is the single candidate when it already existed at
//!    `from`. A single candidate created inside the interval is the answer
//!    only when the table is complete since `from`
//!    ([`ProcessTable::complete_since`]: the process sensor was working at
//!    every look since then and no instance was refused for want of room)
//!    and has forgotten no instance that was still alive at `from` or later
//!    (the table remembers the latest exit it forgot): then no other instance
//!    held the PID in the interval. None or several candidates is no answer.
//!    A hook (1002) is a point, `from = to =` its time. A key-state polling
//!    report (1003) arrives at the next key event after the polling: `to` is
//!    its time and `from` is `to` minus the time since the previous key
//!    event (the event's `ms_since_last_key`, however long; `from = to`
//!    without it). So a poller that exited before the report is still found,
//!    a PID that changed hands inside the interval gives no answer, and a
//!    poller created inside the interval is found while nothing else can
//!    have held its PID.
//!
//!    The interval is not cut to [`EXITED_RETENTION_MS`], although exits
//!    older than that are forgotten. An answer that existed at `from` was
//!    created before any other holder of the PID in the interval, which
//!    exited (and was forgotten) after it. Exits are forgotten oldest first,
//!    so while the table still knows the answer it knows every later holder
//!    too, and the answer is ambiguous; once the answer is forgotten, a
//!    later holder was created inside the interval, and the table has then
//!    forgotten an instance alive at `from`, so the later holder is no
//!    answer. Cutting the interval instead would name a later holder created
//!    between `from` and the cut.
//! 2. *Which instances run this image at time `t`?* ([`ProcessTable::by_image`])
//!    For filtering-platform events, which name the program file only. Image
//!    paths are compared lower-cased.
//! 3. *What is known about this instance?* ([`ProcessTable::get`]): image,
//!    session, resolved identity.
//!
//! PID reuse: an instance with the same PID and an older creation time is
//! moved to the exited list when a newer one starts, because two live
//! processes never share a PID.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | live instances | [`MAX_PROCESSES`] = 16 384 | a new instance is not tracked ([`ProcessTable::refused`] counts it); its events are resolved one by one |
//! | exited instances | [`MAX_EXITED_PROCESSES`] = 4 096 | the oldest exit is forgotten |
//! | exited retention | [`EXITED_RETENTION_MS`] = 120 s | older exits are forgotten by [`ProcessTable::prune`] |
//!
//! 120 s covers the 1–2 s ETW delivery delay, the up to 1 s of the
//! filtering platform, and key-state polling reports (1003) that arrive at
//! the next keyboard event after the poller exited: a poller that exited
//! more than 120 s before the report may be forgotten, and the report then
//! has no answer (question 1).
//!
//! Each entry remembers when the process sensor first reported it
//! ([`ProcEntry::reported_utc_ms`], the core's wall clock when the
//! `ProcessStarted` or `ProcessSeen` was handled); an instance only an
//! identity resolution named has none.
//!
//! The table also carries the open groups of repeated hooks
//! ([`ProcessTable::hooks_mut`], the `hooks` module): they are kept per
//! process instance, like everything else here.
//!
//! # What an answer does not prove
//!
//! * A unique candidate is unique among the instances the table knows. A
//!   process that started while the process sensor was not working, or
//!   whose start or exit event was lost, is not known (or still looks
//!   alive), so a weak key can be attributed to the only *known* instance
//!   although another one had the PID. The strengthened key attributes the
//!   record; it may lead to a prompt only when the process sensor proves
//!   the table complete for that PID: it is `working` now and every look at
//!   it found it `working` from the later of the instance's creation and its
//!   first report until now (the `observe` module, *Attribution*). Otherwise
//!   the record is journaled without a prompt, with the verdict's
//!   `not_asked` = `prompt.attribution_inexact`. The check sees only losses
//!   reported by the time the record is written, and the process sensor's
//!   events arrive 1–2 s late: a PID that changed hands in the last moments
//!   before the event, whose exit and start are still on their way, is
//!   attributed to the instance that had it before.
//! * The proof uses the sensor's own state
//!   (`HealthMonitor::sensor_state`): loss or outage of the sensor, never
//!   the service's own flood limiter. A process record the limiter dropped
//!   (`super::flood`, rule 5) was taken into the table before the limiter was
//!   asked, so the table is complete although the journal is not. The
//!   sensor's state is looked at after every change the health monitor
//!   reports and at every tick ([`ProcessTable::note_sensor`]); a look that
//!   finds it not working, and the look that finds it working again, mark
//!   the table incomplete up to that time.
//! * Times are wall-clock milliseconds of the events; an instance created in
//!   the same millisecond as the event counts as existing at the event.

use std::collections::{BTreeMap, VecDeque};

use r13_model::{Observation, ProcessKey, Timestamp, filetime_to_unix_ms};

use super::hooks::HookGroups;
use super::io::Resolution;

/// Largest number of live instances tracked.
pub const MAX_PROCESSES: usize = 16_384;
/// Largest number of exited instances remembered.
pub const MAX_EXITED_PROCESSES: usize = 4_096;
/// How long an exited instance is remembered, on the monotonic clock.
pub const EXITED_RETENTION_MS: u64 = 120_000;
/// Delay before later activity retries an identity lookup that failed or was refused under load.
pub const IDENTITY_RETRY_MS: u64 = 30_000;

/// How the exact subject of an observation was found (module
/// documentation, *What an answer does not prove*).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Attribution {
    /// Not by the table: the sensor named the instance, or the runtime named
    /// the live instance with the PID, created before the act (alive then
    /// and at the resolution, it had the PID all along); or the subject is
    /// not exact.
    #[default]
    Direct,
    /// The table named the single known instance with the PID
    /// ([`ProcessTable::instance_during`]), or the runtime named an instance
    /// that may have exited (its book knows what the process sensor
    /// reported, like the table).
    Table,
}

/// What the table knows about one instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcEntry {
    /// The instance.
    pub key: ProcessKey,
    /// Declared parent.
    pub parent: Option<ProcessKey>,
    /// The process that made the creating call.
    pub creator: Option<ProcessKey>,
    /// Image as the process sensor reported it.
    pub image: Option<String>,
    /// `image`, lower-cased, for comparisons.
    image_lower: Option<String>,
    /// Terminal Services session.
    pub session: Option<u32>,
    /// The identity the runtime resolved, if any.
    pub resolution: Option<Resolution>,
    /// When the runtime last failed to resolve this instance, on the
    /// monotonic clock. Later activity may retry after `IDENTITY_RETRY_MS`.
    pub unresolved_at_mono_ns: Option<u64>,
    /// Wall clock of the exit, when it was reported.
    pub exited_utc_ms: Option<i64>,
    /// The core's wall clock when the process sensor first reported the
    /// instance (`ProcessStarted` or `ProcessSeen`); `None` for an instance
    /// only an identity resolution named.
    pub reported_utc_ms: Option<i64>,
    /// The start of the instance that the flood limiter dropped, kept while
    /// its identity is asked for to check a pinned network exception (the
    /// `decide` module, *Pinned exceptions*); taken by the answer.
    recheck: Option<Box<Observation>>,
}

impl ProcEntry {
    fn new(key: ProcessKey) -> Self {
        Self {
            key,
            parent: None,
            creator: None,
            image: None,
            image_lower: None,
            session: None,
            resolution: None,
            unresolved_at_mono_ns: None,
            exited_utc_ms: None,
            reported_utc_ms: None,
            recheck: None,
        }
    }

    /// The session from the sensor, or else from the resolution.
    pub fn session(&self) -> Option<u32> {
        self.session.or(self.resolution.as_ref().and_then(|r| r.session))
    }

    /// Whether the instance existed at `at_utc_ms`: created at or before it
    /// and not exited before it.
    fn existed_at(&self, at_utc_ms: i64) -> bool {
        self.overlaps(at_utc_ms, at_utc_ms)
    }

    /// Whether the life of the instance overlaps `[from_utc_ms, to_utc_ms]`:
    /// created at or before `to` and not exited before `from`.
    fn overlaps(&self, from_utc_ms: i64, to_utc_ms: i64) -> bool {
        filetime_to_unix_ms(self.key.created) <= to_utc_ms && self.exited_utc_ms.is_none_or(|exit| exit >= from_utc_ms)
    }
}

/// See the [module documentation](self).
#[derive(Clone, Debug, Default)]
pub struct ProcessTable {
    live: BTreeMap<ProcessKey, ProcEntry>,
    exited: BTreeMap<ProcessKey, ProcEntry>,
    /// Exit order with the monotonic time of the exit, oldest first.
    exit_order: VecDeque<(ProcessKey, u64)>,
    refused: u64,
    /// Open groups of repeated hooks (module documentation).
    hooks: HookGroups,
    /// The process sensor was `working` (by its own state) at the last
    /// look ([`ProcessTable::note_sensor`]); `false` before the first.
    sensor_working: bool,
    /// The latest wall-clock time at which the process sensor was seen not
    /// `working`, or seen `working` again, or an instance was refused
    /// because the table was full (module documentation, *What an answer
    /// does not prove*).
    incomplete_until_utc_ms: Option<i64>,
    /// The latest exit among the exited instances forgotten so far
    /// (`i64::MAX` for one whose exit time was unknown); `None` before the
    /// first is forgotten (module documentation, question 1).
    forgotten_until_utc_ms: Option<i64>,
}

impl ProcessTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a started or already running instance, reported by the
    /// process sensor and handled at `now`. Weak keys are ignored.
    pub fn started(
        &mut self,
        key: ProcessKey,
        parent: Option<ProcessKey>,
        creator: Option<ProcessKey>,
        image: &str,
        session: u32,
        now: Timestamp,
    ) {
        if !key.is_exact() {
            return;
        }
        // PID reuse: an older live instance with this PID has exited, at the
        // latest just before the new one was created.
        let older: Vec<ProcessKey> =
            self.live.keys().filter(|k| k.pid == key.pid && k.created < key.created).copied().collect();
        let bound = filetime_to_unix_ms(key.created).saturating_sub(1);
        for old in older {
            self.move_to_exited(old, Some(bound), now.mono_ns);
        }
        // A start/rundown may arrive after the exit or after the next holder
        // of this PID. Enrich that historical instance without resurrecting
        // it as a second live process.
        if let Some(entry) = self.exited.get_mut(&key) {
            Self::update_started(entry, parent, creator, image, session, now);
            return;
        }
        let next = self
            .live
            .keys()
            .chain(self.exited.keys())
            .filter(|known| known.pid == key.pid && known.created > key.created)
            .map(|known| known.created)
            .min();
        if let Some(next) = next {
            let entry = self.live.entry(key).or_insert_with(|| ProcEntry::new(key));
            Self::update_started(entry, parent, creator, image, session, now);
            self.move_to_exited(key, Some(filetime_to_unix_ms(next).saturating_sub(1)), now.mono_ns);
            return;
        }
        let known = self.live.contains_key(&key);
        if !known && self.live.len() >= MAX_PROCESSES {
            self.refused = self.refused.saturating_add(1);
            // An instance the table does not hold: it is incomplete from now.
            self.mark_incomplete(now.utc_ms);
            return;
        }
        let entry = self.live.entry(key).or_insert_with(|| ProcEntry::new(key));
        Self::update_started(entry, parent, creator, image, session, now);
    }

    fn update_started(
        entry: &mut ProcEntry,
        parent: Option<ProcessKey>,
        creator: Option<ProcessKey>,
        image: &str,
        session: u32,
        now: Timestamp,
    ) {
        entry.parent = parent.or(entry.parent);
        entry.creator = creator.or(entry.creator);
        entry.image = Some(image.to_string());
        entry.image_lower = Some(image.to_lowercase());
        entry.session = Some(session);
        entry.reported_utc_ms.get_or_insert(now.utc_ms);
    }

    /// Records an exit reported at `at_utc_ms`.
    pub fn exited(&mut self, key: ProcessKey, at_utc_ms: i64, now_mono_ns: u64) {
        if self.live.contains_key(&key) {
            self.move_to_exited(key, Some(at_utc_ms), now_mono_ns);
        } else if let Some(entry) = self.exited.get_mut(&key) {
            entry.exited_utc_ms = Some(entry.exited_utc_ms.map_or(at_utc_ms, |exit| exit.min(at_utc_ms)));
        }
    }

    fn move_to_exited(&mut self, key: ProcessKey, at_utc_ms: Option<i64>, now_mono_ns: u64) {
        let Some(mut entry) = self.live.remove(&key) else { return };
        entry.exited_utc_ms = at_utc_ms.or(entry.exited_utc_ms);
        self.exited.insert(key, entry);
        self.exit_order.push_back((key, now_mono_ns));
        while self.exited.len() > MAX_EXITED_PROCESSES {
            let Some((oldest, _)) = self.exit_order.pop_front() else { break };
            self.forget_exited(&oldest);
        }
    }

    /// Forgets an exited instance, and remembers until when the forgotten
    /// instances lived (an unknown exit counts as the end of time).
    fn forget_exited(&mut self, key: &ProcessKey) {
        if let Some(entry) = self.exited.remove(key) {
            let until = entry.exited_utc_ms.unwrap_or(i64::MAX);
            self.forgotten_until_utc_ms = Some(self.forgotten_until_utc_ms.map_or(until, |t| t.max(until)));
        }
    }

    fn mark_incomplete(&mut self, at_utc_ms: i64) {
        self.incomplete_until_utc_ms = Some(self.incomplete_until_utc_ms.map_or(at_utc_ms, |t| t.max(at_utc_ms)));
    }

    /// Stores a resolution for its instance, creating a live entry for an
    /// instance the process sensor did not report (when there is room).
    pub fn set_resolution(&mut self, key: ProcessKey, resolution: Resolution) {
        if !key.is_exact() {
            return;
        }
        if let Some(entry) = self.live.get_mut(&key).or_else(|| self.exited.get_mut(&key)) {
            entry.resolution = Some(resolution);
            entry.unresolved_at_mono_ns = None;
            return;
        }
        if self.live.len() >= MAX_PROCESSES {
            self.refused = self.refused.saturating_add(1);
            return;
        }
        let mut entry = ProcEntry::new(key);
        entry.resolution = Some(resolution);
        self.live.insert(key, entry);
    }

    /// The runtime could not resolve an instance. Creates a live entry for
    /// an instance the process sensor did not report (when there is room),
    /// so that later events reuse the failure briefly rather than flood
    /// the worker pool. A transient refusal must not disable identity
    /// resolution for the remaining lifetime of a running process.
    pub fn mark_unresolvable(&mut self, key: ProcessKey, now_mono_ns: u64) {
        if !key.is_exact() {
            return;
        }
        if let Some(entry) = self.live.get_mut(&key).or_else(|| self.exited.get_mut(&key)) {
            entry.unresolved_at_mono_ns = Some(now_mono_ns);
            return;
        }
        if self.live.len() >= MAX_PROCESSES {
            self.refused = self.refused.saturating_add(1);
            return;
        }
        let mut entry = ProcEntry::new(key);
        entry.unresolved_at_mono_ns = Some(now_mono_ns);
        self.live.insert(key, entry);
    }

    /// The entry of an instance, live or recently exited.
    pub fn get(&self, key: &ProcessKey) -> Option<&ProcEntry> {
        self.live.get(key).or_else(|| self.exited.get(key))
    }

    /// Accounts of live processes only, restricted to the authenticated viewer.
    pub fn execution_accounts(
        &self,
        session: Option<u32>,
        sid: Option<&str>,
    ) -> BTreeMap<r13_model::AppKey, Vec<String>> {
        let mut out: BTreeMap<r13_model::AppKey, Vec<String>> = BTreeMap::new();
        for entry in self.live.values() {
            let Some(resolution) = &entry.resolution else { continue };
            if session.is_some_and(|session| entry.session() != Some(session)) {
                continue;
            }
            if sid.is_some_and(|sid| !resolution.user_sid.as_ref().is_some_and(|user| user.eq_ignore_ascii_case(sid))) {
                continue;
            }
            let Some(name) = &resolution.app.run_as else { continue };
            let users = out.entry(resolution.app.key.clone()).or_default();
            if users.len() < 32 && !users.contains(name) {
                users.push(name.clone());
            }
        }
        for users in out.values_mut() {
            users.sort();
        }
        out
    }

    /// Keeps `start`, the dropped start of an instance in the table whose
    /// identity is asked for to check a pinned network exception; `false`
    /// when the table does not hold the instance or keeps a start of it
    /// already (then no second question is needed). At most one start per
    /// entry: the table's caps bound them.
    pub fn want_recheck(&mut self, key: ProcessKey, start: Observation) -> bool {
        match self.live.get_mut(&key).or_else(|| self.exited.get_mut(&key)) {
            Some(entry) if entry.recheck.is_none() => {
                entry.recheck = Some(Box::new(start));
                true
            }
            _ => false,
        }
    }

    /// Takes the start kept by [`ProcessTable::want_recheck`].
    pub fn take_recheck(&mut self, key: &ProcessKey) -> Option<Observation> {
        let entry = self.live.get_mut(key).or_else(|| self.exited.get_mut(key))?;
        entry.recheck.take().map(|start| *start)
    }

    /// The single instance with this PID whose life overlaps
    /// `[from_utc_ms, to_utc_ms]`, when it already existed at `from_utc_ms`,
    /// or when the table is complete and remembers every instance since
    /// `from_utc_ms` (module documentation, question 1). An empty interval
    /// (`from > to`) has no answer.
    pub fn instance_during(&self, pid: u32, from_utc_ms: i64, to_utc_ms: i64) -> Option<ProcessKey> {
        let mut found: Option<&ProcEntry> = None;
        for entry in self.live.values().chain(self.exited.values()) {
            if entry.key.pid == pid && entry.overlaps(from_utc_ms, to_utc_ms) {
                if found.is_some() {
                    return None;
                }
                found = Some(entry);
            }
        }
        found
            .filter(|entry| {
                from_utc_ms <= to_utc_ms
                    && (entry.existed_at(from_utc_ms)
                        || (self.complete_since(from_utc_ms) && self.remembers_since(from_utc_ms)))
            })
            .map(|entry| entry.key)
    }

    /// The open groups of repeated hooks (module documentation).
    pub fn hooks_mut(&mut self) -> &mut HookGroups {
        &mut self.hooks
    }

    /// The open groups of repeated hooks, read only.
    pub fn hooks(&self) -> &HookGroups {
        &self.hooks
    }

    /// The instances whose image equals `image` (case-insensitive) and that
    /// existed at `at_utc_ms`, at most `limit` of them.
    pub fn by_image(&self, image: &str, at_utc_ms: i64, limit: usize) -> Vec<&ProcEntry> {
        let wanted = image.to_lowercase();
        self.live
            .values()
            .chain(self.exited.values())
            .filter(|entry| entry.image_lower.as_deref() == Some(wanted.as_str()) && entry.existed_at(at_utc_ms))
            .take(limit)
            .collect()
    }

    /// Forgets exits older than [`EXITED_RETENTION_MS`].
    pub fn prune(&mut self, now_mono_ns: u64) {
        let retention_ns = EXITED_RETENTION_MS.saturating_mul(1_000_000);
        while let Some(&(key, at)) = self.exit_order.front() {
            if now_mono_ns.saturating_sub(at) < retention_ns {
                break;
            }
            self.exit_order.pop_front();
            self.forget_exited(&key);
        }
    }

    /// Live instances tracked.
    pub fn live_len(&self) -> usize {
        self.live.len()
    }

    /// Exited instances remembered.
    pub fn exited_len(&self) -> usize {
        self.exited.len()
    }

    /// Instances not tracked because the table was full.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// The process sensor's own state at `at_utc_ms`: `working` when the
    /// health monitor's state of it, leaving out what the service suppressed
    /// (`HealthMonitor::sensor_state`), is `Working`. The table may have
    /// missed a start or an exit at any time the sensor was not working, and
    /// up to the look that found it working again (module documentation,
    /// *What an answer does not prove*).
    pub fn note_sensor(&mut self, working: bool, at_utc_ms: i64) {
        if !working || !self.sensor_working {
            self.mark_incomplete(at_utc_ms);
        }
        self.sensor_working = working;
    }

    /// Whether every look at the process sensor from `from_utc_ms` on found
    /// it working ([`ProcessTable::note_sensor`]) and the table took in every
    /// instance reported since then: no start or exit since then is missing
    /// from the table, as far as the sensor can tell. Before the first look
    /// nothing is proven.
    pub fn complete_since(&self, from_utc_ms: i64) -> bool {
        self.sensor_working && self.incomplete_until_utc_ms.is_some_and(|until| until <= from_utc_ms)
    }

    /// Whether the table still knows every instance whose life reached
    /// `from_utc_ms` or later: no instance that exited at or after it was
    /// forgotten (module documentation, question 1).
    fn remembers_since(&self, from_utc_ms: i64) -> bool {
        self.forgotten_until_utc_ms.is_none_or(|until| until < from_utc_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::unix_ms_to_filetime;

    const T: i64 = 1_796_515_200_000;
    const SEC: u64 = 1_000_000_000;

    #[test]
    fn execution_accounts_are_live_and_scoped_to_the_authenticated_user() {
        let mut table = ProcessTable::new();
        let app = r13_model::AppIdentity::from_path_only(r"C:\Tools\app.exe", r13_model::PathClass::Other);
        for (pid, session, sid, name) in [(40, 1, "S-1-5-21-1", "LAB\\Alice"), (44, 2, "S-1-5-21-2", "LAB\\Bob")] {
            let process = key(pid, T);
            table.started(process, None, None, &app.path, session, at(0, 0));
            let mut identity = app.clone();
            identity.run_as = Some(name.into());
            table.set_resolution(
                process,
                Resolution {
                    process: Some(process),
                    app: identity,
                    session: Some(session),
                    user_sid: Some(sid.into()),
                    visible_window: None,
                    service: None,
                    file_age_days: None,
                },
            );
        }
        assert_eq!(table.execution_accounts(None, None)[&app.key], ["LAB\\Alice", "LAB\\Bob"]);
        assert_eq!(table.execution_accounts(Some(1), Some("S-1-5-21-1"))[&app.key], ["LAB\\Alice"]);
        assert!(table.execution_accounts(Some(1), Some("S-1-5-21-2")).is_empty());
        table.exited(key(40, T), T + 100, SEC);
        assert!(table.execution_accounts(Some(1), Some("S-1-5-21-1")).is_empty());
    }

    fn key(pid: u32, ms: i64) -> ProcessKey {
        ProcessKey::new(pid, unix_ms_to_filetime(ms))
    }

    /// The time a report is handled: wall clock `T + ms`, monotonic `mono_ns`.
    fn at(ms: i64, mono_ns: u64) -> Timestamp {
        Timestamp::new(T + ms, mono_ns)
    }

    /// `instance_during` at a single point.
    fn instance_at(table: &ProcessTable, pid: u32, at_utc_ms: i64) -> Option<ProcessKey> {
        table.instance_during(pid, at_utc_ms, at_utc_ms)
    }

    #[test]
    fn a_pid_is_attributed_only_to_the_instance_that_existed_then() {
        let mut table = ProcessTable::new();
        let old = key(40, T);
        let new = key(40, T + 5_000);
        table.started(old, None, None, r"\Device\X\a.exe", 1, at(0, 0));
        table.exited(old, T + 3_000, SEC);
        table.started(new, None, None, r"\Device\X\b.exe", 1, at(5_000, 2 * SEC));
        assert_eq!(instance_at(&table, 40, T + 1_000), Some(old));
        assert_eq!(instance_at(&table, 40, T + 3_000), Some(old), "the exit instant still counts");
        assert_eq!(instance_at(&table, 40, T + 4_000), None, "between the two instances");
        assert_eq!(instance_at(&table, 40, T + 5_000), Some(new));
        assert_eq!(instance_at(&table, 40, T - 1), None, "before the first one existed");
        assert_eq!(instance_at(&table, 41, T + 1_000), None);
    }

    #[test]
    fn a_late_start_enriches_the_exited_instance_without_resurrecting_it() {
        let mut table = ProcessTable::new();
        let old = key(40, T);
        let next = key(40, T + 5_000);
        table.started(old, None, None, "old.exe", 1, at(0, 0));
        table.exited(old, T + 2_000, SEC);
        table.started(next, None, None, "next.exe", 1, at(5_000, 2 * SEC));
        table.started(old, None, None, "old.exe", 1, at(6_000, 3 * SEC));
        assert_eq!((table.live_len(), table.exited_len()), (1, 1));
        assert_eq!(instance_at(&table, 40, T + 3_000), None);
        assert_eq!(instance_at(&table, 40, T + 6_000), Some(next));
        table.prune(SEC + EXITED_RETENTION_MS * 1_000_000);
        assert!(table.get(&old).is_none());
        assert_eq!(table.live_len(), 1);
    }

    #[test]
    fn out_of_order_pid_starts_keep_only_the_newest_live_instance() {
        let mut table = ProcessTable::new();
        let old = key(40, T);
        let middle = key(40, T + 2_000);
        let next = key(40, T + 5_000);
        table.started(next, None, None, "next.exe", 1, at(5_000, SEC));
        table.started(middle, None, None, "middle.exe", 1, at(6_000, 2 * SEC));
        table.started(old, None, None, "old.exe", 1, at(7_000, 3 * SEC));
        assert_eq!((table.live_len(), table.exited_len()), (1, 2));
        assert_eq!(instance_at(&table, 40, T + 6_000), Some(next));
        assert_eq!(instance_at(&table, 40, T + 3_000), Some(middle));
        assert_eq!(table.by_image("old.exe", T + 6_000, 2).len(), 0);
        table.exited(middle, T + 2_500, 4 * SEC);
        table.exited(middle, T + 4_000, 5 * SEC);
        assert_eq!(instance_at(&table, 40, T + 3_000), None, "a duplicate exit cannot extend a lifetime");
    }

    #[test]
    fn an_interval_finds_a_poller_that_exited_before_the_report() {
        let mut table = ProcessTable::new();
        let poller = key(40, T);
        table.started(poller, None, None, r"\Device\X\a.exe", 1, at(0, 0));
        table.exited(poller, T + 3_000, SEC);
        // Reported at T + 10 s, 9 s after the previous key event: the
        // polling happened in [T + 1 s, T + 10 s], while the poller lived.
        assert_eq!(table.instance_during(40, T + 1_000, T + 10_000), Some(poller));
        // At the delivery time alone it is gone.
        assert_eq!(instance_at(&table, 40, T + 10_000), None);
        // An interval that begins after its exit does not reach it.
        assert_eq!(table.instance_during(40, T + 3_001, T + 10_000), None);
        // An empty interval has no answer.
        assert_eq!(table.instance_during(40, T + 2_000, T + 1_000), None);
    }

    #[test]
    fn a_pid_that_changed_hands_inside_the_interval_is_no_answer() {
        let mut table = ProcessTable::new();
        let old = key(40, T);
        let new = key(40, T + 5_000);
        table.started(old, None, None, "a", 1, at(0, 0));
        table.exited(old, T + 3_000, SEC);
        table.started(new, None, None, "b", 1, at(5_000, 2 * SEC));
        // Both had the PID during [T + 1 s, T + 9 s]: either may have polled.
        assert_eq!(table.instance_during(40, T + 1_000, T + 9_000), None);
        // Only the new one overlaps [T + 6 s, T + 9 s], and it existed at its start.
        assert_eq!(table.instance_during(40, T + 6_000, T + 9_000), Some(new));
        // Only the new one overlaps [T + 4 s, T + 9 s], but it was created
        // inside: an unknown instance before it may have had the PID.
        assert_eq!(table.instance_during(40, T + 4_000, T + 9_000), None);
    }

    #[test]
    fn an_interval_longer_than_the_retention_never_names_a_later_holder() {
        let mut table = ProcessTable::new();
        // Complete all along: only the forgotten exit keeps the answer out.
        table.note_sensor(true, T - 1_000);
        let poller = key(40, T);
        let editor = key(40, T + 40_000);
        table.started(poller, None, None, "a", 1, at(0, 0));
        table.exited(poller, T + 10_000, 10 * SEC);
        table.started(editor, None, None, "b", 1, at(40_000, 40 * SEC));
        // 240 s after the previous key event: both had the PID in the interval.
        assert_eq!(table.instance_during(40, T, T + 240_000), None, "the poller is still known: ambiguous");
        // The poller's exit is forgotten; the editor was created inside the interval.
        table.prune(10 * SEC + EXITED_RETENTION_MS * 1_000_000);
        assert!(table.get(&poller).is_none());
        assert_eq!(table.instance_during(40, T, T + 240_000), None, "a later holder is no answer");
        // A holder that existed at the start of the whole interval is the answer.
        assert_eq!(table.instance_during(40, T + 41_000, T + 400_000), Some(editor));
        // An interval after the forgotten exit: the editor was the only holder.
        assert_eq!(table.instance_during(40, T + 10_001, T + 400_000), Some(editor));
    }

    #[test]
    fn a_holder_created_inside_the_interval_is_named_only_by_a_complete_table() {
        let mut table = ProcessTable::new();
        let poller = key(41, T + 5_000);
        table.started(poller, None, None, "a", 1, at(5_000, 5 * SEC));
        assert_eq!(table.instance_during(41, T, T + 6_000), None, "nothing proven before the first look");
        table.note_sensor(true, T - 1_000);
        assert_eq!(table.instance_during(41, T, T + 6_000), Some(poller), "the only holder since T");
        assert_eq!(table.instance_during(41, T - 2_000, T + 6_000), None, "the table was not complete then");
        // A loss: no longer proven for intervals that start before it.
        table.note_sensor(false, T + 7_000);
        table.note_sensor(true, T + 8_000);
        assert_eq!(table.instance_during(41, T, T + 9_000), None);
        // An instance refused for want of room makes the table incomplete from then.
        let mut full = ProcessTable::new();
        full.note_sensor(true, T - 1_000);
        for pid in 0..MAX_PROCESSES as u32 {
            full.started(key(100_000 + pid, T - 10_000), None, None, "x", 1, at(0, 0));
        }
        let late = key(42, T + 3_000);
        full.started(key(43, T + 2_000), None, None, "x", 1, at(2_000, 2 * SEC));
        assert_eq!(full.refused(), 1);
        full.exited(key(100_000, T - 10_000), T + 2_500, 3 * SEC);
        full.started(late, None, None, "a", 1, at(3_000, 3 * SEC));
        assert_eq!(full.instance_during(42, T + 1_000, T + 4_000), None, "a refused start may have held it");
        assert_eq!(full.instance_during(42, T + 2_000, T + 4_000), Some(late));
    }

    #[test]
    fn the_table_is_complete_only_after_every_look_found_the_sensor_working() {
        let mut table = ProcessTable::new();
        assert!(!table.complete_since(T), "nothing proven before the first look");
        table.note_sensor(false, T);
        assert!(!table.complete_since(T + 1));
        table.note_sensor(true, T + 1_000);
        assert!(table.complete_since(T + 1_000), "from the look that found it working");
        assert!(!table.complete_since(T + 999));
        table.note_sensor(true, T + 5_000);
        assert!(table.complete_since(T + 1_000), "a working look changes nothing");
        // A loss: incomplete up to the look that finds it working again.
        table.note_sensor(false, T + 9_000);
        assert!(!table.complete_since(T + 9_500), "not working now");
        table.note_sensor(false, T + 20_000);
        table.note_sensor(true, T + 30_000);
        assert!(!table.complete_since(T + 29_999));
        assert!(table.complete_since(T + 30_000));
    }

    #[test]
    fn the_first_report_time_is_kept() {
        let mut table = ProcessTable::new();
        let k = key(3, T);
        table.set_resolution(k, resolution());
        assert_eq!(table.get(&k).and_then(|e| e.reported_utc_ms), None, "a resolution is not a report");
        table.started(k, None, None, "a", 1, at(2_000, SEC));
        table.started(k, None, None, "a", 1, at(9_000, 2 * SEC));
        assert_eq!(table.get(&k).and_then(|e| e.reported_utc_ms), Some(T + 2_000));
    }

    #[test]
    fn a_recheck_is_asked_for_once_per_instance_the_table_holds() {
        let start = |k: ProcessKey| Observation {
            at: at(1_000, SEC),
            source: r13_model::SourceId::KernelProcess,
            evidence: r13_model::Evidence::Observed,
            kind: r13_model::ObservationKind::ProcessStarted {
                process: k,
                parent: None,
                creator: None,
                image: "a".to_string(),
                session: 1,
            },
        };
        let mut table = ProcessTable::new();
        let k = key(4, T);
        assert!(!table.want_recheck(k, start(k)), "not in the table: nothing to keep it in");
        table.started(k, None, None, "a", 1, at(1_000, SEC));
        assert!(table.want_recheck(k, start(k)));
        assert!(!table.want_recheck(k, start(k)), "one question in flight");
        assert_eq!(table.take_recheck(&k), Some(start(k)));
        assert_eq!(table.take_recheck(&k), None, "the answer takes it");
        assert_eq!(table.take_recheck(&key(5, T)), None);
    }

    #[test]
    fn pid_reuse_without_an_exit_event_retires_the_older_instance() {
        let mut table = ProcessTable::new();
        let old = key(7, T);
        let new = key(7, T + 10_000);
        table.started(old, None, None, "a", 1, at(0, 0));
        table.started(new, None, None, "b", 1, at(10_000, SEC));
        assert_eq!(table.live_len(), 1);
        assert_eq!(table.exited_len(), 1);
        // The older one ended at the latest 1 ms before the newer one began.
        assert_eq!(instance_at(&table, 7, T + 9_999), Some(old));
        assert_eq!(instance_at(&table, 7, T + 10_000), Some(new));
        assert_eq!(instance_at(&table, 7, T + 20_000), Some(new));
    }

    #[test]
    fn two_candidates_are_no_answer() {
        let mut table = ProcessTable::new();
        table.set_resolution(key(9, T), resolution());
        // A second live entry with the same pid can only come from resolutions.
        table.set_resolution(key(9, T + 1), resolution());
        assert_eq!(instance_at(&table, 9, T + 10), None);
    }

    #[test]
    fn images_compare_without_case() {
        let mut table = ProcessTable::new();
        table.started(key(1, T), None, None, r"\Device\HarddiskVolume4\Tools\X.exe", 2, at(0, 0));
        table.started(key(2, T), None, None, r"\Device\HarddiskVolume4\Tools\Y.exe", 2, at(0, 0));
        let found = table.by_image(r"\device\harddiskvolume4\tools\x.exe", T + 1, 8);
        assert_eq!(found.len(), 1);
        assert_eq!(found.first().map(|e| e.key), Some(key(1, T)));
        assert!(table.by_image(r"\device\harddiskvolume4\tools\x.exe", T - 1, 8).is_empty());
    }

    #[test]
    fn live_cap_refuses_new_instances_and_keeps_known_ones() {
        let mut table = ProcessTable::new();
        for pid in 0..MAX_PROCESSES as u32 {
            table.started(key(pid + 1, T), None, None, "a", 1, at(0, 0));
        }
        assert_eq!(table.live_len(), MAX_PROCESSES);
        table.started(key(999_999, T), None, None, "a", 1, at(0, 0));
        assert_eq!(table.live_len(), MAX_PROCESSES);
        assert_eq!(table.refused(), 1);
        // A known instance is still updated at the cap.
        table.started(key(1, T), None, None, "renamed", 3, at(0, 0));
        assert_eq!(table.get(&key(1, T)).and_then(|e| e.session), Some(3));
        assert_eq!(table.refused(), 1);
    }

    #[test]
    fn exited_cap_and_retention() {
        let mut table = ProcessTable::new();
        for pid in 0..(MAX_EXITED_PROCESSES as u32 + 10) {
            let k = key(pid + 1, T);
            table.started(k, None, None, "a", 1, at(0, 0));
            table.exited(k, T + 1, u64::from(pid));
        }
        assert_eq!(table.exited_len(), MAX_EXITED_PROCESSES);
        assert!(table.get(&key(1, T)).is_none(), "the oldest exit was forgotten");
        assert!(table.get(&key(11, T)).is_some());
        let retention_ns = EXITED_RETENTION_MS * 1_000_000;
        table.prune(retention_ns - 1);
        assert_eq!(table.exited_len(), MAX_EXITED_PROCESSES, "nothing is old enough yet");
        table.prune(retention_ns + 20);
        assert!(table.exited_len() < MAX_EXITED_PROCESSES);
        table.prune(u64::MAX);
        assert_eq!(table.exited_len(), 0);
    }

    #[test]
    fn weak_keys_are_never_stored() {
        let mut table = ProcessTable::new();
        table.started(ProcessKey::weak(5), None, None, "a", 1, at(0, 0));
        table.set_resolution(ProcessKey::weak(5), resolution());
        assert_eq!(table.live_len(), 0);
    }

    fn resolution() -> Resolution {
        Resolution {
            process: None,
            app: r13_model::AppIdentity::from_path_only(r"C:\x.exe", r13_model::PathClass::Other),
            session: Some(1),
            user_sid: None,
            visible_window: None,
            service: None,
            file_age_days: None,
        }
    }
}
