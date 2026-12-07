//! Observations waiting for an identity, and the resolutions in flight.
//!
//! An observation whose program is not yet known is held here while the
//! runtime resolves the identity ([`crate::core::Effect::ResolveIdentity`]).
//! Holding one observation never holds another: every entry waits for its
//! own query only, and entries are released
//!
//! 1. when the resolution of their query arrives (all entries of that query,
//!    in arrival order, so the records of one process keep their order);
//! 2. when they have waited [`IDENTITY_WAIT_MS`] (on the monotonic clock):
//!    they are journaled with what is known then;
//! 3. when the queue is full: the oldest entry is released at once, with what
//!    is known, to make room. Nothing is dropped.
//!
//! A query is sent to the runtime once while it is outstanding; at most
//! [`MAX_OUTSTANDING_RESOLUTIONS`] queries are outstanding, and an entry whose
//! query could not be sent simply waits out its time. An outstanding query
//! is forgotten after [`RESOLUTION_TIMEOUT_MS`]; a later answer is still
//! used to fill the caches.
//!
//! # Network attempts waiting for their process
//!
//! The filtering platform names the program file of a dropped connection,
//! not the process. When the process table knows no instance of that image
//! at the time of the attempt (typically: the program started a moment ago
//! and its `ProcessStarted` is still on its way, ETW delivers it 1–2 s
//! late), the attempt is held as *awaiting its process*
//! ([`PendingQueue::hold_awaiting`]), with the lower-cased image:
//!
//! 1. the answer to its image query fills the image cache but does **not**
//!    release it;
//! 2. whenever a `ProcessStarted` or `ProcessSeen` of that image arrives, the
//!    core takes the awaiting attempts of the image for which the table now
//!    knows an instance ([`PendingQueue::take_awaiting`]): exactly one
//!    instance that existed at the attempt's time attributes the attempt to
//!    it (it then waits for that process's identity, up to its original
//!    deadline, [`PendingQueue::requeue`]); two or more mean it cannot be
//!    attributed, and it is journaled with `process: None` at once;
//! 3. at its deadline ([`IDENTITY_WAIT_MS`] after it arrived) the core checks
//!    once more and journals it, attributed or with `process: None`.
//!
//! An attempt whose image already has two or more instances when it arrives
//! never waits for a process: a third instance cannot make it unique.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | held observations | [`MAX_PENDING`] = 4 096 | the oldest is released at once |
//! | held observations of one query | [`MAX_PENDING_PER_QUERY`] = 64 | the oldest of that query is released at once |
//! | network attempts awaiting their process | [`MAX_AWAITING_PROCESS`] = 256 | the oldest awaiting attempt is released at once (journaled with `process: None` unless one instance is known by then) |
//! | outstanding queries | [`MAX_OUTSTANDING_RESOLUTIONS`] = 256 | the query is not sent; its entries wait out their time |
//! | identities by image | [`MAX_IMAGE_CACHE`] = 1 024, each [`IMAGE_CACHE_TTL_MS`] = 300 s | the oldest entry is replaced |
//!
//! [`MAX_AWAITING_PROCESS`] = 256: drops reach the core only for programs
//! the user restricted, one per flow per 10 s after the runtime's
//! de-duplication; 256 attempts in 2 s is far above that, and the cap keeps
//! one restricted program that retries in a loop from filling the queue that
//! every other observation shares.
//!
//! [`IDENTITY_WAIT_MS`] = 2 s: resolving a process (open it, hash the image,
//! check the signature) normally takes tens of milliseconds; hashing a large
//! image on a busy disk, or a queue of resolutions after a burst of new
//! processes, can take longer. The signature check never waits for the
//! network: it does not check revocation and retrieves nothing that is not
//! cached (`r13_winsec::file`, *trust*). Two seconds bound the extra delay
//! of a record; the ETW delivery delay of 1–2 s comes on top of it.
//!
//! Each entry keeps how its subject was found ([`Held::attribution`]), so
//! that the record is asked about after its wait exactly as it would have
//! been without it.

use std::collections::{BTreeMap, VecDeque};

use r13_model::Observation;

use super::io::{IdentityQuery, Resolution};
use super::procs::Attribution;

/// Longest time an observation waits for its identity.
pub const IDENTITY_WAIT_MS: u64 = 2_000;
/// Largest number of held observations.
pub const MAX_PENDING: usize = 4_096;
/// Largest number of held observations waiting for one query.
pub const MAX_PENDING_PER_QUERY: usize = 64;
/// Largest number of network attempts held while they wait for their
/// process (module documentation).
pub const MAX_AWAITING_PROCESS: usize = 256;
/// Largest number of queries sent and not yet answered.
pub const MAX_OUTSTANDING_RESOLUTIONS: usize = 256;
/// An unanswered query is forgotten after this long.
pub const RESOLUTION_TIMEOUT_MS: u64 = 30_000;
/// Largest number of image identities remembered.
pub const MAX_IMAGE_CACHE: usize = 1_024;
/// How long an image identity is used before it is resolved again.
pub const IMAGE_CACHE_TTL_MS: u64 = 300_000;

const NS_PER_MS: u64 = 1_000_000;

/// One held observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The observation, possibly with a strengthened subject.
    pub observation: Observation,
    /// The query it waits for.
    pub query: IdentityQuery,
    /// For a network attempt that waits for its process: its image,
    /// lower-cased. Such an entry is not released by the answer to its
    /// query (module documentation).
    pub awaiting: Option<String>,
    /// How its subject was found (module documentation).
    pub attribution: Attribution,
    /// Monotonic time after which it is released.
    deadline_mono_ns: u64,
}

/// What [`PendingQueue::hold`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldOutcome {
    /// Send this query to the runtime now.
    pub request: Option<IdentityQuery>,
    /// Entries pushed out to make room: journal them with what is known.
    pub released: Vec<Held>,
}

/// See the [module documentation](self).
#[derive(Clone, Debug, Default)]
pub struct PendingQueue {
    entries: VecDeque<Held>,
    per_query: BTreeMap<IdentityQuery, usize>,
    outstanding: BTreeMap<IdentityQuery, u64>,
    images: BTreeMap<String, (Resolution, u64)>,
    forced_releases: u64,
}

impl PendingQueue {
    /// An empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds `observation`, whose subject was found as `attribution` says,
    /// until `query` is answered or its time is up.
    pub fn hold(
        &mut self,
        observation: Observation,
        query: IdentityQuery,
        attribution: Attribution,
        now_mono_ns: u64,
    ) -> HoldOutcome {
        let deadline_mono_ns = now_mono_ns.saturating_add(IDENTITY_WAIT_MS * NS_PER_MS);
        self.insert(Held { observation, query, awaiting: None, attribution, deadline_mono_ns }, true, now_mono_ns)
    }

    /// Holds a network attempt that waits for its process (module
    /// documentation) until [`IDENTITY_WAIT_MS`] from now. `image_lower` is
    /// its image, lower-cased; `query` is the image query whose answer gives
    /// its identity; it is sent only when `request` is `true` (the identity
    /// is not cached already). At [`MAX_AWAITING_PROCESS`] awaiting attempts
    /// the oldest one is released first.
    pub fn hold_awaiting(
        &mut self,
        observation: Observation,
        image_lower: String,
        query: IdentityQuery,
        request: bool,
        now_mono_ns: u64,
    ) -> HoldOutcome {
        let deadline_mono_ns = now_mono_ns.saturating_add(IDENTITY_WAIT_MS * NS_PER_MS);
        let held = Held {
            observation,
            query,
            awaiting: Some(image_lower),
            attribution: Attribution::Direct,
            deadline_mono_ns,
        };
        self.insert(held, request, now_mono_ns)
    }

    /// Holds an entry again, now waiting for `query`, with its original
    /// deadline: an attempt that was attributed to its process while it
    /// waited and now waits for that process's identity.
    pub fn requeue(&mut self, held: Held, query: IdentityQuery, now_mono_ns: u64) -> HoldOutcome {
        let Held { observation, attribution, deadline_mono_ns, .. } = held;
        self.insert(Held { observation, query, awaiting: None, attribution, deadline_mono_ns }, true, now_mono_ns)
    }

    /// Adds `held`, releasing entries first when a cap is reached.
    fn insert(&mut self, held: Held, request: bool, now_mono_ns: u64) -> HoldOutcome {
        let mut released = Vec::new();
        if held.awaiting.is_some() {
            let mut count = 0usize;
            let mut oldest = None;
            for (position, entry) in self.entries.iter().enumerate() {
                if entry.awaiting.is_some() {
                    count += 1;
                    oldest.get_or_insert(position);
                }
            }
            if count >= MAX_AWAITING_PROCESS
                && let Some(position) = oldest
                && let Some(entry) = self.remove_at(position)
            {
                released.push(entry);
            }
        }
        if self.per_query.get(&held.query).copied().unwrap_or(0) >= MAX_PENDING_PER_QUERY
            && let Some(position) = self.entries.iter().position(|entry| entry.query == held.query)
            && let Some(oldest) = self.remove_at(position)
        {
            released.push(oldest);
        }
        if self.entries.len() >= MAX_PENDING
            && let Some(oldest) = self.remove_at(0)
        {
            released.push(oldest);
        }
        self.forced_releases = self.forced_releases.saturating_add(released.len() as u64);

        let request = if request { self.should_request(&held.query, now_mono_ns) } else { None };
        *self.per_query.entry(held.query.clone()).or_insert(0) += 1;
        self.entries.push_back(held);
        HoldOutcome { request, released }
    }

    /// Whether `query` should be sent now; if so it becomes outstanding.
    fn should_request(&mut self, query: &IdentityQuery, now_mono_ns: u64) -> Option<IdentityQuery> {
        if self.outstanding.contains_key(query) || self.outstanding.len() >= MAX_OUTSTANDING_RESOLUTIONS {
            return None;
        }
        self.outstanding.insert(query.clone(), now_mono_ns);
        Some(query.clone())
    }

    fn remove_at(&mut self, position: usize) -> Option<Held> {
        let held = self.entries.remove(position)?;
        self.decrement(&held.query);
        Some(held)
    }

    fn decrement(&mut self, query: &IdentityQuery) {
        if let Some(count) = self.per_query.get_mut(query) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_query.remove(query);
            }
        }
    }

    /// The answer to `query` arrived: every entry waiting for it, in arrival
    /// order, except network attempts that wait for their process (they
    /// stay until their process is seen or their time is up).
    pub fn answered(&mut self, query: &IdentityQuery) -> Vec<Held> {
        self.outstanding.remove(query);
        if !self.per_query.contains_key(query) {
            return Vec::new();
        }
        let (taken, kept): (VecDeque<Held>, VecDeque<Held>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|held| &held.query == query && held.awaiting.is_none());
        self.entries = kept;
        let left = self.entries.iter().filter(|held| &held.query == query).count();
        if left == 0 {
            self.per_query.remove(query);
        } else {
            self.per_query.insert(query.clone(), left);
        }
        taken.into()
    }

    /// Removes and returns, in arrival order, the attempts awaiting a
    /// process of the image `image_lower` for which `pick` holds.
    pub fn take_awaiting(&mut self, image_lower: &str, mut pick: impl FnMut(&Observation) -> bool) -> Vec<Held> {
        if !self.entries.iter().any(|held| held.awaiting.as_deref() == Some(image_lower)) {
            return Vec::new();
        }
        let (taken, kept): (VecDeque<Held>, VecDeque<Held>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|held| held.awaiting.as_deref() == Some(image_lower) && pick(&held.observation));
        self.entries = kept;
        for held in &taken {
            self.decrement(&held.query);
        }
        taken.into()
    }

    /// Network attempts waiting for their process.
    pub fn awaiting(&self) -> usize {
        self.entries.iter().filter(|held| held.awaiting.is_some()).count()
    }

    /// Entries whose time is up, in arrival order; forgets stale outstanding queries.
    pub fn expired(&mut self, now_mono_ns: u64) -> Vec<Held> {
        let timeout_ns = RESOLUTION_TIMEOUT_MS * NS_PER_MS;
        self.outstanding.retain(|_, sent| now_mono_ns.saturating_sub(*sent) < timeout_ns);
        let mut out = Vec::new();
        let mut kept = VecDeque::with_capacity(self.entries.len());
        for held in std::mem::take(&mut self.entries) {
            if now_mono_ns >= held.deadline_mono_ns {
                out.push(held);
            } else {
                kept.push_back(held);
            }
        }
        self.entries = kept;
        for held in &out {
            self.decrement(&held.query);
        }
        out
    }

    /// Every entry, in arrival order (at shutdown).
    pub fn drain(&mut self) -> Vec<Held> {
        self.per_query.clear();
        self.outstanding.clear();
        std::mem::take(&mut self.entries).into()
    }

    /// Removes and returns the entries for which `pick` holds (canary
    /// observations recognised late), in arrival order.
    pub fn take_where(&mut self, mut pick: impl FnMut(&Observation) -> bool) -> Vec<Held> {
        let (taken, kept): (VecDeque<Held>, VecDeque<Held>) =
            std::mem::take(&mut self.entries).into_iter().partition(|held| pick(&held.observation));
        self.entries = kept;
        for held in &taken {
            self.decrement(&held.query);
        }
        taken.into()
    }

    /// Remembers the identity of an image.
    pub fn remember_image(&mut self, image_lower: String, resolution: Resolution, now_mono_ns: u64) {
        if !self.images.contains_key(&image_lower)
            && self.images.len() >= MAX_IMAGE_CACHE
            && let Some(oldest) = self.images.iter().min_by_key(|(_, (_, at))| *at).map(|(key, _)| key.clone())
        {
            self.images.remove(&oldest);
        }
        self.images.insert(image_lower, (resolution, now_mono_ns));
    }

    /// The remembered identity of an image, if it is fresh.
    pub fn image(&self, image_lower: &str, now_mono_ns: u64) -> Option<&Resolution> {
        let (resolution, at) = self.images.get(image_lower)?;
        (now_mono_ns.saturating_sub(*at) < IMAGE_CACHE_TTL_MS * NS_PER_MS).then_some(resolution)
    }

    /// Held observations.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is held.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Queries outstanding.
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    /// Image identities remembered.
    pub fn images(&self) -> usize {
        self.images.len()
    }

    /// Entries released early because a cap was reached.
    pub fn forced_releases(&self) -> u64 {
        self.forced_releases
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{AppIdentity, Evidence, ObservationKind, PathClass, ProcessKey, SourceId, Timestamp};

    const MS: u64 = NS_PER_MS;

    /// `hold` of an observation whose subject the table did not find.
    trait HoldDirect {
        fn hold_direct(&mut self, observation: Observation, query: IdentityQuery, now_mono_ns: u64) -> HoldOutcome;
    }

    impl HoldDirect for PendingQueue {
        fn hold_direct(&mut self, observation: Observation, query: IdentityQuery, now_mono_ns: u64) -> HoldOutcome {
            self.hold(observation, query, Attribution::Direct, now_mono_ns)
        }
    }

    #[test]
    fn a_held_entry_keeps_its_attribution_through_a_requeue() {
        let mut queue = PendingQueue::new();
        let _ = queue.hold(obs(1, 1), query(1), Attribution::Table, 0);
        let held = queue.answered(&query(1));
        assert_eq!(held.iter().map(|h| h.attribution).collect::<Vec<_>>(), vec![Attribution::Table]);
        let held = held.into_iter().next().expect("held");
        let _ = queue.requeue(held, query(2), 1);
        let again = queue.answered(&query(2));
        assert_eq!(again.first().map(|h| h.attribution), Some(Attribution::Table));
    }

    fn obs(pid: u32, n: u32) -> Observation {
        Observation {
            at: Timestamp::new(1, 1),
            source: SourceId::Win32kClipboard,
            evidence: Evidence::Observed,
            kind: ObservationKind::ClipboardRead {
                caller: ProcessKey::new(pid, 5),
                owner: None,
                sequence: n,
                calls: 1,
            },
        }
    }

    fn query(pid: u32) -> IdentityQuery {
        IdentityQuery::Process(ProcessKey::new(pid, 5))
    }

    #[test]
    fn a_query_is_sent_once_and_answers_release_in_order() {
        let mut queue = PendingQueue::new();
        assert_eq!(queue.hold_direct(obs(1, 1), query(1), 0).request, Some(query(1)));
        assert_eq!(queue.hold_direct(obs(1, 2), query(1), 1).request, None, "already outstanding");
        assert_eq!(queue.hold_direct(obs(2, 3), query(2), 2).request, Some(query(2)));
        let released = queue.answered(&query(1));
        let sequences: Vec<_> = released
            .iter()
            .map(|held| match held.observation.kind {
                ObservationKind::ClipboardRead { sequence, .. } => sequence,
                _ => 0,
            })
            .collect();
        assert_eq!(sequences, vec![1, 2]);
        assert_eq!(queue.len(), 1, "the other query still waits");
        assert_eq!(queue.outstanding(), 1);
    }

    #[test]
    fn entries_wait_exactly_identity_wait() {
        let mut queue = PendingQueue::new();
        let _ = queue.hold_direct(obs(1, 1), query(1), 10);
        assert!(queue.expired(10 + IDENTITY_WAIT_MS * MS - 1).is_empty());
        assert_eq!(queue.expired(10 + IDENTITY_WAIT_MS * MS).len(), 1);
        assert!(queue.is_empty());
    }

    #[test]
    fn per_query_cap_releases_the_oldest_of_that_query() {
        let mut queue = PendingQueue::new();
        for n in 0..MAX_PENDING_PER_QUERY as u32 {
            assert!(queue.hold_direct(obs(1, n), query(1), 0).released.is_empty());
        }
        let _ = queue.hold_direct(obs(2, 0), query(2), 0);
        let outcome = queue.hold_direct(obs(1, 999), query(1), 0);
        assert_eq!(outcome.released.len(), 1);
        assert_eq!(outcome.released.first().map(|held| held.observation.clone()), Some(obs(1, 0)));
        assert_eq!(queue.len(), MAX_PENDING_PER_QUERY + 1);
        assert_eq!(queue.forced_releases(), 1);
    }

    #[test]
    fn total_cap_releases_the_oldest() {
        let mut queue = PendingQueue::new();
        for n in 0..MAX_PENDING as u32 {
            let outcome = queue.hold_direct(obs(n, 0), query(n), 0);
            assert!(outcome.released.is_empty());
        }
        assert_eq!(queue.outstanding(), MAX_OUTSTANDING_RESOLUTIONS, "queries beyond the cap are not sent");
        let outcome = queue.hold_direct(obs(u32::MAX, 0), query(u32::MAX), 0);
        assert_eq!(outcome.released.first().map(|held| held.query.clone()), Some(query(0)));
        assert_eq!(outcome.request, None);
        assert_eq!(queue.len(), MAX_PENDING);
    }

    #[test]
    fn outstanding_queries_are_forgotten_after_the_timeout() {
        let mut queue = PendingQueue::new();
        let _ = queue.hold_direct(obs(1, 1), query(1), 0);
        let _ = queue.expired(RESOLUTION_TIMEOUT_MS * MS - 1);
        assert_eq!(queue.outstanding(), 1);
        let _ = queue.expired(RESOLUTION_TIMEOUT_MS * MS);
        assert_eq!(queue.outstanding(), 0);
        assert_eq!(queue.hold_direct(obs(1, 2), query(1), RESOLUTION_TIMEOUT_MS * MS).request, Some(query(1)));
    }

    fn attempt(n: u16) -> Observation {
        Observation {
            at: Timestamp::new(1, 1),
            source: SourceId::Wfp,
            evidence: Evidence::Observed,
            kind: ObservationKind::NetworkAttempt {
                process: None,
                image: Some(format!(r"\device\x\p{n}.exe")),
                direction: None,
                protocol: None,
                remote_address: None,
                remote_port: Some(n),
                local_port: None,
                blocked: true,
                existing_connection: false,
            },
        }
    }

    fn image_query(n: u16) -> IdentityQuery {
        IdentityQuery::Image(format!(r"\device\x\p{n}.exe"))
    }

    #[test]
    fn an_attempt_awaiting_its_process_survives_the_image_answer() {
        let mut queue = PendingQueue::new();
        let outcome = queue.hold_awaiting(attempt(1), r"\device\x\p1.exe".into(), image_query(1), true, 0);
        assert_eq!(outcome.request, Some(image_query(1)));
        let _ = queue.hold_direct(attempt(1), image_query(1), 0);
        assert_eq!(queue.answered(&image_query(1)).len(), 1, "only the entry that waits for the identity");
        assert_eq!((queue.len(), queue.awaiting()), (1, 1));
        assert!(queue.take_awaiting(r"\device\x\p2.exe", |_| true).is_empty(), "another image");
        assert!(queue.take_awaiting(r"\device\x\p1.exe", |_| false).is_empty(), "not picked");
        let taken = queue.take_awaiting(r"\device\x\p1.exe", |_| true);
        assert_eq!(taken.len(), 1);
        assert!(queue.is_empty());
        // Requeued for a process query, it keeps its deadline.
        let held = taken.into_iter().next().expect("taken");
        let key = IdentityQuery::Process(ProcessKey::new(8, 5));
        let _ = queue.requeue(held, key.clone(), 1_000 * MS);
        assert_eq!(queue.awaiting(), 0);
        assert!(queue.expired(IDENTITY_WAIT_MS * MS - 1).is_empty());
        assert_eq!(queue.expired(IDENTITY_WAIT_MS * MS).first().map(|held| held.query.clone()), Some(key));
    }

    #[test]
    fn awaiting_attempts_are_capped_and_the_oldest_is_released() {
        let mut queue = PendingQueue::new();
        let _ = queue.hold_direct(obs(1, 1), query(1), 0);
        for n in 0..MAX_AWAITING_PROCESS as u16 {
            let image = format!(r"\device\x\p{n}.exe");
            assert!(queue.hold_awaiting(attempt(n), image, image_query(n), false, 0).released.is_empty());
        }
        assert_eq!(queue.awaiting(), MAX_AWAITING_PROCESS);
        let over = MAX_AWAITING_PROCESS as u16;
        let outcome =
            queue.hold_awaiting(attempt(over), format!(r"\device\x\p{over}.exe"), image_query(over), false, 0);
        assert_eq!(outcome.released.len(), 1);
        assert_eq!(outcome.released[0].observation, attempt(0), "the oldest awaiting attempt, not the clipboard read");
        assert_eq!(outcome.request, None, "the identity was cached");
        assert_eq!(queue.awaiting(), MAX_AWAITING_PROCESS);
        assert_eq!(queue.len(), MAX_AWAITING_PROCESS + 1);
        assert_eq!(queue.forced_releases(), 1);
    }

    #[test]
    fn image_cache_is_bounded_and_expires() {
        let mut queue = PendingQueue::new();
        let resolution = Resolution {
            process: None,
            app: AppIdentity::from_path_only(r"C:\x.exe", PathClass::Other),
            session: None,
            user_sid: None,
            visible_window: None,
            service: None,
            file_age_days: None,
        };
        for n in 0..=MAX_IMAGE_CACHE as u64 {
            queue.remember_image(format!("image{n}"), resolution.clone(), n);
        }
        assert_eq!(queue.images(), MAX_IMAGE_CACHE);
        assert!(queue.image("image0", 0).is_none(), "the oldest was replaced");
        assert!(queue.image("image1", 1).is_some());
        assert!(queue.image("image1", 1 + IMAGE_CACHE_TTL_MS * MS - 1).is_some());
        assert!(queue.image("image1", 1 + IMAGE_CACHE_TTL_MS * MS).is_none());
    }
}
