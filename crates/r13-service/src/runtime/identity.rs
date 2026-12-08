//! Identity resolution: a pool of worker threads answers the core's
//! `ResolveIdentity` effects.
//!
//! # Order
//!
//! Queries wait in one queue of at most [`MAX_IDENTITY_JOBS`] = 1 024 and
//! [`IDENTITY_WORKERS`] = 4 threads take the **newest** first. The core
//! holds an observation for at most 2 s while its identity is resolved; a
//! backlog (the start-up rundown alone asks about every running process,
//! some 400 here, each a file hash and a signature check) would otherwise
//! make every fresh observation wait behind queries the core has already
//! stopped waiting for. Older queries are still answered when the burst is
//! over and fill the core's process table. At the cap the oldest query is
//! removed and the coordinator answers it `None` at once (the core then
//! journals with a path-only identity or none, as on its own timeout).
//!
//! # Algorithm
//!
//! A worker resolves one query:
//!
//! * `Process(key)`:
//!   1. `r13_winsec::process::query(pid)` reads, through one handle, the
//!      instance key, image path, session and user SID. A process that is
//!      gone or cannot be opened gives `None`.
//!   2. An exact query whose creation time differs from the live instance
//!      gives `None` (the id was reused). A weak query returns the live
//!      instance; the core uses it only when it was created before the event.
//!   3. The image is identified through the cache (below).
//!   4. Window visibility: `window_visibility(&[pid])` (shown, not shown, or
//!      unknown, e.g. another session or desktop).
//!   5. Service: the service names whose process id is `pid`, from
//!      `EnumServicesStatusExW` (Win32 services, active), refreshed at most
//!      every [`SERVICE_MAP_TTL`] = 10 s; several names are joined with `,`
//!      in sorted order (at most [`MAX_SERVICE_NAMES`] = 8; a shared host
//!      with more gets the first 8 and `,...`).
//!   6. File age: whole days since the later of the file's creation and last
//!      write times.
//!   7. When steps 1-2 give nothing (the process is gone, cannot be opened,
//!      or its id was reused), see *Processes that are gone*.
//! * `Image(nt path)`: the lower-case NT device path a filtering-platform
//!   drop names is translated with `nt_path_to_win32` (no translation: `None`)
//!   and identified through the cache; no process facts.
//!
//! # Processes that are gone
//!
//! Win32k events arrive up to a flush interval (1 s) after the call, so a
//! short-lived program has often exited before its query is served. The
//! Kernel-Process sensor writes the image and session of every exact
//! instance it reports (start or rundown) into the [`ImageBook`] on its
//! consumer thread ([`MAX_IMAGE_BOOK`] = 8 192 instances, oldest dropped
//! first). For an exact key the live query cannot answer, the worker:
//!
//! 1. waits at most [`IMAGE_WAIT`] = 1.5 s for the book to hold the key (the
//!    process sensor's own flush can be later than the other sensor's; the
//!    core holds the observation for 2 s, so the answer still arrives in
//!    time);
//! 2. translates the image to its Win32 form (an NT device path through the
//!    device map; a drive path is kept);
//! 3. identifies the file through the cache.
//!
//! A **weak** key (Win32k names hook and polling callers by process id
//! only) is matched in step 1 with the instances of that id in the book
//! that had not exited more than [`WEAK_EXIT_WINDOW_MS`] = 10 s before the
//! query (the event being resolved happened at most a flush interval plus
//! the core's 2 s hold earlier): exactly one candidate is the answer; two
//! (the id was reused within the window) give `None` at once; none, after
//! the wait, gives `None`. The core still accepts the instance only when it
//! was created before the event.
//!
//! The answer names the instance, its session from the sensor, and no user
//! SID, window visibility or service (they need the live process). What it
//! does NOT prove: that the file at the path is still the content the
//! process ran (the same limit as for a live process whose file was replaced
//! while it ran); for a weak key, that the id was not reused by a process
//! the sensor did not report. A key the book never receives (events lost,
//! or evicted) gives `None` after the wait.
//!
//! # Identity cache
//!
//! Keyed by the lower-cased Win32 path and a native fingerprint: volume,
//! 128-bit file id, size, last-write time, change time and attributes, plus
//! a SHA-256 content digest read anew for each identity lookup. The
//! fingerprint is read through one handle held without write/delete sharing
//! throughout the cache lookup and identity inspection. Both that handle
//! and the current name are checked again before reuse/insertion. A changed
//! file is inspected again. An existing writer, an unsupported fingerprint
//! query or an open error yields a path-only identity; no path/size/time-only key is used. At most
//! [`MAX_IDENTITY_CACHE`] = 4 096 entries; the oldest insertion is evicted
//! first. The hash is capped at
//! `r13_winsec::file::DEFAULT_MAX_HASH_BYTES` (512 MiB): a larger file has
//! no `sha256`.
//!
//! A same-size rewrite cannot reuse an old entry even if all native metadata
//! is restored or change timestamps coincide. Cached signature and version
//! data are reused only for matching content. A missing/capped digest bypasses
//! the cache. The file may change again after the guard is dropped.
//!
//! File inspection accepts fixed local drive paths only. Directory ancestors
//! and the leaf file stay held without delete sharing throughout inspection;
//! reparse points and files that cannot be held safely retain a path-only identity.
//!
//! # Limits
//!
//! * The signature check of a large file can take seconds; four workers
//!   bound how many run at once, the core's 2 s wait bounds how long an
//!   observation is held for it.
//! * A worker waiting for the book is busy for up to 1.5 s; a burst of
//!   queries about vanished processes the sensor never reported occupies
//!   the workers for that long.
//! * Newest-first order can starve old queries for as long as new ones keep
//!   arriving faster than four workers answer them.
//! * Window visibility is answered only for processes of the service's own
//!   session (`window_visibility`: a process of another session is
//!   `OtherSession`, a session that cannot be read `SessionUnreadable`; both
//!   become *unknown*, `visible_window: None`, never "no visible window").
//!   The installed service runs in session 0, so for every program of an
//!   interactive session the fact is unknown there; only processes of
//!   session 0 itself (other services) get an answer, about session 0's
//!   desktop. Not run from session 0.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use r13_model::{AppIdentity, ProcessKey};
use r13_winsec::file::{FileFingerprint, FileIdentityGuard};
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO,
    SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::core::PCWSTR;

use crate::core::{IdentityQuery, Input, Resolution};

/// Worker threads.
pub const IDENTITY_WORKERS: usize = 4;
/// Queued queries before the coordinator answers `None` itself.
pub const MAX_IDENTITY_JOBS: usize = 1_024;
/// Entries of the identity cache.
pub const MAX_IDENTITY_CACHE: usize = 4_096;
/// Age of the service map before it is read again.
pub const SERVICE_MAP_TTL: Duration = Duration::from_secs(10);
/// Most service names joined for one process.
pub const MAX_SERVICE_NAMES: usize = 8;
/// Process instances whose image the book keeps.
pub const MAX_IMAGE_BOOK: usize = 8_192;
/// Longest wait of a worker for the process sensor to report a process
/// that is already gone.
pub const IMAGE_WAIT: Duration = Duration::from_millis(1_500);
/// A weak key is matched only with instances that had not exited longer
/// than this before the query.
pub const WEAK_EXIT_WINDOW_MS: i64 = 10_000;
/// First buffer for `EnumServicesStatusExW`.
const SERVICE_BUFFER_BYTES: usize = 256 * 1024;
/// Largest buffer for `EnumServicesStatusExW`.
const MAX_SERVICE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// FILETIME ticks between 1601-01-01 and 1970-01-01.
const MS_PER_DAY: u128 = 86_400_000;

/// Cache key: lower-cased path, file object, metadata and current content.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    path: String,
    fingerprint: FileFingerprint,
    content_sha256: String,
}

/// The identity cache (module documentation).
#[derive(Debug, Default)]
pub struct IdentityCache {
    inner: Mutex<(BTreeMap<CacheKey, AppIdentity>, VecDeque<CacheKey>)>,
    accounts: Mutex<BTreeMap<String, (Instant, Option<String>)>>,
}

impl IdentityCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).0.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Token-account lookup is shared across processes, outside the file identity cache.
    fn account_name(&self, sid: &str) -> Option<String> {
        if let Some((checked, name)) = self.accounts.lock().unwrap_or_else(PoisonError::into_inner).get(sid) {
            let ttl = if name.is_some() { 600 } else { 30 };
            if checked.elapsed() < Duration::from_secs(ttl) {
                return name.clone();
            }
        }
        let name = r13_winsec::security::account_name(sid);
        let mut accounts = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        if accounts.len() >= 1024 && !accounts.contains_key(sid) {
            accounts.pop_first();
        }
        accounts.insert(sid.to_string(), (Instant::now(), name.clone()));
        name
    }

    /// The identity of the file at the Win32 path `path`, computed with
    /// `identify` on a miss.
    pub fn identify_with(&self, path: &str, identify: impl FnOnce(&str) -> AppIdentity) -> AppIdentity {
        let file_path = std::path::Path::new(path);
        let Ok(_parents) = super::defense::local_guard(file_path) else {
            return AppIdentity::from_path_only(path, r13_model::PathClass::Unknown);
        };
        let Ok(mut guard) = FileIdentityGuard::open(file_path) else {
            return AppIdentity::from_path_only(path, r13_model::PathClass::Unknown);
        };
        let Ok(fingerprint) = guard.fingerprint() else { return identify(path) };
        let Ok(Some(content_sha256)) = guard.content_sha256(r13_winsec::file::DEFAULT_MAX_HASH_BYTES) else {
            return identify(path);
        };
        let key = CacheKey { path: path.to_lowercase(), fingerprint, content_sha256 };
        let hit = self.inner.lock().unwrap_or_else(PoisonError::into_inner).0.get(&key).cloned();
        if let Some(hit) = hit
            && unchanged_file(&guard, file_path, fingerprint)
        {
            return hit;
        }
        let identity = identify(path);
        if !unchanged_file(&guard, file_path, fingerprint) {
            return identity;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (map, order) = &mut *inner;
        if map.insert(key.clone(), identity.clone()).is_none() {
            order.push_back(key);
            while map.len() > MAX_IDENTITY_CACHE {
                match order.pop_front() {
                    Some(oldest) => {
                        map.remove(&oldest);
                    }
                    None => break,
                }
            }
        }
        identity
    }
}

/// Check the held object as well as the name again: an ancestor directory
/// or reparse point may have been redirected while the object stayed open.
fn unchanged_file(guard: &FileIdentityGuard, path: &std::path::Path, before: FileFingerprint) -> bool {
    guard.fingerprint().ok() == Some(before)
        && FileIdentityGuard::open(path).and_then(|current| current.fingerprint()).ok() == Some(before)
}

/// What the process sensor reported about one process instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookEntry {
    /// Image path as the sensor reported it (usually an NT device path).
    pub image: String,
    /// Terminal Services session.
    pub session: u32,
    /// When the sensor reported the exit, Unix milliseconds.
    pub exited_utc_ms: Option<i64>,
}

/// What [`ImageBook::instance_of_pid`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PidLookup {
    /// Exactly one candidate.
    One(ProcessKey, BookEntry),
    /// No candidate (yet).
    None,
    /// Several candidates: the id was reused within the window.
    Ambiguous,
}

/// Images of process instances as the Kernel-Process sensor reported them
/// (module documentation, *Processes that are gone*).
#[derive(Debug, Default)]
pub struct ImageBook {
    inner: Mutex<(BTreeMap<ProcessKey, BookEntry>, VecDeque<ProcessKey>)>,
    added: Condvar,
}

impl ImageBook {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the image of an exact process key (a weak key is ignored); the
    /// first report of a key wins. At [`MAX_IMAGE_BOOK`] the oldest entry is
    /// dropped.
    pub fn record(&self, key: ProcessKey, image: &str, session: u32) {
        if !key.is_exact() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (map, order) = &mut *inner;
        if map.contains_key(&key) {
            return;
        }
        // Missing/reordered exit events must not leave a previous holder of
        // the PID looking alive forever. A newer exact creation bounds its
        // predecessor's lifetime even if the exit has not arrived yet.
        let before = r13_model::filetime_to_unix_ms(key.created).saturating_sub(1);
        let mut next = None;
        for (known, entry) in map.iter_mut().filter(|(known, _)| known.pid == key.pid) {
            if known.created < key.created {
                entry.exited_utc_ms.get_or_insert(before);
            } else if known.created > key.created {
                next = Some(next.map_or(known.created, |created: u64| created.min(known.created)));
            }
        }
        let exited_utc_ms = next.map(|created| r13_model::filetime_to_unix_ms(created).saturating_sub(1));
        map.insert(key, BookEntry { image: image.to_string(), session, exited_utc_ms });
        order.push_back(key);
        while map.len() > MAX_IMAGE_BOOK {
            match order.pop_front() {
                Some(oldest) => {
                    map.remove(&oldest);
                }
                None => break,
            }
        }
        drop(inner);
        self.added.notify_all();
    }

    /// Records the exit of an instance the book holds.
    pub fn record_exit(&self, key: ProcessKey, utc_ms: i64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.0.get_mut(&key) {
            entry.exited_utc_ms = Some(entry.exited_utc_ms.map_or(utc_ms, |exit| exit.min(utc_ms)));
        }
        drop(inner);
        self.added.notify_all();
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).0.len()
    }

    /// Whether the book is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The instances with process id `pid` that had not exited more than
    /// [`WEAK_EXIT_WINDOW_MS`] before `now_utc_ms` (module documentation,
    /// *Processes that are gone*, weak keys).
    fn candidates(map: &BTreeMap<ProcessKey, BookEntry>, pid: u32, now_utc_ms: i64) -> PidLookup {
        let window_start = now_utc_ms.saturating_sub(WEAK_EXIT_WINDOW_MS);
        let mut found = PidLookup::None;
        for (key, entry) in map.range(ProcessKey::new(pid, 1)..=ProcessKey::new(pid, u64::MAX)) {
            if entry.exited_utc_ms.is_some_and(|exited| exited < window_start) {
                continue;
            }
            found = match found {
                PidLookup::None => PidLookup::One(*key, entry.clone()),
                _ => return PidLookup::Ambiguous,
            };
        }
        found
    }

    /// The one instance with process id `pid` (the candidates are described in the module documentation),
    /// waiting at most `timeout` for one to be recorded. An ambiguous answer
    /// is returned at once.
    pub fn instance_of_pid(&self, pid: u32, now_utc_ms: i64, timeout: Duration) -> PidLookup {
        let deadline = Instant::now() + timeout;
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let found = Self::candidates(&inner.0, pid, now_utc_ms);
            let left = deadline.saturating_duration_since(Instant::now());
            if !matches!(found, PidLookup::None) || left.is_zero() {
                return found;
            }
            inner = self.added.wait_timeout(inner, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// The entry of `key`, waiting at most `timeout` for it to be recorded.
    pub fn wait_for(&self, key: ProcessKey, timeout: Duration) -> Option<BookEntry> {
        let deadline = Instant::now() + timeout;
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(entry) = inner.0.get(&key) {
                return Some(entry.clone());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            inner = self.added.wait_timeout(inner, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

/// The Win32 form of an image path a sensor reported: an NT device path is
/// translated, a drive path is kept, anything else has none.
pub fn win32_image(image: &str) -> Option<String> {
    let bytes = image.as_bytes();
    let drive = bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && bytes.get(2) == Some(&b'\\');
    if drive { Some(image.to_string()) } else { r13_winsec::file::nt_path_to_win32(image) }
}

/// Whole days since the later of the creation and last write times of `path`.
pub fn file_age_days(path: &str, now: SystemTime) -> Option<u32> {
    let _parents = super::defense::local_guard(std::path::Path::new(path)).ok()?;
    let _file = FileIdentityGuard::open(std::path::Path::new(path)).ok()?;
    let metadata = std::fs::metadata(path).ok()?;
    let newest = match (metadata.created().ok(), metadata.modified().ok()) {
        (Some(created), Some(modified)) => created.max(modified),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => return None,
    };
    let age = now.duration_since(newest).unwrap_or_default();
    Some(u32::try_from(age.as_millis() / MS_PER_DAY).unwrap_or(u32::MAX))
}

/// Closes a service-manager handle.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by `OpenSCManagerW` and is closed
        // only here.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// Active Win32 services by process id.
pub fn services_by_pid() -> Result<BTreeMap<u32, Vec<String>>, String> {
    // SAFETY: null machine and database names select the local active
    // database; the access right only allows enumeration.
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) }
        .map_err(|error| format!("OpenSCManagerW: {error}"))?;
    let manager = ScHandle(manager);
    let mut bytes = SERVICE_BUFFER_BYTES;
    loop {
        // u64 elements keep the buffer aligned for the pointer-sized fields
        // of ENUM_SERVICE_STATUS_PROCESSW.
        let mut buffer = vec![0u64; bytes.div_ceil(8)];
        let byte_len = buffer.len() * 8;
        let mut needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        // SAFETY: the byte view covers exactly the allocation of `buffer`,
        // which outlives the call; all out-pointers are valid.
        let view = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), byte_len) };
        // SAFETY: `manager` is an open handle with enumeration access; the
        // buffer and out-pointers are valid for the call.
        let result = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(view),
                &mut needed,
                &mut returned,
                Some(std::ptr::from_mut(&mut resume)),
                PCWSTR::null(),
            )
        };
        match result {
            Ok(()) => {
                let count = usize::try_from(returned).unwrap_or(0);
                if count.saturating_mul(size_of::<ENUM_SERVICE_STATUS_PROCESSW>()) > byte_len {
                    return Err("EnumServicesStatusExW reported more entries than fit".into());
                }
                // SAFETY: on success the buffer starts with `count` entries
                // (checked to fit above), suitably aligned (u64 storage).
                let entries = unsafe {
                    std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count)
                };
                let mut map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
                for entry in entries {
                    let pid = entry.ServiceStatusProcess.dwProcessId;
                    if pid == 0 || entry.lpServiceName.is_null() {
                        continue;
                    }
                    // SAFETY: the name points into `buffer` (alive) and is
                    // NUL-terminated by the service manager.
                    if let Ok(name) = unsafe { entry.lpServiceName.to_string() } {
                        map.entry(pid).or_default().push(name);
                    }
                }
                for names in map.values_mut() {
                    names.sort();
                }
                return Ok(map);
            }
            Err(error) if error.code() == ERROR_MORE_DATA.to_hresult() && bytes < MAX_SERVICE_BUFFER_BYTES => {
                bytes = (usize::try_from(needed).unwrap_or(MAX_SERVICE_BUFFER_BYTES) + 64 * 1024)
                    .clamp(bytes * 2, MAX_SERVICE_BUFFER_BYTES);
            }
            Err(error) => return Err(format!("EnumServicesStatusExW: {error}")),
        }
    }
}

/// The service-name map, refreshed at most every [`SERVICE_MAP_TTL`].
#[derive(Debug, Default)]
pub struct ServiceMap {
    inner: Mutex<Option<ServiceSnapshot>>,
}

/// When the service map was taken, and the service names per process id.
type ServiceSnapshot = (Instant, BTreeMap<u32, Vec<String>>);

impl ServiceMap {
    /// The service name(s) of `pid` (module documentation, step 5).
    pub fn lookup(&self, pid: u32) -> Option<String> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = inner.as_ref().is_some_and(|(at, _)| at.elapsed() < SERVICE_MAP_TTL);
        if !fresh {
            *inner = services_by_pid().ok().map(|map| (Instant::now(), map));
        }
        join_service_names(inner.as_ref()?.1.get(&pid)?)
    }
}

/// Joins service names as described in step 5.
pub fn join_service_names(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    let mut joined = names.iter().take(MAX_SERVICE_NAMES).cloned().collect::<Vec<_>>().join(",");
    if names.len() > MAX_SERVICE_NAMES {
        joined.push_str(",...");
    }
    Some(joined)
}

/// Resolves a running process: the live instance must be `key` (or, for a
/// weak key, any exact instance).
fn resolve_live(key: ProcessKey, cache: &IdentityCache, services: &ServiceMap, now: SystemTime) -> Option<Resolution> {
    let snapshot = r13_winsec::process::query(key.pid).ok()?;
    if !snapshot.key.is_exact() || (key.is_exact() && snapshot.key != key) {
        return None;
    }
    let image = snapshot.image.as_deref()?;
    let mut app = cache.identify_with(image, r13_winsec::file::identify);
    app.run_as = snapshot.user_sid.as_deref().and_then(|sid| cache.account_name(sid));
    let visible_window = r13_winsec::process::window_visibility(&[key.pid]).get(key.pid).as_option();
    Some(Resolution {
        process: Some(ProcessKey::new(snapshot.key.pid, snapshot.key.created)),
        app,
        session: Some(snapshot.session),
        user_sid: snapshot.user_sid.clone(),
        visible_window,
        service: services.lookup(key.pid),
        file_age_days: file_age_days(image, now),
    })
}

/// Resolves a process that is gone from the image the process sensor
/// reported for that instance: for an exact key the instance itself, for a
/// weak key the one instance of that id (module documentation).
fn resolve_gone(key: ProcessKey, cache: &IdentityCache, book: &ImageBook, now: SystemTime) -> Option<Resolution> {
    let (instance, entry) = if key.is_exact() {
        (key, book.wait_for(key, IMAGE_WAIT)?)
    } else {
        let now_utc_ms = r13_winsec::clock::now().utc_ms;
        match book.instance_of_pid(key.pid, now_utc_ms, IMAGE_WAIT) {
            PidLookup::One(instance, entry) => (instance, entry),
            PidLookup::None | PidLookup::Ambiguous => return None,
        }
    };
    let path = win32_image(&entry.image)?;
    let app = cache.identify_with(&path, r13_winsec::file::identify);
    Some(Resolution {
        process: Some(instance),
        app,
        session: Some(entry.session),
        user_sid: None,
        visible_window: None,
        service: None,
        file_age_days: file_age_days(&path, now),
    })
}

/// Where an answer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The running process.
    Live,
    /// The process sensor's report of a process that is gone.
    Book,
    /// A file named by the filtering platform.
    File,
}

/// Resolves one query (module documentation) and says how.
pub fn resolve_with_origin(
    query: &IdentityQuery,
    cache: &IdentityCache,
    services: &ServiceMap,
    book: &ImageBook,
) -> Option<(Resolution, Origin)> {
    let now = SystemTime::now();
    match query {
        IdentityQuery::Process(key) => resolve_live(*key, cache, services, now)
            .map(|found| (found, Origin::Live))
            .or_else(|| resolve_gone(*key, cache, book, now).map(|found| (found, Origin::Book))),
        IdentityQuery::Image(nt_path) => {
            let path = r13_winsec::file::nt_path_to_win32(nt_path)?;
            let app = cache.identify_with(&path, r13_winsec::file::identify);
            let found = Resolution {
                process: None,
                app,
                session: None,
                user_sid: None,
                visible_window: None,
                service: None,
                file_age_days: file_age_days(&path, now),
            };
            Some((found, Origin::File))
        }
    }
}

/// Resolves one query (module documentation).
pub fn resolve(
    query: &IdentityQuery,
    cache: &IdentityCache,
    services: &ServiceMap,
    book: &ImageBook,
) -> Option<Resolution> {
    resolve_with_origin(query, cache, services, book).map(|(found, _)| found)
}

/// Counters of the pool.
#[derive(Debug, Default)]
pub struct PoolStats {
    /// Queries answered.
    pub served: AtomicU64,
    /// Answered from the running process.
    pub live: AtomicU64,
    /// Answered from the process sensor's report.
    pub from_book: AtomicU64,
    /// Answered from a file path.
    pub from_file: AtomicU64,
    /// Answered `None`.
    pub unresolved: AtomicU64,
    /// Oldest queries dropped at the queue's cap (answered `None` by the coordinator).
    pub dropped: AtomicU64,
    /// Largest backlog seen.
    pub max_backlog: AtomicU64,
}

impl PoolStats {
    /// The counters as JSON.
    pub fn to_json(&self) -> serde_json::Value {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        serde_json::json!({
            "served": get(&self.served),
            "live": get(&self.live),
            "from_book": get(&self.from_book),
            "from_file": get(&self.from_file),
            "unresolved": get(&self.unresolved),
            "dropped": get(&self.dropped),
            "max_backlog": get(&self.max_backlog),
        })
    }
}

/// The query queue: newest first (module documentation, *Order*).
#[derive(Debug, Default)]
struct JobQueue {
    inner: Mutex<(VecDeque<IdentityQuery>, bool)>,
    ready: Condvar,
}

impl JobQueue {
    /// Appends a query; at [`MAX_IDENTITY_JOBS`] the oldest is removed and
    /// returned. A closed queue returns the query itself.
    fn push(&self, query: IdentityQuery, stats: &PoolStats) -> Option<IdentityQuery> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (jobs, closed) = &mut *inner;
        if *closed {
            return Some(query);
        }
        let dropped = if jobs.len() >= MAX_IDENTITY_JOBS { jobs.pop_front() } else { None };
        jobs.push_back(query);
        stats.max_backlog.fetch_max(u64::try_from(jobs.len()).unwrap_or(u64::MAX), Ordering::Relaxed);
        drop(inner);
        self.ready.notify_one();
        if dropped.is_some() {
            stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
        dropped
    }

    /// The newest query; `None` once the queue is closed or `stop` is set
    /// (checked every `POLL`).
    fn pop(&self, stop: &AtomicBool) -> Option<IdentityQuery> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if inner.1 || stop.load(Ordering::SeqCst) {
                return None;
            }
            if let Some(query) = inner.0.pop_back() {
                return Some(query);
            }
            inner = self.ready.wait_timeout(inner, super::supervise::POLL).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn close(&self) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.ready.notify_all();
    }
}

/// The worker pool.
#[derive(Debug)]
pub struct IdentityPool {
    queue: Arc<JobQueue>,
    workers: Vec<JoinHandle<()>>,
    cache: Arc<IdentityCache>,
    stats: Arc<PoolStats>,
}

impl IdentityPool {
    /// Starts the workers; answers go to `tx`; `book` is filled by the
    /// process sensor.
    pub fn start(tx: SyncSender<Input>, stop: Arc<AtomicBool>, book: Arc<ImageBook>) -> std::io::Result<Self> {
        let queue = Arc::new(JobQueue::default());
        let cache = Arc::new(IdentityCache::new());
        let services = Arc::new(ServiceMap::default());
        let stats = Arc::new(PoolStats::default());
        let mut workers = Vec::with_capacity(IDENTITY_WORKERS);
        for index in 0..IDENTITY_WORKERS {
            let shared = Shared {
                tx: tx.clone(),
                stop: Arc::clone(&stop),
                queue: Arc::clone(&queue),
                cache: Arc::clone(&cache),
                services: Arc::clone(&services),
                book: Arc::clone(&book),
                stats: Arc::clone(&stats),
            };
            let spawned =
                std::thread::Builder::new().name(format!("r13-identity-{index}")).spawn(move || worker(&shared));
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(error) => {
                    queue.close();
                    for handle in workers {
                        let _ = handle.join();
                    }
                    return Err(error);
                }
            }
        }
        let inventory_tx = tx;
        let inventory_stop = Arc::clone(&stop);
        let inventory_cache = Arc::clone(&cache);
        match std::thread::Builder::new().name("r13-components".into()).spawn(move || {
            super::components::watch(inventory_tx, inventory_stop, inventory_cache);
        }) {
            Ok(handle) => workers.push(handle),
            Err(error) => {
                queue.close();
                for handle in workers {
                    let _ = handle.join();
                }
                return Err(error);
            }
        }
        Ok(Self { queue, workers, cache, stats })
    }

    /// Queues a query. Returns a query the coordinator must answer with
    /// `None` itself: the oldest one, dropped at the cap, or this one when
    /// the pool is closed.
    pub fn submit(&self, query: IdentityQuery) -> Option<IdentityQuery> {
        self.queue.push(query, &self.stats)
    }

    /// Entries in the identity cache.
    pub fn cached(&self) -> usize {
        self.cache.len()
    }

    /// The pool's counters.
    pub fn stats(&self) -> &PoolStats {
        &self.stats
    }

    /// Waits for the workers (after the stop flag was set).
    pub fn join(self) {
        self.queue.close();
        for worker in self.workers {
            let _ = worker.join();
        }
    }
}

/// What every worker shares.
struct Shared {
    tx: SyncSender<Input>,
    stop: Arc<AtomicBool>,
    queue: Arc<JobQueue>,
    cache: Arc<IdentityCache>,
    services: Arc<ServiceMap>,
    book: Arc<ImageBook>,
    stats: Arc<PoolStats>,
}

fn worker(shared: &Shared) {
    while let Some(query) = shared.queue.pop(&shared.stop) {
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            resolve_with_origin(&query, &shared.cache, &shared.services, &shared.book)
        }))
        .ok()
        .flatten();
        let stats = &shared.stats;
        stats.served.fetch_add(1, Ordering::Relaxed);
        let counter = match answer.as_ref().map(|(_, origin)| *origin) {
            Some(Origin::Live) => &stats.live,
            Some(Origin::Book) => &stats.from_book,
            Some(Origin::File) => &stats.from_file,
            None => &stats.unresolved,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let resolution = answer.map(|(found, _)| found);
        if shared.tx.send(Input::IdentityResolved { query, resolution }).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::PathClass;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FILE_WRITE_ATTRIBUTES, FileBasicInfo, GetFileInformationByHandleEx, SetFileInformationByHandle,
    };

    #[test]
    fn file_cache_does_not_inherit_an_execution_account_from_a_clone() {
        let cache = IdentityCache::new();
        let path = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let mut first = cache.identify_with(&path, |path| AppIdentity::from_path_only(path, PathClass::Other));
        first.run_as = Some("LAB\\Alice".into());
        let second = cache.identify_with(&path, |_| panic!("file cache hit"));
        assert_eq!(second.run_as, None);
    }

    #[test]
    fn the_cache_answers_from_memory_for_the_same_file() {
        let cache = IdentityCache::new();
        let exe = std::env::current_exe().expect("test binary path");
        let path = exe.to_string_lossy().to_string();
        let calls = std::cell::Cell::new(0u32);
        let identify = |p: &str| {
            calls.set(calls.get() + 1);
            AppIdentity::from_path_only(p, PathClass::Unknown)
        };
        let first = cache.identify_with(&path, identify);
        let second = cache.identify_with(&path.to_uppercase(), identify);
        assert_eq!(first.key, second.key);
        assert_eq!(calls.get(), 1, "the second lookup was a hit");
        assert_eq!(cache.len(), 1);
        let missing = cache.identify_with(r"C:\does\not\exist\x.exe", identify);
        assert_eq!(calls.get(), 1, "an unsafe or unavailable file never reaches the inspector");
        assert_eq!(missing.path, r"C:\does\not\exist\x.exe");
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn nonlocal_and_device_paths_never_reach_file_inspection() {
        let cache = IdentityCache::new();
        for path in [
            r"\\server\share\payload.exe",
            r"\\?\UNC\server\share\payload.exe",
            r"\Device\Mup\server\share\payload.exe",
            r"\\.\pipe\radar13-untrusted",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\payload.exe",
            r"C:relative.exe",
            r"C:\payload.exe:stream",
            "C:\\payload.exe\0ignored",
            r"C:\folder\..\payload.exe",
        ] {
            let identity = cache.identify_with(path, |_| panic!("a rejected path reached file inspection: {path}"));
            assert_eq!(identity.path, path);
            assert_eq!(identity.sha256, None);
            assert_eq!(identity.signature, r13_model::SignatureState::Unknown);
            assert_eq!(file_age_days(path, SystemTime::now()), None);
        }
        assert!(cache.is_empty());
    }

    #[test]
    fn identity_inspection_holds_ancestors_and_the_leaf_against_redirection() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/identity-guard-tests");
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let directory = root.join(r13_winsec::random::nonce_hex(8).unwrap());
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("payload.exe");
        std::fs::write(&path, b"original").unwrap();
        let moved = directory.with_extension("moved");
        let cache = IdentityCache::new();
        let inspected = std::cell::Cell::new(false);
        cache.identify_with(&path.to_string_lossy(), |name| {
            inspected.set(true);
            assert!(std::fs::rename(&directory, &moved).is_err(), "the ancestor cannot become a reparse redirect");
            assert!(std::fs::remove_file(&path).is_err(), "the leaf cannot become a reparse redirect");
            AppIdentity::from_path_only(name, PathClass::Other)
        });
        assert!(inspected.get(), "the local regular file was inspected while guards were held");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    struct CacheTestFile(std::path::PathBuf);

    impl CacheTestFile {
        fn new(label: &str, bytes: &[u8]) -> Self {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/identity-cache-tests");
            std::fs::create_dir_all(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let file = Self(root.join(format!("{}-{label}", r13_winsec::random::nonce_hex(8).unwrap())));
            std::fs::write(&file.0, bytes).unwrap();
            file
        }

        fn path(&self) -> String {
            self.0.to_string_lossy().to_string()
        }

        fn restore_mtime(&self, time: SystemTime) {
            std::fs::File::options()
                .write(true)
                .open(&self.0)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(time))
                .unwrap();
            assert_eq!(std::fs::metadata(&self.0).unwrap().modified().unwrap(), time);
        }

        fn basic_info(&self) -> FILE_BASIC_INFO {
            let file = std::fs::File::open(&self.0).unwrap();
            let mut basic = FILE_BASIC_INFO::default();
            // SAFETY: the live file handle and the exact output structure match FileBasicInfo.
            unsafe {
                GetFileInformationByHandleEx(
                    HANDLE(file.as_raw_handle()),
                    FileBasicInfo,
                    std::ptr::from_mut(&mut basic).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                )
            }
            .unwrap();
            basic
        }

        fn restore_basic_info(&self, basic: &FILE_BASIC_INFO) {
            let file = std::fs::File::options().access_mode(FILE_WRITE_ATTRIBUTES.0).open(&self.0).unwrap();
            // SAFETY: the handle has attribute-write access; the input is a complete FileBasicInfo.
            unsafe {
                SetFileInformationByHandle(
                    HANDLE(file.as_raw_handle()),
                    FileBasicInfo,
                    std::ptr::from_ref(basic).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                )
            }
            .unwrap();
        }
    }

    impl Drop for CacheTestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn cache_test_identity(path: &str) -> AppIdentity {
        let mut app = AppIdentity::from_path_only(path, PathClass::Other);
        app.sha256 = r13_winsec::file::sha256_file(path, 1024).unwrap();
        app
    }

    #[test]
    fn same_length_rewrite_with_restored_mtime_is_not_a_cache_hit() {
        let file = CacheTestFile::new("restored-mtime", b"original");
        let cache = IdentityCache::new();
        let path = file.path();
        let written = std::fs::metadata(&file.0).unwrap().modified().unwrap();
        let first = cache.identify_with(&path, cache_test_identity);
        let second = cache.identify_with(&path, |_| panic!("unchanged file must be cached"));
        assert_eq!(first.sha256, second.sha256);
        std::fs::write(&file.0, b"replaced").unwrap();
        file.restore_mtime(written);
        let changed = cache.identify_with(&path, cache_test_identity);
        assert_ne!(first.sha256, changed.sha256, "same size and restored LastWriteTime cannot reuse old bytes");
        assert_eq!(cache.identify_with(&path, |_| panic!("new identity must be cached")).sha256, changed.sha256);
    }

    #[test]
    fn restored_native_fingerprint_cannot_reuse_a_previous_content_identity() {
        let file = CacheTestFile::new("restored-all-metadata", b"original");
        let cache = IdentityCache::new();
        let path = file.path();
        let first = cache.identify_with(&path, cache_test_identity);
        let basic = file.basic_info();
        let before = FileIdentityGuard::open(&file.0).unwrap().fingerprint().unwrap();
        std::fs::write(&file.0, b"replaced").unwrap();
        file.restore_basic_info(&basic);
        let after = FileIdentityGuard::open(&file.0).unwrap().fingerprint().unwrap();
        assert_eq!(after, before, "the native metadata must really collide; no timer assumptions");
        let changed = cache.identify_with(&path, cache_test_identity);
        assert_ne!(first.sha256, changed.sha256, "the cached identity must match the actual content");
        assert_eq!(changed.sha256, cache_test_identity(&path).sha256);
        assert_eq!(cache.identify_with(&path, |_| panic!("the changed content is now cached")).sha256, changed.sha256);
    }

    #[test]
    fn a_replacement_with_the_same_size_and_mtime_has_a_new_identity() {
        let file = CacheTestFile::new("replacement", b"original");
        let replacement = CacheTestFile::new("replacement-source", b"replaced");
        let cache = IdentityCache::new();
        let path = file.path();
        let written = std::fs::metadata(&file.0).unwrap().modified().unwrap();
        let first = cache.identify_with(&path, cache_test_identity);
        replacement.restore_mtime(written);
        std::fs::remove_file(&file.0).unwrap();
        std::fs::rename(&replacement.0, &file.0).unwrap();
        assert_eq!(std::fs::metadata(&file.0).unwrap().modified().unwrap(), written);
        let changed = cache.identify_with(&path, cache_test_identity);
        assert_ne!(first.sha256, changed.sha256, "a different object at the same path must be identified");
    }

    #[test]
    fn an_existing_writer_does_not_reach_file_inspection_or_cache_reuse() {
        let file = CacheTestFile::new("writer", b"original");
        let path = file.path();
        let cache = IdentityCache::new();
        cache.identify_with(&path, cache_test_identity);
        let writer = std::fs::File::options().write(true).open(&file.0).unwrap();
        for _ in 0..2 {
            let identity = cache.identify_with(&path, |_| panic!("an unstable leaf reached the inspector"));
            assert_eq!(identity.sha256, None);
            assert_eq!(identity.signature, r13_model::SignatureState::Unknown);
        }
        assert_eq!(cache.len(), 1, "no unverifiable entries were inserted");
        drop(writer);
    }

    #[test]
    fn metadata_changed_during_inspection_is_not_cached() {
        let file = CacheTestFile::new("during-inspection", b"original");
        let path = file.path();
        let cache = IdentityCache::new();
        let written = std::fs::metadata(&file.0).unwrap().modified().unwrap();
        cache.identify_with(&path, |path| {
            let identity = cache_test_identity(path);
            // Attribute access is not governed by FILE_SHARE_WRITE. This
            // deliberately changes metadata while the read guard is held.
            std::fs::File::options()
                .write(true)
                .access_mode(FILE_WRITE_ATTRIBUTES.0)
                .open(&file.0)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(written + Duration::from_secs(1)))
                .unwrap();
            identity
        });
        assert!(cache.is_empty(), "the before/after mismatch must prevent insertion");
        cache.identify_with(&path, cache_test_identity);
        assert_eq!(cache.len(), 1, "a later stable inspection can be cached");
    }

    #[test]
    fn the_image_book_keeps_exact_keys_first_report_wins_and_stops_at_the_cap() {
        let book = ImageBook::new();
        book.record(ProcessKey::weak(5), r"\Device\X\a.exe", 1);
        assert!(book.is_empty(), "a weak key is never recorded");
        let key = ProcessKey::new(5, 77);
        book.record(key, r"\Device\X\a.exe", 1);
        book.record(key, r"\Device\X\b.exe", 2);
        assert_eq!(
            book.wait_for(key, Duration::ZERO),
            Some(BookEntry { image: r"\Device\X\a.exe".into(), session: 1, exited_utc_ms: None })
        );
        for pid in 0..MAX_IMAGE_BOOK as u32 {
            book.record(ProcessKey::new(1_000 + pid, 1), "x", 1);
        }
        assert_eq!(book.len(), MAX_IMAGE_BOOK);
        assert_eq!(book.wait_for(key, Duration::ZERO), None, "the oldest entry was dropped");
    }

    #[test]
    fn a_weak_key_matches_only_one_recent_instance_of_its_id() {
        let book = ImageBook::new();
        let now = 1_000_000;
        assert_eq!(book.instance_of_pid(7, now, Duration::ZERO), PidLookup::None);
        let old = ProcessKey::new(7, 100);
        book.record(old, "old.exe", 1);
        book.record_exit(old, now - WEAK_EXIT_WINDOW_MS - 1);
        assert_eq!(book.instance_of_pid(7, now, Duration::ZERO), PidLookup::None, "exited before the window");
        let recent = ProcessKey::new(7, 200);
        book.record(recent, "recent.exe", 1);
        book.record_exit(recent, now - 50);
        match book.instance_of_pid(7, now, Duration::ZERO) {
            PidLookup::One(key, entry) => {
                assert_eq!(key, recent);
                assert_eq!(entry.exited_utc_ms, Some(now - 50));
            }
            other => panic!("{other:?}"),
        }
        book.record(ProcessKey::new(7, 300), "new.exe", 1);
        assert_eq!(book.instance_of_pid(7, now, Duration::ZERO), PidLookup::Ambiguous, "reused within the window");
        assert!(matches!(book.instance_of_pid(8, now, Duration::ZERO), PidLookup::None));
    }

    #[test]
    fn pid_reuse_bounds_a_missing_exit_and_a_late_start_stays_historical() {
        let book = ImageBook::new();
        let now = 1_000_000;
        let key = |ms| ProcessKey::new(7, r13_model::unix_ms_to_filetime(ms));
        let old = key(now - 30_000);
        let current = key(now - 20_000);
        book.record(old, "old.exe", 1);
        book.record(current, "current.exe", 1);
        assert!(matches!(book.instance_of_pid(7, now, Duration::ZERO), PidLookup::One(found, _) if found == current));
        let late = key(now - 40_000);
        book.record(late, "late.exe", 1);
        assert_eq!(book.wait_for(late, Duration::ZERO).unwrap().exited_utc_ms, Some(now - 30_001));
        assert!(matches!(book.instance_of_pid(7, now, Duration::ZERO), PidLookup::One(found, _) if found == current));
    }

    #[test]
    fn the_job_queue_serves_the_newest_first_and_drops_the_oldest_at_the_cap() {
        let queue = JobQueue::default();
        let stats = PoolStats::default();
        let stop = AtomicBool::new(false);
        for pid in 0..MAX_IDENTITY_JOBS as u32 {
            assert_eq!(queue.push(IdentityQuery::Process(ProcessKey::new(pid, 1)), &stats), None);
        }
        let dropped = queue.push(IdentityQuery::Process(ProcessKey::new(9_999, 1)), &stats);
        assert_eq!(dropped, Some(IdentityQuery::Process(ProcessKey::new(0, 1))), "the oldest leaves");
        assert_eq!(queue.pop(&stop), Some(IdentityQuery::Process(ProcessKey::new(9_999, 1))), "the newest first");
        assert_eq!(stats.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(stats.max_backlog.load(Ordering::Relaxed), MAX_IDENTITY_JOBS as u64);
        queue.close();
        assert_eq!(queue.pop(&stop), None, "a closed queue ends the workers");
        let back = queue.push(IdentityQuery::Process(ProcessKey::new(1, 1)), &stats);
        assert_eq!(back, Some(IdentityQuery::Process(ProcessKey::new(1, 1))), "a closed queue hands the query back");
    }

    #[test]
    fn a_waiter_is_woken_by_a_later_report() {
        let book = Arc::new(ImageBook::new());
        let key = ProcessKey::new(9, 99);
        let writer = Arc::clone(&book);
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            writer.record(key, r"C:\x.exe", 3);
        });
        let started = Instant::now();
        assert_eq!(book.wait_for(key, Duration::from_secs(5)).map(|entry| entry.session), Some(3));
        assert!(started.elapsed() < Duration::from_secs(4));
        thread.join().expect("writer");
        assert_eq!(book.wait_for(ProcessKey::new(10, 1), Duration::from_millis(20)), None);
    }

    #[test]
    fn win32_images() {
        assert_eq!(win32_image(r"C:\Windows\x.exe").as_deref(), Some(r"C:\Windows\x.exe"));
        assert_eq!(win32_image("relative.exe"), None);
        let exe = std::env::current_exe().expect("test binary path");
        let drive = exe.to_string_lossy().to_string();
        assert_eq!(win32_image(&drive), Some(drive.clone()));
    }

    #[test]
    fn a_filtering_platform_device_image_is_translated_before_local_inspection() {
        let path = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let map = r13_winsec::file::DeviceMap::from_system().unwrap();
        let device = map.device_of(&path[..2]).expect("test binary has a drive mapping");
        let nt_path = format!("{device}{}", &path[2..]);
        let found =
            resolve(&IdentityQuery::Image(nt_path), &IdentityCache::new(), &ServiceMap::default(), &ImageBook::new())
                .expect("the local NT image resolves");
        assert_eq!(found.app.path.to_lowercase(), path.to_lowercase());
        assert!(found.app.sha256.is_some());
        assert!(found.file_age_days.is_some());
    }

    #[test]
    fn a_gone_process_is_resolved_from_the_book() {
        let cache = IdentityCache::new();
        let services = ServiceMap::default();
        let book = ImageBook::new();
        let exe = std::env::current_exe().expect("test binary path").to_string_lossy().to_string();
        // A key that no live process has: pid 0 with a creation time is never a real instance.
        let key = ProcessKey::new(0, 12_345);
        assert!(resolve(&IdentityQuery::Process(key), &cache, &services, &ImageBook::new()).is_none());
        book.record(key, &exe, 4);
        let found = resolve(&IdentityQuery::Process(key), &cache, &services, &book).expect("from the book");
        assert_eq!(found.process, Some(key));
        assert_eq!(found.session, Some(4));
        assert!(found.app.sha256.is_some());
        assert_eq!(found.user_sid, None);
    }

    #[test]
    fn service_names_are_joined_and_capped() {
        assert_eq!(join_service_names(&[]), None);
        assert_eq!(join_service_names(&["a".into()]), Some("a".into()));
        let many: Vec<String> = (0..10).map(|i| format!("s{i}")).collect();
        assert_eq!(join_service_names(&many), Some("s0,s1,s2,s3,s4,s5,s6,s7,...".into()));
    }

    #[test]
    fn files_have_an_age_only_when_their_metadata_can_be_read() {
        let exe = std::env::current_exe().expect("test binary path");
        let age = file_age_days(&exe.to_string_lossy(), SystemTime::now());
        assert!(age.is_some_and(|days| days < 36_500), "the test binary has an age");
        assert_eq!(file_age_days(r"C:\does\not\exist", SystemTime::now()), None);
    }

    #[test]
    fn the_own_process_resolves_exactly_and_a_wrong_creation_time_does_not() {
        let own = r13_etw::canary::current_process_key().expect("own key");
        let cache = IdentityCache::new();
        let services = ServiceMap::default();
        let book = ImageBook::new();
        let resolution = resolve(&IdentityQuery::Process(own), &cache, &services, &book).expect("own process resolves");
        assert_eq!(resolution.process, Some(own));
        assert!(resolution.app.sha256.is_some());
        let wrong = ProcessKey::new(own.pid, own.created.wrapping_add(1));
        assert!(resolve(&IdentityQuery::Process(wrong), &cache, &services, &book).is_none());
        let weak = resolve(&IdentityQuery::Process(ProcessKey::weak(own.pid)), &cache, &services, &book);
        assert_eq!(weak.and_then(|r| r.process), Some(own), "a weak query names the live instance");
    }
}
