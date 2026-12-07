//! Adapter for the `Microsoft-Windows-Kernel-Process` provider: process
//! starts, exits and the processes that were already running.
//!
//! # What the provider reports (verified on Windows 11 25H2, build 26200.9974)
//!
//! With keyword `WINEVENT_KEYWORD_PROCESS` (0x10):
//!
//! | id | meaning | fields used here |
//! |---|---|---|
//! | 1 | `ProcessStart` | `ProcessID`, `CreateTime`, `ParentProcessID`, `SessionID`, `ImageName`; optional `ProcessSequenceNumber`, `ParentProcessSequenceNumber`; the header PID |
//! | 2 | `ProcessStop` | `ProcessID`, `CreateTime`, `ExitCode` |
//! | 15 | `ProcessRundown` (a process that already existed) | `ProcessID`, `CreateTime`, `ParentProcessID`, `SessionID`, `ImageName`; optional `ProcessSequenceNumber`, `ParentProcessSequenceNumber` |
//!
//! The provider does not send rundown events merely because it was enabled
//! (none arrived); it sends one per running process when asked through
//! [`crate::TraceSession::capture_state`] (424 arrived on the development
//! machine).
//!
//! # Translation rules
//!
//! 1. **1** → `ProcessStarted { process, parent, creator, image, session }`
//!    with `process = (ProcessID, CreateTime)`, `image = ImageName` exactly as
//!    reported (an NT device path such as
//!    `\Device\HarddiskVolume3\Windows\System32\cmd.exe`) and
//!    `session = SessionID`. `parent` and `creator` are resolved as described
//!    below. The process is then remembered in both tables.
//! 2. **2** → `ProcessExited { process, exit_code: Some(ExitCode) }` with
//!    `process = (ProcessID, CreateTime)`. The process leaves the table of
//!    running processes (rule *Creator identity*); it stays in the table used
//!    for parents.
//! 3. **15** → `ProcessSeen { process, parent, image, session }`, built from
//!    the same fields as a start. It says "this process was running when
//!    observation began", not "it started now". The process is remembered in
//!    both tables.
//!
//! **Parent identity.** The payload names the parent by PID and, from event
//! version 3 on (rundown: version 1 on), by `ParentProcessSequenceNumber`, a
//! number the kernel gives each process once per boot. It does not carry the
//! parent's creation time, so by itself it gives only a weak key. The adapter
//! therefore remembers `ProcessSequenceNumber → (ProcessID, CreateTime)` for
//! every start and rundown event it sees (at most [`MAX_KNOWN_PROCESSES`],
//! oldest forgotten first). `parent` is then:
//!
//! * `None` when `ParentProcessID` is 0;
//! * the remembered exact key when the payload has a
//!   `ParentProcessSequenceNumber` that the adapter knows *and* the remembered
//!   PID equals `ParentProcessID`;
//! * otherwise the weak key of `ParentProcessID`.
//!
//! **Creator identity.** `ParentProcessID` is what the creator declared; a
//! creator can name another process as parent. The process that actually made
//! the call is the one in whose context the kernel logged the start event:
//! the event header's PID (seen live: for a plain `CreateProcess` it equals
//! the parent). The header has no creation time, so the adapter keeps a
//! second table, `PID → (ProcessID, CreateTime)` of the processes it believes
//! to be running: filled by start and rundown events, emptied by stop events
//! (at most [`MAX_KNOWN_PROCESSES`], oldest forgotten first). `creator` is
//! then:
//!
//! * `None` when the header PID is 0 or `0xFFFF_FFFF` (no process context is
//!   known);
//! * the exact key from the table when the header PID is in it;
//! * otherwise the weak key of the header PID.
//!
//! # What the result does not prove, and limits
//!
//! * A parent or creator that started before the session did is exact only
//!   if a rundown event for it was received *earlier*: call `capture_state`
//!   after enabling the provider and before relying on either. Rundown events
//!   come in the kernel's order, so the parent of a `ProcessSeen` is weak
//!   when the parent's own rundown event comes later. Such a weak parent
//!   stays weak: the service strengthens the *subject* of an observation
//!   from its process table, not the parent or the creator of a process
//!   record (resolving them is on the roadmap).
//! * The creator table is keyed by PID. It names the right instance as long
//!   as no event was lost: a stop event removes the entry, the next start
//!   with the same PID replaces it, and a creator is by definition running
//!   when its child starts. After lost events an entry can be stale; check
//!   the session's loss counters before trusting exact creators.
//! * `creator` is the process whose thread called the kernel. A program that
//!   injects a thread into another process and creates a child from there
//!   appears as that other process.
//! * `ProcessSeen` carries no creator: the rundown event is logged by
//!   whoever asked for the rundown.
//! * Seen live on build 26200.9974: `ProcessStart` version 4 (header PID =
//!   the creating process), `ProcessStop` version 2 (header PID = the exiting
//!   process) and `ProcessRundown`. Older versions without the
//!   sequence-number fields are handled by the rules above but were
//!   exercised with synthetic events only.
//! * Sequence numbers are unique within one boot; an adapter must not be kept
//!   across a reboot (it cannot be: sessions do not survive one).
//! * Thread, image-load and job events of this provider are not translated.

use r13_model::{ObservationKind, ProcessKey};

use crate::adapter::{AdapterError, Expect};
use crate::fifo::FifoMap;
use crate::tdh::{Decoder, Fields};
use crate::{Guid, RawEvent};

/// `Microsoft-Windows-Kernel-Process` provider GUID: `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
pub const PROVIDER: Guid = Guid::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716);

/// Keyword `WINEVENT_KEYWORD_PROCESS`: process start, stop and rundown events.
pub const KEYWORD_PROCESS: u64 = 0x10;

/// Level at which the events below are logged (informational).
pub const LEVEL: u8 = 4;

/// `ProcessStart`.
pub const EVENT_PROCESS_START: u16 = 1;
/// `ProcessStop`.
pub const EVENT_PROCESS_STOP: u16 = 2;
/// `ProcessRundown`: a process that was already running.
pub const EVENT_PROCESS_RUNDOWN: u16 = 15;

/// Every event id this adapter looks at (suitable as an event-id filter).
pub const EVENT_IDS: [u16; 3] = [EVENT_PROCESS_START, EVENT_PROCESS_STOP, EVENT_PROCESS_RUNDOWN];

/// Largest number of process identities remembered in each of the two
/// tables (parents by sequence number, running processes by PID). A full
/// table forgets its oldest entry; the affected parent or creator is then
/// reported with a weak key.
pub const MAX_KNOWN_PROCESSES: usize = 8192;

/// Header PID values that name no process.
const NO_PROCESS: [u32; 2] = [0, u32::MAX];

/// Translates Kernel-Process events into observations. Holds the schema cache
/// and the tables used to resolve parents and creators; keep one per session.
#[derive(Debug)]
pub struct KernelProcessAdapter {
    decoder: Decoder,
    /// `ProcessSequenceNumber` → identity, for parents.
    known: FifoMap<u64, ProcessKey>,
    /// PID → identity of the process believed to be running, for creators.
    running: FifoMap<u32, ProcessKey>,
}

impl Default for KernelProcessAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelProcessAdapter {
    /// A new adapter with empty caches.
    pub fn new() -> Self {
        Self::with_decoder(Decoder::new())
    }

    /// A new adapter that decodes with the given decoder (for tests and offline replays).
    pub fn with_decoder(decoder: Decoder) -> Self {
        Self { decoder, known: FifoMap::new(MAX_KNOWN_PROCESSES), running: FifoMap::new(MAX_KNOWN_PROCESSES) }
    }

    /// Number of process identities currently remembered for parent resolution.
    pub fn known_processes(&self) -> usize {
        self.known.len()
    }

    /// Number of processes currently believed to be running (creator resolution).
    pub fn running_processes(&self) -> usize {
        self.running.len()
    }

    /// Translates one event (module documentation, *Translation rules*).
    ///
    /// Returns `Ok(None)` for events of other providers and for ids not in
    /// [`EVENT_IDS`].
    pub fn translate(&mut self, event: &RawEvent<'_>) -> Result<Option<ObservationKind>, AdapterError> {
        if event.provider() != PROVIDER || !EVENT_IDS.contains(&event.id()) {
            return Ok(None);
        }
        let fields =
            self.decoder.decode(event).map_err(|error| AdapterError::Decode { event_id: event.id(), error })?;
        self.translate_fields(event.id(), event.pid(), &fields)
    }

    /// The part of [`KernelProcessAdapter::translate`] after decoding: from an
    /// event id, the header PID and decoded fields to an observation,
    /// updating the two tables.
    pub fn translate_fields(
        &mut self,
        event_id: u16,
        header_pid: u32,
        fields: &Fields,
    ) -> Result<Option<ObservationKind>, AdapterError> {
        let e = Expect { event_id, fields };
        match event_id {
            EVENT_PROCESS_START | EVENT_PROCESS_RUNDOWN => {
                let process = ProcessKey::new(e.u32("ProcessID")?, e.filetime("CreateTime")?);
                let parent_pid = e.u32("ParentProcessID")?;
                let session = e.u32("SessionID")?;
                let image = e.str("ImageName")?.to_string();
                let parent_sequence = if e.has("ParentProcessSequenceNumber") {
                    Some(e.u64("ParentProcessSequenceNumber")?)
                } else {
                    None
                };
                let sequence =
                    if e.has("ProcessSequenceNumber") { Some(e.u64("ProcessSequenceNumber")?) } else { None };
                // Every field has been checked: only now are the tables touched.
                let parent = self.resolve_parent(parent_pid, parent_sequence);
                let creator = self.resolve_creator(header_pid);
                self.remember(sequence, process);
                Ok(Some(if event_id == EVENT_PROCESS_START {
                    ObservationKind::ProcessStarted { process, parent, creator, image, session }
                } else {
                    ObservationKind::ProcessSeen { process, parent, image, session }
                }))
            }
            EVENT_PROCESS_STOP => {
                let process = ProcessKey::new(e.u32("ProcessID")?, e.filetime("CreateTime")?);
                let exit_code = e.u32("ExitCode")?;
                // Only the instance that exited leaves the table: a stale stop
                // event must not remove a newer process with the same PID.
                if self.running.get(&process.pid) == Some(&process) {
                    self.running.remove(&process.pid);
                }
                Ok(Some(ObservationKind::ProcessExited { process, exit_code: Some(exit_code) }))
            }
            _ => Ok(None),
        }
    }

    /// Stores an exact identity in the table of running processes and, when
    /// the payload had a sequence number, in the table used for parents.
    fn remember(&mut self, sequence: Option<u64>, process: ProcessKey) {
        if !process.is_exact() {
            return;
        }
        if let Some(sequence) = sequence {
            self.known.insert(sequence, process);
        }
        self.running.insert(process.pid, process);
    }

    fn resolve_parent(&self, parent_pid: u32, parent_sequence: Option<u64>) -> Option<ProcessKey> {
        if parent_pid == 0 {
            return None;
        }
        let exact = parent_sequence.and_then(|sequence| self.known.get(&sequence)).filter(|key| key.pid == parent_pid);
        Some(exact.copied().unwrap_or(ProcessKey::weak(parent_pid)))
    }

    fn resolve_creator(&self, header_pid: u32) -> Option<ProcessKey> {
        if NO_PROCESS.contains(&header_pid) {
            return None;
        }
        Some(self.running.get(&header_pid).copied().unwrap_or(ProcessKey::weak(header_pid)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test_support::header;
    use crate::tdh::payload_support::Payload;
    use crate::tdh::{DecodeError, FieldError, InType, SchemaBuilder, Value};

    const T1: u64 = 134_000_000_000_000_000;
    const T2: u64 = 134_000_000_100_000_000;
    const T3: u64 = 134_000_000_200_000_000;
    const IMAGE: &str = "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe";

    #[test]
    fn constants_match_the_manifest() {
        assert_eq!(PROVIDER.to_string(), "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
        assert_eq!(KEYWORD_PROCESS, 0x10);
        assert_eq!(EVENT_IDS, [1, 2, 15]);
    }

    /// Fields of a version 3/4 start event (or a version 1/2 rundown event).
    fn start_fields(pid: u32, sequence: u64, created: u64, parent_pid: u32, parent_sequence: u64) -> Fields {
        Fields::from_pairs([
            ("ProcessID", Value::U32(pid)),
            ("ProcessSequenceNumber", Value::U64(sequence)),
            ("CreateTime", Value::FileTime(created)),
            ("ParentProcessID", Value::U32(parent_pid)),
            ("ParentProcessSequenceNumber", Value::U64(parent_sequence)),
            ("SessionID", Value::U32(1)),
            ("Flags", Value::U32(0)),
            ("ImageName", Value::WideString(IMAGE.into())),
        ])
    }

    /// Fields of a version 0 start event: no sequence numbers.
    fn old_start_fields(pid: u32, created: u64, parent_pid: u32) -> Fields {
        Fields::from_pairs([
            ("ProcessID", Value::U32(pid)),
            ("CreateTime", Value::FileTime(created)),
            ("ParentProcessID", Value::U32(parent_pid)),
            ("SessionID", Value::U32(2)),
            ("ImageName", Value::WideString(IMAGE.into())),
        ])
    }

    fn stop_fields(pid: u32, created: u64, exit_code: u32) -> Fields {
        Fields::from_pairs([
            ("ProcessID", Value::U32(pid)),
            ("CreateTime", Value::FileTime(created)),
            ("ExitTime", Value::FileTime(created + 10)),
            ("ExitCode", Value::U32(exit_code)),
        ])
    }

    #[test]
    fn start_with_unknown_parent_and_creator_gives_weak_keys() {
        let mut adapter = KernelProcessAdapter::new();
        assert_eq!(
            adapter.translate_fields(1, 400, &start_fields(500, 9001, T2, 400, 9000)),
            Ok(Some(ObservationKind::ProcessStarted {
                process: ProcessKey::new(500, T2),
                parent: Some(ProcessKey::weak(400)),
                creator: Some(ProcessKey::weak(400)),
                image: IMAGE.into(),
                session: 1,
            }))
        );
        assert_eq!((adapter.known_processes(), adapter.running_processes()), (1, 1));
    }

    #[test]
    fn parent_and_creator_seen_starting_become_exact() {
        let mut adapter = KernelProcessAdapter::new();
        adapter.translate_fields(1, 4, &start_fields(400, 9000, T1, 4, 1)).unwrap();
        let child = adapter.translate_fields(1, 400, &start_fields(500, 9001, T2, 400, 9000)).unwrap().unwrap();
        let exact = ProcessKey::new(400, T1);
        assert!(
            matches!(child, ObservationKind::ProcessStarted { parent: Some(p), creator: Some(c), .. } if p == exact && c == exact)
        );
    }

    #[test]
    fn rundown_is_reported_as_process_seen_and_fills_both_tables() {
        let mut adapter = KernelProcessAdapter::new();
        // The header PID of a rundown event (whoever asked for the rundown) is not part of the result.
        let seen = adapter.translate_fields(15, 77777, &start_fields(400, 9000, T1, 4, 1));
        assert_eq!(
            seen,
            Ok(Some(ObservationKind::ProcessSeen {
                process: ProcessKey::new(400, T1),
                parent: Some(ProcessKey::weak(4)),
                image: IMAGE.into(),
                session: 1,
            }))
        );
        assert_eq!(seen.unwrap().unwrap().subject(), Some(ProcessKey::new(400, T1)));
        assert_eq!((adapter.known_processes(), adapter.running_processes()), (1, 1));
        // A process started later by the one seen in the rundown has an exact parent and creator.
        let child = adapter.translate_fields(1, 400, &start_fields(500, 9001, T2, 400, 9000)).unwrap().unwrap();
        let exact = ProcessKey::new(400, T1);
        assert!(
            matches!(child, ObservationKind::ProcessStarted { parent: Some(p), creator: Some(c), .. } if p == exact && c == exact)
        );
    }

    #[test]
    fn rundown_parent_is_exact_only_when_the_parent_was_seen_first() {
        let mut adapter = KernelProcessAdapter::new();
        // Child first: the parent is not known yet.
        let child = adapter.translate_fields(15, 1, &start_fields(500, 9001, T2, 400, 9000)).unwrap().unwrap();
        assert!(matches!(child, ObservationKind::ProcessSeen { parent: Some(p), .. } if p == ProcessKey::weak(400)));
        // Parent first: exact.
        let mut adapter = KernelProcessAdapter::new();
        adapter.translate_fields(15, 1, &start_fields(400, 9000, T1, 4, 1)).unwrap();
        let child = adapter.translate_fields(15, 1, &start_fields(500, 9001, T2, 400, 9000)).unwrap().unwrap();
        assert!(matches!(child, ObservationKind::ProcessSeen { parent: Some(p), .. } if p == ProcessKey::new(400, T1)));
        // A rundown event of the old layout (no sequence numbers) still translates.
        let old = adapter.translate_fields(15, 1, &old_start_fields(600, T2, 400)).unwrap().unwrap();
        assert!(
            matches!(old, ObservationKind::ProcessSeen { parent: Some(p), session: 2, .. } if p == ProcessKey::weak(400))
        );
    }

    #[test]
    fn creator_differs_from_the_declared_parent() {
        // Process 700 creates a child and declares 400 as its parent
        // (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS): the header PID is 700.
        let mut adapter = KernelProcessAdapter::new();
        adapter.translate_fields(15, 1, &start_fields(400, 9000, T1, 4, 1)).unwrap();
        adapter.translate_fields(15, 1, &start_fields(700, 9002, T2, 4, 1)).unwrap();
        let child = adapter.translate_fields(1, 700, &start_fields(500, 9003, T3, 400, 9000)).unwrap().unwrap();
        assert_eq!(
            child,
            ObservationKind::ProcessStarted {
                process: ProcessKey::new(500, T3),
                parent: Some(ProcessKey::new(400, T1)),
                creator: Some(ProcessKey::new(700, T2)),
                image: IMAGE.into(),
                session: 1,
            }
        );
    }

    #[test]
    fn creator_is_none_without_a_process_context() {
        let mut adapter = KernelProcessAdapter::new();
        for header_pid in [0, u32::MAX] {
            let got =
                adapter.translate_fields(1, header_pid, &start_fields(500, 9001, T2, 400, 9000)).unwrap().unwrap();
            assert!(
                matches!(got, ObservationKind::ProcessStarted { creator: None, .. }),
                "header PID {header_pid}: {got:?}"
            );
        }
    }

    #[test]
    fn an_exited_creator_is_no_longer_exact_and_pid_reuse_is_not_confused() {
        let mut adapter = KernelProcessAdapter::new();
        adapter.translate_fields(1, 4, &start_fields(400, 9000, T1, 4, 1)).unwrap();
        assert_eq!(adapter.running_processes(), 1);
        // A stop event for another instance with the same PID does not remove the running one.
        adapter.translate_fields(2, 400, &stop_fields(400, T1 - 5, 0)).unwrap();
        assert_eq!(adapter.running_processes(), 1);
        // The real stop does.
        adapter.translate_fields(2, 400, &stop_fields(400, T1, 0)).unwrap();
        assert_eq!(adapter.running_processes(), 0);
        // PID 400 is now somebody the adapter never saw start: weak, not the old instance.
        let child = adapter.translate_fields(1, 400, &start_fields(500, 9501, T2, 400, 9500)).unwrap().unwrap();
        assert!(
            matches!(child, ObservationKind::ProcessStarted { creator: Some(c), .. } if c == ProcessKey::weak(400))
        );
        // The PID is reused by a process the adapter does see: its children get the new instance.
        adapter.translate_fields(1, 4, &start_fields(400, 9600, T3, 4, 1)).unwrap();
        let child = adapter.translate_fields(1, 400, &start_fields(501, 9601, T3 + 1, 400, 9600)).unwrap().unwrap();
        assert!(
            matches!(child, ObservationKind::ProcessStarted { creator: Some(c), .. } if c == ProcessKey::new(400, T3))
        );
        // The exited parent stays resolvable by sequence number (a parent may exit before its child is reported).
        let orphan = adapter.translate_fields(1, 4, &start_fields(502, 9602, T3 + 2, 400, 9000)).unwrap().unwrap();
        assert!(
            matches!(orphan, ObservationKind::ProcessStarted { parent: Some(p), .. } if p == ProcessKey::new(400, T1))
        );
    }

    #[test]
    fn sequence_number_with_a_different_pid_is_not_trusted() {
        // The remembered process for sequence 9000 has PID 400; a start event
        // that pairs that sequence number with another parent PID is inconsistent.
        let mut adapter = KernelProcessAdapter::new();
        adapter.translate_fields(1, 4, &start_fields(400, 9000, T1, 4, 1)).unwrap();
        let child = adapter.translate_fields(1, 777, &start_fields(500, 9001, T2, 777, 9000)).unwrap().unwrap();
        assert!(matches!(child, ObservationKind::ProcessStarted { parent: Some(p), .. } if p == ProcessKey::weak(777)));
    }

    #[test]
    fn reused_parent_pid_is_not_confused_with_the_old_instance() {
        // PID 400 existed (sequence 9000), exited, and the PID was reused by a
        // process the adapter never saw (sequence 9500). The child must not be
        // attributed to the old instance.
        let mut adapter = KernelProcessAdapter::new();
        adapter.translate_fields(1, 4, &start_fields(400, 9000, T1, 4, 1)).unwrap();
        let child = adapter.translate_fields(1, 4, &start_fields(500, 9501, T2, 400, 9500)).unwrap().unwrap();
        assert!(matches!(child, ObservationKind::ProcessStarted { parent: Some(p), .. } if p == ProcessKey::weak(400)));
    }

    #[test]
    fn parent_pid_zero_means_no_parent() {
        let mut adapter = KernelProcessAdapter::new();
        let got = adapter.translate_fields(1, 4, &start_fields(4, 1, T1, 0, 0)).unwrap().unwrap();
        assert!(matches!(got, ObservationKind::ProcessStarted { parent: None, .. }));
    }

    #[test]
    fn old_schema_without_sequence_numbers_still_translates() {
        let mut adapter = KernelProcessAdapter::new();
        assert_eq!(
            adapter.translate_fields(1, 400, &old_start_fields(500, T2, 400)),
            Ok(Some(ObservationKind::ProcessStarted {
                process: ProcessKey::new(500, T2),
                parent: Some(ProcessKey::weak(400)),
                creator: Some(ProcessKey::weak(400)),
                image: IMAGE.into(),
                session: 2,
            }))
        );
        assert_eq!(adapter.known_processes(), 0, "a parent cannot be remembered without a sequence number");
        // The creator table needs only the PID and the creation time.
        assert_eq!(adapter.running_processes(), 1);
        let child = adapter.translate_fields(1, 500, &old_start_fields(501, T3, 500)).unwrap().unwrap();
        assert!(matches!(
            child,
            ObservationKind::ProcessStarted { parent: Some(p), creator: Some(c), .. }
                if p == ProcessKey::weak(500) && c == ProcessKey::new(500, T2)
        ));
    }

    #[test]
    fn exit_carries_the_exit_code() {
        let mut adapter = KernelProcessAdapter::new();
        let fields = Fields::from_pairs([
            ("ProcessID", Value::U32(500)),
            ("ProcessSequenceNumber", Value::U64(9001)),
            ("CreateTime", Value::FileTime(T2)),
            ("ExitTime", Value::FileTime(T2 + 10)),
            ("ExitCode", Value::U32(0xC000_013A)),
            ("ImageName", Value::AnsiString("cmd.exe".into())),
        ]);
        assert_eq!(
            adapter.translate_fields(2, 500, &fields),
            Ok(Some(ObservationKind::ProcessExited {
                process: ProcessKey::new(500, T2),
                exit_code: Some(0xC000_013A)
            }))
        );
    }

    #[test]
    fn missing_and_mistyped_fields_are_mismatches() {
        let mut adapter = KernelProcessAdapter::new();
        for id in [1u16, 15] {
            for missing in ["ProcessID", "CreateTime", "ParentProcessID", "SessionID", "ImageName"] {
                let full = start_fields(500, 9001, T2, 400, 9000);
                let without =
                    Fields::from_pairs(full.iter().filter(|(name, _)| *name != missing).map(|(n, v)| (n, v.clone())));
                match adapter.translate_fields(id, 400, &without) {
                    Err(AdapterError::SchemaMismatch { event_id, field, cause: FieldError::Missing { .. } }) => {
                        assert_eq!((event_id, field), (id, missing));
                    }
                    other => panic!("event {id} without {missing}: {other:?}"),
                }
            }
        }
        assert_eq!(
            (adapter.known_processes(), adapter.running_processes()),
            (0, 0),
            "a rejected event must not be remembered"
        );

        let exit_without_code = Fields::from_pairs([("ProcessID", Value::U32(1)), ("CreateTime", Value::FileTime(T1))]);
        assert!(matches!(
            adapter.translate_fields(2, 1, &exit_without_code),
            Err(AdapterError::SchemaMismatch { event_id: 2, field: "ExitCode", .. })
        ));

        // A sequence number of the wrong type is a mismatch, not silently ignored.
        let mut pairs: Vec<(String, Value)> =
            start_fields(500, 9001, T2, 400, 9000).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[4].1 = Value::WideString("9000".into());
        assert!(matches!(
            adapter.translate_fields(1, 400, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch { field: "ParentProcessSequenceNumber", .. })
        ));
        let mut pairs: Vec<(String, Value)> =
            start_fields(500, 9001, T2, 400, 9000).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[1].1 = Value::WideString("9001".into());
        assert!(matches!(
            adapter.translate_fields(15, 400, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch { event_id: 15, field: "ProcessSequenceNumber", .. })
        ));
        let mut pairs: Vec<(String, Value)> =
            start_fields(500, 9001, T2, 400, 9000).iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        pairs[2].1 = Value::U64(T2);
        assert!(matches!(
            adapter.translate_fields(1, 400, &Fields::from_pairs(pairs)),
            Err(AdapterError::SchemaMismatch { field: "CreateTime", .. })
        ));
        assert_eq!((adapter.known_processes(), adapter.running_processes()), (0, 0));
    }

    #[test]
    fn a_process_without_create_time_is_not_remembered() {
        let mut adapter = KernelProcessAdapter::new();
        let got = adapter.translate_fields(1, 4, &start_fields(400, 9000, 0, 4, 1)).unwrap().unwrap();
        assert_eq!(got.subject(), Some(ProcessKey::weak(400)));
        assert_eq!((adapter.known_processes(), adapter.running_processes()), (0, 0));
    }

    #[test]
    fn known_process_tables_are_bounded_and_forget_the_oldest() {
        let mut adapter = KernelProcessAdapter::new();
        let total = MAX_KNOWN_PROCESSES as u64 + 10;
        for n in 0..total {
            adapter.translate_fields(15, 1, &start_fields(1000 + n as u32, n, T1 + n, 4, 0)).unwrap();
            assert!(adapter.known_processes() <= MAX_KNOWN_PROCESSES);
            assert!(adapter.running_processes() <= MAX_KNOWN_PROCESSES);
        }
        assert_eq!(
            (adapter.known_processes(), adapter.running_processes()),
            (MAX_KNOWN_PROCESSES, MAX_KNOWN_PROCESSES)
        );
        // Sequence 0 (PID 1000) was forgotten in both tables: its child gets a weak parent and creator.
        let child_of_oldest =
            adapter.translate_fields(1, 1000, &start_fields(5, 900_000, T2, 1000, 0)).unwrap().unwrap();
        assert!(matches!(
            child_of_oldest,
            ObservationKind::ProcessStarted { parent: Some(p), creator: Some(c), .. } if !p.is_exact() && !c.is_exact()
        ));
        // The newest is still known in both.
        let newest = total - 1;
        let newest_pid = 1000 + newest as u32;
        let child_of_newest = adapter
            .translate_fields(1, newest_pid, &start_fields(6, 900_001, T2, newest_pid, newest))
            .unwrap()
            .unwrap();
        assert!(matches!(
            child_of_newest,
            ObservationKind::ProcessStarted { parent: Some(p), creator: Some(c), .. } if p.is_exact() && c.is_exact()
        ));
    }

    #[test]
    fn unknown_ids_and_providers_translate_to_nothing() {
        let mut adapter = KernelProcessAdapter::new();
        assert_eq!(adapter.translate_fields(3, 1, &Fields::default()), Ok(None));
        let thread_start = RawEvent::synthetic(header(PROVIDER, 3, 0, 1), &[1, 2, 3]);
        assert_eq!(adapter.translate(&thread_start), Ok(None));
        let other = RawEvent::synthetic(header(Guid::from_u128(5), 1, 0, 1), &[1, 2, 3]);
        assert_eq!(adapter.translate(&other), Ok(None));
        assert_eq!(adapter.decoder.cache_stats().misses, 0);
    }

    fn seeded() -> KernelProcessAdapter {
        let mut decoder = Decoder::new();
        // ProcessStart version 3 (id 1) and ProcessRundown version 1 (id 15)
        // share this layout on build 26200.
        for (id, version) in [(1u16, 3u8), (15, 1)] {
            decoder.insert_schema(
                SchemaBuilder::new(PROVIDER, id, version)
                    .field("ProcessID", InType::UInt32)
                    .field("ProcessSequenceNumber", InType::UInt64)
                    .field("CreateTime", InType::FileTime)
                    .field("ParentProcessID", InType::UInt32)
                    .field("ParentProcessSequenceNumber", InType::UInt64)
                    .field("SessionID", InType::UInt32)
                    .field("Flags", InType::UInt32)
                    .field("ProcessTokenElevationType", InType::UInt32)
                    .field("ProcessTokenIsElevated", InType::UInt32)
                    .field("MandatoryLabel", InType::Sid)
                    .field("ImageName", InType::UnicodeString)
                    .field("ImageChecksum", InType::HexInt32)
                    .field("TimeDateStamp", InType::HexInt32)
                    .field("PackageFullName", InType::UnicodeString)
                    .field("PackageRelativeAppId", InType::UnicodeString)
                    .build()
                    .unwrap(),
            );
        }
        // ProcessStop version 2.
        decoder.insert_schema(
            SchemaBuilder::new(PROVIDER, 2, 2)
                .field("ProcessID", InType::UInt32)
                .field("ProcessSequenceNumber", InType::UInt64)
                .field("CreateTime", InType::FileTime)
                .field("ExitTime", InType::FileTime)
                .field("ExitCode", InType::UInt32)
                .field("TokenElevationType", InType::UInt32)
                .field("HandleCount", InType::UInt32)
                .field("CommitCharge", InType::UInt64)
                .field("CommitPeak", InType::UInt64)
                .field("CPUCycleCount", InType::UInt64)
                .field("ReadOperationCount", InType::UInt32)
                .field("WriteOperationCount", InType::UInt32)
                .field("ReadTransferKiloBytes", InType::UInt32)
                .field("WriteTransferKiloBytes", InType::UInt32)
                .field("HardFaultCount", InType::UInt32)
                .field("ImageName", InType::AnsiString)
                .build()
                .unwrap(),
        );
        KernelProcessAdapter::with_decoder(decoder)
    }

    /// Payload of a start (or rundown) event in the layout seeded above.
    fn start_payload(pid: u32, sequence: u64, created: u64, parent_pid: u32, parent_sequence: u64) -> Vec<u8> {
        let mut label = vec![1u8, 1, 0, 0, 0, 0, 0, 16];
        label.extend_from_slice(&12288u32.to_le_bytes());
        Payload::new()
            .u32(pid)
            .u64(sequence)
            .u64(created)
            .u32(parent_pid)
            .u64(parent_sequence)
            .u32(1)
            .u32(0)
            .u32(2)
            .u32(1)
            .bytes(&label)
            .wstr(IMAGE)
            .u32(0x0004_5678)
            .u32(0x6543_2100)
            .wstr("")
            .wstr("")
            .build()
    }

    #[test]
    fn translate_decodes_real_shaped_payloads_end_to_end() {
        let mut adapter = seeded();
        // A rundown event for the future creator; its header PID is someone else's.
        let data = start_payload(400, 9000, T1, 4, 1);
        let event = RawEvent::synthetic(header(PROVIDER, 15, 1, 31337), &data);
        assert_eq!(
            adapter.translate(&event),
            Ok(Some(ObservationKind::ProcessSeen {
                process: ProcessKey::new(400, T1),
                parent: Some(ProcessKey::weak(4)),
                image: IMAGE.into(),
                session: 1,
            }))
        );

        // The start event is logged in the context of the creator: header PID 400.
        let data = start_payload(500, 9001, T2, 400, 9000);
        let event = RawEvent::synthetic(header(PROVIDER, 1, 3, 400), &data);
        assert_eq!(
            adapter.translate(&event),
            Ok(Some(ObservationKind::ProcessStarted {
                process: ProcessKey::new(500, T2),
                parent: Some(ProcessKey::new(400, T1)),
                creator: Some(ProcessKey::new(400, T1)),
                image: IMAGE.into(),
                session: 1,
            }))
        );

        let data = Payload::new()
            .u32(500)
            .u64(9001)
            .u64(T2)
            .u64(T2 + 5_000_000)
            .u32(7)
            .u32(2)
            .u32(40)
            .u64(1 << 20)
            .u64(2 << 20)
            .u64(123_456)
            .u32(1)
            .u32(2)
            .u32(3)
            .u32(4)
            .u32(5)
            .astr("cmd.exe")
            .build();
        let event = RawEvent::synthetic(header(PROVIDER, 2, 2, 500), &data);
        assert_eq!(
            adapter.translate(&event),
            Ok(Some(ObservationKind::ProcessExited { process: ProcessKey::new(500, T2), exit_code: Some(7) }))
        );
        assert_eq!(adapter.running_processes(), 1, "the exited process left the table of running processes");
    }

    #[test]
    fn translate_reports_truncated_payloads_as_decode_errors() {
        let mut adapter = seeded();
        let full = start_payload(500, 9001, T2, 400, 9000);
        // Cuts inside the fixed part that precedes the image name (the SID occupies bytes 48..60).
        for (id, version) in [(1u16, 3u8), (15, 1)] {
            for len in [0usize, 3, 4, 11, 12, 20, 36, 40, 44, 55, 59] {
                let event = RawEvent::synthetic(header(PROVIDER, id, version, 1), &full[..len]);
                assert!(
                    matches!(
                        adapter.translate(&event),
                        Err(AdapterError::Decode { event_id, error: DecodeError::Truncated { .. } }) if event_id == id
                    ),
                    "event {id} length {len}"
                );
            }
        }
        assert_eq!((adapter.known_processes(), adapter.running_processes()), (0, 0));
    }

    /// Asks TDH for the schemas registered on this machine and checks that
    /// every version of the three events has the fields the adapter needs.
    /// Needs no elevation, but depends on the Windows build (written for 26200).
    #[test]
    #[ignore = "depends on the Windows build: reads the Kernel-Process manifest registered on this machine"]
    fn live_registered_schemas_have_the_fields_the_adapter_needs() {
        /// Required fields of one event: name and input type.
        type Required = &'static [(&'static str, InType)];
        let start: Required = &[
            ("ProcessID", InType::UInt32),
            ("CreateTime", InType::FileTime),
            ("ParentProcessID", InType::UInt32),
            ("SessionID", InType::UInt32),
            ("ImageName", InType::UnicodeString),
        ];
        let stop: Required =
            &[("ProcessID", InType::UInt32), ("CreateTime", InType::FileTime), ("ExitCode", InType::UInt32)];
        let sequence: Required =
            &[("ProcessSequenceNumber", InType::UInt64), ("ParentProcessSequenceNumber", InType::UInt64)];
        // (event id, versions registered on build 26200, first version with sequence numbers)
        let events: [(u16, std::ops::RangeInclusive<u8>, Required, Option<u8>); 3] =
            [(1, 0..=4, start, Some(3)), (2, 0..=2, stop, None), (15, 0..=2, start, Some(1))];
        let mut decoder = Decoder::new();
        for (id, versions, required, sequence_from) in events {
            for version in versions {
                let event = RawEvent::synthetic(header(PROVIDER, id, version, 1), &[]);
                let schema = decoder.schema(&event).unwrap_or_else(|e| panic!("event {id} version {version}: {e}"));
                let with_sequence = sequence_from.is_some_and(|from| version >= from);
                let wanted = required.iter().chain(if with_sequence { sequence.iter() } else { [].iter() });
                for (name, in_type) in wanted {
                    let field = schema
                        .field(name)
                        .unwrap_or_else(|| panic!("event {id} version {version}: field {name} missing"));
                    assert_eq!(field.in_type, Some(*in_type), "event {id} version {version} field {name}");
                }
            }
        }
    }
}
