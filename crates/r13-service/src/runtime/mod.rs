//! The runtime of the service: the threads, sensors, pipes and files around
//! the deterministic [`crate::core::Core`].
//!
//! The service runs in one of two flavours (see [`coordinator`], *The two
//! flavours*): the **developer console process** (`radar13-service run
//! --dev`, an elevated administrator's console) and the **installed
//! service** (`radar13-service run --service`, started by the service
//! control manager as `LocalSystem`, see [`scm`]). Both run the same core,
//! sensors and threads; they differ in account, directories, pipes and their
//! descriptors, output, the journal witness and the filtering-platform object
//! set.
//!
//! # Threads
//!
//! | thread | module | feeds the core with |
//! |---|---|---|
//! | coordinator (the main thread; the service thread of the dispatcher in the installed service) | [`coordinator`] | owns the core; consumes the bounded input channel (16 384 inputs); carries out effects |
//! | `r13-etw-clipboard`, `r13-etw-keyboard`, `r13-etw-process` | [`etw`] | one ETW session `RADAR13-<sensor>-<pid>` + consumer each; events are translated on the consumer thread and offered with `try_send` (a full channel counts as lost events of that source and never blocks ETW delivery) |
//! | `r13-wfp` | [`wfp`] | filtering-platform session (developer: dynamic; installed: persistent set): net-event subscription (dropped connections of blocked programs, source `wfp`; inbound unicast drops of other filters, source `wfp_inbound`), the blocked set, the net-event keywords every 10 s |
//! | `r13-gateways` | [`gateways`] | the default gateways (port-scan allowlist) at start and every 5 minutes |
//! | `r13-wts` | [`supervise`] | the Terminal Services session list every 2 s (on change), and at once on a session-change control of the service control manager (installed service only) |
//! | `r13-tick` | [`supervise`] | `Tick` every second |
//! | `r13-identity-*` (4) | [`identity`] | program identity (hash under the size cap, Authenticode, path class, cached by path + size + mtime), NT → Win32 path, session, user SID, service name, window visibility |
//! | `r13-canary` | [`canary`] | self-test canaries (keyboard: in-process; clipboard: a child on a private window station) |
//! | pipe accept + one reader and one writer per client | [`pipe`] | `ClientConnected`, `ClientMessage`, `ClientGone`; outbound frames go through a bounded queue per client, so a slow client never stalls the coordinator |
//! | control pipe | [`pipe`] | `<pipe>-control`: `shutdown`, `scan_events` and (installed service) `wfp_purge`; `ScanEvents` (the coordinator reads and writes the setting itself, [`system_settings`]) |
//! | `r13-scm-pulse` (installed service) | [`scm`] | nothing: advances the service control manager's checkpoint while a state is pending |
//!
//! Each sensor thread runs under a supervisor ([`supervise::supervise`]): a
//! run that ends without a stop request, or panics, is reported to the core
//! as `Failed` and restarted after a back-off of 1 s doubling to 30 s
//! (reset after 60 s of healthy running). The coordinator's watchdog
//! restarts a thread that ended altogether.
//!
//! # Output
//!
//! Machine-readable events are one JSON object per line with an `"event"`
//! field ([`emit`]): `started` (sensors that started, those that did not
//! with their reason code, the capability table, the journal's verdict, the
//! flavour), `sensors` (a change of the sensor board), `wfp_block_set`,
//! `wfp_store_drift` and `wfp_purged` (installed service), `wfp_keywords_changed`
//! (the engine's net-event keywords differ from the previous read: before and
//! after as hex), `scan_events` (the answer to a `ctl scan-events` request),
//! `wfp_closed` (with counts of other filters' drops), `stopping`, `stopped`
//! (with every counter of the inbound path, `reply_shaped` included, see
//! `coordinator`). Human-readable diagnostics are written with the `diag!`
//! macro. The developer console prints events on standard output and
//! diagnostics on standard error; the installed service writes both to its
//! log file ([`output`]). No event carries an IP address. `ctl` and
//! `verify-journal` print JSON only.
//!
//! # The one system-wide setting
//!
//! The service changes exactly one setting of the whole computer, and only on
//! `ctl scan-events enable|disable`: bit `0x20` of the filtering engine's
//! net-event keywords (see the core's `settings` module and
//! [`system_settings`]). It never changes it at start or stop, and never
//! corrects a change made by someone else; it reports it. (The installed
//! service's persistent filters are its own objects, not a setting; see
//! [`wfp`].)
//!
//! # Stop paths and what each leaves behind
//!
//! | path | journal (`ServiceStop.reason`) | ETW sessions | WFP objects |
//! |---|---|---|---|
//! | `ctl shutdown` | `ServiceStop` (`service.stop_requested`) + closing checkpoint, anchor exported | stopped by their threads, then by name | developer: dynamic session closed, filters gone; installed: persistent filters stay |
//! | Ctrl+C, Ctrl+Break, console closed (developer console) | as above with `service.stop_console` | as above | as above |
//! | `CTRL_SHUTDOWN_EVENT` (developer console; not exercised, see [`console`]) | as above with `service.stop_system_shutdown` | as above | as above |
//! | `SERVICE_CONTROL_STOP` (installed service; not exercised, see [`scm`]) | as above with `service.stop_scm` | as above | persistent filters stay |
//! | `SERVICE_CONTROL_PRESHUTDOWN` / `SHUTDOWN` (installed service; not exercised) | as above with `service.stop_system_shutdown` | as above | persistent filters stay |
//! | coordinator panic (unwinding) | `ServiceStop` (`service.stop_fatal`) + closing checkpoint, anchor exported; exit code 3 | stopped by their threads, then by name | as for `ctl shutdown` |
//! | process killed (`taskkill /F`) | nothing: next start reports the unclean stop as a gap | left running; stopped by the next start (`etw::cleanup_orphans`) | developer: removed by the system with the session; installed: persistent filters stay |
//!
//! # The installed service: what was not tested, and what differs in session 0
//!
//! Nothing of the installed flavour ran under the service control manager
//! or as `LocalSystem` on the development computer (installing a service was
//! out of bounds); its pure parts are unit-tested. Known differences:
//!
//! 1. **Sensors from session 0.** Win32k ETW events are system-wide, so the
//!    sessions should deliver the same events to a session-0 consumer; not
//!    verified. The keyboard canary (`RegisterRawInputDevices` remove) and
//!    the clipboard canary (a child that creates a private window station)
//!    were only run from an interactive session; from session 0 the
//!    clipboard canary would create its window station in the service's
//!    session, which the sensor sees as a different session.
//! 2. **The pipes under `SYSTEM`.** The installed descriptors (owner
//!    `SYSTEM`; the product pipe admits interactive users of every session,
//!    the control pipe only `SYSTEM` and Administrators) can be created by a
//!    `LocalSystem` process, or by an elevated administrator who enables
//!    `SeRestorePrivilege` (which lets a token assign any owner). The
//!    developer service does neither, so they were checked as text and by
//!    their access lists, not served.
//! 3. **Window visibility from session 0.** The identity worker answers
//!    "has a visible window" only for processes of the service's own
//!    session ([`identity`], *Limits*); for a process of any other
//!    session the answer is *unknown* (`None`), never "no visible window".
//!    The installed service runs in session 0 and users' programs run in
//!    their own sessions, so for them the fact is always unknown there. A
//!    per-session helper would be needed to know it; there is none.
//! 4. **Data under `%ProgramData%`** with the installer's access lists
//!    ([`installed`]); the service never creates those directories.

/// Writes one human-readable diagnostic line ([`output::diagnostic`]):
/// standard error in the developer console, the service log in the
/// installed service.
macro_rules! diag {
    ($($arg:tt)*) => {
        $crate::runtime::output::diagnostic(&format!($($arg)*))
    };
}

pub mod canary;
pub mod cli;
pub mod console;
pub mod coordinator;
pub mod ctl;
pub mod defense;
pub mod etw;
pub mod gateways;
pub mod identity;
pub mod installed;
pub mod output;
pub mod pipe;
pub mod scm;
pub mod store;
pub mod supervise;
pub mod system_settings;
pub mod verify;
pub mod wfp;

use std::io::Write;

/// Writes one machine-readable event line ([`output::event_line`]):
/// `fields` (an object) with `"event": event` added. A failed write is
/// ignored (a closed output must not stop the service).
pub fn emit(event: &str, fields: serde_json::Value) {
    let mut object = match fields {
        serde_json::Value::Object(map) => map,
        other => {
            let mut map = serde_json::Map::new();
            map.insert("value".into(), other);
            map
        }
    };
    object.insert("event".into(), serde_json::Value::String(event.to_string()));
    output::event_line(object);
}

/// Writes one JSON value as a line to standard output (used by `ctl` and
/// `verify-journal`). A failed write is ignored.
pub fn print_json_line(value: &impl serde::Serialize) {
    let Ok(line) = serde_json::to_string(value) else { return };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}
mod components;
