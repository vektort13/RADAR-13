//! The engine's net-event keywords, and the one system-wide setting RADAR-13
//! may change: the port-scanning drop keyword.
//!
//! # The option
//!
//! `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` is an option of the Base
//! Filtering Engine (BFE): a `u32` bit mask of optional classes of net
//! events the engine records *in addition to* the ones it always records.
//! The bits, with the values of the Windows SDK header `fwpmtypes.h` (as
//! mirrored by the `windows` crate 0.62):
//!
//! | bit | SDK name | events |
//! |---|---|---|
//! | `0x01` | `FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST` | inbound multicast drops |
//! | `0x02` | `FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST` | inbound broadcast drops |
//! | `0x04` | `FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP` | app-container capability drops |
//! | `0x08` | `FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW` | app-container capability allows |
//! | `0x10` | `FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW` | classify allows |
//! | `0x20` | `FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP` | port-scanning prevention drops |
//!
//! Microsoft's reference for `FwpmEngineSetOption0`
//! (learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginesetoption0,
//! read 2026-12-06) documents only `0x01` and `0x02` and says: "If newValue
//! is 0 the collection of inbound multicast and broadcast events is
//! disabled. This is the default setting." No page of Microsoft Learn
//! documents `0x20`; the name and value come from the SDK header only. The
//! sample "Preventing Port Scanning"
//! (learn.microsoft.com/windows/win32/fwp/preventing-port-scanning, read
//! 2026-12-06) shows what such a prevention consists of (blocking outbound
//! ICMP "destination unreachable", and silent-drop callouts at the inbound
//! transport discard layers) but says nothing about events. What the bit
//! does is therefore **measured**, not documented; see *What the bit makes
//! the engine report* below.
//!
//! # A setting of the whole computer
//!
//! The option belongs to the engine, not to an engine session:
//!
//! * it applies to every net-event consumer on the machine (other security
//!   products, `netsh wfp show netevents`, anything that subscribes), not
//!   only to RADAR-13;
//! * it is **not** tied to the session or the process that wrote it.
//!   Measured on Windows 11 build 26200.9974 with
//!   `examples/wfp_inbound_watch.rs`: after the writing session was closed,
//!   a fresh session read the new value, and so did new processes about six
//!   and ten minutes later;
//! * Microsoft documents for the same function: "Network event collection
//!   settings persist across reboots." A restart of the BFE service and a
//!   reboot were **not** performed in the lab (that would disturb the owner's
//!   computer), so persistence across them rests on that sentence only.
//!
//! RADAR-13 changes the option **only on an explicit request** of the user
//! (the service's control command `scan-events enable|disable`). Nothing in
//! this crate calls [`Engine::set_port_scan_drop_events`] by itself, and the
//! service never calls it at start or stop. Before switching the bit on, the
//! caller must keep the value found (the "original"), so that switching off
//! later restores exactly what the computer had; this crate does not store
//! anything.
//!
//! # What the bit makes the engine report
//!
//! Measured on build 26200.9974 with `examples/wfp_inbound_watch.rs`, all on
//! one day: passive watches of 2 × 120 s with the keywords as found, `0`;
//! then four with the bit set: 300 s and 180 s while the experiment set it,
//! and two of 300 s after the owner decided to keep it on. Where each number
//! below is kept, in `lab/results/26200.9974/wfp-inbound-watch.json`: the
//! latest watch (2026-12-06T13:26:59Z) is the file's own
//! (`b_port_scanning_bit_set`, `counts`); the three earlier bit-on watches
//! are under `earlier_bit_on_runs` (by `measured_utc`: 09:29:35Z for 300 s,
//! 09:36:02Z for 180 s, 12:42:26Z for 300 s), each with its drops by origin,
//! direction and protocol, its distinct inbound unicast remotes by scope
//! and its detector alerts; the bit-clear watches are under
//! `bit_off_measurement`.
//!
//! 1. With the bit set the engine records a classify-drop net event
//!    (`FWPM_NET_EVENT_TYPE_CLASSIFY_DROP`) for every packet that the
//!    built-in port-scanning prevention drops **silently** at the inbound
//!    transport discard layers: a TCP or UDP packet for which no socket
//!    exists, dropped without the TCP reset or ICMP error that would answer
//!    it. The existing subscription without an enumeration template receives
//!    them as [`crate::NetDrop`]s; no other event type appeared (every one of
//!    the 249, 173, 165 and 388 events of the four watches was a classify
//!    drop). Measured: 223 such drops in the first 300 s (204 TCP, 19 UDP;
//!    69 distinct inbound unicast remotes, all on the internet), 140 in
//!    180 s, then 147 and 356 in the two later watches of 300 s. With the
//!    keywords as found: none in 2 × 120 s.
//! 2. Drops by the same filters at the outbound ICMP-error layers (an ICMP
//!    "destination unreachable" that was not sent) were reported **in both
//!    states** (2 and 4 per 120 s with the bit clear; 7, 2, 8 and 16 in the
//!    four watches with it set): the bit does not govern them.
//! 3. Ordinary drops of other filters (in the lab: inbound UDP and ICMP from
//!    the internet refused at the ALE receive/accept layer, each naming an
//!    application) were reported in both states, 5 to 26 per watch.
//!
//! How the drops are recognised, and their exact shape, is in the
//! [`crate::inbound`] module. Without the bit the silent drops still happen;
//! they are only unreported.
//!
//! # Cost
//!
//! One event per silently dropped packet, recorded by the engine and
//! delivered to every subscriber. On the lab computer (directly reachable
//! from the internet) that was 0.5 to 1.2 such drops per second (223 in
//! 300 s, 140 in 180 s, 147 and 356 in two later watches of 300 s), delivered
//! about 0.8 s after the drop (mean 0.74 to 0.85 s per watch; at most
//! 1.02 s). The
//! rate depends entirely on how much unsolicited traffic reaches the
//! computer: behind a NAT router it is expected to be far lower, on a
//! public address under attack far higher. The engine keeps recent net
//! events in a store of limited size (an inference from
//! `netsh wfp show netevents`, which shows only recent events; the size was
//! not measured): more recorded events push older events of other kinds out
//! of that store sooner, **for every consumer on the computer** (other
//! security products, administrators using `netsh`), not only for RADAR-13.
//!
//! # Changing the bit ([`Engine::set_port_scan_drop_events`])
//!
//! Microsoft documents that `FwpmEngineSetOption0` "cannot be called from
//! within a dynamic session. It will fail with
//! FWP_E_DYNAMIC_SESSION_IN_PROGRESS", and that it "cannot be called from
//! within a transaction". Every [`Engine`] is a dynamic session, so the
//! write goes through a second session that this module opens **without**
//! `FWPM_SESSION_FLAG_DYNAMIC`, uses for exactly one `FwpmEngineSetOption0`
//! call and closes again. Its handle never leaves the private function that
//! opens it; no object can be added through it. The refusal inside a dynamic
//! session was confirmed live by writing the unchanged value through an
//! [`Engine`] (ignored test `keyword_write_is_refused_in_a_dynamic_session`).
//!
//! 1. Read the keywords `K0` through the caller's [`Engine`].
//! 2. Compute the target `T`: `K0` with bit `0x20` set (`on`) or cleared
//!    (`off`); every other bit is copied from `K0` ([`port_scan_keywords`]).
//! 3. If `T == K0` nothing is written: the result is
//!    `KeywordChange { before: K0, after: K0 }`.
//! 4. Otherwise open the non-dynamic session, call `FwpmEngineSetOption0`
//!    with `T` as `FWP_UINT32`, close the session.
//! 5. Read the keywords `K1` again through the caller's [`Engine`]. If that
//!    read fails, read once more through a fresh dynamic session
//!    ([`Engine::open_dynamic`]; the caller's session may be the thing that
//!    broke). If both reads fail, fail with [`WfpError::OptionUnconfirmed`]
//!    (`before: K0`, `written: T`, `read_back`: the error of the second
//!    read): the write of step 4 **was accepted**, so the computer most
//!    likely has `T` now, but nobody saw it. The caller must not report the
//!    write as failed, and must not claim it as confirmed either.
//!    If `K1 != T`, fail with [`WfpError::OptionNotApplied`] (`expected: T`,
//!    `found: K1`); the caller must then report the value it found and not
//!    assume either state.
//! 6. Return `KeywordChange { before: K0, after: K1 }`.
//!
//! # Limits
//!
//! * **Read-modify-write without a lock.** The engine offers no transaction
//!   for options. If another program changes another keyword bit between
//!   steps 1 and 4 (a few milliseconds), step 4 writes the old value of that
//!   bit back. Step 5 detects a change made after step 4, not one made
//!   before it.
//! * **Privileges.** Writing needs `FWPM_ACTRL_WRITE` on the engine (an
//!   elevated administrator); otherwise [`WfpError::AccessDenied`].
//! * **What the bit does is not a documented contract.** It was measured on
//!   one build (26200.9974); see the [`crate::inbound`] module.

use serde::Serialize;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0, FWPM_DISPLAY_DATA0, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
    FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP, FWPM_SESSION0, FwpmEngineClose0, FwpmEngineOpen0, FwpmEngineSetOption0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{PCWSTR, PWSTR};

use crate::engine::{Engine, TXN_WAIT_TIMEOUT_MS};
use crate::error::{WfpError, check, code};
use crate::ffi::to_wide_nul;
use crate::guid::PROVIDER_NAME;

/// `FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP` (`0x20`): the only bit of the
/// engine's net-event keywords RADAR-13 may change. See the
/// [module documentation](self).
pub const PORT_SCANNING_DROP_KEYWORD: u32 = FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP;

/// Flags of the session used for one option write: **not** dynamic (the
/// engine refuses option writes in a dynamic session) and nothing else.
const OPTION_SESSION_FLAGS: u32 = 0;
const OPTION_SESSION_DESCRIPTION: &str = "RADAR-13 option write: one FwpmEngineSetOption0 call, then closed";

/// What [`Engine::set_port_scan_drop_events`] found and left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct KeywordChange {
    /// The keywords read before the change (step 1 of the
    /// [module documentation](self)).
    pub before: u32,
    /// The keywords read back after the change (step 5); equal to `before`
    /// when nothing had to be written.
    pub after: u32,
}

impl KeywordChange {
    /// Whether the value changed.
    pub fn changed(&self) -> bool {
        self.before != self.after
    }
}

/// The keywords `current` with [`PORT_SCANNING_DROP_KEYWORD`] set (`on`) or
/// cleared, every other bit unchanged (step 2 of the
/// [module documentation](self)).
pub const fn port_scan_keywords(current: u32, on: bool) -> u32 {
    if on { current | PORT_SCANNING_DROP_KEYWORD } else { current & !PORT_SCANNING_DROP_KEYWORD }
}

impl Engine {
    /// The engine's net-event keywords (`FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`),
    /// read with one engine call. Same value as
    /// [`crate::NetEventOptions::match_any_keywords`].
    pub fn net_event_keywords(&self) -> Result<u32, WfpError> {
        self.option_u32(FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS)
    }

    /// Whether [`PORT_SCANNING_DROP_KEYWORD`] is set right now. The value
    /// belongs to the engine and can be changed by any administrator at any
    /// time; the answer describes the moment of the call.
    pub fn port_scan_drop_events(&self) -> Result<bool, WfpError> {
        Ok(self.net_event_keywords()? & PORT_SCANNING_DROP_KEYWORD != 0)
    }

    /// Sets (`on`) or clears [`PORT_SCANNING_DROP_KEYWORD`] in the engine's
    /// net-event keywords, keeps every other bit, and confirms the result by
    /// reading it back.
    ///
    /// **This changes a setting of the whole computer**, which outlives this
    /// session and this process and, per Microsoft, survives a reboot. Call
    /// it only on an explicit request of the user, and keep the value found
    /// before so that it can be restored. The numbered algorithm, what the
    /// bit does, its cost and its limits are in the
    /// [module documentation](self).
    ///
    /// Nothing is written when the bit already has the requested state; the
    /// result then has `before == after`.
    ///
    /// # Errors
    /// * [`WfpError::AccessDenied`] without an elevated administrator token;
    /// * [`WfpError::OptionNotApplied`] when the value read back differs
    ///   from the one written;
    /// * [`WfpError::OptionUnconfirmed`] when the write was accepted but the
    ///   value could not be read back (step 5): the setting has most likely
    ///   changed;
    /// * [`WfpError::EngineUnavailable`] when the writing session cannot be
    ///   opened; [`WfpError::Api`] for any other failure of the write. Any
    ///   error other than the two above means that nothing was written.
    pub fn set_port_scan_drop_events(&self, on: bool) -> Result<KeywordChange, WfpError> {
        let before = self.net_event_keywords()?;
        let target = port_scan_keywords(before, on);
        if target == before {
            return Ok(KeywordChange { before, after: before });
        }
        write_keywords(target)?;
        let read_back = read_back_keywords(self.net_event_keywords(), || {
            Engine::open_dynamic().and_then(|fresh| fresh.net_event_keywords())
        });
        settle(before, target, read_back)
    }

    /// Writes `value` as the net-event keywords through *this* (dynamic)
    /// session and returns the raw result. Only for the live test that
    /// confirms the documented refusal; it is called with the value just
    /// read, so nothing changes even if the engine accepted it.
    #[cfg(test)]
    pub(crate) fn write_keywords_in_this_session(&self, value: u32) -> u32 {
        let value = uint32_value(value);
        // SAFETY: the handle is open; `value` is a fully initialised
        // FWP_UINT32 value alive for the call.
        unsafe { FwpmEngineSetOption0(self.raw_handle(), FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &value) }
    }
}

/// SDK name of the option written by this module.
const KEYWORDS_OPTION: &str = "FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS";

/// The read of step 5: `first` (through the caller's session), or, when that
/// failed, the result of `again` (through a fresh session).
fn read_back_keywords(
    first: Result<u32, WfpError>,
    again: impl FnOnce() -> Result<u32, WfpError>,
) -> Result<u32, WfpError> {
    match first {
        Ok(value) => Ok(value),
        Err(_) => again(),
    }
}

/// Steps 5 and 6 after the write of `target` over `before` was accepted.
fn settle(before: u32, target: u32, read_back: Result<u32, WfpError>) -> Result<KeywordChange, WfpError> {
    match read_back {
        Ok(after) if after == target => Ok(KeywordChange { before, after }),
        Ok(found) => Err(WfpError::OptionNotApplied { option: KEYWORDS_OPTION, expected: target, found }),
        Err(error) => Err(WfpError::OptionUnconfirmed {
            option: KEYWORDS_OPTION,
            before,
            written: target,
            read_back: Box::new(error),
        }),
    }
}

/// An `FWP_UINT32` value.
fn uint32_value(value: u32) -> FWP_VALUE0 {
    FWP_VALUE0 { r#type: FWP_UINT32, Anonymous: FWP_VALUE0_0 { uint32: value } }
}

/// Step 4: writes the keywords through a non-dynamic session opened for this
/// call only.
fn write_keywords(value: u32) -> Result<(), WfpError> {
    let session = OptionSession::open()?;
    let value = uint32_value(value);
    // SAFETY: the session handle is open (closed only when `session` drops,
    // after this call); `value` is a fully initialised FWP_UINT32 value
    // alive for the call.
    let result = unsafe { FwpmEngineSetOption0(session.handle, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &value) };
    check("FwpmEngineSetOption0", result)
}

/// A non-dynamic engine session that exists for one option write. Private:
/// its handle is never handed out, so nothing can be added through it.
struct OptionSession {
    handle: HANDLE,
}

impl OptionSession {
    fn open() -> Result<Self, WfpError> {
        const CALL: &str = "FwpmEngineOpen0";
        let mut name = to_wide_nul(PROVIDER_NAME);
        let mut description = to_wide_nul(OPTION_SESSION_DESCRIPTION);
        let session = option_session(&mut name, &mut description);
        let mut handle = HANDLE::default();
        // SAFETY: a null server name selects the local engine; `session`
        // is fully initialised and its string pointers refer to the two
        // NUL-terminated buffers above, alive for the whole call; `handle`
        // is a valid out-pointer.
        let result = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut handle) };
        match result {
            code::SUCCESS if !handle.is_invalid() => Ok(Self { handle }),
            code::SUCCESS => Err(WfpError::MalformedReply { call: CALL }),
            code::ACCESS_DENIED => Err(WfpError::AccessDenied { call: CALL }),
            other => Err(WfpError::EngineUnavailable { code: other }),
        }
    }
}

impl Drop for OptionSession {
    fn drop(&mut self) {
        // SAFETY: `handle` was returned by `FwpmEngineOpen0` and is closed
        // only here. Nothing was added through the session, so closing it
        // removes nothing; a failure leaves nothing to release.
        let _ = unsafe { FwpmEngineClose0(self.handle) };
    }
}

/// The session description of an option write.
fn option_session(name: &mut [u16], description: &mut [u16]) -> FWPM_SESSION0 {
    FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(description.as_mut_ptr()),
        },
        flags: OPTION_SESSION_FLAGS,
        txnWaitTimeoutInMSec: TXN_WAIT_TIMEOUT_MS,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW, FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP,
        FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW, FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST,
        FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST, FWPM_SESSION_FLAG_DYNAMIC,
    };

    #[test]
    fn the_keyword_bits_are_the_documented_values() {
        assert_eq!(PORT_SCANNING_DROP_KEYWORD, 0x20);
        assert_eq!(FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST, 0x01);
        assert_eq!(FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST, 0x02);
        assert_eq!(FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP, 0x04);
        assert_eq!(FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW, 0x08);
        assert_eq!(FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW, 0x10);
    }

    #[test]
    fn only_the_port_scanning_bit_ever_changes() {
        let samples = [0u32, 0x20, 0x01, 0x03, 0x1F, 0x3F, 0x23, 0xFFFF_FFFF, 0xFFFF_FFDF, 0x8000_0000, 0x40];
        for current in samples {
            for on in [true, false] {
                let target = port_scan_keywords(current, on);
                assert_eq!((target ^ current) & !PORT_SCANNING_DROP_KEYWORD, 0, "{current:#x} {on}");
                assert_eq!(
                    target & !PORT_SCANNING_DROP_KEYWORD,
                    current & !PORT_SCANNING_DROP_KEYWORD,
                    "{current:#x} {on}"
                );
                assert_eq!(target & PORT_SCANNING_DROP_KEYWORD != 0, on, "{current:#x} {on}");
            }
        }
        // The value found on the lab computer, and the round trip back to it.
        assert_eq!(port_scan_keywords(0, true), 0x20);
        assert_eq!(port_scan_keywords(port_scan_keywords(0, true), false), 0);
        assert_eq!(port_scan_keywords(0x03, true), 0x23);
        assert_eq!(port_scan_keywords(0x23, false), 0x03);
    }

    #[test]
    fn the_option_session_is_not_dynamic_and_nothing_else() {
        assert_eq!(OPTION_SESSION_FLAGS, 0);
        let mut name = to_wide_nul("n");
        let mut description = to_wide_nul("d");
        let session = option_session(&mut name, &mut description);
        assert_eq!(session.flags & FWPM_SESSION_FLAG_DYNAMIC, 0);
        assert_eq!(session.flags, 0);
        assert_eq!(session.txnWaitTimeoutInMSec, TXN_WAIT_TIMEOUT_MS);
        assert_eq!(session.processId, 0);
        assert!(session.sid.is_null());
        assert!(!session.kernelMode.as_bool());
    }

    #[test]
    fn a_failed_read_back_is_retried_once_and_then_reported_as_unconfirmed() {
        let gone = WfpError::Api { call: "FwpmEngineGetOption0", code: code::SESSION_ABORTED };
        // The first read succeeds: no second read.
        assert_eq!(read_back_keywords(Ok(0x20), || panic!("no second read")), Ok(0x20));
        // The first read fails, the second succeeds.
        assert_eq!(read_back_keywords(Err(gone.clone()), || Ok(0x20)), Ok(0x20));
        // Both fail: the second error is kept.
        let unavailable = WfpError::EngineUnavailable { code: 1753 };
        assert_eq!(read_back_keywords(Err(gone), || Err(unavailable.clone())), Err(unavailable.clone()));

        assert_eq!(settle(0, 0x20, Ok(0x20)), Ok(KeywordChange { before: 0, after: 0x20 }));
        assert_eq!(
            settle(0, 0x20, Ok(0x21)),
            Err(WfpError::OptionNotApplied { option: KEYWORDS_OPTION, expected: 0x20, found: 0x21 })
        );
        let unconfirmed = settle(0x03, 0x23, Err(unavailable.clone())).unwrap_err();
        assert_eq!(
            unconfirmed,
            WfpError::OptionUnconfirmed {
                option: KEYWORDS_OPTION,
                before: 0x03,
                written: 0x23,
                read_back: Box::new(unavailable),
            }
        );
        // The health reason is the one of the failed read.
        assert_eq!(unconfirmed.reason(), r13_model::reason::WFP_ENGINE_UNAVAILABLE);
    }

    #[test]
    fn keyword_change_reports_whether_it_changed() {
        assert!(!KeywordChange { before: 0, after: 0 }.changed());
        assert!(KeywordChange { before: 0, after: 0x20 }.changed());
        let json = serde_json::to_value(KeywordChange { before: 0, after: 0x20 }).unwrap();
        assert_eq!(json, serde_json::json!({ "before": 0, "after": 32 }));
    }
}
