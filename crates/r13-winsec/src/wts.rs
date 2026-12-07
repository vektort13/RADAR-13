//! Terminal Services sessions: who is logged on, locally or remotely.
//!
//! # Algorithm
//!
//! [`sessions`] calls `WTSEnumerateSessionsW` on the local server and, for
//! each session, `WTSQuerySessionInformationW` for:
//!
//! | field            | information class        | derivation |
//! |------------------|--------------------------|------------|
//! | `state`          | (from the enumeration)   | `WTSActive`→`Active`, `WTSConnected`→`Connected`, `WTSDisconnected`→`Disconnected`, `WTSListen`→`Listening`, `WTSIdle`→`Idle`, everything else→`Other` |
//! | `station`        | (from the enumeration)   | window station name, e.g. `Console`, `RDP-Tcp#0`, `Services` |
//! | `remote`         | `WTSClientProtocolType`  | `0` (console) → `false`; any other value (`2` = RDP, `1` = legacy ICA) → `true` |
//! | `user`           | `WTSUserName`, `WTSDomainName` | `DOMAIN\user`, or `None` when nobody is logged on |
//! | `client_name`    | `WTSClientName`          | `None` when empty |
//! | `client_address` | `WTSClientAddress`       | text form of the IPv4/IPv6 address, `None` for other families or an all-zero address |
//!
//! All memory returned by the WTS API is released with `WTSFreeMemory`
//! through an RAII guard.
//!
//! # Limits
//!
//! * If any enumerated session's protocol cannot be queried, the whole
//!   snapshot fails. Returning a shortened successful snapshot would make
//!   the caller infer that a still-running session ended.
//! * `remote` describes the session's *protocol*. It does not detect remote
//!   control of the console session by other means (Quick Assist, VNC,
//!   third-party remote desktop tools, RDP shadowing): those run inside a
//!   console session and look local here.
//! * A listener (`Listening` state) is not a connection, whatever its
//!   `remote` flag says: the flag is the protocol type the listener reports.
//!   On the test machine the two listeners reported protocol 0 and were
//!   listed with `remote == false`; other configurations may report the RDP
//!   protocol. Use the state to tell a listener from a connection.
//! * Session 0 (station `Services`) is listed like any other session, with
//!   state `Disconnected` and no user.
//! * The IPv4 layout of `WTS_CLIENT_ADDRESS` (address at byte offset 2) and
//!   the IPv6 layout (16 raw bytes from offset 0) follow Microsoft's
//!   documentation. Neither was verified against a live RDP session.
//! * More than [`MAX_SESSIONS`] enumerated sessions is an error, never a
//!   successful truncated snapshot.
//!
//! # Reason codes
//!
//! The health of the WTS source is reported with codes of
//! [`r13_model::reason`], through [`reason_of`]: [`reason::OK`] after a
//! successful call, [`reason::WTS_OS_ERROR`] after any failure. The model has
//! one failure code for this source, so the failure is not classified
//! further; the [`WinError`] keeps the API name and the numeric code for the
//! log.

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};

use r13_model::{SessionInfo, SessionState, reason};
use windows::Win32::System::RemoteDesktop::{
    WTS_CLIENT_ADDRESS, WTS_CONNECTSTATE_CLASS, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSActive, WTSClientAddress,
    WTSClientName, WTSClientProtocolType, WTSConnected, WTSDisconnected, WTSDomainName, WTSEnumerateSessionsW,
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSIdle, WTSListen, WTSQuerySessionInformationW, WTSUserName,
};
use windows::core::PWSTR;

use crate::error::WinError;
use crate::process::session_of_pid;
use crate::util::{from_wide_until_nul, wide_ptr_to_string};

/// Most sessions [`sessions`] returns.
pub const MAX_SESSIONS: usize = 4096;

/// Address family of IPv4 in `WTS_CLIENT_ADDRESS`.
const AF_INET: u32 = 2;
/// Address family of IPv6 in `WTS_CLIENT_ADDRESS`.
const AF_INET6: u32 = 23;

/// A block returned by the WTS API, released with `WTSFreeMemory` on drop.
struct WtsMemory(*mut c_void);

impl Drop for WtsMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a WTS API that documents
            // WTSFreeMemory as its release function, and is freed only here.
            unsafe { WTSFreeMemory(self.0) };
        }
    }
}

/// Maps a WTS connection state to the model's state.
fn map_state(state: WTS_CONNECTSTATE_CLASS) -> SessionState {
    if state == WTSActive {
        SessionState::Active
    } else if state == WTSConnected {
        SessionState::Connected
    } else if state == WTSDisconnected {
        SessionState::Disconnected
    } else if state == WTSListen {
        SessionState::Listening
    } else if state == WTSIdle {
        SessionState::Idle
    } else {
        SessionState::Other
    }
}

/// Whether a `WTSClientProtocolType` value denotes a remote protocol.
const fn protocol_is_remote(protocol: u16) -> bool {
    protocol != 0
}

/// Text form of a `WTS_CLIENT_ADDRESS`, or `None` when there is no usable address.
fn format_client_address(family: u32, address: &[u8; 20]) -> Option<String> {
    match family {
        AF_INET => {
            let [_, _, a, b, c, d, ..] = *address;
            let ip = Ipv4Addr::new(a, b, c, d);
            if ip.is_unspecified() { None } else { Some(ip.to_string()) }
        }
        AF_INET6 => {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(address.get(..16)?);
            let ip = Ipv6Addr::from(raw);
            if ip.is_unspecified() { None } else { Some(ip.to_string()) }
        }
        _ => None,
    }
}

/// Joins domain and user name; `None` when no user is logged on.
fn format_user(domain: Option<&str>, user: Option<&str>) -> Option<String> {
    let user = user.filter(|name| !name.is_empty())?;
    match domain.filter(|name| !name.is_empty()) {
        Some(domain) => Some(format!("{domain}\\{user}")),
        None => Some(user.to_string()),
    }
}

/// Runs one `WTSQuerySessionInformationW` and hands the returned block to `read`.
fn query<T>(
    session: u32,
    class: WTS_INFO_CLASS,
    read: impl FnOnce(*const c_void, usize) -> Option<T>,
) -> Result<T, WinError> {
    let mut buffer = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: both out pointers are valid for writes; `None` selects the local server.
    unsafe { WTSQuerySessionInformationW(None, session, class, &mut buffer, &mut bytes) }
        .map_err(|error| WinError::from_win("WTSQuerySessionInformationW", &error))?;
    let memory = WtsMemory(buffer.0.cast::<c_void>());
    if memory.0.is_null() {
        return Err(WinError::Unexpected { api: "WTSQuerySessionInformationW", what: "null information block" });
    }
    read(memory.0.cast_const(), bytes as usize)
        .ok_or(WinError::Unexpected { api: "WTSQuerySessionInformationW", what: "invalid information block" })
}

fn query_string(session: u32, class: WTS_INFO_CLASS) -> Option<String> {
    query(session, class, |pointer, bytes| {
        let units = bytes / std::mem::size_of::<u16>();
        if units == 0 || units > crate::util::MAX_WIDE_CHARS {
            return None;
        }
        // SAFETY: the system returned a block of `bytes` bytes holding UTF-16
        // text; `units` whole code units fit in it and the block is alive
        // until the caller's guard drops.
        let text = unsafe { std::slice::from_raw_parts(pointer.cast::<u16>(), units) };
        Some(from_wide_until_nul(text))
    })
    .ok()
}

fn query_protocol(session: u32) -> Result<u16, WinError> {
    query(session, WTSClientProtocolType, |pointer, bytes| {
        if bytes < std::mem::size_of::<u16>() {
            return None;
        }
        // SAFETY: at least two bytes are readable at `pointer`.
        Some(unsafe { pointer.cast::<u16>().read_unaligned() })
    })
}

fn query_client_address(session: u32) -> Option<String> {
    query(session, WTSClientAddress, |pointer, bytes| {
        if bytes < std::mem::size_of::<WTS_CLIENT_ADDRESS>() {
            return None;
        }
        // SAFETY: at least size_of::<WTS_CLIENT_ADDRESS>() bytes are readable
        // at `pointer`; the structure is plain data.
        let address = unsafe { pointer.cast::<WTS_CLIENT_ADDRESS>().read_unaligned() };
        format_client_address(address.AddressFamily, &address.Address)
    })
    .ok()
}

/// Every enumerated entry must be described before a snapshot is complete.
/// In particular, neither a query error nor the cap may look like logoff.
fn complete_snapshot<T>(count: usize, read: impl FnMut(usize) -> Result<T, WinError>) -> Result<Vec<T>, WinError> {
    if count > MAX_SESSIONS {
        return Err(WinError::Unexpected { api: "WTSEnumerateSessionsW", what: "session count exceeds the cap" });
    }
    (0..count).map(read).collect()
}

/// Lists the Terminal Services sessions of this computer.
///
/// See the [module documentation](self) for the meaning and the limits of
/// each field. Fails when enumeration, a required protocol query, or the
/// snapshot bounds fail. Optional user/client fields remain best effort.
pub fn sessions() -> Result<Vec<SessionInfo>, WinError> {
    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: both out pointers are valid for writes; `None` selects the
    // local server; version 1 is the only defined version.
    unsafe { WTSEnumerateSessionsW(None, 0, 1, &mut list, &mut count) }
        .map_err(|error| WinError::from_win("WTSEnumerateSessionsW", &error))?;
    let memory = WtsMemory(list.cast::<c_void>());
    if memory.0.is_null() {
        return if count == 0 {
            Ok(Vec::new())
        } else {
            Err(WinError::Unexpected { api: "WTSEnumerateSessionsW", what: "null session array with a nonzero count" })
        };
    }
    complete_snapshot(count as usize, |index| {
        // SAFETY: the system returned `count` entries; complete_snapshot
        // checks the cap before invoking us, with indices only in 0..count.
        // The array stays alive until `memory` is dropped after collection.
        let entry = unsafe { &*list.add(index) };
        let session = entry.SessionId;
        let protocol = query_protocol(session)?;
        // SAFETY: the station name pointer refers into the block owned by
        // `memory` and is NUL-terminated by the system.
        let station = unsafe { wide_ptr_to_string(entry.pWinStationName.0.cast_const()) }.unwrap_or_default();
        let user = query_string(session, WTSUserName);
        let domain = query_string(session, WTSDomainName);
        Ok(SessionInfo {
            session,
            state: map_state(entry.State),
            remote: protocol_is_remote(protocol),
            station,
            user: format_user(domain.as_deref(), user.as_deref()),
            client_name: query_string(session, WTSClientName).filter(|name| !name.is_empty()),
            client_address: query_client_address(session),
        })
    })
}

/// The Terminal Services session of the calling process.
pub fn current_session() -> Result<u32, WinError> {
    session_of_pid(std::process::id())
}

/// The session currently attached to the physical console, if any.
///
/// `None` while the console session is being switched.
pub fn console_session() -> Option<u32> {
    // SAFETY: plain query without arguments.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX { None } else { Some(session) }
}

/// The reason code for the WTS source after a call of this module
/// ([`sessions`] or [`current_session`]): [`reason::OK`] on success,
/// [`reason::WTS_OS_ERROR`] for every error. See the module's "Reason codes".
pub fn reason_of<T>(result: &Result<T, WinError>) -> &'static str {
    match result {
        Ok(_) => reason::OK,
        Err(_) => reason::WTS_OS_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::RemoteDesktop::{WTSConnectQuery, WTSDown, WTSInit, WTSReset, WTSShadow};

    #[test]
    fn state_mapping_table() {
        assert_eq!(map_state(WTSActive), SessionState::Active);
        assert_eq!(map_state(WTSConnected), SessionState::Connected);
        assert_eq!(map_state(WTSDisconnected), SessionState::Disconnected);
        assert_eq!(map_state(WTSListen), SessionState::Listening);
        assert_eq!(map_state(WTSIdle), SessionState::Idle);
        for other in [
            WTSConnectQuery,
            WTSShadow,
            WTSReset,
            WTSDown,
            WTSInit,
            WTS_CONNECTSTATE_CLASS(99),
            WTS_CONNECTSTATE_CLASS(-1),
        ] {
            assert_eq!(map_state(other), SessionState::Other);
        }
    }

    #[test]
    fn protocol_mapping() {
        assert!(!protocol_is_remote(0));
        assert!(protocol_is_remote(1));
        assert!(protocol_is_remote(2));
        assert!(protocol_is_remote(u16::MAX));
    }

    #[test]
    fn a_protocol_query_failure_rejects_the_whole_snapshot() {
        let error = WinError::Api { api: "WTSQuerySessionInformationW", code: 5 };
        let mut visited = Vec::new();
        let result = complete_snapshot(3, |index| {
            visited.push(index);
            if index == 1 { Err(error.clone()) } else { Ok(index) }
        });
        assert_eq!(result, Err(error));
        assert_eq!(visited, [0, 1], "a partial successful result is never published");
    }

    #[test]
    fn an_oversized_snapshot_is_rejected_before_querying_sessions() {
        let mut reads = 0;
        let result = complete_snapshot(MAX_SESSIONS + 1, |_| {
            reads += 1;
            Ok(())
        });
        assert!(matches!(result, Err(WinError::Unexpected { api: "WTSEnumerateSessionsW", .. })));
        assert_eq!(reads, 0);
        assert!(complete_snapshot(0, |_| Ok(())).unwrap().is_empty());
        assert_eq!(complete_snapshot(MAX_SESSIONS, Ok).unwrap().len(), MAX_SESSIONS);
    }

    #[test]
    fn client_address_formats() {
        let mut v4 = [0u8; 20];
        v4[2..6].copy_from_slice(&[192, 168, 1, 77]);
        assert_eq!(format_client_address(AF_INET, &v4).as_deref(), Some("192.168.1.77"));
        // The two leading bytes are not part of the address.
        v4[0] = 0x0D;
        v4[1] = 0x3D;
        assert_eq!(format_client_address(AF_INET, &v4).as_deref(), Some("192.168.1.77"));

        let mut v6 = [0u8; 20];
        v6[0] = 0xFF;
        v6[1] = 0xFF;
        v6[15] = 0x01;
        assert_eq!(format_client_address(AF_INET6, &v6).as_deref(), Some("ffff::1"));

        // No address, unknown family: nothing is invented.
        assert_eq!(format_client_address(AF_INET, &[0u8; 20]), None);
        assert_eq!(format_client_address(AF_INET6, &[0u8; 20]), None);
        assert_eq!(format_client_address(0, &v4), None);
        assert_eq!(format_client_address(17, &v4), None);
    }

    #[test]
    fn user_formatting() {
        assert_eq!(format_user(Some("DESKTOP"), Some("anna")).as_deref(), Some("DESKTOP\\anna"));
        assert_eq!(format_user(None, Some("anna")).as_deref(), Some("anna"));
        assert_eq!(format_user(Some(""), Some("anna")).as_deref(), Some("anna"));
        assert_eq!(format_user(Some("DESKTOP"), Some("")), None);
        assert_eq!(format_user(Some("DESKTOP"), None), None);
        assert_eq!(format_user(None, None), None);
    }

    #[test]
    fn current_session_is_listed() {
        let own = current_session().unwrap();
        let all = sessions().unwrap();
        assert!(all.len() <= MAX_SESSIONS);
        let mine = all.iter().find(|session| session.session == own).expect("own session listed");
        // A process that runs tests lives in a session somebody is logged on
        // to (Active), or in one that was left running (Disconnected), or in
        // the services session (session 0, reported Disconnected).
        assert!(
            matches!(mine.state, SessionState::Active | SessionState::Disconnected | SessionState::Connected),
            "{mine:?}"
        );
        // Session ids are unique.
        let mut ids: Vec<u32> = all.iter().map(|session| session.session).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), before);
        // A console-protocol session never carries a client address.
        for session in all.iter().filter(|session| !session.remote) {
            assert_eq!(session.client_address, None, "{session:?}");
        }
    }

    #[test]
    fn reason_codes_come_from_the_model() {
        assert_eq!(reason_of(&sessions()), reason::OK);
        assert_eq!(reason_of(&current_session()), reason::OK);
        let failed: Result<(), WinError> = Err(WinError::Api { api: "WTSEnumerateSessionsW", code: 1722 });
        assert_eq!(reason_of(&failed), reason::WTS_OS_ERROR);
        let invalid: Result<(), WinError> = Err(WinError::InvalidArgument { what: "test" });
        assert_eq!(reason_of(&invalid), reason::WTS_OS_ERROR);
        // Both codes are part of the model's published list.
        assert!(reason::ALL.contains(&reason_of(&failed)));
        assert!(reason::ALL.contains(&reason_of(&Ok::<(), WinError>(()))));
    }

    #[test]
    #[ignore = "prints the live session table for the report"]
    fn print_sessions() {
        println!("current={:?} console={:?}", current_session(), console_session());
        for session in sessions().unwrap() {
            println!(
                "session={} state={:?} remote={} station={:?} user_present={} client_name_present={} client_address_present={}",
                session.session,
                session.state,
                session.remote,
                session.station,
                session.user.is_some(),
                session.client_name.is_some(),
                session.client_address.is_some()
            );
        }
    }
}
