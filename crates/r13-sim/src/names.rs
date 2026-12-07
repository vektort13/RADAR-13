//! Names of the kernel objects the simulator creates, and the checks that
//! decide whether a window station name may be used for clipboard *content*
//! operations.
//!
//! # Rule
//!
//! Writing, emptying and reading text are allowed only on a window station
//! whose name [`is_private_station_name`] accepts. The interactive station
//! `WinSta0` never matches. The reader child of `clip-relay` receives a
//! station name on its command line; that name is external input and is
//! checked with the same function before the child opens anything.
//!
//! Two shapes are accepted:
//!
//! * `R13SIM-<hex pid>-<hex creation time>` — a station created by this crate
//!   under a unique name (needs an administrator token);
//! * `Service-0x<hex>-<hex>$` — the name Windows itself forms from the logon
//!   session identifier when `CreateWindowStationW` is called without a name
//!   (the fallback for a non-elevated caller). It is private to the logon
//!   session, not to one run: two simulators of the same logon session that
//!   run at the same time share it.

/// Prefix of every window station this crate creates under its own name.
pub const STATION_PREFIX: &str = "R13SIM-";
/// Name of the desktop this crate creates inside its private window station.
pub const DESKTOP_NAME: &str = "R13SimDesk";
/// Name of the interactive window station: the one whose clipboard belongs to the user.
pub const INTERACTIVE_STATION: &str = "WinSta0";
/// Longest window station name this crate accepts or produces, in characters.
pub const MAX_STATION_NAME_CHARS: usize = 64;

/// The unique station name of one simulator process instance.
///
/// PID plus creation time identify a process instance for the lifetime of a
/// boot, so two live processes never produce the same name.
pub fn unique_station_name(pid: u32, process_created_filetime: u64) -> String {
    format!("{STATION_PREFIX}{pid:x}-{process_created_filetime:x}")
}

/// Whether `name` is the interactive window station (case-insensitive, as
/// window station names are).
pub fn is_interactive_station_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(INTERACTIVE_STATION)
}

/// Whether `name` has one of the two shapes of a private station (see the
/// module documentation). Pure syntax: it does not look at the system.
pub fn is_private_station_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_STATION_NAME_CHARS || is_interactive_station_name(name) {
        return false;
    }
    is_named_private(name) || is_logon_session_station(name)
}

/// Whether `name` is exactly the desktop name this crate uses.
pub fn is_private_desktop_name(name: &str) -> bool {
    name == DESKTOP_NAME
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_named_private(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(STATION_PREFIX) else {
        return false;
    };
    match rest.split_once('-') {
        Some((pid, created)) => is_hex(pid) && is_hex(created),
        None => false,
    }
}

fn is_logon_session_station(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("service-0x") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix('$') else {
        return false;
    };
    match rest.split_once('-') {
        Some((high, low)) => is_hex(high) && is_hex(low),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_name_is_accepted_and_distinct() {
        let a = unique_station_name(4321, 134_000_000_000_000_000);
        let b = unique_station_name(4321, 134_000_000_000_000_001);
        assert_ne!(a, b);
        assert!(is_private_station_name(&a), "{a}");
        assert!(a.len() <= MAX_STATION_NAME_CHARS);
        // Worst case still fits.
        assert!(unique_station_name(u32::MAX, u64::MAX).len() <= MAX_STATION_NAME_CHARS);
        assert!(is_private_station_name(&unique_station_name(u32::MAX, u64::MAX)));
    }

    #[test]
    fn interactive_station_is_never_private() {
        for name in ["WinSta0", "winsta0", "WINSTA0"] {
            assert!(is_interactive_station_name(name));
            assert!(!is_private_station_name(name));
        }
        assert!(!is_interactive_station_name("WinSta00"));
    }

    #[test]
    fn logon_session_shape() {
        assert!(is_private_station_name("Service-0x0-3e7$"));
        assert!(is_private_station_name("service-0x0-1A2b3C$"));
        assert!(!is_private_station_name("Service-0x0-3e7"));
        assert!(!is_private_station_name("Service-0x-3e7$"));
        assert!(!is_private_station_name("Service-0x0-$"));
        assert!(!is_private_station_name("Service-0x0-zz$"));
    }

    #[test]
    fn rejects_everything_else() {
        for name in [
            "",
            "Default",
            "R13SIM-",
            "R13SIM-12",
            "R13SIM-12-",
            "R13SIM--12",
            "R13SIM-12-xyz",
            "R13SIM-12-34\\WinSta0",
            "r13sim-12-34",
            "WinSta0\\Default",
            "R13SIM-12-34 ",
        ] {
            assert!(!is_private_station_name(name), "{name:?} must be rejected");
        }
        let too_long = format!("{STATION_PREFIX}1-{}", "a".repeat(MAX_STATION_NAME_CHARS));
        assert!(!is_private_station_name(&too_long));
    }

    #[test]
    fn desktop_name_is_exact() {
        assert!(is_private_desktop_name(DESKTOP_NAME));
        assert!(!is_private_desktop_name("Default"));
        assert!(!is_private_desktop_name("r13simdesk"));
        assert!(!is_private_desktop_name(""));
    }
}
