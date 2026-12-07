//! The default gateways, for the port-scan allowlist of the core's
//! `inbound` module.
//!
//! # Reading them ([`default_gateways`])
//!
//! 1. `GetIpForwardTable2(AF_UNSPEC)`: the IPv4 and IPv6 routing tables.
//! 2. A row is a default route when its destination prefix length is 0
//!    (`0.0.0.0/0`, `::/0`).
//! 3. Its next hop is taken when it is a unicast address of another machine
//!    (not unspecified: an on-link default route has the next hop `0.0.0.0`
//!    or `::`; not loopback, not multicast); IPv4-mapped IPv6 addresses are
//!    made IPv4.
//! 4. Duplicates are removed; at most [`crate::core::MAX_GATEWAYS`] = 256
//!    addresses are kept (the lowest), the rest are counted as ignored.
//! 5. The table is released with `FreeMibTable`.
//!
//! # The poller ([`spawn_gateway_poller`])
//!
//! A thread reads the gateways at start and then every [`GATEWAY_REFRESH`]
//! = 5 minutes and sends `Input::Gateways { addresses }` (a blocking send: a
//! refresh is never lost, it waits while the channel is full). A failed read
//! is written as a diagnostic and retried at the next interval; the core
//! keeps the previous set meanwhile. The thread looks at the stop flag at
//! least every [`super::supervise::POLL`].
//!
//! What this does NOT do: notice a new gateway between two refreshes (up to
//! 5 minutes after a network change a scan by the new gateway's address can
//! be reported), or know anything about other well-known devices (a printer,
//! a NAS); they are not on the allowlist. The addresses are never printed or
//! journaled.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

use super::supervise::POLL;
use crate::core::{Input, MAX_GATEWAYS};

/// Interval between two reads of the gateways.
pub const GATEWAY_REFRESH: Duration = Duration::from_secs(5 * 60);

/// Step 3: the next hop of a default route, if it is a usable gateway address.
pub fn usable_gateway(next_hop: IpAddr) -> Option<IpAddr> {
    let address = next_hop.to_canonical();
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return None;
    }
    if let IpAddr::V4(v4) = address
        && v4.is_broadcast()
    {
        return None;
    }
    Some(address)
}

/// Step 4: the distinct usable addresses, at most [`MAX_GATEWAYS`], and how
/// many were left out.
pub fn gateway_set(next_hops: impl IntoIterator<Item = IpAddr>) -> (Vec<IpAddr>, usize) {
    let mut set: BTreeSet<IpAddr> = next_hops.into_iter().filter_map(usable_gateway).collect();
    let mut ignored = 0;
    while set.len() > MAX_GATEWAYS {
        set.pop_last();
        ignored += 1;
    }
    (set.into_iter().collect(), ignored)
}

/// The address in a `SOCKADDR_INET`, when it is IPv4 or IPv6.
fn sockaddr_ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: every member of the union starts with the address family, so
    // reading `si_family` is valid for any content the table holds.
    let family = unsafe { address.si_family };
    if family == AF_INET {
        // SAFETY: the family says the union holds a SOCKADDR_IN.
        let raw = unsafe { address.Ipv4.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
    } else if family == AF_INET6 {
        // SAFETY: the family says the union holds a SOCKADDR_IN6.
        let bytes = unsafe { address.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

/// Steps 1 to 5 of the [module documentation](self): the default gateways
/// and how many were left out at the cap.
///
/// # Errors
///
/// The Win32 error code of `GetIpForwardTable2`, as text.
pub fn default_gateways() -> Result<(Vec<IpAddr>, usize), String> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer; on success the function
    // stores a table it allocated, which is released below.
    let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if status != NO_ERROR {
        return Err(format!("GetIpForwardTable2 failed with {}", status.0));
    }
    if table.is_null() {
        return Ok((Vec::new(), 0));
    }
    let mut next_hops = Vec::new();
    // SAFETY: on success `table` points to a MIB_IPFORWARD_TABLE2 whose
    // `Table` array holds `NumEntries` rows, allocated by the function and
    // alive until FreeMibTable below; the rows are only read.
    unsafe {
        let count = usize::try_from((*table).NumEntries).unwrap_or(0);
        let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        for index in 0..count {
            let row = &*rows.add(index);
            if row.DestinationPrefix.PrefixLength == 0
                && let Some(next_hop) = sockaddr_ip(&row.NextHop)
            {
                next_hops.push(next_hop);
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(gateway_set(next_hops))
}

/// Starts the poller (module documentation).
pub fn spawn_gateway_poller(tx: SyncSender<Input>, stop: Arc<AtomicBool>) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name("r13-gateways".into()).spawn(move || {
        let mut next = Instant::now();
        let mut reported_failure = false;
        while !stop.load(Ordering::SeqCst) {
            let now = Instant::now();
            if now < next {
                std::thread::sleep((next - now).min(POLL));
                continue;
            }
            next = now + GATEWAY_REFRESH;
            match default_gateways() {
                Ok((addresses, ignored)) => {
                    reported_failure = false;
                    if ignored > 0 {
                        diag!("radar13-service: {ignored} default gateway(s) beyond {MAX_GATEWAYS} were ignored");
                    }
                    if tx.send(Input::Gateways { addresses }).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    if !reported_failure {
                        diag!("radar13-service: default gateways: {error}; retried every 5 minutes");
                        reported_failure = true;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unicast_next_hops_are_gateways() {
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        assert_eq!(usable_gateway(v4(192, 168, 1, 1)), Some(v4(192, 168, 1, 1)));
        assert_eq!(usable_gateway(v4(0, 0, 0, 0)), None, "on-link default route");
        assert_eq!(usable_gateway(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), None);
        assert_eq!(usable_gateway(v4(127, 0, 0, 1)), None);
        assert_eq!(usable_gateway(v4(224, 0, 0, 1)), None);
        assert_eq!(usable_gateway(v4(255, 255, 255, 255)), None);
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        assert_eq!(usable_gateway(mapped), Some(v4(10, 0, 0, 1)));
        let link_local = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        assert_eq!(usable_gateway(link_local), Some(link_local));
    }

    #[test]
    fn the_set_is_distinct_and_capped() {
        let many: Vec<IpAddr> =
            (0..300u16).map(|n| IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n + 1))).collect();
        let (set, ignored) = gateway_set(many.iter().copied().chain(many.iter().copied()));
        assert_eq!(set.len(), MAX_GATEWAYS);
        assert_eq!(ignored, 300 - MAX_GATEWAYS);
    }

    #[test]
    fn the_routing_table_can_be_read() {
        // Reads this computer's routing table; prints nothing about it.
        let read = default_gateways();
        assert!(read.is_ok(), "{read:?}");
    }
}
