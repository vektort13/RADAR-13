//! `short-lived` and `net-connect`.
//!
//! # `short-lived --ms N`
//!
//! Starts a child of the simulator's own executable in the `__sleep` role.
//! The child sleeps N milliseconds after its `main` starts and ends; it
//! makes no other call. The parent records:
//!
//! * `CreateProcessW` with `result.pid` and
//!   `result.process_created_filetime`, the latter read with
//!   `GetProcessTimes` from the handle `CreateProcessW` returned, while that
//!   handle is still held — it cannot belong to another process;
//! * `WaitForSingleObject` on that handle with `result.exit_code`,
//!   `result.exit_filetime` and `result.lifetime_us` (kernel exit time minus
//!   kernel creation time).
//!
//! The real lifetime is N plus process start-up and tear-down (typically
//! some tens of milliseconds); `lifetime_us` is the measured truth, N is
//! only the request.
//!
//! # `net-connect --addr A --port P --timeout-ms T`
//!
//! One TCP connection attempt to the literal address A (default 127.0.0.1)
//! through `std::net::TcpStream::connect_timeout`, which performs a
//! non-blocking Winsock `connect` and waits for its completion. No name is
//! resolved, nothing is sent or received; on success the connection is shut
//! down and closed immediately. The step `connect` has `ok` true or the
//! socket error code in `last_error` (10061 refused, 10060 timed out, ...).
//! When the standard library reports a timeout without an operating-system
//! code, 10060 is filled in and `result.os_error_from_os` is false.
//! `result.local_port` is known only for a successful connection.

use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::json;

use super::Ctx;
use super::clipboard::{finish_child, spawn_child};
use crate::error::SimError;
use crate::limits;

const WSAETIMEDOUT: u32 = 10_060;

/// `short-lived`. See the module documentation.
pub(crate) fn short_lived(ctx: &Ctx, ms: u32) -> Result<(), SimError> {
    let ms = ms.min(limits::MAX_SHORT_LIVED_MS);
    let args = vec!["__sleep".to_string(), "--ms".to_string(), ms.to_string()];
    let mut child = spawn_child(ctx, "short-lived", args)?;
    finish_child(ctx, "short-lived", &mut child)
}

/// The error code to report for a failed connection attempt, and whether
/// the operating system supplied it.
pub(crate) fn connect_error_code(error: &std::io::Error) -> (u32, bool) {
    match error.raw_os_error() {
        // Winsock codes are positive; the bit pattern is the DWORD.
        Some(code) => (code as u32, true),
        None if error.kind() == std::io::ErrorKind::TimedOut => (WSAETIMEDOUT, false),
        None => (0, false),
    }
}

/// `net-connect`. See the module documentation.
pub(crate) fn net_connect(ctx: &Ctx, addr: IpAddr, port: u16, timeout_ms: u32) -> Result<(), SimError> {
    let target = SocketAddr::new(addr, port);
    let timeout = Duration::from_millis(u64::from(timeout_ms)).min(ctx.deadline.remaining());
    if timeout.is_zero() {
        return Err(SimError::TimeLimit);
    }
    let args = json!({
        "address": addr.to_string(),
        "port": port,
        "protocol": "tcp",
        "timeout_ms": u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        "data_sent": false,
    });
    let at = ctx.rec.now_utc_ms();
    let started = Instant::now();
    let attempt = TcpStream::connect_timeout(&target, timeout);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match attempt {
        Ok(stream) => {
            let local = stream.local_addr().ok();
            let _ = stream.shutdown(Shutdown::Both);
            drop(stream);
            let result = json!({
                "elapsed_ms": elapsed_ms,
                "local_address": local.map(|a| a.ip().to_string()),
                "local_port": local.map(|a| a.port()),
            });
            ctx.rec.step(at, "connect", args, true, None, Some(result));
        }
        Err(error) => {
            let (code, from_os) = connect_error_code(&error);
            let result =
                json!({"elapsed_ms": elapsed_ms, "error_kind": error.kind().to_string(), "os_error_from_os": from_os});
            ctx.rec.step(at, "connect", args, false, Some(code), Some(result));
        }
    }
    ctx.deadline.check()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::testing::ctx;
    use std::net::TcpListener;

    #[test]
    fn error_codes() {
        assert_eq!(connect_error_code(&std::io::Error::from_raw_os_error(10_061)), (10_061, true));
        assert_eq!(connect_error_code(&std::io::Error::from(std::io::ErrorKind::TimedOut)), (WSAETIMEDOUT, false));
        assert_eq!(connect_error_code(&std::io::Error::other("x")), (0, false));
    }

    #[test]
    fn connect_to_a_local_listener_succeeds_and_sends_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().unwrap().port();
        let c = ctx(Duration::from_secs(30));
        assert_eq!(net_connect(&c, IpAddr::from([127, 0, 0, 1]), port, 2_000), Ok(()));
        let report = c.rec.snapshot();
        assert_eq!(report.steps.len(), 1);
        let step = &report.steps[0];
        assert_eq!(step.api, "connect");
        assert!(step.ok);
        assert_eq!(step.last_error, None);
        assert_eq!(step.args["port"], port);
        assert_eq!(step.args["address"], "127.0.0.1");
        let result = step.result.as_ref().unwrap();
        assert_eq!(result["local_address"], "127.0.0.1");
        // The peer sees the connection, with the reported local port, and no data.
        let (mut peer, from) = listener.accept().expect("accept");
        assert_eq!(u64::from(from.port()), result["local_port"].as_u64().unwrap());
        let mut buffer = [0u8; 8];
        assert_eq!(std::io::Read::read(&mut peer, &mut buffer).expect("read"), 0, "end of stream, no bytes");
    }

    #[test]
    fn connect_to_a_closed_port_reports_the_os_error() {
        // Bind and drop: the port was free a moment ago and nobody listens on it.
        let port = TcpListener::bind("127.0.0.1:0").expect("listener").local_addr().unwrap().port();
        let c = ctx(Duration::from_secs(30));
        assert_eq!(net_connect(&c, IpAddr::from([127, 0, 0, 1]), port, 2_000), Ok(()));
        let report = c.rec.snapshot();
        let step = &report.steps[0];
        assert!(!step.ok);
        // Refused at once, or (with some local firewalls) a silent timeout.
        assert!(matches!(step.last_error, Some(10_061) | Some(10_060)), "{:?}", step.last_error);
        assert!(!c.rec.deviated(), "a refused connection is a result, not a deviation");
    }

    #[test]
    fn no_attempt_is_made_without_time() {
        let c = ctx(Duration::ZERO);
        assert_eq!(net_connect(&c, IpAddr::from([127, 0, 0, 1]), 9, 1_000), Err(SimError::TimeLimit));
        assert!(c.rec.snapshot().steps.is_empty());
    }
}
