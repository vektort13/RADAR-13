//! Lab experiment: "deny first -> the user allows -> the application retries".
//!
//! One binary, several roles:
//!
//! * no arguments (optionally `--out <file>`): the **parent**. It listens on
//!   127.0.0.1 and, if available, on [::1], runs the phases below and prints
//!   one JSON document. Needs an elevated administrator.
//! * `client <address> <port>`: makes ONE TCP connect attempt with a 3 s
//!   timeout and prints the outcome as one JSON line.
//! * `hold <address:port>...`: opens one connection per argument, keeps them
//!   open and sends/receives four bytes on request (commands on stdin).
//! * `owner`: opens its own engine session, blocks this executable at the
//!   connect layers, reports the filter ids and waits to be killed.
//!
//! Every filter the experiment adds is scoped to this executable's own
//! application identifier and lives in a dynamic engine session. The only
//! traffic is this executable connecting to its own listeners on loopback.
//! The single non-loopback attempt (phase G) is made only while the block
//! is verified to be in force, so it never leaves the machine.
//!
//! Phases (labels as in the task; the order of execution is recorded in the
//! report because phase D needs connections opened *before* the block):
//!
//! * A  baseline, no filter: a connect succeeds.
//! * B  a block filter for this executable on ALE_AUTH_CONNECT_V4/V6,
//!   committed in one transaction: a connect fails; the error code, the time
//!   the failure took and the net event are recorded.
//! * C  the block filters are removed (the "user allowed" step): a retry
//!   succeeds; the time from removal to success is recorded.
//! * D  connections established before the block: do they still carry data
//!   after the block is added, and after it is removed again?
//! * E  the engine session is closed: a fresh session finds no RADAR-13
//!   object.
//! * F  a process that owns block filters is killed: the filters vanish
//!   (fail-open) and a connect succeeds again.
//! * G  (added) while the block of phase B is in force, one connect to
//!   192.0.2.1 (TEST-NET-1): is a non-loopback attempt blocked the same way,
//!   and which filter does the net event name?
//! * H  (added) the block set (`Engine::set_blocked_apps`): the same deny /
//!   allow / retry sequence driven by "the set of blocked applications is
//!   now this", plus the inbound side. A *peer* (a copy of this executable
//!   under another path, hence another application identifier, never
//!   filtered) connects to the parent's listeners: is a new inbound
//!   connection refused at the receive/accept layers, and what happens to a
//!   connection the parent accepted before the block?
//! * I  (added) user scopes (`Engine::set_blocked` with
//!   `BlockTarget::for_user`): this executable is blocked for one account at
//!   a time, in this order: the running user (the parent, a `client` child of
//!   the same user and the peer's inbound connection must all be refused),
//!   `S-1-5-19` Local Service (an account no process of this run has: all of
//!   them must connect), and `S-1-5-32-544` Administrators (a group the
//!   elevated parent holds: refused again, the scope is an access check).
//!   Then the set is emptied and everything connects. No account is created;
//!   a process of another *person* is not part of the run, so "another user
//!   is spared" is shown with an account that is not the running one.
//!
//! The report also shows, for every net event, the model observation that
//! `NetDrop::attribute` makes of it (`model_observations`).
//!
//! The report is meant to be stored in the repository: every path in it is
//! relative to the repository root, it holds no process id and no account
//! SID of this computer (the running user's appears as `this-user`), and a
//! guard refuses to print or write it otherwise (see the privacy section
//! below).

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use r13_model::{FILETIME_UNIX_DIFF, NetDirection, ObservationKind};
use r13_wfp::{
    Action, AppId, BlockTarget, BlockTargetName, BoundedQueue, Engine, FilterId, Layer, NetDrop, NetEventSubscription,
    PROVIDER_KEY, SUBLAYER_KEY, SUBLAYER_WEIGHT, UserSid, WfpError, resolve_apps,
};
use serde_json::{Value, json};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for waiting on one net event; the wait ends when it arrives.
const EVENT_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound for waiting until a killed owner's filters are gone.
const VANISH_TIMEOUT: Duration = Duration::from_secs(5);
const WSAEACCES: i64 = 10013;
const BLOCK_WEIGHT: u64 = 1000;
const MESSAGE: &[u8; 4] = b"r13!";
/// Phase I's "another user": NT AUTHORITY\LOCAL SERVICE. No process of this
/// run has it; no account is created.
const OTHER_USER: &str = "S-1-5-19";
/// Phase I's group scope: BUILTIN\Administrators, which the elevated parent
/// and its children hold enabled.
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// What the running user's SID becomes in the report.
const THIS_USER: &str = "this-user";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    let code = match args.first().map(String::as_str) {
        Some("client") => role_client(rest),
        Some("hold") => role_hold(rest),
        Some("owner") => role_owner(),
        _ => role_parent(&args),
    };
    std::process::exit(code);
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Wall clock as FILETIME (100 ns since 1601 UTC), the unit of net events.
fn now_filetime() -> u64 {
    let since_unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    FILETIME_UNIX_DIFF + (since_unix.as_nanos() / 100) as u64
}

/// Signed difference of two FILETIMEs in microseconds.
fn filetime_diff_us(later: u64, earlier: u64) -> i64 {
    (later as i64 - earlier as i64) / 10
}

fn io_error_json(error: &std::io::Error) -> Value {
    let outcome = match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "timeout",
        ErrorKind::UnexpectedEof => "eof",
        _ => "error",
    };
    json!({ "outcome": outcome, "os_error": error.raw_os_error(), "kind": format!("{:?}", error.kind()) })
}

// ---------------------------------------------------------------- client --

/// One connect attempt, timed, reported as JSON.
fn connect_once(target: SocketAddr) -> Value {
    let started_filetime = now_filetime();
    let started = Instant::now();
    let result = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT);
    let elapsed_us = started.elapsed().as_micros() as u64;
    let finished_filetime = now_filetime();
    let mut report = match &result {
        Ok(stream) => json!({
            "outcome": "ok",
            "os_error": null,
            "local_port": stream.local_addr().ok().map(|a| a.port()),
        }),
        Err(error) => io_error_json(error),
    };
    report["target"] = json!(target.to_string());
    report["started_filetime"] = json!(started_filetime);
    report["finished_filetime"] = json!(finished_filetime);
    report["elapsed_us"] = json!(elapsed_us);
    report
}

fn role_client(args: &[String]) -> i32 {
    let (Some(address), Some(port)) = (args.first(), args.get(1)) else {
        eprintln!("usage: client <address> <port>");
        return 64;
    };
    let (Ok(address), Ok(port)) = (address.parse::<IpAddr>(), port.parse::<u16>()) else {
        eprintln!("client: bad address or port");
        return 64;
    };
    println!("{}", connect_once(SocketAddr::new(address, port)));
    0
}

// ------------------------------------------------------------------ hold --

fn role_hold(args: &[String]) -> i32 {
    let mut connections: Vec<Option<TcpStream>> = Vec::new();
    for (index, target) in args.iter().enumerate() {
        let stream = target
            .parse::<SocketAddr>()
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e))
            .and_then(|target| TcpStream::connect_timeout(&target, CONNECT_TIMEOUT));
        match stream {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_nodelay(true);
                println!(
                    "{}",
                    json!({ "conn": index, "outcome": "ok", "local_port": stream.local_addr().ok().map(|a| a.port()) })
                );
                connections.push(Some(stream));
            }
            Err(error) => {
                let mut report = io_error_json(&error);
                report["conn"] = json!(index);
                println!("{report}");
                connections.push(None);
            }
        }
    }
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let mut words = line.split_whitespace();
        let command = words.next().unwrap_or("");
        if command == "quit" {
            break;
        }
        let index = words.next().and_then(|w| w.parse::<usize>().ok());
        let stream = index.and_then(|i| connections.get_mut(i)).and_then(Option::as_mut);
        let mut report = match (command, stream) {
            ("send", Some(stream)) => match stream.write_all(MESSAGE) {
                Ok(()) => json!({ "outcome": "ok" }),
                Err(error) => io_error_json(&error),
            },
            ("recv", Some(stream)) => read_message(stream),
            _ => json!({ "outcome": "bad_command" }),
        };
        report["cmd"] = json!(command);
        report["conn"] = json!(index);
        println!("{report}");
    }
    0
}

/// Reads the four-byte message, or reports why it did not arrive in time.
fn read_message(stream: &mut TcpStream) -> Value {
    let mut buffer = [0u8; 4];
    let started = Instant::now();
    let mut report = match stream.read_exact(&mut buffer) {
        Ok(()) => json!({ "outcome": "ok" }),
        Err(error) => io_error_json(&error),
    };
    report["waited_ms"] = json!(started.elapsed().as_millis() as u64);
    report
}

// ----------------------------------------------------------------- owner --

fn role_owner() -> i32 {
    let run = || -> Result<(Engine, Vec<FilterId>), String> {
        let exe = std::env::current_exe().map_err(text)?;
        let app = AppId::from_file(&exe).map_err(text)?;
        let engine = Engine::open_dynamic().map_err(text)?;
        engine.ensure_provider_and_sublayer().map_err(text)?;
        let ids = {
            let transaction = engine.begin_transaction().map_err(text)?;
            let mut ids = Vec::new();
            for layer in [Layer::ConnectV4, Layer::ConnectV6] {
                let name = format!("RADAR-13 lab: owner block {layer:?}");
                ids.push(transaction.add_app_filter(layer, &app, Action::Block, BLOCK_WEIGHT, &name).map_err(text)?);
            }
            transaction.commit().map_err(text)?;
            ids
        };
        Ok((engine, ids))
    };
    match run() {
        Ok((_engine, ids)) => {
            // No process id: the report is a repository file (see `private_report`).
            println!("{}", json!({ "outcome": "ok", "filter_ids": ids }));
            // Keep the session open until the parent kills this process (or
            // closes our stdin, in which case the session ends normally).
            let mut sink = String::new();
            let _ = std::io::stdin().read_line(&mut sink);
            0
        }
        Err(error) => {
            println!("{}", json!({ "outcome": "error", "error": error }));
            1
        }
    }
}

// ---------------------------------------------------------------- parent --

/// Kills and reaps a child process when dropped, so no role outlives the run.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A child of this executable driven over stdin/stdout, one JSON line per reply.
struct Piped {
    child: ChildGuard,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Piped {
    fn spawn(exe: &Path, args: &[String]) -> Result<Self, String> {
        let mut child = Command::new(exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(text)?;
        let stdin = child.stdin.take().ok_or("child without stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("child without stdout")?);
        Ok(Self { child: ChildGuard(child), stdin, stdout })
    }

    fn read_reply(&mut self) -> Result<Value, String> {
        let mut line = String::new();
        if self.stdout.read_line(&mut line).map_err(text)? == 0 {
            return Err("child closed its output".into());
        }
        serde_json::from_str(line.trim()).map_err(|e| format!("child reply is not JSON ({e}): {line}"))
    }

    fn command(&mut self, command: &str) -> Result<Value, String> {
        writeln!(self.stdin, "{command}").map_err(text)?;
        self.stdin.flush().map_err(text)?;
        self.read_reply()
    }
}

/// A listener of the parent. Non-blocking, so "did anything arrive?" can be
/// answered without waiting.
struct Endpoint {
    family: &'static str,
    listener: TcpListener,
    address: SocketAddr,
    layer: Layer,
}

impl Endpoint {
    fn bind(family: &'static str, ip: &str, layer: Layer) -> std::io::Result<Self> {
        let listener = TcpListener::bind((ip, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        Ok(Self { family, listener, address, layer })
    }

    /// Takes every connection that has completed its handshake so far.
    fn accept_pending(&self) -> Vec<TcpStream> {
        let mut accepted = Vec::new();
        while let Ok((stream, _)) = self.listener.accept() {
            accepted.push(stream);
        }
        accepted
    }
}

/// One net event for this executable, with the wall-clock time at which the
/// callback received it.
#[derive(Clone)]
struct Seen {
    received_filetime: u64,
    drop: NetDrop,
}

impl Seen {
    fn to_json(&self) -> Value {
        let mut event = json!(self.drop);
        // The report is meant to be kept and shared: this machine's own
        // non-loopback address does not belong in it.
        if self.drop.local_address.is_some_and(|address| !address.is_loopback()) {
            event["local_address"] = json!("redacted: a non-loopback address of this machine");
        }
        json!({
            "received_filetime": self.received_filetime,
            "delivery_after_engine_timestamp_us": filetime_diff_us(self.received_filetime, self.drop.at_filetime),
            "event": event,
        })
    }
}

/// Events popped from the queue so far (everything, in arrival order).
struct EventLog {
    queue: BoundedQueue<Seen>,
    all: Vec<Seen>,
}

impl EventLog {
    /// Waits (signalled, not polled) for the next event that satisfies
    /// `wanted`, logging everything that arrives meanwhile.
    fn wait_for(&mut self, timeout: Duration, wanted: impl Fn(&Seen) -> bool) -> Option<Seen> {
        let deadline = Instant::now() + timeout;
        loop {
            let seen = self.queue.pop_timeout(deadline.saturating_duration_since(Instant::now()))?;
            self.all.push(seen.clone());
            if wanted(&seen) {
                return Some(seen);
            }
        }
    }

    fn drain(&mut self) {
        self.all.extend(self.queue.drain());
    }
}

struct Checks(Vec<Value>);

impl Checks {
    fn add(&mut self, name: &str, pass: bool, detail: Value) -> bool {
        self.0.push(json!({ "check": name, "pass": pass, "detail": detail }));
        pass
    }

    fn all_pass(&self) -> bool {
        self.0.iter().all(|c| c["pass"] == true)
    }
}

fn run_client(exe: &Path, target: SocketAddr) -> Result<Value, String> {
    let started = Instant::now();
    let output = Command::new(exe)
        .arg("client")
        .arg(target.ip().to_string())
        .arg(target.port().to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(text)?;
    let wall_ms = started.elapsed().as_millis() as u64;
    let line = String::from_utf8_lossy(&output.stdout);
    let mut report: Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("client output is not JSON ({e}): {line}"))?;
    report["process_wall_ms"] = json!(wall_ms);
    Ok(report)
}

fn is_ok(report: &Value) -> bool {
    report["outcome"] == "ok"
}

fn is_blocked(report: &Value) -> bool {
    report["outcome"] == "error" && report["os_error"] == WSAEACCES
}

/// Exchanges the four-byte message in both directions over one established
/// connection (child end in the `hold` process, parent end here).
fn exercise(holder: &mut Piped, index: usize, parent_end: &mut TcpStream, child_first: bool) -> Result<Value, String> {
    fn child_to_parent(holder: &mut Piped, index: usize, parent_end: &mut TcpStream) -> Result<Value, String> {
        let child_send = holder.command(&format!("send {index}"))?;
        let parent_recv = read_message(parent_end);
        let delivered = is_ok(&child_send) && is_ok(&parent_recv);
        Ok(json!({ "child_send": child_send, "parent_recv": parent_recv, "delivered": delivered }))
    }
    fn parent_to_child(holder: &mut Piped, index: usize, parent_end: &mut TcpStream) -> Result<Value, String> {
        let parent_send = match parent_end.write_all(MESSAGE) {
            Ok(()) => json!({ "outcome": "ok" }),
            Err(error) => io_error_json(&error),
        };
        let child_recv = holder.command(&format!("recv {index}"))?;
        let delivered = is_ok(&parent_send) && is_ok(&child_recv);
        Ok(json!({ "parent_send": parent_send, "child_recv": child_recv, "delivered": delivered }))
    }
    let (first, second) = if child_first {
        let first = child_to_parent(holder, index, parent_end)?;
        (first, parent_to_child(holder, index, parent_end)?)
    } else {
        let first = parent_to_child(holder, index, parent_end)?;
        (first, child_to_parent(holder, index, parent_end)?)
    };
    let works = first["delivered"] == true && second["delivered"] == true;
    Ok(json!({
        "first_sender": if child_first { "connecting_side" } else { "accepting_side" },
        "first_exchange": first,
        "second_exchange": second,
        "works": works,
    }))
}

/// A copy of this executable under another path: the "peer". It has its own
/// application identifier and is never named in a filter. The file is
/// deleted when the guard is dropped.
struct PeerCopy(PathBuf);

impl PeerCopy {
    fn create(exe: &Path) -> Result<Self, String> {
        // <target dir>/debug/.../<exe> -> <target dir>/tmp; the OS temporary
        // directory if the executable was started from somewhere else.
        let directory = exe
            .ancestors()
            .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "debug" || name == "release"))
            .and_then(Path::parent)
            .map_or_else(std::env::temp_dir, |target| target.join("tmp"));
        std::fs::create_dir_all(&directory).map_err(text)?;
        let path = directory.join(format!("wfp-deny-retry-peer-{}.exe", std::process::id()));
        std::fs::copy(exe, &path).map_err(text)?;
        Ok(Self(path))
    }
}

impl Drop for PeerCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The receive/accept layer of the same IP version as a connect layer.
fn accept_layer(connect: Layer) -> Layer {
    match connect {
        Layer::ConnectV4 => Layer::RecvAcceptV4,
        Layer::ConnectV6 => Layer::RecvAcceptV6,
        other => other,
    }
}

/// Phase H: deny / allow / retry through `Engine::set_blocked_apps`, with the
/// inbound side exercised by the peer.
fn phase_block_set(exe: &Path, app: &AppId, endpoints: &[Endpoint], checks: &mut Checks) -> Result<Value, String> {
    let peer = PeerCopy::create(exe)?;
    let peer_app = AppId::from_file(&peer.0).map_err(text)?;
    let nt_path = app.nt_path().to_string();

    // Win32 paths -> identifiers; one path cannot be converted and is reported.
    let missing = peer.0.with_file_name("wfp-deny-retry-no-such-file.exe");
    let resolved = resolve_apps(&[exe.to_path_buf(), missing]);
    let resolve_ok = resolved.apps.len() == 1
        && resolved.apps.first().is_some_and(|entry| entry.app == *app && entry.index == 0)
        && resolved.unresolved.len() == 1
        && resolved
            .unresolved
            .first()
            .is_some_and(|entry| entry.index == 1 && matches!(entry.error, WfpError::ImageNotFound { .. }));
    checks.add(
        "H.resolve.one_path_converted_one_reported",
        resolve_ok,
        json!({
            "resolved": resolved.apps.len(),
            "unresolved": resolved
                .unresolved
                .iter()
                .map(|entry| json!({ "index": entry.index, "error": entry.error.to_string(), "usage_error": entry.error.is_usage_error() }))
                .collect::<Vec<_>>(),
        }),
    );

    let engine = Engine::open_dynamic().map_err(text)?;
    let collected = engine.net_events_collected().map_err(text)?;
    checks.add("H.net_events_are_collected", collected && engine.check_net_events().is_ok(), json!(collected));
    let queue: BoundedQueue<Seen> = BoundedQueue::new(4096);
    let subscription = {
        let (queue, app) = (queue.clone(), app.clone());
        NetEventSubscription::subscribe(&engine, move |drop| {
            let received_filetime = now_filetime();
            if drop.app_path.as_deref().is_some_and(|path| app.matches_nt_path(path)) {
                queue.push(Seen { received_filetime, drop });
            }
        })
        .map_err(text)?
    };
    let mut log = EventLog { queue: queue.clone(), all: Vec::new() };

    // Connections the parent ACCEPTS from the peer before anything is blocked.
    let hold_args: Vec<String> = std::iter::once("hold".to_string())
        .chain(endpoints.iter().map(|endpoint| endpoint.address.to_string()))
        .collect();
    let mut holder = Piped::spawn(&peer.0, &hold_args)?;
    let mut connected = Vec::new();
    for _ in endpoints {
        let reply = holder.read_reply()?;
        if !is_ok(&reply) {
            return Err(format!("the peer could not connect before the block: {reply}"));
        }
        connected.push(reply);
    }
    let mut accepted_ends: Vec<TcpStream> = Vec::new();
    let mut accepted_before = Vec::new();
    for (index, (endpoint, reply)) in endpoints.iter().zip(&connected).enumerate() {
        let mut parent_end =
            endpoint.accept_pending().pop().ok_or("the peer's connection did not reach its listener")?;
        parent_end.set_nonblocking(false).map_err(text)?;
        parent_end.set_read_timeout(Some(IO_TIMEOUT)).map_err(text)?;
        parent_end.set_write_timeout(Some(IO_TIMEOUT)).map_err(text)?;
        parent_end.set_nodelay(true).map_err(text)?;
        let exchange = exercise(&mut holder, index, &mut parent_end, true)?;
        checks.add(
            &format!("H.inbound.{}.accepted_connection_works_before_the_block", endpoint.family),
            exchange["works"] == true,
            json!(exchange["works"]),
        );
        accepted_before
            .push(json!({ "conn": index, "family": endpoint.family, "peer_connected": reply, "exchange": exchange }));
        accepted_ends.push(parent_end);
    }

    // Deny: "the set of blocked applications is now { this executable }".
    let first = engine.set_blocked_apps(std::slice::from_ref(app)).map_err(text)?;
    checks.add(
        "H.set.first_call_adds_four_filters_for_the_application",
        first.added == [nt_path.clone()]
            && first.removed.is_empty()
            && first.repaired.is_empty()
            && (first.filters_added, first.filters_removed) == (4, 0)
            && first.blocked.len() == 1
            && engine.is_owner(),
        json!({ "added": first.added.len(), "filters_added": first.filters_added, "filters_removed": first.filters_removed }),
    );
    let again = engine.set_blocked_apps(&[app.clone(), app.clone()]).map_err(text)?;
    checks.add(
        "H.set.the_same_set_again_changes_nothing",
        again.is_noop() && again.blocked == first.blocked,
        json!({ "filters_added": again.filters_added, "filters_removed": again.filters_removed }),
    );
    let set = again.blocked.clone();
    let filters = set.apps().first().map(|blocked| blocked.filters).ok_or("the block set is empty")?;
    let listed = engine.list_own_filters().map_err(text)?;

    let mut per_family = serde_json::Map::new();
    let mut accepted_cut = 0usize;
    for (index, (endpoint, parent_end)) in endpoints.iter().zip(accepted_ends.iter_mut()).enumerate() {
        let family = endpoint.family;
        let port = endpoint.address.port();
        let connect_filter = filters.get(endpoint.layer);
        let accept_filter = filters.get(accept_layer(endpoint.layer));

        // Outbound: this process connects to its own listener.
        let probe = connect_once(endpoint.address);
        let outbound_event = log
            .wait_for(EVENT_TIMEOUT, |seen| seen.drop.filter_id == connect_filter && !seen.drop.is_reauthorization());
        let outbound_observation = outbound_event.as_ref().map(|seen| seen.drop.attribute(&[]).into_observation());
        let outbound_ok = is_blocked(&probe)
            && outbound_event.as_ref().is_some_and(|seen| set.app_of_filter(seen.drop.filter_id).is_some())
            && matches!(
                &outbound_observation,
                Some(ObservationKind::NetworkAttempt {
                    process: None,
                    direction: Some(NetDirection::Outbound),
                    remote_port: Some(remote_port),
                    blocked: true,
                    existing_connection: false,
                    ..
                }) if *remote_port == port
            );
        checks.add(
            &format!("H.outbound.{family}.refused_10013_and_reported_by_a_block_set_filter"),
            outbound_ok,
            json!({ "outcome": probe["outcome"], "os_error": probe["os_error"], "event_received": outbound_event.is_some() }),
        );

        // Inbound, a new connection: the peer connects to the parent's listener.
        let attempt = run_client(&peer.0, endpoint.address)?;
        let inbound_event =
            log.wait_for(EVENT_TIMEOUT, |seen| seen.drop.filter_id == accept_filter && !seen.drop.is_reauthorization());
        let reached_listener = endpoint.accept_pending().len();
        let inbound_observation = inbound_event.as_ref().map(|seen| seen.drop.attribute(&[]).into_observation());
        let inbound_ok = !is_ok(&attempt)
            && reached_listener == 0
            && matches!(
                &inbound_observation,
                Some(ObservationKind::NetworkAttempt {
                    process: None,
                    direction: Some(NetDirection::Inbound),
                    local_port: Some(local_port),
                    blocked: true,
                    existing_connection: false,
                    ..
                }) if *local_port == port
            );
        checks.add(
            &format!("H.inbound.{family}.new_connection_refused_and_reported_at_receive_accept"),
            inbound_ok,
            json!({
                "peer_outcome": attempt["outcome"],
                "peer_os_error": attempt["os_error"],
                "peer_elapsed_us": attempt["elapsed_us"],
                "accepted_by_listener": reached_listener,
                "event_received": inbound_event.is_some(),
            }),
        );

        // Inbound, a connection accepted before the block. A measurement, not
        // an expectation: the check only asks that the socket outcome and the
        // events agree.
        let exchange = exercise(&mut holder, index, parent_end, true)?;
        let was_cut = exchange["works"] != true;
        accepted_cut += usize::from(was_cut);
        let version = endpoint.layer.ip_version();
        let cut_event = if was_cut {
            log.wait_for(EVENT_TIMEOUT, |seen| {
                seen.drop.is_reauthorization()
                    && set.owns(seen.drop.filter_id)
                    && seen.drop.layer().is_some_and(|layer| layer.ip_version() == version)
            })
        } else {
            None
        };
        let cut_observation = cut_event.as_ref().map(|seen| seen.drop.attribute(&[]).into_observation());
        let consistent = !was_cut
            || matches!(
                &cut_observation,
                Some(ObservationKind::NetworkAttempt { blocked: true, existing_connection: true, .. })
            );
        checks.add(
            &format!("H.inbound.{family}.accepted_connection_outcome_agrees_with_the_events"),
            consistent,
            json!({
                "cut": was_cut,
                "reauthorization_event_received": cut_event.is_some(),
                "event_layer": cut_event.as_ref().and_then(|seen| seen.drop.layer()).map(Layer::sdk_name),
                "event_reauth_reason": cut_event.as_ref().and_then(|seen| seen.drop.reauth_reason),
            }),
        );

        per_family.insert(
            family.to_string(),
            json!({
                "outbound": {
                    "filter_id": connect_filter,
                    "attempt": probe,
                    "net_event": outbound_event.as_ref().map(Seen::to_json),
                    "observation": outbound_observation,
                },
                "inbound_new_connection": {
                    "filter_id": accept_filter,
                    "peer_attempt": attempt,
                    "accepted_by_listener": reached_listener,
                    "net_event": inbound_event.as_ref().map(Seen::to_json),
                    "observation": inbound_observation,
                },
                "inbound_accepted_before_the_block": {
                    "cut": was_cut,
                    "exchange": exchange,
                    "net_event": cut_event.as_ref().map(Seen::to_json),
                    "observation": cut_observation,
                },
            }),
        );
    }

    // Allow: the set is empty again; retry in both directions.
    let emptied = engine.set_blocked_apps(&[]).map_err(text)?;
    let left = engine.list_own_filters().map_err(text)?.len();
    checks.add(
        "H.set.empty_set_removes_the_four_filters",
        emptied.removed == [nt_path.clone()]
            && emptied.added.is_empty()
            && (emptied.filters_added, emptied.filters_removed) == (0, 4)
            && emptied.blocked.is_empty()
            && left == 0,
        json!({ "filters_removed": emptied.filters_removed, "own_filters_left": left }),
    );
    let mut retry = serde_json::Map::new();
    for (index, (endpoint, parent_end)) in endpoints.iter().zip(accepted_ends.iter_mut()).enumerate() {
        let probe = connect_once(endpoint.address);
        let attempt = run_client(&peer.0, endpoint.address)?;
        let reached_listener = endpoint.accept_pending().len();
        checks.add(
            &format!("H.retry.{}.outbound_and_inbound_ok_after_the_set_is_emptied", endpoint.family),
            is_ok(&probe) && is_ok(&attempt) && reached_listener == 2,
            json!({ "outbound": probe["outcome"], "inbound": attempt["outcome"], "accepted_by_listener": reached_listener }),
        );
        let exchange = exercise(&mut holder, index, parent_end, true)?;
        retry.insert(
            endpoint.family.to_string(),
            json!({
                "outbound": probe,
                "inbound": attempt,
                "accepted_by_listener": reached_listener,
                "connection_accepted_before_the_block_works_again": exchange["works"],
            }),
        );
    }
    let _ = holder.command("quit");
    drop(holder);
    drop(accepted_ends);

    let stats = subscription.stats();
    let unsubscribe = subscription.unsubscribe().map_err(text);
    log.drain();
    drop(engine);
    let after = Engine::open_dynamic().map_err(text)?.own_objects().map_err(text)?;
    checks.add(
        "H.fresh_session_finds_no_radar13_object",
        !after.provider_present && !after.sublayer_present && after.filters.is_empty(),
        json!({
            "provider_present": after.provider_present,
            "sublayer_present": after.sublayer_present,
            "filters": after.filters.len(),
        }),
    );
    let peer_path = peer.0.clone();
    drop(peer);
    checks.add("H.peer_copy_removed", !peer_path.exists(), json!(!peer_path.exists()));

    Ok(json!({
        "what": "Engine::set_blocked_apps: block at connect and receive/accept, IPv4 and IPv6, in one transaction",
        "peer": {
            "note": "a copy of this executable under another path; never filtered",
            "application_id_differs": peer_app != *app,
        },
        "first_call": first,
        "own_filters_listed": listed,
        "accepted_before_the_block": accepted_before,
        "while_blocked": per_family,
        "accepted_connections_cut_by_the_block": accepted_cut,
        "emptied": emptied,
        "retry_after_the_set_is_emptied": retry,
        "subscription": stats,
        "unsubscribe": match &unsubscribe { Ok(()) => json!("ok"), Err(e) => json!(e) },
        "net_events": log.all.iter().map(Seen::to_json).collect::<Vec<_>>(),
    }))
}

/// Phase I: one scope of the block set, and what it does to this user's
/// processes: the parent's own connect, a `client` child's connect, and the
/// peer's connect to the parent's listener. `refusing`: the filters that
/// must refuse all three (and report them), or `None` when all three must
/// connect.
fn exercise_scope(
    exe: &Path,
    peer: &Path,
    endpoints: &[Endpoint],
    refusing: Option<r13_wfp::LayerFilters>,
    log: &mut EventLog,
) -> Result<(bool, Value), String> {
    let expect_refused = refusing.is_some();
    let mut all_as_expected = true;
    let mut per_family = serde_json::Map::new();
    for endpoint in endpoints {
        let own = connect_once(endpoint.address);
        let child = run_client(exe, endpoint.address)?;
        let inbound = run_client(peer, endpoint.address)?;
        let reached_listener = endpoint.accept_pending().len();
        let (outbound_event, inbound_event) = match refusing {
            Some(filters) => {
                let connect_filter = filters.get(endpoint.layer);
                let accept_filter = filters.get(accept_layer(endpoint.layer));
                let outbound = log.wait_for(EVENT_TIMEOUT, |seen| {
                    seen.drop.filter_id == connect_filter && !seen.drop.is_reauthorization()
                });
                let inbound = log.wait_for(EVENT_TIMEOUT, |seen| {
                    seen.drop.filter_id == accept_filter && !seen.drop.is_reauthorization()
                });
                (outbound, inbound)
            }
            None => (None, None),
        };
        let as_expected = if expect_refused {
            is_blocked(&own)
                && is_blocked(&child)
                && !is_ok(&inbound)
                && reached_listener == 0
                && outbound_event.is_some()
                && inbound_event.is_some()
        } else {
            is_ok(&own) && is_ok(&child) && is_ok(&inbound) && reached_listener == 3
        };
        all_as_expected &= as_expected;
        per_family.insert(
            endpoint.family.to_string(),
            json!({
                "as_expected": as_expected,
                "this_process": { "outcome": own["outcome"], "os_error": own["os_error"] },
                "client_child_of_the_same_user": { "outcome": child["outcome"], "os_error": child["os_error"] },
                "peer_into_this_process": {
                    "outcome": inbound["outcome"],
                    "os_error": inbound["os_error"],
                    "elapsed_us": inbound["elapsed_us"],
                },
                "accepted_by_listener": reached_listener,
                "outbound_net_event": outbound_event.as_ref().map(Seen::to_json),
                "inbound_net_event": inbound_event.as_ref().map(Seen::to_json),
            }),
        );
    }
    Ok((all_as_expected, Value::Object(per_family)))
}

/// Phase I: the block set with user scopes (see the module documentation).
fn phase_user_scope(exe: &Path, app: &AppId, endpoints: &[Endpoint], checks: &mut Checks) -> Result<Value, String> {
    let me = UserSid::of_current_process().map_err(text)?;
    let other = UserSid::parse(OTHER_USER).map_err(text)?;
    let administrators = UserSid::parse(ADMINISTRATORS).map_err(text)?;
    let nt_path = app.nt_path().to_string();
    let peer = PeerCopy::create(exe)?;
    let name = |user: &UserSid| BlockTargetName { nt_path: nt_path.clone(), user: Some(user.clone()) };

    let engine = Engine::open_dynamic().map_err(text)?;
    let queue: BoundedQueue<Seen> = BoundedQueue::new(4096);
    let subscription = {
        let (queue, app) = (queue.clone(), app.clone());
        NetEventSubscription::subscribe(&engine, move |drop| {
            let received_filetime = now_filetime();
            if drop.app_path.as_deref().is_some_and(|path| app.matches_nt_path(path)) {
                queue.push(Seen { received_filetime, drop });
            }
        })
        .map_err(text)?
    };
    let mut log = EventLog { queue: queue.clone(), all: Vec::new() };

    let mut scopes = Vec::new();
    let mut previous: Option<&UserSid> = None;
    for (label, user, expect_refused) in
        [("this_user", &me, true), ("local_service", &other, false), ("administrators_group", &administrators, true)]
    {
        let target = BlockTarget::for_user(app.clone(), user.clone());
        let change = engine.set_blocked(std::slice::from_ref(&target)).map_err(text)?;
        let listed = engine.list_own_filters().map_err(text)?;
        let shaped = listed.len() == 4
            && listed.iter().all(|filter| {
                filter.conditions == 2
                    && filter.user.as_ref() == Some(user)
                    && filter.app_path.as_deref() == Some(nt_path.as_str())
                    && !filter.persistent
            });
        let swapped = match previous {
            None => {
                change.targets_added == [name(user)]
                    && change.targets_removed.is_empty()
                    && change.added == [nt_path.clone()]
                    && (change.filters_added, change.filters_removed) == (4, 0)
            }
            Some(before) => {
                change.targets_added == [name(user)]
                    && change.targets_removed == [name(before)]
                    && change.added == [nt_path.clone()]
                    && change.removed.is_empty()
                    && (change.filters_added, change.filters_removed) == (4, 4)
            }
        };
        checks.add(
            &format!("I.{label}.four_filters_with_the_application_and_this_user_condition"),
            shaped && swapped && engine.is_owner(),
            json!({
                "filters_listed": listed.len(),
                "two_conditions_and_this_user_each": shaped,
                "filters_added": change.filters_added,
                "filters_removed": change.filters_removed,
                "targets_added": change.targets_added,
                "targets_removed": change.targets_removed,
                "applications_added": change.added,
                "applications_removed": change.removed,
            }),
        );
        let again = engine.set_blocked(&[target.clone(), target]).map_err(text)?;
        checks.add(
            &format!("I.{label}.the_same_target_again_changes_nothing"),
            again.is_noop(),
            json!(again.is_noop()),
        );
        let filters = again.blocked.target(&nt_path, Some(user)).map(|blocked| blocked.filters);
        let filters = filters.ok_or("the scoped target is not in the block set")?;
        let refusing = expect_refused.then_some(filters);
        let (as_expected, per_family) = exercise_scope(exe, &peer.0, endpoints, refusing, &mut log)?;
        let verdict = if expect_refused { "refused" } else { "connect" };
        checks.add(&format!("I.{label}.this_users_processes_{verdict}"), as_expected, per_family.clone());
        scopes.push(json!({
            "scope": label,
            "user": user.as_str(),
            "expected": verdict,
            "filters": listed,
            "per_family": per_family,
        }));
        previous = Some(user);
    }

    let emptied = engine.set_blocked(&[]).map_err(text)?;
    let left = engine.list_own_filters().map_err(text)?.len();
    checks.add(
        "I.set.empty_set_removes_the_scoped_filters",
        emptied.targets_removed == [name(&administrators)]
            && emptied.removed == [nt_path.clone()]
            && (emptied.filters_added, emptied.filters_removed) == (0, 4)
            && left == 0,
        json!({ "filters_removed": emptied.filters_removed, "own_filters_left": left }),
    );
    let (retry_ok, retry) = exercise_scope(exe, &peer.0, endpoints, None, &mut log)?;
    checks.add("I.retry.everything_connects_after_the_set_is_emptied", retry_ok, retry.clone());

    let stats = subscription.stats();
    let unsubscribe = subscription.unsubscribe().map_err(text);
    log.drain();
    drop(engine);
    let after = Engine::open_dynamic().map_err(text)?.own_objects().map_err(text)?;
    checks.add(
        "I.fresh_session_finds_no_radar13_object",
        !after.provider_present && !after.sublayer_present && after.filters.is_empty(),
        json!({ "filters": after.filters.len() }),
    );
    let peer_path = peer.0.clone();
    drop(peer);
    checks.add("I.peer_copy_removed", !peer_path.exists(), json!(!peer_path.exists()));

    Ok(json!({
        "what": "Engine::set_blocked with BlockTarget::for_user: the same four layers, each filter with the application and one user condition",
        "other_user": "S-1-5-19 (Local Service): an account no process of this run has; no account was created",
        "not_shown": "a process of another person's account (no second interactive account was used)",
        "scopes": scopes,
        "emptied": { "targets_removed": emptied.targets_removed, "filters_removed": emptied.filters_removed },
        "retry_after_the_set_is_emptied": retry,
        "subscription": stats,
        "unsubscribe": match &unsubscribe { Ok(()) => json!("ok"), Err(e) => json!(e) },
        "net_events": log.all.iter().map(Seen::to_json).collect::<Vec<_>>(),
    }))
}

fn role_parent(args: &[String]) -> i32 {
    let out = args.iter().position(|a| a == "--out").and_then(|i| args.get(i + 1)).map(PathBuf::from);
    let (mut report, pass) = match run_parent() {
        Ok(result) => result,
        Err(error) => (json!({ "experiment": "wfp-deny-retry", "verdict": "error", "error": error }), false),
    };
    let Some(tail) = repository_tail() else {
        eprintln!("the repository root has no drive letter; refusing to write a report that may hold absolute paths");
        return 4;
    };
    let me = UserSid::of_current_process().ok();
    if let Some(me) = &me {
        replace_text(&mut report, me.as_str(), THIS_USER);
    }
    make_paths_relative(&mut report, &tail);
    let leaks = private_report(&report, &tail, me.as_ref());
    if !leaks.is_empty() {
        // Only where, never what: the values are what must not be shown.
        eprintln!("privacy guard: the report still holds private data at {leaks:?}; nothing was written");
        return 4;
    }
    let rendered = serde_json::to_string_pretty(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
    println!("{rendered}");
    if let Some(path) = out
        && let Err(error) = std::fs::write(&path, format!("{rendered}\n"))
    {
        eprintln!("could not write {}: {error}", path.display());
        return 3;
    }
    if pass { 0 } else { 2 }
}

// --------------------------------------------------------------- privacy --
//
// The report is stored in the repository, so it must not carry where the
// repository lives on this computer (the directories above it name the
// owner), any other absolute path, the computer's name, an account SID of
// this computer or a process id.
//
// 0. The running user's SID (phase I scopes filters to it) is replaced by
//    `this-user` in every string.
// 1. Every string of the report is rewritten: each path into the repository
//    (DOS form `C:\…\<repo>\x` and NT form `\device\harddiskvolumeN\…\<repo>\x`,
//    the latter lower-case as the engine reports it) becomes relative to the
//    repository root (`x`); a path that is not in the repository is replaced,
//    from where it starts to the end of the string, by `outside-the-repository`.
// 2. A guard then walks the result. It refuses the report (nothing is written,
//    exit code 4, only the JSON pointers are printed) if any key or string
//    still holds the repository's absolute location, a drive-letter path,
//    an NT device path, the user profile directory, the computer name, the
//    running user's SID or any `S-1-5-21-` account SID, or if any key is
//    `pid`. Well-known SIDs (`S-1-5-19`, `S-1-5-32-544`) name no person and
//    stay.

/// Step 0: every occurrence of `from` in the strings of the report becomes `to`.
fn replace_text(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::String(text) if text.contains(from) => *text = text.replace(from, to),
        Value::Array(items) => items.iter_mut().for_each(|item| replace_text(item, from, to)),
        Value::Object(map) => map.values_mut().for_each(|item| replace_text(item, from, to)),
        _ => {}
    }
}

/// What replaces an absolute path that is not inside the repository.
const OUTSIDE_REPOSITORY: &str = "outside-the-repository";

/// The repository root without its drive, lower-case ASCII, ending in `\`:
/// `\<dirs>\<repo>\`. It matches both the DOS and the NT form of a path into
/// the repository. `None` if the root has no drive letter.
fn repository_tail() -> Option<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?.parent()?;
    let text = root.to_str()?.replace('/', "\\");
    if text.as_bytes().get(1) != Some(&b':') {
        return None;
    }
    let without_drive = text.get(2..)?.trim_end_matches('\\');
    Some(format!("{}\\", without_drive.to_ascii_lowercase()))
}

/// Where the path that contains byte `at` of `text` starts: after the last
/// space, quote, bracket, `=` or `,` before it.
fn path_start(text: &str, at: usize) -> usize {
    text.get(..at)
        .and_then(|before| before.rfind(|c: char| c.is_whitespace() || "\"'([{=,".contains(c)))
        .map_or(0, |separator| separator + 1)
}

/// Step 1 for one string.
fn relative_text(text: &str, tail: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // `to_ascii_lowercase` keeps every byte offset, so offsets found in the
    // lower-case copy are valid in `rest`.
    while let Some(at) = rest.to_ascii_lowercase().find(tail) {
        let start = path_start(rest, at);
        out.push_str(rest.get(..start).unwrap_or_default());
        rest = rest.get(at + tail.len()..).unwrap_or_default();
    }
    let lower = rest.to_ascii_lowercase();
    let absolute = [lower.find(":\\"), lower.find("\\device\\"), lower.find("\\\\?\\")].into_iter().flatten().min();
    match absolute {
        Some(at) => {
            // A drive letter belongs to the path: start before it.
            let at = if lower.get(at..at + 2) == Some(":\\") { at.saturating_sub(1) } else { at };
            out.push_str(rest.get(..path_start(rest, at)).unwrap_or_default());
            out.push_str(OUTSIDE_REPOSITORY);
        }
        None => out.push_str(rest),
    }
    out
}

/// Step 1 for the whole report.
fn make_paths_relative(value: &mut Value, tail: &str) {
    match value {
        Value::String(text) => *text = relative_text(text, tail),
        Value::Array(items) => items.iter_mut().for_each(|item| make_paths_relative(item, tail)),
        Value::Object(map) => map.values_mut().for_each(|item| make_paths_relative(item, tail)),
        _ => {}
    }
}

/// Step 2: the JSON pointers of every key or string that must not be stored.
fn private_report(value: &Value, tail: &str, me: Option<&UserSid>) -> Vec<String> {
    let mut needles = vec![tail.to_owned(), ":\\".to_owned(), "\\device\\".to_owned(), "s-1-5-21-".to_owned()];
    needles.extend(me.map(|sid| sid.as_str().to_ascii_lowercase()));
    for name in ["USERPROFILE", "COMPUTERNAME"] {
        if let Ok(found) = std::env::var(name)
            && found.len() >= 4
        {
            needles.push(found.to_ascii_lowercase());
        }
    }
    let mut leaks = Vec::new();
    find_private(value, &needles, String::new(), &mut leaks);
    leaks
}

fn find_private(value: &Value, needles: &[String], pointer: String, leaks: &mut Vec<String>) {
    let private = |text: &str| {
        let lower = text.to_ascii_lowercase();
        needles.iter().any(|needle| lower.contains(needle.as_str()))
    };
    match value {
        Value::String(text) if private(text) => leaks.push(pointer),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                find_private(item, needles, format!("{pointer}/{index}"), leaks);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let here = format!("{pointer}/{key}");
                if key == "pid" || private(key) {
                    leaks.push(here.clone());
                }
                find_private(item, needles, here, leaks);
            }
        }
        _ => {}
    }
}

fn run_parent() -> Result<(Value, bool), String> {
    let mut checks = Checks(Vec::new());
    let exe = std::env::current_exe().map_err(text)?;
    let app = AppId::from_file(&exe).map_err(text)?;
    let os = Command::new("cmd").args(["/c", "ver"]).output().map_err(text)?;
    let os = String::from_utf8_lossy(&os.stdout).trim().to_string();

    // Listeners. IPv6 loopback is optional.
    let mut endpoints = vec![Endpoint::bind("v4", "127.0.0.1", Layer::ConnectV4).map_err(text)?];
    let v6_bind_error = match Endpoint::bind("v6", "::1", Layer::ConnectV6) {
        Ok(endpoint) => {
            endpoints.push(endpoint);
            None
        }
        Err(error) => Some(error.to_string()),
    };

    // Engine facts.
    let engine = Engine::open_dynamic().map_err(text)?;
    let before = engine.own_objects().map_err(text)?;
    checks.add(
        "setup.no_radar13_objects_before_the_run",
        !before.provider_present && !before.sublayer_present && before.filters.is_empty(),
        json!({
            "provider_present": before.provider_present,
            "sublayer_present": before.sublayer_present,
            "filters": before.filters.len(),
        }),
    );
    let options = engine.net_event_options().map_err(text)?;
    let mut layer_ids = serde_json::Map::new();
    let mut layer_ids_match = true;
    for layer in Layer::ALL {
        let live = engine.layer_runtime_id(layer).map_err(text)?;
        layer_ids_match &= live == layer.runtime_id();
        layer_ids.insert(layer.sdk_name().to_string(), json!({ "live": live, "constant": layer.runtime_id() }));
    }
    checks.add("setup.layer_runtime_ids_match_constants", layer_ids_match, Value::Object(layer_ids.clone()));
    let ensured = engine.ensure_provider_and_sublayer().map_err(text)?;
    let weights = engine.sublayer_weights().map_err(text)?;

    // Net events: keep only those about this executable (other programs'
    // drops are counted, never stored).
    let queue: BoundedQueue<Seen> = BoundedQueue::new(4096);
    let foreign_events = Arc::new(AtomicU64::new(0));
    let subscription = {
        let (queue, foreign, app) = (queue.clone(), Arc::clone(&foreign_events), app.clone());
        NetEventSubscription::subscribe(&engine, move |drop| {
            let received_filetime = now_filetime();
            if drop.app_path.as_deref().is_some_and(|path| app.matches_nt_path(path)) {
                queue.push(Seen { received_filetime, drop });
            } else {
                foreign.fetch_add(1, Ordering::Relaxed);
            }
        })
        .map_err(text)?
    };
    let mut log = EventLog { queue: queue.clone(), all: Vec::new() };

    // ------------------------------------------------------------ phase A --
    let mut phase_a = serde_json::Map::new();
    for endpoint in &endpoints {
        let attempt = run_client(&exe, endpoint.address)?;
        let accepted = endpoint.accept_pending().len();
        checks.add(
            &format!("A.{}.baseline_connect_ok", endpoint.family),
            is_ok(&attempt) && accepted == 1,
            json!({ "outcome": attempt["outcome"], "accepted_by_listener": accepted }),
        );
        phase_a.insert(endpoint.family.to_string(), json!({ "attempt": attempt, "accepted_by_listener": accepted }));
    }

    // --------------------------------------------- phase D, preparation --
    // Two IPv4 connections (one per "who sends first" case) and one IPv6.
    let mut held_targets: Vec<(usize, bool)> = vec![(0, true), (0, false)];
    if endpoints.len() > 1 {
        held_targets.push((1, true));
    }
    let hold_args: Vec<String> = std::iter::once("hold".to_string())
        .chain(held_targets.iter().map(|(endpoint, _)| endpoints[*endpoint].address.to_string()))
        .collect();
    let mut holder = Piped::spawn(&exe, &hold_args)?;
    let mut connect_replies = Vec::new();
    for _ in &held_targets {
        connect_replies.push(holder.read_reply()?);
    }
    // Pair every connection with its accepted end by the client's local port.
    let mut pending: Vec<TcpStream> = endpoints.iter().flat_map(Endpoint::accept_pending).collect();
    let mut held: Vec<(Value, TcpStream, bool, &'static str)> = Vec::new();
    for ((endpoint_index, child_first), connected) in held_targets.iter().zip(connect_replies) {
        let endpoint = &endpoints[*endpoint_index];
        if !is_ok(&connected) {
            return Err(format!("hold child could not connect before the block: {connected}"));
        }
        let local_port = connected["local_port"].as_u64();
        let position = pending
            .iter()
            .position(|stream| {
                stream.peer_addr().is_ok_and(|peer| {
                    peer.is_ipv4() == endpoint.address.is_ipv4() && Some(u64::from(peer.port())) == local_port
                })
            })
            .ok_or("a held connection did not reach its listener")?;
        let parent_end = pending.swap_remove(position);
        parent_end.set_nonblocking(false).map_err(text)?;
        parent_end.set_read_timeout(Some(IO_TIMEOUT)).map_err(text)?;
        parent_end.set_write_timeout(Some(IO_TIMEOUT)).map_err(text)?;
        parent_end.set_nodelay(true).map_err(text)?;
        held.push((connected, parent_end, *child_first, endpoint.family));
    }
    let mut established_before = Vec::new();
    for (index, (connected, parent_end, child_first, family)) in held.iter_mut().enumerate() {
        let exchange = exercise(&mut holder, index, parent_end, *child_first)?;
        checks.add(
            &format!("D.conn{index}.{family}.works_before_the_block"),
            exchange["works"] == true,
            json!(exchange["works"]),
        );
        established_before
            .push(json!({ "conn": index, "family": family, "connected": connected, "exchange": exchange }));
    }

    // ------------------------------------------------------------ phase B --
    let transaction = engine.begin_transaction().map_err(text)?;
    let mut block_ids: Vec<(Layer, FilterId)> = Vec::new();
    for endpoint in &endpoints {
        let name = format!("RADAR-13 lab: block {}", endpoint.layer.sdk_name());
        let id = transaction.add_app_filter(endpoint.layer, &app, Action::Block, BLOCK_WEIGHT, &name).map_err(text)?;
        block_ids.push((endpoint.layer, id));
    }
    let commit_started = Instant::now();
    transaction.commit().map_err(text)?;
    let block_committed = Instant::now();
    let block_commit_us = (block_committed - commit_started).as_micros() as u64;
    let block_committed_filetime = now_filetime();

    let mut phase_b = serde_json::Map::new();
    phase_b.insert(
        "filters_added_in_one_transaction".into(),
        json!(
            block_ids
                .iter()
                .map(|(layer, id)| json!({ "layer": layer.sdk_name(), "filter_id": id }))
                .collect::<Vec<_>>()
        ),
    );
    phase_b.insert("commit_us".into(), json!(block_commit_us));
    phase_b.insert("committed_filetime".into(), json!(block_committed_filetime));

    for endpoint in &endpoints {
        let family = endpoint.family;
        let filter_id =
            block_ids.iter().find(|(layer, _)| *layer == endpoint.layer).map(|(_, id)| *id).ok_or("no block id")?;
        let port = endpoint.address.port();
        let ours = |seen: &Seen| {
            seen.drop.filter_id == filter_id && seen.drop.remote_port == Some(port) && !seen.drop.is_reauthorization()
        };

        // 1. The first attempt after the commit, made by this very process
        //    (same executable, so the same application identifier).
        let since_commit_us = block_committed.elapsed().as_micros() as u64;
        let probe = connect_once(endpoint.address);
        checks.add(
            &format!("B.{family}.first_connect_after_commit_blocked_10013"),
            is_blocked(&probe),
            json!({
                "outcome": probe["outcome"],
                "os_error": probe["os_error"],
                "started_us_after_commit": since_commit_us,
            }),
        );
        let probe_event = log.wait_for(EVENT_TIMEOUT, ours);

        // 2. The attempt by a separate client process.
        let attempt = run_client(&exe, endpoint.address)?;
        checks.add(
            &format!("B.{family}.client_connect_blocked_10013"),
            is_blocked(&attempt),
            json!({
                "outcome": attempt["outcome"],
                "os_error": attempt["os_error"],
                "elapsed_us": attempt["elapsed_us"],
            }),
        );
        let attempt_event = log.wait_for(EVENT_TIMEOUT, ours);
        let accepted = endpoint.accept_pending().len();
        checks.add(
            &format!("B.{family}.nothing_reached_the_listener"),
            accepted == 0,
            json!({ "accepted_by_listener": accepted }),
        );

        let describe = |attempt: &Value, event: &Option<Seen>| match event {
            None => json!({ "received": false, "waited_ms": EVENT_TIMEOUT.as_millis() as u64 }),
            Some(seen) => {
                let started = attempt["started_filetime"].as_u64().unwrap_or(0);
                let finished = attempt["finished_filetime"].as_u64().unwrap_or(0);
                json!({
                    "received": true,
                    "engine_timestamp_minus_attempt_start_us": filetime_diff_us(seen.drop.at_filetime, started),
                    "delivered_after_attempt_start_us": filetime_diff_us(seen.received_filetime, started),
                    "delivered_after_attempt_end_us": filetime_diff_us(seen.received_filetime, finished),
                    "event": seen.to_json(),
                })
            }
        };
        for (label, event) in [("first_connect", &probe_event), ("client", &attempt_event)] {
            let complete = event.as_ref().is_some_and(|seen| {
                let drop = &seen.drop;
                drop.app_path.as_deref().is_some_and(|path| app.matches_nt_path(path))
                    && drop.layer() == Some(endpoint.layer)
                    && drop.remote_address == Some(endpoint.address.ip())
                    && drop.remote_port == Some(port)
                    && drop.protocol == Some(6)
                    && drop.direction == Some(r13_model::NetDirection::Outbound)
            });
            checks.add(
                &format!("B.{family}.net_event_for_{label}_names_exe_filter_layer_address_port"),
                complete,
                json!({ "received": event.is_some() }),
            );
        }
        phase_b.insert(
            family.to_string(),
            json!({
                "block_filter_id": filter_id,
                "first_connect_after_commit": {
                    "started_us_after_commit": since_commit_us,
                    "attempt": probe,
                    "net_event": describe(&probe, &probe_event),
                },
                "client_attempt": { "attempt": attempt, "net_event": describe(&attempt, &attempt_event) },
                "accepted_by_listener": accepted,
            }),
        );
    }

    phase_b.insert("own_filters_listed".into(), json!(engine.list_own_filters().map_err(text)?));

    // ------------------------------------------------------------ phase G --
    // A non-loopback destination, attempted ONLY while our block is known to
    // be enforced, so that no packet leaves this machine: 192.0.2.1 is
    // TEST-NET-1 (RFC 5737), reserved for documentation.
    let v4_block = block_ids.iter().find(|(layer, _)| *layer == Layer::ConnectV4).map(|(_, id)| *id);
    let v4_block_enforced = phase_b.get("v4").is_some_and(|p| is_blocked(&p["first_connect_after_commit"]["attempt"]));
    let phase_g = match (v4_block, v4_block_enforced) {
        (Some(filter_id), true) => {
            let target: SocketAddr = SocketAddr::from(([192, 0, 2, 1], 9));
            let attempt = connect_once(target);
            let event = log.wait_for(EVENT_TIMEOUT, |seen| {
                seen.drop.remote_address == Some(target.ip()) && seen.drop.remote_port == Some(target.port())
            });
            checks.add(
                "G.non_loopback_connect_blocked_10013",
                is_blocked(&attempt),
                json!({
                    "outcome": attempt["outcome"],
                    "os_error": attempt["os_error"],
                    "elapsed_us": attempt["elapsed_us"],
                }),
            );
            let attributed_to_own_filter = event.as_ref().is_some_and(|seen| seen.drop.filter_id == filter_id);
            let flagged_loopback = event.as_ref().map(|seen| seen.drop.is_loopback);
            checks.add(
                "G.net_event_names_the_radar13_filter_and_is_not_loopback",
                attributed_to_own_filter && flagged_loopback == Some(false),
                json!({
                    "received": event.is_some(),
                    "attributed_to_own_filter": attributed_to_own_filter,
                    "is_loopback": flagged_loopback,
                }),
            );
            json!({
                "target": target.to_string(),
                "note": "attempted only with the block in place; no baseline and no retry were made for this destination",
                "attempt": attempt,
                "net_event": event.as_ref().map(Seen::to_json),
                "attributed_to_own_filter": attributed_to_own_filter,
            })
        }
        _ => {
            json!({ "skipped": "the loopback block was not enforced, so nothing was sent towards a non-local address" })
        }
    };

    // ------------------------------------- phase D: after the block exists --
    let mut established_after_block = Vec::new();
    let mut cut = 0usize;
    for (index, (_, parent_end, child_first, family)) in held.iter_mut().enumerate() {
        let exchange = exercise(&mut holder, index, parent_end, *child_first)?;
        cut += usize::from(exchange["works"] != true);
        established_after_block.push(json!({ "conn": index, "family": family, "exchange": exchange }));
    }
    // What was cut is reported by the engine as a re-authorisation drop.
    let already = log.all.iter().filter(|seen| seen.drop.is_reauthorization()).count();
    for _ in already..cut {
        if log.wait_for(EVENT_TIMEOUT, |seen| seen.drop.is_reauthorization()).is_none() {
            break;
        }
    }
    let reauth_events: Vec<Value> =
        log.all.iter().filter(|seen| seen.drop.is_reauthorization()).map(Seen::to_json).collect();
    let hypothesis_held = cut == 0;

    // ------------------------------------------------------------ phase C --
    let transaction = engine.begin_transaction().map_err(text)?;
    for (_, id) in &block_ids {
        transaction.remove_filter(*id).map_err(text)?;
    }
    let commit_started = Instant::now();
    transaction.commit().map_err(text)?;
    let removed = Instant::now();
    let removal_commit_us = (removed - commit_started).as_micros() as u64;
    let removed_filetime = now_filetime();

    let mut phase_c = serde_json::Map::new();
    phase_c.insert("commit_us".into(), json!(removal_commit_us));
    phase_c.insert("removed_filetime".into(), json!(removed_filetime));
    for endpoint in &endpoints {
        let family = endpoint.family;
        let since_removal_us = removed.elapsed().as_micros() as u64;
        let probe = connect_once(endpoint.address);
        let probe_success_us_after_removal = since_removal_us + probe["elapsed_us"].as_u64().unwrap_or(0);
        checks.add(
            &format!("C.{family}.first_connect_after_removal_ok"),
            is_ok(&probe),
            json!({
                "outcome": probe["outcome"],
                "os_error": probe["os_error"],
                "success_us_after_removal": probe_success_us_after_removal,
            }),
        );
        let attempt = run_client(&exe, endpoint.address)?;
        let client_success_us_after_removal =
            filetime_diff_us(attempt["finished_filetime"].as_u64().unwrap_or(0), removed_filetime);
        let accepted = endpoint.accept_pending().len();
        checks.add(
            &format!("C.{family}.client_retry_ok"),
            is_ok(&attempt) && accepted == 2,
            json!({ "outcome": attempt["outcome"], "os_error": attempt["os_error"], "accepted_by_listener": accepted }),
        );
        phase_c.insert(
            family.to_string(),
            json!({
                "first_connect_after_removal": {
                    "started_us_after_removal": since_removal_us,
                    "success_us_after_removal": probe_success_us_after_removal,
                    "attempt": probe,
                },
                "client_retry": {
                    "success_us_after_removal_including_process_start": client_success_us_after_removal,
                    "attempt": attempt,
                },
                "accepted_by_listener": accepted,
            }),
        );
    }

    phase_c.insert("own_filters_listed".into(), json!(engine.list_own_filters().map_err(text)?.len()));

    // ----------------------------- phase D: after the block is removed again --
    let mut established_after_removal = Vec::new();
    for (index, (_, parent_end, child_first, family)) in held.iter_mut().enumerate() {
        let exchange = exercise(&mut holder, index, parent_end, *child_first)?;
        established_after_removal.push(json!({ "conn": index, "family": family, "exchange": exchange }));
    }
    let _ = holder.command("quit");
    drop(holder);
    drop(held);

    // ------------------------------------------------------------ phase E --
    // Leave harmless permit filters behind on purpose, then close the session.
    let transaction = engine.begin_transaction().map_err(text)?;
    let mut left_behind = Vec::new();
    for layer in Layer::ALL {
        let name = format!("RADAR-13 lab: left at close {}", layer.sdk_name());
        left_behind.push(transaction.add_app_filter(layer, &app, Action::Permit, 1, &name).map_err(text)?);
    }
    transaction.commit().map_err(text)?;
    let at_close = engine.own_objects().map_err(text)?;
    let subscription_stats = subscription.stats();
    let unsubscribe = subscription.unsubscribe().map_err(text);
    log.drain();
    let close_started = Instant::now();
    drop(engine);
    let close_us = close_started.elapsed().as_micros() as u64;

    let fresh = Engine::open_dynamic().map_err(text)?;
    let scan_started = Instant::now();
    let after_close = fresh.own_objects().map_err(text)?;
    let scan_us = scan_started.elapsed().as_micros() as u64;
    checks.add(
        "E.objects_present_before_close",
        at_close.provider_present && at_close.sublayer_present && at_close.filters.len() == left_behind.len(),
        json!({ "filters": at_close.filters.len() }),
    );
    checks.add(
        "E.fresh_session_finds_no_radar13_object",
        !after_close.provider_present && !after_close.sublayer_present && after_close.filters.is_empty(),
        json!({
            "provider_present": after_close.provider_present,
            "sublayer_present": after_close.sublayer_present,
            "filters": after_close.filters.len(),
        }),
    );
    let phase_e = json!({
        "left_at_close": {
            "filter_ids": left_behind,
            "filters_listed": at_close.filters,
            "provider_present": at_close.provider_present,
            "sublayer_present": at_close.sublayer_present,
        },
        "unsubscribe": match &unsubscribe { Ok(()) => json!("ok"), Err(e) => json!(e) },
        "engine_close_us": close_us,
        "fresh_session": {
            "provider_present": after_close.provider_present,
            "sublayer_present": after_close.sublayer_present,
            "own_filters": after_close.filters,
            "filters_scanned": after_close.filters_scanned,
            "scan_us": scan_us,
        },
    });

    // ------------------------------------------------------------ phase F --
    let v4 = &endpoints[0];
    let mut owner = Piped::spawn(&exe, &["owner".to_string()])?;
    let owner_reply = owner.read_reply()?;
    if !is_ok(&owner_reply) {
        return Err(format!("owner child failed: {owner_reply}"));
    }
    let while_alive = fresh.own_objects().map_err(text)?;
    let blocked_while_alive = run_client(&exe, v4.address)?;
    checks.add(
        "F.owner_filters_visible_and_enforced",
        while_alive.filters.len() == 2 && is_blocked(&blocked_while_alive),
        json!({
            "own_filters": while_alive.filters.len(),
            "outcome": blocked_while_alive["outcome"],
            "os_error": blocked_while_alive["os_error"],
        }),
    );
    let kill_started = Instant::now();
    let kill_result = owner.child.0.kill().map_err(text);
    let _ = owner.child.0.wait();
    let killed_us = kill_started.elapsed().as_micros() as u64;
    // There is no notification to wait on here, so this is a bounded poll
    // of one cheap engine call per owner filter.
    let owner_ids: Vec<FilterId> = owner_reply["filter_ids"]
        .as_array()
        .map(|ids| ids.iter().filter_map(Value::as_u64).map(FilterId).collect())
        .unwrap_or_default();
    let mut polls = 0u32;
    let vanished_us = loop {
        polls += 1;
        let mut remaining = 0usize;
        for id in &owner_ids {
            remaining += usize::from(fresh.own_filter(*id).map_err(text)?.is_some());
        }
        if remaining == 0 || kill_started.elapsed() > VANISH_TIMEOUT {
            break kill_started.elapsed().as_micros() as u64;
        }
        std::thread::yield_now();
    };
    let after_kill = fresh.own_objects().map_err(text)?;
    let gone = after_kill.filters.is_empty() && !after_kill.provider_present && !after_kill.sublayer_present;
    checks.add(
        "F.filters_vanish_when_owner_is_killed",
        gone && owner_ids.len() == 2,
        json!({
            "own_filters": after_kill.filters.len(),
            "provider_present": after_kill.provider_present,
            "polls": polls,
            "filters_gone_us_after_kill": vanished_us,
        }),
    );
    let after_kill_attempt = run_client(&exe, v4.address)?;
    let accepted = v4.accept_pending().len();
    checks.add(
        "F.connect_ok_after_owner_is_killed",
        is_ok(&after_kill_attempt) && accepted == 1,
        json!({
            "outcome": after_kill_attempt["outcome"],
            "os_error": after_kill_attempt["os_error"],
            "accepted_by_listener": accepted,
        }),
    );
    let phase_f = json!({
        "owner": owner_reply,
        "while_owner_alive": { "own_filters": while_alive.filters, "client_attempt": blocked_while_alive },
        "kill": {
            "result": match kill_result { Ok(()) => json!("ok"), Err(e) => json!(e) },
            "kill_and_wait_us": killed_us,
        },
        "after_kill": {
            "objects_gone": gone,
            "polls": polls,
            "filters_gone_us_after_kill": vanished_us,
            "client_attempt": after_kill_attempt,
            "accepted_by_listener": accepted,
        },
    });
    drop(owner);
    drop(fresh);

    // ------------------------------------------------------------ phase H --
    let phase_h = phase_block_set(&exe, &app, &endpoints, &mut checks)?;

    // ------------------------------------------------------------ phase I --
    let phase_i = phase_user_scope(&exe, &app, &endpoints, &mut checks)?;

    // ------------------------------------------- the model view of phase A-G --
    // What `NetDrop::attribute` makes of every event when the caller's
    // process table offers no candidate: an observation without a process
    // that names the image. (During phase D two instances of this image were
    // running, the parent and the `hold` child, so naming one of them would
    // have been a guess.)
    let held_local_ports: Vec<u64> =
        established_before.iter().filter_map(|connection| connection["connected"]["local_port"].as_u64()).collect();
    let existing = |seen: &Seen| match seen.drop.attribute(&[]).into_observation() {
        ObservationKind::NetworkAttempt {
            process: None,
            image: Some(image),
            blocked: true,
            existing_connection,
            local_port,
            ..
        } if app.matches_nt_path(&image) => Some((existing_connection, local_port)),
        _ => None,
    };
    let cut_events: Vec<&Seen> = log.all.iter().filter(|seen| seen.drop.is_reauthorization()).collect();
    let cut_mapped = cut_events
        .iter()
        .all(|seen| matches!(existing(seen), Some((true, Some(port))) if held_local_ports.contains(&u64::from(port))));
    checks.add(
        "model.cut_connections_are_existing_connection_with_the_held_local_port",
        cut_events.len() == cut && cut_mapped,
        json!({ "cut": cut, "events": cut_events.len(), "held_local_ports": held_local_ports }),
    );
    let refused_events: Vec<&Seen> = log.all.iter().filter(|seen| !seen.drop.is_reauthorization()).collect();
    let refused_mapped = refused_events.iter().all(|seen| matches!(existing(seen), Some((false, Some(_)))));
    checks.add(
        "model.refused_attempts_are_not_existing_connection",
        !refused_events.is_empty() && refused_mapped,
        json!({ "events": refused_events.len() }),
    );
    let model_observations: Vec<Value> = log
        .all
        .iter()
        .map(|seen| {
            let attribution = seen.drop.attribute(&[]);
            json!({
                "filter_id": seen.drop.filter_id,
                "reauth_reason": seen.drop.reauth_reason,
                "evidence": attribution.evidence(),
                "observation": attribution.observation(),
            })
        })
        .collect();

    // ------------------------------------------------------------- report --
    let queue_stats = queue.stats();
    let loopback_classified = endpoints
        .iter()
        .all(|endpoint| phase_b.get(endpoint.family).is_some_and(|p| is_blocked(&p["client_attempt"]["attempt"])));
    let loopback_events = log.all.iter().filter(|seen| seen.drop.is_loopback).count();
    let delays: Vec<i64> =
        log.all.iter().map(|seen| filetime_diff_us(seen.received_filetime, seen.drop.at_filetime)).collect();
    let established_summary: Vec<Value> = established_after_block
        .iter()
        .zip(&established_after_removal)
        .map(|(blocked, removed)| {
            json!({
                "conn": blocked["conn"],
                "family": blocked["family"],
                "first_sender": blocked["exchange"]["first_sender"],
                "first_message_delivered_after_block": blocked["exchange"]["first_exchange"]["delivered"],
                "second_message_delivered_after_block": blocked["exchange"]["second_exchange"]["delivered"],
                "works_again_after_block_removed": removed["exchange"]["works"],
            })
        })
        .collect();
    let pass = checks.all_pass();
    let report = json!({
        "experiment": "wfp-deny-retry",
        "generated_utc_ms": r13_model::filetime_to_unix_ms(now_filetime()),
        "os": os,
        "executable": exe.display().to_string(),
        "application_id_nt_path": app.nt_path(),
        "engine": {
            "session": "dynamic (FWPM_SESSION_FLAG_DYNAMIC)",
            "provider_key": PROVIDER_KEY,
            "sublayer_key": SUBLAYER_KEY,
            "ensure": { "provider_created": ensured.provider_created, "sublayer_created": ensured.sublayer_created },
            "sublayer_weight_requested": SUBLAYER_WEIGHT,
            "sublayer_weights_in_force": weights,
            "net_event_options": options,
            "layer_runtime_ids": layer_ids,
        },
        "listeners": {
            "v4": endpoints[0].address.to_string(),
            "v6": endpoints.get(1).map(|e| e.address.to_string()),
            "v6_bind_error": v6_bind_error,
        },
        "execution_order": ["A", "D(connect before block)", "B", "G", "D(after block)", "C", "D(after removal)", "E", "F", "H", "I"],
        "phase_a_baseline": phase_a,
        "phase_b_block": phase_b,
        "phase_c_retry_after_removal": phase_c,
        "phase_d_established_connections": {
            "task_hypothesis": "an established connection keeps working after the block is added",
            "hypothesis_held": hypothesis_held,
            "summary": established_summary,
            "before_block": established_before,
            "after_block": established_after_block,
            "reauthorization_events": reauth_events,
            "after_removal": established_after_removal,
        },
        "phase_e_session_closed": phase_e,
        "phase_f_owner_killed": phase_f,
        "phase_g_non_loopback_while_blocked": phase_g,
        "phase_h_block_set": phase_h,
        "phase_i_user_scope": phase_i,
        "model_observations": {
            "note": "NetDrop::attribute with no candidate process, for the events of phases A to G in arrival order",
            "relied_on": "existing_connection = FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET (0x200) in the event header; the reason value is recorded, not interpreted",
            "events": model_observations,
        },
        "net_events_for_this_executable": log.all.iter().map(Seen::to_json).collect::<Vec<_>>(),
        "event_delivery": {
            "subscription": subscription_stats,
            "events_of_other_programs_counted_not_stored": foreign_events.load(Ordering::Relaxed),
            "queue": {
                "accepted": queue_stats.accepted,
                "refused_because_full": queue_stats.refused,
                "capacity": queue_stats.capacity,
            },
            "delivery_after_engine_timestamp_us": {
                "min": delays.iter().min(),
                "max": delays.iter().max(),
                "all": delays,
            },
        },
        "findings": {
            "loopback_is_classified_at_ale_connect_layers": loopback_classified,
            "net_events_flagged_loopback": loopback_events,
            "established_connections_survive_a_new_block": hypothesis_held,
            "established_connections_cut": cut,
            "reauthorization_events": reauth_events.len(),
        },
        "checks": checks.0,
        "verdict": if pass { "pass" } else { "fail" },
    });
    Ok((report, pass))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAIL: &str = "\\work\\lab\\radar-13\\";

    #[test]
    fn paths_into_the_repository_become_relative_in_both_forms() {
        assert_eq!(relative_text("C:\\Work\\Lab\\RADAR-13\\target\\x.exe", TAIL), "target\\x.exe");
        assert_eq!(
            relative_text("\\device\\harddiskvolume4\\work\\lab\\radar-13\\target\\x.exe", TAIL),
            "target\\x.exe"
        );
        assert_eq!(
            relative_text("executable not found: C:\\Work\\Lab\\RADAR-13\\target\\tmp\\no.exe", TAIL),
            "executable not found: target\\tmp\\no.exe"
        );
        assert_eq!(relative_text("no path here", TAIL), "no path here");
    }

    #[test]
    fn paths_outside_the_repository_are_replaced() {
        assert_eq!(
            relative_text("could not copy to C:\\Users\\Someone\\AppData\\x.exe", TAIL),
            "could not copy to outside-the-repository"
        );
        assert_eq!(relative_text("\\device\\harddiskvolume2\\windows\\x.exe", TAIL), "outside-the-repository");
        assert_eq!(relative_text("\\\\?\\C:\\elsewhere\\x", TAIL), "outside-the-repository");
    }

    #[test]
    fn the_guard_names_where_private_data_is_and_never_what() {
        let mut report = json!({
            "a": "C:\\Work\\Lab\\RADAR-13\\target\\x.exe",
            "b": ["\\device\\harddiskvolume4\\work\\lab\\radar-13\\target\\x.exe", "D:\\other\\y"],
            "owner": { "pid": 1234 },
        });
        assert_eq!(private_report(&report, TAIL, None).len(), 4);
        make_paths_relative(&mut report, TAIL);
        // The paths are clean now; the process id is still refused.
        assert_eq!(private_report(&report, TAIL, None), vec!["/owner/pid".to_owned()]);
        assert_eq!(report["b"][1], "outside-the-repository");
    }

    #[test]
    fn the_running_users_sid_becomes_this_user_and_account_sids_are_refused() {
        // A made-up account SID stands for the running user.
        let me = UserSid::parse("S-1-5-21-1-2-3-1001").unwrap();
        let mut report = json!({
            "scope": { "user": me.as_str(), "targets": [format!("x for {me}")] },
            "other": "S-1-5-19",
            "group": "S-1-5-32-544",
            "stranger": "S-1-5-21-9-9-9-500",
        });
        let mut leaks = private_report(&report, TAIL, Some(&me));
        leaks.sort();
        assert_eq!(leaks, vec!["/scope/targets/0".to_owned(), "/scope/user".to_owned(), "/stranger".to_owned()]);
        replace_text(&mut report, me.as_str(), THIS_USER);
        assert_eq!(report["scope"]["user"], "this-user");
        assert_eq!(report["scope"]["targets"][0], "x for this-user");
        // Well-known SIDs stay; another account's SID is still refused.
        assert_eq!(private_report(&report, TAIL, Some(&me)), vec!["/stranger".to_owned()]);
    }
}
