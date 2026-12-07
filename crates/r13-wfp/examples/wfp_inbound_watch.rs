//! Lab measurement: inbound drops of filters that are not RADAR-13's, with
//! the engine's port-scanning drop keyword as found and with it set.
//!
//! One binary, one subcommand per step; each step is one foreground run with
//! its own hard time limit (a watchdog thread ends the process if a step
//! takes longer than its watch time plus [`WATCHDOG_SLACK`]):
//!
//! * `keywords`: prints the engine's net-event keywords. Read only.
//! * `watch --phase a --secs N --out F`: step A. Records the keywords,
//!   watches every drop for N seconds with the keywords as found, then runs
//!   the local probes. Changes nothing.
//! * `watch --phase b --secs N --out F --allow-system-setting`: step B. Sets
//!   the port-scanning drop keyword (`0x20`, the one system-wide setting the
//!   owner allowed), confirms it by read-back and from a fresh engine
//!   session, watches for N seconds feeding the inbound unicast drops of
//!   other filters to the port-scan detector, then runs the local probes.
//!   It **leaves the bit set** for step C (if it fails before the watch, it
//!   restores the bit itself).
//! * `restore --to HEX --out F --allow-system-setting`: step C. Reads the
//!   keywords in a new process, sets the port-scanning bit back to its state
//!   in HEX (the value of step A), confirms that the value is now exactly
//!   HEX, by read-back and from a fresh session.
//! * `report --a F --b F --c F [--a-repeat F] [--b-repeat F] --out F`: merges
//!   the parts into the lab result (schema `radar13.lab.wfp_inbound_watch`,
//!   version 1) with checks, findings and a verdict. The optional repeats
//!   are a phase A run with the keywords as found and a phase B run made
//!   while the bit was still set (its setter then writes nothing).
//! * `watch --phase on --secs N --out F`: the bit-on phase only, for a
//!   computer on which the owner has already set the port-scanning drop
//!   keyword. Reads the keywords and refuses to run unless bit `0x20` is
//!   set; **never calls a setter** and needs no `--allow-system-setting`.
//!   Otherwise like phase B: the passive watch, the local probes, and the
//!   port-scan detector, here fed twice (*The reply-shape rule* below).
//! * `report-on --on F --previous F --out F`: the lab result of a bit-on
//!   phase (version 3, *Result versions* below): its checks, counts and
//!   verdict, plus the bit-off measurement (phase A and its repeat) copied
//!   from an earlier result (`--previous`, version 1, 2 or 3), marked with
//!   the date it was measured, because a bit-off phase cannot run without
//!   changing the setting, and the counts of the earlier bit-on watches
//!   (`earlier_bit_on_runs`, *Earlier bit-on watches* below). Pure file
//!   processing: it reads the two files and nothing of the computer.
//! * `set-scan-bit on|off --allow-system-setting`: recovery only.
//!
//! # The reply-shape rule (phase B and the bit-on phase)
//!
//! Every inbound unicast drop of another filter that has a protocol and a
//! local port and that the engine recorded before the local probes started
//! (the passive watch) is an *eligible* attempt. Drops recorded after the
//! probes started, the outbound ICMP-error drops and accepted packets (never
//! reported) are not eligible, so "every eligible drop of a remote" is not
//! "everything that remote sent". An eligible attempt is classified with
//! `r13_analytics::scan::is_reply_shaped` (TCP or UDP, remote port 1 to
//! 1023 or 3478, 5349, 19302, local port 49152 to 65535) and fed to two
//! detectors: one *without the rule* gets every eligible attempt (what the
//! service fed before model v4b), one *with the rule* gets only the attempts
//! that are not reply-shaped (which attempts the service feeds since then).
//! Both are a bare `ScanDetector::default()`: unlike the service's detector
//! they have **no gateway allowlist** (the service allowlists the default
//! gateways, so their alerts can include a gateway the service would never
//! report) and their alerts pass **no hourly rate cap** (the service
//! journals at most 60 internet and 120 LAN scans an hour; the caps suppress
//! records, not detection). The part reports, as counts only: eligible
//! attempts, reply-shaped ones, distinct remotes, remotes whose eligible
//! attempts were all, some or none reply-shaped, the alerts of each detector
//! by scope and finding kind, and for every remote that still alerts with
//! the rule the port classes of what it sent (protocol, remote port class,
//! local port class) without its address. Per-remote data is kept in memory
//! only, for at most [`MAX_DISTINCT_REMOTES`] remotes.
//!
//! A reply-shaped record does not prove a reply: a scanner that sends from a
//! listed source port to dynamic local ports leaves the same record, and
//! only port classes (and remote port numbers below 256) are recorded.
//!
//! In the detector record (`scan_detector`) the top-level `fed_attempts`,
//! `alerts_by_scope_kind`, `distinct_alerting_remotes` and `detector` are
//! those of the detector with the rule (from result version 2 on); in a
//! version-1 result, written before the rule, they were those of the only
//! detector, without it. The reply-shaped count is
//! `reply_shape_rule.reply_shaped_drops`, repeated as
//! `b_port_scanning_bit_set.reply_shaped_drops` and
//! `counts.reply_shaped_drops`.
//!
//! # Checks and internal consistency (`report-on`)
//!
//! `checks` hold only conditions the run can fail on the computer: no
//! RADAR-13 object in the engine, the bit set as found and never written,
//! every event a classify drop, no lookup error, no event lost, inbound
//! drops of the port-scanning prevention reported, the local probes causing
//! none, the per-remote tally not saturated, and the carried bit-off
//! measurement. `internal_consistency` holds assertions that are true by
//! construction of this example (the counts of the two detectors add up;
//! no remote alerts with the rule whose eligible attempts were all
//! reply-shaped, since the detector with the rule never receives such an
//! attempt): they guard this program's bookkeeping and measure nothing
//! about the computer, the engine or the service. A failed one still makes
//! the verdict `fail` (the counts could not be trusted), but they are not
//! checks and are not counted with them.
//!
//! # Earlier bit-on watches (`earlier_bit_on_runs`)
//!
//! Numbers quoted in this workspace's documentation from an earlier watch
//! must stay traceable after the result file is replaced. Each earlier
//! bit-on watch is therefore carried with: its time and length, every drop,
//! the inbound drops of the port-scanning prevention, the events, the
//! delivery latency, drops by origin and direction, by origin and protocol,
//! inbound unicast drops by origin and scope, distinct inbound unicast
//! remotes, drops by origin and port ranges (when recorded), the
//! port-scanning prevention's drops by protocol and **remote** port field
//! (the local port field is left out, see *Privacy*), the detector without
//! the rule (attempts, alerts by scope and kind, alerting remotes, their
//! late-reply or reply-shaped share) and, from version 2 on, the reply-shape
//! counts and the detector with the rule (including the port classes of the
//! remotes that still alerted). From a version-1 result its phase B and B
//! repeat are carried; from a version-2 or 3 result what it carried plus
//! its own watch; at most [`MAX_EARLIER_BIT_ON_RUNS`], the most recent kept.
//! Runs carried by a version-2 result have only the short form (time,
//! length, drops, inbound port-scanning drops, events, latency,
//! reply-shaped drops).
//!
//! # Result versions
//!
//! | version | written by | differs from the previous one |
//! |---|---|---|
//! | 1 | `report` | phases A, B, C; one detector, without the reply-shape rule |
//! | 2 | `report-on` | bit-on phase only; two detectors; bit-off measurement and earlier bit-on watches carried |
//! | 3 | `report-on` | the two bookkeeping assertions moved from `checks` to `internal_consistency`; new check `B.per_remote_tally_not_saturated`; `scan_prevention_port_fields` gives this computer's TCP and UDP ports as IANA range; earlier bit-on watches carried with their breakdowns |
//!
//! The local probes send nothing off this computer: TCP connects and UDP
//! datagrams from this process to closed ports on 127.0.0.1, ::1 and this
//! computer's own usable addresses (listed in memory with
//! GetUnicastIpAddressTable; packets to an own address stay on the loopback
//! path). A probe finds its "closed" port by binding the target address to
//! port 0 and releasing it; another image may still hold that port on the
//! wildcard address, and then the datagrams reach that image's socket
//! (measured: dropped there by a Windows Service Hardening block filter).
//! `--diagnose-probes` prints, to the console only, the filter and the probe
//! port of every drop of probe traffic.
//!
//! # Privacy
//!
//! The parts and the report contain counts and address classes only, never
//! an address, a PID, a machine or user name, or a path. Port numbers: this
//! computer's own TCP and UDP ports appear only as IANA range
//! (`well_known` 0-1023, `registered` 1024-49151, `dynamic` 49152-65535). A
//! remote (source) port appears as a number when it is below 256 in
//! `scan_prevention_port_fields` (it names the remote's service, such as 53
//! for DNS, not anything of this computer) and when it is on the reply-shape
//! rule's list in `reply_shaped_by_protocol_and_remote_port`; otherwise as a
//! class. At the ICMP-error layers the two port fields carry ICMP type and
//! code, listed as numbers below 256. Results of version 1 and 2 listed this
//! computer's TCP and UDP port numbers below 256 too (closed ports a remote
//! probed); version 3 no longer does, and does not carry them from earlier
//! results.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use r13_analytics::scan::{
    Attempt, DYNAMIC_PORT_FIRST, REPLY_SOURCE_PORTS_HIGH, ScanAlert, ScanDetector, WELL_KNOWN_PORT_LAST, transport_port,
};
use r13_model::NetDirection;
use r13_wfp::{
    AddressClass, BUILTIN_LAYERS, DropClassifier, DropOrigin, Engine, FilterFacts, NetDrop, NetEventSubscription,
    PORT_SCANNING_DROP_KEYWORD, builtin_layer,
};
use serde_json::{Map, Value, json};

const SCHEMA: &str = "radar13.lab.wfp_inbound_watch";
const USAGE: &str = "usage: keywords\n\
    | watch --phase a|b|on --secs N --out F [--allow-system-setting] [--diagnose-probes]\n\
    | restore --to HEX --out F --allow-system-setting\n\
    | report --a F --b F --c F [--a-repeat F] [--b-repeat F] --out F\n\
    | report-on --on F --previous F --out F\n\
    | set-scan-bit on|off --allow-system-setting";
/// The rule as the bit-on result states it.
const REPLY_RULE_TEXT: &str = "reply-shaped: protocol TCP or UDP, remote port 1..=1023 or 3478, 5349, 19302, \
    local port 49152..=65535 (r13_analytics::scan::is_reply_shaped); not fed to the detector with the rule";
const PROBE_TRAFFIC_NOTE: &str = "drops of probe traffic are drops in the probe window whose remote is \
    127.0.0.1, ::1 or an own address, or that carry the loopback flag; other drops in the window are \
    background traffic";
const QUEUE_CAPACITY: usize = 65_536;
/// Net events arrive up to about a second late; wait this long after the probes.
const LATE_EVENT_WAIT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_REPLY_WAIT: Duration = Duration::from_millis(500);
const UDP_DATAGRAMS: usize = 3;
/// At most this many own non-loopback addresses are probed.
const MAX_OWN_ADDRESSES: usize = 16;
/// Distinct remotes counted per tally (only the count is reported).
const MAX_DISTINCT_REMOTES: usize = 65_535;
/// A step may run this much longer than its watch time before the watchdog ends it.
const WATCHDOG_SLACK: Duration = Duration::from_secs(150);
const MAX_WATCH_SECS: u64 = 400;
/// Most bit-on watches of earlier results a version-2 result carries.
const MAX_EARLIER_BIT_ON_RUNS: usize = 8;
const WSAECONNRESET: i32 = 10054;
const WSAECONNREFUSED: i32 = 10061;
const WSAETIMEDOUT: i32 = 10060;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("keywords") => keywords(),
        Some("watch") => watch(&args[1..]),
        Some("restore") => restore(&args[1..]),
        Some("report") => report(&args[1..]),
        Some("report-on") => report_on(&args[1..]),
        Some("set-scan-bit") => set_scan_bit(&args[1..]),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
    }
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn value_of<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn hex(value: u32) -> String {
    format!("0x{value:08X}")
}

fn parse_hex(text: &str) -> Result<u32, String> {
    u32::from_str_radix(text.trim_start_matches("0x").trim_start_matches("0X"), 16).map_err(text_err(text))
}

fn text_err(input: &str) -> impl Fn(std::num::ParseIntError) -> String + '_ {
    move |e| format!("{input}: {e}")
}

fn write_json(path: &str, value: &Value) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(value).map_err(text)?;
    std::fs::write(path, format!("{rendered}\n")).map_err(|e| format!("{path}: {e}"))
}

fn read_json(path: &str) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("{path}: {e}"))
}

/// Starts a thread that ends the process when `limit` passes before
/// [`Watchdog::done`] is called.
struct Watchdog {
    done: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn start(limit: Duration, what: &'static str) -> Self {
        let (done, wait) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(limit) {
                eprintln!("watchdog: {what} exceeded {} s; ending the process", limit.as_secs());
                std::process::exit(4);
            }
        });
        Self { done: Some(done), thread: Some(thread) }
    }

    fn done(mut self) {
        drop(self.done.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// ---- time --------------------------------------------------------------

fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn now_filetime() -> u64 {
    r13_model::unix_ms_to_filetime(now_unix_ms())
}

/// `YYYY-MM-DDTHH:MM:SSZ` for Unix milliseconds (proleptic Gregorian, UTC).
fn utc_text(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn build_number() -> Result<String, String> {
    let output = Command::new("cmd").args(["/c", "ver"]).output().map_err(text)?;
    let text = String::from_utf8_lossy(&output.stdout);
    // "Microsoft Windows [Version 10.0.26200.9974]" -> "26200.9974"
    let version = text.split("Version ").nth(1).and_then(|rest| rest.split(']').next()).unwrap_or_default();
    let parts: Vec<&str> = version.trim().split('.').collect();
    match parts.as_slice() {
        [_, _, build, revision] => Ok(format!("{build}.{revision}")),
        _ => Err(format!("unexpected `ver` output: {}", text.trim())),
    }
}

// ---- tallies -----------------------------------------------------------

fn bump(map: &mut BTreeMap<String, u64>, key: impl Into<String>) {
    *map.entry(key.into()).or_insert(0) += 1;
}

fn origin_label(origin: Option<DropOrigin>) -> &'static str {
    match origin {
        Some(DropOrigin::Own) => "own",
        Some(DropOrigin::PortScanPrevention) => "port_scan_prevention",
        Some(DropOrigin::OtherFilter) => "other_filter",
        None => "lookup_error",
    }
}

fn class_label(class: Option<AddressClass>) -> &'static str {
    match class {
        Some(AddressClass::Loopback) => "loopback",
        Some(AddressClass::Unspecified) => "unspecified",
        Some(AddressClass::Multicast) => "multicast",
        Some(AddressClass::Broadcast) => "broadcast",
        Some(AddressClass::Lan) => "lan",
        Some(AddressClass::Internet) => "internet",
        None => "unreported",
    }
}

fn direction_label(direction: Option<NetDirection>) -> &'static str {
    match direction {
        Some(NetDirection::Inbound) => "inbound",
        Some(NetDirection::Outbound) => "outbound",
        None => "unreported",
    }
}

fn protocol_label(protocol: Option<u8>) -> String {
    match protocol {
        Some(6) => "tcp".into(),
        Some(17) => "udp".into(),
        Some(1) => "icmp".into(),
        Some(58) => "icmpv6".into(),
        Some(other) => format!("ip_protocol_{other}"),
        None => "unreported".into(),
    }
}

fn layer_label(id: u16) -> String {
    builtin_layer(id).map_or_else(|| format!("layer_{id}"), |layer| layer.sdk_name.to_string())
}

fn ip_version_label(drop: &NetDrop) -> &'static str {
    match drop.remote_address.or(drop.local_address) {
        Some(IpAddr::V4(_)) => "v4",
        Some(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => "v4_mapped",
        Some(IpAddr::V6(_)) => "v6",
        None => "unreported",
    }
}

/// IANA port range of a port: `well_known` (0-1023), `registered`
/// (1024-49151), `dynamic` (49152-65535; the Windows default ephemeral range).
fn port_range_label(port: Option<u16>) -> &'static str {
    match port {
        Some(p) if p < 1024 => "well_known",
        Some(p) if p < 49_152 => "registered",
        Some(_) => "dynamic",
        None => "unreported",
    }
}

/// An inbound packet from a well-known source port to a dynamic local port
/// has the shape of a late reply to a connection this computer opened (a DNS
/// answer, a TCP segment from a web server after the socket closed), not of
/// an attempt addressed to a service.
fn late_reply_shape(drop: &NetDrop) -> bool {
    port_range_label(drop.remote_port) == "well_known" && port_range_label(drop.local_port) == "dynamic"
}

/// Class of a remote port for the reply-shape rule: `zero` (0, never
/// reply-shaped), `well_known` (1-1023), `reply_high` (3478, 5349, 19302),
/// `registered` (the rest of 1024-49151), `dynamic` (49152-65535).
fn remote_port_class(port: u16) -> &'static str {
    match port {
        0 => "zero",
        p if p <= WELL_KNOWN_PORT_LAST => "well_known",
        p if REPLY_SOURCE_PORTS_HIGH.contains(&p) => "reply_high",
        p if p < DYNAMIC_PORT_FIRST => "registered",
        _ => "dynamic",
    }
}

/// `protocol/remote_<class>/local_<range>` of an eligible attempt, with
/// [`remote_port_class`] and [`port_range_label`].
fn shape_label(attempt: &Attempt) -> String {
    format!(
        "{}/remote_{}/local_{}",
        protocol_label(Some(attempt.protocol)),
        remote_port_class(attempt.remote_port),
        port_range_label(Some(attempt.local_port))
    )
}

/// A port-field value as reported: the number when below 256 (ICMP type and
/// code at the ICMP-error layers, or a remote's well-known service port),
/// `256_or_more` otherwise.
fn small_value_label(value: Option<u16>) -> String {
    match value {
        Some(v) if v < 256 => v.to_string(),
        Some(_) => "256_or_more".into(),
        None => "unreported".into(),
    }
}

/// `protocol/local_<value>/remote_<value>` of a port-scanning prevention drop
/// (module documentation, *Privacy*): for TCP and UDP this computer's local
/// port is given as its IANA range only ([`port_range_label`]); every other
/// value with [`small_value_label`].
fn scan_prevention_port_key(protocol: Option<u8>, local_port: Option<u16>, remote_port: Option<u16>) -> String {
    let local = match protocol {
        Some(6 | 17) => port_range_label(local_port).to_string(),
        _ => small_value_label(local_port),
    };
    format!("{}/local_{local}/remote_{}", protocol_label(protocol), small_value_label(remote_port))
}

#[derive(Default)]
struct Latency {
    count: u64,
    min_ms: i64,
    max_ms: i64,
    sum_ms: i64,
}

impl Latency {
    fn add(&mut self, ms: i64) {
        if self.count == 0 {
            self.min_ms = ms;
            self.max_ms = ms;
        }
        self.count += 1;
        self.min_ms = self.min_ms.min(ms);
        self.max_ms = self.max_ms.max(ms);
        self.sum_ms = self.sum_ms.saturating_add(ms);
    }

    fn to_json(&self) -> Value {
        if self.count == 0 {
            return json!({ "count": 0 });
        }
        json!({
            "count": self.count,
            "min_ms": self.min_ms,
            "max_ms": self.max_ms,
            "mean_ms": self.sum_ms / i64::try_from(self.count).unwrap_or(1),
        })
    }
}

#[derive(Default)]
struct Tally {
    drops: u64,
    by_origin: BTreeMap<String, u64>,
    by_layer: BTreeMap<String, u64>,
    by_direction: BTreeMap<String, u64>,
    by_protocol: BTreeMap<String, u64>,
    by_remote_class: BTreeMap<String, u64>,
    by_local_class: BTreeMap<String, u64>,
    by_ip_version: BTreeMap<String, u64>,
    by_origin_layer: BTreeMap<String, u64>,
    by_origin_direction: BTreeMap<String, u64>,
    by_origin_protocol: BTreeMap<String, u64>,
    by_origin_remote_class: BTreeMap<String, u64>,
    /// Port-scanning prevention drops by [`scan_prevention_port_key`]: ICMP
    /// type and code at the ICMP-error layers, TCP and UDP ports bucketed.
    scan_prevention_ports: BTreeMap<String, u64>,
    /// `origin/protocol/local_<range>/remote_<range>` with [`port_range_label`].
    by_origin_port_ranges: BTreeMap<String, u64>,
    loopback_flag: u64,
    reauthorization: u64,
    with_app_path: u64,
    /// Inbound unicast drops from another machine (`inbound_unicast_remote`), by origin and scope.
    inbound_unicast: BTreeMap<String, u64>,
    remotes: HashSet<IpAddr>,
    inbound_unicast_remotes: HashSet<IpAddr>,
    remotes_saturated: bool,
    latency: Latency,
}

impl Tally {
    /// `arrival_unix_ms` is when the drop was taken from the queue; it is given
    /// only while the loop waits on the queue (passive watch), so that the
    /// difference to the drop's time is the engine's delivery delay.
    fn add(&mut self, drop: &NetDrop, origin: Option<DropOrigin>, arrival_unix_ms: Option<i64>) {
        let origin = origin_label(origin);
        let layer = layer_label(drop.layer_id);
        let direction = direction_label(drop.direction);
        let protocol = protocol_label(drop.protocol);
        let remote_class = class_label(drop.remote_class());
        self.drops += 1;
        bump(&mut self.by_origin, origin);
        bump(&mut self.by_layer, layer.clone());
        bump(&mut self.by_direction, direction);
        bump(&mut self.by_protocol, protocol.clone());
        bump(&mut self.by_remote_class, remote_class);
        bump(&mut self.by_local_class, class_label(drop.local_class()));
        bump(&mut self.by_ip_version, ip_version_label(drop));
        bump(&mut self.by_origin_layer, format!("{origin}/{layer}"));
        bump(&mut self.by_origin_direction, format!("{origin}/{direction}"));
        bump(&mut self.by_origin_protocol, format!("{origin}/{protocol}"));
        bump(&mut self.by_origin_remote_class, format!("{origin}/{remote_class}"));
        if origin == "port_scan_prevention" {
            bump(
                &mut self.scan_prevention_ports,
                scan_prevention_port_key(drop.protocol, drop.local_port, drop.remote_port),
            );
        }
        bump(
            &mut self.by_origin_port_ranges,
            format!(
                "{origin}/{protocol}/local_{}/remote_{}",
                port_range_label(drop.local_port),
                port_range_label(drop.remote_port)
            ),
        );
        self.loopback_flag += u64::from(drop.is_loopback);
        self.reauthorization += u64::from(drop.is_reauthorization());
        self.with_app_path += u64::from(drop.app_path.is_some());
        if let Some(remote) = drop.remote_address.map(|a| a.to_canonical()) {
            Self::remember(&mut self.remotes, remote, &mut self.remotes_saturated);
        }
        if let Some(remote) = drop.inbound_unicast_remote() {
            bump(&mut self.inbound_unicast, format!("{origin}/{}", class_label(Some(AddressClass::of(remote)))));
            Self::remember(&mut self.inbound_unicast_remotes, remote, &mut self.remotes_saturated);
        }
        if let Some(arrival) = arrival_unix_ms {
            self.latency.add(arrival - drop.utc_ms());
        }
    }

    fn remember(set: &mut HashSet<IpAddr>, remote: IpAddr, saturated: &mut bool) {
        if set.len() < MAX_DISTINCT_REMOTES {
            set.insert(remote);
        } else if !set.contains(&remote) {
            *saturated = true;
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "drops": self.drops,
            "by_origin": self.by_origin,
            "by_layer": self.by_layer,
            "by_direction": self.by_direction,
            "by_protocol": self.by_protocol,
            "by_remote_class": self.by_remote_class,
            "by_local_class": self.by_local_class,
            "by_ip_version": self.by_ip_version,
            "by_origin_layer": self.by_origin_layer,
            "by_origin_direction": self.by_origin_direction,
            "by_origin_protocol": self.by_origin_protocol,
            "by_origin_remote_class": self.by_origin_remote_class,
            "scan_prevention_port_fields": self.scan_prevention_ports,
            "by_origin_port_ranges": self.by_origin_port_ranges,
            "loopback_flag": self.loopback_flag,
            "reauthorization": self.reauthorization,
            "with_app_path": self.with_app_path,
            "inbound_unicast_by_origin_scope": self.inbound_unicast,
            "distinct_remotes": self.remotes.len(),
            "distinct_inbound_unicast_remotes": self.inbound_unicast_remotes.len(),
            "distinct_remote_count_saturated": self.remotes_saturated,
            "delivery_latency": self.latency.to_json(),
        })
    }
}

/// Scope and finding kind of an alert, as the result names them.
fn alert_label(alert: &ScanAlert) -> (&'static str, &'static str) {
    let scope = class_label(Some(AddressClass::of(alert.remote)));
    let kind = match (alert.port_sweep.is_some(), alert.scanner.is_some()) {
        (true, true) => "port_sweep_and_scanner",
        (true, false) => "port_sweep",
        (false, _) => "scanner",
    };
    (scope, kind)
}

/// One port-scan detector and the alerts it raised.
#[derive(Default)]
struct Detection {
    detector: ScanDetector,
    fed: u64,
    alerts: BTreeMap<String, u64>,
    /// Alerting remote -> scope and finding kinds (in memory only; at most
    /// [`MAX_DISTINCT_REMOTES`] remotes).
    alerting: HashMap<IpAddr, (&'static str, BTreeSet<&'static str>)>,
    alerting_saturated: bool,
}

impl Detection {
    fn feed(&mut self, attempt: Attempt) {
        self.fed += 1;
        let Some(alert) = self.detector.observe(attempt) else { return };
        let (scope, kind) = alert_label(&alert);
        bump(&mut self.alerts, format!("{scope}/{kind}"));
        if self.alerting.len() >= MAX_DISTINCT_REMOTES && !self.alerting.contains_key(&alert.remote) {
            self.alerting_saturated = true;
            return;
        }
        let (_, kinds) = self.alerting.entry(alert.remote).or_insert((scope, BTreeSet::new()));
        if alert.port_sweep.is_some() {
            kinds.insert("port_sweep");
        }
        if alert.scanner.is_some() {
            kinds.insert("scanner");
        }
    }

    fn detector_json(&self) -> Value {
        let stats = self.detector.stats();
        json!({
            "tracked_remotes": stats.tracked_remotes,
            "ignored_attempts": stats.ignored_attempts,
            "incomplete_attempts": stats.incomplete_attempts,
            "evicted_remotes": stats.evicted_remotes,
            "evicted_ports": stats.evicted_ports,
            "benign_verdicts": stats.benign_verdicts,
        })
    }
}

/// What one remote sent, in memory only (never written with its address).
#[derive(Default)]
struct RemoteShape {
    eligible: u64,
    reply_shaped: u64,
    /// Attempts with the version-1 late-reply shape ([`late_reply_shape`]).
    late_reply_v1: u64,
    /// [`shape_label`] of the attempts that are not reply-shaped.
    fed_shapes: BTreeMap<String, u64>,
}

/// The inbound unicast drops of other filters, classified by the
/// reply-shape rule and fed to a detector without the rule and to one with
/// it (module documentation, *The reply-shape rule*).
#[derive(Default)]
struct ScanFeed {
    eligible: u64,
    late_reply_v1: u64,
    reply_shaped: u64,
    /// `protocol/remote port` of the reply-shaped attempts (well-known and
    /// listed service ports only, so the key set is small and not personal).
    reply_shaped_by_source: BTreeMap<String, u64>,
    /// [`shape_label`] of the attempts that are not reply-shaped.
    fed_by_shape: BTreeMap<String, u64>,
    not_fed: BTreeMap<String, u64>,
    per_remote: HashMap<IpAddr, RemoteShape>,
    per_remote_saturated: bool,
    without_rule: Detection,
    with_rule: Detection,
}

impl ScanFeed {
    fn offer(&mut self, drop: &NetDrop, origin: Option<DropOrigin>) {
        let why_not = match origin {
            Some(DropOrigin::Own) => Some("own_filter"),
            None => Some("lookup_error"),
            Some(_) => None,
        };
        if let Some(reason) = why_not {
            bump(&mut self.not_fed, reason);
            return;
        }
        let Some(remote) = drop.inbound_unicast_remote() else {
            bump(&mut self.not_fed, "not_inbound_unicast_from_another_machine");
            return;
        };
        let (Some(protocol), Some(local_port)) = (drop.protocol, drop.local_port) else {
            bump(&mut self.not_fed, "no_protocol_or_local_port");
            return;
        };
        let attempt = Attempt {
            remote,
            remote_port: transport_port(protocol, drop.remote_port),
            local_port,
            protocol,
            accepted: false,
            at_utc_ms: drop.utc_ms(),
        };
        let reply = attempt.is_reply_shaped();
        let late_v1 = late_reply_shape(drop);
        self.eligible += 1;
        self.late_reply_v1 += u64::from(late_v1);
        if reply {
            self.reply_shaped += 1;
            bump(
                &mut self.reply_shaped_by_source,
                format!("{}/{}", protocol_label(Some(protocol)), attempt.remote_port),
            );
        } else {
            bump(&mut self.fed_by_shape, shape_label(&attempt));
        }
        if self.per_remote.len() < MAX_DISTINCT_REMOTES || self.per_remote.contains_key(&remote) {
            let entry = self.per_remote.entry(remote).or_default();
            entry.eligible += 1;
            entry.reply_shaped += u64::from(reply);
            entry.late_reply_v1 += u64::from(late_v1);
            if !reply {
                bump(&mut entry.fed_shapes, shape_label(&attempt));
            }
        } else {
            self.per_remote_saturated = true;
        }
        self.without_rule.feed(attempt);
        if !reply {
            self.with_rule.feed(attempt);
        }
    }

    /// `all_reply_shaped`, `some_reply_shaped` or `none_reply_shaped` for a
    /// remote by the rule (`untracked` beyond the cap).
    fn share_label(&self, remote: &IpAddr) -> &'static str {
        match self.per_remote.get(remote) {
            Some(shape) if shape.reply_shaped == 0 => "none_reply_shaped",
            Some(shape) if shape.reply_shaped == shape.eligible => "all_reply_shaped",
            Some(_) => "some_reply_shaped",
            None => "untracked",
        }
    }

    fn alerting_by_share(&self, detection: &Detection) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for remote in detection.alerting.keys() {
            bump(&mut out, self.share_label(remote));
        }
        out
    }

    /// The remotes that still alert with the rule, without their addresses:
    /// scope, finding kinds and the port classes of what they sent. Sorted by
    /// content, so the order says nothing about the remotes.
    fn remaining_alerts(&self) -> Vec<Value> {
        let mut rows: Vec<Value> = self
            .with_rule
            .alerting
            .iter()
            .map(|(remote, (scope, kinds))| {
                let shape = self.per_remote.get(remote);
                json!({
                    "scope": scope,
                    "finding_kinds": kinds,
                    "eligible_attempts": shape.map_or(0, |s| s.eligible),
                    "reply_shaped_not_fed": shape.map_or(0, |s| s.reply_shaped),
                    "fed_by_port_classes": shape.map(|s| s.fed_shapes.clone()).unwrap_or_default(),
                })
            })
            .collect();
        rows.sort_by_key(Value::to_string);
        rows
    }

    /// The top-level `fed_attempts`, `alerts_by_scope_kind`,
    /// `distinct_alerting_remotes` and `detector` describe the detector with
    /// the rule, fed the attempts the service feeds since model v4b, but
    /// without the service's gateway allowlist and rate caps (module
    /// documentation, *The reply-shape rule*); in result version 1, before
    /// the rule existed, they described the detector without it.
    /// `without_reply_rule` and `with_reply_rule` compare the two. The
    /// `*_v1` keys keep the version-1 late-reply shape (well-known remote
    /// port including 0, dynamic local port, any protocol) for comparison.
    fn to_json(&self) -> Value {
        let mut late_share_v1 = BTreeMap::new();
        for remote in self.without_rule.alerting.keys() {
            let label = match self.per_remote.get(remote) {
                Some(shape) if shape.late_reply_v1 == 0 => "none_late_reply_shaped",
                Some(shape) if shape.late_reply_v1 == shape.eligible => "all_late_reply_shaped",
                Some(_) => "some_late_reply_shaped",
                None => "untracked",
            };
            bump(&mut late_share_v1, label);
        }
        let (mut all, mut some, mut none) = (0u64, 0u64, 0u64);
        for shape in self.per_remote.values() {
            match shape.reply_shaped {
                0 => none += 1,
                n if n == shape.eligible => all += 1,
                _ => some += 1,
            }
        }
        json!({
            "not_fed": self.not_fed,
            "fed_attempts": self.with_rule.fed,
            "alerts_by_scope_kind": self.with_rule.alerts,
            "distinct_alerting_remotes": self.with_rule.alerting.len(),
            "detector": self.with_rule.detector_json(),
            "reply_shape_rule": {
                "rule": REPLY_RULE_TEXT,
                "eligible_attempts": self.eligible,
                "reply_shaped_drops": self.reply_shaped,
                "reply_shaped_by_protocol_and_remote_port": self.reply_shaped_by_source,
                "not_reply_shaped_by_port_classes": self.fed_by_shape,
                "distinct_remotes": self.per_remote.len(),
                "distinct_remote_count_saturated": self.per_remote_saturated,
                "remotes_all_reply_shaped": all,
                "remotes_some_reply_shaped": some,
                "remotes_none_reply_shaped": none,
                "late_reply_shaped_v1": self.late_reply_v1,
            },
            "without_reply_rule": {
                "attempts_fed": self.without_rule.fed,
                "alerts_by_scope_kind": self.without_rule.alerts,
                "distinct_alerting_remotes": self.without_rule.alerting.len(),
                "alerting_remotes_by_reply_share": self.alerting_by_share(&self.without_rule),
                "alerting_remotes_by_late_reply_share_v1": late_share_v1,
                "alerting_remote_count_saturated": self.without_rule.alerting_saturated,
                "detector": self.without_rule.detector_json(),
            },
            "with_reply_rule": {
                "attempts_fed": self.with_rule.fed,
                "alerts_by_scope_kind": self.with_rule.alerts,
                "distinct_alerting_remotes": self.with_rule.alerting.len(),
                "alerting_remotes_by_reply_share": self.alerting_by_share(&self.with_rule),
                "alerting_remote_count_saturated": self.with_rule.alerting_saturated,
                "alerting_remotes": self.remaining_alerts(),
                "detector": self.with_rule.detector_json(),
            },
        })
    }
}

// ---- engine facts ------------------------------------------------------

fn engine_facts(engine: &Engine) -> Result<Value, String> {
    let own = engine.own_objects().map_err(text)?;
    let options = engine.net_event_options().map_err(text)?;
    let mut layer_mismatches = Vec::new();
    for entry in BUILTIN_LAYERS {
        let live = engine.layer_runtime_id_by_key(entry.key).map_err(text)?;
        if live != entry.runtime_id {
            layer_mismatches.push(json!({ "layer": entry.sdk_name, "table": entry.runtime_id, "live": live }));
        }
    }
    let shaped = engine.filter_facts_where(FilterFacts::is_port_scanning_prevention).map_err(text)?;
    let mut by_layer = BTreeMap::new();
    for facts in &shaped {
        let layer = BUILTIN_LAYERS.iter().find(|l| l.key == facts.layer_key).map_or("other", |l| l.sdk_name);
        bump(&mut by_layer, layer);
    }
    Ok(json!({
        "radar13_objects": {
            "provider_present": own.provider_present,
            "sublayer_present": own.sublayer_present,
            "filters": own.filters.len(),
        },
        "net_events_collected": options.collection_enabled,
        "keywords": hex(options.match_any_keywords),
        "builtin_layers_checked": BUILTIN_LAYERS.len(),
        "builtin_layer_mismatches": layer_mismatches,
        "port_scanning_prevention_filters": { "total": shaped.len(), "by_layer": by_layer },
    }))
}

// ---- local probes ------------------------------------------------------

/// This computer's own unicast addresses other than loopback that are usable
/// (DAD state preferred or deprecated), with the IPv6 scope id, and the
/// number of addresses skipped because of their DAD state. In memory only.
fn own_addresses() -> Result<(Vec<(IpAddr, u32)>, u64), String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IpDadStateDeprecated, IpDadStatePreferred,
    };

    struct Table(*mut MIB_UNICASTIPADDRESS_TABLE);
    impl Drop for Table {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the table was allocated by GetUnicastIpAddressTable and is freed once.
                unsafe { FreeMibTable(self.0.cast_const().cast()) };
            }
        }
    }

    let mut raw: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: `raw` is a valid out-pointer.
    let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut raw) };
    let table = Table(raw);
    if status.0 != 0 || table.0.is_null() {
        return Err(format!("GetUnicastIpAddressTable failed: {}", status.0));
    }
    // SAFETY: the table is valid; `NumEntries` rows follow the header in one allocation.
    let rows = unsafe {
        let header = &*table.0;
        std::slice::from_raw_parts(header.Table.as_ptr(), header.NumEntries as usize)
    };
    let mut addresses = Vec::new();
    let mut not_usable = 0u64;
    for row in rows {
        if row.DadState != IpDadStatePreferred && row.DadState != IpDadStateDeprecated {
            not_usable += 1;
            continue;
        }
        // SAFETY: every member of the address union starts with the family.
        let family = unsafe { row.Address.si_family };
        let entry = if family == AF_INET {
            // SAFETY: the family says the union holds an IPv4 address.
            let raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
            Some((IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())), 0))
        } else if family == AF_INET6 {
            // SAFETY: the family says the union holds an IPv6 address.
            let (bytes, scope) =
                unsafe { (row.Address.Ipv6.sin6_addr.u.Byte, row.Address.Ipv6.Anonymous.sin6_scope_id) };
            Some((IpAddr::V6(Ipv6Addr::from(bytes)), scope))
        } else {
            None
        };
        if let Some((address, scope)) = entry
            && !address.is_loopback()
            && !address.is_unspecified()
            && !address.is_multicast()
            && addresses.len() < MAX_OWN_ADDRESSES
            && !addresses.iter().any(|(a, _)| *a == address)
        {
            addresses.push((address, scope));
        }
    }
    Ok((addresses, not_usable))
}

fn socket_address(address: IpAddr, scope: u32, port: u16) -> SocketAddr {
    match address {
        IpAddr::V4(_) => SocketAddr::new(address, port),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope)),
    }
}

fn os_error_label(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(WSAECONNREFUSED) => "refused".into(),
        Some(WSAETIMEDOUT) => "timed_out".into(),
        Some(WSAECONNRESET) => "icmp_unreachable_received".into(),
        Some(code) => format!("os_error_{code}"),
        None if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
            "timed_out".into()
        }
        None => format!("{:?}", error.kind()),
    }
}

/// One TCP connect to a port that was just released (closed). The port goes
/// to `ports` (in memory, for `--diagnose-probes`).
fn probe_tcp(address: IpAddr, scope: u32, ports: &mut Vec<(u16, &'static str)>) -> String {
    let port = match TcpListener::bind(socket_address(address, scope, 0)).and_then(|l| l.local_addr()) {
        Ok(bound) => bound.port(),
        Err(error) => return format!("bind_failed_{}", os_error_label(&error)),
    };
    ports.push((port, "tcp_closed_port"));
    match TcpStream::connect_timeout(&socket_address(address, scope, port), CONNECT_TIMEOUT) {
        Ok(_) => "connected".into(),
        Err(error) => os_error_label(&error),
    }
}

/// A few UDP datagrams to a port that was just released (closed); whether
/// the ICMP "port unreachable" came back shows as WSAECONNRESET on receive.
/// The two ports go to `ports` (in memory, for `--diagnose-probes`).
fn probe_udp(address: IpAddr, scope: u32, ports: &mut Vec<(u16, &'static str)>) -> String {
    let closed = match UdpSocket::bind(socket_address(address, scope, 0)).and_then(|s| s.local_addr()) {
        Ok(bound) => bound.port(),
        Err(error) => return format!("bind_failed_{}", os_error_label(&error)),
    };
    let sender = match UdpSocket::bind(socket_address(address, scope, 0)) {
        Ok(sender) => sender,
        Err(error) => return format!("bind_failed_{}", os_error_label(&error)),
    };
    ports.push((closed, "udp_closed_port"));
    if let Ok(bound) = sender.local_addr() {
        ports.push((bound.port(), "udp_sender_port"));
    }
    let target = socket_address(address, scope, closed);
    for _ in 0..UDP_DATAGRAMS {
        if let Err(error) = sender.send_to(b"r13?", target) {
            return format!("send_{}", os_error_label(&error));
        }
    }
    if let Err(error) = sender.set_read_timeout(Some(UDP_REPLY_WAIT)) {
        return format!("timeout_{}", os_error_label(&error));
    }
    let mut buffer = [0u8; 16];
    match sender.recv_from(&mut buffer) {
        Ok(_) => "datagram_received".into(),
        Err(error) => os_error_label(&error),
    }
}

fn target_label(address: IpAddr) -> String {
    let family = if address.is_ipv4() { "v4" } else { "v6" };
    format!("{}_{family}", class_label(Some(AddressClass::of(address))))
}

struct ProbeRun {
    outcomes: BTreeMap<String, u64>,
    targets: BTreeMap<String, u64>,
    own: HashSet<IpAddr>,
    started_filetime: u64,
    duration_ms: u128,
    skipped_not_usable: u64,
    /// Ports the probes used, with their role (in memory only).
    ports: Vec<(u16, &'static str)>,
}

fn run_probes() -> Result<ProbeRun, String> {
    let mut targets: Vec<(IpAddr, u32)> =
        vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), (IpAddr::V6(Ipv6Addr::LOCALHOST), 0)];
    let (own, skipped_not_usable) = own_addresses()?;
    targets.extend(own);
    let started = Instant::now();
    let started_filetime = now_filetime();
    let mut outcomes = BTreeMap::new();
    let mut labels = BTreeMap::new();
    let mut ports = Vec::new();
    for (address, scope) in &targets {
        let label = target_label(*address);
        bump(&mut labels, label.clone());
        bump(&mut outcomes, format!("tcp/{label}/{}", probe_tcp(*address, *scope, &mut ports)));
        bump(&mut outcomes, format!("udp/{label}/{}", probe_udp(*address, *scope, &mut ports)));
    }
    let own = targets.iter().map(|(a, _)| *a).collect();
    let duration_ms = started.elapsed().as_millis();
    Ok(ProbeRun { outcomes, targets: labels, own, started_filetime, duration_ms, skipped_not_usable, ports })
}

/// Console only (never written to a file): what dropped a packet of the
/// probes. Prints the filter's name and shape, which probe port the event
/// names, and whether the image is this executable; no address.
fn diagnose_probe_drop(engine: &Engine, drop: &NetDrop, probes: &ProbeRun) {
    let role = |port: Option<u16>| {
        port.and_then(|p| probes.ports.iter().find(|(q, _)| *q == p).map(|(_, role)| *role)).unwrap_or("other")
    };
    let own_image = std::env::current_exe()
        .ok()
        .and_then(|path| path.file_name().map(|name| name.to_string_lossy().to_lowercase()))
        .is_some_and(|name| drop.app_path.as_deref().is_some_and(|app| app.ends_with(&name)));
    let facts = engine.filter_facts(drop.filter_id);
    let filter = match &facts {
        Ok(Some(f)) => format!(
            "name={:?} windows_firewall={} action=0x{:X} callout={} layer_key={:?}",
            f.name,
            f.provider == Some(r13_wfp::WINDOWS_FIREWALL_PROVIDER),
            f.action_type,
            f.callout_key.is_some(),
            f.layer_key
        ),
        Ok(None) => "gone".into(),
        Err(error) => format!("lookup failed: {error}"),
    };
    eprintln!(
        "probe drop: layer={} dir={} proto={} local_port_role={} remote_port_role={} loopback={} own_image={} {filter}",
        layer_label(drop.layer_id),
        direction_label(drop.direction),
        protocol_label(drop.protocol),
        role(drop.local_port),
        role(drop.remote_port),
        drop.is_loopback,
        own_image,
    );
}

// ---- steps --------------------------------------------------------------

struct Watched {
    passive: Tally,
    probe_window: Tally,
    probe_window_from_own_addresses: Tally,
    scan: Option<ScanFeed>,
}

fn classify(classifier: &mut DropClassifier, engine: &Engine, drop: &NetDrop, errors: &mut u64) -> Option<DropOrigin> {
    // The example adds no filter, so the caller knows of no own id.
    match classifier.classify(engine, drop, false) {
        Ok(origin) => Some(origin),
        Err(error) => {
            *errors += 1;
            eprintln!("classification failed: {error}");
            None
        }
    }
}

fn watch(args: &[String]) -> Result<i32, String> {
    let phase = value_of(args, "--phase").ok_or("--phase a|b|on is required")?;
    // (sets the bit, needs the bit already set, feeds the detectors)
    let (set_bit, needs_bit, feed) = match phase {
        "a" => (false, false, false),
        "b" => (true, false, true),
        "on" => (false, true, true),
        other => return Err(format!("unknown phase {other}")),
    };
    if set_bit && !args.iter().any(|a| a == "--allow-system-setting") {
        return Err("phase b changes a system-wide setting: pass --allow-system-setting".into());
    }
    let secs: u64 = value_of(args, "--secs").ok_or("--secs is required")?.parse().map_err(text)?;
    if secs == 0 || secs > MAX_WATCH_SECS {
        return Err(format!("--secs must be 1..={MAX_WATCH_SECS}"));
    }
    let out = value_of(args, "--out").ok_or("--out is required")?.to_string();
    let diagnose = args.iter().any(|a| a == "--diagnose-probes");
    let watchdog = Watchdog::start(Duration::from_secs(secs) + WATCHDOG_SLACK, "watch");
    let started_unix_ms = now_unix_ms();
    let build = build_number()?;

    let engine = Engine::open_dynamic().map_err(text)?;
    let facts_before = engine_facts(&engine)?;
    let keywords_before = engine.net_event_keywords().map_err(text)?;
    if needs_bit && keywords_before & PORT_SCANNING_DROP_KEYWORD == 0 {
        // This phase never writes the setting: without the bit there is nothing to measure.
        return Err(format!(
            "phase on needs the port-scanning drop keyword set; found {} (nothing was changed)",
            hex(keywords_before)
        ));
    }
    let mut keyword_record = Map::new();
    keyword_record.insert("found".into(), json!(hex(keywords_before)));
    keyword_record.insert("setter_called".into(), json!(set_bit));

    // Subscribe before anything else changes, so that no drop goes unseen.
    let (subscription, queue) = NetEventSubscription::subscribe_queue(&engine, QUEUE_CAPACITY).map_err(text)?;

    if set_bit {
        match engine.set_port_scan_drop_events(true) {
            Ok(change) => {
                let fresh = Engine::open_dynamic().and_then(|fresh| fresh.net_event_keywords()).map_err(text);
                keyword_record
                    .insert("change".into(), json!({ "before": hex(change.before), "after": hex(change.after) }));
                keyword_record.insert("changed_at_utc".into(), json!(utc_text(now_unix_ms())));
                match fresh {
                    Ok(value) => keyword_record.insert("fresh_session_read".into(), json!(hex(value))),
                    Err(error) => keyword_record.insert("fresh_session_read_error".into(), json!(error)),
                };
                println!(
                    "keywords {} -> {} (fresh session: {:?})",
                    hex(change.before),
                    hex(change.after),
                    keyword_record.get("fresh_session_read")
                );
            }
            Err(error) => {
                // Nothing to leave behind: put the bit back to what was found if it moved.
                let restore = engine.set_port_scan_drop_events(keywords_before & PORT_SCANNING_DROP_KEYWORD != 0);
                return Err(format!("setting the bit failed: {error}; restore: {restore:?}"));
            }
        }
    }

    let mut classifier = DropClassifier::new();
    let mut lookup_errors = 0u64;
    let mut watched = Watched {
        passive: Tally::default(),
        probe_window: Tally::default(),
        probe_window_from_own_addresses: Tally::default(),
        scan: feed.then(ScanFeed::default),
    };
    let stats_before = subscription.stats();

    // Passive watch.
    let watch_started = Instant::now();
    let deadline = watch_started + Duration::from_secs(secs);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Some(drop) = queue.pop_timeout(remaining) else { continue };
        let origin = classify(&mut classifier, &engine, &drop, &mut lookup_errors);
        watched.passive.add(&drop, origin, Some(now_unix_ms()));
        if let Some(scan) = watched.scan.as_mut() {
            scan.offer(&drop, origin);
        }
    }
    let watched_ms = watch_started.elapsed().as_millis();
    let keywords_after_watch = engine.net_event_keywords().map_err(text)?;

    // Local probes, then the late events.
    let probes = run_probes()?;
    let probe_deadline = Instant::now() + LATE_EVENT_WAIT;
    loop {
        let remaining = probe_deadline.saturating_duration_since(Instant::now());
        let Some(drop) = queue.pop_timeout(remaining) else { break };
        let origin = classify(&mut classifier, &engine, &drop, &mut lookup_errors);
        // The probes block this loop, so the time a drop is taken from the
        // queue says nothing about delivery here: no latency is recorded.
        if drop.at_filetime < probes.started_filetime {
            // Recorded before the probes started: background traffic of the watch.
            watched.passive.add(&drop, origin, None);
            if let Some(scan) = watched.scan.as_mut() {
                scan.offer(&drop, origin);
            }
            continue;
        }
        watched.probe_window.add(&drop, origin, None);
        let from_own = drop.is_loopback || drop.remote_address.is_some_and(|r| probes.own.contains(&r.to_canonical()));
        if from_own {
            watched.probe_window_from_own_addresses.add(&drop, origin, None);
            if diagnose {
                diagnose_probe_drop(&engine, &drop, &probes);
            }
        }
    }

    let stats = subscription.stats();
    let queue_stats = queue.stats();
    subscription.unsubscribe().map_err(text)?;
    let keywords_end = engine.net_event_keywords().map_err(text)?;
    let facts_after = engine_facts(&engine)?;
    drop(engine);

    let by_type_delta: Vec<u64> =
        stats.by_type.iter().zip(stats_before.by_type.iter()).map(|(now, then)| now - then).collect();
    keyword_record.insert("after_watch".into(), json!(hex(keywords_after_watch)));
    keyword_record.insert("end".into(), json!(hex(keywords_end)));
    let part = json!({
        "part": format!("phase_{phase}"),
        "build": build,
        "run_utc": utc_text(started_unix_ms),
        "passive_watch_s": secs,
        "passive_watch_measured_ms": watched_ms,
        "keywords": keyword_record,
        "engine_before": facts_before,
        "engine_after": facts_after,
        "passive": watched.passive.to_json(),
        "probe_window": watched.probe_window.to_json(),
        "probe_window_from_own_addresses": watched.probe_window_from_own_addresses.to_json(),
        "probes": {
            "targets_by_class": probes.targets,
            "outcomes": probes.outcomes,
            "own_addresses_skipped_not_usable": probes.skipped_not_usable,
            "probe_duration_ms": probes.duration_ms,
            "late_event_wait_ms": LATE_EVENT_WAIT.as_millis(),
        },
        "scan_detector": watched.scan.as_ref().map(ScanFeed::to_json),
        "subscription": {
            "events": stats.events - stats_before.events,
            "delivered": stats.delivered - stats_before.delivered,
            "ignored": stats.ignored - stats_before.ignored,
            "sink_panics": stats.sink_panics,
            "events_by_type": by_type_delta,
            "queue_refused": queue_stats.refused,
        },
        "classifier": classifier.stats(),
        "lookup_errors": lookup_errors,
    });
    write_json(&out, &part)?;
    println!("{}", serde_json::to_string_pretty(&part).map_err(text)?);
    watchdog.done();
    Ok(0)
}

fn restore(args: &[String]) -> Result<i32, String> {
    if !args.iter().any(|a| a == "--allow-system-setting") {
        return Err("restore changes a system-wide setting: pass --allow-system-setting".into());
    }
    let original = parse_hex(value_of(args, "--to").ok_or("--to HEX is required")?)?;
    let out = value_of(args, "--out").ok_or("--out is required")?.to_string();
    let watchdog = Watchdog::start(Duration::from_secs(60), "restore");
    let engine = Engine::open_dynamic().map_err(text)?;
    let facts_before = engine_facts(&engine)?;
    let found = engine.net_event_keywords().map_err(text)?;
    let change = engine.set_port_scan_drop_events(original & PORT_SCANNING_DROP_KEYWORD != 0).map_err(text)?;
    let changed_at = utc_text(now_unix_ms());
    let read_back = engine.net_event_keywords().map_err(text)?;
    drop(engine);
    let fresh = Engine::open_dynamic().map_err(text)?;
    let fresh_read = fresh.net_event_keywords().map_err(text)?;
    let facts_after = engine_facts(&fresh)?;
    drop(fresh);
    let part = json!({
        "part": "phase_c",
        "keywords": {
            "target": hex(original),
            "found_in_new_process": hex(found),
            "change": { "before": hex(change.before), "after": hex(change.after) },
            "changed_at_utc": changed_at,
            "read_back": hex(read_back),
            "fresh_session_read": hex(fresh_read),
        },
        "engine_before": facts_before,
        "engine_after": facts_after,
    });
    write_json(&out, &part)?;
    println!("{}", serde_json::to_string_pretty(&part).map_err(text)?);
    watchdog.done();
    Ok(if fresh_read == original { 0 } else { 2 })
}

fn keywords() -> Result<i32, String> {
    let engine = Engine::open_dynamic().map_err(text)?;
    let options = engine.net_event_options().map_err(text)?;
    println!(
        "{}",
        json!({ "net_events_collected": options.collection_enabled, "keywords": hex(options.match_any_keywords) })
    );
    Ok(0)
}

fn set_scan_bit(args: &[String]) -> Result<i32, String> {
    if !args.iter().any(|a| a == "--allow-system-setting") {
        return Err("set-scan-bit changes a system-wide setting: pass --allow-system-setting".into());
    }
    let on = match args.first().map(String::as_str) {
        Some("on") => true,
        Some("off") => false,
        _ => return Err("set-scan-bit on|off".into()),
    };
    let engine = Engine::open_dynamic().map_err(text)?;
    let change = engine.set_port_scan_drop_events(on).map_err(text)?;
    println!(
        "{}",
        json!({ "before": hex(change.before), "after": hex(change.after), "at_utc": utc_text(now_unix_ms()) })
    );
    Ok(0)
}

// ---- report -------------------------------------------------------------

struct Checks(Vec<Value>);

impl Checks {
    fn add(&mut self, name: &str, pass: bool, detail: Value) {
        self.0.push(json!({ "check": name, "pass": pass, "detail": detail }));
    }

    fn all_pass(&self) -> bool {
        self.0.iter().all(|c| c["pass"] == true)
    }
}

fn hex_field(value: &Value) -> Option<u32> {
    value.as_str().and_then(|text| parse_hex(text).ok())
}

fn no_own_objects(engine: &Value) -> bool {
    let objects = &engine["radar13_objects"];
    objects["provider_present"] == false && objects["sublayer_present"] == false && objects["filters"] == 0
}

/// Passive drops of the port-scanning prevention filters at the two inbound
/// transport discard layers.
fn inbound_port_scanning_drops(part: &Value) -> u64 {
    ["FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD", "FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD"]
        .iter()
        .map(|layer| part["passive"]["by_origin_layer"][format!("port_scan_prevention/{layer}")].as_u64().unwrap_or(0))
        .sum()
}

/// Plain statements of what the parts show; each is included only when the
/// data supports it.
fn findings(a: &Value, b: &Value, b_repeat: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    let icmp = |part: &Value| {
        part["passive"]["by_origin_layer"]["port_scan_prevention/FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4"]
            .as_u64()
            .unwrap_or(0)
    };
    if inbound_port_scanning_drops(a) == 0 && inbound_port_scanning_drops(b) > 0 {
        out.push(
            "With the port-scanning drop keyword (0x20) set, the engine reported the silent drops of the port-scanning \
             prevention filters at FWPM_LAYER_INBOUND_TRANSPORT_V4/V6_DISCARD (TCP and UDP packets to closed ports); \
             with the keywords as found it reported none."
                .into(),
        );
    }
    if icmp(a) > 0 && icmp(b) > 0 {
        out.push(
            "Drops of the same filters at FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 (a suppressed ICMP error, outbound, \
             without the original port) were reported in both states; they are not inbound unicast drops and were \
             not fed to the port-scan detector."
                .into(),
        );
    }
    let probe_other = |part: &Value| part["probe_window_from_own_addresses"]["by_origin"]["other_filter"].as_u64();
    if probe_other(a).is_some() || b_repeat.is_some_and(|r| probe_other(r).is_some()) {
        out.push(
            "In some runs the IPv4 UDP probe datagrams were dropped by another filter at \
             FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: the port the probe had released was still bound by another image's \
             socket, and a Windows Service Hardening default inbound block filter dropped the datagrams (diagnosed \
             with --diagnose-probes, console only). This is an artifact of how the probe picks a closed port, not a \
             port-scanning prevention drop."
                .into(),
        );
    }
    // Parts written before the reply-shape rule kept this map at the top of
    // the detector record; later parts keep it under `without_reply_rule`.
    let late_share = |r: &Value| {
        let scan = &r["scan_detector"];
        let later = &scan["without_reply_rule"]["alerting_remotes_by_late_reply_share_v1"];
        let map = if later.is_object() { later } else { &scan["alerting_remotes_by_late_reply_share"] };
        map["all_late_reply_shaped"].as_u64().unwrap_or(0)
    };
    if b_repeat.is_some_and(|r| late_share(r) > 0) {
        out.push(
            "At least one remote raised a scan alert without the reply-shape rule although every attempt fed for it \
             (inbound unicast drops of the passive watch) had the late-reply shape: a well-known source port to a \
             dynamic local port, as a DNS answer arriving after the socket closed would have; not verified, since a \
             scanner can choose its source port."
                .into(),
        );
    }
    out
}

fn supplementary_part(part: &Value) -> Value {
    json!({
        "run_utc": part["run_utc"],
        "passive_watch_s": part["passive_watch_s"],
        "keywords": part["keywords"],
        "passive": part["passive"],
        "subscription": part["subscription"],
        "scan_detector": part["scan_detector"],
        "local_probes": {
            "targets_by_class": part["probes"]["targets_by_class"],
            "outcomes": part["probes"]["outcomes"],
            "drops_of_probe_traffic": part["probe_window_from_own_addresses"],
        },
    })
}

/// Sum of the numbers of a JSON object of counts (0 for anything else).
fn count_sum(counts: &Value) -> u64 {
    counts.as_object().map_or(0, |map| map.values().filter_map(Value::as_u64).sum())
}

/// The bit-off measurement of an earlier result, to be carried into a
/// bit-on result: from a version-1 result its phase A (and A repeat), from a
/// version-2 or 3 result its carried section as it is.
fn carried_bit_off(previous: &Value) -> Result<Value, String> {
    if previous["schema"] != SCHEMA {
        return Err("--previous is not a wfp_inbound_watch result".into());
    }
    match previous["version"].as_u64() {
        Some(2 | 3) if previous["bit_off_measurement"].is_object() => Ok(previous["bit_off_measurement"].clone()),
        Some(1) => {
            let run_utc = previous["run_utc"].as_str().ok_or("--previous has no run_utc")?;
            let checks = previous["checks"].as_array().cloned().unwrap_or_default();
            let passed = checks.iter().filter(|c| c["pass"] == true).count();
            Ok(json!({
                "measured_on": run_utc.get(..10).unwrap_or(run_utc),
                "measured_utc": run_utc,
                "carried_from": "an earlier run of this experiment (result version 1, phases A, B, C); not repeated \
                    because the port-scanning drop keyword is on as the owner decided, and a bit-off phase would have \
                    to change it",
                "previous_verdict": previous["verdict"],
                "previous_checks": { "total": checks.len(), "passed": passed },
                "previous_keywords": previous["keywords"],
                "passive_watch_s": previous["durations"]["a_passive_watch_s"],
                "a_keywords_as_found": previous["a_keywords_as_found"],
                "a_local_probes": previous["local_probes"]["a_keywords_as_found"],
                "a_repeat_keywords_as_found": previous["supplementary_runs"]["a_repeat_keywords_as_found"],
                "previous_findings": previous["findings"],
            }))
        }
        _ => Err("--previous has an unknown version or no bit-off measurement".into()),
    }
}

/// The port-scanning prevention's drops by protocol and remote port field:
/// `scan_prevention_port_fields` with the local part of each key left out
/// (`udp/local_x/remote_53` counts as `udp/remote_53`), so that no local
/// port number of an earlier result is carried (module documentation,
/// *Privacy*).
fn scan_prevention_by_remote_port(passive: &Value) -> Value {
    let Some(fields) = passive["scan_prevention_port_fields"].as_object() else { return Value::Null };
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for (key, count) in fields {
        let mut parts = key.split('/');
        let (Some(protocol), Some(_local), Some(remote), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        *out.entry(format!("{protocol}/{remote}")).or_insert(0) += count.as_u64().unwrap_or(0);
    }
    json!(out)
}

/// The two detectors of an earlier watch as carried (module documentation,
/// *Earlier bit-on watches*): `(without the rule, with the rule, reply-shape
/// counts)`. A version-1 record has one detector, without the rule; the
/// other two are then `null`.
fn carried_detectors(scan: &Value) -> (Value, Value, Value) {
    if !scan.is_object() {
        return (Value::Null, Value::Null, Value::Null);
    }
    let without = &scan["without_reply_rule"];
    if !without.is_object() {
        let only = json!({
            "attempts_fed": scan["fed_attempts"],
            "alerts_by_scope_kind": scan["alerts_by_scope_kind"],
            "distinct_alerting_remotes": scan["distinct_alerting_remotes"],
            "alerting_remotes_by_late_reply_share_v1": scan["alerting_remotes_by_late_reply_share"],
        });
        return (only, Value::Null, Value::Null);
    }
    let with = &scan["with_reply_rule"];
    let rule = &scan["reply_shape_rule"];
    (
        json!({
            "attempts_fed": without["attempts_fed"],
            "alerts_by_scope_kind": without["alerts_by_scope_kind"],
            "distinct_alerting_remotes": without["distinct_alerting_remotes"],
            "alerting_remotes_by_reply_share": without["alerting_remotes_by_reply_share"],
            "alerting_remotes_by_late_reply_share_v1": without["alerting_remotes_by_late_reply_share_v1"],
        }),
        json!({
            "attempts_fed": with["attempts_fed"],
            "alerts_by_scope_kind": with["alerts_by_scope_kind"],
            "distinct_alerting_remotes": with["distinct_alerting_remotes"],
            "alerting_remotes": with["alerting_remotes"],
        }),
        json!({
            "eligible_attempts": rule["eligible_attempts"],
            "reply_shaped_drops": rule["reply_shaped_drops"],
            "reply_shaped_by_protocol_and_remote_port": rule["reply_shaped_by_protocol_and_remote_port"],
            "distinct_remotes": rule["distinct_remotes"],
            "remotes_all_reply_shaped": rule["remotes_all_reply_shaped"],
            "remotes_some_reply_shaped": rule["remotes_some_reply_shaped"],
            "remotes_none_reply_shaped": rule["remotes_none_reply_shaped"],
        }),
    )
}

/// Counts of one bit-on watch, as carried into a later result (module
/// documentation, *Earlier bit-on watches*): `part` holds its `passive`
/// tally and `subscription`, `scan` its detector record.
fn bit_on_counts(part: &Value, scan: &Value, measured_utc: &Value, passive_watch_s: &Value) -> Value {
    let passive = &part["passive"];
    let (without, with, rule) = carried_detectors(scan);
    let reply_shaped =
        if part["reply_shaped_drops"].is_null() { &rule["reply_shaped_drops"] } else { &part["reply_shaped_drops"] };
    json!({
        "measured_on": measured_utc.as_str().and_then(|t| t.get(..10)),
        "measured_utc": measured_utc,
        "passive_watch_s": passive_watch_s,
        "drops": passive["drops"],
        "inbound_port_scanning_drops": inbound_port_scanning_drops(part),
        "events": part["subscription"]["events"],
        "delivery_latency": passive["delivery_latency"],
        "reply_shaped_drops": reply_shaped,
        "drops_by_origin_direction": passive["by_origin_direction"],
        "drops_by_origin_protocol": passive["by_origin_protocol"],
        "drops_by_origin_port_ranges": passive["by_origin_port_ranges"],
        "inbound_unicast_by_origin_scope": passive["inbound_unicast_by_origin_scope"],
        "distinct_inbound_unicast_remotes": passive["distinct_inbound_unicast_remotes"],
        "scan_prevention_by_protocol_and_remote_port": scan_prevention_by_remote_port(passive),
        "reply_shape_rule": rule,
        "detector_without_reply_rule": without,
        "detector_with_reply_rule": with,
    })
}

/// The counts of the bit-on watches of earlier results (module
/// documentation, *Earlier bit-on watches*): from a version-1 result its
/// phase B and B repeat, from a version-2 or 3 result what it carried plus
/// its own watch. At most [`MAX_EARLIER_BIT_ON_RUNS`], the most recent kept.
fn carried_bit_on(previous: &Value) -> Value {
    let mut runs: Vec<Value> = match previous["version"].as_u64() {
        Some(1) => {
            let repeat = &previous["supplementary_runs"]["b_repeat_bit_still_set"];
            let mut runs = vec![bit_on_counts(
                &previous["b_port_scanning_bit_set"],
                &previous["scan_detector"],
                &previous["keywords"]["b_changed_at_utc"],
                &previous["durations"]["b_passive_watch_s"],
            )];
            if repeat.is_object() {
                runs.push(bit_on_counts(
                    repeat,
                    &repeat["scan_detector"],
                    &repeat["run_utc"],
                    &repeat["passive_watch_s"],
                ));
            }
            runs
        }
        Some(2 | 3) => {
            let mut runs = previous["earlier_bit_on_runs"].as_array().cloned().unwrap_or_default();
            runs.push(bit_on_counts(
                &previous["b_port_scanning_bit_set"],
                &previous["scan_detector"],
                &previous["run_utc"],
                &previous["durations"]["b_passive_watch_s"],
            ));
            runs
        }
        _ => Vec::new(),
    };
    let excess = runs.len().saturating_sub(MAX_EARLIER_BIT_ON_RUNS);
    runs.drain(..excess);
    Value::Array(runs)
}

/// Plain statements of what a bit-on part shows; each only when the data supports it.
fn findings_on(scan: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let rule = &scan["reply_shape_rule"];
    let eligible = rule["eligible_attempts"].as_u64().unwrap_or(0);
    let reply = rule["reply_shaped_drops"].as_u64().unwrap_or(0);
    let all = rule["remotes_all_reply_shaped"].as_u64().unwrap_or(0);
    let remotes = rule["distinct_remotes"].as_u64().unwrap_or(0);
    let without = count_sum(&scan["without_reply_rule"]["alerts_by_scope_kind"]);
    let with = count_sum(&scan["with_reply_rule"]["alerts_by_scope_kind"]);
    let without_remotes = scan["without_reply_rule"]["distinct_alerting_remotes"].as_u64().unwrap_or(0);
    let with_remotes = scan["with_reply_rule"]["distinct_alerting_remotes"].as_u64().unwrap_or(0);
    if eligible > 0 {
        out.push(format!(
            "{reply} of {eligible} eligible drops (inbound unicast from another machine, with protocol and local \
             port, recorded before the local probes started) were reply-shaped; for {all} of {remotes} distinct \
             remotes every eligible drop was reply-shaped (accepted packets are never reported, so this is not \
             everything those remotes sent)."
        ));
    }
    out.push(format!(
        "Port-scan alerts without the reply-shape rule: {without} from {without_remotes} remotes; with the rule: \
         {with} from {with_remotes} remotes (the same drops fed to two detectors in this example, without the \
         service's gateway allowlist and rate caps)."
    ));
    let gone = scan["without_reply_rule"]["alerting_remotes_by_reply_share"]["all_reply_shaped"].as_u64().unwrap_or(0);
    if gone > 0 {
        out.push(format!(
            "{gone} remote(s) alerted without the rule although every eligible drop of theirs was reply-shaped; with \
             the rule they were never fed. That matches late replies to this computer's own traffic (for example DNS \
             answers) but is not verified: only port classes and remote port numbers were recorded, and a scanner \
             that sends from a listed source port to dynamic local ports leaves the same record."
        ));
    }
    // Remaining alerts whose fed drops went to dynamic local ports from a
    // source port the rule does not list: the shape a late reply from an
    // unlisted service port would have.
    let rows = scan["with_reply_rule"]["alerting_remotes"].as_array().cloned().unwrap_or_default();
    let to_dynamic = rows
        .iter()
        .filter(|row| {
            row["fed_by_port_classes"].as_object().is_some_and(|shapes| {
                !shapes.is_empty() && shapes.keys().all(|shape| shape.ends_with("/local_dynamic"))
            })
        })
        .count();
    if to_dynamic > 0 {
        out.push(format!(
            "{to_dynamic} remote(s) still alerting with the rule sent only to dynamic local ports, from source ports \
             the rule does not list (see with_reply_rule.alerting_remotes): late replies from an unlisted service \
             port would look like this, and so would probes of the dynamic range."
        ));
    }
    // Remaining alerts whose fed drops all came from a service source port
    // (so they went to local ports below 49152): the shape of a late reply
    // to a port outside the dynamic range, which the rule keeps counting.
    let from_service_port = rows
        .iter()
        .filter(|row| {
            row["fed_by_port_classes"].as_object().is_some_and(|shapes| {
                !shapes.is_empty()
                    && shapes
                        .keys()
                        .all(|shape| shape.contains("/remote_well_known/") || shape.contains("/remote_reply_high/"))
            })
        })
        .count();
    if from_service_port > 0 {
        out.push(format!(
            "{from_service_port} remote(s) still alerting with the rule sent only from service source ports (1-1023, \
             3478, 5349, 19302) to local ports below 49152 (see with_reply_rule.alerting_remotes): a late reply to a \
             port outside the dynamic range would look like this, and so would probes that use a service port as \
             their source port; port classes cannot tell the two apart, and the rule counts both by design."
        ));
    }
    out
}

/// Writes the lab result of a bit-on phase ([`on_result`]).
fn report_on(args: &[String]) -> Result<i32, String> {
    let on = read_json(value_of(args, "--on").ok_or("--on is required")?)?;
    let previous = read_json(value_of(args, "--previous").ok_or("--previous is required")?)?;
    let out = value_of(args, "--out").ok_or("--out is required")?;
    let result = on_result(&on, &previous)?;
    write_json(out, &result)?;
    let verdict = result["verdict"].as_str().unwrap_or("fail");
    println!("verdict: {verdict}");
    Ok(if verdict == "pass" { 0 } else { 2 })
}

/// The lab result of a bit-on phase (version 3, module documentation,
/// *Result versions*): checks, internal consistency, counts and verdict of
/// this run, plus the carried bit-off measurement and earlier bit-on watches.
fn on_result(on: &Value, previous: &Value) -> Result<Value, String> {
    if on["part"] != "phase_on" {
        return Err("--on is not a part written by `watch --phase on`".into());
    }
    let bit_off = carried_bit_off(previous)?;
    let mut checks = Checks(Vec::new());

    checks.add(
        "B.no_radar13_objects_before",
        no_own_objects(&on["engine_before"]),
        on["engine_before"]["radar13_objects"].clone(),
    );
    checks.add(
        "B.no_radar13_objects_after",
        no_own_objects(&on["engine_after"]),
        on["engine_after"]["radar13_objects"].clone(),
    );
    checks.add("B.net_events_collected", on["engine_before"]["net_events_collected"] == true, json!(null));
    let mismatches = on["engine_before"]["builtin_layer_mismatches"].as_array().map_or(usize::MAX, Vec::len);
    checks.add(
        "B.builtin_layer_ids_match_engine",
        mismatches == 0,
        json!({ "checked": on["engine_before"]["builtin_layers_checked"], "mismatches": mismatches }),
    );
    let shaped = on["engine_before"]["port_scanning_prevention_filters"]["total"].as_u64().unwrap_or(0);
    checks.add(
        "B.port_scanning_prevention_filters_found",
        shaped > 0,
        on["engine_before"]["port_scanning_prevention_filters"].clone(),
    );
    let found = hex_field(&on["keywords"]["found"]);
    checks.add(
        "B.bit_set_as_found_and_never_written",
        found.is_some_and(|k| k & PORT_SCANNING_DROP_KEYWORD != 0)
            && on["keywords"]["setter_called"] == false
            && hex_field(&on["keywords"]["after_watch"]) == found
            && hex_field(&on["keywords"]["end"]) == found,
        on["keywords"].clone(),
    );
    let types = on["subscription"]["events_by_type"].as_array().cloned().unwrap_or_default();
    let non_drop: u64 =
        types.iter().enumerate().filter(|(index, _)| *index != 3).map(|(_, n)| n.as_u64().unwrap_or(0)).sum();
    checks.add("B.every_event_is_a_classify_drop", non_drop == 0, json!({ "events_by_type": types }));
    checks.add(
        "B.no_lookup_errors",
        on["lookup_errors"] == 0,
        json!({ "lookup_errors": on["lookup_errors"], "classifier": on["classifier"] }),
    );
    checks.add(
        "B.no_events_lost_after_delivery",
        on["subscription"]["queue_refused"] == 0 && on["subscription"]["sink_panics"] == 0,
        json!({ "queue_refused": on["subscription"]["queue_refused"], "sink_panics": on["subscription"]["sink_panics"] }),
    );
    checks.add(
        "B.no_own_filter_drops",
        on["passive"]["by_origin"]["own"].is_null() && on["probe_window"]["by_origin"]["own"].is_null(),
        json!(null),
    );
    checks.add(
        "B.inbound_port_scanning_drops_reported_with_the_bit_set",
        inbound_port_scanning_drops(on) > 0,
        json!({ "by_origin_layer": on["passive"]["by_origin_layer"] }),
    );
    checks.add(
        "B.local_probes_cause_no_port_scanning_drops",
        on["probe_window_from_own_addresses"]["by_origin"]["port_scan_prevention"].is_null(),
        json!({ "drops_of_probe_traffic_by_origin": on["probe_window_from_own_addresses"]["by_origin"] }),
    );
    let scan = &on["scan_detector"];
    let rule = &scan["reply_shape_rule"];
    let number = |value: &Value| value.as_u64().unwrap_or(u64::MAX);
    let eligible = number(&rule["eligible_attempts"]);
    let reply = number(&rule["reply_shaped_drops"]);
    let remotes = number(&rule["distinct_remotes"]);
    let by_share = number(&rule["remotes_all_reply_shaped"])
        .saturating_add(number(&rule["remotes_some_reply_shaped"]))
        .saturating_add(number(&rule["remotes_none_reply_shaped"]));
    let with_fed = number(&scan["with_reply_rule"]["attempts_fed"]);
    // The only data-dependent part of the bookkeeping: beyond the cap the
    // per-remote shares are incomplete.
    let saturation = json!({
        "distinct_remote_count_saturated": rule["distinct_remote_count_saturated"],
        "without_reply_rule_alerting_remote_count_saturated":
            scan["without_reply_rule"]["alerting_remote_count_saturated"],
        "with_reply_rule_alerting_remote_count_saturated": scan["with_reply_rule"]["alerting_remote_count_saturated"],
    });
    checks.add(
        "B.per_remote_tally_not_saturated",
        saturation.as_object().is_some_and(|flags| flags.values().all(|flag| *flag == false)),
        saturation,
    );
    // True by construction of this program (module documentation, *Checks
    // and internal consistency*): not checks.
    let mut consistency = Checks(Vec::new());
    consistency.add(
        "reply_rule_counts_add_up",
        reply <= eligible
            && number(&scan["without_reply_rule"]["attempts_fed"]) == eligible
            && with_fed == eligible.saturating_sub(reply)
            && number(&scan["fed_attempts"]) == with_fed
            && scan["alerts_by_scope_kind"] == scan["with_reply_rule"]["alerts_by_scope_kind"]
            && by_share == remotes,
        rule.clone(),
    );
    consistency.add(
        "no_alert_with_the_rule_from_a_remote_whose_eligible_drops_were_all_reply_shaped",
        scan["with_reply_rule"]["alerting_remotes_by_reply_share"]["all_reply_shaped"].is_null(),
        scan["with_reply_rule"]["alerting_remotes_by_reply_share"].clone(),
    );
    let bit_clear = |text: &Value| hex_field(text).is_some_and(|k| k & PORT_SCANNING_DROP_KEYWORD == 0);
    let a = &bit_off["a_keywords_as_found"];
    checks.add(
        "A.bit_off_measurement_kept",
        bit_off["previous_verdict"] == "pass"
            && bit_clear(&bit_off["previous_keywords"]["before"])
            && inbound_port_scanning_drops(a) == 0
            && a["passive"]["drops"].as_u64().is_some(),
        json!({
            "measured_on": bit_off["measured_on"],
            "measured_utc": bit_off["measured_utc"],
            "keywords": bit_off["previous_keywords"]["before"],
            "drops": a["passive"]["drops"],
            "inbound_port_scanning_drops": inbound_port_scanning_drops(a),
        }),
    );
    let a_repeat = &bit_off["a_repeat_keywords_as_found"];
    if a_repeat.is_object() {
        checks.add(
            "A_repeat.bit_off_measurement_kept",
            bit_clear(&a_repeat["keywords"]["found"]) && inbound_port_scanning_drops(a_repeat) == 0,
            json!({
                "measured_utc": a_repeat["run_utc"],
                "keywords": a_repeat["keywords"]["found"],
                "drops": a_repeat["passive"]["drops"],
                "inbound_port_scanning_drops": inbound_port_scanning_drops(a_repeat),
            }),
        );
    }

    let verdict = if checks.all_pass() && consistency.all_pass() { "pass" } else { "fail" };
    let with_rule = &scan["with_reply_rule"];
    let without_rule = &scan["without_reply_rule"];
    let result = json!({
        "schema": SCHEMA,
        "version": 3,
        "build": on["build"],
        "run_utc": on["run_utc"],
        "experiment": "examples/wfp_inbound_watch.rs (crates/r13-wfp)",
        "mode": "bit_on_only",
        "phases": {
            "a": "port-scanning drop keyword clear: carried from an earlier run (bit_off_measurement), not repeated",
            "b": "port-scanning drop keyword set as found: this run; nothing was written",
        },
        "durations": {
            "b_passive_watch_s": on["passive_watch_s"],
            "b_passive_watch_measured_ms": on["passive_watch_measured_ms"],
            "b_probe_duration_ms": on["probes"]["probe_duration_ms"],
            "probe_late_event_wait_ms": on["probes"]["late_event_wait_ms"],
        },
        "keywords": on["keywords"],
        "port_scanning_prevention_filters": on["engine_before"]["port_scanning_prevention_filters"],
        "counts": {
            "passive_watch_s": on["passive_watch_s"],
            "drops": on["passive"]["drops"],
            "inbound_port_scanning_drops": inbound_port_scanning_drops(on),
            "eligible_attempts": rule["eligible_attempts"],
            "reply_shaped_drops": rule["reply_shaped_drops"],
            "distinct_remotes": rule["distinct_remotes"],
            "remotes_all_reply_shaped": rule["remotes_all_reply_shaped"],
            "alerts_without_reply_rule": without_rule["alerts_by_scope_kind"],
            "alerts_with_reply_rule": with_rule["alerts_by_scope_kind"],
            "alerting_remotes_without_reply_rule": without_rule["distinct_alerting_remotes"],
            "alerting_remotes_with_reply_rule": with_rule["distinct_alerting_remotes"],
        },
        "b_port_scanning_bit_set": {
            "run_utc": on["run_utc"],
            "passive": on["passive"],
            "reply_shaped_drops": rule["reply_shaped_drops"],
            "subscription": on["subscription"],
            "classifier": on["classifier"],
        },
        "scan_detector": scan,
        "scan_detector_alerts_by_scope_kind": with_rule["alerts_by_scope_kind"],
        "scan_detector_alerts_by_scope_kind_without_reply_rule": without_rule["alerts_by_scope_kind"],
        "local_probes": {
            "note": PROBE_TRAFFIC_NOTE,
            "b_port_scanning_bit_set": {
                "targets_by_class": on["probes"]["targets_by_class"],
                "own_addresses_skipped_not_usable": on["probes"]["own_addresses_skipped_not_usable"],
                "outcomes": on["probes"]["outcomes"],
                "drops_in_window": on["probe_window"],
                "drops_in_window_from_own_addresses": on["probe_window_from_own_addresses"],
            },
        },
        "bit_off_measurement": bit_off,
        "earlier_bit_on_runs": carried_bit_on(previous),
        "findings": findings_on(scan),
        "checks": checks.0,
        "internal_consistency": consistency.0,
        "verdict": verdict,
    });
    Ok(result)
}

fn report(args: &[String]) -> Result<i32, String> {
    let a = read_json(value_of(args, "--a").ok_or("--a is required")?)?;
    let b = read_json(value_of(args, "--b").ok_or("--b is required")?)?;
    let c = read_json(value_of(args, "--c").ok_or("--c is required")?)?;
    let out = value_of(args, "--out").ok_or("--out is required")?;
    let mut checks = Checks(Vec::new());

    let before = hex_field(&a["keywords"]["found"]).ok_or("phase A has no keyword value")?;
    let b_found = hex_field(&b["keywords"]["found"]);
    let b_after = hex_field(&b["keywords"]["change"]["after"]);
    let b_fresh = hex_field(&b["keywords"]["fresh_session_read"]);
    let b_end = hex_field(&b["keywords"]["end"]);
    let c_found = hex_field(&c["keywords"]["found_in_new_process"]);
    let c_read_back = hex_field(&c["keywords"]["read_back"]);
    let c_fresh = hex_field(&c["keywords"]["fresh_session_read"]);
    let during = b_after;
    let expected_during = before | PORT_SCANNING_DROP_KEYWORD;

    for (name, part) in [("A", &a), ("B", &b), ("C", &c)] {
        checks.add(
            &format!("{name}.no_radar13_objects_before"),
            no_own_objects(&part["engine_before"]),
            part["engine_before"]["radar13_objects"].clone(),
        );
        checks.add(
            &format!("{name}.no_radar13_objects_after"),
            no_own_objects(&part["engine_after"]),
            part["engine_after"]["radar13_objects"].clone(),
        );
    }
    checks.add("A.net_events_collected", a["engine_before"]["net_events_collected"] == true, json!(null));
    let mismatches = a["engine_before"]["builtin_layer_mismatches"].as_array().map_or(usize::MAX, Vec::len);
    checks.add(
        "A.builtin_layer_ids_match_engine",
        mismatches == 0,
        json!({ "checked": a["engine_before"]["builtin_layers_checked"], "mismatches": mismatches }),
    );
    let shaped = a["engine_before"]["port_scanning_prevention_filters"]["total"].as_u64().unwrap_or(0);
    checks.add(
        "A.port_scanning_prevention_filters_found",
        shaped > 0,
        a["engine_before"]["port_scanning_prevention_filters"].clone(),
    );
    checks.add(
        "A.keywords_unchanged_during_phase",
        hex_field(&a["keywords"]["end"]) == Some(before),
        json!({ "found": hex(before), "end": a["keywords"]["end"] }),
    );
    checks.add(
        "B.started_from_the_value_of_phase_a",
        b_found == Some(before),
        json!({ "found": b["keywords"]["found"] }),
    );
    checks.add(
        "B.bit_set_other_bits_preserved_read_back",
        during == Some(expected_during) && hex_field(&b["keywords"]["change"]["before"]) == Some(before),
        b["keywords"]["change"].clone(),
    );
    checks.add(
        "B.fresh_session_reads_the_bit",
        b_fresh == Some(expected_during),
        json!(b["keywords"]["fresh_session_read"]),
    );
    checks.add(
        "B.keywords_unchanged_during_phase",
        b_end == Some(expected_during) && hex_field(&b["keywords"]["after_watch"]) == Some(expected_during),
        json!({ "after_watch": b["keywords"]["after_watch"], "end": b["keywords"]["end"] }),
    );
    let b_types = b["subscription"]["events_by_type"].as_array().cloned().unwrap_or_default();
    let non_drop_types: u64 =
        b_types.iter().enumerate().filter(|(index, _)| *index != 3).map(|(_, n)| n.as_u64().unwrap_or(0)).sum();
    checks.add("B.every_event_is_a_classify_drop", non_drop_types == 0, json!({ "events_by_type": b_types }));
    checks.add(
        "C.bit_still_set_in_a_new_process",
        c_found == Some(expected_during),
        json!({ "found_in_new_process": c["keywords"]["found_in_new_process"] }),
    );
    checks.add(
        "C.restored_exactly",
        c_read_back == Some(before) && c_fresh == Some(before),
        json!({
            "target": hex(before),
            "read_back": c["keywords"]["read_back"],
            "fresh_session_read": c["keywords"]["fresh_session_read"],
        }),
    );
    for (name, part) in [("A", &a), ("B", &b)] {
        checks.add(
            &format!("{name}.no_lookup_errors"),
            part["lookup_errors"] == 0,
            json!({ "lookup_errors": part["lookup_errors"], "classifier": part["classifier"] }),
        );
        checks.add(
            &format!("{name}.no_events_lost_after_delivery"),
            part["subscription"]["queue_refused"] == 0 && part["subscription"]["sink_panics"] == 0,
            json!({
                "queue_refused": part["subscription"]["queue_refused"],
                "sink_panics": part["subscription"]["sink_panics"],
            }),
        );
        checks.add(
            &format!("{name}.no_own_filter_drops"),
            part["passive"]["by_origin"]["own"].is_null() && part["probe_window"]["by_origin"]["own"].is_null(),
            json!(null),
        );
    }

    let a_types = a["subscription"]["events_by_type"].as_array().cloned().unwrap_or_default();
    let a_non_drop: u64 =
        a_types.iter().enumerate().filter(|(index, _)| *index != 3).map(|(_, n)| n.as_u64().unwrap_or(0)).sum();
    checks.add("A.every_event_is_a_classify_drop", a_non_drop == 0, json!({ "events_by_type": a_types }));
    checks.add(
        "A.no_inbound_port_scanning_drops_with_the_bit_clear",
        inbound_port_scanning_drops(&a) == 0,
        json!({ "by_origin_layer": a["passive"]["by_origin_layer"] }),
    );
    checks.add(
        "B.inbound_port_scanning_drops_reported_with_the_bit_set",
        inbound_port_scanning_drops(&b) > 0,
        json!({ "by_origin_layer": b["passive"]["by_origin_layer"] }),
    );
    for (name, part) in [("A", &a), ("B", &b)] {
        checks.add(
            &format!("{name}.local_probes_cause_no_port_scanning_drops"),
            part["probe_window_from_own_addresses"]["by_origin"]["port_scan_prevention"].is_null(),
            json!({ "drops_of_probe_traffic_by_origin": part["probe_window_from_own_addresses"]["by_origin"] }),
        );
    }

    // Supplementary runs: phase A repeated with the bit as found, phase B
    // repeated while the bit was still set (the setter writes nothing then).
    let mut supplementary = Map::new();
    if let Some(path) = value_of(args, "--a-repeat") {
        let r = read_json(path)?;
        checks.add(
            "A_repeat.keywords_as_found_throughout",
            hex_field(&r["keywords"]["found"]) == Some(before) && hex_field(&r["keywords"]["end"]) == Some(before),
            json!({ "found": r["keywords"]["found"], "end": r["keywords"]["end"] }),
        );
        checks.add(
            "A_repeat.no_inbound_port_scanning_drops_with_the_bit_clear",
            inbound_port_scanning_drops(&r) == 0,
            json!({ "by_origin_layer": r["passive"]["by_origin_layer"] }),
        );
        supplementary.insert("a_repeat_keywords_as_found".into(), supplementary_part(&r));
    }
    if let Some(path) = value_of(args, "--b-repeat") {
        let r = read_json(path)?;
        let found = hex_field(&r["keywords"]["found"]);
        checks.add(
            "B_repeat.bit_already_set_nothing_written",
            found == Some(expected_during)
                && hex_field(&r["keywords"]["change"]["before"]) == found
                && hex_field(&r["keywords"]["change"]["after"]) == found
                && hex_field(&r["keywords"]["end"]) == found,
            r["keywords"].clone(),
        );
        checks.add(
            "B_repeat.inbound_port_scanning_drops_reported_with_the_bit_set",
            inbound_port_scanning_drops(&r) > 0,
            json!({ "by_origin_layer": r["passive"]["by_origin_layer"] }),
        );
        checks.add(
            "B_repeat.no_lookup_errors_no_events_lost",
            r["lookup_errors"] == 0 && r["subscription"]["queue_refused"] == 0,
            json!({ "lookup_errors": r["lookup_errors"], "queue_refused": r["subscription"]["queue_refused"] }),
        );
        checks.add(
            "B_repeat.local_probes_cause_no_port_scanning_drops",
            r["probe_window_from_own_addresses"]["by_origin"]["port_scan_prevention"].is_null(),
            json!({ "drops_of_probe_traffic_by_origin": r["probe_window_from_own_addresses"]["by_origin"] }),
        );
        supplementary.insert("b_repeat_bit_still_set".into(), supplementary_part(&r));
    }

    let verdict = if checks.all_pass() { "pass" } else { "fail" };
    let scan = &b["scan_detector"];
    let result = json!({
        "schema": SCHEMA,
        "version": 1,
        "build": a["build"],
        "run_utc": a["run_utc"],
        "experiment": "examples/wfp_inbound_watch.rs (crates/r13-wfp)",
        "durations": {
            "a_passive_watch_s": a["passive_watch_s"],
            "a_passive_watch_measured_ms": a["passive_watch_measured_ms"],
            "b_passive_watch_s": b["passive_watch_s"],
            "b_passive_watch_measured_ms": b["passive_watch_measured_ms"],
            "a_probe_duration_ms": a["probes"]["probe_duration_ms"],
            "b_probe_duration_ms": b["probes"]["probe_duration_ms"],
            "probe_late_event_wait_ms": b["probes"]["late_event_wait_ms"],
        },
        "keywords": {
            "before": hex(before),
            "during": during.map(hex),
            "after": c_fresh.map(hex),
            "b_changed_at_utc": b["keywords"]["changed_at_utc"],
            "c_changed_at_utc": c["keywords"]["changed_at_utc"],
            "c_found_in_new_process": c["keywords"]["found_in_new_process"],
        },
        "port_scanning_prevention_filters": a["engine_before"]["port_scanning_prevention_filters"],
        "a_keywords_as_found": {
            "passive": a["passive"],
            "subscription": a["subscription"],
            "classifier": a["classifier"],
        },
        "b_port_scanning_bit_set": {
            "passive": b["passive"],
            "subscription": b["subscription"],
            "classifier": b["classifier"],
        },
        "scan_detector": scan,
        "scan_detector_alerts_by_scope_kind": scan["alerts_by_scope_kind"],
        "local_probes": {
            "outcome": {
                "a_drops_of_probe_traffic_by_origin": a["probe_window_from_own_addresses"]["by_origin"],
                "b_drops_of_probe_traffic_by_origin": b["probe_window_from_own_addresses"]["by_origin"],
                "note": PROBE_TRAFFIC_NOTE,
            },
            "a_keywords_as_found": {
                "targets_by_class": a["probes"]["targets_by_class"],
                "own_addresses_skipped_not_usable": a["probes"]["own_addresses_skipped_not_usable"],
                "outcomes": a["probes"]["outcomes"],
                "drops_in_window": a["probe_window"],
                "drops_in_window_from_own_addresses": a["probe_window_from_own_addresses"],
            },
            "b_port_scanning_bit_set": {
                "targets_by_class": b["probes"]["targets_by_class"],
                "own_addresses_skipped_not_usable": b["probes"]["own_addresses_skipped_not_usable"],
                "outcomes": b["probes"]["outcomes"],
                "drops_in_window": b["probe_window"],
                "drops_in_window_from_own_addresses": b["probe_window_from_own_addresses"],
            },
        },
        "supplementary_runs": supplementary,
        "findings": findings(&a, &b, value_of(args, "--b-repeat").map(read_json).transpose()?.as_ref()),
        "checks": checks.0,
        "verdict": verdict,
    });
    write_json(out, &result)?;
    println!("verdict: {verdict}");
    Ok(if verdict == "pass" { 0 } else { 2 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_wfp::FilterId;

    const SECOND: u64 = 10_000_000;
    const SERVER: &str = "203.0.113.7";
    const PROBER: &str = "203.0.113.9";
    const OWN: &str = "198.51.100.2";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// An inbound drop from `remote`, `second` seconds into the test.
    fn drop_from(remote: &str, protocol: u8, remote_port: u16, local_port: u16, second: u64) -> NetDrop {
        NetDrop {
            at_filetime: 134_000_000_000_000_000 + second * SECOND,
            app_path: None,
            direction: Some(NetDirection::Inbound),
            protocol: Some(protocol),
            local_address: Some(ip(OWN)),
            local_port: Some(local_port),
            remote_address: Some(ip(remote)),
            remote_port: Some(remote_port),
            scope_id: None,
            filter_id: FilterId(70_000),
            layer_id: 44,
            is_loopback: false,
            reauth_reason: None,
        }
    }

    /// 40 late DNS answers of one server to ephemeral ports, 20 probes of
    /// ports below 49152 from source port 53 by another remote, and two drops
    /// that are never fed.
    fn fed_traffic() -> ScanFeed {
        let mut feed = ScanFeed::default();
        let prevention = Some(DropOrigin::PortScanPrevention);
        for n in 0..40u16 {
            feed.offer(&drop_from(SERVER, 17, 53, 50_000 + n, u64::from(n)), prevention);
        }
        for n in 0..20u16 {
            feed.offer(&drop_from(PROBER, 6, 53, 2_000 + n, u64::from(n)), prevention);
        }
        feed.offer(&drop_from(SERVER, 17, 53, 60_000, 41), Some(DropOrigin::Own));
        let outbound = NetDrop { direction: Some(NetDirection::Outbound), ..drop_from(SERVER, 17, 53, 60_001, 42) };
        feed.offer(&outbound, prevention);
        feed
    }

    fn engine_facts_json() -> Value {
        json!({
            "radar13_objects": { "provider_present": false, "sublayer_present": false, "filters": 0 },
            "net_events_collected": true,
            "keywords": "0x00000020",
            "builtin_layers_checked": 3,
            "builtin_layer_mismatches": [],
            "port_scanning_prevention_filters": { "total": 4, "by_layer": {} },
        })
    }

    fn on_part(scan: Value) -> Value {
        json!({
            "part": "phase_on",
            "build": "26200.9974",
            "run_utc": "2026-12-06T12:00:00Z",
            "passive_watch_s": 300,
            "passive_watch_measured_ms": 300_001,
            "keywords": { "found": "0x00000020", "setter_called": false, "after_watch": "0x00000020", "end": "0x00000020" },
            "engine_before": engine_facts_json(),
            "engine_after": engine_facts_json(),
            "passive": {
                "drops": 62,
                "by_origin": { "port_scan_prevention": 61, "other_filter": 1 },
                "by_origin_layer": { "port_scan_prevention/FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD": 60 },
            },
            "probe_window": { "drops": 0, "by_origin": {} },
            "probe_window_from_own_addresses": { "drops": 0, "by_origin": {} },
            "probes": {
                "targets_by_class": {},
                "outcomes": {},
                "own_addresses_skipped_not_usable": 0,
                "probe_duration_ms": 10,
                "late_event_wait_ms": 3000,
            },
            "scan_detector": scan,
            "subscription": {
                "events": 62,
                "delivered": 62,
                "ignored": 0,
                "sink_panics": 0,
                "events_by_type": [0, 0, 0, 62, 0, 0, 0, 0],
                "queue_refused": 0,
            },
            "classifier": {},
            "lookup_errors": 0,
        })
    }

    fn previous_v1() -> Value {
        json!({
            "schema": SCHEMA,
            "version": 1,
            "run_utc": "2026-12-06T09:22:12Z",
            "verdict": "pass",
            "checks": [{ "check": "one", "pass": true, "detail": null }, { "check": "two", "pass": true, "detail": null }],
            "keywords": {
                "before": "0x00000000",
                "during": "0x00000020",
                "after": "0x00000000",
                "b_changed_at_utc": "2026-12-06T09:29:35Z",
            },
            "durations": { "a_passive_watch_s": 120, "b_passive_watch_s": 300 },
            "a_keywords_as_found": { "passive": { "drops": 15, "by_origin_layer": {} } },
            "b_port_scanning_bit_set": {
                "passive": {
                    "drops": 249,
                    "by_origin_layer": { "port_scan_prevention/FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD": 223 },
                    "by_origin_direction": { "port_scan_prevention/inbound": 223, "port_scan_prevention/outbound": 7 },
                    "by_origin_protocol": { "port_scan_prevention/tcp": 204, "port_scan_prevention/udp": 19 },
                    "inbound_unicast_by_origin_scope": { "port_scan_prevention/internet": 223 },
                    "distinct_inbound_unicast_remotes": 69,
                    // Version 1 listed local port numbers below 256; they must not be carried.
                    "scan_prevention_port_fields": {
                        "icmp/local_unreported/remote_unreported": 7,
                        "tcp/local_139/remote_256_or_more": 1,
                        "tcp/local_256_or_more/remote_256_or_more": 199,
                        "tcp/local_256_or_more/remote_80": 1,
                        "tcp/local_88/remote_256_or_more": 3,
                        "udp/local_256_or_more/remote_256_or_more": 2,
                        "udp/local_256_or_more/remote_53": 17,
                    },
                },
                "subscription": { "events": 249 },
            },
            "scan_detector": {
                "alerts_by_scope_kind": { "internet/port_sweep": 1, "internet/scanner": 4 },
                "distinct_alerting_remotes": 4,
                "fed_attempts": 236,
            },
            "local_probes": { "a_keywords_as_found": { "outcomes": {} } },
            "supplementary_runs": {
                "a_repeat_keywords_as_found": {
                    "run_utc": "2026-12-06T09:26:52Z",
                    "keywords": { "found": "0x00000000" },
                    "passive": { "drops": 30, "by_origin_layer": {} },
                },
                "b_repeat_bit_still_set": {
                    "run_utc": "2026-12-06T09:35:12Z",
                    "passive_watch_s": 180,
                    "passive": {
                        "drops": 173,
                        "by_origin_layer": { "port_scan_prevention/FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD": 140 },
                    },
                    "subscription": { "events": 173 },
                    "scan_detector": {
                        "alerting_remotes_by_late_reply_share": { "all_late_reply_shaped": 1, "none_late_reply_shaped": 3 },
                        "alerts_by_scope_kind": { "internet/scanner": 4 },
                        "distinct_alerting_remotes": 4,
                        "fed_attempts": 147,
                    },
                },
            },
            "findings": ["a finding"],
        })
    }

    #[test]
    fn remote_port_classes_follow_the_edges_of_the_rule() {
        let cases = [
            (0, "zero"),
            (1, "well_known"),
            (1023, "well_known"),
            (1024, "registered"),
            (3478, "reply_high"),
            (5349, "reply_high"),
            (19_302, "reply_high"),
            (49_151, "registered"),
            (49_152, "dynamic"),
            (65_535, "dynamic"),
        ];
        for (port, class) in cases {
            assert_eq!(remote_port_class(port), class, "port {port}");
        }
    }

    #[test]
    fn late_replies_alert_only_without_the_rule_and_probes_alert_with_it() {
        let scan = fed_traffic().to_json();
        let rule = &scan["reply_shape_rule"];
        assert_eq!(rule["eligible_attempts"], 60);
        assert_eq!(rule["reply_shaped_drops"], 40);
        assert_eq!(rule["late_reply_shaped_v1"], 40);
        assert_eq!(rule["reply_shaped_by_protocol_and_remote_port"], json!({ "udp/53": 40 }));
        assert_eq!(rule["not_reply_shaped_by_port_classes"], json!({ "tcp/remote_well_known/local_registered": 20 }));
        assert_eq!(rule["distinct_remotes"], 2);
        assert_eq!(rule["remotes_all_reply_shaped"], 1);
        assert_eq!(rule["remotes_some_reply_shaped"], 0);
        assert_eq!(rule["remotes_none_reply_shaped"], 1);
        assert_eq!(scan["not_fed"], json!({ "own_filter": 1, "not_inbound_unicast_from_another_machine": 1 }));
        // The top-level keys are those of the detector as the service runs it: with the rule.
        let with = &scan["with_reply_rule"];
        assert_eq!(scan["fed_attempts"], 20);
        assert_eq!(scan["alerts_by_scope_kind"], with["alerts_by_scope_kind"]);
        assert_eq!(scan["distinct_alerting_remotes"], 1);
        assert_eq!(scan["detector"], with["detector"]);

        let without = &scan["without_reply_rule"];
        assert_eq!(without["attempts_fed"], 60);
        assert_eq!(without["distinct_alerting_remotes"], 2);
        assert_eq!(
            without["alerting_remotes_by_reply_share"],
            json!({ "all_reply_shaped": 1, "none_reply_shaped": 1 })
        );
        assert_eq!(
            without["alerting_remotes_by_late_reply_share_v1"],
            json!({ "all_late_reply_shaped": 1, "none_late_reply_shaped": 1 })
        );
        assert_eq!(with["attempts_fed"], 20);
        assert_eq!(with["distinct_alerting_remotes"], 1);
        assert_eq!(with["alerting_remotes_by_reply_share"], json!({ "none_reply_shaped": 1 }));
        assert!(count_sum(&with["alerts_by_scope_kind"]) >= 1);
        assert!(count_sum(&without["alerts_by_scope_kind"]) > count_sum(&with["alerts_by_scope_kind"]));
        let rows = with["alerting_remotes"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["scope"], "internet");
        assert_eq!(rows[0]["eligible_attempts"], 20);
        assert_eq!(rows[0]["reply_shaped_not_fed"], 0);
        assert_eq!(rows[0]["fed_by_port_classes"], json!({ "tcp/remote_well_known/local_registered": 20 }));

        let text = scan.to_string();
        assert!(!text.contains("203.0.113") && !text.contains("198.51.100"), "no address in the counts");
    }

    #[test]
    fn a_bit_on_result_carries_the_bit_off_measurement_and_passes() {
        let on = on_part(fed_traffic().to_json());
        let result = on_result(&on, &previous_v1()).unwrap();
        assert_eq!(result["schema"], SCHEMA);
        assert_eq!(result["version"], 3);
        assert_eq!(result["mode"], "bit_on_only");
        let failed: Vec<&Value> = result["checks"].as_array().unwrap().iter().filter(|c| c["pass"] != true).collect();
        assert!(failed.is_empty(), "{failed:?}");
        let inconsistent: Vec<&Value> =
            result["internal_consistency"].as_array().unwrap().iter().filter(|c| c["pass"] != true).collect();
        assert!(inconsistent.is_empty(), "{inconsistent:?}");
        assert_eq!(result["verdict"], "pass");
        let counts = &result["counts"];
        assert_eq!(counts["drops"], 62);
        assert_eq!(counts["inbound_port_scanning_drops"], 60);
        assert_eq!(counts["reply_shaped_drops"], 40);
        assert_eq!(result["b_port_scanning_bit_set"]["reply_shaped_drops"], 40);
        assert_eq!(result["scan_detector"]["reply_shape_rule"]["reply_shaped_drops"], 40);
        assert_eq!(result["scan_detector_alerts_by_scope_kind"], result["scan_detector"]["alerts_by_scope_kind"]);
        assert_eq!(counts["remotes_all_reply_shaped"], 1);
        assert_eq!(counts["alerting_remotes_without_reply_rule"], 2);
        assert_eq!(counts["alerting_remotes_with_reply_rule"], 1);
        let findings: Vec<&str> = result["findings"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert!(
            findings.iter().any(|f| f.starts_with("40 of 60 eligible drops (inbound unicast from another machine")
                && f.contains("for 1 of 2 distinct remotes every eligible drop was reply-shaped")
                && f.contains("not everything those remotes sent")),
            "{findings:?}"
        );
        assert!(!findings.iter().any(|f| f.contains("sent nothing else")), "{findings:?}");
        assert!(findings.iter().any(|f| f.contains("without the service's gateway allowlist and rate caps")));
        assert!(findings.iter().any(|f| {
            f.starts_with("1 remote(s) alerted without the rule although every eligible drop of theirs")
                && f.contains("not verified")
        }));
        // The prober used source port 53 towards ports below 49152.
        assert!(
            findings.iter().any(|f| f.starts_with("1 remote(s) still alerting with the rule sent only from service"))
        );
        assert!(!findings.iter().any(|f| f.contains("sent only to dynamic local ports")));

        let bit_off = &result["bit_off_measurement"];
        assert_eq!(bit_off["measured_on"], "2026-12-06");
        assert_eq!(bit_off["measured_utc"], "2026-12-06T09:22:12Z");
        assert_eq!(bit_off["previous_checks"], json!({ "total": 2, "passed": 2 }));
        assert_eq!(bit_off["a_keywords_as_found"]["passive"]["drops"], 15);
        assert_eq!(bit_off["a_repeat_keywords_as_found"]["passive"]["drops"], 30);

        let earlier = result["earlier_bit_on_runs"].as_array().unwrap();
        assert_eq!(earlier.len(), 2);
        assert_eq!(earlier[0]["measured_on"], "2026-12-06");
        assert_eq!(earlier[0]["passive_watch_s"], 300);
        assert_eq!(earlier[0]["drops"], 249);
        assert_eq!(earlier[0]["inbound_port_scanning_drops"], 223);
        // The breakdowns that documentation quotes from this watch are carried.
        assert_eq!(earlier[0]["drops_by_origin_protocol"]["port_scan_prevention/udp"], 19);
        assert_eq!(earlier[0]["drops_by_origin_direction"]["port_scan_prevention/outbound"], 7);
        assert_eq!(earlier[0]["distinct_inbound_unicast_remotes"], 69);
        assert_eq!(earlier[0]["inbound_unicast_by_origin_scope"], json!({ "port_scan_prevention/internet": 223 }));
        assert_eq!(
            earlier[0]["scan_prevention_by_protocol_and_remote_port"],
            json!({
                "icmp/remote_unreported": 7,
                "tcp/remote_256_or_more": 203,
                "tcp/remote_80": 1,
                "udp/remote_256_or_more": 2,
                "udp/remote_53": 17,
            })
        );
        let only = &earlier[0]["detector_without_reply_rule"];
        assert_eq!((only["attempts_fed"].clone(), only["distinct_alerting_remotes"].clone()), (json!(236), json!(4)));
        assert_eq!(only["alerts_by_scope_kind"], json!({ "internet/port_sweep": 1, "internet/scanner": 4 }));
        assert!(earlier[0]["detector_with_reply_rule"].is_null() && earlier[0]["reply_shape_rule"].is_null());
        assert_eq!(earlier[1]["passive_watch_s"], 180);
        assert_eq!(earlier[1]["inbound_port_scanning_drops"], 140);
        assert!(earlier[1]["reply_shaped_drops"].is_null(), "measured before the rule");
        assert_eq!(
            earlier[1]["detector_without_reply_rule"]["alerting_remotes_by_late_reply_share_v1"],
            json!({ "all_late_reply_shaped": 1, "none_late_reply_shaped": 3 })
        );
        let text = result.to_string();
        assert!(!text.contains("local_139") && !text.contains("local_88"), "no local port number is carried");

        // A version-3 result can be the previous one of the next run: the
        // bit-off measurement and the earlier watches are carried unchanged,
        // its own watch is added with its breakdowns.
        let next = on_result(&on, &result).unwrap();
        assert_eq!(next["bit_off_measurement"], *bit_off);
        assert_eq!(next["verdict"], "pass");
        let earlier = next["earlier_bit_on_runs"].as_array().unwrap();
        assert_eq!(earlier.len(), 3);
        assert_eq!(earlier[..2], result["earlier_bit_on_runs"].as_array().unwrap()[..]);
        assert_eq!(earlier[2]["measured_utc"], "2026-12-06T12:00:00Z");
        assert_eq!(earlier[2]["inbound_port_scanning_drops"], 60);
        assert_eq!(earlier[2]["reply_shaped_drops"], 40);
        assert_eq!(earlier[2]["reply_shape_rule"]["eligible_attempts"], 60);
        assert_eq!(earlier[2]["reply_shape_rule"]["remotes_all_reply_shaped"], 1);
        assert_eq!(earlier[2]["reply_shape_rule"]["reply_shaped_by_protocol_and_remote_port"], json!({ "udp/53": 40 }));
        assert_eq!(
            earlier[2]["detector_without_reply_rule"]["alerting_remotes_by_reply_share"],
            json!({ "all_reply_shaped": 1, "none_reply_shaped": 1 })
        );
        assert_eq!(earlier[2]["detector_with_reply_rule"]["distinct_alerting_remotes"], 1);
        assert_eq!(earlier[2]["detector_with_reply_rule"]["alerting_remotes"].as_array().map(Vec::len), Some(1));

        // The layout of the repository's earlier file (version 2) is still a valid previous result.
        let mut v2 = result.clone();
        v2["version"] = json!(2);
        assert_eq!(on_result(&on, &v2).unwrap()["earlier_bit_on_runs"], next["earlier_bit_on_runs"]);
    }

    #[test]
    fn checks_hold_only_what_the_run_can_fail_and_bookkeeping_is_kept_apart() {
        let on = on_part(fed_traffic().to_json());
        let result = on_result(&on, &previous_v1()).unwrap();
        let names = |key: &str| -> Vec<String> {
            result[key].as_array().unwrap().iter().filter_map(|c| c["check"].as_str().map(str::to_string)).collect()
        };
        let checks = names("checks");
        assert!(checks.contains(&"B.per_remote_tally_not_saturated".to_string()));
        assert!(
            !checks.iter().any(|c| c.contains("reply_rule_counts") || c.contains("all_reply_shaped")),
            "{checks:?}"
        );
        assert_eq!(checks.len(), 15, "{checks:?}");
        assert_eq!(
            names("internal_consistency"),
            [
                "reply_rule_counts_add_up",
                "no_alert_with_the_rule_from_a_remote_whose_eligible_drops_were_all_reply_shaped"
            ]
        );

        // Broken bookkeeping fails the verdict without failing a check.
        let mut broken = on_part(fed_traffic().to_json());
        broken["scan_detector"]["fed_attempts"] = json!(19);
        let result = on_result(&broken, &previous_v1()).unwrap();
        assert!(result["checks"].as_array().unwrap().iter().all(|c| c["pass"] == true));
        assert_eq!(result["internal_consistency"][0]["pass"], false);
        assert_eq!(result["verdict"], "fail");

        // A saturated per-remote tally is a failed check.
        let mut saturated = on_part(fed_traffic().to_json());
        saturated["scan_detector"]["reply_shape_rule"]["distinct_remote_count_saturated"] = json!(true);
        let result = on_result(&saturated, &previous_v1()).unwrap();
        let check =
            result["checks"].as_array().unwrap().iter().find(|c| c["check"] == "B.per_remote_tally_not_saturated");
        assert_eq!(check.map(|c| c["pass"].clone()), Some(json!(false)));
        assert_eq!(result["verdict"], "fail");
    }

    #[test]
    fn local_tcp_and_udp_ports_are_listed_by_range_only() {
        assert_eq!(
            scan_prevention_port_key(Some(6), Some(139), Some(50_000)),
            "tcp/local_well_known/remote_256_or_more"
        );
        assert_eq!(scan_prevention_port_key(Some(17), Some(50_000), Some(53)), "udp/local_dynamic/remote_53");
        assert_eq!(scan_prevention_port_key(Some(6), Some(3389), Some(80)), "tcp/local_registered/remote_80");
        assert_eq!(scan_prevention_port_key(Some(6), None, None), "tcp/local_unreported/remote_unreported");
        // ICMP type and code at the ICMP-error layers stay visible.
        assert_eq!(scan_prevention_port_key(Some(1), Some(3), Some(3)), "icmp/local_3/remote_3");
        assert_eq!(scan_prevention_port_key(Some(58), Some(1), Some(4)), "icmpv6/local_1/remote_4");
        assert_eq!(scan_prevention_port_key(Some(1), None, None), "icmp/local_unreported/remote_unreported");

        let mut tally = Tally::default();
        for local in [22u16, 88, 139, 248] {
            tally.add(&drop_from(PROBER, 6, 40_000, local, 0), Some(DropOrigin::PortScanPrevention), None);
        }
        tally.add(&drop_from(SERVER, 17, 53, 55_000, 1), Some(DropOrigin::PortScanPrevention), None);
        let fields = &tally.to_json()["scan_prevention_port_fields"];
        assert_eq!(*fields, json!({ "tcp/local_well_known/remote_256_or_more": 4, "udp/local_dynamic/remote_53": 1 }));
    }

    #[test]
    fn at_most_the_latest_earlier_bit_on_runs_are_carried() {
        let on = on_part(fed_traffic().to_json());
        let mut previous = on_result(&on, &previous_v1()).unwrap();
        let markers: Vec<Value> = (0..MAX_EARLIER_BIT_ON_RUNS).map(|n| json!({ "marker": n })).collect();
        previous["earlier_bit_on_runs"] = Value::Array(markers);
        let next = on_result(&on, &previous).unwrap();
        let earlier = next["earlier_bit_on_runs"].as_array().unwrap();
        assert_eq!(earlier.len(), MAX_EARLIER_BIT_ON_RUNS);
        assert_eq!(earlier[0]["marker"], 1, "the oldest is dropped");
        assert_eq!(earlier[MAX_EARLIER_BIT_ON_RUNS - 1]["reply_shaped_drops"], 40, "the newest is the previous run");
    }

    #[test]
    fn a_written_bit_or_a_wrong_input_does_not_pass() {
        let mut on = on_part(fed_traffic().to_json());
        on["keywords"]["setter_called"] = json!(true);
        let result = on_result(&on, &previous_v1()).unwrap();
        assert_eq!(result["verdict"], "fail");

        let mut cleared = on_part(fed_traffic().to_json());
        cleared["keywords"]["found"] = json!("0x00000000");
        assert_eq!(on_result(&cleared, &previous_v1()).unwrap()["verdict"], "fail");

        let mut phase_b = on_part(fed_traffic().to_json());
        phase_b["part"] = json!("phase_b");
        assert!(on_result(&phase_b, &previous_v1()).is_err());

        let on = on_part(fed_traffic().to_json());
        let mut unknown = previous_v1();
        unknown["version"] = json!(4);
        assert!(on_result(&on, &unknown).is_err());
        let mut without_bit_off = on_result(&on, &previous_v1()).unwrap();
        without_bit_off["bit_off_measurement"] = Value::Null;
        assert!(on_result(&on, &without_bit_off).is_err());
        assert!(on_result(&on, &json!({ "schema": "other", "version": 1 })).is_err());
    }
}
