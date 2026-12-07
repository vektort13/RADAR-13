//! Port-scan detection for inbound connection attempts.
//!
//! **Status of the data source.** Since model v4 the service feeds this
//! module from the source `wfp_inbound` (`SourceId::WfpInbound`): inbound
//! packets that filters other than RADAR-13's own dropped (Windows Firewall
//! rules and the built-in port-scanning prevention filter), as Windows
//! Filtering Platform net events report them. Each such drop of a unicast
//! packet from a remote that is not a loopback address is given to
//! [`ScanDetector::observe`] as an [`Attempt`] with `accepted: false`, unless
//! it is *reply-shaped* (since model v4b; see *Reply-shaped drops* below),
//! and each alert becomes one `PortScan` journal record
//! ([`ScanDetector::port_scan`], *To a journal record* below). Drops by
//! RADAR-13's own filters are journaled as `NetworkAttempt` and are not fed
//! to the detector. No threshold below has been calibrated on real traffic.
//!
//! **Bias of that source.** The platform reports dropped packets only; a
//! connection that a listener accepted, or that a firewall rule let through,
//! produces no event (measured in the lab, build 26200.9974). The detector
//! therefore sees refused attempts and never an accepted one:
//!
//! * detector B, the random walk, never receives evidence of benign
//!   behaviour. Every counted first contact multiplies the ratio by 4, so a
//!   remote that is refused on 4 distinct (protocol, port) pairs while it
//!   stays tracked is called a scanner however slowly it went, and the
//!   benign verdict with its pause never happens. `span_ms` is what tells a
//!   burst from weeks of occasional knocks;
//! * detector A counts refused pairs only: it fires on 15 refused pairs
//!   within 60 s, and probes of open ports do not count towards it;
//! * what that implies: a device that keeps knocking on a few closed ports
//!   (a discovery protocol, a misconfigured client, a backup program looking
//!   for a share that is not there) is reported although it scans nothing,
//!   and a scan that touches only open ports is not reported at all. The
//!   allowlist (the service puts the default gateways on it), the scope (an
//!   `internet` scan is level `info`) and the hold-offs reduce the noise;
//!   none of them removes the bias. An alert from this source means
//!   "refused on that many ports", not "probed that many closed ports out of
//!   that many tried".
//!
//! Which packets are refused depends on the firewall configuration of this
//! computer: a port that a rule opens is neither refused nor seen. Net events
//! arrive 0.1 to 1 s late, which is small against the 60-second window.
//!
//! # Reply-shaped drops ([`is_reply_shaped`])
//!
//! Not every packet the port-scanning prevention filter drops is a probe.
//! When this computer talks to a server, the firewall keeps state for the
//! connection or the UDP exchange. A reply that arrives after that state
//! expired, or after the local socket was closed, finds no socket and is
//! dropped exactly like a probe of a closed port: a DNS answer from remote
//! port 53, an NTP answer from 123, a TCP reset, FIN or late segment (or a
//! QUIC packet) from 443, a STUN answer from 3478. Such a packet goes to the
//! ephemeral local port the conversation used, and Windows takes those from
//! its dynamic range. Detector B counts every refused (remote, protocol,
//! local port) as a failed first contact, so a busy resolver or content
//! server that answers late on four ephemeral ports becomes a "scanner".
//!
//! A drop is *reply-shaped* when all three hold:
//!
//! 1. the protocol is TCP (6) or UDP (17);
//! 2. the remote (source) port is on the rule's list of service ports: a
//!    well-known port, 1 to [`WELL_KNOWN_PORT_LAST`] = 1023, or one of
//!    [`REPLY_SOURCE_PORTS_HIGH`] = 3478 (STUN and TURN), 5349 (TURN over
//!    TLS) and 19302 (a widely used public STUN service); remote port 0 (not
//!    reported, or a protocol without ports) is not;
//! 3. the local (destination) port is in the Windows dynamic range,
//!    [`DYNAMIC_PORT_FIRST`] = 49152 to 65535, the documented default.
//!
//! The rule is applied where attempts are built, by the caller:
//! [`ScanDetector::observe`] counts whatever it is given (so that a lab can
//! compare alerts with and without the rule), and
//! [`Attempt::is_reply_shaped`] answers for one attempt. The service does
//! not feed a reply-shaped drop to the detector at all (neither detector A
//! nor detector B sees it) and counts it in the minute summary instead
//! (`InboundSummary.reply_shaped_drops`).
//!
//! Why: measured on build 26200.9974 with the `r13-wfp` lab example
//! `wfp_inbound_watch` (port-scanning drop keyword set; the counts of every
//! watch quoted here are in `lab/results/26200.9974/wfp-inbound-watch.json`,
//! the earlier ones under `earlier_bit_on_runs`). The example counts only
//! *eligible* drops: inbound unicast drops from another machine with a
//! protocol and a local port, recorded during its passive watch; accepted
//! packets are never seen. In a 300 s watch, 17 of the 19 UDP drops of the
//! port-scanning prevention came from source port 53. In a 180 s watch, one
//! of the 4 remotes that raised an alert had only eligible drops from
//! well-known source ports to dynamic local ports. A later 300 s watch fed
//! the same live drops to one detector without the rule and to one with it:
//! 21 of 152 eligible drops were reply-shaped (all UDP from port 53); for 1
//! of the 55 remotes every eligible drop was reply-shaped, and its alert was
//! the one the rule removed (5 alerts from 4 remotes without the rule, 4 from
//! 3 with it). That record matches late DNS answers, but it was not verified:
//! only port classes were recorded, and a scanner that sends from port 53 to
//! dynamic ports leaves the same record. Of the 3 remotes that still
//! alerted, two sent from dynamic or registered source ports, and one from a
//! well-known source port to local ports below 49152, which the rule counts
//! by design (see the price below). The latest 300 s watch (the file's own
//! run) saw more traffic: 64 of 361 eligible drops were reply-shaped (TCP
//! from remote ports 443 and 80, UDP from 443 and 53); for 3 of the 77
//! remotes every eligible drop was reply-shaped; the rule removed 1 of 10
//! alerts (9 alerts from 8 remotes remained). 5 of those 8 remotes sent TCP
//! from well-known source ports to registered local ports (1024 to 49151),
//! 4 of them also to dynamic local ports, which the rule did not feed: the
//! shape of probes that use a service port as their source port across the
//! whole port range, still seen below 49152 by design (not verified either:
//! only port classes were recorded). The comparisons were made in that
//! example; the service itself has not run live with the rule.
//!
//! The price, and what the rule does NOT do:
//!
//! * **Source-port evasion.** A scanner that sets its source port to a port
//!   on the list (1 to 1023, 3478, 5349 or 19302; for example nmap
//!   `--source-port 53`) **and** probes only local ports 49152 to 65535 is
//!   not seen: that is 16 384 of the 65 535 ports, a quarter. Probes of the
//!   49 151 ports below 49152, where fixed services listen (22, 135, 139,
//!   445, 3389, ...), are still seen whatever the source port, and so are
//!   probes from any source port that is not on the list.
//! * **One packet at a time.** The rule does not check that this computer
//!   talked to that remote before (the service keeps no table of outbound
//!   flows): a forged packet of that shape is not counted either.
//! * **Late replies the rule does not recognise are still counted**, and
//!   four of them from one remote make it a "scanner" like any refused
//!   probes:
//!   * a late reply to a local port below 49152: a program that binds a
//!     fixed low local port for its outbound traffic (rare);
//!   * a late reply from a server whose port is not on the list (1024 to
//!     65535 other than 3478, 5349 and 19302: for example a VPN endpoint on
//!     4500 or 51820, a push service on 5223, a game server) to an
//!     ephemeral port.
//! * **The default range only.** A dynamic range changed with
//!   `netsh int ipv4 set dynamicport` (or `ipv6`) is not followed: late
//!   replies to ephemeral ports below 49152 then count as attempts again,
//!   and probes of ports at 49152 or above with a listed source port are
//!   still not seen.
//!
//! # Input
//!
//! One [`Attempt`] per inbound connection attempt *addressed to this
//! computer*: the remote address and port, the local port, the IANA protocol
//! number, whether the attempt was accepted (a listener existed and the
//! filtering platform let it through) and the time. The caller must not
//! feed broadcast or multicast traffic (SSDP, mDNS, LLMNR, NetBIOS): a
//! neighbour that announces itself on five discovery ports is not scanning
//! anyone, and the detector cannot tell such packets from probes. The remote
//! port does not change what the detector counts; it is there so that the
//! caller can apply the reply-shape rule.
//!
//! # From a network record
//!
//! [`Attempt::from_observation`] turns an observation into an attempt, and
//! [`ScanDetector::observe_record`] feeds the result. The first rule that
//! applies decides, with the [`NotAnAttempt`] reason the record is ignored
//! for (the detector's state does not change):
//!
//! 1. not a `NetworkAttempt`: [`NotAnAttempt::NotNetwork`];
//! 2. `existing_connection`: the platform cut a connection that already
//!    existed; it is not an attempt ([`NotAnAttempt::ExistingConnection`]);
//! 3. `direction` is not `Some(Inbound)`: outbound attempts are not
//!    addressed to this computer, and an unreported direction (`None`) is
//!    taken as neither inbound nor outbound ([`NotAnAttempt::NotInbound`]);
//! 4. no `remote_address` ([`NotAnAttempt::NoRemoteAddress`]), or one that
//!    is not an IPv4 or IPv6 address ([`NotAnAttempt::BadRemoteAddress`]).
//!    The text is trimmed, one pair of enclosing brackets (`[::1]`) and an
//!    IPv6 zone suffix (`%12`) are removed before parsing; a scan cannot be
//!    attributed without the address, so such attempts are **ignored**, not
//!    counted under some placeholder;
//! 5. no `local_port` ([`NotAnAttempt::NoLocalPort`]) or no `protocol`
//!    ([`NotAnAttempt::NoProtocol`]);
//! 6. otherwise the attempt is `{ remote, remote_port, local_port, protocol,
//!    accepted: !blocked, at_utc_ms: observation.at.utc_ms }`, where
//!    `remote_port` is the reported remote port for TCP and UDP and 0 when it
//!    was not reported or the protocol is another one.
//!
//! Records refused by steps 4 and 5 are inbound attempts the detector could
//! not use; [`ScanStats::incomplete_attempts`] counts them. This path does
//! not apply the reply-shape rule: a reply-shaped record is fed like any
//! other (ask [`Attempt::is_reply_shaped`] first to skip it). `accepted` is
//! "the platform let this attempt through", which is not "a listener
//! existed": see the status note above for the bias. The service does not
//! use this path for the `wfp_inbound` source (whose drops are never
//! journaled one by one); it serves records that are journaled as
//! `NetworkAttempt`, for example in tests and replays.
//!
//! # To a journal record
//!
//! [`port_scan_kind`] turns an alert plus the detector's memory of the
//! remote into the model's `PortScan` observation kind;
//! [`ScanDetector::port_scan`] does it with the detector's own memory and
//! wraps the result in an observation with source `wfp_inbound` and evidence
//! `derived` (the record is computed from counts of reported drops). Call it
//! right after the alert, before the remote can be forgotten or evicted.
//!
//! 1. `remote_address`: the alert's remote, canonicalised (an IPv4-mapped
//!    IPv6 address becomes the IPv4 address), in the standard text form
//!    (dotted decimal; compressed lower-case IPv6).
//! 2. `scope`: the model's `NetScope::of` that address.
//! 3. `protocols`: the distinct protocol numbers of the memory, ascending,
//!    the lowest [`MAX_SCAN_PROTOCOLS_LISTED`] (4).
//! 4. `local_ports`: the distinct local ports of the memory (all protocols
//!    together), ascending, the lowest [`MAX_SCAN_PORTS_LISTED`] (32).
//! 5. `port_sweep`: `ports` and `window_ms` of the [`PortSweep`];
//!    `scanner`: `failed`, `succeeded` and `span_ms` of the [`Scanner`].
//!    The likelihood ratio is **not** copied: journal records carry no
//!    floating-point numbers, and the ratio follows from the counts.
//!
//! The memory is every (protocol, port) pair remembered for the remote, at
//! most [`MAX_PORTS_PER_REMOTE`]: it includes pairs outside the 60-second
//! window and pairs from before an earlier alert. The lists are therefore
//! examples of what this address was refused on while it was tracked, not
//! the set the finding counted; the counts are in the findings. An empty
//! memory (a remote that is no longer tracked) gives empty lists.
//!
//! # Preprocessing
//!
//! 1. The remote address is canonicalised: an IPv4-mapped IPv6 address
//!    (`::ffff:a.b.c.d`) becomes the IPv4 address.
//! 2. Attempts from loopback, unspecified, multicast and IPv4 broadcast
//!    addresses are ignored (counted in [`ScanStats::ignored_attempts`]).
//! 3. Attempts from an address on the caller's allowlist (gateway, printer,
//!    NAS) are ignored. At most [`MAX_ALLOWLIST`] addresses.
//! 4. The remote's state is created if needed. At [`MAX_REMOTES`] tracked
//!    remotes the least recently seen one is evicted first.
//! 5. The attempt is recorded in the remote's *port memory*: a map from
//!    (protocol, local port) to the time of the latest attempt and a flag
//!    "already counted by the random walk". At [`MAX_PORTS_PER_REMOTE`]
//!    entries the one with the oldest latest-attempt time is evicted.
//!
//! Then two independent detectors look at the attempt. Each has its own
//! re-alert hold-off, so one scan can produce one alert of each kind.
//!
//! # Detector A: sliding window ([`PortSweep`])
//!
//! 1. `n` = number of distinct (protocol, port) pairs of this remote whose
//!    latest attempt is at most 60 s old ([`SWEEP_WINDOW_MS`]), the current
//!    one included. Accepted and refused attempts count alike.
//! 2. If `n >= 15` ([`SWEEP_DISTINCT_PORTS`]) and this remote has had no
//!    `PortSweep` alert in the last 10 minutes ([`REALERT_MS`]), alert with
//!    `ports = n` and `window_ms` = age of the oldest counted attempt.
//!
//! # Detector B: Threshold Random Walk ([`Scanner`])
//!
//! Sequential hypothesis testing after Jung, Paxson, Berger and
//! Balakrishnan, *Fast Portscan Detection Using Sequential Hypothesis
//! Testing* (IEEE Symposium on Security and Privacy, 2004). The paper walks
//! over the distinct *hosts* a remote contacts in a network. A single
//! computer has one host, so here the walk is over the distinct local
//! (protocol, port) pairs a remote contacts. That is an adaptation; the
//! paper's parameter values are reused as assumptions, not as measurements
//! of this setting.
//!
//! 1. Hypotheses: H0 "benign", under which a first contact succeeds with
//!    probability `theta0 = 0.8`; H1 "scanner", under which it succeeds with
//!    probability `theta1 = 0.2`.
//! 2. Per remote, a likelihood ratio `L` starts at 1.
//! 3. Only the **first** attempt per (remote, protocol, port) is counted;
//!    repeats change nothing. On a counted attempt:
//!    accepted: `L *= theta1 / theta0` (= 0.25, [`SUCCESS_FACTOR`]);
//!    not accepted: `L *= (1 - theta1) / (1 - theta0)` (= 4, [`FAILURE_FACTOR`]).
//! 4. `L >= eta1 = 99`: verdict *scanner*. With these numbers that is four
//!    more failed first contacts than successful ones (`4^4 = 256 >= 99 >
//!    4^3`). The walk restarts at `L = 1`; the port memory is kept, so ports
//!    already counted do not count again. An alert is raised unless this
//!    remote had a `Scanner` alert in the last 10 minutes ([`REALERT_MS`]).
//! 5. `L <= eta0 = 0.01`: verdict *benign* (four more successes than
//!    failures). The walk restarts at `L = 1` and ignores this remote for
//!    10 minutes ([`BENIGN_PAUSE_MS`]). Attempts made during the pause still
//!    enter the port memory (detector A keeps working) but are not marked as
//!    counted, so a port first probed during the pause counts when it is
//!    probed again afterwards.
//! 6. The walk has no time limit: evidence accumulates for as long as the
//!    remote stays tracked. The alert therefore reports `span_ms`, the time
//!    from the first counted attempt of the walk to the verdict, so that
//!    "four refused ports in two seconds" and "four refused ports in three
//!    weeks" can be told apart.
//!
//! `eta1 = beta / alpha = 99` and `eta0 = (1 - beta) / (1 - alpha) = 0.0101`,
//! rounded to 0.01 as the project specification gives it, for a target
//! detection probability `beta = 0.99` and false-positive probability
//! `alpha = 0.01`. Those targets hold only if `theta0` and `theta1` describe
//! the real traffic, which has not been measured.
//!
//! The ratio is kept as an `f64`. 0.8 and 0.2 have no exact binary form, so
//! [`FAILURE_FACTOR`] is 4.000000000000001 and the ratio after four refused
//! first contacts reads 256.0000000000002 instead of 256. The error is a few
//! parts in 10^16 per step and cannot move a verdict: the nearest reachable
//! values around the thresholds are 64 and 256, 0.0039 and 0.0156.
//!
//! # Withdrawing an alert ([`ScanDetector::withdraw`])
//!
//! An alert starts the hold-offs of its findings and, for a `Scanner`
//! finding, restarts the walk. A caller that could not store the alert (its
//! journal refused the record) withdraws it right after
//! [`ScanDetector::observe`] returned it, before the next attempt:
//!
//! 1. The detector remembers, for the alert `observe` returned last, the
//!    hold-off times it replaced. Every call of `observe` forgets them.
//! 2. `withdraw(alert)` with exactly that alert puts back the hold-off time of
//!    each finding the alert carries and, for a `Scanner` finding, the walk
//!    as it was at the verdict (`likelihood_ratio`, `failed`, `succeeded`,
//!    start = `at_utc_ms - span_ms`). The port memory is unchanged (it was
//!    never reset). The next attempt that completes a finding alerts again.
//! 3. Any other alert, a second call, or a remote that is no longer tracked
//!    changes nothing and returns `false`.
//!
//! # What an alert does NOT prove
//!
//! * **The address identifies a network source, not a person and not a
//!   device.** Many devices share one address behind NAT; one device has
//!   many addresses, in particular with IPv6 privacy extensions; a UDP
//!   source address can be forged, so an alert can name a machine that sent
//!   nothing.
//! * It does not prove hostile intent. Discovery protocols, monitoring
//!   tools, backup software and misconfigured clients touch several closed
//!   ports. This is what the allowlist is for. Late replies to this
//!   computer's own traffic that the reply-shape rule does not recognise
//!   (from a server port not on its list, or to a local port below 49152)
//!   are refused packets too (*Reply-shaped drops*).
//! * No alert does not prove that nobody scanned: a scan slower than 15
//!   ports per minute that mixes in connections to open ports stays under
//!   both detectors; a source that rotates addresses (trivial inside an IPv6
//!   /64) is tracked as many unrelated remotes; four successful first
//!   contacts buy a 10-minute pause of detector B; and where the caller
//!   applies the reply-shape rule, probes from a source port on its list
//!   (1 to 1023, 3478, 5349, 19302) to ports 49152 to 65535 are never fed
//!   (*Reply-shaped drops*).
//! * The detector observes; it blocks nothing.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | tracked remotes | [`MAX_REMOTES`] = 4096 | least recently seen evicted |
//! | port memory per remote | [`MAX_PORTS_PER_REMOTE`] = 1024 | oldest entry evicted; if that port is probed again detector B counts it again |
//! | allowlist | [`MAX_ALLOWLIST`] = 256 | [`ScanError::AllowlistFull`] |
//!
//! Eviction is itself a limit of the detection: whoever can make 4096 other
//! source addresses appear (forged UDP or SYN packets) pushes a remote out of
//! the table together with its port memory, its walk and its hold-offs.
//! [`ScanStats::evicted_remotes`] shows that it happened, not who did it.
//!
//! Cost: one [`ScanDetector::observe`] call visits every remembered port of
//! the remote, so at most [`MAX_PORTS_PER_REMOTE`] entries per attempt. That
//! is not tuned for packet floods.
//!
//! # Time
//!
//! Times are the caller's wall-clock milliseconds. An attempt that is older
//! than the stored time of another port is simply not inside the window. If
//! the clock steps backwards, a hold-off or a benign pause that started "in
//! the future" is treated as over, which can cause one extra alert per
//! remote and never suppresses one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use r13_model::{
    Evidence, MAX_SCAN_PORTS_LISTED, MAX_SCAN_PROTOCOLS_LISTED, NetDirection, NetScope, Observation, ObservationKind,
    PortSweepFinding, ScannerFinding, SourceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::elapsed_ms;
use crate::recency::Recency;

/// Distinct (protocol, port) pairs within the window that make a port sweep.
pub const SWEEP_DISTINCT_PORTS: u32 = 15;
/// Length of the sliding window of detector A: 60 s.
pub const SWEEP_WINDOW_MS: u64 = 60 * 1000;
/// Minimum time between two alerts of the same kind for one remote: 10 minutes.
pub const REALERT_MS: u64 = 10 * 60 * 1000;
/// Probability that a first contact of a benign remote succeeds (assumed).
pub const THETA0: f64 = 0.8;
/// Probability that a first contact of a scanner succeeds (assumed).
pub const THETA1: f64 = 0.2;
/// Upper threshold of the likelihood ratio: at or above it the remote is called a scanner.
pub const ETA1: f64 = 99.0;
/// Lower threshold of the likelihood ratio: at or below it the remote is called benign.
pub const ETA0: f64 = 0.01;
/// Factor applied to the likelihood ratio by an accepted first contact: `theta1 / theta0`.
pub const SUCCESS_FACTOR: f64 = THETA1 / THETA0;
/// Factor applied to the likelihood ratio by a refused first contact:
/// `(1 - theta1) / (1 - theta0)`, mathematically 4 (4.000000000000001 in `f64`).
pub const FAILURE_FACTOR: f64 = (1.0 - THETA1) / (1.0 - THETA0);
/// How long detector B ignores a remote after a benign verdict: 10 minutes.
pub const BENIGN_PAUSE_MS: u64 = 10 * 60 * 1000;
/// Largest number of remotes tracked at once.
pub const MAX_REMOTES: usize = 4096;
/// Largest number of (protocol, port) pairs remembered per remote.
pub const MAX_PORTS_PER_REMOTE: usize = 1024;
/// Largest number of allowlisted remotes.
pub const MAX_ALLOWLIST: usize = 256;

/// Highest well-known (IANA system) port: a remote port from 1 to this
/// value is a service port for the reply-shape rule (module documentation,
/// *Reply-shaped drops*).
pub const WELL_KNOWN_PORT_LAST: u16 = 1023;
/// Remote ports above [`WELL_KNOWN_PORT_LAST`] that servers answer from and
/// that the reply-shape rule treats like well-known ports: 3478 (STUN and
/// TURN), 5349 (TURN over TLS), 19302 (a widely used public STUN service).
pub const REPLY_SOURCE_PORTS_HIGH: [u16; 3] = [3478, 5349, 19302];
/// First port of the Windows dynamic (ephemeral) range, which runs to 65535:
/// the documented default, not the value configured on this computer.
pub const DYNAMIC_PORT_FIRST: u16 = 49_152;

/// IANA protocol number of TCP.
const IPPROTO_TCP: u8 = 6;
/// IANA protocol number of UDP.
const IPPROTO_UDP: u8 = 17;

/// Whether an inbound packet has the shape of a late reply to a conversation
/// this computer started, by the three rules of *Reply-shaped drops* in the
/// [module documentation](self): TCP or UDP, a remote port from 1 to
/// [`WELL_KNOWN_PORT_LAST`] or in [`REPLY_SOURCE_PORTS_HIGH`], and a local
/// port from [`DYNAMIC_PORT_FIRST`] to 65535. Pure.
///
/// `true` does not prove that the packet was a reply: a scanner can choose
/// its source port. `false` does not prove that it was a probe.
pub fn is_reply_shaped(protocol: u8, remote_port: u16, local_port: u16) -> bool {
    let transport = protocol == IPPROTO_TCP || protocol == IPPROTO_UDP;
    let service_port =
        (1..=WELL_KNOWN_PORT_LAST).contains(&remote_port) || REPLY_SOURCE_PORTS_HIGH.contains(&remote_port);
    transport && service_port && local_port >= DYNAMIC_PORT_FIRST
}

/// One inbound connection attempt addressed to this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Attempt {
    /// Source address of the attempt. Identifies a network source, not a person or a device.
    pub remote: IpAddr,
    /// Source port of the attempt; 0 when it was not reported or the
    /// protocol is neither TCP nor UDP. The detector does not count it; it
    /// lets the caller apply the reply-shape rule ([`Attempt::is_reply_shaped`]).
    /// Absent in JSON written before model v4b: read as 0.
    #[serde(default)]
    pub remote_port: u16,
    /// Local port the attempt was addressed to.
    pub local_port: u16,
    /// IANA protocol number (6 = TCP, 17 = UDP).
    pub protocol: u8,
    /// A listener existed and the attempt was let through.
    pub accepted: bool,
    /// Time of the attempt, Unix milliseconds.
    pub at_utc_ms: i64,
}

impl Attempt {
    /// The attempt a `NetworkAttempt` observation stands for, by the rules
    /// of *From a network record* in the [module documentation](self).
    ///
    /// # Errors
    ///
    /// The [`NotAnAttempt`] reason of the first rule that refuses the
    /// observation.
    pub fn from_observation(observation: &Observation) -> Result<Self, NotAnAttempt> {
        let ObservationKind::NetworkAttempt {
            direction,
            protocol,
            remote_address,
            remote_port,
            local_port,
            blocked,
            existing_connection,
            ..
        } = &observation.kind
        else {
            return Err(NotAnAttempt::NotNetwork);
        };
        if *existing_connection {
            return Err(NotAnAttempt::ExistingConnection);
        }
        if *direction != Some(NetDirection::Inbound) {
            return Err(NotAnAttempt::NotInbound);
        }
        let text = remote_address.as_deref().ok_or(NotAnAttempt::NoRemoteAddress)?;
        let remote = parse_remote_address(text).ok_or(NotAnAttempt::BadRemoteAddress)?;
        let local_port = local_port.ok_or(NotAnAttempt::NoLocalPort)?;
        let protocol = protocol.ok_or(NotAnAttempt::NoProtocol)?;
        let remote_port = transport_port(protocol, *remote_port);
        Ok(Self { remote, remote_port, local_port, protocol, accepted: !*blocked, at_utc_ms: observation.at.utc_ms })
    }

    /// [`is_reply_shaped`] of this attempt's protocol, remote port and local
    /// port (module documentation, *Reply-shaped drops*).
    pub fn is_reply_shaped(&self) -> bool {
        is_reply_shaped(self.protocol, self.remote_port, self.local_port)
    }
}

/// The value of [`Attempt::remote_port`] for a reported port: the port for
/// TCP and UDP, 0 when it was not reported or the protocol is another one.
pub fn transport_port(protocol: u8, port: Option<u16>) -> u16 {
    match port {
        Some(port) if protocol == IPPROTO_TCP || protocol == IPPROTO_UDP => port,
        _ => 0,
    }
}

/// Step 4 of *From a network record*: the address in `text`, after
/// trimming, removing one pair of enclosing brackets and an IPv6 zone
/// suffix. `None` when what remains is not an IPv4 or IPv6 address.
fn parse_remote_address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let text = text.strip_prefix('[').and_then(|inner| inner.strip_suffix(']')).unwrap_or(text);
    let text = match text.split_once('%') {
        Some((address, _zone)) if address.contains(':') => address,
        _ => text,
    };
    text.parse().ok()
}

/// Why an observation is not fed to the detector; see *From a network
/// record* in the [module documentation](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotAnAttempt {
    /// The observation is not a `NetworkAttempt`.
    NotNetwork,
    /// The platform cut a connection that already existed: not an attempt.
    ExistingConnection,
    /// The direction is outbound, or was not reported.
    NotInbound,
    /// The platform did not report the remote address.
    NoRemoteAddress,
    /// The remote address is not an IPv4 or IPv6 address.
    BadRemoteAddress,
    /// The platform did not report the local port.
    NoLocalPort,
    /// The platform did not report the protocol.
    NoProtocol,
}

impl NotAnAttempt {
    /// Whether the record is an inbound attempt that lacked what the detector
    /// needs (steps 4 and 5), as opposed to a record that is no inbound
    /// attempt at all.
    pub const fn is_incomplete_attempt(self) -> bool {
        matches!(
            self,
            NotAnAttempt::NoRemoteAddress
                | NotAnAttempt::BadRemoteAddress
                | NotAnAttempt::NoLocalPort
                | NotAnAttempt::NoProtocol
        )
    }
}

impl fmt::Display for NotAnAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NotAnAttempt::NotNetwork => "the observation is not a network attempt",
            NotAnAttempt::ExistingConnection => "a cut existing connection is not an attempt",
            NotAnAttempt::NotInbound => "the attempt is not known to be inbound",
            NotAnAttempt::NoRemoteAddress => "the platform did not report the remote address",
            NotAnAttempt::BadRemoteAddress => "the remote address is not an IP address",
            NotAnAttempt::NoLocalPort => "the platform did not report the local port",
            NotAnAttempt::NoProtocol => "the platform did not report the protocol",
        })
    }
}

impl std::error::Error for NotAnAttempt {}

/// Finding of the sliding-window detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSweep {
    /// Distinct (protocol, port) pairs contacted within the window (at least 15).
    pub ports: u32,
    /// Age of the oldest counted attempt, in milliseconds (at most 60000).
    pub window_ms: u64,
}

/// Finding of the Threshold Random Walk detector.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scanner {
    /// Likelihood ratio that crossed [`ETA1`].
    pub likelihood_ratio: f64,
    /// Refused first contacts counted by this walk.
    pub failed: u32,
    /// Accepted first contacts counted by this walk.
    pub succeeded: u32,
    /// Time from the first counted attempt of this walk to the verdict.
    /// The walk has no time limit, so this can be seconds or weeks.
    pub span_ms: u64,
}

/// What [`ScanDetector::observe`] reports. At least one of the two findings is present.
///
/// An alert is a statement about traffic from an address. See the
/// [module documentation](self) for what it does not prove.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanAlert {
    /// Canonical source address the findings are about.
    pub remote: IpAddr,
    /// Time of the attempt that completed the finding.
    pub at_utc_ms: i64,
    /// Present when the sliding-window detector fired on this attempt.
    pub port_sweep: Option<PortSweep>,
    /// Present when the random-walk detector fired on this attempt.
    pub scanner: Option<Scanner>,
}

/// The model's `PortScan` observation kind for `alert`, by the rules of *To
/// a journal record* in the [module documentation](self).
///
/// `memory` is the detector's (protocol, local port) memory of the remote,
/// in any order and with repeats allowed (see
/// [`ScanDetector::remembered_ports`]); an empty slice gives empty lists.
/// Pure: the result depends on the arguments only. The lists never exceed
/// [`MAX_SCAN_PROTOCOLS_LISTED`] and [`MAX_SCAN_PORTS_LISTED`] entries,
/// whatever the length of `memory`; while they are built no more than one
/// entry above the cap is held.
pub fn port_scan_kind(alert: &ScanAlert, memory: &[(u8, u16)]) -> ObservationKind {
    let remote = alert.remote.to_canonical();
    let mut protocols = BTreeSet::new();
    let mut local_ports = BTreeSet::new();
    for &(protocol, port) in memory {
        keep_lowest(&mut protocols, protocol, MAX_SCAN_PROTOCOLS_LISTED);
        keep_lowest(&mut local_ports, port, MAX_SCAN_PORTS_LISTED);
    }
    ObservationKind::PortScan {
        remote_address: remote.to_string(),
        scope: NetScope::of(remote),
        protocols: protocols.into_iter().collect(),
        local_ports: local_ports.into_iter().collect(),
        port_sweep: alert.port_sweep.map(|sweep| PortSweepFinding { ports: sweep.ports, window_ms: sweep.window_ms }),
        scanner: alert.scanner.map(|scanner| ScannerFinding {
            failed: scanner.failed,
            succeeded: scanner.succeeded,
            span_ms: scanner.span_ms,
        }),
    }
}

/// Inserts `value` and, when the set then holds more than `cap` values,
/// removes the largest: the set keeps the lowest `cap` distinct values seen.
fn keep_lowest<T: Ord>(set: &mut BTreeSet<T>, value: T, cap: usize) {
    set.insert(value);
    if set.len() > cap {
        set.pop_last();
    }
}

/// What the detector currently holds about one remote.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteStatus {
    /// (protocol, port) pairs in the port memory (at most [`MAX_PORTS_PER_REMOTE`]).
    pub remembered_ports: u32,
    /// Current likelihood ratio of the walk; 1 after a verdict.
    pub likelihood_ratio: f64,
    /// Refused first contacts counted by the current walk.
    pub failed: u32,
    /// Accepted first contacts counted by the current walk.
    pub succeeded: u32,
    /// Time of the latest benign verdict. The walk ignores the remote for
    /// [`BENIGN_PAUSE_MS`] after it. Cleared when the pause is seen to be over.
    pub benign_since_utc_ms: Option<i64>,
    /// Time of the latest `PortSweep` alert.
    pub last_port_sweep_alert_utc_ms: Option<i64>,
    /// Time of the latest `Scanner` alert.
    pub last_scanner_alert_utc_ms: Option<i64>,
}

/// Counters describing the state of a [`ScanDetector`] and what it had to drop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanStats {
    /// Remotes currently tracked.
    pub tracked_remotes: usize,
    /// Addresses on the allowlist.
    pub allowlisted: usize,
    /// Attempts ignored because the source was loopback, unspecified, multicast or broadcast.
    pub ignored_attempts: u64,
    /// Inbound network records given to [`ScanDetector::observe_record`]
    /// that were ignored because the remote address, the local port or the
    /// protocol was missing, or the address was not one.
    pub incomplete_attempts: u64,
    /// Remotes evicted to make room for a new one.
    pub evicted_remotes: u64,
    /// Port-memory entries evicted because a remote exceeded [`MAX_PORTS_PER_REMOTE`].
    pub evicted_ports: u64,
    /// Benign verdicts of the random walk.
    pub benign_verdicts: u64,
}

/// Errors of [`ScanDetector`] configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScanError {
    /// The allowlist already holds [`MAX_ALLOWLIST`] addresses.
    AllowlistFull,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::AllowlistFull => write!(f, "the scan allowlist already holds {MAX_ALLOWLIST} addresses"),
        }
    }
}

impl std::error::Error for ScanError {}

type PortKey = (u8, u16);

#[derive(Clone, Copy, Debug)]
struct PortSeen {
    last_utc_ms: i64,
    /// Most recently delivered attempt, including one after a clock step
    /// backwards. Keeping it separately preserves detection in the new
    /// clock interval without erasing the greatest observed timestamp.
    arrival_utc_ms: i64,
    /// The random walk has counted a first contact to this port.
    walked: bool,
}

#[derive(Clone, Debug)]
struct Remote {
    tick: Option<u64>,
    ports: BTreeMap<PortKey, PortSeen>,
    ratio: f64,
    failed: u32,
    succeeded: u32,
    walk_started_utc_ms: Option<i64>,
    benign_since_utc_ms: Option<i64>,
    sweep_alert_utc_ms: Option<i64>,
    scanner_alert_utc_ms: Option<i64>,
}

impl Remote {
    fn new() -> Self {
        Self {
            tick: None,
            ports: BTreeMap::new(),
            ratio: 1.0,
            failed: 0,
            succeeded: 0,
            walk_started_utc_ms: None,
            benign_since_utc_ms: None,
            sweep_alert_utc_ms: None,
            scanner_alert_utc_ms: None,
        }
    }

    /// Whether the random walk looks at attempts made at `at`.
    fn walking(&mut self, at: i64) -> bool {
        let Some(since) = self.benign_since_utc_ms else {
            return true;
        };
        if elapsed_ms(at, since).is_some_and(|elapsed| elapsed < BENIGN_PAUSE_MS) {
            return false;
        }
        self.benign_since_utc_ms = None;
        true
    }

    /// Records the attempt in the port memory. Returns `true` when the walk
    /// must count it: the walk is active and has not counted this port yet.
    fn remember(&mut self, port: PortKey, at: i64, walking: bool, evicted_ports: &mut u64) -> bool {
        if let Some(seen) = self.ports.get_mut(&port) {
            // Delivery order is not necessarily timestamp order. A late
            // duplicate must not move a more recent probe out of the window.
            seen.last_utc_ms = seen.last_utc_ms.max(at);
            seen.arrival_utc_ms = at;
            let first_contact = walking && !seen.walked;
            seen.walked |= walking;
            return first_contact;
        }
        if self.ports.len() >= MAX_PORTS_PER_REMOTE {
            let oldest = self.ports.iter().min_by_key(|(key, seen)| (seen.last_utc_ms, **key)).map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.ports.remove(&oldest);
                *evicted_ports = evicted_ports.saturating_add(1);
            }
        }
        self.ports.insert(port, PortSeen { last_utc_ms: at, arrival_utc_ms: at, walked: walking });
        walking
    }

    /// Detector A, step 1: pairs whose latest attempt is at most the window old, and the oldest such age.
    fn ports_in_window(&self, at: i64) -> (u32, u64) {
        let mut count = 0u32;
        let mut span = 0u64;
        for seen in self.ports.values() {
            if let Some(age) = [seen.last_utc_ms, seen.arrival_utc_ms]
                .into_iter()
                .filter_map(|seen_at| elapsed_ms(at, seen_at))
                .filter(|age| *age <= SWEEP_WINDOW_MS)
                .min()
            {
                count = count.saturating_add(1);
                span = span.max(age);
            }
        }
        (count, span)
    }

    fn restart_walk(&mut self) {
        self.ratio = 1.0;
        self.failed = 0;
        self.succeeded = 0;
        self.walk_started_utc_ms = None;
    }
}

/// Whether a new alert may be raised at `at` given the time of the previous one.
fn hold_off_over(previous: Option<i64>, at: i64) -> bool {
    previous.is_none_or(|previous| elapsed_ms(at, previous).is_none_or(|elapsed| elapsed >= REALERT_MS))
}

/// Whether an address can be the source of a real unicast attempt from another machine.
fn is_trackable_source(remote: &IpAddr) -> bool {
    if remote.is_loopback() || remote.is_unspecified() || remote.is_multicast() {
        return false;
    }
    match remote {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(_) => true,
    }
}

/// What [`ScanDetector::observe`] replaced for the alert it returned last
/// (module documentation, *Withdrawing an alert*).
#[derive(Clone, Copy, Debug)]
struct LastAlert {
    alert: ScanAlert,
    sweep_before: Option<i64>,
    scanner_before: Option<i64>,
}

/// Port-scan detector. See the [module documentation](self) for the two
/// algorithms, their constants and their limits.
#[derive(Debug, Default)]
pub struct ScanDetector {
    remotes: BTreeMap<IpAddr, Remote>,
    order: Recency<IpAddr>,
    allowlist: BTreeSet<IpAddr>,
    ignored_attempts: u64,
    incomplete_attempts: u64,
    evicted_remotes: u64,
    evicted_ports: u64,
    benign_verdicts: u64,
    last_alert: Option<LastAlert>,
}

impl ScanDetector {
    /// A detector with an empty allowlist.
    pub fn new() -> Self {
        Self::default()
    }

    /// A detector whose allowlist holds `remotes`.
    ///
    /// # Errors
    ///
    /// [`ScanError::AllowlistFull`] when more than [`MAX_ALLOWLIST`] distinct addresses are given.
    pub fn with_allowlist(remotes: impl IntoIterator<Item = IpAddr>) -> Result<Self, ScanError> {
        let mut detector = Self::new();
        for remote in remotes {
            detector.allow(remote)?;
        }
        Ok(detector)
    }

    /// Adds an address to the allowlist and forgets what was tracked about
    /// it. Attempts from an allowlisted address are ignored by both
    /// detectors. Adding an address twice is not an error.
    ///
    /// # Errors
    ///
    /// [`ScanError::AllowlistFull`] when the list already holds [`MAX_ALLOWLIST`] addresses.
    pub fn allow(&mut self, remote: IpAddr) -> Result<(), ScanError> {
        let remote = remote.to_canonical();
        if self.allowlist.contains(&remote) {
            return Ok(());
        }
        if self.allowlist.len() >= MAX_ALLOWLIST {
            return Err(ScanError::AllowlistFull);
        }
        self.allowlist.insert(remote);
        self.forget(&remote);
        Ok(())
    }

    /// Removes an address from the allowlist. Returns whether it was there.
    pub fn disallow(&mut self, remote: &IpAddr) -> bool {
        self.allowlist.remove(&remote.to_canonical())
    }

    /// Whether an address is on the allowlist.
    pub fn is_allowed(&self, remote: &IpAddr) -> bool {
        self.allowlist.contains(&remote.to_canonical())
    }

    /// Drops everything tracked about a remote, including its alert
    /// hold-offs. Returns whether it was tracked.
    pub fn forget(&mut self, remote: &IpAddr) -> bool {
        match self.remotes.remove(&remote.to_canonical()) {
            Some(state) => {
                if let Some(tick) = state.tick {
                    self.order.remove(tick);
                }
                true
            }
            None => false,
        }
    }

    /// Feeds one inbound attempt to both detectors.
    ///
    /// Returns an alert when at least one detector crossed its threshold on
    /// this attempt and its hold-off allows a new alert; `None` otherwise,
    /// including for ignored sources. Never panics.
    pub fn observe(&mut self, attempt: Attempt) -> Option<ScanAlert> {
        self.last_alert = None;
        let remote = attempt.remote.to_canonical();
        if !is_trackable_source(&remote) {
            self.ignored_attempts = self.ignored_attempts.saturating_add(1);
            return None;
        }
        if self.allowlist.contains(&remote) {
            return None;
        }
        let at = attempt.at_utc_ms;

        if !self.remotes.contains_key(&remote) && self.remotes.len() >= MAX_REMOTES {
            self.evict_least_recent_remote();
        }
        let state = self.remotes.entry(remote).or_insert_with(Remote::new);
        state.tick = Some(self.order.touch(state.tick, &remote));

        let walking = state.walking(at);
        let first_contact =
            state.remember((attempt.protocol, attempt.local_port), at, walking, &mut self.evicted_ports);
        let sweep_before = state.sweep_alert_utc_ms;
        let scanner_before = state.scanner_alert_utc_ms;

        // Detector B: Threshold Random Walk.
        let mut scanner = None;
        if first_contact {
            let started = *state.walk_started_utc_ms.get_or_insert(at);
            if attempt.accepted {
                state.ratio *= SUCCESS_FACTOR;
                state.succeeded = state.succeeded.saturating_add(1);
            } else {
                state.ratio *= FAILURE_FACTOR;
                state.failed = state.failed.saturating_add(1);
            }
            if state.ratio >= ETA1 {
                let verdict = Scanner {
                    likelihood_ratio: state.ratio,
                    failed: state.failed,
                    succeeded: state.succeeded,
                    span_ms: elapsed_ms(at, started).unwrap_or(0),
                };
                state.restart_walk();
                if hold_off_over(state.scanner_alert_utc_ms, at) {
                    state.scanner_alert_utc_ms = Some(at);
                    scanner = Some(verdict);
                }
            } else if state.ratio <= ETA0 {
                state.restart_walk();
                state.benign_since_utc_ms = Some(at);
                self.benign_verdicts = self.benign_verdicts.saturating_add(1);
            }
        }

        // Detector A: sliding window.
        let mut port_sweep = None;
        let (ports, window_ms) = state.ports_in_window(at);
        if ports >= SWEEP_DISTINCT_PORTS && hold_off_over(state.sweep_alert_utc_ms, at) {
            state.sweep_alert_utc_ms = Some(at);
            port_sweep = Some(PortSweep { ports, window_ms });
        }

        if port_sweep.is_none() && scanner.is_none() {
            return None;
        }
        let alert = ScanAlert { remote, at_utc_ms: at, port_sweep, scanner };
        self.last_alert = Some(LastAlert { alert, sweep_before, scanner_before });
        Some(alert)
    }

    /// Withdraws the alert [`observe`](Self::observe) returned last: its
    /// hold-offs and, for a `Scanner` finding, the walk are put back as they
    /// were (module documentation, *Withdrawing an alert*). Returns whether
    /// anything was put back; `false` for any other alert, a second call, or
    /// a call after another `observe`.
    pub fn withdraw(&mut self, alert: &ScanAlert) -> bool {
        let Some(last) = self.last_alert.filter(|last| last.alert == *alert) else {
            return false;
        };
        self.last_alert = None;
        let Some(state) = self.remotes.get_mut(&alert.remote) else {
            return false;
        };
        if alert.port_sweep.is_some() {
            state.sweep_alert_utc_ms = last.sweep_before;
        }
        if let Some(scanner) = alert.scanner {
            state.scanner_alert_utc_ms = last.scanner_before;
            state.ratio = scanner.likelihood_ratio;
            state.failed = scanner.failed;
            state.succeeded = scanner.succeeded;
            let span = i64::try_from(scanner.span_ms).unwrap_or(i64::MAX);
            state.walk_started_utc_ms = Some(alert.at_utc_ms.saturating_sub(span));
        }
        true
    }

    /// Feeds one observation: a `NetworkAttempt` that is a usable inbound
    /// attempt goes to [`observe`](Self::observe); every other observation
    /// is ignored and changes nothing but, for an inbound attempt that
    /// lacked what the detector needs, [`ScanStats::incomplete_attempts`].
    /// See *From a network record* in the [module documentation](self).
    ///
    /// # Errors
    ///
    /// The [`NotAnAttempt`] reason the observation was ignored for.
    pub fn observe_record(&mut self, observation: &Observation) -> Result<Option<ScanAlert>, NotAnAttempt> {
        match Attempt::from_observation(observation) {
            Ok(attempt) => Ok(self.observe(attempt)),
            Err(why) => {
                if why.is_incomplete_attempt() {
                    self.incomplete_attempts = self.incomplete_attempts.saturating_add(1);
                }
                Err(why)
            }
        }
    }

    /// The (protocol, local port) pairs in the port memory of a remote,
    /// ascending; empty when the remote is not tracked. At most
    /// [`MAX_PORTS_PER_REMOTE`] pairs.
    pub fn remembered_ports(&self, remote: &IpAddr) -> Vec<(u8, u16)> {
        self.remotes.get(&remote.to_canonical()).map(|state| state.ports.keys().copied().collect()).unwrap_or_default()
    }

    /// The journal observation for `alert`: source `wfp_inbound`, evidence
    /// `derived`, kind [`port_scan_kind`] of the alert and this detector's
    /// memory of the remote. `at` is the time of the record; the caller
    /// passes the time of the attempt that completed the finding
    /// (`alert.at_utc_ms`) with its monotonic reading. Call it right after
    /// [`observe`](Self::observe) returned the alert: a remote that was
    /// forgotten or evicted since gives empty lists.
    pub fn port_scan(&self, alert: &ScanAlert, at: Timestamp) -> Observation {
        Observation {
            at,
            source: SourceId::WfpInbound,
            evidence: Evidence::Derived,
            kind: port_scan_kind(alert, &self.remembered_ports(&alert.remote)),
        }
    }

    /// What is currently held about a remote; `None` when it is not tracked.
    pub fn status(&self, remote: &IpAddr) -> Option<RemoteStatus> {
        self.remotes.get(&remote.to_canonical()).map(|state| RemoteStatus {
            remembered_ports: u32::try_from(state.ports.len()).unwrap_or(u32::MAX),
            likelihood_ratio: state.ratio,
            failed: state.failed,
            succeeded: state.succeeded,
            benign_since_utc_ms: state.benign_since_utc_ms,
            last_port_sweep_alert_utc_ms: state.sweep_alert_utc_ms,
            last_scanner_alert_utc_ms: state.scanner_alert_utc_ms,
        })
    }

    /// Sizes and drop counters.
    pub fn stats(&self) -> ScanStats {
        ScanStats {
            tracked_remotes: self.remotes.len(),
            allowlisted: self.allowlist.len(),
            ignored_attempts: self.ignored_attempts,
            incomplete_attempts: self.incomplete_attempts,
            evicted_remotes: self.evicted_remotes,
            evicted_ports: self.evicted_ports,
            benign_verdicts: self.benign_verdicts,
        }
    }

    fn evict_least_recent_remote(&mut self) {
        let Some(victim) = self.order.oldest_first().next().copied() else {
            return;
        };
        if let Some(state) = self.remotes.remove(&victim)
            && let Some(tick) = state.tick
        {
            self.order.remove(tick);
        }
        self.evicted_remotes = self.evicted_remotes.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const T0: i64 = 1_796_515_200_000;
    const TCP: u8 = 6;
    const UDP: u8 = 17;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn numbered_ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0B00_0000 + n))
    }

    /// A source port no rule treats specially (in the dynamic range).
    const SCANNER_PORT: u16 = 61_000;

    fn attempt(remote: IpAddr, port: u16, accepted: bool, at: i64) -> Attempt {
        Attempt { remote, remote_port: SCANNER_PORT, local_port: port, protocol: TCP, accepted, at_utc_ms: at }
    }

    /// Feeds `count` distinct ports, alternating accepted/refused so that the
    /// random walk never reaches a verdict, one attempt every `step_ms`.
    fn neutral_ports(
        detector: &mut ScanDetector,
        remote: IpAddr,
        first_port: u16,
        count: u16,
        start: i64,
        step_ms: i64,
    ) -> Vec<ScanAlert> {
        (0..count)
            .filter_map(|i| {
                detector.observe(attempt(remote, first_port + i, i % 2 == 0, start + i64::from(i) * step_ms))
            })
            .collect()
    }

    // ---- constants ---------------------------------------------------------

    #[test]
    fn walk_factors_and_thresholds() {
        assert_eq!(SUCCESS_FACTOR, 0.25);
        assert!((FAILURE_FACTOR - 4.0).abs() < 1e-9);
        // The rounding the module documentation states.
        assert_eq!(format!("{FAILURE_FACTOR}"), "4.000000000000001");
        let four_failures = FAILURE_FACTOR * FAILURE_FACTOR * FAILURE_FACTOR * FAILURE_FACTOR;
        assert_eq!(format!("{four_failures}"), "256.0000000000002");
        // Four net failures cross eta1, three do not; four net successes cross eta0, three do not.
        assert!(FAILURE_FACTOR.powi(4) >= ETA1 && FAILURE_FACTOR.powi(3) < ETA1);
        assert!(SUCCESS_FACTOR.powi(4) <= ETA0 && SUCCESS_FACTOR.powi(3) > ETA0);
        // eta1 = beta / alpha and eta0 ~ (1 - beta) / (1 - alpha) for alpha = 0.01, beta = 0.99.
        assert!((ETA1 - 0.99 / 0.01).abs() < 1e-9);
        assert!((ETA0 - (1.0 - 0.99) / (1.0 - 0.01)).abs() < 2e-4);
    }

    // ---- detector A --------------------------------------------------------

    #[test]
    fn fifteen_distinct_ports_within_a_minute_is_a_sweep() {
        let mut d = ScanDetector::new();
        let alerts = neutral_ports(&mut d, ip(1), 1000, 14, T0, 1000);
        assert!(alerts.is_empty(), "14 ports must not alert: {alerts:?}");
        let alert = d.observe(attempt(ip(1), 2000, true, T0 + 14_000)).expect("15th port");
        assert_eq!(alert.remote, ip(1));
        assert_eq!(alert.at_utc_ms, T0 + 14_000);
        assert_eq!(alert.port_sweep, Some(PortSweep { ports: 15, window_ms: 14_000 }));
        assert_eq!(alert.scanner, None);
        assert_eq!(d.status(&ip(1)).unwrap().last_port_sweep_alert_utc_ms, Some(T0 + 14_000));
    }

    #[test]
    fn window_boundary_is_inclusive_at_60_seconds() {
        // 15 ports with the first exactly 60 000 ms before the last.
        let mut d = ScanDetector::new();
        assert!(d.observe(attempt(ip(1), 1, true, T0)).is_none());
        assert!(neutral_ports(&mut d, ip(1), 100, 13, T0 + 1, 1).is_empty());
        let alert = d.observe(attempt(ip(1), 999, true, T0 + 60_000)).expect("inside the window");
        assert_eq!(alert.port_sweep, Some(PortSweep { ports: 15, window_ms: 60_000 }));

        // One millisecond later the first port has left the window.
        let mut d = ScanDetector::new();
        assert!(d.observe(attempt(ip(1), 1, true, T0)).is_none());
        assert!(neutral_ports(&mut d, ip(1), 100, 13, T0 + 1, 1).is_empty());
        assert!(d.observe(attempt(ip(1), 999, true, T0 + 60_001)).is_none());
    }

    #[test]
    fn slow_probing_is_not_a_sweep() {
        // One new port every 5 s: at most 13 ports are ever inside 60 s.
        let mut d = ScanDetector::new();
        let alerts = neutral_ports(&mut d, ip(1), 1000, 200, T0, 5000);
        assert!(alerts.iter().all(|a| a.port_sweep.is_none()), "{alerts:?}");
        assert!(alerts.is_empty());
    }

    #[test]
    fn repeats_of_one_port_are_one_port_and_protocols_are_distinct() {
        let mut d = ScanDetector::new();
        for i in 0..100 {
            assert!(d.observe(attempt(ip(1), 443, true, T0 + i)).is_none());
        }
        assert_eq!(d.status(&ip(1)).unwrap().remembered_ports, 1);

        // 8 ports on TCP plus the same 8 on UDP are 16 distinct endpoints.
        let mut d = ScanDetector::new();
        let mut alerts = Vec::new();
        for i in 0..8u16 {
            for (n, protocol) in [TCP, UDP].into_iter().enumerate() {
                let accepted = (usize::from(i) + n) % 2 == 0;
                let a = Attempt {
                    remote: ip(2),
                    remote_port: SCANNER_PORT,
                    local_port: 5000 + i,
                    protocol,
                    accepted,
                    at_utc_ms: T0 + i64::from(i),
                };
                alerts.extend(d.observe(a));
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].port_sweep.unwrap().ports, 15);
    }

    #[test]
    fn a_port_seen_again_moves_back_into_the_window() {
        let mut d = ScanDetector::new();
        assert!(neutral_ports(&mut d, ip(1), 1000, 14, T0, 10).is_empty());
        // 70 s later the 14 ports are outside the window ...
        assert!(d.observe(attempt(ip(1), 3000, true, T0 + 70_000)).is_none());
        // ... until they are contacted again.
        let alerts = neutral_ports(&mut d, ip(1), 1000, 14, T0 + 70_001, 10);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].port_sweep.unwrap().ports, 15);
    }

    #[test]
    fn a_late_duplicate_does_not_erase_a_recent_port_from_the_sweep() {
        let mut d = ScanDetector::new();
        neutral_ports(&mut d, ip(1), 1000, 14, T0, 1);
        // Port 1000 was most recently probed at T0. A delayed old packet
        // arrives before the fifteenth distinct port of the current burst.
        assert!(d.observe(attempt(ip(1), 1000, false, T0 - 2 * SWEEP_WINDOW_MS as i64)).is_none());
        let alert = d.observe(attempt(ip(1), 2000, true, T0 + 100)).expect("fifteen recent distinct ports");
        assert_eq!(alert.port_sweep, Some(PortSweep { ports: 15, window_ms: 100 }));
    }

    #[test]
    fn ports_seen_before_a_clock_step_back_can_complete_a_new_sweep() {
        let mut d = ScanDetector::new();
        assert_eq!(neutral_ports(&mut d, ip(1), 1000, 15, T0, 1).len(), 1);
        let yesterday = T0 - 86_400_000;
        let alerts = neutral_ports(&mut d, ip(1), 1000, 15, yesterday, 1);
        assert_eq!(alerts.len(), 1, "a new burst of the same ports remains detectable after a clock correction");
        assert_eq!(alerts[0].port_sweep, Some(PortSweep { ports: 15, window_ms: 14 }));
        assert!(neutral_ports(&mut d, ip(1), 1000, 15, yesterday + 1000, 1).is_empty());
    }

    #[test]
    fn sweep_re_alerts_at_most_once_per_ten_minutes() {
        let mut d = ScanDetector::new();
        let first = neutral_ports(&mut d, ip(1), 1000, 15, T0, 10);
        assert_eq!(first.len(), 1);
        // The scan goes on: more ports, no second alert inside the hold-off.
        let more = neutral_ports(&mut d, ip(1), 2000, 100, T0 + 1000, 10);
        assert!(more.is_empty(), "{more:?}");
        let last_alert = first[0].at_utc_ms;
        let before = last_alert + REALERT_MS as i64 - 1;
        assert!(neutral_ports(&mut d, ip(1), 3000, 14, before - 13, 1).is_empty());
        // Exactly ten minutes after the alert the hold-off is over.
        let again = neutral_ports(&mut d, ip(1), 4000, 2, last_alert + REALERT_MS as i64, 1);
        assert_eq!(again.len(), 1);
        assert!(again[0].port_sweep.is_some());
        // Another remote is unaffected by this one's hold-off.
        assert_eq!(neutral_ports(&mut d, ip(9), 1000, 15, T0 + 2000, 10).len(), 1);
    }

    // ---- detector B --------------------------------------------------------

    #[test]
    fn four_refused_first_contacts_make_a_scanner() {
        let mut d = ScanDetector::new();
        for port in 1..=3u16 {
            assert!(d.observe(attempt(ip(1), port, false, T0 + i64::from(port))).is_none());
        }
        let status = d.status(&ip(1)).unwrap();
        assert_eq!((status.failed, status.succeeded), (3, 0));
        assert!((status.likelihood_ratio - 64.0).abs() < 1e-6);

        let alert = d.observe(attempt(ip(1), 4, false, T0 + 500)).expect("fourth refused port");
        assert_eq!(alert.port_sweep, None);
        let scanner = alert.scanner.unwrap();
        assert!((scanner.likelihood_ratio - 256.0).abs() < 1e-6);
        assert_eq!((scanner.failed, scanner.succeeded), (4, 0));
        assert_eq!(scanner.span_ms, 499);

        // The walk restarted.
        let status = d.status(&ip(1)).unwrap();
        assert_eq!(status.likelihood_ratio, 1.0);
        assert_eq!((status.failed, status.succeeded), (0, 0));
        assert_eq!(status.last_scanner_alert_utc_ms, Some(T0 + 500));
    }

    #[test]
    fn a_withdrawn_alert_is_raised_again_by_the_next_attempt_that_completes_it() {
        let mut d = ScanDetector::new();
        for port in 1..=3u16 {
            assert!(d.observe(attempt(ip(1), port, false, T0 + i64::from(port))).is_none());
        }
        let alert = d.observe(attempt(ip(1), 4, false, T0 + 500)).expect("scanner");
        assert!(d.withdraw(&alert));
        assert!(!d.withdraw(&alert), "only once");
        let status = d.status(&ip(1)).unwrap();
        assert_eq!(status.last_scanner_alert_utc_ms, None, "the hold-off is put back");
        assert_eq!((status.failed, status.succeeded), (4, 0), "the walk is as at the verdict");
        assert!((status.likelihood_ratio - 256.0).abs() < 1e-6);
        // The next refused first contact gives the verdict again, with the
        // evidence of the withdrawn one.
        let again = d.observe(attempt(ip(1), 5, false, T0 + 600)).expect("raised again").scanner.unwrap();
        assert_eq!((again.failed, again.succeeded, again.span_ms), (5, 0, 599));

        // A sweep: the hold-off of the earlier sweep is what comes back.
        let mut d = ScanDetector::new();
        let first = neutral_ports(&mut d, ip(2), 1000, 15, T0, 10);
        assert_eq!(first.len(), 1);
        let later = T0 + REALERT_MS as i64;
        let second = neutral_ports(&mut d, ip(2), 2000, 15, later, 10);
        let sweep = second.iter().find(|alert| alert.port_sweep.is_some()).copied().expect("second sweep");
        // Only the alert observe returned last can be withdrawn.
        assert_eq!(second.last(), Some(&sweep));
        assert!(d.withdraw(&sweep));
        assert_eq!(d.status(&ip(2)).unwrap().last_port_sweep_alert_utc_ms, Some(first[0].at_utc_ms));
        assert!(d.observe(attempt(ip(2), 3000, false, later + 200)).is_some_and(|alert| alert.port_sweep.is_some()));
    }

    #[test]
    fn only_the_last_alert_can_be_withdrawn() {
        let mut d = ScanDetector::new();
        for port in 1..=3u16 {
            d.observe(attempt(ip(1), port, false, T0 + i64::from(port)));
        }
        let alert = d.observe(attempt(ip(1), 4, false, T0 + 500)).expect("scanner");
        assert!(!d.withdraw(&ScanAlert { at_utc_ms: alert.at_utc_ms + 1, ..alert }), "another alert");
        d.observe(attempt(ip(1), 4, false, T0 + 501));
        assert!(!d.withdraw(&alert), "observe forgot it");
        assert_eq!(d.status(&ip(1)).unwrap().last_scanner_alert_utc_ms, Some(T0 + 500));
    }

    #[test]
    fn only_the_first_attempt_per_port_counts() {
        let mut d = ScanDetector::new();
        for i in 0..1000 {
            assert!(d.observe(attempt(ip(1), 445, false, T0 + i)).is_none());
        }
        let status = d.status(&ip(1)).unwrap();
        assert_eq!((status.failed, status.succeeded), (1, 0));
        // A later success on the same port does not count either.
        assert!(d.observe(attempt(ip(1), 445, true, T0 + 2000)).is_none());
        assert_eq!(d.status(&ip(1)).unwrap().succeeded, 0);
    }

    #[test]
    fn successes_offset_failures() {
        let mut d = ScanDetector::new();
        // success, then five failures: 0.25 * 4^5 = 256 on the fifth failure.
        assert!(d.observe(attempt(ip(1), 80, true, T0)).is_none());
        for port in 1..=4u16 {
            assert!(d.observe(attempt(ip(1), port, false, T0 + i64::from(port))).is_none(), "port {port}");
        }
        let alert = d.observe(attempt(ip(1), 5, false, T0 + 5)).unwrap();
        let scanner = alert.scanner.unwrap();
        assert_eq!((scanner.failed, scanner.succeeded), (5, 1));
        assert!((scanner.likelihood_ratio - 256.0).abs() < 1e-6);
    }

    #[test]
    fn four_accepted_first_contacts_make_a_benign_remote_and_pause_the_walk() {
        let mut d = ScanDetector::new();
        for port in [80u16, 443, 445] {
            assert!(d.observe(attempt(ip(1), port, true, T0)).is_none());
        }
        assert_eq!(d.status(&ip(1)).unwrap().benign_since_utc_ms, None);
        assert!(d.observe(attempt(ip(1), 3389, true, T0 + 10)).is_none());
        let status = d.status(&ip(1)).unwrap();
        assert_eq!(status.benign_since_utc_ms, Some(T0 + 10));
        assert_eq!(status.likelihood_ratio, 1.0);
        assert_eq!(d.stats().benign_verdicts, 1);

        // During the pause refused ports are not counted by the walk ...
        for port in 1..=10u16 {
            let at = T0 + 10 + i64::from(port) * 50_000;
            assert!(at < T0 + 10 + BENIGN_PAUSE_MS as i64);
            assert!(d.observe(attempt(ip(1), port, false, at)).is_none());
        }
        let status = d.status(&ip(1)).unwrap();
        assert_eq!((status.failed, status.succeeded), (0, 0));
        assert_eq!(status.remembered_ports, 14);

        // ... and the pause ends exactly ten minutes after the verdict.
        let last_paused = T0 + 10 + BENIGN_PAUSE_MS as i64 - 1;
        assert!(d.observe(attempt(ip(1), 100, false, last_paused)).is_none());
        assert_eq!(d.status(&ip(1)).unwrap().failed, 0);
        let resumed = T0 + 10 + BENIGN_PAUSE_MS as i64;
        assert!(d.observe(attempt(ip(1), 101, false, resumed)).is_none());
        let status = d.status(&ip(1)).unwrap();
        assert_eq!(status.failed, 1);
        assert_eq!(status.benign_since_utc_ms, None);

        // A port probed only during the pause counts when probed again.
        assert!(d.observe(attempt(ip(1), 1, false, resumed + 1)).is_none());
        assert!(d.observe(attempt(ip(1), 2, false, resumed + 2)).is_none());
        let alert = d.observe(attempt(ip(1), 3, false, resumed + 3)).expect("fourth counted failure");
        assert_eq!(alert.scanner.unwrap().failed, 4);
        // A port counted before the pause does not count again.
        assert!(d.observe(attempt(ip(1), 80, false, resumed + 4)).is_none());
        assert_eq!(d.status(&ip(1)).unwrap().failed, 0);
    }

    #[test]
    fn scanner_re_alerts_at_most_once_per_ten_minutes_but_keeps_walking() {
        let mut d = ScanDetector::new();
        let mut alerts = Vec::new();
        // 12 refused ports, one per 10 s: verdicts at ports 4, 8 and 12, one alert.
        for port in 1..=12u16 {
            alerts.extend(d.observe(attempt(ip(1), port, false, T0 + i64::from(port) * 10_000)));
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].at_utc_ms, T0 + 40_000);
        assert_eq!(d.status(&ip(1)).unwrap().failed, 0, "the walk restarted after the silent verdicts too");

        // After the hold-off the next verdict alerts again.
        let later = T0 + 40_000 + REALERT_MS as i64;
        for port in 13..=15u16 {
            assert!(d.observe(attempt(ip(1), port, false, later)).is_none());
        }
        let alert = d.observe(attempt(ip(1), 16, false, later)).unwrap();
        assert!(alert.scanner.is_some());
    }

    #[test]
    fn span_reports_how_long_the_evidence_took() {
        let mut d = ScanDetector::new();
        let week = 7 * 24 * 3600 * 1000;
        for (i, port) in [10u16, 20, 30].into_iter().enumerate() {
            assert!(d.observe(attempt(ip(1), port, false, T0 + i as i64 * week)).is_none());
        }
        let alert = d.observe(attempt(ip(1), 40, false, T0 + 3 * week)).unwrap();
        assert_eq!(alert.scanner.unwrap().span_ms, 3 * week as u64);
    }

    #[test]
    fn sweep_and_scanner_in_one_alert() {
        // Three refused ports an hour ago (L = 64), then 14 ports now that
        // leave L at 64 (7 accepted, 7 refused, never four ahead), then one
        // refused port: the 15th in the window and the walk's verdict.
        let mut d = ScanDetector::new();
        let r = ip(4);
        for port in 1..=3u16 {
            assert!(d.observe(attempt(r, port, false, T0)).is_none());
        }
        let now = T0 + 3_600_000;
        for i in 0..14u16 {
            // accepted first so that L goes 64 -> 16 -> 64 -> 16 ...
            assert!(d.observe(attempt(r, 100 + i, i % 2 == 0, now + i64::from(i))).is_none(), "port {i}");
        }
        let alert = d.observe(attempt(r, 999, false, now + 20)).expect("both detectors");
        assert_eq!(alert.port_sweep, Some(PortSweep { ports: 15, window_ms: 20 }));
        let scanner = alert.scanner.expect("walk verdict on the same attempt");
        assert_eq!((scanner.failed, scanner.succeeded), (11, 7));
        assert_eq!(scanner.span_ms, 3_600_020);
    }

    // ---- sources that are ignored ---------------------------------------------

    #[test]
    fn loopback_unspecified_multicast_and_broadcast_sources_are_ignored() {
        let mut d = ScanDetector::new();
        let ignored = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 9, 9, 9)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
            IpAddr::V6("ff02::fb".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::BROADCAST),
        ];
        for remote in ignored {
            for port in 0..40u16 {
                assert!(d.observe(attempt(remote, port, false, T0)).is_none(), "{remote}");
            }
            assert!(d.status(&remote).is_none());
        }
        assert_eq!(d.stats().tracked_remotes, 0);
        assert_eq!(d.stats().ignored_attempts, 9 * 40);
    }

    #[test]
    fn ipv4_mapped_ipv6_is_the_same_source_as_ipv4() {
        let mut d = ScanDetector::new();
        let v4 = ip(7);
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped());
        assert!(d.observe(attempt(v4, 1, false, T0)).is_none());
        assert!(d.observe(attempt(mapped, 2, false, T0)).is_none());
        assert!(d.observe(attempt(v4, 3, false, T0)).is_none());
        let alert = d.observe(attempt(mapped, 4, false, T0)).unwrap();
        assert_eq!(alert.remote, v4);
        assert_eq!(d.stats().tracked_remotes, 1);
        assert!(d.status(&mapped).is_some());
    }

    #[test]
    fn ipv6_and_link_local_sources_are_tracked() {
        let mut d = ScanDetector::new();
        let global: IpAddr = "2001:db8::17".parse().unwrap();
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        for remote in [global, link_local] {
            for port in 1..=3u16 {
                assert!(d.observe(attempt(remote, port, false, T0)).is_none());
            }
            assert!(d.observe(attempt(remote, 4, false, T0)).unwrap().scanner.is_some());
        }
    }

    #[test]
    fn allowlisted_remotes_are_ignored_and_forgotten() {
        let mut d = ScanDetector::with_allowlist([ip(1)]).unwrap();
        assert!(d.is_allowed(&ip(1)));
        assert!(!d.is_allowed(&ip(2)));
        for port in 0..100u16 {
            assert!(d.observe(attempt(ip(1), port, false, T0)).is_none());
        }
        assert!(d.status(&ip(1)).is_none());

        // Allowlisting a tracked remote drops its state.
        for port in 0..3u16 {
            d.observe(attempt(ip(2), port, false, T0));
        }
        assert!(d.status(&ip(2)).is_some());
        d.allow(IpAddr::V6(Ipv4Addr::new(203, 0, 113, 2).to_ipv6_mapped())).unwrap();
        assert!(d.status(&ip(2)).is_none());
        assert!(d.is_allowed(&ip(2)));
        assert!(d.observe(attempt(ip(2), 3, false, T0)).is_none());

        // Removing it from the list starts from a clean state.
        assert!(d.disallow(&ip(2)));
        assert!(!d.disallow(&ip(2)));
        assert!(d.observe(attempt(ip(2), 3, false, T0)).is_none());
        assert_eq!(d.status(&ip(2)).unwrap().failed, 1);
    }

    #[test]
    fn allowlist_is_capped() {
        let mut d = ScanDetector::new();
        for n in 0..MAX_ALLOWLIST as u32 {
            d.allow(numbered_ip(n)).unwrap();
        }
        assert_eq!(d.stats().allowlisted, MAX_ALLOWLIST);
        // Re-adding a member is fine; a new one is refused.
        assert_eq!(d.allow(numbered_ip(0)), Ok(()));
        assert_eq!(d.allow(numbered_ip(9999)), Err(ScanError::AllowlistFull));
        assert!(!d.is_allowed(&numbered_ip(9999)));
        assert_eq!(d.stats().allowlisted, MAX_ALLOWLIST);
        assert!(ScanError::AllowlistFull.to_string().contains("256"));
        let _: &dyn std::error::Error = &ScanError::AllowlistFull;

        let too_many = (0..=MAX_ALLOWLIST as u32).map(numbered_ip);
        assert_eq!(ScanDetector::with_allowlist(too_many).err(), Some(ScanError::AllowlistFull));
        // Duplicates do not count towards the cap.
        assert!(ScanDetector::with_allowlist(std::iter::repeat_n(ip(1), 10_000)).is_ok());
    }

    #[test]
    fn forget_drops_state_and_hold_offs() {
        let mut d = ScanDetector::new();
        assert_eq!(neutral_ports(&mut d, ip(1), 1000, 15, T0, 1).len(), 1);
        assert!(d.forget(&ip(1)));
        assert!(!d.forget(&ip(1)));
        assert!(d.status(&ip(1)).is_none());
        assert_eq!(neutral_ports(&mut d, ip(1), 1000, 15, T0 + 100, 1).len(), 1, "no hold-off after forget");
    }

    // ---- bounds ---------------------------------------------------------------

    #[test]
    fn tracked_remotes_are_capped_and_the_least_recent_is_evicted() {
        let mut d = ScanDetector::new();
        for n in 0..MAX_REMOTES as u32 {
            d.observe(attempt(numbered_ip(n), 80, false, T0 + i64::from(n)));
        }
        assert_eq!(d.stats().tracked_remotes, MAX_REMOTES);
        assert_eq!(d.stats().evicted_remotes, 0);

        // Touch remote 0 so that remote 1 is now the least recently seen.
        d.observe(attempt(numbered_ip(0), 81, false, T0 + 10_000));
        d.observe(attempt(numbered_ip(MAX_REMOTES as u32), 80, false, T0 + 10_001));
        assert_eq!(d.stats().tracked_remotes, MAX_REMOTES);
        assert_eq!(d.stats().evicted_remotes, 1);
        assert!(d.status(&numbered_ip(0)).is_some());
        assert!(d.status(&numbered_ip(1)).is_none());
        assert!(d.status(&numbered_ip(2)).is_some());
        assert!(d.status(&numbered_ip(MAX_REMOTES as u32)).is_some());

        // A flood of new sources never grows the table.
        for n in 0..10_000u32 {
            d.observe(attempt(numbered_ip(100_000 + n), 80, false, T0 + 20_000));
        }
        assert_eq!(d.stats().tracked_remotes, MAX_REMOTES);
        assert_eq!(d.order.len(), MAX_REMOTES);
        assert_eq!(d.stats().evicted_remotes, 10_001);
        // An evicted remote starts from scratch.
        assert!(d.status(&numbered_ip(0)).is_none());
        d.observe(attempt(numbered_ip(0), 80, false, T0 + 30_000));
        assert_eq!(d.status(&numbered_ip(0)).unwrap().failed, 1);
    }

    #[test]
    fn port_memory_is_capped_and_the_oldest_port_is_evicted() {
        let mut d = ScanDetector::new();
        // Accepted and refused alternate, so the walk never pauses or alerts
        // in a way that matters here; one port per second keeps sweeps rare.
        for i in 0..MAX_PORTS_PER_REMOTE as u16 {
            d.observe(attempt(ip(1), i, i % 2 == 0, T0 + i64::from(i) * 1000));
        }
        assert_eq!(d.status(&ip(1)).unwrap().remembered_ports as usize, MAX_PORTS_PER_REMOTE);
        assert_eq!(d.stats().evicted_ports, 0);

        let later = T0 + 2_000_000;
        d.observe(attempt(ip(1), 50_000, true, later));
        assert_eq!(d.status(&ip(1)).unwrap().remembered_ports as usize, MAX_PORTS_PER_REMOTE);
        assert_eq!(d.stats().evicted_ports, 1);

        // Port 0 was the oldest and was evicted: probing it again is a first contact again.
        let before = d.status(&ip(1)).unwrap();
        d.observe(attempt(ip(1), 0, false, later + 1));
        let after = d.status(&ip(1)).unwrap();
        assert_eq!(after.failed, before.failed + 1);
        assert_eq!(d.stats().evicted_ports, 2);
        // Port 2 is still remembered: no new first contact.
        d.observe(attempt(ip(1), 2, false, later + 2));
        assert_eq!(d.status(&ip(1)).unwrap().failed, after.failed);
        assert_eq!(d.stats().evicted_ports, 2);

        // A full 65536-port scan stays within the cap.
        let mut d = ScanDetector::new();
        for port in 0..=u16::MAX {
            d.observe(attempt(ip(2), port, false, T0 + i64::from(port)));
        }
        assert_eq!(d.status(&ip(2)).unwrap().remembered_ports as usize, MAX_PORTS_PER_REMOTE);
    }

    // ---- robustness -----------------------------------------------------------

    #[test]
    fn a_full_scan_is_reported_by_both_detectors_once() {
        let mut d = ScanDetector::new();
        let mut sweeps = 0;
        let mut scanners = 0;
        for port in 1..=1000u16 {
            if let Some(alert) = d.observe(attempt(ip(1), port, false, T0 + i64::from(port))) {
                sweeps += u32::from(alert.port_sweep.is_some());
                scanners += u32::from(alert.scanner.is_some());
            }
        }
        assert_eq!((sweeps, scanners), (1, 1));
    }

    #[test]
    fn extreme_and_backward_times_do_not_panic_or_suppress() {
        let mut d = ScanDetector::new();
        for (i, at) in [i64::MAX, i64::MIN, 0, -1, i64::MAX - 1, i64::MIN + 1].into_iter().enumerate() {
            d.observe(attempt(ip(1), i as u16, i % 2 == 0, at));
            d.observe(Attempt {
                remote: ip(1),
                remote_port: u16::MAX,
                local_port: u16::MAX,
                protocol: u8::MAX,
                accepted: false,
                at_utc_ms: at,
            });
        }
        assert!(d.status(&ip(1)).is_some());

        // The clock steps back by a day after an alert: the hold-off is treated as over.
        let mut d = ScanDetector::new();
        assert_eq!(neutral_ports(&mut d, ip(2), 1000, 15, T0, 1).len(), 1);
        let yesterday = T0 - 86_400_000;
        assert_eq!(neutral_ports(&mut d, ip(2), 2000, 15, yesterday, 1).len(), 1);
        // From then on the hold-off counts from the new alert.
        assert!(neutral_ports(&mut d, ip(2), 3000, 15, yesterday + 1000, 1).is_empty());

        // The clock steps back during a benign pause: the pause is treated as over.
        let mut d = ScanDetector::new();
        for port in 1..=4u16 {
            d.observe(attempt(ip(3), port, true, T0));
        }
        assert!(d.status(&ip(3)).unwrap().benign_since_utc_ms.is_some());
        d.observe(attempt(ip(3), 50, false, yesterday));
        let status = d.status(&ip(3)).unwrap();
        assert_eq!(status.benign_since_utc_ms, None);
        assert_eq!(status.failed, 1);
    }

    #[test]
    fn same_input_gives_the_same_alerts() {
        let run = || {
            let mut d = ScanDetector::with_allowlist([ip(200)]).unwrap();
            let mut out = Vec::new();
            for step in 0..5000u32 {
                let remote = ip((step % 7) as u8 + if step % 11 == 0 { 193 } else { 0 });
                let port = ((step * 37) % 211) as u16;
                let a = Attempt {
                    remote,
                    remote_port: SCANNER_PORT,
                    local_port: port,
                    protocol: if step % 3 == 0 { UDP } else { TCP },
                    accepted: step % 5 < 2,
                    at_utc_ms: T0 + i64::from(step) * 700,
                };
                out.extend(d.observe(a));
            }
            (out, d.stats())
        };
        let (a, stats_a) = run();
        let (b, stats_b) = run();
        assert!(!a.is_empty());
        assert_eq!(a, b);
        assert_eq!(stats_a, stats_b);
    }

    #[test]
    fn alert_json_shape() {
        let alert = ScanAlert {
            remote: ip(1),
            at_utc_ms: T0,
            port_sweep: Some(PortSweep { ports: 15, window_ms: 900 }),
            scanner: None,
        };
        let json = serde_json::to_value(alert).unwrap();
        assert_eq!(json["remote"], "203.0.113.1");
        assert_eq!(json["port_sweep"]["ports"], 15);
        assert!(json["scanner"].is_null());
        let back: ScanAlert = serde_json::from_value(json).unwrap();
        assert_eq!(back, alert);
    }

    // ---- reply shape ----

    #[test]
    fn reply_shape_constants() {
        assert_eq!(WELL_KNOWN_PORT_LAST, 1023);
        assert_eq!(REPLY_SOURCE_PORTS_HIGH, [3478, 5349, 19302]);
        assert_eq!(DYNAMIC_PORT_FIRST, 49_152);
        // The numbers the module documentation gives for the price.
        assert_eq!(u32::from(u16::MAX) - u32::from(DYNAMIC_PORT_FIRST) + 1, 16_384);
        assert_eq!(DYNAMIC_PORT_FIRST - 1, 49_151);
    }

    #[test]
    fn reply_shape_remote_port_edges() {
        for protocol in [TCP, UDP] {
            assert!(!is_reply_shaped(protocol, 0, 50_000), "port 0 is unknown, not a service port");
            assert!(is_reply_shaped(protocol, 1, 50_000));
            assert!(is_reply_shaped(protocol, 53, 50_000));
            assert!(is_reply_shaped(protocol, 443, 50_000));
            assert!(is_reply_shaped(protocol, 1023, 50_000));
            assert!(!is_reply_shaped(protocol, 1024, 50_000));
            for high in REPLY_SOURCE_PORTS_HIGH {
                assert!(is_reply_shaped(protocol, high, 50_000), "{high}");
                assert!(!is_reply_shaped(protocol, high - 1, 50_000), "{}", high - 1);
                assert!(!is_reply_shaped(protocol, high + 1, 50_000), "{}", high + 1);
            }
            assert!(!is_reply_shaped(protocol, 49_152, 50_000));
            assert!(!is_reply_shaped(protocol, u16::MAX, 50_000));
        }
    }

    #[test]
    fn reply_shape_local_port_edges() {
        for protocol in [TCP, UDP] {
            assert!(!is_reply_shaped(protocol, 53, 0));
            assert!(!is_reply_shaped(protocol, 53, 445));
            assert!(!is_reply_shaped(protocol, 53, 49_151), "the last port below the dynamic range");
            assert!(is_reply_shaped(protocol, 53, 49_152), "the first port of the dynamic range");
            assert!(is_reply_shaped(protocol, 53, u16::MAX));
        }
    }

    #[test]
    fn reply_shape_needs_tcp_or_udp() {
        for protocol in (0..=u8::MAX).filter(|p| *p != TCP && *p != UDP) {
            assert!(!is_reply_shaped(protocol, 53, 50_000), "protocol {protocol}");
            assert!(!is_reply_shaped(protocol, 3478, u16::MAX), "protocol {protocol}");
        }
        assert!(is_reply_shaped(TCP, 443, 60_000) && is_reply_shaped(UDP, 123, 60_000));
    }

    #[test]
    fn the_attempt_answers_with_its_own_fields_and_the_detector_applies_no_rule() {
        let reply = Attempt {
            remote: ip(1),
            remote_port: 53,
            local_port: 50_000,
            protocol: UDP,
            accepted: false,
            at_utc_ms: T0,
        };
        assert!(reply.is_reply_shaped());
        assert!(!Attempt { remote_port: 0, ..reply }.is_reply_shaped());
        assert!(!Attempt { local_port: 445, ..reply }.is_reply_shaped());
        assert!(!Attempt { protocol: 1, ..reply }.is_reply_shaped());

        // The detector counts what it is given: four late answers of a
        // resolver on four ephemeral ports make a scanner verdict. Skipping
        // them is the caller's step.
        let mut d = ScanDetector::new();
        let alerts: Vec<ScanAlert> = (0..4u16)
            .filter_map(|n| d.observe(Attempt { local_port: 50_000 + n, at_utc_ms: T0 + i64::from(n), ..reply }))
            .collect();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].scanner.map(|s| s.failed), Some(4));
    }

    #[test]
    fn the_remote_port_of_an_attempt_is_zero_unless_reported_for_tcp_or_udp() {
        assert_eq!(transport_port(TCP, Some(443)), 443);
        assert_eq!(transport_port(UDP, Some(53)), 53);
        assert_eq!(transport_port(TCP, None), 0);
        assert_eq!(transport_port(1, Some(3)), 0, "ICMP has no ports");
        assert_eq!(transport_port(58, Some(53)), 0);

        // From a record: the reported port for TCP and UDP, 0 otherwise.
        let record = |protocol: u8, remote_port: Option<u16>| {
            edited(inbound(Some("203.0.113.7"), Some(50_001), T0), |kind| {
                if let ObservationKind::NetworkAttempt { protocol: p, remote_port: r, .. } = kind {
                    *p = Some(protocol);
                    *r = remote_port;
                }
            })
        };
        let attempt = Attempt::from_observation(&record(UDP, Some(53))).unwrap();
        assert_eq!(attempt.remote_port, 53);
        assert!(attempt.is_reply_shaped());
        assert_eq!(Attempt::from_observation(&record(TCP, None)).unwrap().remote_port, 0);
        assert_eq!(Attempt::from_observation(&record(1, Some(53))).unwrap().remote_port, 0);
    }

    #[test]
    fn attempt_json_written_before_the_remote_port_reads_as_port_zero() {
        let old =
            r#"{"remote":"203.0.113.7","local_port":445,"protocol":6,"accepted":false,"at_utc_ms":1796515200000}"#;
        let attempt: Attempt = serde_json::from_str(old).unwrap();
        assert_eq!(
            attempt,
            Attempt { remote: ip(7), remote_port: 0, local_port: 445, protocol: TCP, accepted: false, at_utc_ms: T0 }
        );
        let json = serde_json::to_value(Attempt { remote_port: 53, ..attempt }).unwrap();
        assert_eq!(json["remote_port"], 53);
    }

    // ---- from a network record ----

    /// An inbound TCP attempt from `remote` to `local_port` as the platform
    /// reports it, refused.
    fn inbound(remote: Option<&str>, local_port: Option<u16>, at: i64) -> Observation {
        Observation {
            at: r13_model::Timestamp::new(at, 0),
            source: r13_model::SourceId::Wfp,
            evidence: r13_model::Evidence::Observed,
            kind: ObservationKind::NetworkAttempt {
                process: None,
                image: None,
                direction: Some(NetDirection::Inbound),
                protocol: Some(TCP),
                remote_address: remote.map(str::to_string),
                remote_port: Some(50_000),
                local_port,
                blocked: true,
                existing_connection: false,
            },
        }
    }

    /// A change to the fields of a `NetworkAttempt`.
    type KindEdit = fn(&mut ObservationKind);

    /// `observation` with its `NetworkAttempt` fields changed by `edit`.
    fn edited(mut observation: Observation, edit: impl FnOnce(&mut ObservationKind)) -> Observation {
        edit(&mut observation.kind);
        observation
    }

    #[test]
    fn a_complete_inbound_record_becomes_an_attempt() {
        let record = inbound(Some("203.0.113.7"), Some(445), T0);
        assert_eq!(
            Attempt::from_observation(&record),
            Ok(Attempt {
                remote: ip(7),
                remote_port: 50_000,
                local_port: 445,
                protocol: TCP,
                accepted: false,
                at_utc_ms: T0
            })
        );
        // `accepted` is "the platform let it through".
        let let_through = edited(record, |kind| {
            if let ObservationKind::NetworkAttempt { blocked, protocol, .. } = kind {
                *blocked = false;
                *protocol = Some(UDP);
            }
        });
        let attempt = Attempt::from_observation(&let_through).unwrap();
        assert!(attempt.accepted);
        assert_eq!(attempt.protocol, UDP);

        // Address forms the platform may use.
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        for (text, expected) in [
            (" 203.0.113.7 ", ip(7)),
            ("fe80::1", v6),
            ("fe80::1%12", v6),
            ("[fe80::1]", v6),
            ("[fe80::1%eth0]", v6),
            ("::ffff:203.0.113.7", IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped())),
        ] {
            let attempt = Attempt::from_observation(&inbound(Some(text), Some(1), T0)).unwrap();
            assert_eq!(attempt.remote, expected, "{text:?}");
        }
    }

    #[test]
    fn records_that_are_not_usable_inbound_attempts_are_refused_with_their_reason() {
        let base = inbound(Some("203.0.113.7"), Some(445), T0);
        let set = |edit: KindEdit| Attempt::from_observation(&edited(base.clone(), edit));
        let not_network = Observation {
            kind: ObservationKind::ProcessExited { process: r13_model::ProcessKey::new(4, 1), exit_code: None },
            ..base.clone()
        };
        assert_eq!(Attempt::from_observation(&not_network), Err(NotAnAttempt::NotNetwork));
        let cases: [(KindEdit, NotAnAttempt); 8] = [
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { existing_connection, .. } = k {
                        *existing_connection = true;
                    }
                },
                NotAnAttempt::ExistingConnection,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { direction, .. } = k {
                        *direction = Some(NetDirection::Outbound);
                    }
                },
                NotAnAttempt::NotInbound,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { direction, .. } = k {
                        *direction = None;
                    }
                },
                NotAnAttempt::NotInbound,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { remote_address, .. } = k {
                        *remote_address = None;
                    }
                },
                NotAnAttempt::NoRemoteAddress,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { remote_address, .. } = k {
                        *remote_address = Some("gateway.local".into());
                    }
                },
                NotAnAttempt::BadRemoteAddress,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { remote_address, .. } = k {
                        *remote_address = Some("203.0.113.7%3".into());
                    }
                },
                NotAnAttempt::BadRemoteAddress,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { local_port, .. } = k {
                        *local_port = None;
                    }
                },
                NotAnAttempt::NoLocalPort,
            ),
            (
                |k| {
                    if let ObservationKind::NetworkAttempt { protocol, .. } = k {
                        *protocol = None;
                    }
                },
                NotAnAttempt::NoProtocol,
            ),
        ];
        for (edit, why) in cases {
            assert_eq!(set(edit), Err(why));
            assert!(!why.to_string().is_empty());
        }
        // The first rule that applies decides: an outbound record without an
        // address is "not inbound", not "incomplete".
        assert_eq!(
            set(|k| {
                if let ObservationKind::NetworkAttempt { direction, remote_address, .. } = k {
                    *direction = None;
                    *remote_address = None;
                }
            }),
            Err(NotAnAttempt::NotInbound)
        );
        assert!(NotAnAttempt::NoRemoteAddress.is_incomplete_attempt());
        assert!(!NotAnAttempt::NotInbound.is_incomplete_attempt());
    }

    #[test]
    fn attempts_without_a_remote_address_are_ignored_by_the_detector() {
        let mut d = ScanDetector::new();
        // Forty inbound attempts to forty ports without an address: no
        // remote, no alert, nothing tracked; only the counter moves.
        for port in 0..40u16 {
            assert_eq!(
                d.observe_record(&inbound(None, Some(port), T0 + i64::from(port))),
                Err(NotAnAttempt::NoRemoteAddress)
            );
        }
        assert_eq!(d.stats().tracked_remotes, 0);
        assert_eq!(d.stats().incomplete_attempts, 40);
        assert_eq!(d.stats().ignored_attempts, 0, "not counted as a loopback or broadcast source");

        // Records that are no inbound attempts are not counted as incomplete.
        let outbound = edited(inbound(Some("203.0.113.7"), Some(1), T0), |kind| {
            if let ObservationKind::NetworkAttempt { direction, .. } = kind {
                *direction = Some(NetDirection::Outbound);
            }
        });
        assert_eq!(d.observe_record(&outbound), Err(NotAnAttempt::NotInbound));
        assert_eq!(d.stats().incomplete_attempts, 40);

        // A real scan interleaved with address-less records is detected as
        // if the address-less records were not there.
        let mut alerts = Vec::new();
        for port in 1..=4u16 {
            let at = T0 + 1_000 + i64::from(port);
            assert!(d.observe_record(&inbound(None, Some(port), at)).is_err());
            alerts.extend(d.observe_record(&inbound(Some("203.0.113.9"), Some(port), at)).unwrap());
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].remote, ip(9));
        assert_eq!(alerts[0].scanner.map(|s| (s.failed, s.succeeded)), Some((4, 0)));
        assert_eq!(d.stats().tracked_remotes, 1);
        assert_eq!(d.stats().incomplete_attempts, 44);
    }

    // ---- to a journal record ----

    fn alert_from(remote: IpAddr, port_sweep: Option<PortSweep>, scanner: Option<Scanner>) -> ScanAlert {
        ScanAlert { remote, at_utc_ms: T0, port_sweep, scanner }
    }

    fn scanner_finding(likelihood_ratio: f64) -> Scanner {
        Scanner { likelihood_ratio, failed: 4, succeeded: 0, span_ms: 1_500 }
    }

    /// The `protocols` and `local_ports` of a `PortScan` kind.
    fn lists(kind: &ObservationKind) -> (Vec<u8>, Vec<u16>) {
        match kind {
            ObservationKind::PortScan { protocols, local_ports, .. } => (protocols.clone(), local_ports.clone()),
            other => panic!("not a port scan: {other:?}"),
        }
    }

    #[test]
    fn an_alert_becomes_a_port_scan_record() {
        let mut d = ScanDetector::new();
        let remote = ip(9);
        assert!(
            d.observe(Attempt {
                remote,
                remote_port: SCANNER_PORT,
                local_port: 137,
                protocol: UDP,
                accepted: false,
                at_utc_ms: T0
            })
            .is_none()
        );
        assert!(d.observe(attempt(remote, 3389, false, T0 + 1)).is_none());
        assert!(d.observe(attempt(remote, 22, false, T0 + 2)).is_none());
        // The same port again is one remembered pair.
        assert!(d.observe(attempt(remote, 22, false, T0 + 3)).is_none());
        let alert = d.observe(attempt(remote, 445, false, T0 + 4)).expect("four refused first contacts");

        let record = d.port_scan(&alert, Timestamp::new(alert.at_utc_ms, 7));
        assert_eq!(record.at, Timestamp::new(T0 + 4, 7));
        assert_eq!(record.source, SourceId::WfpInbound);
        assert_eq!(record.evidence, Evidence::Derived);
        assert_eq!(
            record.kind,
            ObservationKind::PortScan {
                remote_address: "203.0.113.9".to_string(),
                scope: NetScope::Internet,
                protocols: vec![TCP, UDP],
                local_ports: vec![22, 137, 445, 3389],
                port_sweep: None,
                scanner: Some(ScannerFinding { failed: 4, succeeded: 0, span_ms: 4 }),
            }
        );
        assert_eq!(record.kind.capability(), Some(r13_model::Capability::Net));
        assert_eq!(record.kind.subject(), None);
    }

    #[test]
    fn remembered_ports_are_the_sorted_port_memory() {
        let mut d = ScanDetector::new();
        let remote = ip(5);
        assert!(d.remembered_ports(&remote).is_empty(), "an untracked remote has no memory");
        for (protocol, port) in [(UDP, 53), (TCP, 443), (TCP, 22), (UDP, 53)] {
            d.observe(Attempt {
                remote,
                remote_port: SCANNER_PORT,
                local_port: port,
                protocol,
                accepted: true,
                at_utc_ms: T0,
            });
        }
        assert_eq!(d.remembered_ports(&remote), vec![(TCP, 22), (TCP, 443), (UDP, 53)]);
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped());
        assert_eq!(d.remembered_ports(&mapped), d.remembered_ports(&remote), "one source");
        assert_eq!(d.status(&remote).map(|s| s.remembered_ports), Some(3));
    }

    #[test]
    fn the_lists_are_distinct_ascending_and_hold_the_lowest_values_up_to_the_caps() {
        // Six protocols and forty ports, unsorted, with repeats and with the
        // same port under two protocols.
        let protocols: [u8; 6] = [132, 17, 58, 6, 1, 33];
        let mut memory = Vec::new();
        for (i, port) in (0..40u16).rev().map(|n| 1000 + n * 7).enumerate() {
            let protocol = protocols[i % protocols.len()];
            memory.push((protocol, port));
            memory.push((protocol, port));
            memory.push((if protocol == TCP { UDP } else { TCP }, port));
        }
        let kind = port_scan_kind(&alert_from(ip(1), None, Some(scanner_finding(256.0))), &memory);
        let (listed_protocols, listed_ports) = lists(&kind);
        assert_eq!(listed_protocols, vec![1, 6, 17, 33]);
        assert_eq!(listed_ports.len(), MAX_SCAN_PORTS_LISTED);
        assert_eq!(listed_ports, (0..32u16).map(|n| 1000 + n * 7).collect::<Vec<_>>());
    }

    #[test]
    fn at_the_caps_nothing_is_dropped_and_one_above_drops_the_largest() {
        let alert = alert_from(ip(1), Some(PortSweep { ports: 32, window_ms: 1_000 }), None);

        let exactly: Vec<(u8, u16)> =
            (0..32u16).map(|port| (TCP, 65_535 - port)).chain([(1, 9), (17, 9), (58, 9)]).collect();
        let (protocols, ports) = lists(&port_scan_kind(&alert, &exactly));
        assert_eq!(protocols, vec![1, 6, 17, 58], "four protocols are all listed");
        assert_eq!(ports.len(), MAX_SCAN_PORTS_LISTED, "port 9 and 31 of the high ports");
        assert_eq!(ports.first(), Some(&9));
        assert_eq!(ports.last(), Some(&65_534), "the largest of 33 distinct ports is dropped");

        let (protocols, ports) = lists(&port_scan_kind(&alert, &[(255, 1), (0, 2), (6, 3), (17, 4), (58, 5)]));
        assert_eq!(protocols, vec![0, 6, 17, 58], "protocol 255 is the fifth and the largest");
        assert_eq!(ports, vec![1, 2, 3, 4, 5]);

        let full_range: Vec<(u8, u16)> = (0..=u16::MAX).map(|port| (TCP, u16::MAX - port)).collect();
        let (_, ports) = lists(&port_scan_kind(&alert, &full_range));
        assert_eq!(ports, (0..32u16).collect::<Vec<_>>());
    }

    #[test]
    fn an_empty_memory_gives_empty_lists_and_keeps_the_findings() {
        let mut d = ScanDetector::new();
        let remote = ip(3);
        let mut alert = None;
        for port in 1..=4u16 {
            alert = alert.or(d.observe(attempt(remote, port, false, T0 + i64::from(port))));
        }
        let alert = alert.expect("four refused first contacts");
        assert!(d.forget(&remote));
        let record = d.port_scan(&alert, Timestamp::new(alert.at_utc_ms, 0));
        let ObservationKind::PortScan { protocols, local_ports, scanner, .. } = &record.kind else {
            panic!("not a port scan: {:?}", record.kind);
        };
        assert!(protocols.is_empty());
        assert!(local_ports.is_empty());
        assert_eq!(*scanner, Some(ScannerFinding { failed: 4, succeeded: 0, span_ms: 3 }));
    }

    #[test]
    fn the_address_is_canonical_text_and_decides_the_scope() {
        let cases: [(IpAddr, &str, NetScope); 5] = [
            (IpAddr::V6(Ipv4Addr::new(192, 168, 1, 20).to_ipv6_mapped()), "192.168.1.20", NetScope::Lan),
            (IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped()), "203.0.113.7", NetScope::Internet),
            (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), "fe80::1", NetScope::Lan),
            (IpAddr::V6(Ipv6Addr::new(0xFD00, 0xAB, 0, 0, 0, 0, 0, 0x10)), "fd00:ab::10", NetScope::Lan),
            (IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)), "2001:db8::7", NetScope::Internet),
        ];
        for (remote, text, scope) in cases {
            let kind = port_scan_kind(&alert_from(remote, None, Some(scanner_finding(256.0))), &[(TCP, 22)]);
            let ObservationKind::PortScan { remote_address, scope: found, .. } = &kind else {
                panic!("not a port scan: {kind:?}");
            };
            assert_eq!(remote_address, text);
            assert_eq!(*found, scope, "{text}");
        }
    }

    #[test]
    fn both_findings_are_copied_and_the_likelihood_ratio_is_not() {
        let alert = alert_from(
            ip(2),
            Some(PortSweep { ports: 15, window_ms: 14_000 }),
            Some(Scanner { likelihood_ratio: 256.000_000_000_000_2, failed: 5, succeeded: 1, span_ms: 499 }),
        );
        let kind = port_scan_kind(&alert, &[(TCP, 22)]);
        let ObservationKind::PortScan { port_sweep, scanner, .. } = &kind else {
            panic!("not a port scan: {kind:?}");
        };
        assert_eq!(*port_sweep, Some(PortSweepFinding { ports: 15, window_ms: 14_000 }));
        assert_eq!(*scanner, Some(ScannerFinding { failed: 5, succeeded: 1, span_ms: 499 }));
        let json = serde_json::to_string(&kind).unwrap();
        assert!(!json.contains("likelihood"), "{json}");
        assert!(!json.replace("203.0.113.2", "").contains('.'), "no floating-point number: {json}");

        // Equal inputs give equal records: the conversion is pure.
        assert_eq!(port_scan_kind(&alert, &[(TCP, 22)]), kind);
    }
}
