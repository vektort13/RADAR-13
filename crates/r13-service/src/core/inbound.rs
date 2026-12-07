//! Inbound packets that filters other than RADAR-13's own dropped (source
//! `wfp_inbound`): port-scan detection, the rate caps of scan records, the
//! summary of every minute, the gateway allowlist, and the source's health.
//!
//! # What arrives
//!
//! The runtime classifies every net-event drop by origin
//! (`r13_wfp::DropClassifier`). Drops by RADAR-13's own filters become
//! `NetworkAttempt` observations of source `wfp` as before. Of the others,
//! only unicast packets that another machine sent to this one
//! (`r13_wfp::NetDrop::inbound_unicast_remote`: direction inbound, not
//! loopback, remote and local address unicast) reach the core, in batches:
//! `Sensor { WfpInbound, InboundDrops { drops } }`, one [`InboundDrop`] per
//! packet with its time, canonical remote address, remote port, protocol,
//! local port and the kind of filter ([`InboundFilter`]). Outbound drops of other filters
//! are only counted by the runtime (standard output at stop); they are not
//! journaled. No drop of this source is ever journaled one by one.
//!
//! # One batch (`Core::on_inbound_drops`)
//!
//! 1. The health monitor notes one event of `wfp_inbound`.
//! 2. For every drop, in order:
//!    1. A remote that is loopback, unspecified, multicast or the IPv4
//!       limited broadcast is not counted ([`InboundStats::not_remote`];
//!       the runtime never sends one).
//!    2. **Reply shape** (since model v4b). The drop is *reply-shaped* when
//!       it has a protocol and a local port and
//!       `r13_analytics::scan::is_reply_shaped(protocol, remote port, local
//!       port)` holds: TCP or UDP, a remote port from 1 to 1023 or one of
//!       3478, 5349, 19302, and a local port from 49152 to 65535 (an
//!       unreported remote port counts as 0, which is never reply-shaped).
//!       See *Reply-shaped drops* below.
//!    3. **Minute summary.** The drop's minute is `floor(at / 60 000)`
//!       ([`INBOUND_SUMMARY_MS`]) of its event time. The drop is *late*, and
//!       counted in no summary ([`InboundStats::late_drops`]), when its
//!       minute already has a summary (one of the last
//!       [`MAX_CLOSED_MINUTES`] = 1 440 minutes summarised, see *Minute
//!       summaries*), or when all [`MAX_OPEN_MINUTES`] = 3 open minutes are
//!       newer than it. Otherwise the minute's counters grow: `drops`,
//!       `lan_drops` or `internet_drops` by `NetScope::of` the remote,
//!       `scan_prevention_drops` or `firewall_drops` by the filter,
//!       `reply_shaped_drops` for a reply-shaped drop (a subset: the drop is
//!       still counted by the other counters), and the
//!       remote joins the minute's set of distinct remotes (at most
//!       [`MAX_SUMMARY_REMOTES`] = 65 535 addresses kept; the count then
//!       saturates at that value). A drop of a fourth, newer minute while
//!       three are open closes the oldest open one first (summarised early,
//!       [`InboundStats::early_summaries`]).
//!    4. **Detection.** A drop without protocol or local port is not fed
//!       ([`InboundStats::incomplete`]). A reply-shaped drop is not fed
//!       either ([`InboundStats::reply_shaped`], late ones included): neither
//!       the sliding window nor the random walk of the detector sees it. Any
//!       other drop is fed to the port-scan detector
//!       (`r13_analytics::scan::ScanDetector`) as an attempt that was not
//!       accepted, at the drop's time, with its remote port (0 when not
//!       reported or not TCP or UDP).
//!    5. **An alert** becomes a `PortScan` observation
//!       (`ScanDetector::port_scan` right after the alert: source
//!       `wfp_inbound`, evidence `derived`, the drop's time) if the rate cap
//!       of its scope admits it (*Rate caps*), otherwise it is counted as
//!       `suppressed_alerts` of the drop's minute (or
//!       [`InboundStats::suppressed_late`] for a late drop).
//!    6. **The record** goes to the journal. If the journal refuses it, the
//!       alert is withdrawn (`ScanDetector::withdraw`: the detector's
//!       hold-offs and walk are put back as they were before the alert) and
//!       the token the cap spent on it comes back
//!       ([`InboundStats::scans_lost`]): a record that was not stored must not
//!       silence the next one for ten minutes.
//!
//! # Reply-shaped drops (since model v4b)
//!
//! The port-scanning prevention filter silently drops TCP and UDP packets
//! from other machines for which no socket exists (packets this computer
//! sends to its own closed ports are answered instead: in the lab, probes to
//! closed ports on loopback and on the computer's own addresses got a TCP
//! reset or an ICMP "port unreachable" and caused no such drop). Firewall
//! rules drop packets to a local endpoint that no rule allows (every
//! firewall-rule drop measured named an application, so a socket existed).
//! Among both are late replies to this computer's own conversations: a DNS
//! answer from port 53, an NTP answer from 123, a TCP reset or segment from
//! 443, a STUN answer from 3478, arriving after the firewall's state for the
//! exchange expired (a firewall rule drops it at the socket) or after the
//! local socket closed (the port-scanning prevention drops it), always at
//! one of the ephemeral local ports Windows hands out (49152 to 65535 by
//! default). Fed to the detector, a busy resolver that answers late on four
//! such ports is a "scanner".
//!
//! Measured on build 26200.9974 in the `r13-wfp` lab example
//! `wfp_inbound_watch` (result `lab/results/26200.9974/wfp-inbound-watch.json`,
//! earlier watches under `earlier_bit_on_runs`), which fed the same live
//! drops to the detector without and with the rule; **the service itself
//! has not run live with the rule** (its routing is covered by unit and
//! scenario tests). The example counts *eligible* drops only: inbound
//! unicast drops from another machine with protocol and local port, during
//! its passive watch. Before the rule: 17 of the 19 UDP drops of the
//! port-scanning prevention in a 300 s watch came from port 53, and in a
//! 180 s watch one of the 4 alerting remotes had only eligible drops from
//! well-known source ports to dynamic local ports. With it, in a later 300 s
//! watch: 21 of 152 eligible drops were reply-shaped (16 dropped by the
//! port-scanning prevention, 5 by a firewall rule); for one remote every
//! eligible drop was, and the rule removed its alert, one of 5. That matches
//! late DNS answers but was not verified: only port classes were recorded.
//! In the latest 300 s watch (the file's own run) 64 of 361 eligible drops
//! were reply-shaped and the rule removed 1 of 10 alerts; 5 of the 8
//! remotes that still alerted sent TCP from well-known source ports to
//! registered local ports: the shape of probes that use a service port as
//! their source port, which the rule still feeds below 49152 (not verified
//! either).
//!
//! So a reply-shaped drop is counted (in `drops`, its scope, its filter and
//! `reply_shaped_drops` of its minute) and never fed. The rule and its
//! constants are in `r13_analytics::scan` (*Reply-shaped drops*); the price:
//!
//! * a scanner that sends from a source port on the rule's list (1 to 1023,
//!   3478, 5349 or 19302; for example `--source-port 53`) **and** probes
//!   only ports 49152 to 65535 is not reported: 16 384 of the 65 535 ports.
//!   Probes of the ports below 49152, where fixed services listen, are fed
//!   whatever their source port, and so are probes from a source port not on
//!   the list;
//! * late replies the rule does not recognise are still fed, and four from
//!   one remote make it a "scanner": a late reply to a local port below
//!   49152 (a program that binds a fixed low local port for outbound
//!   traffic, rare), and a late reply from a server whose port is not on the
//!   list (for example a VPN endpoint on 4500 or 51820, a push service on
//!   5223, a game server) to an ephemeral port;
//! * the rule uses the default dynamic range; a range changed with
//!   `netsh int ipv4|ipv6 set dynamicport` is not read;
//! * nothing checks that this computer really talked to that remote: the
//!   rule looks at one packet.
//!
//! Nothing else changes: the rate caps, the gateway allowlist, the health of
//! the source and `ctl scan-events` are as described here.
//!
//! # Rate caps ([`ScanRateCap`])
//!
//! At most [`INTERNET_SCANS_PER_HOUR`] = 60 `PortScan` records of scope
//! `internet` and at most [`LAN_SCANS_PER_HOUR`] = 120 of scope `lan` in any
//! window of [`SCAN_TOKEN_RETURN_MS`] = one hour; the two caps are separate,
//! so scans from the internet never use up the budget of the local network.
//! Each cap is a token bucket in which every spent token comes back exactly
//! one hour after it was spent (a log of at most `limit` spend times on the
//! monotonic clock, so a step of the wall clock does not refill it). A bucket
//! that refills at a steady rate instead would admit up to twice the limit in
//! one window (the saved-up tokens plus the refilled ones).
//!
//! Why a cap for `internet`: a public address is scanned all the time; the
//! records are kept as history (level `info`) and must not flood the
//! journal. Why a cap for `lan` (a deviation from model v4, which leaves
//! `lan` scans limited only by the detector's hold-off): the hold-off is per
//! remote address, and a source that rotates addresses (trivial inside an
//! IPv6 /64, or with forged source addresses on the local link) is a new
//! remote each time, so without a cap one device could write an unbounded
//! number of `suspicious` records. 120 an hour is ten times what one remote
//! can cause with both findings (2 every 10 minutes).
//!
//! # Minute summaries
//!
//! A minute is summarised by the tick once `now >= to + `[`SUMMARY_GRACE_MS`]
//! (5 s: net events arrive about one second late, 1.02 s at most in the lab),
//! as one `InboundSummary` observation (source `wfp_inbound`, evidence
//! `observed`, risk `info`, at the time it is written), and at shutdown for
//! every open minute. A minute without a counted drop has no record. The
//! last minute of a run is summarised at shutdown although it may not be
//! over: the record still names the whole minute; the coverage of
//! `wfp_inbound` shows when the service stopped.
//!
//! One record per minute: the minutes summarised are remembered (the last
//! [`MAX_CLOSED_MINUTES`] = 1 440, one day of busy minutes, oldest
//! forgotten first), and a drop of such a minute is late. At start the core
//! takes them from the journal (`super::rebuild`), so a restart within a
//! minute does not write a second record for the minute summarised at
//! shutdown; the drops of the rest of that minute are late instead. Only
//! summarised minutes are late: a step of the wall clock forwards and back
//! does not silence the minutes in between, and a minute that had no drop
//! gets its record when a delayed drop for it arrives. What this does NOT
//! give: a minute summarised more than 1 440 summaries ago gets a second
//! record if a drop for it still arrives (a backward step of the clock by
//! more than a day of busy minutes).
//!
//! # Gateway allowlist (`Core::on_gateways`)
//!
//! `Input::Gateways { addresses }` is the complete set of next hops of the
//! default routes, read by the runtime (`GetIpForwardTable2`) at start and
//! every 5 minutes. The core keeps at most [`MAX_GATEWAYS`] =
//! `MAX_ALLOWLIST` = 256 of them (the lowest canonical addresses; the rest
//! are counted in [`InboundStats::gateways_ignored`]) and makes the
//! detector's allowlist equal to that set: removed gateways are disallowed,
//! new ones allowed (allowing an address also forgets what the detector
//! tracked about it). A gateway forwards every scan from outside, and talks
//! to the computer on many ports itself (DNS, DHCP, UPnP); without the
//! allowlist it would be reported as a scanner. What this hides: a scan
//! *by* the gateway itself, or by anything that uses its address.
//!
//! # Health of `wfp_inbound`
//!
//! The runtime subscribes this source together with `wfp` (one net-event
//! subscription feeds both) and reports its failures with the same reason.
//! It reads the engine's net-event keywords at the start of every run and
//! with every collection check (every 10 s) and sends them
//! (`Sensor { WfpInbound, NetEventKeywords }`); a `ctl scan-events` request
//! does too ([`super::settings`]). While bit `0x20` is clear, the source
//! carries the partial flag `wfp.scan_events_off`:
//!
//! | subscription | bit `0x20` | state |
//! |---|---|---|
//! | live | set | `working` (`ok`) |
//! | live | clear | `partial` (`wfp.scan_events_off`) |
//! | down | any | `unavailable` with the reason of the WFP source |
//!
//! `partial`, not `unavailable`, without the bit: measured on build
//! 26200.9974 (`lab/results/26200.9974/wfp-inbound-watch.json`, see
//! `r13_wfp::options`), drops by firewall rules are reported with the
//! keywords as found (13 to 26 per 120 s watch); only the drops of the
//! port-scanning prevention filter need the bit.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | open minutes | [`MAX_OPEN_MINUTES`] = 3 | the oldest is summarised early |
//! | summarised minutes remembered | [`MAX_CLOSED_MINUTES`] = 1 440 | the oldest is forgotten |
//! | distinct remotes per minute | [`MAX_SUMMARY_REMOTES`] = 65 535 | no more addresses kept; `remotes` saturates |
//! | rate-cap logs | [`INTERNET_SCANS_PER_HOUR`] = 60 and [`LAN_SCANS_PER_HOUR`] = 120 times | further scans of that scope suppressed |
//! | gateways | [`MAX_GATEWAYS`] = 256 | the rest ignored and counted |
//! | detector | `MAX_REMOTES` = 4096 remotes, 1024 ports each | see `r13_analytics::scan` |
//!
//! # What a record does NOT prove
//!
//! See `ObservationKind::PortScan` and `InboundSummary`: an address is not a
//! person or a device, refused ports are not proof of hostile intent,
//! accepted connections are never seen, and RADAR-13 blocked nothing (the
//! packets were dropped by Windows' own filters).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use r13_analytics::scan::{Attempt, MAX_ALLOWLIST, ScanAlert, ScanDetector, transport_port};
use r13_model::{
    Evidence, INBOUND_SUMMARY_MS, MAX_SUMMARY_REMOTES, NetScope, Observation, ObservationKind, SourceId, Timestamp,
};

use super::Core;
use super::io::{Effect, InboundDrop, InboundFilter};
use super::observe::Known;

/// Internet-scope `PortScan` records admitted per window of
/// [`SCAN_TOKEN_RETURN_MS`].
pub const INTERNET_SCANS_PER_HOUR: usize = 60;
/// Lan-scope `PortScan` records admitted per window of
/// [`SCAN_TOKEN_RETURN_MS`] (module documentation, *Rate caps*).
pub const LAN_SCANS_PER_HOUR: usize = 120;
/// How long a spent token of a rate cap stays spent: one hour.
pub const SCAN_TOKEN_RETURN_MS: u64 = 60 * 60 * 1000;
/// A minute is summarised this long after its end.
pub const SUMMARY_GRACE_MS: i64 = 5_000;
/// Most minutes counted at once.
pub const MAX_OPEN_MINUTES: usize = 3;
/// Most summarised minutes remembered, so that none is summarised twice:
/// one day of minutes.
pub const MAX_CLOSED_MINUTES: usize = 1_440;
/// Most gateways put on the detector's allowlist: its own cap.
pub const MAX_GATEWAYS: usize = MAX_ALLOWLIST;

const NS_PER_MS: u64 = 1_000_000;

/// Counters of the inbound path, for diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InboundStats {
    /// Drops taken in (every drop of every batch).
    pub drops: u64,
    /// Drops whose remote was not a unicast address of another machine.
    pub not_remote: u64,
    /// Drops of a minute already summarised (or older than every open
    /// minute at the cap): not in any summary.
    pub late_drops: u64,
    /// Drops without protocol or local port: not fed to the detector.
    pub incomplete: u64,
    /// Reply-shaped drops (module documentation, *Reply-shaped drops*): not
    /// fed to the detector. Late ones included, so this can exceed the sum
    /// of the summaries' `reply_shaped_drops`.
    pub reply_shaped: u64,
    /// `PortScan` records of scope `lan` handed to the journal.
    pub lan_scans: u64,
    /// `PortScan` records of scope `internet` handed to the journal.
    pub internet_scans: u64,
    /// Of the records handed to the journal (both scopes), those it refused:
    /// the alert was withdrawn and the token returned.
    pub scans_lost: u64,
    /// Scans not journaled because the rate cap of their scope was reached.
    pub suppressed: u64,
    /// Of those, suppressed on a late drop (in no summary).
    pub suppressed_late: u64,
    /// `InboundSummary` records handed to the journal.
    pub summaries: u64,
    /// Of those, closed early because [`MAX_OPEN_MINUTES`] were open.
    pub early_summaries: u64,
    /// Gateways beyond [`MAX_GATEWAYS`] (or refused by the detector).
    pub gateways_ignored: u64,
}

/// One rate cap of scan records (module documentation, *Rate caps*).
#[derive(Clone, Debug)]
pub struct ScanRateCap {
    limit: usize,
    spent: VecDeque<u64>,
}

impl Default for ScanRateCap {
    /// The internet cap.
    fn default() -> Self {
        Self::new()
    }
}

impl ScanRateCap {
    /// A full bucket of [`INTERNET_SCANS_PER_HOUR`] tokens.
    pub fn new() -> Self {
        Self::with_limit(INTERNET_SCANS_PER_HOUR)
    }

    /// A full bucket of `limit` tokens.
    pub fn with_limit(limit: usize) -> Self {
        Self { limit, spent: VecDeque::new() }
    }

    /// Whether a record may be journaled at monotonic time `now_ns`; spends
    /// a token if so.
    pub fn admit(&mut self, now_ns: u64) -> bool {
        let window = SCAN_TOKEN_RETURN_MS * NS_PER_MS;
        while self.spent.front().is_some_and(|spent| now_ns.saturating_sub(*spent) >= window) {
            self.spent.pop_front();
        }
        if self.spent.len() >= self.limit {
            return false;
        }
        self.spent.push_back(now_ns);
        true
    }

    /// Gives back the token the last [`admit`](Self::admit) spent at
    /// `now_ns` (its record was not stored). Returns whether there was one.
    pub fn refund(&mut self, now_ns: u64) -> bool {
        if self.spent.back() == Some(&now_ns) {
            self.spent.pop_back();
            return true;
        }
        false
    }

    /// Tokens spent within the last hour.
    pub fn spent(&self) -> usize {
        self.spent.len()
    }

    /// Tokens per hour.
    pub fn limit(&self) -> usize {
        self.limit
    }
}

/// Counters of one minute.
#[derive(Clone, Debug, Default)]
struct Minute {
    drops: u32,
    lan: u32,
    internet: u32,
    scan_prevention: u32,
    firewall: u32,
    suppressed: u32,
    reply_shaped: u32,
    remotes: BTreeSet<IpAddr>,
}

impl Minute {
    fn count(&mut self, drop: &InboundDrop, scope: NetScope, reply_shaped: bool) {
        let add = |counter: &mut u32| *counter = counter.saturating_add(1);
        add(&mut self.drops);
        match scope {
            NetScope::Lan => add(&mut self.lan),
            NetScope::Internet => add(&mut self.internet),
        }
        match drop.filter {
            InboundFilter::PortScanPrevention => add(&mut self.scan_prevention),
            InboundFilter::OtherFilter => add(&mut self.firewall),
        }
        if reply_shaped {
            add(&mut self.reply_shaped);
        }
        if self.remotes.len() < MAX_SUMMARY_REMOTES as usize {
            self.remotes.insert(drop.remote.to_canonical());
        }
    }

    fn kind(&self, from_utc_ms: i64) -> ObservationKind {
        ObservationKind::InboundSummary {
            from_utc_ms,
            to_utc_ms: from_utc_ms.saturating_add(INBOUND_SUMMARY_MS),
            drops: self.drops,
            remotes: u32::try_from(self.remotes.len()).unwrap_or(MAX_SUMMARY_REMOTES).min(MAX_SUMMARY_REMOTES),
            lan_drops: self.lan,
            internet_drops: self.internet,
            scan_prevention_drops: self.scan_prevention,
            firewall_drops: self.firewall,
            suppressed_alerts: self.suppressed,
            reply_shaped_drops: self.reply_shaped,
        }
    }
}

/// The minutes summarised (module documentation, *Minute summaries*): at
/// most [`MAX_CLOSED_MINUTES`], the oldest summarised forgotten first.
#[derive(Clone, Debug, Default)]
struct ClosedMinutes {
    order: VecDeque<i64>,
    set: BTreeSet<i64>,
}

impl ClosedMinutes {
    fn insert(&mut self, from: i64) {
        if !self.set.insert(from) {
            return;
        }
        self.order.push_back(from);
        while self.order.len() > MAX_CLOSED_MINUTES {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }

    fn contains(&self, from: i64) -> bool {
        self.set.contains(&from)
    }
}

/// What the core keeps about the source `wfp_inbound`.
#[derive(Debug)]
pub(super) struct Inbound {
    detector: ScanDetector,
    internet_cap: ScanRateCap,
    lan_cap: ScanRateCap,
    minutes: BTreeMap<i64, Minute>,
    closed: ClosedMinutes,
    gateways: BTreeSet<IpAddr>,
    /// The newest net-event keywords the core knows.
    pub keywords: Option<u32>,
    stats: InboundStats,
}

impl Default for Inbound {
    fn default() -> Self {
        Self {
            detector: ScanDetector::new(),
            internet_cap: ScanRateCap::with_limit(INTERNET_SCANS_PER_HOUR),
            lan_cap: ScanRateCap::with_limit(LAN_SCANS_PER_HOUR),
            minutes: BTreeMap::new(),
            closed: ClosedMinutes::default(),
            gateways: BTreeSet::new(),
            keywords: None,
            stats: InboundStats::default(),
        }
    }
}

/// A `PortScan` to journal, with what to give back if the journal refuses it.
#[derive(Debug)]
struct TakenScan {
    observation: Observation,
    alert: ScanAlert,
    scope: NetScope,
}

/// What one drop produced.
#[derive(Debug, Default)]
struct Taken {
    /// Minutes closed early.
    summaries: Vec<(i64, ObservationKind)>,
    /// A `PortScan` to journal.
    scan: Option<TakenScan>,
}

/// Whether an address can be the source of a unicast packet from another machine.
fn is_remote_unicast(remote: IpAddr) -> bool {
    !(remote.is_loopback()
        || remote.is_unspecified()
        || remote.is_multicast()
        || matches!(remote, IpAddr::V4(v4) if v4.is_broadcast()))
}

impl Inbound {
    /// The state after a start: `summarised` are the minutes the journal
    /// already has a summary of, oldest first (module documentation,
    /// *Minute summaries*); only the newest [`MAX_CLOSED_MINUTES`] are kept.
    pub fn with_closed_minutes(summarised: impl IntoIterator<Item = i64>) -> Self {
        let mut inbound = Self::default();
        for from in summarised {
            inbound.closed.insert(from);
        }
        inbound
    }

    /// Counters.
    pub fn stats(&self) -> InboundStats {
        self.stats
    }

    /// Minutes being counted.
    pub fn open_minutes(&self) -> usize {
        self.minutes.len()
    }

    /// Summarised minutes remembered.
    pub fn closed_minutes(&self) -> usize {
        self.closed.order.len()
    }

    /// The detector.
    pub fn detector(&self) -> &ScanDetector {
        &self.detector
    }

    fn cap(&mut self, scope: NetScope) -> &mut ScanRateCap {
        match scope {
            NetScope::Lan => &mut self.lan_cap,
            NetScope::Internet => &mut self.internet_cap,
        }
    }

    /// Steps 2.1 to 2.5 of *One batch* for one drop, at monotonic time `now_ns`.
    fn take(&mut self, drop: &InboundDrop, now_ns: u64) -> Taken {
        let mut taken = Taken::default();
        self.stats.drops = self.stats.drops.saturating_add(1);
        let remote = drop.remote.to_canonical();
        if !is_remote_unicast(remote) {
            self.stats.not_remote = self.stats.not_remote.saturating_add(1);
            return taken;
        }
        let scope = NetScope::of(remote);
        let attempt = match (drop.protocol, drop.local_port) {
            (Some(protocol), Some(local_port)) => Some(Attempt {
                remote,
                remote_port: transport_port(protocol, drop.remote_port),
                local_port,
                protocol,
                accepted: false,
                at_utc_ms: drop.at.utc_ms,
            }),
            _ => None,
        };
        let reply_shaped = attempt.is_some_and(|attempt| attempt.is_reply_shaped());
        let from = drop.at.utc_ms.div_euclid(INBOUND_SUMMARY_MS).saturating_mul(INBOUND_SUMMARY_MS);
        let mut late = self.closed.contains(from);
        if !late && !self.minutes.contains_key(&from) && self.minutes.len() >= MAX_OPEN_MINUTES {
            match self.minutes.first_key_value().map(|(oldest, _)| *oldest) {
                Some(oldest) if oldest < from => {
                    if let Some(summary) = self.close(oldest) {
                        self.stats.early_summaries = self.stats.early_summaries.saturating_add(1);
                        taken.summaries.push(summary);
                    }
                }
                _ => late = true,
            }
        }
        if late {
            self.stats.late_drops = self.stats.late_drops.saturating_add(1);
        } else {
            self.minutes.entry(from).or_default().count(drop, scope, reply_shaped);
        }

        let Some(attempt) = attempt else {
            self.stats.incomplete = self.stats.incomplete.saturating_add(1);
            return taken;
        };
        if reply_shaped {
            self.stats.reply_shaped = self.stats.reply_shaped.saturating_add(1);
            return taken;
        }
        let Some(alert) = self.detector.observe(attempt) else { return taken };
        let alert_scope = NetScope::of(alert.remote);
        if self.cap(alert_scope).admit(now_ns) {
            let counter = match alert_scope {
                NetScope::Lan => &mut self.stats.lan_scans,
                NetScope::Internet => &mut self.stats.internet_scans,
            };
            *counter = counter.saturating_add(1);
            let observation = self.detector.port_scan(&alert, drop.at);
            taken.scan = Some(TakenScan { observation, alert, scope: alert_scope });
            return taken;
        }
        self.stats.suppressed = self.stats.suppressed.saturating_add(1);
        match self.minutes.get_mut(&from).filter(|_| !late) {
            Some(minute) => minute.suppressed = minute.suppressed.saturating_add(1),
            None => self.stats.suppressed_late = self.stats.suppressed_late.saturating_add(1),
        }
        taken
    }

    /// Step 2.6 of *One batch*: the journal refused the record of `scan`,
    /// which [`take`](Self::take) produced at `now_ns` just before.
    fn lost(&mut self, scan: &TakenScan, now_ns: u64) {
        self.detector.withdraw(&scan.alert);
        self.cap(scan.scope).refund(now_ns);
        self.stats.scans_lost = self.stats.scans_lost.saturating_add(1);
    }

    /// Closes one open minute and returns its summary.
    fn close(&mut self, from: i64) -> Option<(i64, ObservationKind)> {
        let minute = self.minutes.remove(&from)?;
        self.closed.insert(from);
        self.stats.summaries = self.stats.summaries.saturating_add(1);
        Some((from, minute.kind(from)))
    }

    /// Closes every minute that is over by `now_utc_ms` (with the grace), or
    /// every open minute when `all`; oldest first.
    fn due(&mut self, now_utc_ms: i64, all: bool) -> Vec<(i64, ObservationKind)> {
        let due: Vec<i64> = self
            .minutes
            .keys()
            .copied()
            .filter(|from| {
                all || now_utc_ms >= from.saturating_add(INBOUND_SUMMARY_MS).saturating_add(SUMMARY_GRACE_MS)
            })
            .collect();
        due.into_iter().filter_map(|from| self.close(from)).collect()
    }

    /// Makes the allowlist equal to `addresses` (module documentation,
    /// *Gateway allowlist*).
    fn set_gateways(&mut self, addresses: &[IpAddr]) {
        let mut wanted: BTreeSet<IpAddr> = addresses.iter().map(|address| address.to_canonical()).collect();
        while wanted.len() > MAX_GATEWAYS {
            wanted.pop_last();
            self.stats.gateways_ignored = self.stats.gateways_ignored.saturating_add(1);
        }
        for gone in self.gateways.difference(&wanted).copied().collect::<Vec<_>>() {
            self.detector.disallow(&gone);
            self.gateways.remove(&gone);
        }
        for new in wanted.difference(&self.gateways.clone()).copied().collect::<Vec<_>>() {
            if self.detector.allow(new).is_ok() {
                self.gateways.insert(new);
            } else {
                self.stats.gateways_ignored = self.stats.gateways_ignored.saturating_add(1);
            }
        }
    }

    /// The gateways on the allowlist.
    #[cfg(test)]
    pub fn gateways(&self) -> &BTreeSet<IpAddr> {
        &self.gateways
    }
}

impl Core {
    /// One batch (module documentation).
    pub(super) fn on_inbound_drops(&mut self, drops: &[InboundDrop], now: Timestamp, fx: &mut Vec<Effect>) {
        let events = self.monitor.on_event(SourceId::WfpInbound, now);
        self.apply_health(events, now, fx);
        for drop in drops {
            let taken = self.inbound.take(drop, now.mono_ns);
            for (_, kind) in taken.summaries {
                self.journal_summary(kind, now, fx);
            }
            if let Some(scan) = taken.scan
                && !self.commit(scan.observation.clone(), Known::default(), now, fx)
            {
                self.inbound.lost(&scan, now.mono_ns);
            }
        }
    }

    /// Summarises the minutes that are over (`all`: every open minute).
    pub(super) fn flush_inbound(&mut self, now: Timestamp, all: bool, fx: &mut Vec<Effect>) {
        for (_, kind) in self.inbound.due(now.utc_ms, all) {
            self.journal_summary(kind, now, fx);
        }
    }

    /// The default gateways changed (or were read again).
    pub(super) fn on_gateways(&mut self, addresses: &[IpAddr]) {
        self.inbound.set_gateways(addresses);
    }

    fn journal_summary(&mut self, kind: ObservationKind, now: Timestamp, fx: &mut Vec<Effect>) {
        let observation = Observation { at: now, source: SourceId::WfpInbound, evidence: Evidence::Observed, kind };
        self.commit(observation, Known::default(), now, fx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const T0: i64 = 1_796_515_200_000; // a minute boundary

    /// A TCP drop from source port 40 000 (no rule treats it specially).
    fn drop_at(utc_ms: i64, remote: IpAddr, port: u16, filter: InboundFilter) -> InboundDrop {
        InboundDrop {
            at: Timestamp::new(utc_ms, 0),
            remote,
            remote_port: Some(40_000),
            protocol: Some(6),
            local_port: Some(port),
            filter,
        }
    }

    /// A drop of the reply shape: UDP from port 53 to a dynamic local port.
    fn reply_at(utc_ms: i64, remote: IpAddr, port: u16) -> InboundDrop {
        InboundDrop {
            remote_port: Some(53),
            protocol: Some(17),
            ..drop_at(utc_ms, remote, port, InboundFilter::PortScanPrevention)
        }
    }

    fn reply_shaped_drops(kind: &ObservationKind) -> u32 {
        match kind {
            ObservationKind::InboundSummary { reply_shaped_drops, .. } => *reply_shaped_drops,
            other => panic!("{other:?}"),
        }
    }

    fn internet(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
    }

    fn lan(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 7, n))
    }

    fn lan_v6(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n))
    }

    fn summary(kind: &ObservationKind) -> (i64, u32, u32, u32, u32, u32, u32) {
        match kind {
            ObservationKind::InboundSummary {
                from_utc_ms,
                drops,
                remotes,
                lan_drops,
                internet_drops,
                scan_prevention_drops,
                suppressed_alerts,
                ..
            } => (
                *from_utc_ms,
                *drops,
                *remotes,
                *lan_drops,
                *internet_drops,
                *scan_prevention_drops,
                *suppressed_alerts,
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_rate_cap_admits_sixty_per_hour_and_returns_each_token_an_hour_later() {
        let mut cap = ScanRateCap::new();
        assert_eq!(cap.limit(), INTERNET_SCANS_PER_HOUR);
        let hour = SCAN_TOKEN_RETURN_MS * NS_PER_MS;
        for n in 0..INTERNET_SCANS_PER_HOUR as u64 {
            assert!(cap.admit(n * NS_PER_MS * 1_000), "token {n}");
        }
        assert!(!cap.admit(hour - 1), "61st within the hour");
        assert_eq!(cap.spent(), INTERNET_SCANS_PER_HOUR);
        assert!(cap.admit(hour), "the first token came back");
        assert!(!cap.admit(hour), "only one");
        // In no window of one hour more than 60 were admitted.
        let mut cap = ScanRateCap::new();
        let mut admitted = Vec::new();
        for minute in 0..240u64 {
            for _ in 0..5 {
                let at = minute * 60_000 * NS_PER_MS;
                if cap.admit(at) {
                    admitted.push(at);
                }
            }
        }
        for (i, start) in admitted.iter().enumerate() {
            let within = admitted.iter().skip(i).take_while(|at| **at < start + hour).count();
            assert!(within <= INTERNET_SCANS_PER_HOUR, "window at {start}: {within}");
        }
    }

    #[test]
    fn a_refund_returns_only_the_token_just_spent() {
        let mut cap = ScanRateCap::with_limit(2);
        assert!(cap.admit(10));
        assert!(!cap.refund(11), "no token was spent at 11");
        assert!(cap.refund(10));
        assert!(!cap.refund(10), "only once");
        assert_eq!(cap.spent(), 0);
        assert!(cap.admit(12) && cap.admit(13) && !cap.admit(14));
    }

    #[test]
    fn a_minute_counts_by_scope_and_filter_and_is_summarised_after_the_grace() {
        let mut inbound = Inbound::default();
        inbound.take(&drop_at(T0 + 10, internet(1), 80, InboundFilter::PortScanPrevention), 0);
        inbound.take(&drop_at(T0 + 20, internet(1), 81, InboundFilter::OtherFilter), 0);
        inbound.take(&drop_at(T0 + 30, lan(2), 82, InboundFilter::PortScanPrevention), 0);
        assert!(inbound.due(T0 + INBOUND_SUMMARY_MS + SUMMARY_GRACE_MS - 1, false).is_empty());
        let done = inbound.due(T0 + INBOUND_SUMMARY_MS + SUMMARY_GRACE_MS, false);
        assert_eq!(done.len(), 1);
        assert_eq!(summary(&done[0].1), (T0, 3, 2, 1, 2, 2, 0));
        if let ObservationKind::InboundSummary { to_utc_ms, firewall_drops, .. } = &done[0].1 {
            assert_eq!(*to_utc_ms, T0 + INBOUND_SUMMARY_MS);
            assert_eq!(*firewall_drops, 1);
        }
        // A drop of the summarised minute is late and in no summary.
        inbound.take(&drop_at(T0 + 59_999, internet(3), 83, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 1);
        assert!(inbound.due(i64::MAX, true).is_empty());
    }

    #[test]
    fn a_clock_step_forward_and_back_silences_only_summarised_minutes() {
        let mut inbound = Inbound::default();
        // The clock jumps a day ahead, a minute is summarised there...
        let ahead = T0 + 24 * 60 * INBOUND_SUMMARY_MS;
        inbound.take(&drop_at(ahead, internet(1), 80, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.due(i64::MAX, true).len(), 1);
        // ...and comes back: the minutes in between are summarised as usual.
        inbound.take(&drop_at(T0 + 5, internet(1), 81, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 0);
        let done = inbound.due(T0 + INBOUND_SUMMARY_MS + SUMMARY_GRACE_MS, false);
        assert_eq!(done.iter().map(|(from, _)| *from).collect::<Vec<_>>(), [T0]);
        // A minute that had no drop gets its record when a delayed drop for it arrives.
        inbound.take(&drop_at(T0 - INBOUND_SUMMARY_MS + 5, internet(2), 82, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 0);
        assert_eq!(inbound.due(i64::MAX, true).len(), 1);
        // The minute ahead is still summarised: its drops stay late.
        inbound.take(&drop_at(ahead + 1, internet(1), 83, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 1);
    }

    #[test]
    fn minutes_summarised_before_a_restart_are_not_summarised_again() {
        let mut inbound = Inbound::with_closed_minutes([T0 - INBOUND_SUMMARY_MS, T0]);
        assert_eq!(inbound.closed_minutes(), 2);
        inbound.take(&drop_at(T0 + 30_000, internet(1), 80, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 1, "the rest of the minute summarised at shutdown");
        assert!(inbound.due(i64::MAX, true).is_empty());
        inbound.take(&drop_at(T0 + INBOUND_SUMMARY_MS, internet(1), 80, InboundFilter::OtherFilter), 0);
        assert_eq!(summary(&inbound.due(i64::MAX, true)[0].1).0, T0 + INBOUND_SUMMARY_MS);
    }

    #[test]
    fn at_most_a_day_of_summarised_minutes_is_remembered() {
        let minutes = (0..MAX_CLOSED_MINUTES as i64 + 10).map(|m| T0 + m * INBOUND_SUMMARY_MS);
        let mut inbound = Inbound::with_closed_minutes(minutes);
        assert_eq!(inbound.closed_minutes(), MAX_CLOSED_MINUTES);
        // The ten oldest were forgotten: a drop for one of them opens it again.
        inbound.take(&drop_at(T0 + 9 * INBOUND_SUMMARY_MS, internet(1), 80, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 0);
        inbound.take(&drop_at(T0 + 10 * INBOUND_SUMMARY_MS, internet(1), 80, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 1, "the oldest remembered is still late");
        // Closing more keeps the cap.
        inbound.due(i64::MAX, true);
        assert_eq!(inbound.closed_minutes(), MAX_CLOSED_MINUTES);
    }

    #[test]
    fn at_most_three_minutes_are_open() {
        let mut inbound = Inbound::default();
        for m in 0..3 {
            inbound.take(&drop_at(T0 + m * INBOUND_SUMMARY_MS, internet(1), 80, InboundFilter::OtherFilter), 0);
        }
        assert_eq!(inbound.open_minutes(), MAX_OPEN_MINUTES);
        let taken = inbound.take(&drop_at(T0 + 3 * INBOUND_SUMMARY_MS, internet(1), 81, InboundFilter::OtherFilter), 0);
        assert_eq!(taken.summaries.len(), 1, "the oldest is closed early");
        assert_eq!(taken.summaries[0].0, T0);
        assert_eq!(inbound.stats().early_summaries, 1);
        assert_eq!(inbound.open_minutes(), MAX_OPEN_MINUTES);
        // Older than every open minute while all are open: late.
        inbound.take(&drop_at(T0 + INBOUND_SUMMARY_MS - 5, internet(1), 82, InboundFilter::OtherFilter), 0);
        assert_eq!(inbound.stats().late_drops, 1);
        assert_eq!(inbound.due(i64::MIN, true).len(), MAX_OPEN_MINUTES, "shutdown closes every open minute");
    }

    #[test]
    fn distinct_remotes_saturate_at_the_model_cap() {
        let mut minute = Minute::default();
        let template = drop_at(T0, internet(1), 80, InboundFilter::OtherFilter);
        for n in 0..(MAX_SUMMARY_REMOTES + 10) {
            let remote = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, (n >> 16) as u16, n as u16));
            minute.count(&InboundDrop { remote, ..template.clone() }, NetScope::Internet, false);
        }
        assert_eq!(minute.remotes.len(), MAX_SUMMARY_REMOTES as usize);
        assert_eq!(summary(&minute.kind(T0)).2, MAX_SUMMARY_REMOTES);
        assert_eq!(summary(&minute.kind(T0)).1, MAX_SUMMARY_REMOTES + 10);
    }

    #[test]
    fn non_remote_and_incomplete_drops_are_counted_not_used() {
        let mut inbound = Inbound::default();
        inbound.take(&drop_at(T0, IpAddr::V4(Ipv4Addr::LOCALHOST), 80, InboundFilter::OtherFilter), 0);
        inbound.take(&drop_at(T0, IpAddr::V4(Ipv4Addr::BROADCAST), 80, InboundFilter::OtherFilter), 0);
        let mut no_port = drop_at(T0, internet(1), 80, InboundFilter::OtherFilter);
        no_port.local_port = None;
        inbound.take(&no_port, 0);
        let stats = inbound.stats();
        assert_eq!((stats.drops, stats.not_remote, stats.incomplete), (3, 2, 1));
        assert_eq!(summary(&inbound.due(i64::MAX, true)[0].1).1, 1, "the drop without a port is still counted");
    }

    #[test]
    fn reply_shaped_drops_are_counted_but_never_fed_to_the_detector() {
        let mut inbound = Inbound::default();
        // 40 late DNS answers of one resolver to 40 ephemeral ports.
        for n in 0..40u16 {
            assert!(inbound.take(&reply_at(T0 + i64::from(n), internet(1), 50_000 + n), 0).scan.is_none());
        }
        assert!(inbound.detector().status(&internet(1)).is_none(), "the detector never saw the remote");
        let stats = inbound.stats();
        assert_eq!((stats.drops, stats.reply_shaped, stats.incomplete), (40, 40, 0));
        let done = inbound.due(i64::MAX, true);
        assert_eq!(summary(&done[0].1), (T0, 40, 1, 0, 40, 40, 0), "still counted as drops");
        assert_eq!(reply_shaped_drops(&done[0].1), 40);
    }

    #[test]
    fn only_the_reply_shape_keeps_a_drop_from_the_detector() {
        // Each variant breaks one rule: all four drops reach the detector,
        // and four refused first contacts make a scanner verdict.
        let base = reply_at(T0, internet(2), 50_000);
        let fed = [
            InboundDrop { local_port: Some(49_151), ..base.clone() },
            InboundDrop { remote_port: Some(1024), local_port: Some(50_001), ..base.clone() },
            InboundDrop { remote_port: None, local_port: Some(50_002), ..base.clone() },
            InboundDrop { remote_port: Some(0), local_port: Some(50_003), ..base.clone() },
        ];
        let mut inbound = Inbound::default();
        let scans: Vec<_> = fed.iter().filter_map(|drop| inbound.take(drop, 0).scan).collect();
        assert_eq!(scans.len(), 1, "the fourth refused port completes the walk");
        assert_eq!(inbound.stats().reply_shaped, 0);
        assert_eq!(inbound.detector().status(&internet(2)).map(|s| s.remembered_ports), Some(4));
        // A protocol other than TCP or UDP carries no port for the rule.
        let mut icmp = reply_at(T0, internet(3), 50_000);
        icmp.protocol = Some(1);
        let mut inbound = Inbound::default();
        inbound.take(&icmp, 0);
        assert_eq!(inbound.stats().reply_shaped, 0);
        assert!(inbound.detector().status(&internet(3)).is_some(), "fed with remote port 0");
    }

    #[test]
    fn a_late_reply_shaped_drop_is_counted_only_in_the_stats() {
        let mut inbound = Inbound::with_closed_minutes([T0]);
        inbound.take(&reply_at(T0 + 5, internet(1), 50_000), 0);
        let stats = inbound.stats();
        assert_eq!((stats.late_drops, stats.reply_shaped), (1, 1));
        assert!(inbound.due(i64::MAX, true).is_empty());
    }

    #[test]
    fn mixed_drops_count_each_kind_once() {
        let mut inbound = Inbound::default();
        let mut found = Vec::new();
        for port in 0..4u16 {
            // A reply to an ephemeral port, then a probe of a low port, from one remote.
            found.extend(inbound.take(&reply_at(T0 + i64::from(port), internet(4), 60_000 + port), 0).scan);
            let probe = drop_at(T0 + 10 + i64::from(port), internet(4), 20 + port, InboundFilter::PortScanPrevention);
            found.extend(inbound.take(&probe, 0).scan);
        }
        assert_eq!(found.len(), 1, "the four probes alone make the verdict");
        let ObservationKind::PortScan { local_ports, scanner, .. } = &found[0].observation.kind else {
            panic!("not a port scan");
        };
        assert_eq!(local_ports, &vec![20, 21, 22, 23], "no reply port in the detector's memory");
        assert_eq!(scanner.map(|s| s.failed), Some(4));
        let done = inbound.due(i64::MAX, true);
        assert_eq!(summary(&done[0].1).1, 8);
        assert_eq!(reply_shaped_drops(&done[0].1), 4);
    }

    /// 15 refused ports within a minute: a scanner verdict on the 4th port
    /// and a port sweep on the 15th, two alerts.
    fn sweep(inbound: &mut Inbound, remote: IpAddr, at: i64, now_ns: u64) -> Vec<Observation> {
        (0..15u16)
            .filter_map(|port| {
                let drop = drop_at(at + i64::from(port), remote, 1000 + port, InboundFilter::PortScanPrevention);
                inbound.take(&drop, now_ns).scan.map(|scan| scan.observation)
            })
            .collect()
    }

    #[test]
    fn internet_scans_are_capped_into_the_summary_and_lan_scans_have_their_own_cap() {
        let mut inbound = Inbound::default();
        for n in 0..(INTERNET_SCANS_PER_HOUR / 2) as u8 {
            assert_eq!(sweep(&mut inbound, internet(n), T0, 0).len(), 2, "internet remote {n}");
        }
        assert_eq!(inbound.stats().internet_scans, INTERNET_SCANS_PER_HOUR as u64);
        let suppressed = sweep(&mut inbound, internet(200), T0 + 100, 0);
        assert!(suppressed.is_empty(), "the cap is reached");
        assert_eq!(inbound.stats().suppressed, 2);
        let lan_found = sweep(&mut inbound, lan(5), T0 + 200, 0);
        assert_eq!(lan_found.len(), 2, "the internet cap does not touch lan scans");
        let kind = &lan_found[0].kind;
        assert!(matches!(kind, ObservationKind::PortScan { scope: NetScope::Lan, .. }), "{kind:?}");
        assert_eq!(lan_found[0].source, SourceId::WfpInbound);
        assert_eq!(lan_found[0].evidence, Evidence::Derived);
        let summaries = inbound.due(i64::MAX, true);
        let suppressed_alerts: u32 = summaries.iter().map(|(_, kind)| summary(kind).6).sum();
        assert_eq!(u64::from(suppressed_alerts), inbound.stats().suppressed);
    }

    #[test]
    fn lan_scans_from_rotating_addresses_are_capped_at_120_an_hour() {
        let mut inbound = Inbound::default();
        let mut journaled = 0usize;
        // 100 lan addresses, each a full scan: 200 alerts within one minute.
        for n in 0..100u16 {
            journaled += sweep(&mut inbound, lan_v6(n), T0 + i64::from(n), 0).len();
        }
        assert_eq!(journaled, LAN_SCANS_PER_HOUR);
        assert_eq!(inbound.stats().lan_scans, LAN_SCANS_PER_HOUR as u64);
        assert_eq!(inbound.stats().suppressed, 200 - LAN_SCANS_PER_HOUR as u64);
        let summaries = inbound.due(i64::MAX, true);
        assert_eq!(summary(&summaries[0].1).6, 80, "the excess is in the minute's summary");
        // An hour later the tokens are back.
        let hour = SCAN_TOKEN_RETURN_MS * NS_PER_MS;
        assert_eq!(sweep(&mut inbound, lan_v6(500), T0 + 3_600_000, hour).len(), 2);
    }

    #[test]
    fn a_scan_the_journal_refused_is_withdrawn_and_its_token_returned() {
        let mut inbound = Inbound::default();
        let mut lost = None;
        for port in 0..4u16 {
            let drop = drop_at(T0 + i64::from(port), internet(1), 1000 + port, InboundFilter::PortScanPrevention);
            if let Some(scan) = inbound.take(&drop, 7).scan {
                lost = Some(scan);
            }
        }
        let scan = lost.expect("a scanner verdict on the 4th port");
        assert_eq!(inbound.internet_cap.spent(), 1);
        inbound.lost(&scan, 7);
        assert_eq!(inbound.internet_cap.spent(), 0, "the token came back");
        assert_eq!(inbound.stats().scans_lost, 1);
        // The next refused port completes the finding again: not silenced for ten minutes.
        let drop = drop_at(T0 + 10, internet(1), 2000, InboundFilter::PortScanPrevention);
        assert!(inbound.take(&drop, 8).scan.is_some());
    }

    #[test]
    fn gateways_are_allowlisted_and_replaced() {
        let mut inbound = Inbound::default();
        inbound.set_gateways(&[lan(1)]);
        assert!(sweep(&mut inbound, lan(1), T0, 0).is_empty(), "the gateway is never reported");
        inbound.set_gateways(&[lan(254)]);
        assert!(!inbound.detector().is_allowed(&lan(1)));
        assert!(inbound.detector().is_allowed(&lan(254)));
        assert!(!sweep(&mut inbound, lan(1), T0 + 1_000, 0).is_empty(), "a former gateway is watched again");
        let many: Vec<IpAddr> = (0..300u16).map(|n| IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n))).collect();
        inbound.set_gateways(&many);
        assert_eq!(inbound.gateways().len(), MAX_GATEWAYS);
        assert_eq!(inbound.stats().gateways_ignored, 300 - MAX_GATEWAYS as u64);
        assert_eq!(inbound.detector().stats().allowlisted, MAX_GATEWAYS);
        inbound.set_gateways(&[]);
        assert_eq!(inbound.detector().stats().allowlisted, 0);
    }
}
