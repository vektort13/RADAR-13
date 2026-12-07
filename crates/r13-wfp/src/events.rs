//! Net events: learning that a connection attempt was dropped, and by which
//! filter.
//!
//! # What is delivered
//!
//! [`NetEventSubscription`] subscribes to the engine's net events with
//! `FwpmNetEventSubscribe4` (events arrive as `FWPM_NET_EVENT5`; Windows 10
//! 1809 or later) without an enumeration template, so the callback sees every
//! net event the engine collects. Only events of type
//! `FWPM_NET_EVENT_TYPE_CLASSIFY_DROP` are turned into a [`NetDrop`] and
//! handed to the caller's sink; all other types (IKE/IPsec failures,
//! capability drops, classify-allow, MAC-layer drops) are counted in
//! [`SubscriptionStats::ignored`] and discarded. Every event, delivered or
//! not, is also counted by type in [`SubscriptionStats::by_type`].
//!
//! The drops of **every** filter arrive, not only RADAR-13's: Windows
//! Firewall rules and default policy, other products, and the built-in
//! port-scanning prevention. Since model v4 the caller tells them apart
//! with the [`crate::inbound`] module. The silent drops of the
//! port-scanning prevention arrive only while the engine's port-scanning
//! drop keyword is set ([`crate::options`]); measured on build 26200.9974,
//! they arrive as ordinary classify drops (type 3) through this
//! subscription, and no event of another type appeared while the keyword
//! was set.
//!
//! A `NetDrop` is metadata about one refused packet: time, image path,
//! protocol, addresses, ports, the run-time ids of the filter and layer that
//! dropped it. It never contains payload. The user SID, package SID and
//! enterprise id that the event also carries are not copied.
//!
//! # Conversion algorithm (`FWPM_NET_EVENT5` -> [`NetDrop`])
//!
//! 1. The event must be non-null, of type classify-drop (3), with a non-null
//!    `classifyDrop` pointer; otherwise it is ignored.
//! 2. `at_filetime` is `header.timeStamp` (FILETIME, 100 ns since 1601 UTC),
//!    the engine's time stamp, not the time of delivery.
//! 3. Every optional header field is taken only if its
//!    `FWPM_NET_EVENT_FLAG_*_SET` bit is present in `header.flags`:
//!    protocol (`IP_PROTOCOL_SET`), local/remote address
//!    (`LOCAL_ADDR_SET`/`REMOTE_ADDR_SET`, and `IP_VERSION_SET` to know how to
//!    read them), local/remote port (`LOCAL_PORT_SET`/`REMOTE_PORT_SET`),
//!    scope id (`SCOPE_ID_SET`), application (`APP_ID_SET`), re-authorisation
//!    reason (`REAUTH_REASON_SET`). A missing bit yields `None`, never a
//!    made-up zero.
//! 4. An IPv4 address is a `u32` in host byte order (`0x7F000001` is
//!    127.0.0.1); an IPv6 address is sixteen bytes in network order. The
//!    scope id is kept as the raw value the header carries. It is a Windows
//!    `SCOPE_ID`: the zone (interface) index in the low 28 bits, the scope
//!    level in the high 4 bits. Measured on loopback TCP events of build
//!    26200.9974: `0x2000_0001` (level 2 = link, zone 1), and only on the
//!    events of a connection the engine re-authorised. The text form of an
//!    address ([`NetDrop::remote_address_text`]) appends `%zone` only to an
//!    IPv6 link-local unicast address (`fe80::/10`) with a non-zero zone:
//!    that is the only kind of address whose meaning depends on the
//!    interface, and the same peer must not get two spellings because one
//!    event carried the scope and the next did not.
//! 5. The application blob (UTF-16LE NT path, at most
//!    [`crate::MAX_APP_ID_BYTES`]) is decoded up to its first NUL; unpaired
//!    surrogates become U+FFFD. An empty, odd-sized or over-long blob yields
//!    `None`.
//! 6. `filter_id` and `layer_id` are copied from the classify-drop record.
//! 7. `direction` is the direction of the *connection*: if `layer_id` is one
//!    of the four ALE authorisation layers it follows from the layer (connect
//!    = outbound, receive/accept = inbound). Otherwise it falls back to the
//!    direction of the dropped *packet*, `msFwpDirection`
//!    (`0x3900` inbound, `0x3901` outbound); any other value yields `None`.
//!
//! # From a drop to an observation ([`NetDrop::attribute`])
//!
//! A net event names the *image path* of the program, not a process. There is
//! no PID in `FWPM_NET_EVENT5`. The model's
//! `ObservationKind::NetworkAttempt` therefore has an optional `process` and
//! an `image`; every drop of a RADAR-13 filter becomes such an observation,
//! and the process is named only when that takes no guessing.
//!
//! The caller owns the process table. It passes the instances that were
//! running the image [`NetDrop::app_path`] at the time of the event (how it
//! compares paths is its business: the event carries an NT device path in
//! lower case, see [`crate::AppId::matches_nt_path`]).
//!
//! 1. **Every drop is an observation.** The model's `direction`,
//!    `protocol`, `remote_address`, `remote_port` and `local_port` are
//!    optional (since model v3): a field the event did not carry is `None` in
//!    the observation, meaning "the platform did not report it", never a
//!    made-up value. A `None` direction is not outbound. Nothing is dropped
//!    and nothing is guessed, so there is no "incomplete" outcome: the only
//!    things the conversion needs are the classify-drop record itself (step
//!    1 of the conversion above; an event without it is not a drop) and its
//!    filter and layer ids, which every such record has. Ports are passed
//!    through as the event reports them, for every protocol (see the limit on
//!    ICMP below). In the lab every drop at the four ALE layers carried all
//!    of these fields, so the `None` cases are known from synthetic events
//!    only.
//! 2. **Candidates.** Keys without a creation time (`ProcessKey::is_exact`
//!    false) are dropped, because a bare PID may already belong to another
//!    process; the rest are sorted and duplicates removed.
//! 3. **Exactly one** candidate left: [`Attribution::Attributed`], with
//!    `process = Some(that key)`. This is a deduction from the image path, to
//!    be recorded as `Evidence::Derived`.
//! 4. **None** left: [`Attribution::NoCandidate`], `process = None`. The
//!    process may have exited, or the caller's table is incomplete.
//! 5. **Several** left: [`Attribution::Ambiguous`], `process = None`. The
//!    event cannot say which instance tried to connect, and the crate does
//!    not pick one.
//! 6. In all three cases the observation carries what the event itself says:
//!    `image` = the reported path (as reported: NT device path, lower case;
//!    `None` only if the event had no usable application blob),
//!    `direction`, `protocol`, `remote_address` (text, with `%zone` for an
//!    IPv6 link-local address, see step 4 above), `remote_port` and
//!    `local_port`, each `None` when the event did not carry it (step 1),
//!    `blocked = true`, and `existing_connection` (next section). With
//!    `process = None` everything in it is reported by the engine:
//!    `Evidence::Observed`.
//!
//! The function is pure: it reads the drop and the slice, nothing else.
//!
//! What an attribution does **not** prove: that the named process is the one
//! that made the attempt in any stronger sense than "it was the only known
//! instance of that image". A second instance the caller's table missed, or
//! one that exited just before, would have produced the same event.
//!
//! **ICMP and ports.** WFP's filtering conditions carry the ICMP type and
//! code in the local and remote port fields (`FWPM_CONDITION_ICMP_TYPE` and
//! `FWPM_CONDITION_ICMP_CODE` are the port conditions). Whether the net
//! event header does the same for an ICMP drop was not measured; the ports
//! are passed through unchanged, so for protocol 1 or 58 `remote_port` and
//! `local_port` may hold a code and a type rather than ports. (Before model
//! v3 a missing remote port of a protocol other than TCP and UDP was written
//! as 0; it is now `None`.)
//!
//! # `existing_connection`: a refused attempt or a cut connection
//!
//! Adding a block filter does two different things (see the crate
//! documentation): new connection attempts are refused, and connections that
//! already exist are cut at their next packet. The model tells them apart
//! with `existing_connection`.
//!
//! **What is relied on.** One bit, and only that bit:
//! `FWPM_NET_EVENT_HEADER3.flags & FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET`
//! (`0x200`). When it is set, [`NetDrop::reauth_reason`] is `Some` and
//! `existing_connection` is `true`; otherwise `false`. The engine sets the
//! bit when the drop happened while it was *re-authorising* a flow it had
//! authorised before, as opposed to authorising a new one.
//!
//! **What is not relied on.** The value of
//! `FWPM_NET_EVENT_CLASSIFY_DROP2.reauthReason`. It was 5 in every cut
//! connection of the experiment. Read as the bit set that kernel callouts
//! receive (`FWP_CONDITION_REAUTHORIZE_REASON_*`) that would be "policy
//! change" (1) plus "new next-hop interface" (4), but Microsoft does not
//! document the field for net events, so the value is recorded
//! ([`NetDrop::reauth_reason`]) and never interpreted.
//!
//! **How sure.** Measured by phase D of `examples/wfp_deny_retry.rs` on
//! Windows 11 build 26200.9974: a child process held three established
//! loopback TCP connections (two IPv4, one IPv6) while a block at the two
//! connect layers was committed. All three were cut and reported with the
//! bit set (3 of 3), and each event's local port was the local port of the
//! held connection. All five refused *new* connection attempts of the same
//! run (IPv4, IPv6, and one to a non-loopback address) were reported without
//! the bit (5 of 5).
//!
//! Phase H of the same experiment measured the inbound side, with a block at
//! all four layers ([`crate::Engine::set_blocked_apps`]) and a peer under
//! another image path:
//!
//! * a *new* inbound connection to the blocked program's listener was
//!   refused at the receive/accept layer and reported without the bit, once
//!   per SYN the peer sent (two events for one attempt that timed out after
//!   3 s, IPv4 and IPv6 alike);
//! * a connection the blocked program had *accepted before* the block was
//!   reported with the bit (reason value 5 again) at the receive/accept
//!   layer when the program next sent data, once per connection (2 of 2);
//! * but the TCP retransmissions that followed on those two connections
//!   were reported **without** the bit: every later event for the same
//!   addresses and ports looked like a refused new attempt.
//!
//! So the bit is trustworthy when it is set: a connection that existed was
//! hit. Its absence proves "new attempt" only for the first event of a flow.
//! A caller that must not show the tail of a held-back connection as new
//! attempts compares each event with the flagged ones it has already seen
//! ([`NetDrop::same_flow`]); the same comparison collapses the repeated SYNs
//! of one refused inbound attempt.
//!
//! **What that does not cover.** One build; TCP; loopback paths for every
//! existing connection that was hit. Not measured: UDP flows and connections
//! over a real network interface. The engine also re-authorises for reasons that have nothing to do
//! with a new filter (a routing or interface change, a profile change); a
//! flow refused at such a moment by a RADAR-13 filter that already existed
//! would carry the same bit. For RADAR-13 filters that is still "a connection
//! that existed was cut", so the field stays truthful, but the *cause* is not
//! necessarily the last filter change.
//!
//! # Delivery
//!
//! The sink runs on a thread owned by the WFP client library. A panic in the
//! sink is caught at the FFI boundary, counted in
//! [`SubscriptionStats::sink_panics`] and never unwinds into Windows. The
//! sink must return quickly; for anything slower, use
//! [`NetEventSubscription::subscribe_queue`], which only pushes into a
//! bounded [`NetDropQueue`] and counts what does not fit (the rule for such
//! lost events is in the [`crate::queue`] documentation, *Lost events*).
//!
//! The engine delivers events asynchronously and in batches. Measured by the
//! lab experiment (`examples/wfp_deny_retry.rs`) on Windows 11 26200.9974:
//! the blocked `connect` returned within about a millisecond, while its net
//! event reached the subscriber up to about one second after the engine's
//! time stamp. An isolated event took 0.99 to 1.02 s; an event recorded while
//! a batch was already pending arrived together with that batch, hence
//! sooner (0.08 s and 0.69 s were seen). The figures are observations of one
//! build, not a documented contract. Never assume an event has arrived by the
//! time the blocked call returns, and order events by
//! [`NetDrop::at_filetime`], not by arrival.
//!
//! An event may also describe a connection that existed *before* a filter was
//! added: a filter change makes the engine re-authorise existing flows, and a
//! flow refused then is reported as a classify drop with
//! [`NetDrop::reauth_reason`] set (see the crate documentation).

use std::ffi::c_void;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use r13_model::{Evidence, NetDirection, ObservationKind, ProcessKey, filetime_to_unix_ms};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_IP_VERSION_V4, FWP_IP_VERSION_V6, FWPM_NET_EVENT_FLAG_APP_ID_SET, FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET,
    FWPM_NET_EVENT_FLAG_IP_VERSION_SET, FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET, FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET,
    FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET, FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET, FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET,
    FWPM_NET_EVENT_FLAG_SCOPE_ID_SET, FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_NET_EVENT5,
    FwpmNetEventSubscribe4, FwpmNetEventUnsubscribe0,
};

use crate::appid::{MAX_APP_ID_BYTES, decode_nt_path};
use crate::engine::{Engine, FilterId};
use crate::error::{WfpError, check};
use crate::ffi::copy_blob;
use crate::layer::Layer;
use crate::queue::BoundedQueue;

/// `msFwpDirection` value for an inbound packet (`FWP_DIRECTION_IN`).
const MS_FWP_DIRECTION_IN: u32 = 0x3900;
/// `msFwpDirection` value for an outbound packet (`FWP_DIRECTION_OUT`).
const MS_FWP_DIRECTION_OUT: u32 = 0x3901;

/// Bits of a Windows `SCOPE_ID` that hold the zone (interface) index; the
/// high four bits are the scope level.
const SCOPE_ZONE_MASK: u32 = 0x0FFF_FFFF;

/// A bounded queue of [`NetDrop`]s, as produced by
/// [`NetEventSubscription::subscribe_queue`].
pub type NetDropQueue = BoundedQueue<NetDrop>;

/// One packet refused by a filter, as reported by a classify-drop net event.
///
/// Every `Option` is `None` when the event did not carry the field; nothing
/// is filled in by guessing. See the [module documentation](self) for the
/// exact conversion rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetDrop {
    /// When the engine recorded the drop: FILETIME, 100 ns ticks since
    /// 1601-01-01 UTC. Not the time of delivery to the subscriber. A decimal
    /// string in JSON, like every FILETIME of the model (it exceeds what a
    /// JavaScript number holds exactly; see `r13_model::wire`).
    #[serde(with = "r13_model::wire::u64_decimal")]
    pub at_filetime: u64,
    /// NT device path of the image whose traffic was dropped, lower case
    /// (`\device\harddiskvolume3\...\app.exe`). Compare with
    /// [`crate::AppId::matches_nt_path`]. This is a path, not a process: see
    /// [`NetDrop::attribute`].
    pub app_path: Option<String>,
    /// Direction of the connection (not necessarily of the dropped packet).
    pub direction: Option<NetDirection>,
    /// IANA protocol number (6 = TCP, 17 = UDP).
    pub protocol: Option<u8>,
    /// Address of this machine's end of the connection. This is an address
    /// of the user's own computer: treat it as personal data when exporting.
    pub local_address: Option<IpAddr>,
    /// Port of this machine's end (for an outbound attempt, the ephemeral
    /// source port).
    pub local_port: Option<u16>,
    /// Address of the other end of the connection.
    pub remote_address: Option<IpAddr>,
    /// Port of the other end (for an outbound attempt, the destination
    /// port).
    pub remote_port: Option<u16>,
    /// The raw scope id of the event (a Windows `SCOPE_ID`: zone in the low
    /// 28 bits, level in the high 4). Present on some events only, also on
    /// IPv4 and loopback ones; see step 4 of the [module documentation](self).
    pub scope_id: Option<u32>,
    /// Run-time id of the filter that dropped the packet. Equals the
    /// [`FilterId`] returned when a RADAR-13 filter was added; for drops by
    /// other products it identifies their filter.
    pub filter_id: FilterId,
    /// Run-time id of the layer where the drop happened (see
    /// [`Layer::from_runtime_id`]).
    pub layer_id: u16,
    /// The packet was travelling over the loopback path.
    pub is_loopback: bool,
    /// Present when the drop happened while an already authorised connection
    /// was being re-authorised (for example after a filter was added), with
    /// the engine's reason value. `None` for a first-time authorisation.
    /// Only the presence is relied on ([`NetDrop::is_reauthorization`]); the
    /// value is undocumented for net events and kept for the record (5 in
    /// every measured case).
    pub reauth_reason: Option<u32>,
}

/// Result of turning a [`NetDrop`] into a model observation and trying to
/// pin it on one process instance.
///
/// Every variant carries the observation
/// (`ObservationKind::NetworkAttempt { blocked: true, .. }`); they differ in
/// whether a process could be named and why not. See the
/// [module documentation](self) for the algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attribution {
    /// Exactly one candidate instance was running the image: the observation
    /// has `process = Some(key)`. This is a deduction from the image path, to
    /// be recorded as `Evidence::Derived`.
    Attributed(ObservationKind),
    /// No exact candidate was supplied: the process is unknown (it may have
    /// exited, or the caller's process table is incomplete). The observation
    /// has `process = None` and names the image.
    NoCandidate(ObservationKind),
    /// Several instances of the image were running; the event cannot tell
    /// which one made the attempt. The observation has `process = None` and
    /// names the image.
    Ambiguous {
        /// Number of distinct exact candidates that were supplied.
        candidates: usize,
        /// The observation, without a process.
        observation: ObservationKind,
    },
}

impl Attribution {
    /// The observation.
    pub fn observation(&self) -> &ObservationKind {
        match self {
            Attribution::Attributed(observation)
            | Attribution::NoCandidate(observation)
            | Attribution::Ambiguous { observation, .. } => observation,
        }
    }

    /// Like [`Attribution::observation`], by value.
    pub fn into_observation(self) -> ObservationKind {
        match self {
            Attribution::Attributed(observation)
            | Attribution::NoCandidate(observation)
            | Attribution::Ambiguous { observation, .. } => observation,
        }
    }

    /// The process the attempt was attributed to, if any.
    pub fn process(&self) -> Option<ProcessKey> {
        match self {
            Attribution::Attributed(observation) => observation.subject(),
            _ => None,
        }
    }

    /// The evidence level the observation must be recorded with:
    /// `Derived` when a process was deduced from the image path, `Observed`
    /// when the observation contains only what the engine reported.
    pub fn evidence(&self) -> Evidence {
        match self {
            Attribution::Attributed(_) => Evidence::Derived,
            Attribution::NoCandidate(_) | Attribution::Ambiguous { .. } => Evidence::Observed,
        }
    }
}

impl NetDrop {
    /// The layer of the drop, when it is one of the four this crate uses.
    pub fn layer(&self) -> Option<Layer> {
        Layer::from_runtime_id(self.layer_id)
    }

    /// The time of the drop as Unix milliseconds (UTC).
    pub fn utc_ms(&self) -> i64 {
        filetime_to_unix_ms(self.at_filetime)
    }

    /// Whether the drop hit an existing connection during re-authorisation
    /// rather than a new connection attempt: the event carried
    /// `FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET`. This is the model's
    /// `existing_connection`; the [module documentation](self) says what was
    /// measured and what was not.
    pub fn is_reauthorization(&self) -> bool {
        self.reauth_reason.is_some()
    }

    /// Whether two drops concern the same flow: the same image, direction,
    /// protocol, local and remote address and local and remote port. IPv6
    /// link-local endpoints also compare their interface zone.
    ///
    /// One connection can be reported more than once (measured: one event
    /// per SYN of a refused inbound attempt; one event per retransmission on
    /// a held-back accepted connection, of which only the first carries the
    /// re-authorisation flag). The caller uses this to count such a series
    /// as one attempt, and to keep the `existing_connection` of its first
    /// event. A field the events do not carry (`None`) is compared as such:
    /// two events that both lack the remote port are equal in that field.
    /// The time is not compared; the caller decides how long a series lasts
    /// (ports are reused).
    pub fn same_flow(&self, other: &NetDrop) -> bool {
        let link_local = [self.local_address, self.remote_address]
            .into_iter()
            .flatten()
            .any(|address| matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local()));
        self.app_path == other.app_path
            && self.direction == other.direction
            && self.protocol == other.protocol
            && self.local_address == other.local_address
            && self.local_port == other.local_port
            && self.remote_address == other.remote_address
            && self.remote_port == other.remote_port
            && (!link_local
                || self.scope_id.unwrap_or(0) & SCOPE_ZONE_MASK == other.scope_id.unwrap_or(0) & SCOPE_ZONE_MASK)
    }

    /// The remote address as text: dotted quad for IPv4, RFC 5952 form for
    /// IPv6, with `%zone` appended to an IPv6 link-local unicast address when
    /// the event carries a scope id with a non-zero zone (`fe80::1%12`; the
    /// zone is the low 28 bits of [`NetDrop::scope_id`]). Every other address
    /// is written without a zone. `None` when the event has no remote
    /// address.
    pub fn remote_address_text(&self) -> Option<String> {
        self.remote_address.map(|address| format_address(address, self.scope_id))
    }

    /// The local address as text, formatted like
    /// [`NetDrop::remote_address_text`].
    pub fn local_address_text(&self) -> Option<String> {
        self.local_address.map(|address| format_address(address, self.scope_id))
    }

    /// Builds `ObservationKind::NetworkAttempt { blocked: true, .. }` from
    /// the event, with the process the caller names (or none). Every drop
    /// converts: there is no event this function refuses.
    ///
    /// The fields are filled as follows (step 1 of the
    /// [module documentation](self)):
    ///
    /// * `process`: the argument, unchanged. With `Some`, the caller is
    ///   responsible for it really being the process behind the event; the
    ///   event itself only names an image path (see [`NetDrop::attribute`],
    ///   which decides this without guessing).
    /// * `image`: [`NetDrop::app_path`] as reported, whether or not a process
    ///   is named: it is the fact the engine reported.
    /// * `direction`, `protocol`, `remote_port`, `local_port`: the fields of
    ///   the drop, `None` when the event did not carry them.
    /// * `remote_address`: [`NetDrop::remote_address_text`], `None` when the
    ///   event did not carry a usable remote address.
    /// * `existing_connection`: [`NetDrop::is_reauthorization`].
    /// * `blocked`: always `true`; this crate only reports drops.
    pub fn to_network_attempt(&self, process: Option<ProcessKey>) -> ObservationKind {
        ObservationKind::NetworkAttempt {
            process,
            image: self.app_path.clone(),
            direction: self.direction,
            protocol: self.protocol,
            remote_address: self.remote_address_text(),
            remote_port: self.remote_port,
            local_port: self.local_port,
            blocked: true,
            existing_connection: self.is_reauthorization(),
        }
    }

    /// Turns the drop into a model observation and names the process if,
    /// and only if, that can be done without guessing.
    ///
    /// `candidates` must be the process instances that were running the
    /// image [`NetDrop::app_path`] at the time of the event, as known to the
    /// caller (this crate has no process table). Weak keys (unknown creation
    /// time) are ignored and duplicates are counted once.
    ///
    /// * exactly one exact candidate: [`Attribution::Attributed`], observation
    ///   with `process = Some(candidate)`;
    /// * none: [`Attribution::NoCandidate`], observation with `process = None`;
    /// * several: [`Attribution::Ambiguous`], observation with `process = None`.
    ///
    /// Every drop yields an observation, also one that lacks the direction,
    /// the protocol, the remote address or a port (those fields are `None`
    /// in it; see [`NetDrop::to_network_attempt`]).
    ///
    /// The function is pure. See the [module documentation](self) for the
    /// numbered steps and for what an attribution does not prove.
    pub fn attribute(&self, candidates: &[ProcessKey]) -> Attribution {
        let mut exact: Vec<ProcessKey> = candidates.iter().copied().filter(ProcessKey::is_exact).collect();
        exact.sort_unstable();
        exact.dedup();
        match exact.as_slice() {
            [] => Attribution::NoCandidate(self.to_network_attempt(None)),
            [only] => Attribution::Attributed(self.to_network_attempt(Some(*only))),
            several => Attribution::Ambiguous { candidates: several.len(), observation: self.to_network_attempt(None) },
        }
    }

    /// Converts a raw record; `None` when it is not a classify drop.
    pub(crate) fn from_record(record: &NetEventRecord) -> Option<NetDrop> {
        if record.event_type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP.0 {
            return None;
        }
        let drop = record.classify_drop?;
        let has = |flag: u32| record.flags & flag != 0;
        let version = if has(FWPM_NET_EVENT_FLAG_IP_VERSION_SET) { Some(record.ip_version) } else { None };
        let address = |v4: u32, v6: [u8; 16]| match version {
            Some(v) if v == FWP_IP_VERSION_V4.0 => Some(IpAddr::V4(Ipv4Addr::from(v4))),
            Some(v) if v == FWP_IP_VERSION_V6.0 => Some(IpAddr::V6(Ipv6Addr::from(v6))),
            _ => None,
        };
        let direction = match Layer::from_runtime_id(drop.layer_id) {
            Some(layer) => Some(layer.direction()),
            None => match drop.ms_fwp_direction {
                MS_FWP_DIRECTION_IN => Some(NetDirection::Inbound),
                MS_FWP_DIRECTION_OUT => Some(NetDirection::Outbound),
                _ => None,
            },
        };
        Some(NetDrop {
            at_filetime: record.timestamp,
            app_path: if has(FWPM_NET_EVENT_FLAG_APP_ID_SET) { decode_nt_path(&record.app_id) } else { None },
            direction,
            protocol: has(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET).then_some(record.ip_protocol),
            local_address: if has(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) {
                address(record.local_v4, record.local_v6)
            } else {
                None
            },
            local_port: has(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET).then_some(record.local_port),
            remote_address: if has(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) {
                address(record.remote_v4, record.remote_v6)
            } else {
                None
            },
            remote_port: has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET).then_some(record.remote_port),
            scope_id: has(FWPM_NET_EVENT_FLAG_SCOPE_ID_SET).then_some(record.scope_id),
            filter_id: FilterId(drop.filter_id),
            layer_id: drop.layer_id,
            is_loopback: drop.is_loopback,
            reauth_reason: has(FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET).then_some(drop.reauth_reason),
        })
    }
}

/// Text form of an address; an IPv6 link-local unicast address gets `%zone`
/// when the scope id carries a non-zero zone (step 4 of the module
/// documentation).
fn format_address(address: IpAddr, scope_id: Option<u32>) -> String {
    let zone = scope_id.map(|scope| scope & SCOPE_ZONE_MASK).filter(|zone| *zone != 0);
    match (address, zone) {
        (IpAddr::V6(v6), Some(zone)) if v6.is_unicast_link_local() => format!("{v6}%{zone}"),
        (other, _) => other.to_string(),
    }
}

/// The fields of one net event copied out of Windows-owned memory, before
/// any interpretation. Flag bits are not applied yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetEventRecord {
    pub timestamp: u64,
    pub flags: u32,
    pub event_type: i32,
    pub ip_version: i32,
    pub ip_protocol: u8,
    pub local_v4: u32,
    pub remote_v4: u32,
    pub local_v6: [u8; 16],
    pub remote_v6: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub scope_id: u32,
    pub app_id: Vec<u8>,
    pub classify_drop: Option<ClassifyDropRecord>,
}

/// The classify-drop part of a net event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClassifyDropRecord {
    pub filter_id: u64,
    pub layer_id: u16,
    pub reauth_reason: u32,
    pub ms_fwp_direction: u32,
    pub is_loopback: bool,
}

/// Copies a classify-drop event out of the memory Windows lends to the
/// callback. Returns `None` for a null event, for any other event type and
/// for a classify-drop event without its detail record.
///
/// # Safety
/// `event` must be null or point to an `FWPM_NET_EVENT5` that upholds the
/// WFP contract for the duration of the call: `header.appId.data` valid for
/// `header.appId.size` bytes when the application flag is set, and
/// `classifyDrop` null or valid when the type is classify-drop.
unsafe fn copy_net_event(event: *const FWPM_NET_EVENT5) -> Option<NetEventRecord> {
    // SAFETY: null or valid by the caller's contract.
    let event = unsafe { event.as_ref() }?;
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    // SAFETY: the type tag says the union holds the classify-drop pointer,
    // which is null or valid by the caller's contract.
    let drop = unsafe { event.Anonymous.classifyDrop.as_ref() }?;
    let header = &event.header;
    let mut record = NetEventRecord {
        timestamp: (u64::from(header.timeStamp.dwHighDateTime) << 32) | u64::from(header.timeStamp.dwLowDateTime),
        flags: header.flags,
        event_type: event.r#type.0,
        ip_version: header.ipVersion.0,
        ip_protocol: header.ipProtocol,
        local_port: header.localPort,
        remote_port: header.remotePort,
        scope_id: header.scopeId,
        classify_drop: Some(ClassifyDropRecord {
            filter_id: drop.filterId,
            layer_id: drop.layerId,
            reauth_reason: drop.reauthReason,
            ms_fwp_direction: drop.msFwpDirection,
            is_loopback: drop.isLoopback.as_bool(),
        }),
        ..NetEventRecord::default()
    };
    if header.ipVersion == FWP_IP_VERSION_V4 {
        // SAFETY: both address unions consist of plain integers and byte
        // arrays; every bit pattern is a valid `u32`.
        record.local_v4 = unsafe { header.Anonymous1.localAddrV4 };
        // SAFETY: as above.
        record.remote_v4 = unsafe { header.Anonymous2.remoteAddrV4 };
    } else if header.ipVersion == FWP_IP_VERSION_V6 {
        // SAFETY: as above; every bit pattern is a valid `[u8; 16]`.
        record.local_v6 = unsafe { header.Anonymous1.localAddrV6.byteArray16 };
        // SAFETY: as above.
        record.remote_v6 = unsafe { header.Anonymous2.remoteAddrV6.byteArray16 };
    }
    if header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0 {
        // SAFETY: with the application flag set, the blob points to `size`
        // readable bytes (caller's contract). Oversized blobs are refused.
        record.app_id = unsafe { copy_blob(&header.appId, MAX_APP_ID_BYTES) }.unwrap_or_default();
    }
    Some(record)
}

/// Number of slots in [`SubscriptionStats::by_type`]: one per
/// `FWPM_NET_EVENT_TYPE` value 0 to 10, and the last for any other value.
pub const NET_EVENT_TYPE_SLOTS: usize = 12;

/// Counters of one subscription, all since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SubscriptionStats {
    /// Net events of any type received from the engine.
    pub events: u64,
    /// Classify drops handed to the sink (the sink returned normally).
    pub delivered: u64,
    /// Events that were not classify drops, or were unusable, and were
    /// discarded.
    pub ignored: u64,
    /// Times the sink panicked. The panic was contained; that drop is lost.
    pub sink_panics: u64,
    /// Events received, by `FWPM_NET_EVENT_TYPE`: index `t` counts type `t`
    /// for 0 to 10 (3 = classify drop, 6 = classify allow, 7/8 =
    /// capability drop/allow, 9 = MAC-layer classify drop), index 11 every
    /// other value. A null event is not counted here. Only type 3 is
    /// converted; the rest are counted and discarded.
    pub by_type: [u64; NET_EVENT_TYPE_SLOTS],
}

type Sink = Box<dyn Fn(NetDrop) + Send + Sync>;
#[cfg(test)]
type RecordTap = Box<dyn Fn(&NetEventRecord) + Send + Sync>;

/// State shared between a subscription and the callback Windows invokes.
struct CallbackContext {
    sink: Sink,
    #[cfg(test)]
    tap: Option<RecordTap>,
    events: AtomicU64,
    delivered: AtomicU64,
    ignored: AtomicU64,
    sink_panics: AtomicU64,
    by_type: [AtomicU64; NET_EVENT_TYPE_SLOTS],
}

/// The [`SubscriptionStats::by_type`] slot of an event type.
fn type_slot(event_type: i32) -> usize {
    usize::try_from(event_type).ok().filter(|slot| *slot < NET_EVENT_TYPE_SLOTS - 1).unwrap_or(NET_EVENT_TYPE_SLOTS - 1)
}

impl CallbackContext {
    fn new(sink: Sink) -> Self {
        Self {
            sink,
            #[cfg(test)]
            tap: None,
            events: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            ignored: AtomicU64::new(0),
            sink_panics: AtomicU64::new(0),
            by_type: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn stats(&self) -> SubscriptionStats {
        SubscriptionStats {
            events: self.events.load(Ordering::Relaxed),
            delivered: self.delivered.load(Ordering::Relaxed),
            ignored: self.ignored.load(Ordering::Relaxed),
            sink_panics: self.sink_panics.load(Ordering::Relaxed),
            by_type: std::array::from_fn(|slot| self.by_type.get(slot).map_or(0, |c| c.load(Ordering::Relaxed))),
        }
    }

    /// Converts one event and hands it to the sink. May panic if the sink
    /// does; the caller contains that.
    ///
    /// # Safety
    /// As for [`copy_net_event`].
    unsafe fn handle_event(&self, event: *const FWPM_NET_EVENT5) {
        self.events.fetch_add(1, Ordering::Relaxed);
        // SAFETY: null or valid by the caller's contract; only the type tag is read.
        if let Some(event) = unsafe { event.as_ref() }
            && let Some(counter) = self.by_type.get(type_slot(event.r#type.0))
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: forwarded caller's contract.
        let record = unsafe { copy_net_event(event) };
        #[cfg(test)]
        if let (Some(tap), Some(record)) = (&self.tap, &record) {
            tap(record);
        }
        match record.as_ref().and_then(NetDrop::from_record) {
            Some(drop) => {
                (self.sink)(drop);
                self.delivered.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                self.ignored.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The function Windows calls for every net event. It must not unwind: any
/// panic raised while handling the event is caught here and counted.
///
/// # Safety
/// Called by the WFP client library with the context pointer registered in
/// `FwpmNetEventSubscribe4` and an event that is valid for the duration of
/// the call. Tests call it with the same guarantees.
unsafe extern "system" fn net_event_callback(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    // SAFETY: `context` is the pointer produced by `Arc::into_raw` in
    // `subscribe_boxed`; that strong reference is released only after
    // `FwpmNetEventUnsubscribe0` has returned successfully, and that call
    // does not return while a callback is running. A null pointer is
    // tolerated.
    let Some(context) = (unsafe { context.cast::<CallbackContext>().cast_const().as_ref() }) else {
        return;
    };
    // SAFETY: `event` is valid for this call (function contract).
    let outcome = catch_unwind(AssertUnwindSafe(|| unsafe { context.handle_event(event) }));
    if let Err(payload) = outcome {
        context.sink_panics.fetch_add(1, Ordering::Relaxed);
        // Dropping a panic payload can itself panic; contain that as well.
        if let Err(second) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
            std::mem::forget(second);
        }
    }
}

/// A live subscription to classify-drop net events. Dropping it unsubscribes.
///
/// The subscription borrows the [`Engine`], so the session cannot be closed
/// while it exists.
///
/// # Limits
/// * Net events must be collected by the engine
///   ([`Engine::net_event_options`]); otherwise subscribing fails with
///   [`WfpError::NetEventsDisabled`]. The crate does not switch collection on.
/// * Subscribing requires an elevated administrator.
/// * The engine may coalesce or drop events under load before they reach the
///   subscriber; this crate cannot observe such loss. Loss *after* delivery
///   (a full [`NetDropQueue`]) is counted.
/// * Events reach the subscriber late: up to about one second after the
///   engine's time stamp, in batches (see the [module documentation](self)).
/// * Unsubscribing can fail. Microsoft documents that
///   `FwpmNetEventUnsubscribe0` returns `FWP_E_TXN_IN_PROGRESS` inside an
///   open transaction; on Windows 11 26200.9974 the call was observed to
///   succeed there, so do not rely on either behaviour. Whenever the
///   unsubscribe call fails (for this or any other reason) the callback
///   state is intentionally leaked, so that a late callback still finds valid
///   memory, and the engine cancels the subscription when the session
///   closes. Dropping the subscription hides such a failure; call
///   [`NetEventSubscription::unsubscribe`], outside transactions, to see it.
pub struct NetEventSubscription<'e> {
    engine: &'e Engine,
    handle: HANDLE,
    context: Arc<CallbackContext>,
    /// The strong reference given to Windows as the callback context.
    lent: *const CallbackContext,
    active: bool,
}

impl fmt::Debug for NetEventSubscription<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetEventSubscription").field("active", &self.active).field("stats", &self.stats()).finish()
    }
}

impl<'e> NetEventSubscription<'e> {
    /// Subscribes and calls `sink` for every classify drop.
    ///
    /// `sink` runs on a thread of the WFP client library, possibly on
    /// several at once. It must be quick and must not call
    /// [`NetEventSubscription::unsubscribe`] or drop the subscription
    /// (unsubscribing waits for running callbacks and would deadlock). A
    /// panic in `sink` is contained and counted.
    ///
    /// Drops of *every* program and *every* filter on the machine are
    /// delivered, not only those caused by RADAR-13 filters; filter by
    /// [`NetDrop::filter_id`] or [`NetDrop::app_path`] as needed.
    pub fn subscribe<F>(engine: &'e Engine, sink: F) -> Result<Self, WfpError>
    where
        F: Fn(NetDrop) + Send + Sync + 'static,
    {
        Self::subscribe_context(engine, CallbackContext::new(Box::new(sink)))
    }

    /// Subscribes and collects classify drops in a new bounded queue of the
    /// given capacity (clamped as described in [`BoundedQueue::new`]).
    ///
    /// When the consumer is slower than the events arrive, the queue fills,
    /// new drops are discarded and counted; see
    /// [`BoundedQueue::take_refused`]. The queue can be cloned and read from
    /// any thread, and it outlives the subscription.
    pub fn subscribe_queue(engine: &'e Engine, capacity: usize) -> Result<(Self, NetDropQueue), WfpError> {
        let queue = NetDropQueue::new(capacity);
        let producer = queue.clone();
        let subscription = Self::subscribe(engine, move |drop| {
            producer.push(drop);
        })?;
        Ok((subscription, queue))
    }

    fn subscribe_context(engine: &'e Engine, context: CallbackContext) -> Result<Self, WfpError> {
        let context = Arc::new(context);
        let lent = Arc::into_raw(Arc::clone(&context));
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let mut handle = HANDLE::default();
        // SAFETY: the engine handle is open for the lifetime `'e`;
        // `subscription` is a zeroed structure (no template: all events);
        // the callback is an `extern "system"` function that never unwinds;
        // `lent` stays valid until it is reclaimed below or in `release`;
        // `handle` is a valid out-pointer.
        let result = unsafe {
            FwpmNetEventSubscribe4(
                engine.raw_handle(),
                &subscription,
                Some(net_event_callback),
                Some(lent.cast::<c_void>()),
                &mut handle,
            )
        };
        if let Err(error) = check("FwpmNetEventSubscribe4", result) {
            // SAFETY: the subscription was not created, so Windows holds no
            // copy of `lent`; this reclaims the reference made by `into_raw`.
            drop(unsafe { Arc::from_raw(lent) });
            return Err(error);
        }
        Ok(Self { engine, handle, context, lent, active: true })
    }

    /// Counters since the subscription was created.
    pub fn stats(&self) -> SubscriptionStats {
        self.context.stats()
    }

    /// Cancels the subscription and reports whether the engine accepted it.
    ///
    /// The call waits for a running callback to finish, so no sink call is
    /// in progress or will start after it returns successfully.
    ///
    /// # Errors
    /// Whatever `FwpmNetEventUnsubscribe0` reports. Microsoft documents
    /// [`WfpError::TransactionInProgress`] for a call made inside an open
    /// transaction of the same engine (Windows 11 26200.9974 accepted such a
    /// call, so it is not guaranteed). After an error the subscription stays
    /// registered until the session closes, events may still be delivered to
    /// the sink, and the callback state is leaked on purpose.
    pub fn unsubscribe(mut self) -> Result<(), WfpError> {
        self.release()
    }

    fn release(&mut self) -> Result<(), WfpError> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        // SAFETY: the engine handle is open (borrowed for `'e`) and `handle`
        // was returned by `FwpmNetEventSubscribe4` on it and not yet
        // released.
        let result = unsafe { FwpmNetEventUnsubscribe0(self.engine.raw_handle(), self.handle) };
        // On failure the reference lent to Windows is deliberately not
        // reclaimed: callbacks may still arrive and must find the context.
        check("FwpmNetEventUnsubscribe0", result)?;
        // SAFETY: unsubscribing succeeded; the documentation guarantees it
        // returns only after any running callback has completed, and no
        // further callback is made, so Windows no longer uses `lent`. This
        // releases the reference created by `Arc::into_raw`, exactly once
        // (`active` was true).
        drop(unsafe { Arc::from_raw(self.lent) });
        Ok(())
    }
}

impl Drop for NetEventSubscription<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Builders for synthetic events, shared with the engine tests.
    use super::*;
    use crate::appid::blob_for_tests;

    pub(crate) const ALL_FLAGS: u32 = FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
        | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
        | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET
        | FWPM_NET_EVENT_FLAG_APP_ID_SET
        | FWPM_NET_EVENT_FLAG_IP_VERSION_SET;

    /// A blocked outbound TCP connect from 127.0.0.1:50000 to 127.0.0.1:8080.
    pub(crate) fn v4_connect_record() -> NetEventRecord {
        NetEventRecord {
            timestamp: 134_000_000_000_000_000,
            flags: ALL_FLAGS,
            event_type: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP.0,
            ip_version: FWP_IP_VERSION_V4.0,
            ip_protocol: 6,
            local_v4: 0x7F00_0001,
            remote_v4: 0x7F00_0001,
            local_port: 50_000,
            remote_port: 8080,
            app_id: blob_for_tests(r"\device\harddiskvolume3\lab\client.exe"),
            classify_drop: Some(ClassifyDropRecord {
                filter_id: 70_001,
                layer_id: 48,
                reauth_reason: 0,
                ms_fwp_direction: MS_FWP_DIRECTION_OUT,
                is_loopback: true,
            }),
            ..NetEventRecord::default()
        }
    }

    pub(crate) fn subscribe_with_tap<'e>(
        engine: &'e Engine,
        sink: impl Fn(NetDrop) + Send + Sync + 'static,
        tap: impl Fn(&NetEventRecord) + Send + Sync + 'static,
    ) -> Result<NetEventSubscription<'e>, WfpError> {
        let mut context = CallbackContext::new(Box::new(sink));
        context.tap = Some(Box::new(tap));
        NetEventSubscription::subscribe_context(engine, context)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::appid::blob_for_tests;
    use std::sync::Mutex;
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_BYTE_ARRAY16, FWP_BYTE_BLOB, FWPM_NET_EVENT_CLASSIFY_DROP2, FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW,
        FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE,
    };
    use windows::core::BOOL;

    const APP: &str = r"\device\harddiskvolume3\lab\client.exe";

    #[test]
    fn converts_a_blocked_v4_connect() {
        let drop = NetDrop::from_record(&v4_connect_record()).unwrap();
        assert_eq!(
            drop,
            NetDrop {
                at_filetime: 134_000_000_000_000_000,
                app_path: Some(APP.to_string()),
                direction: Some(NetDirection::Outbound),
                protocol: Some(6),
                local_address: Some("127.0.0.1".parse().unwrap()),
                local_port: Some(50_000),
                remote_address: Some("127.0.0.1".parse().unwrap()),
                remote_port: Some(8080),
                scope_id: None,
                filter_id: FilterId(70_001),
                layer_id: 48,
                is_loopback: true,
                reauth_reason: None,
            }
        );
        assert_eq!(drop.layer(), Some(Layer::ConnectV4));
        assert!(!drop.is_reauthorization());
        assert_eq!(drop.utc_ms(), filetime_to_unix_ms(134_000_000_000_000_000));
    }

    #[test]
    fn v4_address_is_host_byte_order() {
        let mut record = v4_connect_record();
        record.remote_v4 = 0xC0A8_0A05;
        record.local_v4 = 0x0A00_0001;
        let drop = NetDrop::from_record(&record).unwrap();
        assert_eq!(drop.remote_address_text().as_deref(), Some("192.168.10.5"));
        assert_eq!(drop.local_address_text().as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn converts_a_blocked_v6_accept_with_scope() {
        let mut record = v4_connect_record();
        record.ip_version = FWP_IP_VERSION_V6.0;
        record.flags |= FWPM_NET_EVENT_FLAG_SCOPE_ID_SET;
        record.scope_id = 12;
        record.remote_v6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        record.local_v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        record.classify_drop =
            Some(ClassifyDropRecord { layer_id: 46, ms_fwp_direction: MS_FWP_DIRECTION_IN, ..Default::default() });
        let drop = NetDrop::from_record(&record).unwrap();
        assert_eq!(drop.direction, Some(NetDirection::Inbound));
        assert_eq!(drop.layer(), Some(Layer::RecvAcceptV6));
        assert_eq!(drop.remote_address, Some("fe80::1".parse().unwrap()));
        assert_eq!(drop.remote_address_text().as_deref(), Some("fe80::1%12"));
        // The zone belongs to the link-local address only, not to the loopback one.
        assert_eq!(drop.local_address_text().as_deref(), Some("::1"));
        assert_eq!(drop.scope_id, Some(12));
        assert!(!drop.is_loopback);
    }

    #[test]
    fn address_formatting() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(format_address(v4, None), "203.0.113.7");
        assert_eq!(format_address(v4, Some(5)), "203.0.113.7");
        assert_eq!(format_address(v6, None), "2001:db8::1");
        assert_eq!(format_address(v6, Some(0)), "2001:db8::1");
        // A global address has no zone, whatever the event carries.
        assert_eq!(format_address(v6, Some(7)), "2001:db8::1");
        assert_eq!(format_address("::1".parse().unwrap(), None), "::1");
        assert_eq!(format_address("::ffff:192.0.2.1".parse().unwrap(), None), "::ffff:192.0.2.1");

        // The value measured on loopback events: SCOPE_ID level 2 (link), zone 1.
        const MEASURED: u32 = 0x2000_0001;
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(format_address(link_local, Some(MEASURED)), "fe80::1%1");
        assert_eq!(format_address(link_local, Some(12)), "fe80::1%12");
        assert_eq!(format_address(link_local, Some(0x0FFF_FFFF)), "fe80::1%268435455");
        // Only level bits, no zone: nothing to append.
        assert_eq!(format_address(link_local, Some(0x2000_0000)), "fe80::1");
        assert_eq!(format_address(link_local, None), "fe80::1");
        // Loopback and IPv4 never get a zone (measured: both carried 0x20000001).
        assert_eq!(format_address("::1".parse().unwrap(), Some(MEASURED)), "::1");
        assert_eq!(format_address(v4, Some(MEASURED)), "203.0.113.7");
        assert_eq!(format_address("fec0::1".parse().unwrap(), Some(MEASURED)), "fec0::1");
    }

    #[test]
    fn fields_without_their_flag_are_absent_not_zero() {
        let mut record = v4_connect_record();
        record.flags = 0;
        let drop = NetDrop::from_record(&record).unwrap();
        assert_eq!(drop.app_path, None);
        assert_eq!(drop.protocol, None);
        assert_eq!(drop.local_address, None);
        assert_eq!(drop.remote_address, None);
        assert_eq!(drop.local_port, None);
        assert_eq!(drop.remote_port, None);
        assert_eq!(drop.scope_id, None);
        assert_eq!(drop.reauth_reason, None);
        // Filter, layer and the layer-derived direction do not depend on flags.
        assert_eq!(drop.filter_id, FilterId(70_001));
        assert_eq!(drop.direction, Some(NetDirection::Outbound));
    }

    #[test]
    fn address_needs_the_ip_version_flag_and_a_known_version() {
        let mut record = v4_connect_record();
        record.flags &= !FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
        let drop = NetDrop::from_record(&record).unwrap();
        assert_eq!(drop.remote_address, None);
        assert_eq!(drop.local_address, None);
        assert_eq!(drop.remote_port, Some(8080));

        let mut record = v4_connect_record();
        record.ip_version = 2; // FWP_IP_VERSION_NONE
        assert_eq!(NetDrop::from_record(&record).unwrap().remote_address, None);
        record.ip_version = -7;
        assert_eq!(NetDrop::from_record(&record).unwrap().remote_address, None);
    }

    #[test]
    fn other_event_types_and_missing_detail_are_not_drops() {
        let mut record = v4_connect_record();
        record.event_type = FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW.0;
        assert_eq!(NetDrop::from_record(&record), None);
        record.event_type = FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE.0;
        assert_eq!(NetDrop::from_record(&record), None);
        record.event_type = 9; // classify drop at the MAC layer
        assert_eq!(NetDrop::from_record(&record), None);
        record.event_type = i32::MIN;
        assert_eq!(NetDrop::from_record(&record), None);

        let mut record = v4_connect_record();
        record.classify_drop = None;
        assert_eq!(NetDrop::from_record(&record), None);
        assert_eq!(NetDrop::from_record(&NetEventRecord::default()), None);
    }

    #[test]
    fn direction_falls_back_to_packet_direction_outside_the_ale_layers() {
        let with = |layer_id, ms_fwp_direction| {
            let mut record = v4_connect_record();
            record.classify_drop = Some(ClassifyDropRecord { layer_id, ms_fwp_direction, ..Default::default() });
            NetDrop::from_record(&record).unwrap().direction
        };
        // On an ALE authorisation layer the layer wins, whatever the packet direction says.
        assert_eq!(with(48, MS_FWP_DIRECTION_IN), Some(NetDirection::Outbound));
        assert_eq!(with(44, MS_FWP_DIRECTION_OUT), Some(NetDirection::Inbound));
        assert_eq!(with(50, 0), Some(NetDirection::Outbound));
        // Elsewhere the packet direction is used ...
        assert_eq!(with(13, MS_FWP_DIRECTION_IN), Some(NetDirection::Inbound));
        assert_eq!(with(17, MS_FWP_DIRECTION_OUT), Some(NetDirection::Outbound));
        // ... and anything else (forward 0x3902, unset 0, garbage) is unknown.
        assert_eq!(with(8, 0x3902), None);
        assert_eq!(with(13, 0), None);
        assert_eq!(with(13, 1), None);
        assert_eq!(with(49, u32::MAX), None);
    }

    #[test]
    fn reauthorisation_reason_is_reported_only_with_its_flag() {
        let mut record = v4_connect_record();
        record.classify_drop = Some(ClassifyDropRecord { layer_id: 48, reauth_reason: 1, ..Default::default() });
        assert_eq!(NetDrop::from_record(&record).unwrap().reauth_reason, None);
        record.flags |= FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET;
        let drop = NetDrop::from_record(&record).unwrap();
        assert_eq!(drop.reauth_reason, Some(1));
        assert!(drop.is_reauthorization());
    }

    #[test]
    fn unusable_application_blob_is_absent() {
        let mut record = v4_connect_record();
        record.app_id = vec![0x61];
        assert_eq!(NetDrop::from_record(&record).unwrap().app_path, None);
        record.app_id = Vec::new();
        assert_eq!(NetDrop::from_record(&record).unwrap().app_path, None);
    }

    /// The image path of [`v4_connect_record`], as the event reports it.
    const RECORD_IMAGE: &str = r"\device\harddiskvolume3\lab\client.exe";

    #[test]
    fn network_attempt_for_a_known_process() {
        let drop = NetDrop::from_record(&v4_connect_record()).unwrap();
        let process = ProcessKey::new(4242, 134_000_000_000_000_000);
        assert_eq!(
            drop.to_network_attempt(Some(process)),
            ObservationKind::NetworkAttempt {
                process: Some(process),
                image: Some(RECORD_IMAGE.to_string()),
                direction: Some(NetDirection::Outbound),
                protocol: Some(6),
                remote_address: Some("127.0.0.1".to_string()),
                remote_port: Some(8080),
                local_port: Some(50_000),
                blocked: true,
                existing_connection: false,
            }
        );
    }

    #[test]
    fn network_attempt_without_a_process_names_the_image() {
        let drop = NetDrop::from_record(&v4_connect_record()).unwrap();
        let kind = drop.to_network_attempt(None);
        assert_eq!(kind.subject(), None);
        assert_eq!(
            kind,
            ObservationKind::NetworkAttempt {
                process: None,
                image: Some(RECORD_IMAGE.to_string()),
                direction: Some(NetDirection::Outbound),
                protocol: Some(6),
                remote_address: Some("127.0.0.1".to_string()),
                remote_port: Some(8080),
                local_port: Some(50_000),
                blocked: true,
                existing_connection: false,
            }
        );
        // The model's JSON for it: no process, the image as reported.
        let json = serde_json::to_value(&kind).unwrap();
        assert_eq!(json["type"], "network_attempt");
        assert_eq!(json["image"], RECORD_IMAGE);
        assert_eq!(json["local_port"], 50_000);
        assert_eq!(json["blocked"], true);
        assert_eq!(json["existing_connection"], false);
    }

    #[test]
    fn local_port_and_image_are_absent_when_the_event_lacks_them() {
        let mut record = v4_connect_record();
        record.flags &= !(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_APP_ID_SET);
        let drop = NetDrop::from_record(&record).unwrap();
        match drop.to_network_attempt(None) {
            ObservationKind::NetworkAttempt { process: None, image: None, local_port: None, .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        // Still an observation: neither field is required by the model.
        assert!(matches!(drop.attribute(&[]), Attribution::NoCandidate(_)));
    }

    #[test]
    fn existing_connection_follows_the_reauthorisation_flag_not_the_value() {
        // The shape measured in phase D of the lab experiment: the flag set, value 5.
        let mut record = v4_connect_record();
        record.flags |= FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET;
        record.classify_drop = Some(ClassifyDropRecord { layer_id: 48, reauth_reason: 5, ..Default::default() });
        let cut = NetDrop::from_record(&record).unwrap();
        assert_eq!(cut.reauth_reason, Some(5));
        let existing = |drop: &NetDrop| match drop.to_network_attempt(None) {
            ObservationKind::NetworkAttempt { existing_connection, blocked: true, .. } => existing_connection,
            other => panic!("unexpected {other:?}"),
        };
        assert!(existing(&cut));

        // Any value with the flag, including zero, means an existing connection ...
        for value in [0, 1, 4, u32::MAX] {
            record.classify_drop =
                Some(ClassifyDropRecord { layer_id: 48, reauth_reason: value, ..Default::default() });
            assert!(existing(&NetDrop::from_record(&record).unwrap()), "value {value}");
        }
        // ... and any value without the flag means a refused new attempt.
        record.flags &= !FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET;
        for value in [0, 5, u32::MAX] {
            record.classify_drop =
                Some(ClassifyDropRecord { layer_id: 48, reauth_reason: value, ..Default::default() });
            assert!(!existing(&NetDrop::from_record(&record).unwrap()), "value {value}");
        }
    }

    #[test]
    fn same_flow_compares_image_direction_protocol_addresses_and_ports() {
        let first = NetDrop::from_record(&v4_connect_record()).unwrap();
        // The shape measured in phase H: the first event of a held-back
        // connection carries the re-authorisation flag, its retransmissions
        // do not, and the engine stamps them later with another filter id.
        let mut later = first.clone();
        later.at_filetime += 3_000_000;
        later.reauth_reason = Some(5);
        later.filter_id = FilterId(1);
        later.scope_id = Some(9);
        assert!(first.same_flow(&later));
        assert!(later.same_flow(&first));

        let changes: [fn(&mut NetDrop); 7] = [
            |drop| drop.app_path = Some(r"\device\harddiskvolume3\lab\other.exe".into()),
            |drop| drop.direction = Some(NetDirection::Inbound),
            |drop| drop.protocol = Some(17),
            |drop| drop.local_address = None,
            |drop| drop.local_port = Some(50_001),
            |drop| drop.remote_address = Some("127.0.0.2".parse().unwrap()),
            |drop| drop.remote_port = None,
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let mut other = first.clone();
            change(&mut other);
            assert!(!first.same_flow(&other), "change {index}");
            // A field both events lack is equal.
            let mut both = first.clone();
            change(&mut both);
            assert!(both.same_flow(&other), "change {index}");
        }
    }

    #[test]
    fn link_local_flows_on_different_interfaces_are_distinct() {
        let mut first = NetDrop::from_record(&v4_connect_record()).unwrap();
        first.remote_address = Some("fe80::1".parse().unwrap());
        first.scope_id = Some(12);
        let mut other = first.clone();
        other.scope_id = Some(13);
        assert!(!first.same_flow(&other), "the same address in another zone is another peer");
        assert!(!other.same_flow(&first));
        other.scope_id = Some(0x2000_000c);
        assert!(first.same_flow(&other), "the scope level does not change the interface zone");
        other.scope_id = None;
        assert!(!first.same_flow(&other), "an unknown zone cannot identify interface 12");
        first.remote_address = Some("2001:db8::1".parse().unwrap());
        other.remote_address = first.remote_address;
        assert!(first.same_flow(&other), "global addresses do not depend on the zone");
        first.local_address = Some("fe80::2".parse().unwrap());
        other.local_address = first.local_address;
        assert!(!first.same_flow(&other), "a local link-local endpoint also needs its zone");
    }

    /// The four fields of a `NetworkAttempt` (plus the local port), as the observation has them.
    type Fields = (Option<NetDirection>, Option<u8>, Option<String>, Option<u16>, Option<u16>);

    fn fields(kind: &ObservationKind) -> Fields {
        match kind {
            ObservationKind::NetworkAttempt {
                direction,
                protocol,
                remote_address,
                remote_port,
                local_port,
                blocked: true,
                ..
            } => (*direction, *protocol, remote_address.clone(), *remote_port, *local_port),
            other => panic!("not a blocked network attempt: {other:?}"),
        }
    }

    #[test]
    fn a_missing_field_is_none_in_exactly_that_field() {
        let process = Some(ProcessKey::new(1, 1));
        let base = NetDrop::from_record(&v4_connect_record()).unwrap();
        let full: Fields =
            (Some(NetDirection::Outbound), Some(6), Some("127.0.0.1".to_string()), Some(8080), Some(50_000));
        assert_eq!(fields(&base.to_network_attempt(process)), full);

        // Each field alone, then every subset of the four: None in exactly the missing ones.
        for mask in 0u8..16 {
            let mut drop = base.clone();
            let mut expected = full.clone();
            if mask & 1 != 0 {
                drop.direction = None;
                expected.0 = None;
            }
            if mask & 2 != 0 {
                drop.protocol = None;
                expected.1 = None;
            }
            if mask & 4 != 0 {
                drop.remote_address = None;
                expected.2 = None;
            }
            if mask & 8 != 0 {
                drop.remote_port = None;
                expected.3 = None;
            }
            let kind = drop.to_network_attempt(process);
            assert_eq!(fields(&kind), expected, "mask {mask:#06b}");
            // The rest of the observation does not depend on what is missing.
            assert_eq!(kind.subject(), process);
            assert_eq!(kind.capability(), Some(r13_model::Capability::Net));
            // And every such drop is attributed like a complete one.
            assert_eq!(drop.attribute(&[ProcessKey::new(1, 1)]).observation(), &kind);
        }
    }

    #[test]
    fn missing_fields_come_from_missing_flags_and_serialise_as_null() {
        // The event carries no flags at all: only the layer-derived direction is left.
        let mut record = v4_connect_record();
        record.flags = 0;
        let drop = NetDrop::from_record(&record).unwrap();
        let kind = drop.to_network_attempt(None);
        assert_eq!(fields(&kind), (Some(NetDirection::Outbound), None, None, None, None));
        // Outside the ALE layers, an unknown packet direction is not reported either.
        record.classify_drop = Some(ClassifyDropRecord { layer_id: 13, ms_fwp_direction: 0, ..Default::default() });
        let bare = NetDrop::from_record(&record).unwrap().to_network_attempt(None);
        assert_eq!(fields(&bare), (None, None, None, None, None));
        let json = serde_json::to_value(&bare).unwrap();
        for field in ["process", "image", "direction", "protocol", "remote_address", "remote_port", "local_port"] {
            assert_eq!(json[field], serde_json::Value::Null, "{field}");
        }
        assert_eq!((json["blocked"].as_bool(), json["existing_connection"].as_bool()), (Some(true), Some(false)));
        let back: ObservationKind = serde_json::from_value(json).unwrap();
        assert_eq!(back, bare);
    }

    #[test]
    fn ports_are_passed_through_for_every_protocol() {
        let mut drop = NetDrop::from_record(&v4_connect_record()).unwrap();
        // ICMP: whatever the event carries in the port fields is passed on (see the module limits) ...
        drop.protocol = Some(1);
        assert_eq!(fields(&drop.to_network_attempt(None)).3, Some(8080));
        // ... and a missing port is None, not 0, for TCP, UDP and any other protocol alike.
        drop.remote_port = None;
        // TCP, UDP, ICMP, ICMPv6.
        for protocol in [6, 17, 1, 58] {
            drop.protocol = Some(protocol);
            assert_eq!(fields(&drop.to_network_attempt(None)).3, None, "protocol {protocol}");
        }
    }

    #[test]
    fn attribution_requires_exactly_one_exact_candidate() {
        let drop = NetDrop::from_record(&v4_connect_record()).unwrap();
        let a = ProcessKey::new(100, 5);
        let b = ProcessKey::new(200, 6);

        let unattributed = drop.to_network_attempt(None);

        assert_eq!(drop.attribute(&[]), Attribution::NoCandidate(unattributed.clone()));
        // A weak key (no creation time) must never be attributed to.
        assert_eq!(drop.attribute(&[ProcessKey::weak(100)]), Attribution::NoCandidate(unattributed.clone()));
        assert_eq!(
            drop.attribute(&[a, b]),
            Attribution::Ambiguous { candidates: 2, observation: unattributed.clone() }
        );
        // Same PID, different creation time: two instances.
        assert_eq!(
            drop.attribute(&[a, ProcessKey::new(100, 9)]),
            Attribution::Ambiguous { candidates: 2, observation: unattributed.clone() }
        );

        assert_eq!(drop.attribute(&[a]), Attribution::Attributed(drop.to_network_attempt(Some(a))));
        // Duplicates and weak keys do not make it ambiguous.
        assert_eq!(drop.attribute(&[a, a, ProcessKey::weak(7)]).process(), Some(a));
        // The order of the candidates does not matter.
        assert_eq!(drop.attribute(&[b, a]), drop.attribute(&[a, b]));
    }

    #[test]
    fn every_drop_yields_an_observation_and_only_one_names_a_process() {
        let complete = NetDrop::from_record(&v4_connect_record()).unwrap();
        // The same drop with the four optional fields missing: still an observation in every case.
        let mut sparse = complete.clone();
        (sparse.direction, sparse.protocol, sparse.remote_address, sparse.remote_port) = (None, None, None, None);
        let a = ProcessKey::new(100, 5);
        let b = ProcessKey::new(200, 6);
        let cases: [(&[ProcessKey], Option<ProcessKey>, Evidence); 4] = [
            (&[], None, Evidence::Observed),
            (&[ProcessKey::weak(100)], None, Evidence::Observed),
            (&[a], Some(a), Evidence::Derived),
            (&[a, b], None, Evidence::Observed),
        ];
        for drop in [&complete, &sparse] {
            for (candidates, process, evidence) in cases {
                let attribution = drop.attribute(candidates);
                assert_eq!(attribution.process(), process, "{candidates:?}");
                assert_eq!(attribution.evidence(), evidence, "{candidates:?}");
                let observation = attribution.observation().clone();
                match &observation {
                    ObservationKind::NetworkAttempt { process: named, image, blocked: true, .. } => {
                        assert_eq!(*named, process, "{candidates:?}");
                        // The image is the reported fact in every case.
                        assert_eq!(image.as_deref(), Some(RECORD_IMAGE), "{candidates:?}");
                    }
                    other => panic!("unexpected {other:?}"),
                }
                assert_eq!(observation, drop.to_network_attempt(process));
                assert_eq!(observation.subject(), process);
                assert_eq!(attribution.into_observation(), observation);
            }
        }
    }

    #[test]
    fn json_shape_round_trips() {
        let drop = NetDrop::from_record(&v4_connect_record()).unwrap();
        let json = serde_json::to_value(&drop).unwrap();
        // A FILETIME exceeds 2^53: a canonical decimal string, as in the model.
        assert_eq!(json["at_filetime"], "134000000000000000");
        assert_eq!(json["direction"], "outbound");
        assert_eq!(json["remote_address"], "127.0.0.1");
        assert_eq!(json["filter_id"], 70_001);
        assert_eq!(json["layer_id"], 48);
        assert_eq!(json["reauth_reason"], serde_json::Value::Null);
        let back: NetDrop = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, drop);
        // The number form, and any non-canonical string, are refused on input.
        for bad in [serde_json::json!(134_000_000_000_000_000u64), serde_json::json!("0134"), serde_json::json!("")] {
            let mut altered = json.clone();
            altered["at_filetime"] = bad.clone();
            assert!(serde_json::from_value::<NetDrop>(altered).is_err(), "{bad}");
        }
    }

    // ---- The FFI side, exercised with events built in ordinary memory ----

    /// A synthetic `FWPM_NET_EVENT5` plus the buffers it points into.
    struct Synthetic {
        event: FWPM_NET_EVENT5,
        _detail: Box<FWPM_NET_EVENT_CLASSIFY_DROP2>,
        _app: Vec<u8>,
    }

    fn synthetic_v4_drop(app: &str, remote_port: u16) -> Synthetic {
        let mut app_bytes = blob_for_tests(app);
        let mut detail = Box::new(FWPM_NET_EVENT_CLASSIFY_DROP2 {
            filterId: 70_001,
            layerId: 48,
            msFwpDirection: MS_FWP_DIRECTION_OUT,
            isLoopback: BOOL(1),
            ..Default::default()
        });
        let mut event = FWPM_NET_EVENT5::default();
        event.header.timeStamp = FILETIME { dwLowDateTime: 0x89AB_CDEF, dwHighDateTime: 0x01DC_0000 };
        event.header.flags = ALL_FLAGS;
        event.header.ipVersion = FWP_IP_VERSION_V4;
        event.header.ipProtocol = 6;
        event.header.Anonymous1.localAddrV4 = 0x7F00_0001;
        event.header.Anonymous2.remoteAddrV4 = 0x7F00_0001;
        event.header.localPort = 50_000;
        event.header.remotePort = remote_port;
        event.header.appId = FWP_BYTE_BLOB { size: app_bytes.len() as u32, data: app_bytes.as_mut_ptr() };
        event.r#type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
        event.Anonymous.classifyDrop = &raw mut *detail;
        Synthetic { event, _detail: detail, _app: app_bytes }
    }

    #[test]
    fn copies_a_synthetic_event() {
        let synthetic = synthetic_v4_drop(APP, 8080);
        // SAFETY: the event and everything it points to are owned by `synthetic`.
        let record = unsafe { copy_net_event(&synthetic.event) }.unwrap();
        assert_eq!(record.timestamp, 0x01DC_0000_89AB_CDEF);
        assert_eq!(record.flags, ALL_FLAGS);
        assert_eq!(record.ip_protocol, 6);
        assert_eq!(record.remote_v4, 0x7F00_0001);
        assert_eq!(record.remote_port, 8080);
        assert_eq!(record.app_id, blob_for_tests(APP));
        assert_eq!(
            record.classify_drop,
            Some(ClassifyDropRecord {
                filter_id: 70_001,
                layer_id: 48,
                reauth_reason: 0,
                ms_fwp_direction: MS_FWP_DIRECTION_OUT,
                is_loopback: true
            })
        );
        let drop = NetDrop::from_record(&record).unwrap();
        assert_eq!(drop.app_path.as_deref(), Some(APP));
        assert_eq!(drop.remote_address_text().as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn copies_v6_addresses() {
        let mut synthetic = synthetic_v4_drop(APP, 443);
        synthetic.event.header.ipVersion = FWP_IP_VERSION_V6;
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        synthetic.event.header.Anonymous1.localAddrV6 = FWP_BYTE_ARRAY16 { byteArray16: loopback };
        synthetic.event.header.Anonymous2.remoteAddrV6 = FWP_BYTE_ARRAY16 { byteArray16: loopback };
        // SAFETY: the event and everything it points to are owned by `synthetic`.
        let record = unsafe { copy_net_event(&synthetic.event) }.unwrap();
        assert_eq!(record.remote_v6, loopback);
        assert_eq!(record.remote_v4, 0);
        assert_eq!(NetDrop::from_record(&record).unwrap().remote_address_text().as_deref(), Some("::1"));
    }

    #[test]
    fn null_and_foreign_events_are_not_copied() {
        // SAFETY: null is allowed.
        assert_eq!(unsafe { copy_net_event(std::ptr::null()) }, None);

        let mut synthetic = synthetic_v4_drop(APP, 1);
        synthetic.event.r#type = FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW;
        // SAFETY: valid event; the union is not read for this type.
        assert_eq!(unsafe { copy_net_event(&synthetic.event) }, None);

        let mut synthetic = synthetic_v4_drop(APP, 1);
        synthetic.event.Anonymous.classifyDrop = std::ptr::null_mut();
        // SAFETY: valid event with a null detail pointer, which is handled.
        assert_eq!(unsafe { copy_net_event(&synthetic.event) }, None);
    }

    #[test]
    fn application_blob_is_bounded_and_flag_gated() {
        let mut synthetic = synthetic_v4_drop(APP, 1);
        synthetic.event.header.flags &= !FWPM_NET_EVENT_FLAG_APP_ID_SET;
        // SAFETY: valid event; the blob is not read without its flag.
        let record = unsafe { copy_net_event(&synthetic.event) }.unwrap();
        assert!(record.app_id.is_empty());

        // A blob that claims to be larger than the cap is refused without
        // reading it (the claimed size exceeds the real buffer on purpose).
        let mut synthetic = synthetic_v4_drop(APP, 1);
        synthetic.event.header.appId.size = (MAX_APP_ID_BYTES + 2) as u32;
        // SAFETY: `copy_blob` rejects the size before touching the data.
        let record = unsafe { copy_net_event(&synthetic.event) }.unwrap();
        assert!(record.app_id.is_empty());
        assert_eq!(NetDrop::from_record(&record).unwrap().app_path, None);

        let mut synthetic = synthetic_v4_drop(APP, 1);
        synthetic.event.header.appId.data = std::ptr::null_mut();
        // SAFETY: a null data pointer is rejected before any read.
        let record = unsafe { copy_net_event(&synthetic.event) }.unwrap();
        assert!(record.app_id.is_empty());
    }

    fn context_collecting(into: &Arc<Mutex<Vec<NetDrop>>>) -> CallbackContext {
        let sink_target = Arc::clone(into);
        CallbackContext::new(Box::new(move |drop| sink_target.lock().unwrap().push(drop)))
    }

    #[test]
    fn callback_delivers_drops_and_counts_everything() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let context = context_collecting(&received);
        let context_ptr = (&raw const context).cast_mut().cast::<c_void>();

        let drop_event = synthetic_v4_drop(APP, 8080);
        let mut other = synthetic_v4_drop(APP, 8080);
        other.event.r#type = FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW;

        // SAFETY: `context_ptr` points to a live `CallbackContext` and the
        // events are valid, as the callback contract requires.
        unsafe {
            net_event_callback(context_ptr, &drop_event.event);
            net_event_callback(context_ptr, &other.event);
            net_event_callback(context_ptr, std::ptr::null());
            net_event_callback(context_ptr, &drop_event.event);
        }
        let mut by_type = [0; NET_EVENT_TYPE_SLOTS];
        by_type[3] = 2; // two classify drops
        by_type[6] = 1; // one classify allow; the null event has no type
        assert_eq!(context.stats(), SubscriptionStats { events: 4, delivered: 2, ignored: 2, sink_panics: 0, by_type });
        let received = received.lock().unwrap();
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].remote_port, Some(8080));
        assert_eq!(received[0].app_path.as_deref(), Some(APP));
    }

    #[test]
    fn callback_tolerates_a_null_context() {
        let event = synthetic_v4_drop(APP, 1);
        // SAFETY: a null context is explicitly tolerated; the event is valid.
        unsafe { net_event_callback(std::ptr::null_mut(), &event.event) };
    }

    #[test]
    fn a_panicking_sink_never_unwinds_out_of_the_callback() {
        let context = CallbackContext::new(Box::new(|drop: NetDrop| {
            if drop.remote_port == Some(666) {
                panic!("sink failure injected by the test");
            }
        }));
        let context_ptr = (&raw const context).cast_mut().cast::<c_void>();
        let bad = synthetic_v4_drop(APP, 666);
        let good = synthetic_v4_drop(APP, 80);
        // SAFETY: live context, valid events. If the panic escaped the
        // `extern "system"` function the process would abort here.
        unsafe {
            net_event_callback(context_ptr, &bad.event);
            net_event_callback(context_ptr, &good.event);
            net_event_callback(context_ptr, &bad.event);
        }
        let mut by_type = [0; NET_EVENT_TYPE_SLOTS];
        by_type[3] = 3;
        assert_eq!(context.stats(), SubscriptionStats { events: 3, delivered: 1, ignored: 0, sink_panics: 2, by_type });
    }

    #[test]
    fn event_types_are_counted_in_their_slots() {
        assert_eq!(type_slot(0), 0);
        assert_eq!(type_slot(3), 3);
        assert_eq!(type_slot(10), 10);
        assert_eq!(type_slot(11), NET_EVENT_TYPE_SLOTS - 1);
        assert_eq!(type_slot(i32::MAX), NET_EVENT_TYPE_SLOTS - 1);
        assert_eq!(type_slot(-1), NET_EVENT_TYPE_SLOTS - 1);
        assert_eq!(type_slot(i32::MIN), NET_EVENT_TYPE_SLOTS - 1);

        let context = CallbackContext::new(Box::new(|_| {}));
        let context_ptr = (&raw const context).cast_mut().cast::<c_void>();
        for event_type in [3, 6, 7, 9, 9, 42, -5] {
            let mut synthetic = synthetic_v4_drop(APP, 1);
            synthetic.event.r#type =
                windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_NET_EVENT_TYPE(event_type);
            // SAFETY: live context; a valid event whose union is read only for type 3.
            unsafe { net_event_callback(context_ptr, &synthetic.event) };
        }
        let stats = context.stats();
        assert_eq!((stats.events, stats.delivered, stats.ignored), (7, 1, 6));
        assert_eq!(stats.by_type, [0, 0, 0, 1, 0, 0, 1, 1, 0, 2, 0, 2]);
        assert_eq!(stats.by_type.iter().sum::<u64>(), stats.events);
    }

    #[test]
    fn a_slow_consumer_loses_only_what_does_not_fit_and_it_is_counted() {
        let queue = NetDropQueue::new(2);
        let producer = queue.clone();
        let context = CallbackContext::new(Box::new(move |drop| {
            producer.push(drop);
        }));
        let context_ptr = (&raw const context).cast_mut().cast::<c_void>();
        for port in 1..=5u16 {
            let event = synthetic_v4_drop(APP, port);
            // SAFETY: live context, valid event.
            unsafe { net_event_callback(context_ptr, &event.event) };
        }
        // All five reached the sink; the queue kept the first two.
        assert_eq!(context.stats().delivered, 5);
        let stats = queue.stats();
        assert_eq!((stats.accepted, stats.refused, stats.queued), (2, 3, 2));
        assert_eq!(queue.take_refused(), 3);
        let kept: Vec<_> = queue.drain().into_iter().map(|d| d.remote_port).collect();
        assert_eq!(kept, vec![Some(1), Some(2)]);
    }
}
