//! Drops by filters that are not RADAR-13's: where a drop came from, and
//! whether it is a unicast packet that another machine sent to this one.
//!
//! The subscription ([`crate::NetEventSubscription`]) delivers every classify
//! drop of the machine. Since model v4 the service routes them by origin:
//! drops of RADAR-13's own filters become `NetworkAttempt` observations as
//! before; inbound unicast drops of *other* filters feed port-scan detection
//! and a per-minute summary. This module gives it the two answers it needs.
//!
//! # Origin of a drop ([`DropClassifier::classify`], [`classify_origin`])
//!
//! A drop names the filter that dropped the packet by its run-time id
//! ([`crate::NetDrop::filter_id`]). The origin is decided by the first rule
//! that applies:
//!
//! 1. **Own, by the caller's knowledge.** The caller says the id is one of
//!    RADAR-13's filters (for the service: [`crate::BlockSet::app_of_filter`]
//!    knows it, or the filter left the block set a few seconds ago). This
//!    rule needs no engine call. It covers a RADAR-13 filter that was deleted
//!    before its late event arrived **only if the caller still remembers the
//!    id**: the service keeps the ids of removed filters for a short grace
//!    period; an event that arrives later than that falls through to rule 4
//!    (the filter no longer exists).
//! 2. **Own, by the engine.** The engine still has the filter and its
//!    provider key is the provider key of one of RADAR-13's three object
//!    sets ([`crate::WfpMode::provider_key`]: Dev, Installed or Lab;
//!    [`FilterFacts::object_set`] tells which). A drop of a persistent filter
//!    added before the current session (or by another RADAR-13 process) is
//!    therefore still RADAR-13's.
//! 3. **Port-scanning prevention.** The engine still has the filter, its
//!    provider is the Windows Firewall (`FWPM_PROVIDER_MPSSVC_WF`), and it
//!    has one of the two shapes of the built-in port-scanning prevention
//!    ([`FilterFacts::is_port_scanning_prevention`]), the same two halves as
//!    Microsoft's sample "Preventing Port Scanning"
//!    (learn.microsoft.com/windows/win32/fwp/preventing-port-scanning):
//!    * **ICMP-error side:** layer `FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4` or
//!      `_V6`, action block, and an equality condition on the local-port
//!      field, which at these layers is the ICMP type. It suppresses the
//!      ICMP error that tells a remote that a UDP port is closed.
//!    * **Transport side:** layer `FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD`
//!      or `_V6_DISCARD`, action callout-terminating with the built-in
//!      callout `FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP` or `_V6_`.
//!      It drops a packet the stack is about to discard (no socket for it)
//!      without the TCP reset or ICMP error that would answer it; measured
//!      for TCP and UDP.
//!
//!    Measured on build 26200.9974 with [`crate::Engine::filter_facts_where`]:
//!    the Windows Firewall keeps 28 filters named "Port Scanning Prevention
//!    Filter" (`netsh wfp show filters` lists only the 20 at the ICMP-error
//!    layers); 14 of them can drop and have exactly these shapes (IPv4 ICMP
//!    error: 6 block filters, type 3; IPv6: 4, types 1 and 4; each transport
//!    discard layer: 2 silent-drop callouts), the other 14 permit (a drop can
//!    only name a blocking filter). No other filter at these layers has
//!    either shape. The display name is not relied on: it may be localised.
//!
//!    The events, measured with `examples/wfp_inbound_watch.rs`
//!    (`lab/results/26200.9974/wfp-inbound-watch.json`): every one is a
//!    classify drop. A **transport-discard** drop is reported only while the
//!    engine's port-scanning drop keyword is set ([`crate::options`]); it
//!    carries direction inbound, protocol TCP or UDP, both addresses and
//!    ports, and no application (no socket exists). An **ICMP-error** drop
//!    was reported with the keywords as found (`0`) as well; it carries
//!    direction outbound, protocol ICMP, the original sender as remote
//!    address and no ports, so the closed port is not knowable from it and it
//!    is not an inbound unicast drop (below).
//! 4. **Another filter** in every other case: a Windows Firewall rule, the
//!    firewall's default policy, another product's filter, or a filter that
//!    no longer exists when it is looked up ([`ClassifierStats::gone`]
//!    counts those; their origin cannot be checked any more).
//!
//! What an origin does **not** prove: "port-scanning prevention" says which
//! filter dropped the packet, not that anybody scanned. Any packet for which
//! no socket exists produces the same drop: a DNS answer or a TCP segment
//! from a web server arriving after the local socket closed, a game client,
//! a discovery protocol. Measured with the keyword set (the counts are in
//! the result file named above, under `earlier_bit_on_runs`): 17 of 223
//! transport-discard drops in 300 s were UDP from source port 53. That is
//! consistent with late DNS answers, but it was not verified: only port
//! classes and port numbers below 256 were recorded, and a scanner that
//! sends from port 53 leaves the same record.
//! In a second run of 180 s, one remote whose inbound unicast drops of the
//! passive watch all came from a well-known source port to a dynamic local
//! port raised a scan alert (accepted packets are never seen, so what else
//! it sent is unknown). Since model v4b the service does not feed such reply-shaped drops
//! to the port-scan detector (`r13_analytics::scan::is_reply_shaped`); this
//! crate only reports the ports and leaves that decision to its caller.
//!
//! # The filter cache ([`DropClassifier`])
//!
//! Rules 2 to 4 need the filter, read with one engine call
//! ([`crate::Engine::filter_facts`]). The classifier keeps the origin of
//! every filter it has looked up, keyed by run-time id:
//!
//! * at most [`MAX_CACHED_FILTERS`] (4096) ids; when a new id would exceed
//!   the cap, the id that was looked up longest ago is evicted (first in,
//!   first out) and counted in [`ClassifierStats::evicted`]. An evicted id
//!   is simply looked up again when it reappears. 4096 is far above the few
//!   dozen distinct filters that drop traffic on a desktop, so eviction
//!   means unusual churn;
//! * a filter that is not found is **not** cached (rule 4, counted as
//!   gone), and an engine error is returned to the caller and not cached;
//! * run-time ids are assigned by the engine and are valid until the
//!   filter is deleted or the Base Filtering Engine restarts. Within one run
//!   of the engine the ids were observed to grow (a filter added again after
//!   its deletion got a new, higher id), but Microsoft does not document
//!   that they are never reused. If an id were reused while its old entry is
//!   cached, drops of the new filter would get the old filter's origin until
//!   the entry is evicted. After a restart of the engine ids start again,
//!   so the caller must call [`DropClassifier::clear`] whenever it opens a
//!   new engine session.
//!
//! # Inbound unicast from another machine ([`crate::NetDrop::inbound_unicast_remote`])
//!
//! Port-scan detection is fed only packets that another machine addressed
//! to this one. A drop qualifies when every step holds:
//!
//! 1. its direction is reported and is inbound;
//! 2. the engine did not mark it as loopback traffic;
//! 3. the remote (source) address is reported and, after an IPv4-mapped
//!    IPv6 address is turned into IPv4, is of class [`AddressClass::Lan`]
//!    or [`AddressClass::Internet`] (not loopback, unspecified, multicast
//!    or the IPv4 limited broadcast);
//! 4. the local (destination) address is reported and is not multicast,
//!    not the IPv4 limited broadcast `255.255.255.255`, not unspecified and
//!    not loopback.
//!
//! The answer is the canonical remote address. Not knowable from the event:
//! whether the destination was a **subnet-directed broadcast** (for example
//! `192.168.1.255` on a `/24`). The event carries no prefix length, so such
//! an address looks like a unicast address. Without the inbound-broadcast
//! keyword (`0x02`) the engine does not record inbound broadcast drops at
//! all (Microsoft: "Inbound, only unicast events are collected" by
//! default); whether the engine counts a subnet-directed broadcast as
//! broadcast there was not measured.
//!
//! # Address classes ([`AddressClass::of`])
//!
//! 1. An IPv4-mapped IPv6 address is classified as its IPv4 address.
//! 2. Loopback (`127.0.0.0/8`, `::1`), unspecified, multicast and the IPv4
//!    limited broadcast get their own class.
//! 3. Every other address is unicast, and its class is the model's
//!    [`NetScope::of`] (since model v4): [`AddressClass::Lan`] for
//!    `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`,
//!    `fe80::/10`, `fc00::/7`; [`AddressClass::Internet`] for the rest,
//!    including the shared ISP space `100.64.0.0/10`.
//!    [`AddressClass::scope`] gives the scope back.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use r13_model::{NetDirection, NetScope};
use serde::{Deserialize, Serialize};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_CALLOUT_TERMINATING, FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
    FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP, FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
    FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
    FWPM_PROVIDER_MPSSVC_WF,
};

use crate::engine::{Engine, FilterId};
use crate::error::WfpError;
use crate::events::NetDrop;
use crate::guid::Guid;
use crate::mode::WfpMode;

/// Largest number of filter ids whose origin a [`DropClassifier`] keeps.
/// See *The filter cache* in the [module documentation](self).
pub const MAX_CACHED_FILTERS: usize = 4096;

/// Provider key of the Windows Firewall (`FWPM_PROVIDER_MPSSVC_WF`).
pub const WINDOWS_FIREWALL_PROVIDER: Guid = Guid::from_windows(&FWPM_PROVIDER_MPSSVC_WF);

/// Which kind of filter dropped a packet. See the
/// [module documentation](self) for the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropOrigin {
    /// One of RADAR-13's own filters.
    Own,
    /// The built-in port-scanning prevention filter of the Windows Firewall.
    PortScanPrevention,
    /// Any other filter: Windows Firewall rules and default policy, other
    /// products, or a filter that no longer exists.
    OtherFilter,
}

/// What the engine says about one filter, as far as the origin of its
/// drops depends on it ([`crate::Engine::filter_facts`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FilterFacts {
    /// Run-time id.
    pub id: FilterId,
    /// Management key.
    pub key: Guid,
    /// Display name, as the engine returns it (may be localised; not relied
    /// on by the classification).
    pub name: String,
    /// Provider key; `None` for a filter without a provider.
    pub provider: Option<Guid>,
    /// Layer key.
    pub layer_key: Guid,
    /// Sublayer key.
    pub sublayer_key: Guid,
    /// Raw `FWP_ACTION_TYPE` (`0x1001` block, `0x1002` permit, `0x5003`
    /// callout-terminating, others as the engine reports them).
    pub action_type: u32,
    /// The callout key, when the action is a callout
    /// (`FWP_ACTION_FLAG_CALLOUT` set in `action_type`).
    pub callout_key: Option<Guid>,
    /// Value of the first `FWPM_CONDITION_IP_LOCAL_PORT == <uint16>`
    /// condition, if the filter has one. At the ICMP-error layers this field
    /// holds the ICMP type.
    pub local_port_equals: Option<u16>,
}

impl FilterFacts {
    /// Whether the filter is RADAR-13's, of any of the three object sets
    /// (rule 2).
    pub fn is_own(&self) -> bool {
        self.object_set().is_some()
    }

    /// The RADAR-13 object set whose provider key the filter carries, or
    /// `None` for a filter of anyone else (or without a provider).
    pub fn object_set(&self) -> Option<WfpMode> {
        self.provider.and_then(WfpMode::of_provider)
    }

    /// Whether the filter has one of the two shapes of the built-in
    /// port-scanning prevention filter (rule 3 of the
    /// [module documentation](self)), both with the Windows Firewall as
    /// provider:
    ///
    /// * ICMP-error side: an outbound ICMP-error layer, action block, and an
    ///   ICMP-type condition;
    /// * transport side: an inbound transport discard layer, action
    ///   callout-terminating with the built-in silent-drop callout of that
    ///   IP version (measured to drop TCP and UDP).
    pub fn is_port_scanning_prevention(&self) -> bool {
        if self.provider != Some(WINDOWS_FIREWALL_PROVIDER) {
            return false;
        }
        let key = |guid| Guid::from_windows(guid);
        let icmp_side = (self.layer_key == key(&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4)
            || self.layer_key == key(&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6))
            && self.action_type == FWP_ACTION_BLOCK.0
            && self.local_port_equals.is_some();
        let silent_drop = |layer, callout| {
            self.layer_key == key(layer)
                && self.action_type == FWP_ACTION_CALLOUT_TERMINATING.0
                && self.callout_key == Some(key(callout))
        };
        let transport_side =
            silent_drop(&FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, &FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP)
                || silent_drop(
                    &FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                    &FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP,
                );
        icmp_side || transport_side
    }

    /// The origin of every drop this filter causes (rules 2 to 4).
    pub fn origin(&self) -> DropOrigin {
        if self.is_own() {
            DropOrigin::Own
        } else if self.is_port_scanning_prevention() {
            DropOrigin::PortScanPrevention
        } else {
            DropOrigin::OtherFilter
        }
    }
}

/// The origin of a drop from what is known (the four rules of the
/// [module documentation](self)): `own_id` is the caller's knowledge (rule
/// 1), `facts` the engine's answer for the drop's filter, `None` when no
/// filter has that id.
pub fn classify_origin(own_id: bool, facts: Option<&FilterFacts>) -> DropOrigin {
    if own_id {
        return DropOrigin::Own;
    }
    facts.map_or(DropOrigin::OtherFilter, FilterFacts::origin)
}

/// Counters of a [`DropClassifier`] since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ClassifierStats {
    /// Drops classified.
    pub classified: u64,
    /// Drops decided by the caller's own-id knowledge (rule 1).
    pub own_by_caller: u64,
    /// Drops answered from the cache.
    pub hits: u64,
    /// Engine lookups made.
    pub lookups: u64,
    /// Lookups that found no filter (rule 4, not cached).
    pub gone: u64,
    /// Lookups that failed with an engine error (returned, not cached).
    pub errors: u64,
    /// Cache entries evicted at [`MAX_CACHED_FILTERS`].
    pub evicted: u64,
    /// Entries in the cache now.
    pub cached: usize,
}

/// Classifies drops by origin, with a bounded cache of filter lookups. See
/// the [module documentation](self).
#[derive(Debug, Default)]
pub struct DropClassifier {
    origins: HashMap<FilterId, DropOrigin>,
    /// Cached ids, oldest lookup first.
    order: VecDeque<FilterId>,
    stats: ClassifierStats,
}

impl DropClassifier {
    /// An empty classifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// The origin of `drop` (rules 1 to 4). `own_id` is the caller's
    /// knowledge that the drop's filter id is a RADAR-13 filter; with
    /// `true` no engine call is made.
    ///
    /// # Errors
    /// The engine's error when the filter lookup fails; nothing is cached
    /// then, and the next drop of that filter is looked up again.
    pub fn classify(&mut self, engine: &Engine, drop: &NetDrop, own_id: bool) -> Result<DropOrigin, WfpError> {
        self.classify_with(drop.filter_id, own_id, |id| engine.filter_facts(id))
    }

    /// [`DropClassifier::classify`] with the lookup supplied by the caller.
    fn classify_with(
        &mut self,
        id: FilterId,
        own_id: bool,
        lookup: impl FnOnce(FilterId) -> Result<Option<FilterFacts>, WfpError>,
    ) -> Result<DropOrigin, WfpError> {
        if own_id {
            self.stats.classified = self.stats.classified.saturating_add(1);
            self.stats.own_by_caller = self.stats.own_by_caller.saturating_add(1);
            return Ok(DropOrigin::Own);
        }
        if let Some(origin) = self.origins.get(&id) {
            self.stats.classified = self.stats.classified.saturating_add(1);
            self.stats.hits = self.stats.hits.saturating_add(1);
            return Ok(*origin);
        }
        self.stats.lookups = self.stats.lookups.saturating_add(1);
        let facts = match lookup(id) {
            Ok(facts) => facts,
            Err(error) => {
                self.stats.errors = self.stats.errors.saturating_add(1);
                return Err(error);
            }
        };
        self.stats.classified = self.stats.classified.saturating_add(1);
        let Some(facts) = facts else {
            self.stats.gone = self.stats.gone.saturating_add(1);
            return Ok(classify_origin(false, None));
        };
        let origin = classify_origin(false, Some(&facts));
        self.insert(id, origin);
        Ok(origin)
    }

    fn insert(&mut self, id: FilterId, origin: DropOrigin) {
        if self.origins.len() >= MAX_CACHED_FILTERS
            && let Some(oldest) = self.order.pop_front()
        {
            self.origins.remove(&oldest);
            self.stats.evicted = self.stats.evicted.saturating_add(1);
        }
        if self.origins.insert(id, origin).is_none() {
            self.order.push_back(id);
        }
    }

    /// Forgets every cached origin. Call it whenever a new engine session is
    /// opened: after a restart of the Base Filtering Engine run-time ids
    /// start again and may name other filters.
    pub fn clear(&mut self) {
        self.origins.clear();
        self.order.clear();
    }

    /// The cached origin of a filter id, if any; no engine call.
    pub fn cached(&self, id: FilterId) -> Option<DropOrigin> {
        self.origins.get(&id).copied()
    }

    /// Counters since creation (`cached` is the current size).
    pub fn stats(&self) -> ClassifierStats {
        ClassifierStats { cached: self.origins.len(), ..self.stats }
    }
}

/// The class of an IP address, for routing inbound drops and for the lab's
/// counts. See *Address classes* in the [module documentation](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressClass {
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// `0.0.0.0`, `::`.
    Unspecified,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// The IPv4 limited broadcast `255.255.255.255` (subnet-directed
    /// broadcasts cannot be recognised from the address alone).
    Broadcast,
    /// A unicast address of [`NetScope::Lan`].
    Lan,
    /// Every other unicast address ([`NetScope::Internet`]).
    Internet,
}

impl AddressClass {
    /// Classifies `address`; an IPv4-mapped IPv6 address is classified as
    /// its IPv4 address. Pure.
    pub fn of(address: IpAddr) -> AddressClass {
        let address = address.to_canonical();
        if address.is_loopback() {
            return AddressClass::Loopback;
        }
        if address.is_unspecified() {
            return AddressClass::Unspecified;
        }
        if address.is_multicast() {
            return AddressClass::Multicast;
        }
        if let IpAddr::V4(v4) = address
            && v4.is_broadcast()
        {
            return AddressClass::Broadcast;
        }
        match NetScope::of(address) {
            NetScope::Lan => AddressClass::Lan,
            NetScope::Internet => AddressClass::Internet,
        }
    }

    /// Whether the class is a unicast address of another machine
    /// ([`AddressClass::Lan`] or [`AddressClass::Internet`]).
    pub fn is_remote_unicast(self) -> bool {
        matches!(self, AddressClass::Lan | AddressClass::Internet)
    }

    /// The model's scope of a unicast class; `None` for loopback,
    /// unspecified, multicast and broadcast.
    pub fn scope(self) -> Option<NetScope> {
        match self {
            AddressClass::Lan => Some(NetScope::Lan),
            AddressClass::Internet => Some(NetScope::Internet),
            AddressClass::Loopback | AddressClass::Unspecified | AddressClass::Multicast | AddressClass::Broadcast => {
                None
            }
        }
    }
}

impl NetDrop {
    /// The canonical remote address when the drop is a unicast packet that
    /// another machine sent to this one; `None` otherwise. The four steps
    /// are in the [`crate::inbound`] module documentation.
    pub fn inbound_unicast_remote(&self) -> Option<IpAddr> {
        if self.direction != Some(NetDirection::Inbound) || self.is_loopback {
            return None;
        }
        let remote = self.remote_address?.to_canonical();
        if !AddressClass::of(remote).is_remote_unicast() {
            return None;
        }
        match AddressClass::of(self.local_address?) {
            AddressClass::Lan | AddressClass::Internet => Some(remote),
            AddressClass::Loopback | AddressClass::Unspecified | AddressClass::Multicast | AddressClass::Broadcast => {
                None
            }
        }
    }

    /// [`AddressClass::of`] the remote address, if reported.
    pub fn remote_class(&self) -> Option<AddressClass> {
        self.remote_address.map(AddressClass::of)
    }

    /// [`AddressClass::of`] the local address, if reported.
    pub fn local_class(&self) -> Option<AddressClass> {
        self.local_address.map(AddressClass::of)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_PERMIT, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
        FWPM_PROVIDER_MPSSVC_WSH, FWPM_SUBLAYER_MPSSVC_WF,
    };

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The shape measured for an IPv4 instance of the built-in filter.
    fn port_scanning_v4() -> FilterFacts {
        FilterFacts {
            id: FilterId(347_128),
            key: Guid(0xa1a7e073_9949_426a_8be6_3d64e1f2de6e),
            name: "Port Scanning Prevention Filter".into(),
            provider: Some(WINDOWS_FIREWALL_PROVIDER),
            layer_key: Guid::from_windows(&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4),
            sublayer_key: Guid::from_windows(&FWPM_SUBLAYER_MPSSVC_WF),
            action_type: FWP_ACTION_BLOCK.0,
            callout_key: None,
            local_port_equals: Some(3),
        }
    }

    /// The shape measured for the transport side (inbound transport discard, silent-drop callout).
    fn silent_drop(v6: bool) -> FilterFacts {
        let (layer, callout) = if v6 {
            (FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP)
        } else {
            (FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP)
        };
        FilterFacts {
            layer_key: Guid::from_windows(&layer),
            action_type: FWP_ACTION_CALLOUT_TERMINATING.0,
            callout_key: Some(Guid::from_windows(&callout)),
            local_port_equals: None,
            ..port_scanning_v4()
        }
    }

    #[test]
    fn the_transport_side_is_the_silent_drop_callout_at_the_transport_discard_layers() {
        for v6 in [false, true] {
            assert!(silent_drop(v6).is_port_scanning_prevention(), "v6 {v6}");
            assert_eq!(silent_drop(v6).origin(), DropOrigin::PortScanPrevention);
        }
        let changes: [fn(&mut FilterFacts); 6] = [
            // The permit instances at the same layers never drop anything.
            |facts| {
                facts.action_type = FWP_ACTION_PERMIT.0;
                facts.callout_key = None;
            },
            |facts| facts.callout_key = None,
            |facts| facts.callout_key = Some(Guid(0x1234)),
            // The IPv6 callout at the IPv4 layer.
            |facts| facts.callout_key = Some(Guid::from_windows(&FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP)),
            |facts| facts.layer_key = Guid::from_windows(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            |facts| facts.provider = Some(Guid::from_windows(&FWPM_PROVIDER_MPSSVC_WSH)),
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let mut facts = silent_drop(false);
            change(&mut facts);
            assert_eq!(facts.origin(), DropOrigin::OtherFilter, "change {index}");
        }
    }

    fn firewall_rule() -> FilterFacts {
        FilterFacts {
            id: FilterId(70_000),
            name: "Some inbound rule".into(),
            layer_key: Guid::from_windows(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            local_port_equals: Some(445),
            ..port_scanning_v4()
        }
    }

    #[test]
    fn port_scanning_prevention_is_recognised_by_shape_not_name() {
        let v4 = port_scanning_v4();
        assert!(v4.is_port_scanning_prevention());
        assert_eq!(v4.origin(), DropOrigin::PortScanPrevention);
        // The IPv6 instances: ICMPv6 types 1 and 4.
        for icmp_type in [1, 4] {
            let v6 = FilterFacts {
                layer_key: Guid::from_windows(&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6),
                local_port_equals: Some(icmp_type),
                ..port_scanning_v4()
            };
            assert_eq!(v6.origin(), DropOrigin::PortScanPrevention);
        }
        // A localised name changes nothing.
        let renamed = FilterFacts { name: "Filtre de prévention".into(), ..port_scanning_v4() };
        assert_eq!(renamed.origin(), DropOrigin::PortScanPrevention);
        // The same name without the shape is not enough.
        assert_eq!(firewall_rule().origin(), DropOrigin::OtherFilter);
        let named = FilterFacts { name: "Port Scanning Prevention Filter".into(), ..firewall_rule() };
        assert_eq!(named.origin(), DropOrigin::OtherFilter);
    }

    #[test]
    fn every_part_of_the_shape_is_required() {
        let changes: [fn(&mut FilterFacts); 6] = [
            |facts| facts.provider = Some(Guid::from_windows(&FWPM_PROVIDER_MPSSVC_WSH)),
            |facts| facts.provider = None,
            |facts| facts.layer_key = Guid::from_windows(&FWPM_LAYER_INBOUND_ICMP_ERROR_V4),
            // The permit instances of the same filter never drop anything.
            |facts| facts.action_type = FWP_ACTION_PERMIT.0,
            // The firewall's default-outbound filter at the same layer has no ICMP-type condition.
            |facts| facts.local_port_equals = None,
            |facts| facts.action_type = 0x5003,
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let mut facts = port_scanning_v4();
            change(&mut facts);
            assert!(!facts.is_port_scanning_prevention(), "change {index}");
            assert_eq!(facts.origin(), DropOrigin::OtherFilter, "change {index}");
        }
    }

    #[test]
    fn every_radar13_object_set_is_own() {
        for mode in WfpMode::ALL {
            let facts = FilterFacts { provider: Some(mode.provider_key()), ..firewall_rule() };
            assert!(facts.is_own(), "{mode}");
            assert_eq!(facts.object_set(), Some(mode));
            assert_eq!(facts.origin(), DropOrigin::Own);
        }
        // Not by the sublayer: a filter of another provider in a RADAR-13 sublayer is not own.
        let squatter = FilterFacts { sublayer_key: WfpMode::Installed.sublayer_key(), ..firewall_rule() };
        assert!(!squatter.is_own());
        assert_eq!(squatter.object_set(), None);
        let anonymous = FilterFacts { provider: None, ..firewall_rule() };
        assert_eq!((anonymous.is_own(), anonymous.object_set()), (false, None));
    }

    #[test]
    fn own_filters_win_over_everything() {
        let own = FilterFacts { provider: Some(crate::guid::PROVIDER_KEY), ..firewall_rule() };
        assert!(own.is_own());
        assert_eq!(own.origin(), DropOrigin::Own);
        assert_eq!(classify_origin(true, None), DropOrigin::Own);
        assert_eq!(classify_origin(true, Some(&port_scanning_v4())), DropOrigin::Own);
        assert_eq!(classify_origin(false, Some(&own)), DropOrigin::Own);
        assert_eq!(classify_origin(false, Some(&port_scanning_v4())), DropOrigin::PortScanPrevention);
        assert_eq!(classify_origin(false, Some(&firewall_rule())), DropOrigin::OtherFilter);
        // A filter that is gone cannot be checked: another filter.
        assert_eq!(classify_origin(false, None), DropOrigin::OtherFilter);
    }

    #[test]
    fn classifier_caches_found_filters_only() {
        let mut classifier = DropClassifier::new();
        let mut calls = 0;
        let mut lookup = |facts: Option<FilterFacts>| {
            calls += 1;
            move |_id| Ok(facts)
        };
        let scan = FilterId(347_128);
        assert_eq!(
            classifier.classify_with(scan, false, lookup(Some(port_scanning_v4()))),
            Ok(DropOrigin::PortScanPrevention)
        );
        // Answered from the cache: the lookup is not called.
        assert_eq!(
            classifier.classify_with(scan, false, |_| panic!("cached ids are not looked up again")),
            Ok(DropOrigin::PortScanPrevention)
        );
        assert_eq!(classifier.cached(scan), Some(DropOrigin::PortScanPrevention));

        // Own by the caller: no lookup, nothing cached.
        let own = FilterId(9);
        assert_eq!(classifier.classify_with(own, true, |_| panic!("no lookup for own ids")), Ok(DropOrigin::Own));
        assert_eq!(classifier.cached(own), None);

        // Gone: another filter, not cached, looked up again next time.
        let gone = FilterId(5);
        assert_eq!(classifier.classify_with(gone, false, lookup(None)), Ok(DropOrigin::OtherFilter));
        assert_eq!(classifier.cached(gone), None);
        assert_eq!(classifier.classify_with(gone, false, lookup(None)), Ok(DropOrigin::OtherFilter));

        // An engine error is returned and not cached.
        let failing = FilterId(6);
        let error = WfpError::Api { call: "FwpmFilterGetById0", code: 1722 };
        assert_eq!(classifier.classify_with(failing, false, |_| Err(error.clone())), Err(error));
        assert_eq!(classifier.cached(failing), None);
        assert_eq!(
            classifier.classify_with(failing, false, lookup(Some(firewall_rule()))),
            Ok(DropOrigin::OtherFilter)
        );
        assert_eq!(classifier.cached(failing), Some(DropOrigin::OtherFilter));

        assert_eq!(calls, 4);
        assert_eq!(
            classifier.stats(),
            ClassifierStats {
                classified: 6,
                own_by_caller: 1,
                hits: 1,
                lookups: 5,
                gone: 2,
                errors: 1,
                evicted: 0,
                cached: 2
            }
        );
        classifier.clear();
        assert_eq!(classifier.cached(scan), None);
        assert_eq!(classifier.stats().cached, 0);
    }

    #[test]
    fn cache_is_capped_and_evicts_the_oldest_lookup() {
        let mut classifier = DropClassifier::new();
        let rule = firewall_rule();
        for n in 0..MAX_CACHED_FILTERS as u64 {
            classifier.classify_with(FilterId(n), false, |_| Ok(Some(rule.clone()))).unwrap();
        }
        assert_eq!(classifier.stats().cached, MAX_CACHED_FILTERS);
        assert_eq!(classifier.stats().evicted, 0);
        // A hit does not refresh an entry: eviction follows the order of lookups.
        classifier.classify_with(FilterId(0), false, |_| panic!("cached")).unwrap();
        let next = FilterId(MAX_CACHED_FILTERS as u64);
        classifier.classify_with(next, false, |_| Ok(Some(port_scanning_v4()))).unwrap();
        let stats = classifier.stats();
        assert_eq!((stats.cached, stats.evicted), (MAX_CACHED_FILTERS, 1));
        assert_eq!(classifier.cached(FilterId(0)), None, "the oldest lookup is evicted");
        assert_eq!(classifier.cached(FilterId(1)), Some(DropOrigin::OtherFilter));
        assert_eq!(classifier.cached(next), Some(DropOrigin::PortScanPrevention));
        // The evicted id is simply looked up again.
        assert_eq!(
            classifier.classify_with(FilterId(0), false, |_| Ok(Some(rule.clone()))),
            Ok(DropOrigin::OtherFilter)
        );
        assert_eq!(classifier.stats().evicted, 2);
        assert_eq!(classifier.cached(FilterId(1)), None);
    }

    #[test]
    fn address_classes() {
        let cases = [
            ("127.0.0.1", AddressClass::Loopback),
            ("127.255.0.9", AddressClass::Loopback),
            ("::1", AddressClass::Loopback),
            ("::ffff:127.0.0.1", AddressClass::Loopback),
            ("0.0.0.0", AddressClass::Unspecified),
            ("::", AddressClass::Unspecified),
            ("224.0.0.251", AddressClass::Multicast),
            ("239.255.255.250", AddressClass::Multicast),
            ("ff02::fb", AddressClass::Multicast),
            ("255.255.255.255", AddressClass::Broadcast),
            ("::ffff:255.255.255.255", AddressClass::Broadcast),
            ("10.0.0.1", AddressClass::Lan),
            ("10.255.255.255", AddressClass::Lan),
            ("172.16.0.1", AddressClass::Lan),
            ("172.31.255.254", AddressClass::Lan),
            ("172.15.0.1", AddressClass::Internet),
            ("172.32.0.1", AddressClass::Internet),
            ("192.168.1.20", AddressClass::Lan),
            ("192.169.0.1", AddressClass::Internet),
            ("169.254.10.10", AddressClass::Lan),
            ("100.64.0.1", AddressClass::Internet),
            ("203.0.113.7", AddressClass::Internet),
            ("::ffff:192.168.0.5", AddressClass::Lan),
            ("::ffff:203.0.113.7", AddressClass::Internet),
            ("fe80::1", AddressClass::Lan),
            ("febf::1", AddressClass::Lan),
            ("fec0::1", AddressClass::Internet),
            ("fc00::1", AddressClass::Lan),
            ("fd12:3456::1", AddressClass::Lan),
            ("fe00::1", AddressClass::Internet),
            ("2001:db8::1", AddressClass::Internet),
            // A subnet-directed broadcast looks like a unicast address.
            ("192.168.1.255", AddressClass::Lan),
        ];
        for (text, expected) in cases {
            let class = AddressClass::of(ip(text));
            assert_eq!(class, expected, "{text}");
            assert_eq!(class.is_remote_unicast(), matches!(expected, AddressClass::Lan | AddressClass::Internet));
            // A unicast class is exactly the model's scope of the address.
            assert_eq!(class.scope().is_some(), class.is_remote_unicast(), "{text}");
            if let Some(scope) = class.scope() {
                assert_eq!(scope, NetScope::of(ip(text)), "{text}");
            }
        }
        assert_eq!(serde_json::to_string(&AddressClass::Internet).unwrap(), "\"internet\"");
        assert_eq!(serde_json::to_string(&DropOrigin::PortScanPrevention).unwrap(), "\"port_scan_prevention\"");
    }

    /// An inbound TCP SYN from a LAN machine, dropped by another filter.
    fn inbound() -> NetDrop {
        NetDrop {
            at_filetime: 134_000_000_000_000_000,
            app_path: None,
            direction: Some(NetDirection::Inbound),
            protocol: Some(6),
            local_address: Some(ip("192.168.1.20")),
            local_port: Some(445),
            remote_address: Some(ip("192.168.1.30")),
            remote_port: Some(50_000),
            scope_id: None,
            filter_id: FilterId(70_000),
            layer_id: 44,
            is_loopback: false,
            reauth_reason: None,
        }
    }

    #[test]
    fn inbound_unicast_from_another_machine() {
        let drop = inbound();
        assert_eq!(drop.inbound_unicast_remote(), Some(ip("192.168.1.30")));
        assert_eq!(drop.remote_class(), Some(AddressClass::Lan));
        assert_eq!(drop.local_class(), Some(AddressClass::Lan));
        // From the internet, to a public address of this machine.
        let public =
            NetDrop { remote_address: Some(ip("203.0.113.7")), local_address: Some(ip("198.51.100.2")), ..inbound() };
        assert_eq!(public.inbound_unicast_remote(), Some(ip("203.0.113.7")));
        // An IPv4-mapped source is answered in IPv4 form.
        let mapped =
            NetDrop { remote_address: Some(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 30).to_ipv6_mapped())), ..inbound() };
        assert_eq!(mapped.inbound_unicast_remote(), Some(ip("192.168.1.30")));
        // IPv6 link-local.
        let v6 = NetDrop { remote_address: Some(ip("fe80::2")), local_address: Some(ip("fe80::1")), ..inbound() };
        assert_eq!(v6.inbound_unicast_remote(), Some(ip("fe80::2")));
    }

    /// A named change to a drop.
    type DropChange = (&'static str, fn(&mut NetDrop));

    #[test]
    fn everything_else_is_not_inbound_unicast() {
        let changes: [DropChange; 13] = [
            ("outbound", |d| d.direction = Some(NetDirection::Outbound)),
            ("direction unknown", |d| d.direction = None),
            ("loopback flag", |d| d.is_loopback = true),
            ("no remote", |d| d.remote_address = None),
            ("loopback remote", |d| d.remote_address = Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            ("v6 loopback remote", |d| d.remote_address = Some(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            ("unspecified remote", |d| d.remote_address = Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            ("multicast remote", |d| d.remote_address = Some("224.0.0.1".parse().unwrap())),
            ("no local", |d| d.local_address = None),
            ("multicast destination", |d| d.local_address = Some("239.255.255.250".parse().unwrap())),
            ("v6 multicast destination", |d| d.local_address = Some("ff02::1".parse().unwrap())),
            ("limited broadcast destination", |d| d.local_address = Some(IpAddr::V4(Ipv4Addr::BROADCAST))),
            ("loopback destination", |d| d.local_address = Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
        ];
        for (what, change) in changes {
            let mut drop = inbound();
            change(&mut drop);
            assert_eq!(drop.inbound_unicast_remote(), None, "{what}");
        }
        // Not knowable from the event: a subnet-directed broadcast destination counts as unicast.
        let directed = NetDrop { local_address: Some(ip("192.168.1.255")), ..inbound() };
        assert_eq!(directed.inbound_unicast_remote(), Some(ip("192.168.1.30")));
    }
}
