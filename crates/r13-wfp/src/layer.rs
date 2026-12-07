//! The four filtering layers and two actions this crate works with.

use r13_model::NetDirection;
use serde::{Deserialize, Serialize};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform as wfp;

use crate::Guid;

/// IP version of a layer or of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// A filtering layer a RADAR-13 filter can be added to.
///
/// All four are Application Layer Enforcement (ALE) *authorisation* layers:
/// they are classified once per connection attempt, in the context of the
/// process that makes (or would receive) the connection, and are the layers
/// where the application identifier is available as a filter condition.
///
/// * `ConnectV4` / `ConnectV6` (`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`):
///   outbound. A TCP `connect`, the first datagram of a UDP flow, and other
///   outbound "first packets" are authorised here.
/// * `RecvAcceptV4` / `RecvAcceptV6` (`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`):
///   inbound. An incoming TCP connection to a listening socket and the first
///   datagram received on a UDP flow are authorised here.
///
/// IPv4 and IPv6 are separate layers: a rule for a program needs one filter
/// per IP version, otherwise the other version stays open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    /// Outbound IPv4 (`FWPM_LAYER_ALE_AUTH_CONNECT_V4`).
    ConnectV4,
    /// Outbound IPv6 (`FWPM_LAYER_ALE_AUTH_CONNECT_V6`).
    ConnectV6,
    /// Inbound IPv4 (`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4`).
    RecvAcceptV4,
    /// Inbound IPv6 (`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`).
    RecvAcceptV6,
}

impl Layer {
    /// Every layer, in a fixed order.
    pub const ALL: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::RecvAcceptV4, Layer::RecvAcceptV6];

    /// The management key (`FWPM_LAYER_*` GUID) of the layer.
    pub const fn key(self) -> Guid {
        match self {
            Layer::ConnectV4 => Guid::from_windows(&wfp::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            Layer::ConnectV6 => Guid::from_windows(&wfp::FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            Layer::RecvAcceptV4 => Guid::from_windows(&wfp::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            Layer::RecvAcceptV6 => Guid::from_windows(&wfp::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
        }
    }

    /// The layer with this management key, if it is one of the four.
    pub fn from_key(key: Guid) -> Option<Layer> {
        Layer::ALL.into_iter().find(|layer| layer.key() == key)
    }

    /// The run-time identifier of the layer (`FWPS_LAYER_ALE_AUTH_*`), the
    /// number a net event carries in its `layerId` field.
    ///
    /// These are the values of the built-in layer enumeration of the Windows
    /// headers: connect v4 = 48, connect v6 = 50, receive/accept v4 = 44,
    /// receive/accept v6 = 46. [`crate::Engine::layer_runtime_id`] asks the
    /// running engine for the same number; the two are compared by an engine
    /// test and by the lab experiment.
    pub const fn runtime_id(self) -> u16 {
        match self {
            Layer::RecvAcceptV4 => 44,
            Layer::RecvAcceptV6 => 46,
            Layer::ConnectV4 => 48,
            Layer::ConnectV6 => 50,
        }
    }

    /// The layer with this run-time identifier, if it is one of the four.
    /// Any other value (including the `_DISCARD` variants 45, 47, 49, 51)
    /// yields `None`.
    pub const fn from_runtime_id(id: u16) -> Option<Layer> {
        match id {
            44 => Some(Layer::RecvAcceptV4),
            46 => Some(Layer::RecvAcceptV6),
            48 => Some(Layer::ConnectV4),
            50 => Some(Layer::ConnectV6),
            _ => None,
        }
    }

    /// Direction of the *connection* authorised at this layer: outbound for
    /// the connect layers, inbound for the receive/accept layers.
    pub const fn direction(self) -> NetDirection {
        match self {
            Layer::ConnectV4 | Layer::ConnectV6 => NetDirection::Outbound,
            Layer::RecvAcceptV4 | Layer::RecvAcceptV6 => NetDirection::Inbound,
        }
    }

    /// IP version of the layer.
    pub const fn ip_version(self) -> IpVersion {
        match self {
            Layer::ConnectV4 | Layer::RecvAcceptV4 => IpVersion::V4,
            Layer::ConnectV6 | Layer::RecvAcceptV6 => IpVersion::V6,
        }
    }

    /// The name of the layer in the Windows SDK.
    pub const fn sdk_name(self) -> &'static str {
        match self {
            Layer::ConnectV4 => "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            Layer::ConnectV6 => "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            Layer::RecvAcceptV4 => "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            Layer::RecvAcceptV6 => "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
        }
    }
}

/// One built-in filtering layer as a net event names it: the run-time id the
/// event carries in `layerId`, the SDK name, the management key, and the
/// direction of the *packet* the layer implies, if it implies one.
///
/// Net events of other filters can come from any layer, not only from the
/// four [`Layer`]s a RADAR-13 filter can be added to; this table lets them be
/// named ([`builtin_layer`]). The run-time ids are the values of the
/// `FWPS_BUILTIN_LAYERS` enumeration of the Windows headers (0 to 55, every
/// layer followed by its `_DISCARD` twin). The live test
/// `builtin_layer_table_matches_the_engine` asks the running engine for the
/// run-time id of every key in the table and compares (Windows 11 build
/// 26200.9974: all 56 equal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinLayer {
    /// Run-time id (`FWPS_LAYER_*`), the value of a net event's `layerId`.
    pub runtime_id: u16,
    /// SDK name of the management key (`FWPM_LAYER_*`).
    pub sdk_name: &'static str,
    /// The management key.
    pub key: Guid,
    /// Direction of every packet classified at this layer, when the layer
    /// is direction-specific (`INBOUND_*`, `OUTBOUND_*`; the ALE
    /// receive/accept and connect layers by the direction of the
    /// connection). `None` for layers that see both directions or none
    /// (forwarding, stream, datagram data, resource assignment, listen, flow
    /// established).
    pub direction: Option<NetDirection>,
}

macro_rules! builtin {
    ($id:expr, $name:ident, $direction:expr) => {
        BuiltinLayer {
            runtime_id: $id,
            sdk_name: stringify!($name),
            key: Guid::from_windows(&wfp::$name),
            direction: $direction,
        }
    };
}

const IN: Option<NetDirection> = Some(NetDirection::Inbound);
const OUT: Option<NetDirection> = Some(NetDirection::Outbound);
const BOTH: Option<NetDirection> = None;

/// Every built-in layer with a run-time id below 56, in run-time id order
/// (the index is the id). See [`BuiltinLayer`].
pub const BUILTIN_LAYERS: [BuiltinLayer; 56] = [
    builtin!(0, FWPM_LAYER_INBOUND_IPPACKET_V4, IN),
    builtin!(1, FWPM_LAYER_INBOUND_IPPACKET_V4_DISCARD, IN),
    builtin!(2, FWPM_LAYER_INBOUND_IPPACKET_V6, IN),
    builtin!(3, FWPM_LAYER_INBOUND_IPPACKET_V6_DISCARD, IN),
    builtin!(4, FWPM_LAYER_OUTBOUND_IPPACKET_V4, OUT),
    builtin!(5, FWPM_LAYER_OUTBOUND_IPPACKET_V4_DISCARD, OUT),
    builtin!(6, FWPM_LAYER_OUTBOUND_IPPACKET_V6, OUT),
    builtin!(7, FWPM_LAYER_OUTBOUND_IPPACKET_V6_DISCARD, OUT),
    builtin!(8, FWPM_LAYER_IPFORWARD_V4, BOTH),
    builtin!(9, FWPM_LAYER_IPFORWARD_V4_DISCARD, BOTH),
    builtin!(10, FWPM_LAYER_IPFORWARD_V6, BOTH),
    builtin!(11, FWPM_LAYER_IPFORWARD_V6_DISCARD, BOTH),
    builtin!(12, FWPM_LAYER_INBOUND_TRANSPORT_V4, IN),
    builtin!(13, FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, IN),
    builtin!(14, FWPM_LAYER_INBOUND_TRANSPORT_V6, IN),
    builtin!(15, FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, IN),
    builtin!(16, FWPM_LAYER_OUTBOUND_TRANSPORT_V4, OUT),
    builtin!(17, FWPM_LAYER_OUTBOUND_TRANSPORT_V4_DISCARD, OUT),
    builtin!(18, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, OUT),
    builtin!(19, FWPM_LAYER_OUTBOUND_TRANSPORT_V6_DISCARD, OUT),
    builtin!(20, FWPM_LAYER_STREAM_V4, BOTH),
    builtin!(21, FWPM_LAYER_STREAM_V4_DISCARD, BOTH),
    builtin!(22, FWPM_LAYER_STREAM_V6, BOTH),
    builtin!(23, FWPM_LAYER_STREAM_V6_DISCARD, BOTH),
    builtin!(24, FWPM_LAYER_DATAGRAM_DATA_V4, BOTH),
    builtin!(25, FWPM_LAYER_DATAGRAM_DATA_V4_DISCARD, BOTH),
    builtin!(26, FWPM_LAYER_DATAGRAM_DATA_V6, BOTH),
    builtin!(27, FWPM_LAYER_DATAGRAM_DATA_V6_DISCARD, BOTH),
    builtin!(28, FWPM_LAYER_INBOUND_ICMP_ERROR_V4, IN),
    builtin!(29, FWPM_LAYER_INBOUND_ICMP_ERROR_V4_DISCARD, IN),
    builtin!(30, FWPM_LAYER_INBOUND_ICMP_ERROR_V6, IN),
    builtin!(31, FWPM_LAYER_INBOUND_ICMP_ERROR_V6_DISCARD, IN),
    builtin!(32, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, OUT),
    builtin!(33, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4_DISCARD, OUT),
    builtin!(34, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, OUT),
    builtin!(35, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6_DISCARD, OUT),
    builtin!(36, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, BOTH),
    builtin!(37, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4_DISCARD, BOTH),
    builtin!(38, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, BOTH),
    builtin!(39, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6_DISCARD, BOTH),
    builtin!(40, FWPM_LAYER_ALE_AUTH_LISTEN_V4, BOTH),
    builtin!(41, FWPM_LAYER_ALE_AUTH_LISTEN_V4_DISCARD, BOTH),
    builtin!(42, FWPM_LAYER_ALE_AUTH_LISTEN_V6, BOTH),
    builtin!(43, FWPM_LAYER_ALE_AUTH_LISTEN_V6_DISCARD, BOTH),
    builtin!(44, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, IN),
    builtin!(45, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_DISCARD, IN),
    builtin!(46, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, IN),
    builtin!(47, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_DISCARD, IN),
    builtin!(48, FWPM_LAYER_ALE_AUTH_CONNECT_V4, OUT),
    builtin!(49, FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD, OUT),
    builtin!(50, FWPM_LAYER_ALE_AUTH_CONNECT_V6, OUT),
    builtin!(51, FWPM_LAYER_ALE_AUTH_CONNECT_V6_DISCARD, OUT),
    builtin!(52, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, BOTH),
    builtin!(53, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_DISCARD, BOTH),
    builtin!(54, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, BOTH),
    builtin!(55, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_DISCARD, BOTH),
];

/// The built-in layer with this run-time id, if the id is one of the 56 in
/// [`BUILTIN_LAYERS`]. Ids from 56 up (MAC-frame, ingress/egress VSwitch,
/// IKE and later layers) yield `None`.
pub fn builtin_layer(runtime_id: u16) -> Option<&'static BuiltinLayer> {
    BUILTIN_LAYERS.get(usize::from(runtime_id))
}

/// What a filter does with a connection attempt that matches it.
///
/// Both are *terminating* actions inside the RADAR-13 sublayer: the first
/// matching filter in weight order decides for that sublayer.
///
/// * `Block` is a **hard block**: a permit of this crate's kind (soft) in any
///   other sublayer cannot undo it. Only a *hard* permit issued by another
///   product in a sublayer of higher weight could, per Microsoft's
///   arbitration rules, prevail over it (not observed, not tested).
/// * `Permit` is a **soft permit**: it only means "the RADAR-13 sublayer has
///   no objection". Any other sublayer, in particular the Windows Firewall
///   one, can still block the traffic. The crate never sets
///   `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, the flag that would make a permit
///   hard, so a RADAR-13 `Permit` cannot open what the system firewall closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Refuse the attempt (`FWP_ACTION_BLOCK`).
    Block,
    /// Raise no objection in the RADAR-13 sublayer (`FWP_ACTION_PERMIT`).
    Permit,
}

impl Action {
    pub(crate) const fn to_windows(self) -> wfp::FWP_ACTION_TYPE {
        match self {
            Action::Block => wfp::FWP_ACTION_BLOCK,
            Action::Permit => wfp::FWP_ACTION_PERMIT,
        }
    }

    pub(crate) const fn from_windows(action: wfp::FWP_ACTION_TYPE) -> Option<Action> {
        match action.0 {
            0x1001 => Some(Action::Block),
            0x1002 => Some(Action::Permit),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_the_documented_guids() {
        assert_eq!(Layer::ConnectV4.key().to_string(), "c38d57d1-05a7-4c33-904f-7fbceee60e82");
        assert_eq!(Layer::ConnectV6.key().to_string(), "4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        assert_eq!(Layer::RecvAcceptV4.key().to_string(), "e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        assert_eq!(Layer::RecvAcceptV6.key().to_string(), "a3b42c97-9f04-4672-b87e-cee9c483257f");
    }

    #[test]
    fn key_round_trip_and_unknown_key() {
        for layer in Layer::ALL {
            assert_eq!(Layer::from_key(layer.key()), Some(layer));
        }
        assert_eq!(Layer::from_key(Guid(0)), None);
        assert_eq!(Layer::from_key(Guid::from_windows(&wfp::FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4)), None);
    }

    #[test]
    fn runtime_id_round_trip() {
        assert_eq!(Layer::ConnectV4.runtime_id(), 48);
        assert_eq!(Layer::ConnectV6.runtime_id(), 50);
        assert_eq!(Layer::RecvAcceptV4.runtime_id(), 44);
        assert_eq!(Layer::RecvAcceptV6.runtime_id(), 46);
        for layer in Layer::ALL {
            assert_eq!(Layer::from_runtime_id(layer.runtime_id()), Some(layer));
        }
    }

    #[test]
    fn discard_and_foreign_runtime_ids_are_not_ours() {
        for id in [0u16, 43, 45, 47, 49, 51, 52, 1000, u16::MAX] {
            assert_eq!(Layer::from_runtime_id(id), None, "id {id}");
        }
    }

    #[test]
    fn direction_and_ip_version() {
        assert_eq!(Layer::ConnectV4.direction(), NetDirection::Outbound);
        assert_eq!(Layer::ConnectV6.direction(), NetDirection::Outbound);
        assert_eq!(Layer::RecvAcceptV4.direction(), NetDirection::Inbound);
        assert_eq!(Layer::RecvAcceptV6.direction(), NetDirection::Inbound);
        assert_eq!(Layer::ConnectV4.ip_version(), IpVersion::V4);
        assert_eq!(Layer::RecvAcceptV4.ip_version(), IpVersion::V4);
        assert_eq!(Layer::ConnectV6.ip_version(), IpVersion::V6);
        assert_eq!(Layer::RecvAcceptV6.ip_version(), IpVersion::V6);
    }

    #[test]
    fn all_is_complete_and_distinct() {
        let mut keys: Vec<_> = Layer::ALL.iter().map(|l| l.key()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), 4);
        let mut names: Vec<_> = Layer::ALL.iter().map(|l| l.sdk_name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 4);
    }

    #[test]
    fn action_maps_to_the_terminating_wfp_actions() {
        assert_eq!(Action::Block.to_windows(), wfp::FWP_ACTION_BLOCK);
        assert_eq!(Action::Permit.to_windows(), wfp::FWP_ACTION_PERMIT);
        assert_eq!(Action::from_windows(wfp::FWP_ACTION_BLOCK), Some(Action::Block));
        assert_eq!(Action::from_windows(wfp::FWP_ACTION_PERMIT), Some(Action::Permit));
        assert_eq!(Action::from_windows(wfp::FWP_ACTION_CALLOUT_TERMINATING), None);
        assert_eq!(Action::from_windows(wfp::FWP_ACTION_CONTINUE), None);
        assert_eq!(Action::from_windows(wfp::FWP_ACTION_TYPE(0)), None);
        // Both carry FWP_ACTION_FLAG_TERMINATING.
        assert_ne!(Action::Block.to_windows().0 & wfp::FWP_ACTION_FLAG_TERMINATING, 0);
        assert_ne!(Action::Permit.to_windows().0 & wfp::FWP_ACTION_FLAG_TERMINATING, 0);
    }

    #[test]
    fn builtin_table_is_indexed_by_runtime_id_and_agrees_with_layer() {
        for (index, entry) in BUILTIN_LAYERS.iter().enumerate() {
            assert_eq!(usize::from(entry.runtime_id), index, "{}", entry.sdk_name);
            assert_eq!(builtin_layer(entry.runtime_id), Some(entry));
            // Every second entry is the _DISCARD twin of the one before it.
            assert_eq!(entry.sdk_name.ends_with("_DISCARD"), index % 2 == 1, "{}", entry.sdk_name);
            if index % 2 == 1 {
                let twin = &BUILTIN_LAYERS[index - 1];
                assert_eq!(entry.sdk_name, format!("{}_DISCARD", twin.sdk_name));
                assert_eq!(entry.direction, twin.direction);
            }
        }
        assert_eq!(builtin_layer(56), None);
        assert_eq!(builtin_layer(u16::MAX), None);
        let mut keys: Vec<Guid> = BUILTIN_LAYERS.iter().map(|entry| entry.key).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), BUILTIN_LAYERS.len(), "keys are distinct");
        // The four layers of this crate sit at their documented ids.
        for layer in Layer::ALL {
            let entry = builtin_layer(layer.runtime_id()).unwrap();
            assert_eq!(entry.key, layer.key());
            assert_eq!(entry.sdk_name, layer.sdk_name());
            assert_eq!(entry.direction, Some(layer.direction()));
        }
        // Spot checks of the layers port-scanning drops involve.
        assert_eq!(builtin_layer(13).unwrap().sdk_name, "FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD");
        assert_eq!(builtin_layer(15).unwrap().sdk_name, "FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD");
        assert_eq!(builtin_layer(32).unwrap().sdk_name, "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4");
        assert_eq!(builtin_layer(34).unwrap().sdk_name, "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6");
        assert_eq!(builtin_layer(13).unwrap().direction, Some(NetDirection::Inbound));
        assert_eq!(builtin_layer(32).unwrap().direction, Some(NetDirection::Outbound));
        assert_eq!(builtin_layer(20).unwrap().direction, None);
    }

    #[test]
    fn json_names() {
        assert_eq!(serde_json::to_string(&Layer::RecvAcceptV6).unwrap(), "\"recv_accept_v6\"");
        assert_eq!(serde_json::to_string(&Action::Block).unwrap(), "\"block\"");
        assert_eq!(serde_json::from_str::<Layer>("\"connect_v4\"").unwrap(), Layer::ConnectV4);
        assert!(serde_json::from_str::<Layer>("\"stream_v4\"").is_err());
    }
}
