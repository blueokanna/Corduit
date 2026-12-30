//! Tailscale network map (MapResponse) parsing and state tracking.
//!
//! The control plane streams size-prefixed MapResponse messages. Only the
//! fields required to route WireGuard traffic are retained: our own node
//! addresses, every peer's node key, allowed IPs, UDP endpoints and home DERP
//! region, and the DERP map.

use super::key::parse_public_key;
use crate::protocol::ProtocolError;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use nextjson::Value;

/// An IP prefix (address plus prefix length), used for allowed-IP routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl IpPrefix {
    pub fn parse(value: &str) -> Option<Self> {
        let (addr, bits) = match value.split_once('/') {
            Some((addr, bits)) => (addr.parse::<IpAddr>().ok()?, bits.parse::<u8>().ok()?),
            None => {
                let addr = value.parse::<IpAddr>().ok()?;
                let bits = if addr.is_ipv4() { 32 } else { 128 };
                (addr, bits)
            }
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some(Self { addr, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.bits as u32)
                };
                (u32::from(network) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.bits as u32)
                };
                (u128::from(network) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// DERP node description from the netmap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerpNode {
    pub name: String,
    pub host_name: String,
    /// `None` uses DNS. `DISABLED_IPV4` excludes this family, including DNS.
    pub ipv4: Option<IpAddr>,
    /// `None` uses DNS. `DISABLED_IPV6` excludes this family, including DNS.
    pub ipv6: Option<IpAddr>,
    pub derp_port: u16,
    pub stun_port: i32,
    pub stun_only: bool,
    pub cert_name: Option<String>,
}

impl DerpNode {
    // Unspecified addresses are never dial targets. Preserve the distinction
    // between an omitted address and the control server's explicit "none".
    pub const DISABLED_IPV4: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    pub const DISABLED_IPV6: Option<IpAddr> = Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED));

    pub fn valid_ip(ip: IpAddr) -> bool {
        ip.to_canonical() == ip
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v) if v.is_broadcast())
            && !matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
    }
}

/// DERP region description from the netmap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerpRegion {
    pub id: i64,
    pub nodes: Vec<DerpNode>,
}

impl DerpRegion {
    pub fn can_relay(&self) -> bool {
        self.nodes.iter().any(|node| !node.stun_only)
    }
}

/// Our own node information.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfNode {
    pub id: i64,
    pub stable_id: String,
    pub name: String,
    pub key: Option<[u8; 32]>,
    pub addresses: Vec<IpPrefix>,
    pub home_derp: i64,
}

/// A tailnet peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub id: i64,
    pub name: String,
    pub key: [u8; 32],
    pub allowed_ips: Vec<IpPrefix>,
    pub endpoints: Vec<SocketAddr>,
    pub home_derp: i64,
    pub online: bool,
    pub disco_key: Option<[u8; 32]>,
}

impl Peer {
    pub fn matches(&self, ip: IpAddr) -> bool {
        self.allowed_ips.iter().any(|prefix| prefix.contains(ip))
    }
}

/// Snapshot of the control plane state needed by the data plane.
#[derive(Clone, Debug, Default)]
pub struct Netmap {
    pub self_node: Option<SelfNode>,
    pub peers: BTreeMap<i64, Peer>,
    /// Regions eligible for local selection. See [`ControlMap`] for peer-only relays.
    pub derp: BTreeMap<i64, DerpRegion>,
}

/// Control-plane snapshot including regions reserved for dialing remote peers.
/// Keeping the two sets disjoint makes a peer-only relay ineligible for home
/// selection even when the advertised home changes in a later map delta.
#[derive(Clone, Debug, Default)]
pub struct ControlMap {
    pub network: Netmap,
    pub peer_only: BTreeMap<i64, DerpRegion>,
}

impl ControlMap {
    /// Apply a complete map or a delta, preserving both sets on peer-only updates.
    pub fn apply(&mut self, response: &Value) -> Result<(), ProtocolError> {
        self.network
            .apply_inner(response, Some(&mut self.peer_only))
    }

    /// Look up a relay advertised by a peer, including `NoMeasureNoHome` regions.
    pub fn region(&self, id: i64) -> Option<&DerpRegion> {
        self.network
            .derp
            .get(&id)
            .or_else(|| self.peer_only.get(&id))
    }
}

impl Netmap {
    /// Find the peer whose allowed IPs contain `ip`.
    pub fn peer_for_ip(&self, ip: IpAddr) -> Option<&Peer> {
        self.peers
            .values()
            .filter(|peer| peer.matches(ip))
            .max_by(|left, right| {
                let left_bits = left
                    .allowed_ips
                    .iter()
                    .filter(|prefix| prefix.contains(ip))
                    .map(|prefix| prefix.bits)
                    .max()
                    .unwrap_or(0);
                let right_bits = right
                    .allowed_ips
                    .iter()
                    .filter(|prefix| prefix.contains(ip))
                    .map(|prefix| prefix.bits)
                    .max()
                    .unwrap_or(0);
                left_bits
                    .cmp(&right_bits)
                    .then_with(|| right.id.cmp(&left.id))
            })
    }

    /// Resolve a MagicDNS name or short hostname to a peer's IP address.
    pub fn resolve_name(&self, host: &str) -> Option<IpAddr> {
        let wanted = host.trim_end_matches('.');
        let matches = |peer_name: &str| {
            let name = peer_name.trim_end_matches('.');
            if name.eq_ignore_ascii_case(wanted) {
                return true;
            }
            if let Some((label, _)) = name.split_once('.') {
                label.eq_ignore_ascii_case(wanted)
            } else {
                false
            }
        };
        let peer = self
            .peers
            .values()
            .filter(|peer| matches(&peer.name))
            .min_by_key(|peer| peer.id)?;
        peer.allowed_ips
            .iter()
            .find(|p| p.bits == if p.addr.is_ipv4() { 32 } else { 128 })
            .or_else(|| peer.allowed_ips.first())
            .map(|p| p.addr)
    }

    /// Apply one MapResponse JSON object. Use [`ControlMap::apply`] to retain
    /// peer-only regions in addition to the local home candidates.
    pub fn apply(&mut self, response: &Value) -> Result<(), ProtocolError> {
        self.apply_inner(response, None)
    }

    fn apply_inner(
        &mut self,
        response: &Value,
        peer_only: Option<&mut BTreeMap<i64, DerpRegion>>,
    ) -> Result<(), ProtocolError> {
        if response.get("KeepAlive").and_then(Value::as_bool) == Some(true) {
            return Ok(());
        }
        if let Some(node) = response.get("Node").filter(|v| v.is_object()) {
            self.self_node = Some(parse_self_node(node)?);
        }
        if let Some(derp) = response.get("DERPMap").filter(|v| v.is_object())
            && let Some(regions) = derp.get("Regions").and_then(Value::as_object)
        {
            let mut parsed = BTreeMap::new();
            let mut remote = BTreeMap::new();
            for value in regions.values() {
                if let Some((region, restricted)) = parse_derp_region(value) {
                    if restricted {
                        parsed.remove(&region.id);
                        remote.insert(region.id, region);
                    } else if !remote.contains_key(&region.id) {
                        parsed.insert(region.id, region);
                    }
                }
            }
            self.derp = parsed;
            if let Some(regions) = peer_only {
                *regions = remote;
            }
        }
        if let Some(peers) = response.get("Peers").and_then(Value::as_array) {
            let mut replacement = BTreeMap::new();
            for peer in peers {
                if let Ok(peer) = parse_peer(peer) {
                    replacement.insert(peer.id, peer);
                }
            }
            self.peers = replacement;
        }
        if let Some(changed) = response.get("PeersChanged").and_then(Value::as_array) {
            for peer in changed {
                if let Ok(peer) = parse_peer(peer) {
                    self.peers.insert(peer.id, peer);
                }
            }
        }
        if let Some(patches) = response.get("PeersChangedPatch").and_then(Value::as_array) {
            for patch in patches {
                let Some(id) = patch.get("NodeID").and_then(integer) else {
                    continue;
                };
                let Some(peer) = self.peers.get_mut(&id) else {
                    continue;
                };
                if let Some(key) = patch.get("Key").and_then(Value::as_str)
                    && let Ok(key) = parse_public_key(key)
                {
                    peer.key = key;
                }
                if let Some(region) = patch.get("DERPRegion").and_then(region_id) {
                    peer.home_derp = region;
                }
                if let Some(endpoints) = patch.get("Endpoints").and_then(Value::as_array) {
                    peer.endpoints = parse_endpoints(endpoints);
                }
                if let Some(allowed_ips) = patch.get("AllowedIPs") {
                    peer.allowed_ips = parse_addresses(Some(allowed_ips));
                } else if let Some(addresses) = patch.get("Addresses") {
                    peer.allowed_ips = parse_addresses(Some(addresses));
                }
                if let Some(online) = patch.get("Online").and_then(Value::as_bool) {
                    peer.online = online;
                }
                if let Some(disco) = patch.get("DiscoKey").and_then(Value::as_str)
                    && let Ok(key) = parse_public_key(disco)
                {
                    peer.disco_key = Some(key);
                }
            }
        }
        if let Some(removed) = response.get("PeersRemoved").and_then(Value::as_array) {
            for id in removed {
                if let Some(id) = integer(id) {
                    self.peers.remove(&id);
                }
            }
        }
        if let Some(online) = response.get("OnlineChange").and_then(Value::as_object) {
            for (key, value) in online.iter() {
                if let (Ok(id), Some(flag)) = (key.parse::<i64>(), value.as_bool())
                    && let Some(peer) = self.peers.get_mut(&id)
                {
                    peer.online = flag;
                }
            }
        }
        Ok(())
    }

    /// Region id for self if known, else the first region with a usable node.
    pub fn home_region(&self) -> Option<&DerpRegion> {
        let preferred = self.self_node.as_ref().map(|n| n.home_derp).unwrap_or(0);
        let eligible = |r: &&DerpRegion| r.can_relay();
        self.derp
            .get(&preferred)
            .filter(eligible)
            .or_else(|| self.derp.values().find(eligible))
    }
}

fn parse_endpoints(values: &[Value]) -> Vec<SocketAddr> {
    values
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|value| value.parse::<SocketAddr>().ok())
        .filter(|addr| addr.port() != 0 && !addr.ip().is_unspecified())
        .collect()
}

fn parse_addresses(value: Option<&Value>) -> Vec<IpPrefix> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter_map(IpPrefix::parse)
                .collect()
        })
        .unwrap_or_default()
}

fn node_id(value: &Value) -> Option<i64> {
    value.get("ID").and_then(integer)
}

fn integer(value: &Value) -> Option<i64> {
    i64::try_from(value.as_number()?.as_i128()?).ok()
}

fn region_id(value: &Value) -> Option<i64> {
    integer(value).filter(|id| (1..=9_007_199_254_740_991).contains(id))
}

fn home_derp(value: &Value) -> i64 {
    if let Some(id) = value.get("HomeDERP").and_then(region_id) {
        return id;
    }
    // Older control servers only send DERP: "127.3.3.40:<region>".
    value
        .get("DERP")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("127.3.3.40:"))
        .and_then(|port| port.parse::<u16>().ok())
        .map(i64::from)
        .unwrap_or(0)
}

fn parse_self_node(value: &Value) -> Result<SelfNode, ProtocolError> {
    let id = node_id(value).unwrap_or(0);
    let addresses = parse_addresses(value.get("Addresses"));
    Ok(SelfNode {
        id,
        stable_id: value
            .get("StableID")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        name: value
            .get("Name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        key: value
            .get("Key")
            .and_then(Value::as_str)
            .and_then(|s| parse_public_key(s).ok()),
        addresses,
        home_derp: home_derp(value),
    })
}

fn parse_peer(value: &Value) -> Result<Peer, ProtocolError> {
    let id = node_id(value).ok_or_else(|| ProtocolError::Protocol("peer without ID".into()))?;
    let key = value
        .get("Key")
        .and_then(Value::as_str)
        .and_then(|s| parse_public_key(s).ok())
        .ok_or_else(|| ProtocolError::Protocol("peer without valid Key".into()))?;
    let addresses = parse_addresses(value.get("Addresses"));
    let allowed_ips = match value.get("AllowedIPs") {
        Some(Value::Array(_)) => parse_addresses(value.get("AllowedIPs")),
        _ => addresses,
    };
    let endpoints = value
        .get("Endpoints")
        .and_then(Value::as_array)
        .map(|v| parse_endpoints(v))
        .unwrap_or_default();
    let disco_key = value
        .get("DiscoKey")
        .and_then(Value::as_str)
        .and_then(|s| parse_public_key(s).ok());
    Ok(Peer {
        id,
        name: value
            .get("Name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        key,
        allowed_ips,
        endpoints,
        home_derp: home_derp(value),
        online: value.get("Online").and_then(Value::as_bool).unwrap_or(true),
        disco_key,
    })
}

fn parse_derp_region(value: &Value) -> Option<(DerpRegion, bool)> {
    let id = region_id(value.get("RegionID")?)?;
    let no_measure_no_home = match value.get("NoMeasureNoHome") {
        None => false,
        Some(flag) => flag.as_bool()?,
    };
    let mut nodes = Vec::new();
    if let Some(list) = value.get("Nodes").and_then(Value::as_array) {
        for node in list {
            let host = node
                .get("HostName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if host.is_empty() {
                continue;
            }
            let ip = |field: &str, v4: bool| -> Option<IpAddr> {
                let value = node.get(field)?;
                if value.as_str() == Some("") {
                    return None;
                }
                value
                    .as_str()
                    .and_then(|text| text.parse::<IpAddr>().ok())
                    .filter(|ip| ip.is_ipv4() == v4 && DerpNode::valid_ip(*ip))
                    .or(if v4 {
                        DerpNode::DISABLED_IPV4
                    } else {
                        DerpNode::DISABLED_IPV6
                    })
            };
            let ipv4 = ip("IPv4", true);
            let ipv6 = ip("IPv6", false);
            if ipv4 == DerpNode::DISABLED_IPV4 && ipv6 == DerpNode::DISABLED_IPV6 {
                continue;
            }
            let port = |name| node.get(name).map_or(Some(0), integer);
            let derp_port = match port("DERPPort") {
                Some(0) => 443,
                Some(p @ 1..=65535) => p as u16,
                _ => continue,
            };
            let stun_port = match port("STUNPort") {
                Some(0) => 3478,
                Some(p @ 1..=65535) => p as i32,
                _ => -1,
            };
            let stun_only = match node.get("STUNOnly") {
                None => false,
                Some(Value::Bool(v)) => *v,
                _ => continue,
            };
            let cert_name = match node.get("CertName") {
                None => None,
                Some(v) => match v.as_str() {
                    Some("") => None,
                    Some(s) => Some(s.to_string()),
                    None => continue,
                },
            };
            nodes.push(DerpNode {
                name: node
                    .get("Name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                host_name: host,
                ipv4,
                ipv6,
                derp_port,
                stun_port,
                stun_only,
                cert_name,
            });
        }
    }
    Some((DerpRegion { id, nodes }, no_measure_no_home))
}

/// Split a stream of size-prefixed MapResponse frames and decode them.
///
/// Each frame is a little-endian `u32` length followed by either a zstd frame
/// (when the control server compresses the response) or raw JSON bytes. The
/// iterator yields one uncompressed JSON byte vector per frame.
pub struct MapFrameDecoder {
    buffer: Vec<u8>,
    offset: usize,
}

const MAX_MAP_FRAME: usize = 16 << 20;
const MAX_MAP_BUFFER: usize = MAX_MAP_FRAME + 4;

impl Default for MapFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MapFrameDecoder {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            offset: 0,
        }
    }

    /// Feed bytes from the HTTP response body. Returns every complete frame.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, ProtocolError> {
        self.push_with(data, decode_frame)
    }

    /// Feed bytes with a caller-provided compressed-frame decoder.
    ///
    /// The framing and allocation policy remain in this no_std core. A
    /// firmware integration can provide its zstd implementation without
    /// pulling the desktop decompressor into the binary.
    pub fn push_with<F>(
        &mut self,
        data: &[u8],
        mut decode: F,
    ) -> Result<Vec<Vec<u8>>, ProtocolError>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, ProtocolError>,
    {
        self.compact();
        if data.len() > MAX_MAP_BUFFER.saturating_sub(self.buffer.len()) {
            return Err(ProtocolError::Protocol(
                "map response buffer exceeds limit".into(),
            ));
        }
        self.buffer.extend_from_slice(data);
        let mut frames = Vec::new();
        let mut cursor = 0;
        loop {
            if self.buffer.len() - cursor < 4 {
                break;
            }
            let len = u32::from_le_bytes([
                self.buffer[cursor],
                self.buffer[cursor + 1],
                self.buffer[cursor + 2],
                self.buffer[cursor + 3],
            ]) as usize;
            if len > MAX_MAP_FRAME {
                return Err(ProtocolError::Protocol(format!(
                    "map response message too large: {len}"
                )));
            }
            if self.buffer.len() - cursor < 4 + len {
                break;
            }
            let payload = &self.buffer[cursor + 4..cursor + 4 + len];
            frames.push(decode(payload)?);
            cursor += 4 + len;
        }
        self.offset = cursor;
        if self.buffer.len() - self.offset > MAX_MAP_BUFFER {
            return Err(ProtocolError::Protocol(
                "map response buffer exceeds limit".into(),
            ));
        }
        Ok(frames)
    }

    /// Finish the stream and reject a truncated length prefix or payload.
    pub fn finish(&self) -> Result<(), ProtocolError> {
        if self.buffer.len() == self.offset {
            Ok(())
        } else {
            Err(ProtocolError::Protocol(
                "map response stream ended with a partial frame".into(),
            ))
        }
    }

    fn compact(&mut self) {
        if self.offset == 0 {
            return;
        }
        if self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
            return;
        }
        self.buffer.copy_within(self.offset.., 0);
        self.buffer.truncate(self.buffer.len() - self.offset);
        self.offset = 0;
    }
}

fn decode_frame(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || payload.starts_with(&[0x50, 0x2a, 0x4d, 0x18])
    {
        #[cfg(feature = "std")]
        {
            return crate::common::zstd::decompress(payload, 64 << 20)
                .map_err(|e| ProtocolError::Protocol(format!("map response zstd: {e}")));
        }
        #[cfg(not(feature = "std"))]
        {
            return Err(ProtocolError::Protocol(
                "compressed Tailscale map frames require the std decompressor".into(),
            ));
        }
    }
    Ok(payload.to_vec())
}

#[cfg(test)]
pub(crate) fn encode_frame(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json);
    out
}

#[cfg(all(test, feature = "std"))]
pub(crate) fn precomputed_zstd_fixture() -> (Vec<u8>, Vec<u8>) {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/zstd/short_text.zst");
    let compressed = std::fs::read(&path).expect("zstd fixture");
    let plain = crate::common::zstd::decompress(&compressed, 1 << 20).expect("decode");
    (compressed, plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Value {
        nextjson::from_str(text).unwrap()
    }

    #[test]
    fn derp_map_respects_peer_only_regions_disabled_families_and_exact_ports() {
        let mut map = ControlMap::default();
        map.apply(&json(r#"{
          "Node":{"HomeDERP":1},
          "DERPMap":{"Regions":{
            "1":{"RegionID":1,"NoMeasureNoHome":true,"Nodes":[{"HostName":"remote.test","IPv4":"none"}]},
            "2":{"RegionID":2,"Nodes":[{"HostName":"discovery.test","STUNOnly":true}]},
            "3":{"RegionID":3,"Nodes":[
              {"HostName":"disabled.test","IPv4":"none","IPv6":"none"},
              {"HostName":"fraction.test","DERPPort":443.5},
              {"HostName":"overflow.test","DERPPort":65536},
              {"HostName":"relay.test","IPv6":"192.0.2.2","DERPPort":0,"STUNPort":-1}
            ]},
            "4":{"RegionID":4.5},"0":{"RegionID":0},"5":{"RegionID":9007199254740992}
          }}
        }"#)).unwrap();
        assert_eq!((map.network.derp.len(), map.peer_only.len()), (2, 1));
        let remote = &map.region(1).unwrap().nodes[0];
        assert_eq!(remote.ipv4, DerpNode::DISABLED_IPV4);
        assert_eq!(remote.ipv6, None);
        let home = map.network.home_region().unwrap();
        assert_eq!((home.id, home.nodes.len()), (3, 1));
        let local = &home.nodes[0];
        assert_eq!(local.ipv6, DerpNode::DISABLED_IPV6);
        assert_eq!((local.derp_port, local.stun_port), (443, -1));
        map.apply(&json(r#"{"Node":{"HomeDERP":1}}"#)).unwrap();
        assert_eq!(map.network.home_region().unwrap().id, 3);
        map.network.derp.remove(&3);
        assert!(map.network.home_region().is_none() && map.region(1).unwrap().can_relay());
        map.apply(&json(r#"{"DERPMap":{"Regions":{}}}"#)).unwrap();
        assert!(map.region(1).is_none() && map.network.derp.is_empty());
    }

    #[test]
    fn full_then_delta_map_update() {
        let mut netmap = Netmap::default();
        netmap
            .apply(&json(
                r#"{
                    "Node": {"ID": 1, "StableID": "n1", "Name": "self.tail.ts.net.", "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Addresses": ["100.64.0.1/32"], "HomeDERP": 2},
                    "DERPMap": {"Regions": {"2": {"RegionID": 2, "Nodes": [{"Name": "2a", "HostName": "derp2.example", "DERPPort": 443}]}}},
                    "Peers": [
                        {"ID": 7, "Name": "peer.tail.ts.net.", "Key": "nodekey:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32", "10.20.0.0/16"], "Endpoints": ["198.51.100.7:41641"], "HomeDERP": 2, "Online": true}
                    ]
                }"#,
            ))
            .unwrap();
        assert_eq!(netmap.self_node.as_ref().unwrap().id, 1);
        let peer = netmap.peer_for_ip("10.20.3.4".parse().unwrap()).unwrap();
        assert_eq!(peer.id, 7);
        assert_eq!(
            netmap.resolve_name("peer"),
            Some("100.64.0.2".parse().unwrap())
        );
        assert!(netmap.home_region().is_some());

        netmap
            .apply(&json(
                r#"{
                    "PeersChangedPatch": [{"NodeID": 7, "Endpoints": ["203.0.113.9:1234"], "DERPRegion": 3}],
                    "PeersChanged": [{"ID": 8, "Name": "new.tail.ts.net.", "Key": "nodekey:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "Addresses": ["100.64.0.3/32"], "Endpoints": []}],
                    "PeersRemoved": []
                }"#,
            ))
            .unwrap();
        assert_eq!(netmap.peers.len(), 2);
        assert_eq!(
            netmap.peers[&7].endpoints,
            vec!["203.0.113.9:1234".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(netmap.peers[&7].home_derp, 3);
        assert!(netmap.peer_for_ip("100.64.0.3".parse().unwrap()).is_some());

        netmap.apply(&json(r#"{"PeersRemoved": [8]}"#)).unwrap();
        assert!(!netmap.peers.contains_key(&8));
    }

    #[test]
    fn longest_allowed_prefix_wins_and_empty_full_peer_set_clears_state() {
        let mut netmap = Netmap::default();
        netmap
            .apply(&json(
                r#"{
                    "Peers": [
                        {"ID": 1, "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "AllowedIPs": ["10.0.0.0/8"]},
                        {"ID": 2, "Key": "nodekey:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "AllowedIPs": ["10.1.0.0/16"]}
                    ]
                }"#,
            ))
            .unwrap();
        assert_eq!(
            netmap.peer_for_ip("10.1.2.3".parse().unwrap()).unwrap().id,
            2
        );

        netmap.apply(&json(r#"{"Peers": []}"#)).unwrap();
        assert!(netmap.peers.is_empty());
    }

    #[test]
    fn frame_decoder_handles_raw_and_zstd_frames() {
        let mut decoder = MapFrameDecoder::new();
        let raw = encode_frame(br#"{"KeepAlive":true}"#);
        // Split across pushes.
        assert!(decoder.push(&raw[..2]).unwrap().is_empty());
        assert_eq!(
            decoder.push(&raw[2..]).unwrap(),
            vec![br#"{"KeepAlive":true}"#.to_vec()]
        );

        #[cfg(feature = "std")]
        {
            let (compressed, plain) = precomputed_zstd_fixture();
            let mut frame = (compressed.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(&compressed);
            let frames = decoder.push(&frame).unwrap();
            assert_eq!(frames, vec![plain]);
        }
        decoder.finish().unwrap();
    }

    #[test]
    fn frame_decoder_rejects_a_truncated_frame_at_end_of_stream() {
        let mut decoder = MapFrameDecoder::new();
        let frame = encode_frame(br#"{}"#);
        decoder.push(&frame[..frame.len() - 1]).unwrap();
        assert!(decoder.finish().is_err());
    }
}
