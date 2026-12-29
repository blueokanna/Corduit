//! Inbound grants from a single authenticated map stream. An empty map,
//! unknown constraints and capability grants alone never authorize a port.
use super::map::{IpPrefix, Netmap};
use nextjson::Value;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_GRANTS: usize = 8192;
const MAX_MEMBERS: usize = 16384;

#[derive(Debug, PartialEq, Eq)]
enum Network {
    Any,
    Prefix(IpPrefix),
    Range(IpAddr, IpAddr),
}

impl Network {
    fn parse(text: &str) -> Option<Self> {
        if text == "*" {
            Some(Self::Any)
        } else if let Some((first, last)) = text.split_once('-') {
            let first: IpAddr = first.parse().ok()?;
            let last: IpAddr = last.parse().ok()?;
            (first.is_ipv4() == last.is_ipv4() && first <= last).then_some(Self::Range(first, last))
        } else {
            IpPrefix::parse(text).map(Self::Prefix)
        }
    }

    fn contains(&self, address: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Prefix(prefix) => prefix.contains(address),
            Self::Range(first, last) => (*first..=*last).contains(&address),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Grant {
    sources: Vec<Network>,
    destinations: Vec<(Network, u16, u16)>,
    protocols: Vec<u8>,
}

impl Grant {
    fn parse(rule: &Value) -> Option<Self> {
        if rule.as_object()?.keys().any(|key| {
            !matches!(
                key,
                "SrcIPs" | "DstPorts" | "IPProto" | "SrcBits" | "CapGrant"
            )
        }) || rule
            .get("SrcBits")
            .is_some_and(|bits| !bits.is_null() && bits.as_array().is_none_or(|v| !v.is_empty()))
        {
            return None;
        }
        let protocols = match rule.get("IPProto") {
            Some(value) if !value.is_null() => value
                .as_array()?
                .iter()
                .map(|v| u8::try_from(v.as_u64()?).ok())
                .collect::<Option<Vec<_>>>()?,
            _ => vec![],
        };
        let sources = rule
            .get("SrcIPs")?
            .as_array()?
            .iter()
            .map(|ip| Network::parse(ip.as_str()?))
            .collect::<Option<Vec<_>>>()?;
        let destinations = rule
            .get("DstPorts")?
            .as_array()?
            .iter()
            .map(|dst| {
                if dst
                    .as_object()?
                    .keys()
                    .any(|key| !matches!(key, "IP" | "Ports"))
                {
                    return None;
                }
                let ports = dst.get("Ports")?;
                if ports.as_object()?.len() != 2 {
                    return None;
                }
                let first = u16::try_from(ports.get("First")?.as_u64()?).ok()?;
                let last = u16::try_from(ports.get("Last")?.as_u64()?).ok()?;
                Some((Network::parse(dst.get("IP")?.as_str()?)?, first, last))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            sources,
            destinations,
            protocols,
        })
    }

    fn permits(&self, source: IpAddr, destination: IpAddr, protocol: u8, port: u16) -> bool {
        (self.protocols.is_empty() || self.protocols.contains(&protocol))
            && self.sources.iter().any(|src| src.contains(source))
            && self.destinations.iter().any(|(dst, first, last)| {
                (*first..=*last).contains(&port) && dst.contains(destination)
            })
    }
}

// Go zero time means that key expiry is disabled. Accept UTC timestamps
// from control, rounding fractional expiry down to the preceding second.
fn expiry(value: &Value, previous: u64) -> Option<u64> {
    if value
        .get("Expired")
        .is_some_and(|v| v.as_bool() != Some(false))
        || value
            .get("MachineAuthorized")
            .is_some_and(|v| v.as_bool() != Some(true))
    {
        return None;
    }
    let Some(expiry) = value.get("KeyExpiry") else {
        return Some(previous);
    };
    let text = expiry.as_str()?.strip_suffix('Z')?;
    if text == "0001-01-01T00:00:00" {
        return Some(u64::MAX);
    }
    let (text, fraction) = text.split_once('.').unwrap_or((text, ""));
    if !text.is_ascii()
        || text.len() != 19
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || &text[4..5] != "-"
        || &text[7..8] != "-"
        || &text[10..11] != "T"
        || &text[13..14] != ":"
        || &text[16..17] != ":"
    {
        return None;
    }
    let year = text[..4].parse::<u64>().ok()?;
    let month = text[5..7].parse::<usize>().ok()?;
    let day = text[8..10].parse::<u64>().ok()?;
    let hour = text[11..13].parse::<u64>().ok()?;
    let minute = text[14..16].parse::<u64>().ok()?;
    let second = text[17..].parse::<u64>().ok()?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let months = [
        31,
        28 + u64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=months[month - 1]).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leaps = |y: u64| y / 4 - y / 100 + y / 400;
    let days = (year - 1970) * 365 + leaps(year - 1) - leaps(1969)
        + months[..month - 1].iter().sum::<u64>()
        + day
        - 1;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn host_addresses(node: &Value) -> Vec<IpAddr> {
    node.get("Addresses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(IpPrefix::parse)
        .filter(|p| p.bits == if p.addr.is_ipv4() { 32 } else { 128 })
        .map(|p| p.addr)
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .collect()
}

struct Member {
    hosts: Vec<IpAddr>,
    expires: u64,
}

#[derive(Default)]
pub(crate) struct Policy {
    local: Vec<IpAddr>,
    expires: u64,
    members: BTreeMap<i64, Member>,
    owners: HashMap<IpAddr, ([u8; 32], u64)>,
    filters: BTreeMap<String, Vec<Grant>>,
    revision: u64,
    next_expiry: u64,
}

impl Policy {
    /// Local roster mode only authorizes the exact host keys supplied by the
    /// operator. The forwarder independently checks every published port.
    pub(crate) fn private(map: &Netmap, ports: &HashMap<(u8, u16), Vec<IpPrefix>>) -> Self {
        let mut policy = Self {
            expires: u64::MAX,
            next_expiry: u64::MAX,
            ..Self::default()
        };
        if let Some(node) = &map.self_node {
            policy.local.extend(node.addresses.iter().map(|a| a.addr));
        }
        for peer in map.peers.values() {
            for addr in &peer.allowed_ips {
                policy.owners.insert(addr.addr, (peer.key, u64::MAX));
            }
        }
        policy.filters.insert(
            "local".into(),
            ports
                .iter()
                .map(|(&(network, port), sources)| Grant {
                    protocols: vec![network],
                    sources: sources.iter().copied().map(Network::Prefix).collect(),
                    destinations: vec![(Network::Any, port, port)],
                })
                .collect(),
        );
        policy
    }
    fn replace(&mut self, name: &str, rules: &Value) -> Option<()> {
        if name.len() > 256 {
            return None;
        }
        let grants = if rules.is_null() {
            vec![]
        } else {
            let rules = rules.as_array()?;
            if rules.len() > MAX_GRANTS {
                return None;
            }
            rules.iter().filter_map(Grant::parse).collect::<Vec<_>>()
        };
        if self.filters.get(name).map_or(&[][..], Vec::as_slice) != grants.as_slice() {
            self.revision += 1;
            if grants.is_empty() {
                self.filters.remove(name);
            } else {
                self.filters.insert(name.to_owned(), grants);
            }
        }
        Some(())
    }

    /// Invalid or ambiguous authorization state ends the mesh session. The
    /// caller must start with a fresh map on reconnect, never a stale delta.
    pub(crate) fn apply(&mut self, frame: &Value, map: &Netmap, node_key: [u8; 32]) -> Option<()> {
        frame.as_object()?;
        if frame.get("KeepAlive").and_then(Value::as_bool) == Some(true) {
            // Netmap ignores keepalives. A mixed frame must not hide revocations.
            return [
                "Node",
                "PacketFilter",
                "PacketFilters",
                "Peers",
                "PeersChanged",
                "PeersChangedPatch",
                "PeersRemoved",
            ]
            .iter()
            .all(|field| frame.get(field).is_none())
            .then_some(());
        }
        if let Some(node) = frame.get("Node") {
            let addresses = host_addresses(node);
            if map.self_node.as_ref()?.key != Some(node_key)
                || addresses.is_empty()
                || (!self.local.is_empty() && self.local != addresses)
            {
                return None;
            }
            self.local = addresses;
            self.expires = expiry(node, u64::MAX)?;
        }
        if let Some(rules) = frame.get("PacketFilter") {
            self.replace("base", rules)?;
        }
        if let Some(updates) = frame.get("PacketFilters") {
            let updates = updates.as_object()?;
            if let Some(reset) = updates.get("*") {
                if !reset.is_null() {
                    return None;
                }
                self.filters.clear();
                self.revision += 1;
            }
            for (name, rules) in updates.iter() {
                if name != "*" {
                    self.replace(name, rules)?;
                }
            }
        }
        if self.filters.len() > 256
            || self
                .filters
                .values()
                .flatten()
                .map(|g| 1 + g.sources.len() + g.destinations.len() + g.protocols.len())
                .sum::<usize>()
                > MAX_GRANTS * 8
        {
            return None;
        }
        if ["Peers", "PeersChanged", "PeersChangedPatch", "PeersRemoved"]
            .iter()
            .all(|k| frame.get(k).is_none())
        {
            return Some(());
        }
        if frame.get("Peers").is_some() {
            self.members.clear();
        }
        for field in ["Peers", "PeersChanged", "PeersChangedPatch"] {
            let Some(values) = frame.get(field) else {
                continue;
            };
            for peer in values.as_array()? {
                let patch = field == "PeersChangedPatch";
                let id = peer.get(if patch { "NodeID" } else { "ID" })?.as_i64()?;
                // The routing map tolerates malformed deltas by retaining the
                // old peer. Never pair that stale key with a new assignment.
                if !patch || peer.get("Key").is_some() {
                    let key = super::key::parse_public_key(peer.get("Key")?.as_str()?).ok()?;
                    if key == [0; 32] || key == node_key {
                        return None;
                    }
                }
                if let Some(routes) = peer.get("AllowedIPs") {
                    for route in routes.as_array()? {
                        IpPrefix::parse(route.as_str()?)?;
                    }
                }
                if !patch {
                    self.members.insert(
                        id,
                        Member {
                            hosts: Vec::new(),
                            expires: u64::MAX,
                        },
                    );
                }
                let Some(member) = self.members.get_mut(&id) else {
                    continue;
                };
                let Some(expires) = expiry(peer, member.expires) else {
                    // Explicit deauthorization requires a full new identity.
                    // A later expiry-only or address-only patch cannot undo it.
                    self.members.remove(&id);
                    continue;
                };
                member.expires = expires;
                if peer.get("Addresses").is_some() {
                    member.hosts = host_addresses(peer);
                    if member.hosts.len() > 16 {
                        return None;
                    }
                }
            }
        }
        if let Some(ids) = frame.get("PeersRemoved") {
            for id in ids.as_array()? {
                self.members.remove(&id.as_i64()?);
            }
        }
        if map.peers.len() > MAX_MEMBERS
            || map
                .peers
                .values()
                .map(|peer| peer.allowed_ips.len() + peer.endpoints.len())
                .sum::<usize>()
                > MAX_MEMBERS * 16
        {
            return None;
        }
        let mut owners = HashMap::new();
        self.next_expiry = u64::MAX;
        for (id, member) in &self.members {
            let Some(peer) = map.peers.get(id) else {
                continue;
            };
            for &ip in &member.hosts {
                if !peer.allowed_ips.iter().any(|prefix| {
                    prefix.addr == ip && prefix.bits == if ip.is_ipv4() { 32 } else { 128 }
                }) {
                    continue;
                }
                if owners.insert(ip, (peer.key, member.expires)).is_some()
                    || self.local.contains(&ip)
                {
                    return None;
                }
                self.next_expiry = self.next_expiry.min(member.expires);
            }
        }
        if self
            .owners
            .iter()
            .any(|(ip, owner)| owners.get(ip) != Some(owner))
        {
            self.revision += 1;
        }
        self.owners = owners;
        Some(())
    }

    pub(crate) fn revision(&mut self) -> Option<u64> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if now >= self.expires {
            return None;
        }
        if now >= self.next_expiry {
            self.owners.retain(|_, (_, expires)| *expires > now);
            self.next_expiry = self
                .owners
                .values()
                .map(|(_, expires)| *expires)
                .min()
                .unwrap_or(u64::MAX);
            self.revision += 1;
        }
        Some(self.revision)
    }

    pub(crate) fn owner(&self, address: IpAddr) -> Option<[u8; 32]> {
        self.owners.get(&address).map(|(key, _)| *key)
    }

    pub(crate) fn permits(
        &self,
        key: [u8; 32],
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
        port: u16,
    ) -> bool {
        self.local.contains(&destination)
            && self.owner(source) == Some(key)
            && self
                .filters
                .values()
                .flatten()
                .any(|grant| grant.permits(source, destination, protocol, port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_filter_defaults_to_deny_and_tracks_named_deltas_and_peer_expiry() {
        let mut map = Netmap::default();
        let mut policy = Policy::default();
        let mut apply = |policy: &mut Policy, text: &str| {
            let value = nextjson::from_str(text).unwrap();
            map.apply(&value).unwrap();
            policy.apply(&value, &map, [0xaa; 32]).unwrap();
            policy.revision().unwrap()
        };
        apply(
            &mut policy,
            r#"{
            "Node":{"ID":1,"Key":"nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Addresses":["100.64.0.1/32"]},
            "Peers":[{"ID":7,"Key":"nodekey:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Addresses":["100.64.0.2/32"]}]
        }"#,
        );
        let allowed = |policy: &Policy, key, protocol, port| {
            policy.permits(
                [key; 32],
                "100.64.0.2".parse().unwrap(),
                "100.64.0.1".parse().unwrap(),
                protocol,
                port,
            )
        };
        assert!(!allowed(&policy, 0xbb, 6, 443));
        let grant = r#"{"PacketFilters":{"web":[{"IPProto":[6],"SrcIPs":["100.64.0.0/24"],"DstPorts":[{"IP":"100.64.0.1","Ports":{"First":443,"Last":445}}]}]}}"#;
        let initial = apply(&mut policy, grant);
        assert!(allowed(&policy, 0xbb, 6, 443));
        assert!(!allowed(&policy, 0xcc, 6, 443));
        assert!(!allowed(&policy, 0xbb, 17, 443));
        assert!(!allowed(&policy, 0xbb, 6, 446));
        assert_eq!(initial, apply(&mut policy, r#"{"KeepAlive":true}"#));
        assert_ne!(
            initial,
            apply(&mut policy, r#"{"PacketFilters":{"web":null}}"#)
        );
        assert!(!allowed(&policy, 0xbb, 6, 443));
        apply(&mut policy, grant);
        apply(
            &mut policy,
            r#"{"PeersChangedPatch":[{"NodeID":7,"KeyExpiry":"2001-01-01T00:00:00.123Z"}]}"#,
        );
        assert!(!allowed(&policy, 0xbb, 6, 443));
        apply(
            &mut policy,
            r#"{"PeersChangedPatch":[{"NodeID":7,"MachineAuthorized":false}]}"#,
        );
        apply(
            &mut policy,
            r#"{"PeersChangedPatch":[{"NodeID":7,"KeyExpiry":"0001-01-01T00:00:00Z"}]}"#,
        );
        assert!(!allowed(&policy, 0xbb, 6, 443));
    }

    #[test]
    fn mesh_filter_rejects_ambiguous_map_deltas() {
        for text in [
            r#"{"KeepAlive":true,"PacketFilter":[]}"#,
            r#"{"PeersChanged":[{"ID":7,"Addresses":["100.64.0.2/32"]}]}"#,
            r#"{"PeersChangedPatch":[{"NodeID":7,"Key":"malformed"}]}"#,
            r#"{"PeersChangedPatch":[{"NodeID":7,"AllowedIPs":"bad"}]}"#,
        ] {
            let frame = nextjson::from_str(text).unwrap();
            let mut map = Netmap::default();
            map.apply(&frame).unwrap();
            assert!(
                Policy::default().apply(&frame, &map, [0xaa; 32]).is_none(),
                "accepted {text}"
            );
        }
    }
}
