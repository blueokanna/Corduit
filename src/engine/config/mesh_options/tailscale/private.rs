//! A local trust roster. Endpoints are hints only. Neither discovery nor
//! relay traffic may add identities, addresses, routes or inbound privileges.
use super::*;
use crate::common::json_map::exact_u64;
use crate::protocol::tailscale::map::{DerpNode, DerpRegion, IpPrefix, Netmap, Peer, SelfNode};
use std::net::IpAddr;

pub(in crate::engine) struct PrivateMesh {
    pub map: Netmap,
    pub port: u16,
    pub stun: Vec<SocketAddr>,
    pub cloudflare_stun: bool,
    pub redundant_udp: bool,
    pub turn: Option<TurnOptions>,
    pub grants: HashMap<(u8, u16), Vec<IpPrefix>>,
}

pub(in crate::engine) struct TurnOptions {
    pub server: SocketAddr,
    pub username: String,
    pub password: zeroize::Zeroizing<String>,
    pub allowed: Vec<SocketAddr>,
}

impl TurnOptions {
    fn parse(turn: &Value, map: &Netmap, mtu: usize) -> Result<Self> {
        fields(turn, &["server", "username", "password"])?;
        let server = turn
            .get("server")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|s| {
                s.port() != 0
                    && !s.ip().is_unspecified()
                    && !s.ip().is_multicast()
                    && !matches!(s.ip(),IpAddr::V4(ip) if ip.is_broadcast())
            })
            .ok_or_else(|| reject("expected a unicast TURN server IP and port"))?;
        let username = turn
            .get("username")
            .and_then(Value::as_str)
            .ok_or_else(|| reject("missing TURN username"))?;
        let password = turn
            .get("password")
            .and_then(Value::as_str)
            .ok_or_else(|| reject("missing TURN password"))?;
        let allowed: Vec<_> = map
            .peers
            .values()
            .flat_map(|p| p.endpoints.iter().copied())
            .collect();
        if mtu > 65344
            || !map.derp.is_empty()
            || map.peers.values().any(|p| p.endpoints.is_empty())
            || allowed.contains(&server)
            || crate::nat::turn::Allocation::new(username, password, &allowed).is_none()
        {
            return Err(reject(
                "TURN requires valid credentials, up to 32 same-family endpoints, one per peer or more, MTU <= 65344 and no DERP",
            ));
        }
        Ok(Self {
            server,
            username: username.to_owned(),
            password: zeroize::Zeroizing::new(password.to_owned()),
            allowed,
        })
    }
}

fn reject(reason: &str) -> Error {
    Error::config(format!("private mesh: {reason}"))
}

fn fields(v: &Value, names: &[&str]) -> Result<()> {
    if v.as_object()
        .is_none_or(|o| o.keys().any(|k| !names.contains(&k)))
    {
        return Err(reject("unknown field or invalid object"));
    }
    Ok(())
}

fn port(v: &Value, name: &str, default: u16) -> Result<u16> {
    v.get(name).map_or(Ok(default), |v| {
        exact_u64(v)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0)
            .ok_or_else(|| reject("invalid port"))
    })
}

fn sockets(v: &Value, key: &str, max: usize) -> Result<Vec<SocketAddr>> {
    let Some(v) = v.get(key) else {
        return Ok(Vec::new());
    };
    let values = v
        .as_array()
        .filter(|a| a.len() <= max)
        .ok_or_else(|| reject("invalid endpoint list"))?;
    let mut out = Vec::with_capacity(values.len());
    for item in values {
        let endpoint = item
            .as_str()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|addr| {
                let ip = addr.ip().to_canonical();
                addr.port() != 0
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
                    && !out.contains(addr)
            })
            .ok_or_else(|| reject("expected unique unicast IP:port endpoints"))?;
        out.push(endpoint);
    }
    Ok(out)
}

fn hosts(v: &Value, taken: &mut HashSet<IpAddr>, mtu: usize) -> Result<Vec<IpPrefix>> {
    let items = v
        .get("addresses")
        .and_then(Value::as_array)
        .filter(|v| (1..=2).contains(&v.len()))
        .ok_or_else(|| reject("one or two overlay addresses required"))?;
    let mut addresses = Vec::<IpPrefix>::new();
    for item in items {
        let prefix = item
            .as_str()
            .and_then(IpPrefix::parse)
            .ok_or_else(|| reject("invalid overlay address"))?;
        let valid = match prefix.addr {
            IpAddr::V4(ip) => {
                prefix.bits == 32
                    && (ip.is_private()
                        || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1])))
            }
            IpAddr::V6(ip) => prefix.bits == 128 && ip.is_unique_local() && mtu >= 1280,
        };
        if !valid
            || !taken.insert(prefix.addr)
            || addresses
                .iter()
                .any(|a| a.addr.is_ipv4() == prefix.addr.is_ipv4())
        {
            return Err(reject(
                "expected unique host addresses from private, CGNAT or ULA space, one per family",
            ));
        }
        addresses.push(prefix);
    }
    Ok(addresses)
}

fn peer_hosts(
    peer: &Value,
    taken: &mut HashSet<IpAddr>,
    mtu: usize,
    local: &[IpPrefix],
) -> Result<Vec<IpPrefix>> {
    let mut addresses = hosts(peer, taken, mtu)?;
    addresses.retain(|a| local.iter().any(|l| l.addr.is_ipv4() == a.addr.is_ipv4()));
    if addresses.is_empty() {
        return Err(reject("peer has no compatible address family"));
    }
    Ok(addresses)
}

fn roster(v: &Value) -> Result<&[Value]> {
    v.get("peers")
        .and_then(Value::as_array)
        .filter(|v| (1..=256).contains(&v.len()))
        .map(Vec::as_slice)
        .ok_or_else(|| reject("expected 1 to 256 trusted peers"))
}

fn relay_node(derp: &Value) -> Result<DerpNode> {
    fields(derp, &["host", "port", "pin", "ipv4", "ipv6"])?;
    let host = derp
        .get("host")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 253
                && (s.parse::<IpAddr>().is_ok()
                    || s.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }))
        })
        .ok_or_else(|| reject("invalid DERP hostname"))?;
    let address = |field: &str, v4: bool| {
        derp.get(field)
            .map(|value| {
                value
                    .as_str()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .filter(|ip| ip.is_ipv4() == v4 && DerpNode::valid_ip(*ip))
                    .ok_or_else(|| reject("invalid DERP address or address family"))
            })
            .transpose()
    };
    let mut ipv4 = address("ipv4", true)?;
    let mut ipv6 = address("ipv6", false)?;
    if ipv4.is_some() || ipv6.is_some() {
        if host.parse::<IpAddr>().is_ok() {
            return Err(reject("DERP address overrides require a DNS hostname"));
        }
        // An explicit address list is exhaustive. Do not disclose a private
        // hostname to DNS when only one address family was supplied.
        ipv4 = ipv4.or(DerpNode::DISABLED_IPV4);
        ipv6 = ipv6.or(DerpNode::DISABLED_IPV6);
    } else if host
        .parse::<IpAddr>()
        .is_ok_and(|ip| !DerpNode::valid_ip(ip))
    {
        return Err(reject("invalid DERP address"));
    }
    let pin = derp
        .get("pin")
        .map(|p| {
            p.as_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|s| format!("sha256-raw:{s}"))
                .ok_or_else(|| reject("invalid DERP certificate SHA-256"))
        })
        .transpose()?;
    Ok(DerpNode {
        name: host.into(),
        host_name: host.into(),
        ipv4,
        ipv6,
        derp_port: port(derp, "port", 443)?,
        stun_port: -1,
        stun_only: false,
        cert_name: pin,
    })
}

fn regions(derp: &Value, map: &mut Netmap) -> Result<i64> {
    if derp.get("regions").is_none() {
        map.derp.insert(
            1,
            DerpRegion {
                id: 1,
                nodes: vec![relay_node(derp)?],
            },
        );
        return Ok(1);
    }
    fields(derp, &["home", "regions", "redundant-udp"])?;
    let home = port(derp, "home", 0)? as i64;
    let regions = derp
        .get("regions")
        .and_then(Value::as_array)
        .filter(|v| (1..=8).contains(&v.len()))
        .ok_or_else(|| reject("expected 1 to 8 DERP regions"))?;
    for r in regions {
        fields(r, &["id", "nodes"])?;
        let id = port(r, "id", 0)? as i64;
        let nodes = r
            .get("nodes")
            .and_then(Value::as_array)
            .filter(|v| (1..=8).contains(&v.len()))
            .ok_or_else(|| reject("expected 1 to 8 DERP nodes"))?
            .iter()
            .map(relay_node)
            .collect::<Result<Vec<_>>>()?;
        if id == 0 || map.derp.insert(id, DerpRegion { id, nodes }).is_some() {
            return Err(reject("missing or duplicate DERP region id"));
        }
    }
    if !map.derp.contains_key(&home) {
        return Err(reject("unknown DERP home region"));
    }
    Ok(home)
}

impl PrivateMesh {
    /// Compile only the peer addresses used by the router's LAN guard. Do not
    /// load credentials, consult DNS, or copy the network map into rule tables.
    pub(in crate::engine) fn destinations(mesh: &Value, mtu: usize) -> Result<Box<[IpAddr]>> {
        let mut taken = HashSet::new();
        let local = hosts(mesh, &mut taken, mtu)?;
        let peers = roster(mesh)?;
        let mut ips = Vec::with_capacity(peers.len() * local.len());
        for peer in peers {
            ips.extend(
                peer_hosts(peer, &mut taken, mtu, &local)?
                    .iter()
                    .map(|p| p.addr),
            );
        }
        ips.sort_unstable();
        Ok(ips.into_boxed_slice())
    }

    pub(super) fn parse(
        v: &Value,
        private: &[u8; 32],
        mtu: usize,
        mappings: &[PortMapping],
    ) -> Result<Self> {
        fields(
            v,
            &[
                "addresses",
                "listen-port",
                "peers",
                "derp",
                "stun",
                "turn",
                "cloudflare-stun",
            ],
        )?;
        let port_number = port(v, "listen-port", 0)?;
        let mut taken = HashSet::new();
        let addresses = hosts(v, &mut taken, mtu)?;
        let public = key::public_from_private(private);
        let mut map = Netmap::default();
        let region = v.get("derp").map_or(Ok(0), |d| regions(d, &mut map))?;
        let redundant_udp = v
            .get("derp")
            .and_then(|d| d.get("redundant-udp"))
            .map_or(Some(false), Value::as_bool)
            .ok_or_else(|| reject("derp.redundant-udp must be boolean"))?;
        if redundant_udp && map.derp.len() < 2 {
            return Err(reject("derp.redundant-udp requires at least two regions"));
        }
        map.self_node = Some(SelfNode {
            id: 1,
            key: Some(public),
            addresses,
            home_derp: region,
            ..SelfNode::default()
        });
        let mut names = HashSet::new();
        let mut keys = HashSet::from([public]);
        let mut grants = HashMap::<(u8, u16), Vec<IpPrefix>>::new();
        for (index, p) in roster(v)?.iter().enumerate() {
            fields(
                p,
                &[
                    "name",
                    "key",
                    "addresses",
                    "endpoints",
                    "home-derp",
                    "allow-services",
                ],
            )?;
            let home_derp = port(p, "home-derp", region as u16)? as i64;
            if home_derp != 0 && !map.derp.contains_key(&home_derp) {
                return Err(reject("unknown peer DERP region"));
            }
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 63
                        && !s.starts_with('-')
                        && !s.ends_with('-')
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && names.insert(s.to_ascii_lowercase())
                })
                .ok_or_else(|| reject("expected unique device labels"))?;
            let key = p
                .get("key")
                .and_then(Value::as_str)
                .filter(|s| !s.contains(':') || s.starts_with("nodekey:"))
                .and_then(|s| key::parse_public_key(s).ok())
                .filter(|k| {
                    k[31] & 128 == 0 && keys.insert(*k) && key::shared_secret(private, k).is_ok()
                })
                .ok_or_else(|| reject("invalid or duplicate peer public key"))?;
            let local = &map.self_node.as_ref().unwrap().addresses;
            let allowed_ips = peer_hosts(p, &mut taken, mtu, local)?;
            if let Some(services) = p.get("allow-services") {
                let services = services
                    .as_array()
                    .filter(|v| v.len() <= mappings.len())
                    .ok_or_else(|| reject("invalid service grant list"))?;
                let mut seen = HashSet::new();
                for service in services {
                    let (net, port) = service
                        .as_str()
                        .and_then(|s| s.split_once('/'))
                        .ok_or_else(|| reject("expected tcp/port or udp/port"))?;
                    let protocol = match net {
                        "tcp" => 6,
                        "udp" => 17,
                        _ => return Err(reject("unknown grant protocol")),
                    };
                    let port = port
                        .parse::<u16>()
                        .ok()
                        .filter(|&port| {
                            mappings
                                .iter()
                                .any(|m| m.protocol == protocol && m.port == port)
                                && seen.insert((protocol, port))
                        })
                        .ok_or_else(|| reject("unknown or duplicate service grant"))?;
                    grants
                        .entry((protocol, port))
                        .or_default()
                        .extend_from_slice(&allowed_ips);
                }
            }
            let endpoints = sockets(p, "endpoints", 16)?;
            let id = index as i64 + 2;
            map.peers.insert(
                id,
                Peer {
                    id,
                    name: format!("{name}.mesh"),
                    key,
                    allowed_ips,
                    endpoints,
                    home_derp,
                    online: true,
                    disco_key: None,
                },
            );
        }
        if region == 0 && port_number == 0 && map.peers.values().all(|p| p.endpoints.is_empty()) {
            return Err(reject(
                "a peer endpoint or a fixed listening port is required for bootstrap",
            ));
        }
        let turn = v
            .get("turn")
            .map(|t| TurnOptions::parse(t, &map, mtu))
            .transpose()?;
        let stun = sockets(v, "stun", 4)?;
        let cloudflare_stun = v
            .get("cloudflare-stun")
            .map_or(Some(false), Value::as_bool)
            .ok_or_else(|| reject("cloudflare-stun must be boolean"))?;
        if turn.is_some() && (!stun.is_empty() || cloudflare_stun) {
            return Err(reject("forced TURN cannot perform direct STUN discovery"));
        }
        if mappings
            .iter()
            .any(|m| !grants.contains_key(&(m.protocol, m.port)))
        {
            return Err(reject(
                "each private service needs an explicit peer allow-services grant",
            ));
        }
        Ok(Self {
            map,
            port: port_number,
            stun,
            cloudflare_stun,
            redundant_udp,
            turn,
            grants,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tailscale::filter::Policy;

    #[test]
    fn private_mesh_udp_redundancy_requires_explicit_distinct_regions() {
        let local = key::generate_private_key().unwrap();
        let remote = key::public_from_private(&key::generate_private_key().unwrap());
        let parse = |derp: &str| {
            let roster = format!(
                r#"{{"listen-port":51820,"addresses":["100.64.0.1"],"peers":[{{"name":"peer","key":"{}","addresses":["100.64.0.2"]}}],"derp":{derp}}}"#,
                key::format_node_public(&remote)
            );
            PrivateMesh::parse(&nextjson::from_str(&roster).unwrap(), &local, 1280, &[])
        };
        let two = r#"{"home":1,"regions":[{"id":1,"nodes":[{"host":"one.example"}]},{"id":2,"nodes":[{"host":"two.example"}]}]}"#;
        assert!(!parse(two).unwrap().redundant_udp);
        let enabled = two.replace("\"home\"", "\"redundant-udp\":true,\"home\"");
        assert!(parse(&enabled).unwrap().redundant_udp);
        assert!(parse(&enabled.replace("true", "1")).is_err());
        assert!(parse(&enabled.replace("\"id\":2", "\"id\":1")).is_err());
        assert!(parse(r#"{"home":1,"redundant-udp":true,"regions":[{"id":1,"nodes":[{"host":"one.example"},{"host":"two.example"}]}]}"#).is_err());
    }

    #[test]
    fn private_mesh_derp_fixed_addresses_preserve_the_tls_hostname() {
        let valid =
            nextjson::json!({"host":"relay.example","ipv4":"192.0.2.2","ipv6":"2001:db8::2"});
        let node = relay_node(&valid).unwrap();
        assert_eq!(node.host_name, "relay.example");
        assert_eq!(node.ipv4, Some("192.0.2.2".parse().unwrap()));
        assert_eq!(node.ipv6, Some("2001:db8::2".parse().unwrap()));
        let only = nextjson::json!({"host":"relay.example","ipv4":"192.0.2.2"});
        assert_eq!(relay_node(&only).unwrap().ipv6, DerpNode::DISABLED_IPV6);
        for ip in ["::", "0.0.0.0", "ff02::1", "255.255.255.255"] {
            assert!(relay_node(&nextjson::json!({"host":ip})).is_err());
        }
        for (key, value) in [
            ("ipv4", "::1"),
            ("ipv4", "0.0.0.0"),
            ("ipv4", "255.255.255.255"),
            ("ipv6", "127.0.0.1"),
            ("ipv6", "::ffff:127.0.0.1"),
            ("ipv6", "fe80::1"),
            ("ipv6", "ff02::1"),
            ("host", "192.0.2.3"),
        ] {
            let mut bad = valid.clone();
            bad.as_object_mut()
                .unwrap()
                .insert(key.into(), Value::from(value));
            assert!(relay_node(&bad).is_err(), "{key}={value}");
        }
    }

    #[test]
    fn private_mesh_service_grants_bind_keys_addresses_and_transport() {
        let local = key::generate_private_key().unwrap();
        let [a, b] = std::array::from_fn(|_| {
            key::public_from_private(&key::generate_private_key().unwrap())
        });
        let roster = format!(
            r#"{{"listen-port":51820,"addresses":["100.64.0.1","fd00::1"],"peers":[
          {{"name":"office","key":"{}","addresses":["100.64.0.2","fd00::2"],"allow-services":["tcp/443"]}},
          {{"name":"home","key":"{}","addresses":["100.64.0.3","fd00::3"],"allow-services":["udp/443"]}}
        ]}}"#,
            key::format_node_public(&a),
            key::format_node_public(&b)
        );
        let mappings = [6, 17].map(|protocol| PortMapping {
            protocol,
            port: 443,
            target: "127.0.0.1:9443".parse().unwrap(),
        });
        let parse = |text: &str| {
            PrivateMesh::parse(&nextjson::from_str(text).unwrap(), &local, 1280, &mappings)
        };
        let opts = parse(&roster).unwrap();
        let policy = Policy::private(&opts.map, &opts.grants);
        for prefix in ["100.64.0.", "fd00::"] {
            let [dst, office, home] = [1, 2, 3].map(|i| format!("{prefix}{i}").parse().unwrap());
            assert!(policy.permits(a, office, dst, 6, 443));
            assert!(policy.permits(b, home, dst, 17, 443));
            assert!(!policy.permits(a, office, dst, 17, 443));
            assert!(!policy.permits(b, office, dst, 6, 443));
            assert!(!policy.permits(b, home, dst, 6, 443));
            assert!(!policy.permits(a, office, dst, 6, 444));
        }
        for replacement in ["tcp/444", "udp/443", "icmp/443", "tcp/443\",\"tcp/443"] {
            assert!(parse(&roster.replace("tcp/443", replacement)).is_err());
        }
        for (key, bad) in [
            ("home", "OFFICE"),
            ("fd00::3", "fd00::2"),
            ("100.64.0.2", "1.1.1.1"),
        ] {
            assert!(parse(&roster.replace(key, bad)).is_err());
        }
        let revoked = parse(
            &roster
                .replace("\"tcp/443\"", "")
                .replace("\"udp/443\"", "\"udp/443\",\"tcp/443\""),
        )
        .unwrap();
        let policy = Policy::private(&revoked.map, &revoked.grants);
        let dst = "100.64.0.1".parse().unwrap();
        assert!(!policy.permits(a, "100.64.0.2".parse().unwrap(), dst, 6, 443));
        assert!(policy.permits(b, "100.64.0.3".parse().unwrap(), dst, 6, 443));
    }
}
