use super::option;
use crate::engine::config::chain_options::{accepts_peer, compatible_peer, inner_address};
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::engine::target::TargetAddr;
use crate::protocol::wireguard::amnezia::{Layout, MAX_DATAGRAM, Signature};
use nextjson::Value;
use smoltcp::wire::IpAddress;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub local_address: IpAddr,
    pub secondary: Option<Ipv6Addr>,
    pub dns: Vec<SocketAddr>,
    pub reserved: Option<[u8; 3]>,
    pub mtu: usize,
    pub amnezia: Option<Arc<Amnezia>>,
}

pub(in crate::engine) struct Amnezia {
    pub layout: Layout,
    pub signatures: Vec<Signature>,
    pub junk: RangeInclusive<u32>,
    pub junk_count: u32,
}

impl Amnezia {
    fn parse(value: &Value, mtu: usize) -> Result<Self> {
        let params = value
            .as_object()
            .ok_or_else(|| Error::config("amnezia-wg-option requires a map"))?;
        let mut values = HashMap::new();
        for (key, value) in params.iter() {
            let key = key.to_ascii_lowercase();
            if !matches!(
                key.as_str(),
                "jc" | "jmin"
                    | "jmax"
                    | "s1"
                    | "s2"
                    | "s3"
                    | "s4"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "i1"
                    | "i2"
                    | "i3"
                    | "i4"
                    | "i5"
            ) || values.insert(key.clone(), value).is_some()
            {
                return Err(Error::config(format!(
                    "Unknown or repeated AmneziaWG option {key}"
                )));
            }
        }
        let invalid = |name| Error::config(format!("Invalid AmneziaWG option {name}"));
        let number = |name| -> Result<u32> {
            let Some(value) = values.get(name) else {
                return Ok(0);
            };
            crate::common::json_map::exact_u64(value)
                .and_then(|v| u32::try_from(v).ok())
                .or_else(|| value.as_str()?.trim().parse().ok())
                .ok_or_else(|| invalid(name))
        };
        let header = |name, default| -> Result<RangeInclusive<u32>> {
            if let Some(text) = values.get(name).and_then(|value| value.as_str())
                && let Some((min, max)) = text.split_once('-')
            {
                return Ok(min.trim().parse().map_err(|_| invalid(name))?
                    ..=max.trim().parse().map_err(|_| invalid(name))?);
            }
            let value = if values.contains_key(name) {
                number(name)?
            } else {
                default
            };
            Ok(value..=value)
        };
        let layout = Layout::new(
            [
                header("h1", 1)?,
                header("h2", 2)?,
                header("h3", 3)?,
                header("h4", 4)?,
            ],
            [
                number("s1")? as usize,
                number("s2")? as usize,
                number("s3")? as usize,
                number("s4")? as usize,
            ],
        )
        .map_err(|_| {
            Error::config("AmneziaWG requires disjoint header ranges and valid packet prefix sizes")
        })?;
        if mtu.next_multiple_of(16) > layout.max_transport_payload() {
            return Err(Error::config(
                "AmneziaWG S4 and MTU exceed the UDP datagram limit",
            ));
        }
        let junk = number("jmin")?..=number("jmax")?;
        if junk.is_empty() || *junk.end() as usize > MAX_DATAGRAM {
            return Err(Error::config("Invalid AmneziaWG junk packet sizes"));
        }
        let mut signatures = Vec::new();
        for name in ["i1", "i2", "i3", "i4", "i5"] {
            if let Some(value) = values.get(name) {
                let text = value.as_str().ok_or_else(|| invalid(name))?;
                if !text.trim().is_empty() {
                    signatures.push(Signature::parse(text).ok_or_else(|| invalid(name))?);
                }
            }
        }
        Ok(Self {
            layout,
            signatures,
            junk,
            junk_count: number("jc")?,
        })
    }
}

pub(in crate::engine) fn decode_base64_key(s: &str) -> Result<[u8; 32]> {
    crate::crypto::codec::base64_decode(s)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::config("WireGuard keys must encode exactly 32 bytes"))
}

impl Options {
    pub(in crate::engine) fn locals(&self) -> impl Iterator<Item = IpAddr> {
        std::iter::once(self.local_address).chain(self.secondary.map(IpAddr::V6))
    }

    pub(in crate::engine) fn accepts_hop(&self, target: &TargetAddr) -> bool {
        match target {
            TargetAddr::Domain(_, port) => *port != 0 && !self.dns.is_empty(),
            TargetAddr::Ip(_) => self.locals().any(|local| accepts_peer(local, target)),
        }
    }

    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        validate_node_options(config, &config.tag)?;
        let primary = inner_address(config, &["local-address", "localAddress", "ip"])?;
        let ipv6 = inner_address(config, &["ipv6"])?;
        let local_address = primary
            .or(ipv6)
            .unwrap_or_else(|| IpAddr::from([10, 0, 0, 2]));
        let secondary = match (primary, ipv6) {
            (Some(IpAddr::V4(_)), Some(IpAddr::V6(ip))) => Some(ip),
            _ => None,
        };
        let locals = || std::iter::once(local_address).chain(secondary.map(IpAddr::V6));
        let server = config
            .server
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("Invalid WireGuard server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid WireGuard port"))?;
        let key = |names: &[&str]| {
            let key = decode_base64_key(
                option(config, names)
                    .ok_or_else(|| Error::config(format!("WireGuard requires {}", names[0])))?,
            )?;
            if key == [0; 32] {
                return Err(Error::config("WireGuard requires nonzero keys"));
            }
            Ok(key)
        };
        let private_key = key(&["private-key", "privateKey"])?;
        let peer_public_key = key(&["public-key", "publicKey", "peer-public-key"])?;
        let preshared_key = option(config, &["preshared-key", "presharedKey", "pre-shared-key"])
            .map(decode_base64_key)
            .transpose()?;
        let mtu = config
            .options
            .get("mtu")
            .map_or(Some(1420), crate::common::json_map::exact_u64)
            .ok_or_else(|| Error::config("Invalid WireGuard MTU"))? as usize;
        if locals().any(|ip| {
            !IpAddress::from(ip).is_unicast()
                || ip.is_loopback()
                || matches!(ip, IpAddr::V6(v6) if mtu < 1280 || v6.to_ipv4_mapped().is_some())
        }) {
            return Err(Error::config(
                "WireGuard requires a unicast local address and IPv6 MTU of at least 1280",
            ));
        }
        let amnezia = config
            .options
            .get("amnezia-wg-option")
            .map(|value| Amnezia::parse(value, mtu).map(Arc::new))
            .transpose()?;
        let reserved = config
            .options
            .get("reserved")
            .map(|value| {
                let invalid = || Error::config("WireGuard reserved must encode three bytes");
                if let Some(bytes) = value.as_array() {
                    let mut result = [0; 3];
                    for (dst, src) in result.iter_mut().zip(bytes) {
                        *dst = crate::common::json_map::exact_u64(src)
                            .and_then(|n| u8::try_from(n).ok())
                            .ok_or_else(invalid)?;
                    }
                    Ok(result)
                } else {
                    value
                        .as_str()
                        .filter(|s| s.len() == 4)
                        .and_then(crate::crypto::codec::base64_decode)
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(invalid)
                }
            })
            .transpose()?;
        if reserved.is_some() && amnezia.is_some() {
            return Err(Error::config(
                "WireGuard reserved overlaps AmneziaWG message types",
            ));
        }
        let remote_dns = config
            .options
            .get("remote-dns-resolve")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut dns = Vec::new();
        if let Some(servers) = config.options.get("dns").and_then(Value::as_array) {
            for server in servers {
                let ip: IpAddr = server
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .filter(|ip| locals().any(|local| compatible_peer(local, *ip)))
                    .ok_or_else(|| {
                        Error::config("WireGuard DNS requires a reachable unicast IP")
                    })?;
                let address = SocketAddr::new(ip, 53);
                if !dns.contains(&address) {
                    dns.push(address);
                }
            }
        }
        if remote_dns == dns.is_empty() {
            return Err(Error::config(
                "WireGuard remote-dns-resolve: true and dns must be used together",
            ));
        }
        Ok(Self {
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key,
            local_address,
            secondary,
            reserved,
            dns,
            mtu,
            amnezia,
        })
    }
}
