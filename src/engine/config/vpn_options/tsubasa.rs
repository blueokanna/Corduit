use crate::common::json_map::exact_u64;
use crate::engine::config::chain_options::{compatible_peer, valid_ipv4};
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::protocol::tsubasa::MAX_PATHS;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(in crate::engine) enum Obfuscation {
    Random,
    Tls,
}

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub password: Zeroizing<String>,
    pub local: IpAddr,
    pub secondary: Option<Ipv6Addr>,
    pub mtu: usize,
    pub post_quantum: bool,
    pub paths: usize,
    pub obfuscation: Option<Obfuscation>,
    pub fec: bool,
}

impl Options {
    pub(in crate::engine) fn parse(node: &OutboundConfig) -> Result<Self> {
        validate_node_options(node, &node.tag)?;
        let (server, port) = node.server_endpoint(&node.tag)?;
        let text = |key: &str| node.options.get(key).and_then(|v| v.as_str());
        let password = text("password")
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .ok_or_else(|| Error::config("Missing Tsubasa password"))?;
        let v4 = text("ip")
            .map(|s| {
                s.parse::<Ipv4Addr>()
                    .ok()
                    .filter(|ip| valid_ipv4(*ip))
                    .ok_or_else(|| Error::config("Invalid Tsubasa IPv4 address"))
            })
            .transpose()?;
        let v6 = text("ipv6")
            .map(|s| {
                s.parse::<Ipv6Addr>()
                    .ok()
                    .filter(|ip| {
                        !ip.is_unspecified()
                            && !ip.is_multicast()
                            && !ip.is_loopback()
                            && !ip.is_unicast_link_local()
                            && ip.to_ipv4_mapped().is_none()
                    })
                    .ok_or_else(|| Error::config("Invalid Tsubasa IPv6 address"))
            })
            .transpose()?;
        let (local, secondary) = match (v4, v6) {
            (Some(ip), v6) => (ip.into(), v6),
            (None, Some(ip)) => (ip.into(), None),
            _ => return Err(Error::config("Tsubasa requires an inner IP address")),
        };
        let mtu = node
            .options
            .get("mtu")
            .map_or(Some(1280), exact_u64)
            .filter(|n| (576..=1500).contains(n) && (v6.is_none() || *n >= 1280))
            .ok_or_else(|| Error::config("Invalid Tsubasa MTU"))? as usize;
        let paths = node
            .options
            .get("paths")
            .map_or(Some(1), exact_u64)
            .filter(|n| (1..=MAX_PATHS as u64).contains(n))
            .ok_or_else(|| Error::config("Tsubasa paths must be between 1 and 16"))?
            as usize;
        let obfuscation = match text("obfuscation") {
            None => None,
            Some("random") => Some(Obfuscation::Random),
            Some("tls") => Some(Obfuscation::Tls),
            _ => return Err(Error::config("Tsubasa obfuscation must be random or tls")),
        };
        Ok(Self {
            server: server.to_owned(),
            port,
            password: Zeroizing::new(password.to_owned()),
            local,
            secondary,
            mtu,
            post_quantum: node.options.get("post-quantum").and_then(|v| v.as_bool()) == Some(true),
            paths,
            obfuscation,
            fec: node.options.get("fec").and_then(|v| v.as_bool()) == Some(true),
        })
    }

    pub(in crate::engine) fn accepts(&self, peer: SocketAddr) -> bool {
        peer.port() != 0
            && (compatible_peer(self.local, peer.ip())
                || self
                    .secondary
                    .is_some_and(|v6| compatible_peer(v6.into(), peer.ip())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_validates_host_addresses_mtu_and_mode_before_dialing() {
        let json = r#"{"type":"tsubasa","tag":"vpn","server":"[2001:db8::1]","port":15300,"ip":"10.9.0.2","ipv6":"fd09::2","password":"secret","mtu":1280}"#;
        let parse = |s: &str| Options::parse(&nextjson::from_str(s).unwrap());
        let options = parse(json).unwrap();
        assert_eq!(options.server, "2001:db8::1");
        assert!(options.accepts("10.9.0.1:443".parse().unwrap()));
        assert!(options.accepts("[fd09::1]:443".parse().unwrap()));
        assert!(!options.accepts("10.9.0.2:443".parse().unwrap()));
        assert!(!options.accepts("[::1]:53".parse().unwrap()));
        for (from, to) in [
            ("10.9.0.2", "127.0.0.1"),
            ("fd09::2", "fe80::2"),
            ("fd09::2", "::ffff:192.0.2.1"),
            ("1280", "1279"),
            ("1280", "1501"),
            ("1280", "1280,\"streams\":true"),
            ("1280", "1280,\"paths\":17"),
            ("1280", "1280,\"post-quantum\":1"),
            ("1280", "1280,\"obfuscation\":\"other\""),
            ("secret", ""),
        ] {
            assert!(parse(&json.replace(from, to)).is_err(), "{to}");
        }
    }
}
