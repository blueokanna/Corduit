use super::option;
use crate::engine::config::chain_options::wireguard_address;
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::protocol::wireguard::amnezia::{Layout, MAX_DATAGRAM, Signature};
use nextjson::Value;
use smoltcp::wire::IpAddress;
use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub local_address: IpAddr,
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
            value
                .as_u64()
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
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        validate_node_options(config, &config.tag)?;
        let local_address = wireguard_address(config)?;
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
            .and_then(nextjson::Value::as_u64)
            .unwrap_or(1420) as usize;
        if !IpAddress::from(local_address).is_unicast()
            || local_address.is_loopback()
            || (local_address.is_ipv6() && mtu < 1280)
        {
            return Err(Error::config(
                "WireGuard requires a unicast local address and IPv6 MTU of at least 1280",
            ));
        }
        let amnezia = config
            .options
            .get("amnezia-wg-option")
            .map(|value| Amnezia::parse(value, mtu).map(Arc::new))
            .transpose()?;
        Ok(Self {
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key,
            local_address,
            mtu,
            amnezia,
        })
    }
}
