use super::option;
use crate::engine::config::chain_options::wireguard_address;
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use smoltcp::wire::IpAddress;
use std::net::IpAddr;

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub local_address: IpAddr,
    pub mtu: usize,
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
        Ok(Self {
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key,
            local_address,
            mtu,
        })
    }
}
