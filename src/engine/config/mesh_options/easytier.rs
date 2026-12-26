use super::{hostname, option, option_bool, value};
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

pub(in crate::engine) struct EasytierOptions {
    pub server: String,
    pub port: u16,
    pub network_name: String,
    pub secret: Option<String>,
    pub secure_mode: bool,
    pub peer_id: Option<u32>,
    pub hostname: String,
    pub local: Option<LocalAddress>,
    pub mtu: usize,
}

impl EasytierOptions {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        validate_node_options(config, &config.tag)?;
        let server = option(
            config,
            &[
                "peer",
                "static-peer",
                "server-url",
                "control-url",
                "public-server",
                "relay-server",
            ],
        )
        .or(config.server.as_deref())
        .ok_or_else(|| Error::config("Invalid EasyTier server"))?;
        let (server, port) = parse_peer_endpoint(server, config.port.unwrap_or(11010))?;
        if let Some(protocol) = option(config, &["protocol"])
            && !protocol.trim().eq_ignore_ascii_case("tcp")
        {
            return Err(Error::config(
                "EasyTier outbound supports the tcp transport",
            ));
        }
        let network_name = option(config, &["network-name", "networkName"])
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .unwrap_or("default")
            .to_owned();
        let secret = option(
            config,
            &["network-secret", "networkSecret", "secret", "credential"],
        )
        .map(str::to_owned);
        let secure_mode = option_bool(config, &["secure-mode", "secureMode"]);
        if secure_mode && secret.is_none() {
            return Err(Error::config(
                "EasyTier secure mode requires network-secret",
            ));
        }
        let peer_id = value(config, &["peer-id", "peerId"])
            .map(|id| {
                crate::common::json_map::exact_u64(id)
                    .or_else(|| id.as_str()?.trim().parse().ok())
                    .and_then(|id| u32::try_from(id).ok())
                    .filter(|id| *id != 0)
                    .ok_or_else(|| Error::config("Invalid EasyTier peer-id"))
            })
            .transpose()?;
        let local = option(
            config,
            &["local-address", "localAddress", "ip", "ipv4", "ipv6"],
        )
        .map(|value| {
            LocalAddress::parse(value)
                .ok_or_else(|| Error::config("Invalid EasyTier local address"))
        })
        .transpose()?;
        let mtu = config
            .options
            .get("mtu")
            .map_or(Some(1380), crate::common::json_map::exact_u64)
            .filter(|n| (576..=1900).contains(n))
            .ok_or_else(|| Error::config("Invalid EasyTier MTU (576..=1900)"))?;
        Ok(Self {
            server,
            port,
            network_name,
            secret,
            secure_mode,
            peer_id,
            hostname: hostname(config, &["hostname", "instance-name"]),
            local,
            mtu: mtu as usize,
        })
    }
}

fn parse_peer_endpoint(server: &str, default_port: u16) -> Result<(String, u16)> {
    let invalid = || Error::config("Invalid EasyTier endpoint");
    let server = server.trim();
    let authority = match server.split_once("://") {
        Some((scheme, value)) if scheme.eq_ignore_ascii_case("tcp") => {
            value.strip_suffix('/').unwrap_or(value)
        }
        Some(_) => {
            return Err(Error::config(
                "EasyTier outbound supports the tcp transport",
            ));
        }
        None => server,
    };
    if authority.contains(char::is_whitespace)
        || authority.contains(char::is_control)
        || authority.contains(['/', '@', '?', '#', '\\'])
    {
        return Err(invalid());
    }
    if let Ok(endpoint) = authority.parse::<SocketAddr>() {
        return (endpoint.port() != 0)
            .then(|| (endpoint.ip().to_string(), endpoint.port()))
            .ok_or_else(invalid);
    }
    let (host, port) = if authority.parse::<Ipv6Addr>().is_ok() {
        (authority, default_port)
    } else if let Some(host) = authority
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        host.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        (host, default_port)
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, port.parse::<u16>().map_err(|_| invalid())?)
    } else {
        (authority, default_port)
    };
    if host.is_empty() || host.contains(['[', ']']) || port == 0 {
        return Err(invalid());
    }
    Ok((host.to_owned(), port))
}

#[derive(Clone, Copy, Debug)]
pub(in crate::engine) struct LocalAddress {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl LocalAddress {
    fn parse(value: &str) -> Option<Self> {
        if let Some((addr, bits)) = value.split_once('/') {
            let ip = addr.parse::<IpAddr>().ok()?;
            let bits = bits.parse::<u8>().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (bits <= max).then_some(Self { ip, prefix: bits })
        } else {
            let ip = value.parse::<IpAddr>().ok()?;
            Some(Self {
                ip,
                prefix: if ip.is_ipv4() { 24 } else { 64 },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_endpoint_parser_accepts_tcp_and_ipv6_forms() {
        assert_eq!(
            parse_peer_endpoint("tcp://127.0.0.1:11010", 1).unwrap(),
            ("127.0.0.1".to_string(), 11010)
        );
        assert_eq!(
            parse_peer_endpoint("[2001:db8::1]", 11010).unwrap(),
            ("2001:db8::1".to_string(), 11010)
        );
        assert!(parse_peer_endpoint("udp://127.0.0.1:11010", 1).is_err());
    }
}
