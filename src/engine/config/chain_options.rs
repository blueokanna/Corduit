//! Validate ordered TCP hops without dialing or resolving later endpoints.
use super::proxy_options::{Socks4Options, Socks4Version, UotVersion, wants_tls};
use super::shadowsocks_options::ShadowsocksOptions;
use super::{OutboundConfig, OutboundType};
use crate::engine::error::{Error, Result};
use crate::engine::target::TargetAddr;
use std::collections::HashMap;
#[cfg(feature = "ip-tunnel")]
use std::net::IpAddr;

pub(crate) fn endpoint(host: &str, port: u16) -> Result<TargetAddr> {
    if port == 0
        || host.is_empty()
        || host.len() > 255
        || host
            .bytes()
            .any(|b| b <= b' ' || b == 127 || b"/?#@\\".contains(&b))
    {
        return Err(Error::config("Invalid TCP relay endpoint"));
    }
    let literal = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match literal.parse::<std::net::IpAddr>() {
        Ok(ip) if literal == host || ip.is_ipv6() => Ok(TargetAddr::Ip((ip, port).into())),
        _ if host.contains([':', '[', ']']) => Err(Error::config("Invalid TCP relay IP literal")),
        _ => Ok(TargetAddr::Domain(host.to_owned(), port)),
    }
}

pub(crate) fn socks4a_target(target: &TargetAddr) -> bool {
    match target {
        TargetAddr::Ip(addr) => addr.is_ipv4(),
        TargetAddr::Domain(host, _) => {
            (1..=255).contains(&host.len())
                && host.bytes().all(|b| b.is_ascii_graphic())
                && !host.contains(':')
        }
    }
}

pub(super) fn supports_uot_exit(node: &OutboundConfig) -> bool {
    let compatible = match node.outbound_type {
        OutboundType::Socks5 => true,
        OutboundType::Socks4 => {
            Socks4Options::parse(node).is_ok_and(|cfg| cfg.version == Socks4Version::V4a)
        }
        OutboundType::Http => matches!(wants_tls(node), Ok(false)),
        OutboundType::Shadowsocks => ShadowsocksOptions::supports_hop(node),
        _ => false,
    };
    compatible && UotVersion::parse(node, false).is_ok_and(|version| version.is_some())
}

pub(crate) fn validate_chains(nodes: &[OutboundConfig]) -> Result<()> {
    use OutboundType::*;
    if !nodes.iter().any(|n| n.outbound_type == Relay) {
        return Ok(());
    }
    let by_tag: HashMap<_, _> = nodes.iter().map(|n| (n.tag.as_str(), n)).collect();
    for group in nodes.iter().filter(|n| n.outbound_type == Relay) {
        if group.options.contains_key("use") {
            return Err(Error::config(
                "A relay requires an explicit, static hop order",
            ));
        }
        let members = group.group_list("outbounds")?;
        super::group_options::check_relay_members(&members)?;
        let hops = members
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let node = by_tag.get(name.as_str()).copied().ok_or_else(|| {
                    Error::config(format!(
                        "Relay '{}' hop {} references missing static member '{name}'",
                        group.tag,
                        index + 1
                    ))
                })?;
                let port = match node.outbound_type {
                    Ikev2 => node.port.unwrap_or(500),
                    _ => node.port.unwrap_or_default(),
                };
                let address =
                    endpoint(node.server.as_deref().unwrap_or_default(), port).map_err(|_| {
                        Error::config(format!(
                            "Relay '{}' hop {} '{name}' requires a valid server and port",
                            group.tag,
                            index + 1
                        ))
                    })?;
                Ok((node, address))
            })
            .collect::<Result<Vec<_>>>()?;
        for (index, (node, _)) in hops.iter().enumerate() {
            let next = hops.get(index + 1).map(|(_, address)| address);
            let plain_socks = || {
                node.options
                    .get("tls")
                    .is_none_or(|v| v.as_bool() == Some(false))
                    && !node.options.contains_key("security")
            };
            let supported = match node.outbound_type {
                Snell | ShadowsocksR | Mieru => true,
                Sudoku => {
                    index == 0
                        || !super::sudoku_options::Options::parse(node)?
                            .mask
                            .requires_entry()
                }
                GostRelay => super::proxy_options::GostRelayOptions::parse(node)
                    .is_ok_and(|opts| index == 0 || opts.tls_name.is_none()),
                Socks5 => plain_socks(),
                Socks4 => {
                    plain_socks()
                        && Socks4Options::parse(node).is_ok_and(|o| o.version == Socks4Version::V4a)
                        && next.is_none_or(socks4a_target)
                }
                Http => wants_tls(node).is_ok_and(|tls| {
                    (index == 0 || !tls)
                        && node.options.get("security").is_none_or(|v| {
                            tls && v
                                .as_str()
                                .is_some_and(|s| s.trim().eq_ignore_ascii_case("tls"))
                        })
                }),
                Shadowsocks => ShadowsocksOptions::supports_hop(node),
                #[cfg(feature = "shadowtls")]
                ShadowTls if index == 0 => super::shadowtls_options::ShadowTlsOptions::parse(node)?
                    .inner
                    .is_some(),
                Naive | AnyTls | Vless | Vmess | Trojan | ShadowQuic | Tuic | Hysteria
                | Hysteria2 => index == 0 && node.outbound_type.disabled_feature().is_none(),
                Ssh if index == 0 => {
                    !matches!(&hops[1].1, TargetAddr::Domain(name, _) if !name.is_ascii())
                }
                #[cfg(feature = "ip-tunnel")]
                OpenVpn if index == 0 => openvpn_hop(&hops[1].1),
                #[cfg(feature = "ip-tunnel")]
                Tsubasa if index == 0 => {
                    let options = super::vpn_options::tsubasa::Options::parse(node)?;
                    matches!(&hops[1].1, TargetAddr::Ip(addr) if options.accepts(*addr))
                }
                #[cfg(feature = "sstp")]
                Sstp if index == 0 => {
                    use super::vpn_options::sstp::{Ipv6Mode, accepts_hop};
                    accepts_hop(Ipv6Mode::parse(node)?, &hops[1].1)
                }
                #[cfg(feature = "ip-tunnel")]
                ConnectIp | AnyConnect | GlobalProtect if index == 0 => {
                    matches!(&hops[1].1, TargetAddr::Ip(addr) if connect_ip_unicast(addr.ip()))
                }
                #[cfg(feature = "wireguard")]
                Wireguard if index == 0 => {
                    super::vpn_options::wireguard::Options::parse(node)?.accepts_hop(&hops[1].1)
                }
                #[cfg(feature = "ikev2")]
                Ikev2 if index == 0 => {
                    ikev2_address(node)?.is_some_and(|local| accepts_peer(local, &hops[1].1))
                }
                _ => false,
            };
            if !supported {
                return Err(Error::config(format!(
                    "Relay '{}' hop {} '{}' is incompatible with its position or next endpoint. After the first hop use plain SOCKS5, SOCKS4a (IPv4 or hostname), HTTP CONNECT, non-TLS GOST Relay, Mieru, single-connection Sudoku without outer TLS, Snell, ShadowsocksR or plugin-free Shadowsocks AEAD. IP tunnels require a compatible unicast IP at hop 2",
                    group.tag,
                    index + 1,
                    node.tag
                )));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "ip-tunnel")]
pub(crate) fn valid_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast() && ip.octets()[0] != 0
}

#[cfg(feature = "ip-tunnel")]
pub(crate) fn ipv4_hop(target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Ip(std::net::SocketAddr::V4(addr)) if addr.port() != 0 && valid_ipv4(*addr.ip()))
}

#[cfg(feature = "ip-tunnel")]
pub(crate) fn openvpn_hop(target: &TargetAddr) -> bool {
    match target {
        TargetAddr::Ip(std::net::SocketAddr::V6(addr)) => {
            addr.port() != 0 && addr.scope_id() == 0 && connect_ip_unicast(IpAddr::V6(*addr.ip()))
        }
        _ => ipv4_hop(target),
    }
}

#[cfg(feature = "ip-tunnel")]
pub(crate) fn connect_ip_unicast(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && smoltcp::wire::IpAddress::from(ip).is_unicast()
        && match ip {
            IpAddr::V4(v4) => !v4.is_link_local() && v4.octets()[0] != 0,
            IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
        }
}

#[cfg(any(feature = "wireguard", feature = "ikev2"))]
pub(super) fn inner_address(config: &OutboundConfig, keys: &[&str]) -> Result<Option<IpAddr>> {
    keys.iter()
        .find_map(|key| config.options.get(*key))
        .and_then(nextjson::Value::as_str)
        .map(|s| {
            s.split('/')
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| {
                    Error::config(format!(
                        "Invalid {} local address",
                        config.outbound_type.as_str()
                    ))
                })
        })
        .transpose()
}

#[cfg(feature = "ikev2")]
pub(crate) fn ikev2_address(config: &OutboundConfig) -> Result<Option<IpAddr>> {
    inner_address(
        config,
        &[
            "local-address",
            "localAddress",
            "ip",
            "ipv6",
            "inner-address",
        ],
    )
}

#[cfg(feature = "ip-tunnel")]
pub(crate) fn compatible_peer(local: IpAddr, remote: IpAddr) -> bool {
    remote.is_ipv4() == local.is_ipv4()
        && smoltcp::wire::IpAddress::from(remote).is_unicast()
        && remote != local
        && !remote.is_loopback()
}

#[cfg(any(feature = "wireguard", feature = "ikev2"))]
pub(crate) fn accepts_peer(local: IpAddr, target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Ip(addr) if addr.port() != 0 && compatible_peer(local, addr.ip()))
}
