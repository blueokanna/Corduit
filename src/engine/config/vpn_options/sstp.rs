use super::{CA_NAMES, option};
use crate::engine::config::chain_options::{connect_ip_unicast, valid_ipv4};
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::engine::target::TargetAddr;
use crate::protocol::sstp::{self, ppp::PppAuth};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub username: String,
    pub password: String,
    pub auth: PppAuth,
    pub roots: Vec<Vec<u8>>,
    pub local_address: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Mode>,
    pub mtu: usize,
}

#[derive(Clone, Copy)]
pub(in crate::engine) enum Ipv6Mode {
    LinkLocal,
    Static(Ipv6Addr),
}

impl Ipv6Mode {
    pub(in crate::engine::config) fn parse(config: &OutboundConfig) -> Result<Option<Self>> {
        config
            .options
            .get("ipv6-address")
            .map(|value| {
                let value = value.as_str().unwrap_or_default();
                if value == "link-local" {
                    return Ok(Self::LinkLocal);
                }
                value
                    .parse::<Ipv6Addr>()
                    .ok()
                    .filter(|ip| connect_ip_unicast((*ip).into()))
                    .map(Self::Static)
                    .ok_or_else(|| {
                        Error::config(
                            "SSTP ipv6-address requires a unicast IPv6 address or 'link-local'",
                        )
                    })
            })
            .transpose()
    }
}

pub(in crate::engine) fn accepts_address(ipv6: Option<Ipv6Mode>, address: SocketAddr) -> bool {
    if address.port() == 0 {
        return false;
    }
    match address {
        SocketAddr::V4(addr) => valid_ipv4(*addr.ip()),
        SocketAddr::V6(addr) => {
            addr.scope_id() == 0
                && ipv6.is_some_and(|mode| {
                    addr.ip().is_unicast_link_local()
                        || matches!(mode, Ipv6Mode::Static(_))
                            && connect_ip_unicast((*addr.ip()).into())
                })
        }
    }
}

pub(in crate::engine) fn accepts_hop(ipv6: Option<Ipv6Mode>, target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Ip(addr) if accepts_address(ipv6, *addr))
}

fn read_roots(value: &str) -> Result<Vec<Vec<u8>>> {
    if value.contains("-----BEGIN") {
        return courierust::courierust_tls::x509::parse_pem_certificates(value)
            .map_err(|e| Error::config(format!("SSTP ca-cert: {e}")));
    }
    let bytes =
        std::fs::read(value).map_err(|e| Error::config(format!("SSTP ca-cert '{value}': {e}")))?;
    if bytes.starts_with(b"-----BEGIN") {
        let text =
            String::from_utf8(bytes).map_err(|_| Error::config("SSTP ca-cert is not UTF-8 PEM"))?;
        courierust::courierust_tls::x509::parse_pem_certificates(&text)
            .map_err(|e| Error::config(format!("SSTP ca-cert: {e}")))
    } else {
        Ok(vec![bytes])
    }
}

impl Options {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        validate_node_options(config, &config.tag)?;
        for names in [
            &["auth", "auth-method", "method"][..],
            &["sni", "server-name", "servername"],
            &["username", "user"],
            &["local-address", "localAddress", "ip"],
            CA_NAMES,
        ] {
            if names
                .iter()
                .filter(|name| config.options.contains_key(**name))
                .nth(1)
                .is_some()
            {
                return Err(Error::config(format!(
                    "Conflicting SSTP {} options",
                    names[0]
                )));
            }
        }
        let server = config
            .server
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("Invalid SSTP server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid SSTP port"))?;
        if config
            .options
            .get("skip-cert-verify")
            .and_then(nextjson::Value::as_bool)
            == Some(true)
        {
            return Err(Error::config("SSTP requires TLS certificate verification"));
        }
        let username = option(config, &["username", "user"])
            .filter(|s| !s.is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("SSTP requires username"))?
            .to_string();
        let password = option(config, &["password"])
            .filter(|s| !s.contains(char::is_control))
            .ok_or_else(|| Error::config("SSTP requires password"))?
            .to_string();
        let method = option(config, &["auth", "auth-method", "method"])
            .unwrap_or("mschapv2")
            .to_ascii_lowercase();
        let auth = match method.as_str() {
            "mschapv2" | "ms-chap-v2" | "mschap" | "chap" | "ms-chapv2" => PppAuth::MsChapV2,
            "pap" => PppAuth::Pap,
            "eap" | "eap-mschapv2" | "eap_mschapv2" => PppAuth::EapMsChapV2,
            other => {
                return Err(Error::config(format!(
                    "Unsupported SSTP PPP authentication method '{other}'"
                )));
            }
        };
        auth.validate_credentials(&username, &password)
            .map_err(|_| Error::config("SSTP PPP credential too long"))?;
        let roots = match option(config, CA_NAMES) {
            Some(value) => read_roots(value)?,
            None => Vec::new(),
        };
        let sni = option(config, &["sni", "server-name", "servername"]).unwrap_or(&server);
        let sni = sni.strip_suffix('.').unwrap_or(sni);
        let sni = match sni.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Some(literal) if literal.parse::<Ipv6Addr>().is_ok() => literal,
            _ if sni.parse::<IpAddr>().is_ok() || crate::common::domain::is_hostname(sni) => sni,
            _ => return Err(Error::config("Invalid SSTP TLS server name")),
        }
        .to_owned();
        let local_address = option(config, &["local-address", "localAddress", "ip"])
            .map(|value| {
                let addr = match value.split_once('/') {
                    Some((ip, bits)) if bits.parse::<u8>().is_ok_and(|n| n <= 32) => ip,
                    Some(_) => return Err(Error::config("Invalid SSTP IPv4 prefix length")),
                    None => value,
                };
                addr.parse::<Ipv4Addr>()
                    .ok()
                    .filter(|ip| valid_ipv4(*ip))
                    .ok_or_else(|| Error::config("SSTP local address must be unicast IPv4"))
            })
            .transpose()?;
        let mtu = config
            .options
            .get("mtu")
            .map_or(Some(1400), crate::common::json_map::exact_u64)
            .ok_or_else(|| Error::config("Invalid SSTP MTU"))?;
        let ipv6 = Ipv6Mode::parse(config)?;
        // The 12-bit SSTP length includes both the SSTP and PPP headers.
        if !(576..=(sstp::MAX_PACKET_LEN - 8) as u64).contains(&mtu) {
            return Err(Error::config("Invalid SSTP MTU"));
        }
        if ipv6.is_some() && mtu < 1280 {
            return Err(Error::config("SSTP IPv6 requires an MTU of at least 1280"));
        }
        Ok(Self {
            server,
            port,
            sni,
            username,
            password,
            auth,
            roots,
            local_address,
            ipv6,
            mtu: mtu as usize,
        })
    }
}
