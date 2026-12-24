use super::{CA_NAMES, option};
use crate::engine::config::chain_options::valid_ipv4;
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::protocol::sstp::{self, ppp::PppAuth};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub username: String,
    pub password: String,
    pub auth: PppAuth,
    pub roots: Vec<Vec<u8>>,
    pub local_address: Option<Ipv4Addr>,
    pub mtu: usize,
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
            .and_then(nextjson::Value::as_u64)
            .unwrap_or(1400);
        // The 12-bit SSTP length includes both the SSTP and PPP headers.
        if !(576..=(sstp::MAX_PACKET_LEN - 8) as u64).contains(&mtu) {
            return Err(Error::config("Invalid SSTP MTU"));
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
            mtu: mtu as usize,
        })
    }
}
