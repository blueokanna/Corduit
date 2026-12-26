//! Authentication is completed by the host, including interactive MFA/SSO.
use crate::engine::config::{OutboundConfig, OutboundType, validate_node_options};
use crate::engine::error::{Error, Result};
use std::net::IpAddr;
use zeroize::Zeroizing;

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub login: Login,
    pub roots: Vec<Vec<u8>>,
    pub mtu: usize,
}

pub(in crate::engine) enum Login {
    AnyConnect(Zeroizing<String>),
    GlobalProtect(GlobalProtect),
}

pub(in crate::engine) struct GlobalProtect {
    pub username: String,
    pub authcookie: Zeroizing<String>,
    pub portal: Option<String>,
    pub domain: Option<String>,
    pub computer: Option<String>,
}

impl GlobalProtect {
    fn parse(config: &OutboundConfig) -> Result<Self> {
        let invalid = || Error::config("Invalid GlobalProtect gateway credentials");
        let field = |key: &str| {
            config
                .options
                .get(key)
                .map(|v| {
                    v.as_str()
                        .filter(|s| {
                            (1..=256).contains(&s.len())
                                && !s.trim().is_empty()
                                && !s.chars().any(char::is_control)
                        })
                        .map(str::to_owned)
                        .ok_or_else(invalid)
                })
                .transpose()
        };
        let authcookie = config
            .options
            .get("authcookie")
            .and_then(|v| v.as_str())
            .filter(|s| {
                (1..=4096).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_graphic())
                    && !s.starts_with("authcookie=")
            })
            .ok_or_else(invalid)?;
        Ok(Self {
            username: field("username")?.ok_or_else(invalid)?,
            authcookie: Zeroizing::new(authcookie.to_owned()),
            portal: field("portal")?,
            domain: field("domain")?,
            computer: field("computer")?,
        })
    }
}

impl Options {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        if !matches!(
            config.outbound_type,
            OutboundType::AnyConnect | OutboundType::GlobalProtect
        ) {
            return Err(Error::config("Expected SSL VPN node"));
        }
        validate_node_options(config, &config.tag)?;
        let (server, port) = config.server_endpoint(&config.tag)?;
        let options = &config.options;
        if options.contains_key("sni") && options.contains_key("server-name") {
            return Err(Error::config("Conflicting SSL VPN TLS names"));
        }
        let sni = options
            .get("sni")
            .or_else(|| options.get("server-name"))
            .and_then(|v| v.as_str())
            .unwrap_or(server);
        let sni = sni.strip_suffix('.').unwrap_or(sni);
        if !crate::common::domain::is_hostname(sni) && sni.parse::<IpAddr>().is_err() {
            return Err(Error::config("Invalid SSL VPN TLS name"));
        }
        let (login, max_mtu) = if config.outbound_type == OutboundType::GlobalProtect {
            (
                Login::GlobalProtect(GlobalProtect::parse(config)?),
                crate::protocol::gpst::MAX_MTU,
            )
        } else {
            let cookie = options
                .get("cookie")
                .and_then(|v| v.as_str())
                .filter(|s| {
                    (1..=4096).contains(&s.len())
                        && !s.starts_with("webvpn=")
                        && s.bytes().all(|b| {
                            b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\')
                        })
                })
                .ok_or_else(|| Error::config("Expected the raw webvpn cookie value"))?;
            (
                Login::AnyConnect(Zeroizing::new(cookie.to_owned())),
                crate::protocol::cstp::MAX_MTU,
            )
        };
        let mtu = options
            .get("mtu")
            .map_or(Some(1400), crate::common::json_map::exact_u64)
            .filter(|n| (1280..=max_mtu as u64).contains(n))
            .ok_or_else(|| Error::config("Invalid SSL VPN MTU"))? as usize;
        let roots = match options.get("ca-cert").and_then(|v| v.as_str()) {
            None => vec![],
            Some(pem) => courierust::courierust_tls::x509::parse_pem_certificates(pem)
                .ok()
                .filter(|certs| !certs.is_empty() && certs.len() <= 32)
                .ok_or_else(|| {
                    Error::config("SSL VPN ca-cert must contain inline PEM certificates")
                })?,
        };
        Ok(Self {
            server: server.to_owned(),
            port,
            sni: sni.to_owned(),
            login,
            roots,
            mtu,
        })
    }

    pub(in crate::engine) fn authority(&self) -> String {
        let mut host = if self.sni.contains(':') {
            format!("[{}]", self.sni)
        } else {
            self.sni.clone()
        };
        if self.port != 443 {
            host.push_str(&format!(":{}", self.port));
        }
        host
    }
}
