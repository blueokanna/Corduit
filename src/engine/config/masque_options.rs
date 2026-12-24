//! MASQUE CONNECT-UDP and CONNECT-IP endpoint requirements.
use super::OutboundConfig;
use crate::engine::error::{Error, Result};
use std::net::IpAddr;

pub(in crate::engine) fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name
            .strip_suffix('.')
            .unwrap_or(name)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
}

pub(in crate::engine) struct MasqueOptions<'a> {
    pub host: &'a str,
    pub port: u16,
    pub identity: &'a str,
    pub credentials: Option<(&'a str, &'a str)>,
    pub required: Option<&'a str>,
}

impl<'a> MasqueOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        if let Some(feature) = config.outbound_type.disabled_feature() {
            return Err(super::disabled_protocol_error(&config.tag, feature));
        }
        super::validate_node_options(config, &config.tag)?;
        let host = config
            .server
            .as_deref()
            .filter(|h| valid_name(h) || h.parse::<IpAddr>().is_ok())
            .ok_or_else(|| Error::config("Invalid MASQUE server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid MASQUE server port"))?;
        let option = |k: &str| config.options.get(k).and_then(nextjson::Value::as_str);
        let identity = option("sni").unwrap_or(host);
        if !valid_name(identity) || identity.parse::<IpAddr>().is_ok() {
            return Err(Error::config(
                "MASQUE requires a DNS identity for certificate verification",
            ));
        }
        let credentials = match (option("username"), option("password")) {
            (None, None) => None,
            (Some(u), Some(p))
                if !u.is_empty()
                    && !p.is_empty()
                    && !u.contains(':')
                    && !u.contains(char::is_control)
                    && !p.contains(char::is_control)
                    && u.len() + p.len() <= 4096 =>
            {
                Some((u, p))
            }
            _ => return Err(Error::config("MASQUE requires paired Basic credentials")),
        };
        let required = config
            .options
            .get("alpn")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|p| p.as_str());
        Ok(Self {
            host,
            port,
            identity,
            credentials,
            required,
        })
    }
}
