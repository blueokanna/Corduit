//! ShadowTLS v3 configuration and certificate verification policy.
use super::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::protocol::tls13::fingerprint::Fingerprint;

fn option_text<'a>(config: &'a OutboundConfig, keys: &[&str]) -> Result<Option<&'a str>> {
    let mut values = keys.iter().filter_map(|key| config.options.get(*key));
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::config(format!(
            "Conflicting ShadowTLS {} options",
            keys[0]
        )));
    }
    super::fields::text(value, keys[0]).map(Some)
}

fn insecure(config: &OutboundConfig) -> Result<bool> {
    let mut flags = ["insecure", "skip-cert-verify", "tls-insecure"]
        .into_iter()
        .filter_map(|key| config.options.get(key));
    let Some(value) = flags.next() else {
        return Ok(false);
    };
    if flags.next().is_some() {
        return Err(Error::config("Conflicting ShadowTLS verification settings"));
    }
    if let Some(flag) = value.as_bool() {
        return Ok(flag);
    }
    match value
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::config(
            "ShadowTLS certificate verification option must be a boolean",
        )),
    }
}

/// ShadowTLS settings, kept for introspection and tests.
///
/// The password is deliberately absent: it lives in the outbound, next to
/// nothing that formats or logs it.
#[derive(Debug, Clone)]
pub struct ShadowTlsConfig {
    pub server: String,
    pub port: u16,
    pub sni: Vec<String>,
    pub fingerprint: String,
    pub alpn: Vec<String>,
    pub insecure: bool,
}

pub(in crate::engine) struct ShadowTlsOptions<'a> {
    pub settings: ShadowTlsConfig,
    pub password: &'a str,
    pub fingerprint: Fingerprint,
}

impl<'a> ShadowTlsOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let (server, port) = config.server_endpoint(&config.tag)?;

        let password = config
            .options
            .get("password")
            .and_then(nextjson::Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::config("ShadowTLS requires a `password`"))?;

        if let Some(version) = config.options.get("version")
            && version.as_u64() != Some(3)
            && version.as_str().map(str::trim) != Some("3")
        {
            return Err(Error::config(
                "Unsupported ShadowTLS version. Version 3 only.",
            ));
        }
        let names = option_text(config, &["sni", "server-name", "tls-host"])?
            .ok_or_else(|| Error::config("ShadowTLS requires an sni hostname"))?;
        let mut sni = Vec::new();
        for name in names.split([';', ',']).map(str::trim) {
            // The runtime selects the handshake name with one random byte.
            if sni.len() > usize::from(u8::MAX) {
                return Err(Error::config("ShadowTLS supports up to 256 sni names"));
            }
            sni.push(
                super::transport::server_name(name)
                    .map_err(|_| Error::config("Invalid ShadowTLS sni hostname"))?,
            );
        }

        let fingerprint_name =
            option_text(config, &["fingerprint", "client-fingerprint"])?.unwrap_or("chrome");
        let fingerprint = Fingerprint::parse(fingerprint_name)
            .map_err(|_| Error::config("Invalid ShadowTLS fingerprint"))?;

        let mut alpn = Vec::new();
        if let Some(list) = option_text(config, &["alpn"])? {
            let mut size = 0;
            for protocol in list.split(',').map(str::trim) {
                size += protocol.len() + 1;
                if size > super::node_fields::MAX_ALPN_BYTES
                    || !super::transport::valid_alpn(protocol)
                {
                    return Err(Error::config("Invalid ShadowTLS ALPN offer"));
                }
                alpn.push(protocol.to_owned());
            }
        }

        let insecure = insecure(config)?;
        Ok(Self {
            settings: ShadowTlsConfig {
                server: server.to_owned(),
                port,
                sni,
                fingerprint: fingerprint_name.to_owned(),
                alpn,
                insecure,
            },
            password,
            fingerprint,
        })
    }
}
