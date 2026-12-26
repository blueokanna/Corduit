//! ShadowTLS configuration and certificate verification policy.
use super::OutboundConfig;
use super::proxy_options::{UotVersion, flag};
use super::shadowsocks_options::Credentials;
use crate::engine::error::{Error, Result};
use crate::protocol::tls13::fingerprint::Fingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShadowTlsVersion {
    V1,
    V2,
    #[default]
    V3,
}

impl ShadowTlsVersion {
    pub(in crate::engine) fn parse(version: &str) -> Result<Self> {
        match version.trim() {
            "1" => Ok(Self::V1),
            "2" => Ok(Self::V2),
            "3" => Ok(Self::V3),
            _ => Err(Error::config("ShadowTLS version must be 1, 2 or 3")),
        }
    }
}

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
    pub version: ShadowTlsVersion,
}

pub(in crate::engine) struct ShadowTlsOptions<'a> {
    pub settings: ShadowTlsConfig,
    pub password: &'a str,
    pub fingerprint: Fingerprint,
    pub inner: Option<Credentials<'a>>,
    pub uot: Option<UotVersion>,
}

impl<'a> ShadowTlsOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let (server, port) = config.server_endpoint(&config.tag)?;
        let version = match config.options.get("version") {
            None => ShadowTlsVersion::default(),
            Some(value) => match value.as_str() {
                Some(version) => ShadowTlsVersion::parse(version)?,
                None => match crate::common::json_map::exact_u64(value) {
                    Some(1) => ShadowTlsVersion::V1,
                    Some(2) => ShadowTlsVersion::V2,
                    Some(3) => ShadowTlsVersion::V3,
                    _ => return Err(Error::config("ShadowTLS version must be 1, 2 or 3")),
                },
            },
        };
        let password = config
            .options
            .get("password")
            .and_then(nextjson::Value::as_str)
            .unwrap_or_default();
        if version != ShadowTlsVersion::V1 && password.is_empty() {
            return Err(Error::config("ShadowTLS v2 and v3 require a password"));
        }
        let names = option_text(config, &["sni", "server-name", "tls-host"])?
            .ok_or_else(|| Error::config("ShadowTLS requires an sni hostname"))?;
        let mut sni = Vec::new();
        for name in names.split([';', ',']).map(str::trim) {
            if sni.len() > usize::from(u8::MAX) {
                return Err(Error::config("ShadowTLS supports up to 256 sni names"));
            }
            sni.push(
                super::transport::server_name(name)
                    .map_err(|_| Error::config("Invalid ShadowTLS sni hostname"))?,
            );
        }

        let default_fingerprint = if version == ShadowTlsVersion::V3 {
            "chrome"
        } else {
            "off"
        };
        let fingerprint_name = option_text(config, &["fingerprint", "client-fingerprint"])?
            .unwrap_or(default_fingerprint);
        let fingerprint = Fingerprint::parse(fingerprint_name)
            .map_err(|_| Error::config("Invalid ShadowTLS fingerprint"))?;
        if version != ShadowTlsVersion::V3 && !matches!(fingerprint, Fingerprint::Off) {
            return Err(Error::config(
                "ShadowTLS v1 and v2 use the native TLS ClientHello (fingerprint: off)",
            ));
        }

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
        let inner = config
            .options
            .get("ss-opts")
            .map(|value| {
                let fields = value
                    .as_object()
                    .ok_or_else(|| Error::config("ShadowTLS requires an ss-opts object"))?;
                if fields.len() != 2 {
                    return Err(Error::config(
                        "ShadowTLS ss-opts requires only cipher and password",
                    ));
                }
                let cipher = fields
                    .get("cipher")
                    .or_else(|| fields.get("method"))
                    .and_then(nextjson::Value::as_str)
                    .ok_or_else(|| Error::config("Missing ShadowTLS inner cipher"))?;
                let password = fields
                    .get("password")
                    .and_then(nextjson::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::config("Missing ShadowTLS inner password"))?;
                Credentials::parse(cipher, password)
            })
            .transpose()?;
        let udp = flag(config, "udp", false)?;
        let uot = UotVersion::parse(config, udp)?;
        if (udp && uot.is_none()) || (uot.is_some() && inner.is_none()) {
            return Err(Error::config(
                "ShadowTLS UDP requires ss-opts and UDP over TCP",
            ));
        }
        Ok(Self {
            inner,
            uot,
            settings: ShadowTlsConfig {
                server: server.to_owned(),
                port,
                sni,
                fingerprint: fingerprint_name.to_owned(),
                alpn,
                insecure,
                version,
            },
            password,
            fingerprint,
        })
    }
}
