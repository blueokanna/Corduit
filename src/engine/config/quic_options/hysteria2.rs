use super::OutboundConfig;
use crate::engine::error::{Error, Result};
use nextjson::Value;

/// Obfuscation configuration.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum ObfsType {
    #[default]
    None,
    /// Salamander with a pre-shared string key (`obfs-password`).
    Salamander(String),
}

impl core::fmt::Debug for ObfsType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Salamander(_) => "Salamander(<redacted>)",
        })
    }
}

/// Hysteria2 outbound settings.
#[derive(Clone)]
pub struct Hysteria2Config {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub obfs: ObfsType,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub fingerprint: Option<String>,
    pub ports: Option<String>,
    pub hop_interval: Option<u32>,
    pub disable_mtu_discovery: bool,
}

impl core::fmt::Debug for Hysteria2Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hysteria2Config")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("alpn", &self.alpn)
            .field("sni", &self.sni)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .field("obfs", &self.obfs)
            .finish_non_exhaustive()
    }
}

impl Default for Hysteria2Config {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 443,
            password: String::new(),
            obfs: ObfsType::None,
            sni: None,
            skip_cert_verify: false,
            alpn: vec!["h3".to_string()],
            up_mbps: None,
            down_mbps: None,
            fingerprint: None,
            ports: None,
            hop_interval: None,
            disable_mtu_discovery: false,
        }
    }
}

impl Hysteria2Config {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        let (server, port) = super::endpoint(config)?;
        let options = &config.options;
        let password = options
            .get("password")
            .or_else(|| options.get("auth"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("Missing password for Hysteria2"))?;

        let obfs = match options.get("obfs") {
            None => ObfsType::None,
            Some(value)
                if value
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("salamander")) =>
            {
                let key = options
                    .get("obfs-password")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() >= 4)
                    .ok_or_else(|| {
                        Error::config("Salamander requires a key of at least four bytes")
                    })?;
                ObfsType::Salamander(key.to_owned())
            }
            Some(_) => return Err(Error::config("Unsupported Hysteria2 obfuscation")),
        };

        let rate = |name: &str| {
            options
                .get(name)
                .map(|v| {
                    crate::common::json_map::exact_u64(v)
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| Error::config(format!("Invalid Hysteria2 {name} Mbps")))
                })
                .transpose()
        };
        if options.contains_key("fingerprint")
            || options.contains_key("ports")
            || options.contains_key("hop-interval")
            || options
                .get("disable-mtu-discovery")
                .and_then(Value::as_bool)
                == Some(true)
        {
            return Err(Error::config(
                "Unsupported Hysteria2 fingerprint, port hopping or MTU option",
            ));
        }
        let alpn = super::alpn(config);
        if alpn.as_slice() != ["h3"]
            || options.contains_key("auth") && options.contains_key("password")
            || options.contains_key("obfs-password") && !options.contains_key("obfs")
        {
            return Err(Error::config(
                "Hysteria2 requires h3 and unambiguous credentials",
            ));
        }

        Ok(Self {
            server,
            port,
            password: password.to_owned(),
            obfs,
            sni: options
                .get("sni")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            skip_cert_verify: options
                .get("skip-cert-verify")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            alpn,
            up_mbps: rate("up")?,
            down_mbps: rate("down")?,
            fingerprint: None,
            ports: None,
            hop_interval: None,
            disable_mtu_discovery: false,
        })
    }
}
