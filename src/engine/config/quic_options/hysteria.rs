use super::OutboundConfig;
use crate::engine::error::{Error, Result};
use nextjson::Value;

const DEFAULT_ALPN: &str = "hysteria";

/// Hysteria 1 outbound settings.
#[derive(Clone)]
pub struct HysteriaConfig {
    pub server: String,
    pub port: u16,
    pub auth: String,
    pub alpn: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
    pub obfs: Option<String>,
    pub fingerprint: Option<String>,
}

impl core::fmt::Debug for HysteriaConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HysteriaConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("alpn", &self.alpn)
            .field("sni", &self.sni)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .field("obfs_enabled", &self.obfs.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for HysteriaConfig {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 443,
            auth: String::new(),
            alpn: DEFAULT_ALPN.to_string(),
            sni: None,
            skip_cert_verify: false,
            up_mbps: None,
            down_mbps: None,
            obfs: None,
            fingerprint: None,
        }
    }
}

impl HysteriaConfig {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        let (server, port) = super::endpoint(config)?;
        let options = &config.options;
        let auth = options
            .get("auth")
            .or_else(|| options.get("auth-str"))
            .or_else(|| options.get("password"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::config(
                    "Hysteria 1 requires an `auth` string (the server's password-mode credential)",
                )
            })?;
        if auth.len() > usize::from(u16::MAX) {
            return Err(Error::config("Hysteria auth exceeds 65535 bytes"));
        }

        let trimmed = |name: &str| {
            options
                .get(name)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let obfs = trimmed("obfs");
        if let Some(mode) = obfs.as_deref()
            && (mode.eq_ignore_ascii_case("faketcp") || mode.eq_ignore_ascii_case("wechat"))
        {
            return Err(Error::config(format!(
                "Hysteria 1 obfs `{mode}` is a UDP packet encapsulation this build does not \
                 implement; only the default (XPlus) is available"
            )));
        }

        let rate = |key: &str, alias: &str| {
            options
                .get(key)
                .or_else(|| options.get(alias))
                .map(|v| {
                    crate::common::json_map::exact_u64(v)
                        .filter(|n| (1..=u64::from(u32::MAX)).contains(n))
                        .ok_or_else(|| {
                            Error::config("Hysteria requires positive integer rates in Mbps")
                        })
                })
                .transpose()
        };
        Ok(Self {
            server,
            port,
            auth: auth.to_owned(),
            alpn: trimmed("alpn").unwrap_or_else(|| DEFAULT_ALPN.to_string()),
            sni: trimmed("sni"),
            skip_cert_verify: options
                .get("skip-cert-verify")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            up_mbps: rate("up", "up-mbps")?,
            down_mbps: rate("down", "down-mbps")?,
            obfs,
            fingerprint: options
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned),
        })
    }
}
