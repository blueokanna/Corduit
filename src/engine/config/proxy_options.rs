//! Parsed proxy options shared by profile validation and connection setup.
use super::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::tls::AdvancedTlsOptions;

pub(crate) fn flag(config: &OutboundConfig, key: &str, default: bool) -> Result<bool> {
    config.options.get(key).map_or(Ok(default), |v| {
        v.as_bool()
            .ok_or_else(|| Error::config(format!("{key} must be boolean")))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UotVersion {
    V1,
    V2,
}

impl UotVersion {
    pub(crate) fn parse(config: &OutboundConfig, default_enabled: bool) -> Result<Option<Self>> {
        let udp = flag(config, "udp", true)?;
        let enabled = flag(config, "udp-over-tcp", default_enabled && udp)?;
        let version = config.options.get("udp-over-tcp-version");
        if !enabled {
            if version.is_some() {
                return Err(Error::config("udp-over-tcp-version requires udp-over-tcp"));
            }
            return Ok(None);
        }
        if !udp {
            return Err(Error::config("udp-over-tcp conflicts with udp: false"));
        }
        match version.map_or(Some(2), nextjson::Value::as_u64) {
            Some(1) => Ok(Some(Self::V1)),
            Some(2) => Ok(Some(Self::V2)),
            _ => Err(Error::config("udp-over-tcp-version must be 1 or 2")),
        }
    }
}

fn text<'a>(config: &'a OutboundConfig, key: &str) -> Result<Option<&'a str>> {
    config
        .options
        .get(key)
        .map(|v| {
            v.as_str()
                .ok_or_else(|| Error::config(format!("Proxy option '{key}' must be a string")))
        })
        .transpose()
}

fn credentials(config: &OutboundConfig) -> Result<(Option<String>, Option<String>)> {
    Ok((
        text(config, "username")?.map(str::to_owned),
        text(config, "password")?.map(str::to_owned),
    ))
}

/// Largest user id accepted. The field is NUL-terminated and unbounded on the
/// wire, so the cap is ours: an oversized id is a config bug, not a target.
pub(crate) const MAX_USER_ID: usize = 255;
/// Which request form is allowed on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks4Version {
    /// `socks4`: the address field must be a real IPv4 address.
    V4,
    /// `socks4a`: a name may be carried in the request and resolved by the
    /// server.
    V4a,
}

impl Socks4Version {
    /// Parse the config spelling. `4a` is the default because it is a strict
    /// superset on the wire: it only differs when the target is a name.
    fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.map(str::trim) {
            None | Some("") | Some("4a") | Some("socks4a") => Ok(Self::V4a),
            Some("4") | Some("socks4") => Ok(Self::V4),
            Some(other) => Err(Error::config(format!(
                "SOCKS4 version must be `4` or `4a`, got `{other}`"
            ))),
        }
    }
}

pub(crate) struct Socks4Options {
    pub server: String,
    pub port: u16,
    pub user_id: Vec<u8>,
    pub version: Socks4Version,
}

impl Socks4Options {
    pub fn parse(config: &OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .clone()
            .ok_or_else(|| Error::config("Missing server address for SOCKS4"))?;
        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for SOCKS4"))?;

        // `username` is the SOCKS5 spelling and appears in profiles that
        // switch dialects; accept both, prefer the SOCKS4 name.
        let user_id = text(config, "user-id")?
            .or(text(config, "username")?)
            .unwrap_or_default()
            .as_bytes()
            .to_vec();

        if user_id.len() > MAX_USER_ID {
            return Err(Error::config(format!(
                "SOCKS4 user id is {} bytes; the limit is {MAX_USER_ID}",
                user_id.len()
            )));
        }
        if user_id.contains(&0) {
            return Err(Error::config(
                "SOCKS4 user id must not contain a NUL byte: the field is NUL-terminated",
            ));
        }

        let version = Socks4Version::parse(text(config, "version")?)?;

        Ok(Self {
            server,
            port,
            user_id,
            version,
        })
    }
}

pub(crate) struct Socks5Options {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub udp: bool,
}

impl Socks5Options {
    pub fn parse(config: &OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::config("Missing server address"))?
            .clone();

        let port = config.port.ok_or_else(|| Error::config("Missing port"))?;

        let (username, password) = credentials(config)?;

        match (&username, &password) {
            (None, None) => {}
            (Some(user), Some(pass))
                if (1..=255).contains(&user.len()) && (1..=255).contains(&pass.len()) => {}
            _ => {
                return Err(Error::config(
                    "SOCKS5 credentials must be supplied together, each 1..=255 bytes",
                ));
            }
        }

        let udp = match config.options.get("udp").map(nextjson::Value::as_bool) {
            None | Some(Some(true)) => true,
            Some(Some(false)) => false,
            Some(None) => return Err(Error::config("SOCKS5 udp must be a boolean")),
        };
        Ok(Self {
            server,
            port,
            username,
            password,
            udp,
        })
    }
}

pub(crate) struct HttpOptions {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: Option<HttpTlsOptions>,
}

pub(crate) struct HttpTlsOptions {
    pub sni: String,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub advanced: AdvancedTlsOptions,
}

impl HttpOptions {
    pub fn parse(config: &OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::config("Missing server address for HTTP proxy"))?
            .clone();
        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for HTTP proxy"))?;

        let (username, password) = credentials(config)?;

        // Credentials go into a header value, so a CR or LF in one of them
        // would let a profile inject arbitrary headers into the request we
        // send to the proxy.
        for (field, value) in [("username", &username), ("password", &password)] {
            if let Some(value) = value
                && value.contains(['\r', '\n'])
            {
                return Err(Error::config(format!(
                    "HTTP proxy {field} must not contain CR or LF: it is encoded into a \
                         Proxy-Authorization header value"
                )));
            }
        }

        if username.is_some() != password.is_some()
            || username.as_deref().is_some_and(|user| user.contains(':'))
        {
            return Err(Error::config(
                "HTTP Basic requires paired credentials and a username without a colon",
            ));
        }
        let tls = if wants_tls(config)? {
            let sni = text(config, "sni")?
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| server.clone());
            let skip_cert_verify = config
                .options
                .get("skip-cert-verify")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let alpn = config
                .options
                .get("alpn")
                .and_then(|v| v.as_array())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| vec!["http/1.1".to_string()]);

            let advanced = AdvancedTlsOptions::from_options(&config.options, &sni)?;
            Some(HttpTlsOptions {
                sni,
                skip_cert_verify,
                alpn,
                advanced,
            })
        } else {
            None
        };

        Ok(Self {
            server,
            port,
            username,
            password,
            tls,
        })
    }
}

pub(crate) fn wants_tls(config: &OutboundConfig) -> Result<bool> {
    let security = text(config, "security")?;
    if let Some(explicit) = config.options.get("tls") {
        return explicit
            .as_bool()
            .ok_or_else(|| Error::config("HTTP proxy 'tls' must be a boolean"));
    }
    Ok(security.is_some_and(|s| s.trim().eq_ignore_ascii_case("tls")))
}
