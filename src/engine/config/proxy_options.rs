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
        match version.map_or(Some(2), crate::common::json_map::exact_u64) {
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
    pub uot: Option<UotVersion>,
    pub server: String,
    pub port: u16,
    pub user_id: Vec<u8>,
    pub version: Socks4Version,
}

impl Socks4Options {
    pub fn parse(config: &OutboundConfig) -> Result<Self> {
        let (server, port) = config.server_endpoint(&config.tag)?;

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
        let uot = UotVersion::parse(config, false)?;
        if uot.is_some() && version != Socks4Version::V4a {
            return Err(Error::config(
                "UDP-over-TCP needs SOCKS4a domain forwarding",
            ));
        }
        if uot.is_none() && flag(config, "udp", false)? {
            return Err(Error::config("SOCKS4a UDP requires udp-over-tcp"));
        }

        Ok(Self {
            uot,
            server: server.to_owned(),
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
    pub uot: Option<UotVersion>,
}

impl Socks5Options {
    pub fn parse(config: &OutboundConfig) -> Result<Self> {
        let (server, port) = config.server_endpoint(&config.tag)?;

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

        let udp = flag(config, "udp", true)?;
        Ok(Self {
            server: server.to_owned(),
            port,
            username,
            password,
            udp,
            uot: UotVersion::parse(config, false)?,
        })
    }
}

pub(crate) struct HttpOptions {
    pub uot: Option<UotVersion>,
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
        let uot = UotVersion::parse(config, false)?;
        if uot.is_none() && flag(config, "udp", false)? {
            return Err(Error::config("HTTP CONNECT UDP requires udp-over-tcp"));
        }
        let (server, port) = config.server_endpoint(&config.tag)?;
        let server = server.to_owned();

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
            uot,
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

pub(crate) struct GostRelayOptions<'a> {
    pub server: &'a str,
    pub port: u16,
    pub credentials: Option<(&'a str, &'a str)>,
    pub tls_name: Option<&'a str>,
    pub eager: bool,
    pub udp: bool,
}

impl<'a> GostRelayOptions<'a> {
    pub fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let (server, port) = config.server_endpoint(&config.tag)?;
        let valid_name = |name: &str| {
            !name.is_empty()
                && !name.contains(char::is_whitespace)
                && !name.contains(char::is_control)
        };
        let credentials = match (text(config, "username")?, text(config, "password")?) {
            (None, None) => None,
            (Some(user), Some(password))
                if (1..=255).contains(&user.len()) && (1..=255).contains(&password.len()) =>
            {
                Some((user, password))
            }
            (Some(_), Some(_)) => {
                return Err(Error::config(
                    "GOST credentials must be strings of 1..255 bytes",
                ));
            }
            _ => {
                return Err(Error::config(
                    "GOST Relay requires both username and password",
                ));
            }
        };
        let tls_name = match (flag(config, "tls", false)?, text(config, "sni")?) {
            (false, Some(_)) => return Err(Error::config("GOST Relay SNI requires TLS")),
            (false, None) => None,
            (true, Some(name)) if !valid_name(name) => {
                return Err(Error::config("Invalid GOST TLS server name"));
            }
            (true, name) => Some(name.unwrap_or(server)),
        };
        Ok(Self {
            server,
            port,
            credentials,
            tls_name,
            eager: flag(config, "nodelay", false)?,
            udp: flag(config, "udp", true)?,
        })
    }
}

pub(crate) struct MieruOptions<'a> {
    pub server: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub password: &'a str,
    pub udp: bool,
    pub low_entropy: Option<(crate::protocol::mieru::LowEntropyMode, u8)>,
}

impl<'a> MieruOptions<'a> {
    pub fn parse(config: &'a OutboundConfig) -> Result<Self> {
        for key in config.options.keys() {
            if !matches!(
                key.as_str(),
                "username"
                    | "password"
                    | "protocol"
                    | "udp"
                    | "icon"
                    | "low-entropy-mode"
                    | "low-entropy-rotation"
            ) {
                return Err(Error::config(format!("Unsupported Mieru option '{key}'")));
            }
        }
        if let Some(protocol) = config.options.get("protocol") {
            match protocol.as_str() {
                Some(p) if p.eq_ignore_ascii_case("tcp") => (),
                Some(p) if p.eq_ignore_ascii_case("udp") => {
                    return Err(Error::config(
                        "Mieru v3 outer UDP is unavailable because its record format reuses AEAD nonces",
                    ));
                }
                _ => return Err(Error::config("Mieru protocol must be tcp")),
            }
        }
        use crate::protocol::mieru::LowEntropyMode;
        let mode = match config.options.get("low-entropy-mode") {
            None => None,
            Some(value) => match crate::common::json_map::exact_u64(value) {
                Some(0) => None,
                Some(32) => Some(LowEntropyMode::Bits32),
                Some(40) => Some(LowEntropyMode::Bits40),
                Some(48) => Some(LowEntropyMode::Bits48),
                Some(56) => Some(LowEntropyMode::Bits56),
                _ => {
                    return Err(Error::config(
                        "Mieru low-entropy-mode must be 0, 32, 40, 48, or 56",
                    ));
                }
            },
        };
        let rotation = match config.options.get("low-entropy-rotation") {
            None => 0,
            Some(value) => {
                let rotation = crate::common::json_map::exact_i64(value)
                    .filter(|r| (-15..=15).contains(r))
                    .ok_or_else(|| Error::config("Mieru low-entropy-rotation must be -15..=15"))?;
                if mode.is_none() {
                    return Err(Error::config(
                        "Mieru low-entropy-rotation requires an enabled mode",
                    ));
                }
                if rotation < 0 {
                    ((-rotation) as u8) << 4
                } else {
                    rotation as u8
                }
            }
        };
        let required = |key: &str| {
            config
                .options
                .get(key)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or_else(|| Error::config(format!("Invalid or missing Mieru {key}")))
        };
        let (server, port) = config.server_endpoint(&config.tag)?;
        Ok(Self {
            server,
            port,
            username: required("username")?,
            password: required("password")?,
            udp: flag(config, "udp", true)?,
            low_entropy: mode.map(|mode| (mode, rotation)),
        })
    }
}

pub(in crate::engine) struct NaiveOptions<'a> {
    pub quic: bool,
    pub server: &'a str,
    pub port: u16,
    pub sni: Option<&'a str>,
    pub credentials: Option<(&'a str, &'a str)>,
    pub pins: Vec<[u8; 32]>,
    pub headers: courierust::courierust_hpack::HeaderList,
    pub uot: Option<UotVersion>,
}

impl<'a> NaiveOptions<'a> {
    fn pins(config: &OutboundConfig) -> Result<Vec<[u8; 32]>> {
        let Some(value) = config.options.get("certificate-public-key-sha256") else {
            return Ok(Vec::new());
        };
        let bad =
            || Error::config("NaiveProxy requires 1 to 8 distinct Base64 SHA-256 public key pins");
        let entries = match value {
            nextjson::Value::String(_) => std::slice::from_ref(value),
            nextjson::Value::Array(entries) if (1..=8).contains(&entries.len()) => {
                entries.as_slice()
            }
            _ => return Err(bad()),
        };
        let mut pins = Vec::with_capacity(entries.len());
        for entry in entries {
            let pin: [u8; 32] = entry
                .as_str()
                .filter(|s| matches!(s.len(), 43 | 44))
                .and_then(crate::crypto::codec::base64_decode)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(bad)?;
            if pins.contains(&pin) {
                return Err(bad());
            }
            pins.push(pin);
        }
        Ok(pins)
    }

    pub(super) fn quic_alpn(value: &nextjson::Value) -> Option<bool> {
        let [protocol] = value.as_array()?.as_slice() else {
            return None;
        };
        match protocol.as_str()? {
            "h2" => Some(false),
            "h3" => Some(true),
            _ => None,
        }
    }

    pub(super) fn uses_quic(config: &OutboundConfig) -> Result<bool> {
        let alpn = config
            .options
            .get("alpn")
            .map(|value| {
                Self::quic_alpn(value)
                    .ok_or_else(|| Error::config("NaiveProxy requires exactly one of h2 or h3"))
            })
            .transpose()?;
        let quic = flag(config, "quic", alpn.unwrap_or(false))?;
        if alpn.is_some_and(|h3| h3 != quic) {
            return Err(Error::config("NaiveProxy quic and ALPN disagree"));
        }
        if quic && !cfg!(feature = "quic") {
            return Err(Error::config("NaiveProxy HTTP/3 requires feature quic"));
        }
        Ok(quic)
    }

    fn headers(config: &OutboundConfig) -> Result<courierust::courierust_hpack::HeaderList> {
        use courierust::courierust_hpack::HeaderField;
        use courierust::courierust_http::{HeaderName, HeaderValue};
        let Some(raw) = config.options.get("extra-headers") else {
            return Ok(vec![]);
        };
        let bad = || Error::config("Invalid, duplicate or reserved NaiveProxy CONNECT header");
        let entries = raw.as_object().filter(|v| v.len() <= 32).ok_or_else(bad)?;
        let mut fields = Vec::<HeaderField>::with_capacity(entries.len());
        let mut left = 8192usize;
        for (name, value) in entries.iter() {
            let value = value.as_str().ok_or_else(bad)?;
            left = left
                .checked_sub(name.len() + value.len() + 32)
                .ok_or_else(bad)?;
            if name.is_empty()
                || name.starts_with(':')
                || value.contains(char::is_control)
                || value.starts_with(' ')
                || value.ends_with(' ')
            {
                return Err(bad());
            }
            let name =
                HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()).map_err(|_| bad())?;
            if matches!(
                name.as_str(),
                "host"
                    | "connection"
                    | "proxy-connection"
                    | "upgrade"
                    | "keep-alive"
                    | "te"
                    | "transfer-encoding"
                    | "content-length"
                    | "trailer"
                    | "expect"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "padding"
                    | "padding-type-request"
                    | "padding-type-reply"
                    | "capsule-protocol"
            ) || fields.iter().any(|f| f.name == name)
            {
                return Err(bad());
            }
            let value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| bad())?;
            fields.push(HeaderField::new_never_indexed(name, value));
        }
        Ok(fields)
    }

    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        if config.outbound_type != crate::engine::config::OutboundType::Naive {
            return Err(Error::config("Expected a NaiveProxy outbound"));
        }
        let uot = UotVersion::parse(config, false)?;
        if uot.is_none() && flag(config, "udp", false)? {
            return Err(Error::config("NaiveProxy UDP requires udp-over-tcp"));
        }
        let (server, port) = config.server_endpoint(&config.tag)?;
        let option = |key: &str| config.options.get(key).and_then(nextjson::Value::as_str);
        let credentials = match (
            option("username").or_else(|| option("user")),
            option("password"),
        ) {
            (None, None) => None,
            (Some(user), Some(pass)) if user.len() + pass.len() <= 4096 => Some((user, pass)),
            _ => return Err(Error::config("NaiveProxy requires paired credentials")),
        };
        let sni = option("sni").or_else(|| option("server-name"));
        Ok(Self {
            quic: Self::uses_quic(config)?,
            server,
            port,
            sni,
            credentials,
            pins: Self::pins(config)?,
            headers: Self::headers(config)?,
            uot,
        })
    }
}
