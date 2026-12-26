//! Authenticated listener options shared by profile validation and startup.
use super::shadowsocks_options::Credentials;
use super::{InboundConfig, InboundType};
use crate::crypto::{
    codec::hex_encode,
    hash::{Sha224, Sha256},
    util::{ct_eq, zeroize},
    uuid::Uuid,
};
use crate::engine::error::{Error, Result};
use nextjson::Value;

pub(crate) enum ListenerOptions<'a> {
    Shadowsocks(ShadowsocksOptions<'a>),
    Snell(SnellOptions<'a>),
    Tls(TlsOptions<'a>),
}

impl<'a> ListenerOptions<'a> {
    pub(crate) fn parse(config: &'a InboundConfig) -> Result<Self> {
        match config.inbound_type {
            InboundType::Shadowsocks => ShadowsocksOptions::parse(config).map(Self::Shadowsocks),
            InboundType::Snell => SnellOptions::parse(config).map(Self::Snell),
            _ => TlsOptions::parse(config).map(Self::Tls),
        }
    }
}

fn udp_enabled(config: &InboundConfig) -> Result<bool> {
    match config.options.get("udp") {
        None => Ok(true),
        Some(Value::Bool(enabled)) => Ok(*enabled),
        _ => Err(Error::config("Inbound udp must be a boolean")),
    }
}

fn valid_user(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}

pub(crate) struct SharedSecret<'a> {
    pub secret: &'a str,
    pub user: Option<&'a str>,
    pub udp: bool,
}

impl<'a> SharedSecret<'a> {
    fn parse(config: &'a InboundConfig, field: &str) -> Result<Self> {
        let options = &config.options;
        let secret = options
            .get(field)
            .and_then(Value::as_str)
            .filter(|p| !p.trim().is_empty() && p.len() <= 1024)
            .ok_or_else(|| {
                Error::config(format!(
                    "{} requires a nonblank {field} of at most 1024 bytes",
                    config.inbound_type.as_str()
                ))
            })?;
        let user = options
            .get("user")
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| valid_user(s))
                    .ok_or_else(|| Error::config("Invalid inbound routing user"))
            })
            .transpose()?;
        Ok(Self {
            secret,
            user,
            udp: udp_enabled(config)?,
        })
    }
}

pub(crate) struct ShadowsocksOptions<'a> {
    pub credentials: Credentials<'a>,
    pub user: Option<&'a str>,
    pub udp: bool,
}

impl<'a> ShadowsocksOptions<'a> {
    fn parse(config: &'a InboundConfig) -> Result<Self> {
        let options = &config.options;
        if options
            .keys()
            .any(|key| !matches!(key.as_str(), "cipher" | "password" | "udp" | "user"))
        {
            return Err(Error::config("Unsupported Shadowsocks inbound option"));
        }
        let cipher = options
            .get("cipher")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let auth = SharedSecret::parse(config, "password")?;
        if cipher.starts_with("2022-") && auth.secret.contains(':') {
            return Err(Error::config(
                "Shadowsocks 2022 listeners require one user key",
            ));
        }
        Ok(Self {
            credentials: Credentials::parse(cipher, auth.secret)?,
            user: auth.user,
            udp: auth.udp,
        })
    }
}

pub(crate) struct SnellOptions<'a> {
    pub auth: SharedSecret<'a>,
    pub version: u8,
    pub client_id: Option<&'a [u8]>,
    pub v6_mode: Option<crate::protocol::snell_v6::Mode>,
}

impl<'a> SnellOptions<'a> {
    fn parse(config: &'a InboundConfig) -> Result<Self> {
        let options = &config.options;
        if options.keys().any(|s| {
            !matches!(
                s.as_str(),
                "psk" | "version" | "client-id" | "user" | "udp" | "mode" | "userkey" | "user-key"
            )
        }) {
            return Err(Error::config("Unsupported Snell inbound option"));
        }
        let auth = SharedSecret::parse(config, "psk")?;
        let version = options
            .get("version")
            .map_or(Some(4), crate::common::json_map::exact_u64)
            .filter(|v| (3..=6).contains(v))
            .ok_or_else(|| Error::config("Snell version must be 3 through 6"))?
            as u8;
        let v6_mode = super::snell_options::mode(version, options.get("mode"))?;
        if version < 6 && (options.contains_key("userkey") || options.contains_key("user-key")) {
            return Err(Error::config("Snell user keys require version 6"));
        }
        let client_id = options
            .get("client-id")
            .or_else(|| options.get("userkey"))
            .or_else(|| options.get("user-key"))
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| s.len() <= 255 && (version != 3 || s.is_empty()))
                    .map(str::as_bytes)
                    .ok_or_else(|| Error::config("Invalid Snell client-id for listener version"))
            })
            .transpose()?;
        Ok(Self {
            auth,
            version,
            client_id,
            v6_mode,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsProtocol {
    Trojan,
    Vless,
    GostRelay,
}

impl TlsProtocol {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Trojan => "TROJAN",
            Self::Vless => "VLESS",
            Self::GostRelay => "GOST-RELAY",
        }
    }

    fn field(self) -> &'static str {
        match self {
            Self::Trojan | Self::GostRelay => "password",
            Self::Vless => "uuid",
        }
    }

    fn credential(self, name: Option<&str>, value: Option<&Value>) -> Result<Vec<u8>> {
        let text = value.and_then(Value::as_str).unwrap_or_default();
        match self {
            Self::GostRelay => {
                let name = name.filter(|s| valid_user(s)).ok_or_else(|| {
                    Error::config("GOST Relay requires a username of 1 to 128 bytes")
                })?;
                if text.trim().is_empty() || text.len() > 255 {
                    return Err(Error::config(
                        "GOST Relay requires a nonblank password of at most 255 bytes",
                    ));
                }
                let mut auth = Vec::with_capacity(2 + name.len() + text.len());
                auth.push(name.len() as u8);
                auth.extend_from_slice(name.as_bytes());
                auth.push(text.len() as u8);
                auth.extend_from_slice(text.as_bytes());
                let digest = Sha256::digest(&auth);
                zeroize(&mut auth);
                Ok(digest.to_vec())
            }
            Self::Trojan => {
                if text.trim().is_empty() || text.len() > 1024 {
                    return Err(Error::config(
                        "Trojan requires a nonblank password of at most 1024 bytes",
                    ));
                }
                Ok(hex_encode(&Sha224::digest(text.as_bytes())).into_bytes())
            }
            Self::Vless => {
                let valid = text.len() == 32
                    || (text.len() == 36
                        && [8, 13, 18, 23].iter().all(|&i| text.as_bytes()[i] == b'-'));
                let uuid = Uuid::parse_str(text)
                    .ok()
                    .filter(|id| valid && *id.as_bytes() != [0; 16])
                    .ok_or_else(|| Error::config("VLESS requires a valid non-nil UUID"))?;
                Ok(uuid.as_bytes().to_vec())
            }
        }
    }
}

struct User {
    key: Vec<u8>,
    name: Option<String>,
}

impl Drop for User {
    fn drop(&mut self) {
        zeroize(&mut self.key);
    }
}

pub(crate) struct TlsAuth {
    pub kind: TlsProtocol,
    pub vision: bool,
    pub udp: bool,
    users: Vec<User>,
}

impl TlsAuth {
    pub(crate) fn authenticate(&self, key: &[u8]) -> Result<Option<String>> {
        let mut found = None;
        for user in &self.users {
            if ct_eq(&user.key, key) {
                found = Some(user);
            }
        }
        found
            .map(|user| user.name.clone())
            .ok_or_else(|| Error::protocol("Authentication failed"))
    }
}

pub(crate) struct TlsOptions<'a> {
    pub cert: &'a str,
    pub key: &'a str,
    pub auth: TlsAuth,
}

impl<'a> TlsOptions<'a> {
    pub(crate) fn parse(config: &'a InboundConfig) -> Result<Self> {
        let kind = match config.inbound_type {
            InboundType::Trojan => TlsProtocol::Trojan,
            InboundType::Vless => TlsProtocol::Vless,
            InboundType::GostRelay => TlsProtocol::GostRelay,
            _ => return Err(Error::config("Expected a TLS protocol inbound")),
        };
        let opts = &config.options;
        let field = kind.field();
        let vision = match opts.get("flow") {
            None => false,
            Some(value)
                if kind == TlsProtocol::Vless && value.as_str() == Some("xtls-rprx-vision") =>
            {
                true
            }
            _ => return Err(Error::config("Invalid inbound flow")),
        };
        if opts.keys().any(|k| {
            k != field
                && k != "flow"
                && !(kind == TlsProtocol::GostRelay && k == "username")
                && !matches!(k.as_str(), "cert-file" | "key-file" | "users" | "udp")
        }) {
            return Err(Error::config("Unsupported TLS protocol inbound option"));
        }
        let path = |key| {
            opts.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty() && !s.contains(['\0', '\r', '\n']))
                .ok_or_else(|| Error::config(format!("TLS inbound requires a nonblank {key} path")))
        };
        let cert = path("cert-file")?;
        let key = path("key-file")?;
        let udp = udp_enabled(config)?;
        let mut users = Vec::<User>::new();
        match (opts.get(field), opts.get("users")) {
            (Some(value), None) => {
                let name = opts.get("username").and_then(Value::as_str);
                users.push(User {
                    key: kind.credential(name, Some(value))?,
                    name: name.map(str::to_owned),
                });
            }
            (None, Some(Value::Array(entries)))
                if !opts.contains_key("username") && (1..=256).contains(&entries.len()) =>
            {
                for entry in entries {
                    let user = entry
                        .as_object()
                        .filter(|obj| obj.len() == 2)
                        .ok_or_else(|| {
                            Error::config("Each inbound user needs a name and one credential")
                        })?;
                    let name = user
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| valid_user(s))
                        .ok_or_else(|| Error::config("Invalid inbound user name"))?;
                    let candidate = User {
                        key: kind.credential(Some(name), user.get(field))?,
                        name: Some(name.into()),
                    };
                    if users.iter().any(|u| {
                        u.name
                            .as_ref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(name))
                            || ct_eq(&u.key, &candidate.key)
                    }) {
                        return Err(Error::config("Duplicate inbound user name or credential"));
                    }
                    users.push(candidate);
                }
            }
            _ => {
                return Err(Error::config(format!(
                    "Specify either {field} or 1 to 256 inbound users"
                )));
            }
        }
        Ok(Self {
            cert,
            key,
            auth: TlsAuth {
                kind,
                vision,
                users,
                udp,
            },
        })
    }
}
