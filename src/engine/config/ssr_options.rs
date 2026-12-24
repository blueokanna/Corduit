//! ShadowsocksR profile parsing. Cipher and session state belong to the transport.
use super::OutboundConfig;
use crate::engine::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) enum MethodKind {
    None,
    Rc4,
    /// RC4 whose effective key is `MD5(key || iv)`; the IV is still sent.
    Rc4Md5,
    Cfb,
    Ctr,
    /// The original 64-bit-nonce ChaCha.
    Chacha20,
    /// RFC 8439 ChaCha.
    Chacha20Ietf,
    Salsa20,
}

/// An SSR method's shape: how long a key and an IV it needs, and what to build
/// from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrMethod {
    key_len: usize,
    iv_len: usize,
    pub(in crate::engine) kind: MethodKind,
}

impl SsrMethod {
    /// Parse a ShadowsocksR method name.
    ///
    /// The refusal branches come before the catch-all so a user whose profile
    /// names something we cannot carry gets the *reason*, not "unknown method".
    pub fn parse(name: &str) -> Result<Self> {
        let lower = name.trim().to_ascii_lowercase();
        let (key_len, iv_len, kind) = match lower.as_str() {
            "none" | "plain" => (0, 0, MethodKind::None),
            "rc4" => (16, 0, MethodKind::Rc4),
            "rc4-md5" => (16, 16, MethodKind::Rc4Md5),
            "aes-128-cfb" => (16, 16, MethodKind::Cfb),
            "aes-192-cfb" => (24, 16, MethodKind::Cfb),
            "aes-256-cfb" => (32, 16, MethodKind::Cfb),
            "aes-128-ctr" => (16, 16, MethodKind::Ctr),
            "aes-192-ctr" => (24, 16, MethodKind::Ctr),
            "aes-256-ctr" => (32, 16, MethodKind::Ctr),
            "chacha20" => (32, 8, MethodKind::Chacha20),
            "chacha20-ietf" => (32, 12, MethodKind::Chacha20Ietf),
            "salsa20" => (32, 8, MethodKind::Salsa20),
            "table" => {
                return Err(Error::config(
                    "SSR method `table` is an 8-bit substitution table with no key and no IV; \
                     it is not encryption and is not implemented",
                ));
            }
            other if other.ends_with("-gcm") || other.ends_with("-poly1305") => {
                return Err(Error::config(format!(
                    "SSR method `{other}` is an AEAD method; use the `shadowsocks` outbound, \
                     which implements the AEAD framing, rather than the SSR plugin path"
                )));
            }
            other
                if [
                    "bf-",
                    "camellia-",
                    "cast5-",
                    "des-",
                    "idea-",
                    "rc2-",
                    "seed-",
                    "aes-128-cfb8",
                    "aes-192-cfb8",
                    "aes-256-cfb8",
                    "aes-128-ofb",
                    "aes-192-ofb",
                    "aes-256-ofb",
                ]
                .iter()
                .any(|family| other.starts_with(family)) =>
            {
                return Err(Error::config(format!(
                    "SSR method `{other}` needs a block cipher this build does not carry \
                     (Blowfish / Camellia / CAST5 / DES / IDEA / RC2 / SEED); the aes-*, \
                     chacha20* and salsa20 families are available"
                )));
            }
            other => {
                return Err(Error::config(format!(
                    "Unknown SSR method `{other}`; supported: none, rc4, rc4-md5, \
                     aes-{{128,192,256}}-{{cfb,ctr}}, chacha20, chacha20-ietf, salsa20"
                )));
            }
        };
        Ok(Self {
            key_len,
            iv_len,
            kind,
        })
    }

    /// Key length in bytes.
    pub fn key_len(self) -> usize {
        self.key_len
    }

    /// IV length in bytes (0 for `rc4` and `none`, which send none).
    pub fn iv_len(self) -> usize {
        self.iv_len
    }
}

/// Which protocol plugin is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrProtocol {
    /// Plain Shadowsocks framing: address header, then raw bytes.
    Origin,
    /// `auth_sha1_v4`.
    AuthSha1V4,
    /// `auth_aes128_md5` / `auth_aes128_sha1` (`sha1 = true`).
    AuthAes128 { sha1: bool },
}

impl SsrProtocol {
    /// Parse the plugin name.
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "origin" => Ok(Self::Origin),
            "auth_sha1_v4" | "auth_sha1_v4_compatible" => Ok(Self::AuthSha1V4),
            "auth_aes128_md5" => Ok(Self::AuthAes128 { sha1: false }),
            "auth_aes128_sha1" => Ok(Self::AuthAes128 { sha1: true }),
            other @ ("auth_chain_a" | "auth_chain_b" | "auth_chain_c" | "auth_chain_d"
            | "auth_chain_e" | "auth_chain_f") => Err(Error::config(format!(
                "SSR protocol `{other}` is not implemented: its per-frame padding length is \
                 derived from a state the receiver recomputes (a seeded xorshift table), so a \
                 wrong table shifts every byte after the handshake instead of failing loudly; \
                 `auth_aes128_sha1` and `auth_aes128_md5` are the supported equivalents"
            ))),
            other => Err(Error::config(format!(
                "Unknown SSR protocol `{other}`; supported: origin, auth_sha1_v4, \
                 auth_aes128_md5, auth_aes128_sha1"
            ))),
        }
    }

    pub(in crate::engine) fn user_key(param: &str) -> Result<(u32, &str)> {
        let (uid, secret) = param
            .split_once(':')
            .filter(|(_, secret)| !secret.is_empty())
            .ok_or_else(|| Error::config("SSR protocol-param must be uid:key"))?;
        let uid: u32 = uid
            .trim()
            .parse()
            .map_err(|_| Error::config("SSR protocol-param uid is not a number"))?;
        Ok((uid, secret))
    }

    pub(in crate::engine) fn name(&self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::AuthSha1V4 => "auth_sha1_v4",
            Self::AuthAes128 { sha1: true } => "auth_aes128_sha1",
            Self::AuthAes128 { sha1: false } => "auth_aes128_md5",
        }
    }
}

/// Which obfs plugin is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrObfs {
    /// `plain`: nothing on top of the cipher.
    Plain,
    /// `http_simple`: a `GET` whose URI carries the first bytes hex-escaped.
    HttpSimple { host: String, uri: String },
    /// `http_post`: the same head, with the bytes in the body instead.
    HttpPost { host: String, uri: String },
    /// `tls1.2_ticket_auth`: a fabricated handshake, then TLS-record framing.
    Tls12TicketAuth { host: String },
}

impl SsrObfs {
    /// Parse the plugin name; `host` comes from the profile's `obfs-host`.
    pub fn parse(name: &str, host: Option<String>) -> Result<Self> {
        let host = host.unwrap_or_else(|| "bing.com".to_string());
        let normalized = name.trim().to_ascii_lowercase();
        if normalized.is_empty() || normalized == "plain" {
            return Ok(Self::Plain);
        }
        // From here on the host is spliced into the fabricated request head
        // (and the TLS hello): `pick_obfs_host` later selects one of the
        // comma-separated candidates, so each is checked now. A byte that
        // could end a line must not arrive from configuration (CWE-93), and
        // the length bound keeps the hello's 16-bit fields in range.
        for candidate in host.split(',').map(str::trim) {
            if candidate.len() > 255 || crate::common::text::has_line_breaking_byte(candidate) {
                return Err(Error::config(format!(
                    "SSR obfs-host cannot be used in a fabricated request: {candidate:?}"
                )));
            }
        }
        match normalized.as_str() {
            "http_simple" => Ok(Self::HttpSimple {
                host,
                uri: "/".to_string(),
            }),
            "http_post" => Ok(Self::HttpPost {
                host,
                uri: "/".to_string(),
            }),
            "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => Ok(Self::Tls12TicketAuth { host }),
            "random_head" => Err(Error::config(
                "SSR obfs `random_head` is not implemented: its first packet is a random string \
                 plus the complement of its CRC-32, but the plugin then holds the client's whole \
                 stream back until the server's own random packet arrives, and the relay's write \
                 path has no second buffer to hold it in",
            )),
            other => Err(Error::config(format!(
                "Unknown SSR obfs `{other}`; supported: plain, http_simple, http_post, \
                 tls1.2_ticket_auth"
            ))),
        }
    }

    pub(in crate::engine) fn name(&self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::HttpSimple { .. } => "http_simple",
            Self::HttpPost { .. } => "http_post",
            Self::Tls12TicketAuth { .. } => "tls1.2_ticket_auth",
        }
    }
}

/// ShadowsocksR outbound settings (kept for introspection and tests).
#[derive(Clone)]
pub struct SsrConfig {
    pub server: String,
    pub port: u16,
    pub method: String,
    pub protocol: String,
    pub obfs: String,
    pub obfs_host: Option<String>,
    pub protocol_param: Option<String>,
}

impl core::fmt::Debug for SsrConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SsrConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("protocol", &self.protocol)
            .field("obfs", &self.obfs)
            .field("obfs_host", &self.obfs_host)
            .field(
                "protocol_param",
                &self.protocol_param.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

pub(in crate::engine) struct SsrOptions<'a> {
    pub settings: SsrConfig,
    pub password: &'a str,
    pub method: SsrMethod,
    pub protocol: SsrProtocol,
    pub obfs: SsrObfs,
    pub udp: bool,
}

impl<'a> SsrOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let (server, port) = config.server_endpoint(&config.tag)?;

        let password = config
            .options
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let method = config
            .options
            .get("cipher")
            .or_else(|| config.options.get("method"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if method.is_empty() {
            return Err(Error::config(
                "ShadowsocksR requires a `cipher` (the method, e.g. `aes-256-cfb`)",
            ));
        }
        if password.is_empty() {
            return Err(Error::config("ShadowsocksR requires a `password`"));
        }

        for key in ["protocol", "obfs", "protocol-param", "protocol_param"] {
            if config
                .options
                .get(key)
                .is_some_and(|v| v.as_str().is_none())
            {
                return Err(Error::config(format!("SSR {key} must be a string")));
            }
        }
        let protocol = config
            .options
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let obfs = config
            .options
            .get("obfs")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let obfs_host = config
            .options
            .get("obfs-host")
            .or_else(|| config.options.get("obfs_host"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let protocol_param = config
            .options
            .get("protocol-param")
            .or_else(|| config.options.get("protocol_param"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();

        let parsed_method = SsrMethod::parse(&method)?;
        let parsed_protocol = SsrProtocol::parse(&protocol)?;
        let parsed_obfs = SsrObfs::parse(&obfs, obfs_host.clone())?;
        let udp_enabled = super::proxy_options::flag(config, "udp", true)?;
        if matches!(parsed_protocol, SsrProtocol::AuthAes128 { .. }) && !protocol_param.is_empty() {
            SsrProtocol::user_key(protocol_param)?;
        }
        Ok(Self {
            settings: SsrConfig {
                server: server.to_owned(),
                port,
                method,
                protocol,
                obfs,
                obfs_host,
                protocol_param: (!protocol_param.is_empty()).then(|| protocol_param.to_owned()),
            },
            method: parsed_method,
            protocol: parsed_protocol,
            obfs: parsed_obfs,
            password,
            udp: udp_enabled,
        })
    }
}
