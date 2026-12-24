//! Snell client settings, including the protocol version and optional obfuscation.
use super::{OutboundConfig, proxy_options::flag};
use crate::engine::error::{Error, Result};
use crate::engine::tls::yaml_value_to_string;

/// Default `obfs-host` for TLS obfs when the profile names none, from the
/// reference (`DefaultTLSObfsHost`).
pub(crate) const DEFAULT_TLS_OBFS_HOST: &str = "cloudfront.net";

/// How the first packets are dressed up.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SnellObfs {
    /// Raw Snell records.
    #[default]
    None,
    /// A fabricated `GET` (WebSocket upgrade) precedes the first record, and the
    /// server's fabricated `101` response is skipped before the first read.
    Http { host: String, uri: String },
    /// The first record travels inside a fabricated TLS `ClientHello`'s session
    /// ticket and every later write is an application-data record; the server's
    /// fabricated `ServerHello` is skipped by its known length.
    Tls { host: String },
}

/// Snell outbound settings (kept for introspection and tests).
#[derive(Clone)]
pub struct SnellConfig {
    pub server: String,
    pub port: u16,
    pub psk: String,
    pub version: u8,
    pub obfs: SnellObfs,
    /// Sent in the request's client-id field. Empty by default: an empty field
    /// is valid on the wire, and inventing an identifier the server never
    /// issued would be worse than sending nothing.
    pub client_id: Vec<u8>,
}

impl std::fmt::Debug for SnellConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnellConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("version", &self.version)
            .field("obfs", &self.obfs)
            .finish_non_exhaustive()
    }
}

impl Default for SnellConfig {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 443,
            psk: String::new(),
            version: 4,
            obfs: SnellObfs::None,
            client_id: Vec::new(),
        }
    }
}

pub(crate) struct SnellOptions {
    pub settings: SnellConfig,
    pub udp: bool,
}

impl SnellOptions {
    pub(crate) fn parse(config: &OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .clone()
            .ok_or_else(|| Error::config("Missing server address for Snell"))?;
        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for Snell"))?;

        let psk = config
            .options
            .get("psk")
            .or_else(|| config.options.get("password"))
            .map(yaml_value_to_string)
            .unwrap_or_default();
        if psk.is_empty() {
            return Err(Error::config("Snell requires a `psk`"));
        }

        let version = config.options.get("version").map_or(Ok(4), |value| {
            value
                .as_u64()
                .ok_or_else(|| Error::config("Snell version must be an integer"))
        })?;
        match version {
            3..=5 => {}
            6 => {
                return Err(Error::config(
                    "Snell version 6 adds shaped records whose parameters this build does not \
                     reproduce; use version 5 against a v5/v6 server, or add the shaped mode",
                ));
            }
            other => {
                return Err(Error::config(format!(
                    "Unsupported Snell version {other}, expected 3, 4 or 5"
                )));
            }
        }
        let version = version as u8;

        let obfs = match config
            .options
            .get("obfs")
            .map(yaml_value_to_string)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            None => SnellObfs::None,
            Some(mode) if mode == "http" => {
                let host = config
                    .options
                    .get("obfs-host")
                    .map(yaml_value_to_string)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "bing.com".to_string());
                let uri = config
                    .options
                    .get("obfs-uri")
                    .map(yaml_value_to_string)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".to_string());
                crate::protocol::obfs::validate_obfs_host(&host)
                    .and_then(|()| crate::protocol::obfs::validate_obfs_uri(&uri))
                    .map_err(|e| Error::config(format!("Snell obfs: {e}")))?;
                SnellObfs::Http { host, uri }
            }
            Some(mode) if mode == "tls" => {
                let host = config
                    .options
                    .get("obfs-host")
                    .map(yaml_value_to_string)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| DEFAULT_TLS_OBFS_HOST.to_string());
                crate::protocol::obfs::validate_obfs_host(&host)
                    .map_err(|e| Error::config(format!("Snell obfs: {e}")))?;
                SnellObfs::Tls { host }
            }
            Some(other) => {
                return Err(Error::config(format!(
                    "Unknown Snell obfs mode `{other}`; the reference defines `http` and `tls`"
                )));
            }
        };

        if flag(config, "reuse", false)? {
            return Err(Error::config("Snell connection reuse is unsupported"));
        }
        if ["mode", "userkey", "user-key"]
            .iter()
            .any(|key| config.options.contains_key(*key))
        {
            return Err(Error::config(
                "Snell v6 shaping and user keys are unsupported",
            ));
        }
        let udp = flag(config, "udp", true)?;

        let settings = SnellConfig {
            server,
            port,
            psk,
            version,
            obfs,
            client_id: config
                .options
                .get("client-id")
                .or_else(|| config.options.get("client_id"))
                .or_else(|| config.options.get("user-id"))
                .map(yaml_value_to_string)
                .unwrap_or_default()
                .into_bytes(),
        };

        if settings.client_id.len() > 255 || (version == 3 && !settings.client_id.is_empty()) {
            return Err(Error::config(
                "Snell client-id must be empty for v3 and at most 255 bytes for v4/v5",
            ));
        }

        Ok(Self { settings, udp })
    }
}
