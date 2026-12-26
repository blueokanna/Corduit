//! Snell client settings, including the protocol version and optional obfuscation.
use super::{OutboundConfig, proxy_options::flag};
use crate::engine::error::{Error, Result};
use crate::engine::tls::yaml_value_to_string;
use crate::protocol::snell_v6::Mode;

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
    pub v6_mode: Option<Mode>,
    pub obfs: SnellObfs,
    /// Optional server-issued identifier sent in the Snell request.
    pub client_id: Vec<u8>,
}

impl std::fmt::Debug for SnellConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnellConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("version", &self.version)
            .field("v6_mode", &self.v6_mode)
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
            v6_mode: None,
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
            crate::common::json_map::exact_u64(value)
                .ok_or_else(|| Error::config("Snell version must be an integer"))
        })?;
        if !(3..=6).contains(&version) {
            return Err(Error::config(format!(
                "Unsupported Snell version {version}, expected 3 through 6"
            )));
        }
        let version = version as u8;
        let v6_mode = mode(version, config.options.get("mode"))?;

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
        if version == 6 && obfs != SnellObfs::None {
            return Err(Error::config("Snell v6 uses its own record modes"));
        }

        if flag(config, "reuse", false)? {
            return Err(Error::config("Snell connection reuse is unsupported"));
        }
        if version < 6
            && ["userkey", "user-key"]
                .iter()
                .any(|key| config.options.contains_key(*key))
        {
            return Err(Error::config("Snell user keys require version 6"));
        }
        let udp = flag(config, "udp", true)?;

        let settings = SnellConfig {
            server,
            port,
            psk,
            version,
            v6_mode,
            obfs,
            client_id: config
                .options
                .get("client-id")
                .or_else(|| config.options.get("client_id"))
                .or_else(|| config.options.get("user-id"))
                .or_else(|| config.options.get("userkey"))
                .or_else(|| config.options.get("user-key"))
                .map(yaml_value_to_string)
                .unwrap_or_default()
                .into_bytes(),
        };

        if settings.client_id.len() > 255 || (version == 3 && !settings.client_id.is_empty()) {
            return Err(Error::config(
                "Snell client ID must be empty for v3 and at most 255 bytes for v4–v6",
            ));
        }

        Ok(Self { settings, udp })
    }
}

pub(super) fn mode(version: u8, value: Option<&nextjson::Value>) -> Result<Option<Mode>> {
    match (version, value) {
        (6, None) => Ok(Some(Mode::Default)),
        (6, Some(value)) => value
            .as_str()
            .and_then(|value| Mode::parse(value.trim()))
            .map(Some)
            .ok_or_else(|| Error::config("Snell v6 mode must be default, unshaped or unsafe-raw")),
        (_, None) => Ok(None),
        (_, Some(_)) => Err(Error::config("Snell mode requires version 6")),
    }
}
