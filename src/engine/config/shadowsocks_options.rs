//! Shadowsocks AEAD and SIP003 settings. No network or session state is created here.
use super::OutboundConfig;
use super::proxy_options::{UotVersion, flag};
use crate::engine::error::{Error, Result};
use crate::engine::tls::yaml_value_to_string;
use crate::protocol::shadowsocks::{CipherSpec, sip022::Keys};
use nextjson::Value;
use std::collections::HashMap;
use tracing::warn;

/// The `obfs-host` simple-obfs's TLS mode falls back to when the profile names
/// none. Its TLS mode only fabricates a `ClientHello`, so any plausible name
/// works; this is the upstream default.
pub(crate) const DEFAULT_SIMPLE_OBFS_TLS_HOST: &str = "www.bing.com";

/// The `obfs-host` simple-obfs's HTTP mode falls back to.
pub(crate) const DEFAULT_SIMPLE_OBFS_HTTP_HOST: &str = "bing.com";

/// One resolved plugin command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plugin {
    /// No plugin: the socket carries raw Shadowsocks.
    None,
    /// simple-obfs in HTTP mode.
    ObfsHttp {
        host: String,
        uri: String,
        method: String,
    },
    /// simple-obfs in TLS mode.
    ObfsTls { host: String },
    /// `v2ray-plugin` in WebSocket mode.
    V2rayWs {
        tls: bool,
        /// The `Host` header (defaults to the server name).
        host: String,
        path: String,
        /// The TLS server name the handshake presents.
        sni: String,
        /// Whether the WebSocket carries mux session frames. On by default:
        /// the reference server, the reference client and mihomo all run
        /// their `mux` option on, and a mismatch is the silent
        /// "connects, then every request fails" case.
        mux: bool,
        /// `skip-cert-verify` for the plugin's own TLS layer.
        skip_cert_verify: bool,
        /// Extra headers for the handshake request (`headers` in the option
        /// map, as panels spell it).
        headers: HashMap<String, String>,
    },
    /// ShadowTLS under a Shadowsocks node.
    #[cfg(feature = "shadowtls")]
    ShadowTls {
        host: String,
        password: String,
        version: super::shadowtls_options::ShadowTlsVersion,
    },
}

impl Plugin {
    /// Resolve `plugin` + `plugin-opts` from an outbound's option map.
    ///
    /// `server` supplies the defaults that depend on the node (a v2ray-plugin
    /// WebSocket without an explicit `host` uses it for both the `Host` header
    /// and the TLS name).
    pub(crate) fn parse(options: &HashMap<String, Value>, server: &str) -> Result<Self> {
        let name = options
            .get("plugin")
            .map(yaml_value_to_string)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let opts = options.get("plugin-opts");
        if name.is_empty() {
            if opts.is_some() {
                warn!(
                    "`plugin-opts` is set without a `plugin`; the options are ignored and the \
                     node is dialled as plain Shadowsocks"
                );
            }
            return Ok(Plugin::None);
        }

        let opt = |key: &str| -> Option<String> {
            opts.and_then(|value| value.get(key))
                .map(yaml_value_to_string)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let flag = |key: &str| -> Option<bool> {
            opt(key).and_then(|value| match value.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            })
        };

        match name.as_str() {
            "obfs" | "simple-obfs" | "obfs-local" => {
                let mode = opt("mode")
                    .unwrap_or_else(|| "http".to_string())
                    .to_ascii_lowercase();
                match mode.as_str() {
                    "http" => {
                        let host = opt("host")
                            .unwrap_or_else(|| DEFAULT_SIMPLE_OBFS_HTTP_HOST.to_string());
                        let uri = opt("uri")
                            .or_else(|| opt("path"))
                            .unwrap_or_else(|| "/".into());
                        let method = opt("method").unwrap_or_else(|| "GET".to_string());
                        crate::protocol::obfs::validate_obfs_host(&host)
                            .and_then(|()| crate::protocol::obfs::validate_obfs_uri(&uri))
                            .and_then(|()| crate::protocol::obfs::validate_obfs_method(&method))
                            .map_err(|e| Error::config(format!("simple-obfs: {e}")))?;
                        Ok(Plugin::ObfsHttp { host, uri, method })
                    }
                    "tls" => {
                        let host =
                            opt("host").unwrap_or_else(|| DEFAULT_SIMPLE_OBFS_TLS_HOST.to_string());
                        crate::protocol::obfs::validate_obfs_host(&host)
                            .map_err(|e| Error::config(format!("simple-obfs: {e}")))?;
                        Ok(Plugin::ObfsTls { host })
                    }
                    other => Err(Error::config(format!(
                        "simple-obfs mode `{other}` is not implemented; `http` and `tls` are"
                    ))),
                }
            }
            "v2ray-plugin" => {
                let mode = opt("mode")
                    .unwrap_or_else(|| "websocket".to_string())
                    .to_ascii_lowercase();
                if mode != "websocket" {
                    return Err(Error::config(format!(
                        "v2ray-plugin mode `{mode}` is not implemented; only `websocket` is \
                         (its `quic` mode is a different wire)"
                    )));
                }

                if flag("v2ray-http-upgrade").unwrap_or(false) {
                    return Err(Error::config(
                        "v2ray-plugin `v2ray-http-upgrade` is not implemented; this build \
                         speaks the classic WebSocket handshake",
                    ));
                }
                let tls = flag("tls").unwrap_or(false);
                let skip_cert_verify = flag("skip-cert-verify").unwrap_or(false);
                let host = opt("host")
                    .map(|host| host.split(':').next().unwrap_or(&host).to_string())
                    .unwrap_or_else(|| server.to_string());
                let path = opt("path").unwrap_or_else(|| "/".to_string());
                if !path.starts_with('/') || crate::common::text::has_line_breaking_byte(&path) {
                    return Err(Error::config(format!(
                        "v2ray-plugin path must start with '/' and hold no control byte: {path:?}"
                    )));
                }
                let headers = parse_headers(opts);
                let sni = opt("sni")
                    .or_else(|| header_value(&headers, "Host"))
                    .unwrap_or_else(|| host.clone());
                let mux = flag("mux").unwrap_or(true);
                Ok(Plugin::V2rayWs {
                    tls,
                    host,
                    path,
                    sni,
                    mux,
                    skip_cert_verify,
                    headers,
                })
            }
            "shadow-tls" => {
                #[cfg(not(feature = "shadowtls"))]
                {
                    Err(Error::config(
                        "the `shadow-tls` plugin needs the `shadowtls` build feature, which \
                         this build does not carry",
                    ))
                }
                #[cfg(feature = "shadowtls")]
                {
                    use super::shadowtls_options::ShadowTlsVersion;
                    let host = opt("host").ok_or_else(|| {
                        Error::config(
                            "shadow-tls requires `plugin-opts.host`: the handshake impersonates a \
                             real TLS session, so it has to name the site the server proxies to",
                        )
                    })?;
                    let version = opt("version")
                        .map(|value| ShadowTlsVersion::parse(&value))
                        .transpose()?
                        .unwrap_or_default();
                    let password = opt("password").unwrap_or_default();
                    if version != ShadowTlsVersion::V1 && password.is_empty() {
                        return Err(Error::config(
                            "shadow-tls v2 and v3 require plugin-opts.password",
                        ));
                    }
                    crate::protocol::obfs::validate_obfs_host(&host)
                        .map_err(|e| Error::config(format!("shadow-tls: {e}")))?;
                    Ok(Plugin::ShadowTls {
                        host,
                        password,
                        version,
                    })
                }
            }
            other => Err(Error::config(format!(
                "the Shadowsocks plugin `{other}` is not implemented; this build implements \
                 `obfs` (simple-obfs), `v2ray-plugin` (websocket) and `shadow-tls`"
            ))),
        }
    }

    /// Whether the plugin can carry UDP datagrams. Only "no plugin" can.
    pub(crate) fn carries_udp(&self) -> bool {
        matches!(self, Plugin::None)
    }
}

/// The `headers` map of a v2ray-plugin profile, both sides stringified.
///
/// A malformed map is warned about and ignored rather than refused: the node
/// still works with the default headers, and the WebSocket layer validates
/// every entry it is actually handed (token names, no CR/LF).
fn parse_headers(opts: Option<&Value>) -> HashMap<String, String> {
    match opts.and_then(|value| value.get("headers")) {
        None => HashMap::new(),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(name, value)| (name.to_string(), yaml_value_to_string(value)))
            .filter(|(name, _)| !name.is_empty())
            .collect(),
        Some(_) => {
            warn!("v2ray-plugin `headers` is not a map; it is ignored");
            HashMap::new()
        }
    }
}

/// The value of `name` in a header map, case-insensitively.
fn header_value(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
}

pub(crate) enum Credentials<'a> {
    Aead2017(CipherSpec, &'a str),
    Aead2022(std::sync::Arc<Keys>),
}

impl<'a> Credentials<'a> {
    pub(super) fn parse(cipher: &str, password: &'a str) -> Result<Self> {
        if cipher.starts_with("2022-") {
            Ok(Self::Aead2022(Keys::parse(cipher, password)?))
        } else {
            Ok(Self::Aead2017(CipherSpec::new(cipher)?, password))
        }
    }
}

pub(crate) struct ShadowsocksOptions<'a> {
    pub server: &'a str,
    pub port: u16,
    pub credentials: Credentials<'a>,
    pub plugin: Plugin,
    pub udp: bool,
    pub uot: Option<UotVersion>,
}

impl<'a> ShadowsocksOptions<'a> {
    pub(crate) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .as_deref()
            .ok_or_else(|| Error::config("Missing server address for Shadowsocks"))?;
        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for Shadowsocks"))?;
        let options = &config.options;
        let password = options
            .get("password")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::config("Missing password for Shadowsocks"))?;
        let cipher = match (options.get("cipher"), options.get("method")) {
            (None, None) => "aes-256-gcm",
            (Some(v), None) | (None, Some(v)) => v
                .as_str()
                .ok_or_else(|| Error::config("Shadowsocks cipher must be a string"))?,
            _ => return Err(Error::config("Conflicting Shadowsocks cipher and method")),
        };
        let credentials = Credentials::parse(cipher, password)?;
        let uot = UotVersion::parse(config, false)?;
        let plugin = Plugin::parse(options, server)?;
        let udp = flag(config, "udp", true)?;
        if udp && !plugin.carries_udp() && uot.is_none() && options.contains_key("udp") {
            return Err(Error::config(
                "UDP with a Shadowsocks plugin requires udp-over-tcp",
            ));
        }
        let udp = udp && (uot.is_some() || plugin.carries_udp());
        Ok(Self {
            server,
            port,
            credentials,
            plugin,
            udp,
            uot,
        })
    }

    // A SIP003 plugin owns its dial. A chain must use the supplied stream
    // exactly as negotiated by the preceding hop.
    pub(crate) fn supports_hop(config: &OutboundConfig) -> bool {
        Self::allows_relay_options(config) && ShadowsocksOptions::parse(config).is_ok()
    }

    pub(crate) fn allows_relay_options(config: &OutboundConfig) -> bool {
        config.options.keys().all(|k| {
            matches!(
                k.as_str(),
                "cipher"
                    | "method"
                    | "password"
                    | "udp"
                    | "udp-over-tcp"
                    | "udp-over-tcp-version"
                    | "icon"
            )
        })
    }
}
