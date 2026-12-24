//! VMess, VLESS and Trojan settings. Session tables and key schedules belong to the dialers.
use super::OutboundConfig;
use super::proxy_options::flag;
use super::transport::{Transport, server_name, tls_settings};
use crate::crypto::uuid::Uuid;
use crate::engine::error::{Error, Result};
use crate::engine::tls::AdvancedTlsOptions;

fn uuid(config: &OutboundConfig) -> Result<[u8; 16]> {
    let value = config
        .options
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::config("Missing UUID"))?;
    let uuid = Uuid::parse_str(value).map_err(|_| Error::config("Invalid UUID"))?;
    Ok(*uuid.as_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::engine) enum PacketEncoding {
    Plain,
    PacketAddr,
    Xudp,
}

impl PacketEncoding {
    pub(in crate::engine) fn parse(config: &OutboundConfig, vision: bool) -> Result<Self> {
        for unsupported in ["packet_encoding", "xudp", "mux", "smux", "multiplex"] {
            if config.options.contains_key(unsupported) {
                return Err(Error::config(format!(
                    "Unsupported option {unsupported}, use packet-encoding"
                )));
            }
        }
        let value = config.options.get("packet-encoding");
        let encoding = match value.map(|v| v.as_str()) {
            None if vision => Self::Xudp,
            None | Some(Some("" | "none" | "plain")) => Self::Plain,
            Some(Some("packetaddr")) => Self::PacketAddr,
            Some(Some("xudp")) => Self::Xudp,
            _ => return Err(Error::config("Unsupported UDP packet-encoding")),
        };
        if vision && encoding != Self::Xudp {
            return Err(Error::config("VLESS Vision requires XUDP for UDP"));
        }
        Ok(encoding)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessFlow {
    None,
    XtlsRprxVision,
    XtlsRprxVisionUdp443,
}

impl VlessFlow {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "xtls-rprx-vision" | "vision" => VlessFlow::XtlsRprxVision,
            "xtls-rprx-vision-udp443" => VlessFlow::XtlsRprxVisionUdp443,
            _ => VlessFlow::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            VlessFlow::None => "",
            VlessFlow::XtlsRprxVision => "xtls-rprx-vision",
            VlessFlow::XtlsRprxVisionUdp443 => "xtls-rprx-vision-udp443",
        }
    }

    pub fn is_vision(&self) -> bool {
        matches!(
            self,
            VlessFlow::XtlsRprxVision | VlessFlow::XtlsRprxVisionUdp443
        )
    }
}

pub(in crate::engine) struct VlessOptions {
    pub server: String,
    pub port: u16,
    pub transport: Transport,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub advanced: AdvancedTlsOptions,
    pub uuid_bytes: [u8; 16],
    pub udp_enabled: bool,
    pub udp_encoding: PacketEncoding,
    pub sni: String,
    pub flow: VlessFlow,
}

impl VlessOptions {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        let server = server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing VLESS server"))?,
        )?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid VLESS port"))?;

        let uuid_bytes = uuid(config)?;
        let text = |key: &str| {
            config
                .options
                .get(key)
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| Error::config(format!("VLESS {key} must be a string")))
                })
                .transpose()
        };
        let flag = |key: &str, default| match config.options.get(key) {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| Error::config(format!("VLESS {key} must be boolean"))),
            None => Ok(default),
        };
        let security = text("security")?.unwrap_or("tls").to_ascii_lowercase();
        if !flag("tls", true)? || !matches!(security.as_str(), "tls" | "reality") {
            return Err(Error::config("VLESS requires TLS or REALITY"));
        }
        if !matches!(text("encryption")?, None | Some("" | "none")) {
            return Err(Error::config("Unsupported VLESS encryption"));
        }
        for name in [
            "h2-opts",
            "http-opts",
            "reality-opts",
            "xhttpSettings",
            "streamSettings",
            "spider-x",
            "spider_x",
            "client-fingerprint",
        ] {
            if config.options.contains_key(name) {
                return Err(Error::config(format!("Unsupported VLESS option {name}")));
            }
        }
        let mut explicit_sni = None;
        for key in ["sni", "servername", "server-name", "server_name"] {
            if let Some(value) = text(key)?
                && explicit_sni.replace(value).is_some_and(|s| s != value)
            {
                return Err(Error::config("Conflicting VLESS server names"));
            }
        }
        let sni = server_name(explicit_sni.unwrap_or(&server))?;
        let skip_cert_verify = flag("skip-cert-verify", false)?;
        let udp_enabled = flag("udp", true)?;
        let transport = Transport::parse(config, &sni, security == "reality")?;
        let alpn = transport.alpn(config)?;
        let flow = match text("flow")?.unwrap_or("") {
            "" => VlessFlow::None,
            "xtls-rprx-vision" => VlessFlow::XtlsRprxVision,
            "xtls-rprx-vision-udp443" => VlessFlow::XtlsRprxVisionUdp443,
            _ => return Err(Error::config("Unsupported VLESS flow")),
        };
        if flow.is_vision() && !matches!(transport, Transport::Tcp) {
            return Err(Error::config(
                "VLESS Vision requires raw TCP over TLS 1.3 or REALITY",
            ));
        }
        let udp_encoding = PacketEncoding::parse(config, flow.is_vision())?;
        if text("fingerprint")?.is_some_and(|s| s.trim().is_empty()) {
            return Err(Error::config("Invalid VLESS fingerprint"));
        }
        for key in [
            "public-key",
            "public_key",
            "short-id",
            "short_id",
            "mldsa65-verify",
            "mldsa65_verify",
        ] {
            if text(key)?.is_some() && security != "reality" {
                return Err(Error::config(
                    "VLESS REALITY settings require security=reality",
                ));
            }
        }
        let advanced = AdvancedTlsOptions::from_options(&config.options, &sni)?;
        Ok(Self {
            server,
            port,
            transport,
            skip_cert_verify,
            alpn,
            advanced,
            uuid_bytes,
            udp_enabled,
            udp_encoding,
            sni,
            flow,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessCipher {
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    None,
    Zero,
}

impl VmessCipher {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "aes-128-gcm" | "aes128gcm" => VmessCipher::Aes128Gcm,
            "chacha20-poly1305" | "chacha20poly1305" => VmessCipher::Chacha20Poly1305,
            "none" => VmessCipher::None,
            "zero" => VmessCipher::Zero,
            _ => VmessCipher::Auto,
        }
    }

    /// The `SecurityType` byte of the request header, using the v2ray/xray
    /// enum: `AUTO=2`, `AES128_GCM=3`, `CHACHA20_POLY1305=4`, `NONE=5`,
    /// `ZERO=6`. `Auto` must be resolved to a concrete cipher before it goes
    /// on the wire; AES-128-GCM is chosen because every current server
    /// implements it.
    pub fn as_byte(self) -> u8 {
        match self {
            VmessCipher::Aes128Gcm | VmessCipher::Auto => 0x03,
            VmessCipher::Chacha20Poly1305 => 0x04,
            VmessCipher::None => 0x05,
            VmessCipher::Zero => 0x06,
        }
    }
}

pub(in crate::engine) struct VmessOptions {
    pub server: String,
    pub port: u16,
    pub transport: Transport,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub advanced: AdvancedTlsOptions,
    pub uuid_bytes: [u8; 16],
    pub udp_enabled: bool,
    pub udp_encoding: PacketEncoding,
    pub alter_id: u16,
    pub cipher: VmessCipher,
    pub tls_enabled: bool,
    pub sni: Option<String>,
}

impl VmessOptions {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        let server = server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing server address for VMess"))?,
        )?;

        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Missing port for VMess"))?;

        let uuid_bytes = uuid(config)?;
        let alter_id = match (
            config.options.get("alterId"),
            config.options.get("alter-id"),
        ) {
            (None, None) => 0,
            (Some(v), None) | (None, Some(v)) => v
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| Error::config("Invalid VMess alterId"))?,
            _ => return Err(Error::config("Conflicting VMess alterId options")),
        };
        let cipher_str = config
            .options
            .get("cipher")
            .map_or(Some("auto"), |v| v.as_str())
            .ok_or_else(|| Error::config("Invalid VMess cipher"))?;
        let cipher = VmessCipher::from_str(cipher_str);
        if cipher == VmessCipher::Auto && !cipher_str.eq_ignore_ascii_case("auto") {
            return Err(Error::config("Unsupported VMess cipher"));
        }
        let udp_enabled = flag(config, "udp", true)?;
        let udp_encoding = PacketEncoding::parse(config, false)?;
        let tls_enabled = flag(config, "tls", false)?;
        let (sni, skip_cert_verify, reality) = tls_settings(config, tls_enabled)?;
        let host = sni.as_deref().unwrap_or(&server);
        let transport = Transport::parse(config, host, reality)?;
        if !tls_enabled && matches!(transport, Transport::Http2(_)) {
            return Err(Error::config("VMess XHTTP and gRPC require TLS"));
        }
        let alpn = transport.alpn(config)?;

        let advanced =
            AdvancedTlsOptions::from_options(&config.options, sni.as_deref().unwrap_or(&server))?;

        Ok(Self {
            server,
            port,
            transport,
            skip_cert_verify,
            alpn,
            advanced,
            uuid_bytes,
            udp_enabled,
            udp_encoding,
            alter_id,
            cipher,
            tls_enabled,
            sni,
        })
    }
}

pub(in crate::engine) struct TrojanOptions<'a> {
    pub server: String,
    pub port: u16,
    pub transport: Transport,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub advanced: AdvancedTlsOptions,
    pub sni: String,
    pub password: &'a str,
    pub udp: bool,
}

impl<'a> TrojanOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let server = server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing server address for Trojan"))?,
        )?;

        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Missing port for Trojan"))?;

        let password = config
            .options
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::config("Missing password for Trojan"))?;
        if !flag(config, "tls", true)? {
            return Err(Error::config("Trojan requires TLS"));
        }
        let (sni, skip_cert_verify, reality) = tls_settings(config, true)?;
        let sni = sni.unwrap_or_else(|| server.clone());
        let transport = Transport::parse(config, &sni, reality)?;
        let alpn = transport.alpn(config)?;

        if config.options.contains_key("udp-over-tcp")
            || config.options.contains_key("udp-over-tcp-version")
        {
            return Err(Error::config("Trojan uses native UDP ASSOCIATE framing"));
        }
        let udp = flag(config, "udp", true)?;

        let advanced = AdvancedTlsOptions::from_options(&config.options, &sni)?;

        Ok(Self {
            server,
            port,
            transport,
            skip_cert_verify,
            alpn,
            advanced,
            sni,
            password,
            udp,
        })
    }
}
