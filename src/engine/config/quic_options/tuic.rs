use super::OutboundConfig;
use crate::crypto::uuid::Uuid;
use crate::engine::error::{Error, Result};
use crate::protocol::quic::CongestionControl;
use nextjson::Value;

pub(in crate::engine) const V4: u8 = 4;
pub(in crate::engine) const V5: u8 = 5;

/// How UDP payloads are carried: native QUIC datagrams (RFC 9221, with
/// TUIC v5 fragmentation for oversized payloads) or one-shot uni-streams
/// (the `udp-relay-mode: quic` variant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpRelayMode {
    #[default]
    Native,
    Quic,
}

impl std::str::FromStr for UdpRelayMode {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "native" => Ok(Self::Native),
            "quic" => Ok(Self::Quic),
            _ => Err(Error::config(format!("Unknown UDP relay mode: {}", s))),
        }
    }
}

/// TUIC outbound settings.
#[derive(Clone)]
pub struct TuicConfig {
    pub version: u8,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub alpn: Vec<String>,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub disable_sni: bool,
    pub congestion_control: CongestionControl,
    pub udp_relay_mode: UdpRelayMode,
    pub zero_rtt_handshake: bool,
    pub heartbeat: u64,
    pub reduce_rtt: bool,
}

impl core::fmt::Debug for TuicConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TuicConfig")
            .field("version", &self.version)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("alpn", &self.alpn)
            .field("sni", &self.sni)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("heartbeat", &self.heartbeat)
            .finish_non_exhaustive()
    }
}

impl Default for TuicConfig {
    fn default() -> Self {
        Self {
            version: V5,
            server: String::new(),
            port: 443,
            uuid: String::new(),
            password: String::new(),
            alpn: vec!["h3".to_string()],
            sni: None,
            skip_cert_verify: false,
            disable_sni: false,
            congestion_control: CongestionControl::default(),
            udp_relay_mode: UdpRelayMode::Native,
            zero_rtt_handshake: false,
            heartbeat: 10000,
            reduce_rtt: false,
        }
    }
}

pub(in crate::engine) enum TuicAuth<'a> {
    V4(&'a str),
    V5(Uuid, &'a str),
}

impl<'a> TuicAuth<'a> {
    fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let options = &config.options;
        let has_token = options.contains_key("token");
        let version = match options.get("version") {
            Some(value) => value.as_u64(),
            None => Some(if has_token { 4 } else { 5 }),
        };
        let text = |key: &str| {
            options
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                .ok_or_else(|| Error::config(format!("Missing or invalid TUIC {key}")))
        };
        match version {
            Some(4) if !options.contains_key("uuid") && !options.contains_key("password") => {
                Ok(Self::V4(text("token")?))
            }
            Some(5) if !has_token => {
                let uuid = Uuid::parse_str(text("uuid")?)
                    .map_err(|e| Error::config(format!("Invalid UUID: {e}")))?;
                Ok(Self::V5(uuid, text("password")?))
            }
            Some(4 | 5) => Err(Error::config("Conflicting TUIC version and credentials")),
            _ => Err(Error::config("TUIC version must be 4 or 5")),
        }
    }
}

impl TuicConfig {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<(Self, TuicAuth<'_>)> {
        let (server, port) = super::endpoint(config)?;
        let auth = TuicAuth::parse(config)?;
        let (version, uuid, password) = match &auth {
            TuicAuth::V4(_) => (V4, String::new(), String::new()),
            TuicAuth::V5(uuid, password) => (V5, uuid.to_string(), (*password).to_owned()),
        };
        let options = &config.options;
        let congestion_control = options
            .get("congestion-controller")
            .or_else(|| options.get("congestion_control"))
            .map(|v| {
                v.as_str()
                    .and_then(CongestionControl::parse_str)
                    .filter(|v| *v == CongestionControl::NewReno)
                    .ok_or_else(|| Error::config("TUIC requires NewReno congestion control"))
            })
            .transpose()?
            .unwrap_or(CongestionControl::NewReno);
        let udp_relay_mode = options
            .get("udp-relay-mode")
            .and_then(Value::as_str)
            .map(str::parse::<UdpRelayMode>)
            .transpose()?
            .unwrap_or_default();
        let zero_rtt_handshake = options
            .get("reduce-rtt")
            .or_else(|| options.get("zero-rtt-handshake"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if zero_rtt_handshake
            || options.contains_key("reduce-rtt") && options.contains_key("zero-rtt-handshake")
        {
            return Err(Error::config("TUIC requires a 1-RTT handshake"));
        }
        let heartbeat = options
            .get("heartbeat-interval")
            .and_then(Value::as_u64)
            .unwrap_or(10000);
        if !(100..=86_400_000).contains(&heartbeat) {
            return Err(Error::config(
                "TUIC heartbeat interval must be 100..=86400000 ms",
            ));
        }
        let settings = Self {
            server,
            port,
            version,
            uuid,
            password,
            alpn: super::alpn(config),
            sni: options
                .get("sni")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            skip_cert_verify: options
                .get("skip-cert-verify")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            disable_sni: options
                .get("disable-sni")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
            heartbeat,
            reduce_rtt: options
                .get("reduce-rtt")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        Ok((settings, auth))
    }
}
