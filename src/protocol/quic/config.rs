//! QUIC client configuration.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::obfs::PacketObfs;

/// Congestion-control algorithm selection.
///
/// Only NewReno is implemented. Explicit requests for another algorithm
/// are rejected during connection setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    Cubic,
    #[default]
    NewReno,
    Bbr,
}

impl CongestionControl {
    /// Parse from the spellings used by TUIC / Hysteria2 configs.
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.to_lowercase().replace('_', "-").as_str() {
            "cubic" => Some(Self::Cubic),
            "new-reno" | "newreno" => Some(Self::NewReno),
            "bbr" => Some(Self::Bbr),
            _ => None,
        }
    }
}

impl std::str::FromStr for CongestionControl {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s).ok_or(())
    }
}

/// Configuration for a QUIC v1 client connection.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Remote address.
    pub server_addr: SocketAddr,
    /// SNI / hostname used for certificate verification and the TLS
    /// `server_name` extension.
    pub server_name: String,
    /// Suppress the server_name extension without changing the certificate identity.
    pub disable_sni: bool,
    /// ALPN protocols to offer (e.g. `["h3"]`).
    pub alpn: Vec<String>,
    /// Skip certificate chain / hostname verification (discouraged).
    pub skip_cert_verify: bool,
    #[cfg(test)]
    pub(crate) fixture_root: Option<&'static [u8]>,
    /// Local bind address (`None` = ephemeral).
    pub local_addr: Option<SocketAddr>,
    /// Idle timeout; the connection closes after this long without a
    /// received packet.
    pub idle_timeout: Duration,
    /// Keep-alive pings solicit a reply. Only authenticated traffic resets the idle timer.
    pub keep_alive_interval: Option<Duration>,
    /// Handshake timeout.
    pub handshake_timeout: Duration,
    /// Initial `max_streams_bidi` we advertise (per-direction limit on
    /// peer-initiated streams; a client rarely needs many inbound).
    pub max_concurrent_bidi_streams: u64,
    /// Initial `max_streams_uni` we advertise.
    pub max_concurrent_uni_streams: u64,
    /// Initial `max_data` we advertise (total receive window).
    pub initial_max_data: u64,
    /// Initial `max_stream_data_bidi_local` / `..._remote` / `..._uni`
    /// windows we advertise for receive.
    pub initial_max_stream_data: u64,
    /// Maximum UDP payload size we accept (`max_udp_payload_size` TP).
    pub max_udp_payload_size: u64,
    /// Congestion-control selection.
    pub congestion_control: CongestionControl,
    /// Cap for new STREAM and DATAGRAM payloads in decimal Mbps. Zero disables it.
    pub upload_mbps: u32,
    /// Optional per-packet obfuscation. Hysteria 2 uses
    /// [`PacketObfs::Salamander`], Hysteria 1 its own `XPlus`. When set,
    /// every datagram is wrapped with a fresh salt before hitting the wire
    /// and unwrapped on receive.
    pub obfs: Option<Arc<PacketObfs>>,
}

impl ClientConfig {
    /// Sensible defaults for a proxy outbound.
    pub fn new(server_addr: SocketAddr, server_name: String) -> Self {
        Self {
            server_addr,
            server_name,
            disable_sni: false,
            alpn: vec!["h3".to_string()],
            skip_cert_verify: false,
            #[cfg(test)]
            fixture_root: None,
            local_addr: None,
            idle_timeout: Duration::from_secs(30),
            keep_alive_interval: None,
            handshake_timeout: Duration::from_secs(15),
            max_concurrent_bidi_streams: 64,
            max_concurrent_uni_streams: 64,
            initial_max_data: 16 * 1024 * 1024,
            initial_max_stream_data: 1024 * 1024,
            max_udp_payload_size: 1200,
            congestion_control: CongestionControl::default(),
            upload_mbps: 0,
            obfs: None,
        }
    }
}
