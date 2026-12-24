use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};

/// Reject outbound - drops all connections
pub struct RejectOutbound {
    config: OutboundConfig,
}

impl OutboundProxy for RejectOutbound {
    fn is_reject(&self) -> bool {
        true
    }

    fn accepts_udp_route(&self) -> bool {
        true
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        true
    }

    fn relay_udp_packet(&self, _: &TargetAddr, _: &[u8]) -> Result<Vec<u8>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Connection rejected by policy",
        )
        .into())
    }

    fn connect(&self) -> Result<()> {
        // Reject outbound doesn't need to connect
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        // Nothing to disconnect
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        // Reject outbound has no server
        None
    }

    fn test_http_latency(
        &self,
        _test_url: &str,
        _timeout: std::time::Duration,
    ) -> Result<std::time::Duration> {
        // Reject outbound always fails
        Err(Error::routing("Connection rejected by policy"))
    }

    fn relay_tcp(&self, _inbound: BoxStream, target: TargetAddr) -> Result<()> {
        tracing::debug!("Rejecting connection to {}", target);
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Connection rejected by policy",
        )
        .into())
    }
}

impl RejectOutbound {
    pub fn new(config: OutboundConfig) -> Self {
        Self { config }
    }
}
