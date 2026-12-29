//! Bind leaf operations to their manager's socket policy and traffic counters.
//! TCP accounting stays in the copy loop. UDP replies are counted by UdpReplySink.
use super::{OutboundProxy, TargetAddr, TcpDialer, UdpReplySink, mapped};
use crate::common::CancellationToken;
use crate::common::socket::DialContext;
use crate::common::stream::BoxStream;
use crate::engine::connection_tracker::{ConnectionTracker, TrackedConnection};
use crate::engine::error::{Error, Result};
use std::sync::Arc;
use std::time::Duration;

pub(super) struct MeteredOutbound {
    inner: Arc<dyn OutboundProxy>,
    direct: bool,
    tracker: Arc<ConnectionTracker>,
    dial: DialContext,
}

impl MeteredOutbound {
    pub(super) fn new(
        inner: Arc<dyn OutboundProxy>,
        direct: bool,
        tracker: Arc<ConnectionTracker>,
        dial: DialContext,
    ) -> Self {
        Self {
            inner,
            direct,
            tracker,
            dial,
        }
    }

    fn uploaded(&self, tracker: &ConnectionTracker, size: usize) {
        if self.direct {
            tracker.add_direct_upload(size as u64);
        } else {
            tracker.add_global_upload(size as u64);
        }
    }

    fn destination(&self, target: &TargetAddr) -> Result<Option<TargetAddr>> {
        if self.direct {
            Ok(None)
        } else {
            mapped::destination(target)
        }
    }
}

impl TcpDialer for MeteredOutbound {
    fn peer_is_destination(&self) -> bool {
        self.inner
            .tcp_dialer()
            .is_some_and(TcpDialer::peer_is_destination)
    }

    fn dial_tcp(&self, cancel: &CancellationToken, target: &TargetAddr) -> Result<BoxStream> {
        let dialer = self
            .inner
            .tcp_dialer()
            .ok_or_else(|| Error::protocol("Outbound requires its own TCP relay"))?;
        self.dial.try_scope(|| {
            let mapped = self.destination(target)?;
            dialer.dial_tcp(cancel, mapped.as_ref().unwrap_or(target))
        })
    }
}

impl OutboundProxy for MeteredOutbound {
    fn connect(&self) -> Result<()> {
        self.dial.try_scope(|| self.inner.connect())
    }
    fn disconnect(&self) -> Result<()> {
        self.dial.scope(|| self.inner.disconnect())
    }
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        self.inner.server_addr()
    }
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        self.inner.tcp_hop()
    }
    fn as_direct(&self) -> Option<&super::DirectOutbound> {
        self.inner.as_direct()
    }
    fn is_reject(&self) -> bool {
        self.inner.is_reject()
    }
    fn as_group(&self) -> Option<&super::GroupOutbound> {
        self.inner.as_group()
    }
    #[cfg(feature = "tailscale")]
    fn as_tailscale(&self) -> Option<&super::TailscaleOutbound> {
        self.inner.as_tailscale()
    }
    fn supports_udp(&self) -> bool {
        self.inner.supports_udp()
    }
    fn accepts_udp_route(&self) -> bool {
        self.inner.accepts_udp_route()
    }
    fn accepts_udp_domain(&self, require_ip_reply: bool) -> bool {
        self.inner.accepts_udp_domain(require_ip_reply)
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        self.inner.tcp_dialer().map(|_| self as &dyn TcpDialer)
    }
    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }
    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
    ) -> Result<()> {
        if let Some(dialer) = self.tcp_dialer() {
            return super::tcp::relay(
                dialer,
                inbound,
                &target,
                connection,
                || self.tracker.clone(),
                self.direct,
            );
        }
        self.dial.try_scope(|| {
            let target = self.destination(&target)?.unwrap_or(target);
            self.inner
                .relay_tcp_with_connection(inbound, target, connection)
        })
    }
    fn try_udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        // DIRECT checks its own live dial context before sending on a cached
        // socket. It never calls a thread-local socket factory on this path.
        let sent = if self.direct {
            self.inner.try_udp_submit(target, data, sink)?
        } else {
            self.dial.try_scope(|| {
                mapped::try_submit(target, sink, |addr, recipient| {
                    self.inner.try_udp_submit(addr, data, recipient)
                })
            })?
        };
        if sent {
            self.uploaded(&sink.tracker, data.len());
        }
        Ok(sent)
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.dial.try_scope(|| {
            if self.direct {
                self.inner.udp_submit(target, data, sink)
            } else {
                mapped::submit(target, sink, |addr, recipient| {
                    self.inner.udp_submit(addr, data, recipient)
                })
            }
        })?;
        self.uploaded(&sink.tracker, data.len());
        Ok(())
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let reply = self.dial.try_scope(|| {
            let mapped = self.destination(target)?;
            self.inner
                .relay_udp_packet(mapped.as_ref().unwrap_or(target), data)
        })?;
        self.uploaded(&self.tracker, data.len());
        if self.direct {
            self.tracker.add_direct_download(reply.len() as u64);
        } else {
            self.tracker.add_global_download(reply.len() as u64);
        }
        Ok(reply)
    }
    fn supports_http_probe(&self) -> bool {
        self.inner.supports_http_probe()
    }

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        self.dial
            .try_scope(|| self.inner.test_http_latency(url, timeout))
    }
}
