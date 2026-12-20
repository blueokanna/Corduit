//! DIRECT outbound: connect straight to the target.
//!
//! TCP uses the common bidirectional relay. Each UDP association gets a
//! connected socket and a reply reader per destination.

use super::udp_sessions::SessionSink;
use super::udp_sessions::UdpSessions;
use crate::common::cancel::CancellationToken;
use crate::engine::config::OutboundConfig;
use crate::engine::connection_tracker::{
    ConnectionHandle, ConnectionTracker, TrackedConnection, global_tracker,
};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a DIRECT UDP session may stay silent before it folds.
const DIRECT_UDP_SESSION_IDLE: Duration = Duration::from_secs(120);
/// Read timeout of the session reader between liveness checks.
const DIRECT_UDP_POLL: Duration = Duration::from_secs(30);

pub struct DirectOutbound {
    config: OutboundConfig,
    udp_sessions: UdpSessions<DirectUdpSession>,
}

impl OutboundProxy for DirectOutbound {
    fn connect(&self) -> Result<()> {
        // Direct outbound doesn't need to maintain persistent connections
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
        // Direct outbound has no server
        None
    }

    fn as_direct(&self) -> Option<&DirectOutbound> {
        Some(self)
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let timeout = Duration::from_secs(5);

        let start = Instant::now();
        let socket = Self::connect_udp(target, timeout, timeout)?;
        let remaining = timeout
            .checked_sub(start.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| Error::network("UDP setup timed out"))?;
        socket.set_read_timeout(Some(remaining))?;
        socket.send(data)?;
        let mut buf = [0; 65536];
        crate::common::socket::recv_udp_timeout(&socket, &mut buf, remaining)
            .map(|n| buf[..n].to_vec())
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    Error::network("UDP response timeout")
                } else {
                    Error::network(format!("Failed to exchange UDP packet: {}", e))
                }
            })
    }

    /// Session-based submission; replies stream back through `sink`.
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.udp_sessions
            .get_or_open(sink, target, "corduit-direct-udp", || {
                Ok((Self::open_udp(sink, target)?, pump_direct_udp_replies))
            })?
            .send(data)
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let tcp = crate::common::socket::connect_host(
            &probe.url.host,
            probe.url.port,
            probe.remaining()?,
        )
        .map_err(|e| Error::network(format!("Probe connect failed: {e}")))?;
        probe.finish(&tcp)
    }

    fn relay_tcp(
        &self,
        inbound: crate::common::stream::BoxStream,
        target: TargetAddr,
    ) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }

    fn relay_tcp_with_connection(
        &self,
        inbound: crate::common::stream::BoxStream,
        target: TargetAddr,
        connection: Option<Arc<crate::engine::connection_tracker::TrackedConnection>>,
    ) -> Result<()> {
        let outbound = self.open_tcp(&target)?;

        let tracker = global_tracker();
        let token = crate::engine::connection_tracker::cancellation_for(connection.as_ref());
        relay_classified(
            inbound,
            Box::new(outbound) as crate::common::stream::BoxStream,
            tracker,
            connection,
            token,
            true,
        )
    }
}

impl DirectOutbound {
    pub fn new(config: OutboundConfig) -> Self {
        Self {
            config,
            udp_sessions: UdpSessions::new(),
        }
    }

    fn open_tcp(&self, target: &TargetAddr) -> Result<std::net::TcpStream> {
        let timeout = Duration::from_secs(30);
        let socket = match target {
            TargetAddr::Ip(addr) => crate::common::socket::connect(addr, timeout),
            TargetAddr::Domain(host, port) => {
                crate::common::socket::connect_host(host, *port, timeout)
            }
        }
        .map_err(|e| Error::network(format!("Direct connect to {target} failed: {e}")))?;
        tracing::debug!("Direct connection to {target} established");
        Ok(socket)
    }

    fn connect_udp(target: &TargetAddr, timeout: Duration, poll: Duration) -> Result<UdpSocket> {
        let connect = |addr: &std::net::SocketAddr| -> std::io::Result<UdpSocket> {
            let socket =
                crate::common::socket::udp_bind_for(([0; 4], 0).into(), poll, Some(addr.ip()))?;
            socket.connect(addr)?;
            Ok(socket)
        };
        match target {
            TargetAddr::Ip(addr) => Ok(connect(addr)?),
            TargetAddr::Domain(domain, port) => {
                let addresses = crate::common::socket::resolve_host(domain, *port, timeout)?;
                // Only retry local socket setup. Once sent, a datagram cannot be replayed safely.
                let mut last = std::io::ErrorKind::NotFound.into();
                for addr in &addresses {
                    match connect(addr) {
                        Ok(socket) => return Ok(socket),
                        Err(error) => last = error,
                    }
                }
                Err(Error::network(format!("No UDP route for {domain}: {last}")))
            }
        }
    }

    fn open_udp(sink: &Arc<UdpReplySink>, target: &TargetAddr) -> Result<DirectUdpSession> {
        let socket = Self::connect_udp(target, Duration::from_secs(10), DIRECT_UDP_POLL)?;

        Ok(DirectUdpSession {
            socket,
            sink: SessionSink::new(sink),
            last_active: parking_lot::Mutex::new(Instant::now()),
            target: target.clone(),
        })
    }
}

/// One long-lived DIRECT UDP flow to one destination.
struct DirectUdpSession {
    socket: UdpSocket,
    sink: SessionSink,
    last_active: parking_lot::Mutex<Instant>,
    target: TargetAddr,
}

impl DirectUdpSession {
    fn send(&self, data: &[u8]) -> Result<()> {
        if !self.sink.active() {
            return Err(Error::network("DIRECT UDP association closed"));
        }
        self.socket
            .send(data)
            .map_err(|e| Error::network(format!("UDP send failed: {e}")))?;
        *self.last_active.lock() = Instant::now();
        Ok(())
    }
}

fn pump_direct_udp_replies(session: Arc<DirectUdpSession>) {
    while session.sink.active() {
        match crate::common::datagram::recv(&session.socket, DIRECT_UDP_POLL) {
            Ok(packet) => {
                let Some(sink) = session.sink.upgrade() else {
                    break;
                };
                *session.last_active.lock() = Instant::now();
                sink.deliver_direct(&session.target, &packet);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                if session.last_active.lock().elapsed() >= DIRECT_UDP_SESSION_IDLE {
                    break;
                }
            }
            Err(e) => {
                tracing::debug!("DIRECT UDP session ended: {e}");
                break;
            }
        }
    }
}

pub(crate) fn relay_inbound(
    outbound: &dyn OutboundProxy,
    client: std::net::TcpStream,
    slot: crate::common::listener::Slot,
    target: &TargetAddr,
    tracker: Arc<ConnectionTracker>,
    tracked: Arc<TrackedConnection>,
) -> Result<()> {
    let _lifetime = (
        ConnectionHandle::new(tracker.clone(), tracked.clone()),
        slot,
    );
    #[cfg(any(unix, windows))]
    if let Some(direct) = outbound.as_direct() {
        let token = tracked.cancellation_token();
        if token.is_cancelled() {
            return Err(Error::network("relay cancelled"));
        }
        let server = direct.open_tcp(target)?;
        if let Ok(peer) = server.peer_addr() {
            tracked.set_destination_ip(Some(peer.ip().to_string()));
        }
        return crate::common::stream::handoff_tcp(
            [client, server],
            token,
            accounting(tracker, Some(tracked), true),
            _lifetime,
        )
        .map_err(|e| Error::network(format!("DIRECT relay failed: {e}")));
    }
    outbound.relay_tcp_with_connection(Box::new(client), target.clone(), Some(tracked))
}

/// Bidirectional relay between two owned streams with traffic statistics and
/// optional connection tracking.
///
/// `a` is the client side and `b` the upstream. The [relay](crate::common::stream::relay_with)
/// chooses the I/O strategy and propagates half-closes in both directions.
pub fn relay_bidirectional_with_connection(
    a: crate::common::stream::BoxStream,
    b: crate::common::stream::BoxStream,
    tracker: Arc<ConnectionTracker>,
    connection: Option<Arc<crate::engine::connection_tracker::TrackedConnection>>,
    token: CancellationToken,
) -> Result<()> {
    relay_classified(a, b, tracker, connection, token, false)
}

fn relay_classified(
    a: crate::common::stream::BoxStream,
    b: crate::common::stream::BoxStream,
    tracker: Arc<ConnectionTracker>,
    connection: Option<Arc<crate::engine::connection_tracker::TrackedConnection>>,
    token: CancellationToken,
    direct: bool,
) -> Result<()> {
    if token.is_cancelled() {
        return Err(Error::network("relay cancelled"));
    }
    if direct && let (Some(tracked), Some(peer)) = (&connection, b.peer_addr()) {
        tracked.set_destination_ip(Some(peer.ip().to_string()));
    }
    let accounting = accounting(tracker, connection, direct);
    match crate::common::stream::relay_with(a, b, token.clone(), accounting) {
        Ok(_) => Ok(()),
        Err(_) if token.is_cancelled() => Err(Error::network("relay cancelled")),
        Err(error) if is_relay_teardown(&error) => Ok(()),
        Err(error) => Err(Error::network(format!("Relay error: {error}"))),
    }
}

fn accounting(
    tracker: Arc<ConnectionTracker>,
    connection: Option<Arc<TrackedConnection>>,
    direct: bool,
) -> crate::common::stream::RelayAccounting {
    let upload_tracker = Arc::clone(&tracker);
    let upload_connection = connection.clone();
    let download_tracker = tracker;
    let download_connection = connection;
    crate::common::stream::RelayAccounting {
        upstream: Some(Arc::new(move |bytes| {
            if direct {
                upload_tracker.add_direct_upload(bytes);
            } else {
                upload_tracker.add_global_upload(bytes);
            }
            if let Some(ref tracked) = upload_connection {
                tracked.add_upload(bytes);
            }
        })),
        downstream: Some(Arc::new(move |bytes| {
            if direct {
                download_tracker.add_direct_download(bytes);
            } else {
                download_tracker.add_global_download(bytes);
            }
            if let Some(ref tracked) = download_connection {
                tracked.add_download(bytes);
            }
        })),
    }
}

// OS error messages are localized, and protocol failures may mention a
// "connection" too. Only an actual socket teardown can be treated as normal.
fn is_relay_teardown(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
    )
}

#[cfg(test)]
mod relay_error_tests {
    use super::is_relay_teardown;
    use std::io::{Error, ErrorKind};

    #[cfg(any(unix, windows))]
    #[test]
    fn handed_off_tunnels_keep_permits_and_account_independently() {
        use super::{ConnectionTracker, TargetAddr, TrackedConnection, relay_inbound};
        use crate::common::listener::ConnectionListener;
        use crate::engine::outbound::build_outbound_proxy;
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::sync::{Arc, mpsc};
        use std::time::{Duration, Instant};

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = TargetAddr::Ip(origin.local_addr().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut listener = ConnectionListener::new(listener, addr, 2);
        let tracker = Arc::new(ConnectionTracker::new());
        let counters = tracker.clone();
        let config = nextjson::from_str(r#"{"type":"direct","tag":"DIRECT"}"#).unwrap();
        let direct = build_outbound_proxy(&config).unwrap().unwrap();
        let (send, received) = mpsc::channel();
        listener
            .start_owned("test-handoff", move |client| {
                let tracked = counters.track(TrackedConnection::new(
                    "test".into(),
                    "DIRECT".into(),
                    target.host(),
                    target.port(),
                    "SOCKS5".into(),
                    "tcp".into(),
                    String::new(),
                    String::new(),
                ));
                let id = tracked.id.clone();
                relay_inbound(
                    direct.as_ref(),
                    client.stream,
                    client.slot,
                    &target,
                    counters.clone(),
                    tracked,
                )
                .unwrap();
                send.send(id).unwrap();
            })
            .unwrap();
        let timeout = Duration::from_secs(3);
        let connect = || {
            let client = TcpStream::connect(addr).unwrap();
            let id = received.recv_timeout(timeout).unwrap();
            let server = origin.accept().unwrap().0;
            for peer in [&client, &server] {
                peer.set_read_timeout(Some(timeout)).unwrap();
            }
            (id, client, server)
        };
        let (first, _a, _b) = connect();
        let (second, mut client, mut server) = connect();
        client.write_all(b"abc").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"abc");
        assert_eq!(listener.active(), 2);
        assert_eq!(tracker.active_count(), 2);
        let _third = TcpStream::connect(addr).unwrap();
        assert!(matches!(
            received.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(tracker.close_connection(&first));
        let third = received.recv_timeout(timeout).unwrap();
        assert!(tracker.get(&second).is_some());
        server.write_all(b"response").unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"response");
        assert!(tracker.close_connection(&third));
        let start = Instant::now();
        while listener.active() != 0 && start.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(listener.active(), 0);
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.route_totals(), (3, 8, 0, 0));
    }

    #[test]
    fn protocol_errors_are_not_hidden_by_connection_keywords() {
        for kind in [
            ErrorKind::InvalidData,
            ErrorKind::UnexpectedEof,
            ErrorKind::Other,
        ] {
            assert!(!is_relay_teardown(&Error::new(
                kind,
                "invalid connection record after reset"
            )));
        }
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
        ] {
            assert!(is_relay_teardown(&Error::new(kind, "本地化的系统错误")));
        }
    }
}
