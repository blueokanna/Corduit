//! Establish the remote stream before giving either side to the relay.

use super::{OutboundProxy, TargetAddr};
use crate::common::CancellationToken;
use crate::common::stream::{BoxStream, PrefixObserver, SharedStream, SyncStream, guard_relay};
use crate::engine::connection_tracker::{
    ConnectionHandle, ConnectionTracker, TrackedConnection, cancellation_for,
};
use crate::engine::error::{Error, Result};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// A synchronous stream handshake. The returned stream starts at the first
/// application byte, including any data buffered while reading a proxy reply.
/// Dialers never receive the inbound or traffic counters.
pub trait TcpDialer: Send + Sync {
    fn dial_tcp(&self, cancel: &CancellationToken, target: &TargetAddr) -> Result<BoxStream>;

    /// Only a dialer that reaches the final endpoint may expose its IP.
    /// A relay chain's socket can point to an intermediate hop instead.
    fn peer_is_destination(&self) -> bool {
        false
    }
}

/// A handshake that wraps the stream supplied by the previous hop. Implementations
/// must not dial the configured server or resolve the next destination locally.
pub trait StreamHandshake: Send + Sync {
    /// Reject incompatible destinations before any connection in the chain is opened.
    fn accepts_target(&self, _target: &TargetAddr) -> bool {
        true
    }

    fn tunnel_over(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream>;
}

/// Entry handshakes share the socket registered for cancellation throughout
/// the chain. Duplicating its OS handle would detach pending Windows reads.
pub(super) trait SocketHandshake: Send + Sync {
    fn handshake_socket(
        &self,
        socket: crate::common::shared_socket::SharedTcpStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream>;
}

pub(super) enum RelayHandshake<'a> {
    Entry(&'a dyn RelayEntry),
    Socket(&'a dyn SocketHandshake),
    Stream(&'a dyn StreamHandshake),
}

/// A transport that establishes its own connection to the first proxy.
/// The deadline covers setup only. The returned stream carries the next handshake.
pub trait RelayEntry: Send + Sync {
    /// Whether a standalone dial returns an IP socket inside a tunnel.
    fn returns_ip_channel(&self) -> bool {
        false
    }

    /// Check a later proxy endpoint without resolving it on the local host.
    fn accepts_next_hop(&self, _next: &TargetAddr) -> bool {
        true
    }

    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream>;
}

impl<T: RelayEntry> TcpDialer for T {
    fn peer_is_destination(&self) -> bool {
        self.returns_ip_channel()
    }

    fn dial_tcp(&self, cancel: &CancellationToken, target: &TargetAddr) -> Result<BoxStream> {
        check_cancelled(cancel)?;
        let stream = self.dial_entry(cancel, target, Instant::now() + Duration::from_secs(30))?;
        check_cancelled(cancel)?;
        Ok(stream)
    }
}

#[cfg(feature = "quic")]
pub(super) fn quic_setup_error(error: crate::protocol::quic::QuicError) -> Error {
    use crate::protocol::quic::QuicError;
    match error {
        QuicError::Certificate(_) | QuicError::Tls(_) => Error::Tls {
            message: error.to_string(),
            source: Some(Box::new(error)),
        },
        QuicError::InvalidConfig(_) => Error::config(error.to_string()),
        QuicError::Protocol(_) | QuicError::DatagramTooLarge | QuicError::ClosedByPeer { .. } => {
            Error::protocol(error.to_string())
        }
        _ => Error::network(error.to_string()),
    }
}

pub(super) fn check_cancelled(cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(Error::network("relay cancelled"));
    }
    Ok(())
}

pub(super) fn dial(
    dialer: &dyn TcpDialer,
    cancel: &CancellationToken,
    target: &TargetAddr,
    connection: Option<&TrackedConnection>,
) -> Result<BoxStream> {
    check_cancelled(cancel)?;
    let stream = dialer.dial_tcp(cancel, target)?;
    check_cancelled(cancel)?;
    if let Some(tracked) = connection
        && let Some(peer) = guard_relay(|| {
            Ok(if dialer.peer_is_destination() {
                stream.peer_addr()
            } else {
                None
            })
        })?
    {
        tracked.set_destination_ip(Some(peer.ip().to_string()));
    }
    Ok(stream)
}

pub(super) fn relay(
    dialer: &dyn TcpDialer,
    inbound: BoxStream,
    target: &TargetAddr,
    connection: Option<Arc<TrackedConnection>>,
    default_tracker: impl FnOnce() -> Arc<ConnectionTracker>,
    direct: bool,
) -> Result<()> {
    let cancel = cancellation_for(connection.as_ref());
    let upstream = dial(dialer, &cancel, target, connection.as_deref())?;
    relay_opened(
        inbound,
        upstream,
        connection,
        cancel,
        default_tracker,
        direct,
        Default::default(),
    )
}

pub(super) fn relay_opened(
    inbound: BoxStream,
    upstream: BoxStream,
    connection: Option<Arc<TrackedConnection>>,
    cancel: CancellationToken,
    default_tracker: impl FnOnce() -> Arc<ConnectionTracker>,
    direct: bool,
    prefixes: [PrefixObserver; 2],
) -> Result<()> {
    let tracker = connection
        .as_ref()
        .map_or_else(default_tracker, |c| c.tracker());
    // The first read can commit application data. Never retry after this point.
    relay_classified(
        inbound, upstream, tracker, connection, cancel, direct, prefixes,
    )
}

type Reply = fn(&TcpStream, std::result::Result<Option<SocketAddr>, &Error>) -> Result<()>;

// Shared with the caller until the relay returns. Only a failure *before* the
// relay took ownership may send a failure response on this stream.
struct PendingClient {
    socket: TcpStream,
    replied: AtomicBool,
    reply: Reply,
}

struct ClientStream(Arc<PendingClient>);

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.on_relay_ready()?;
        (&self.0.socket).read(buf)
    }
}
impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.on_relay_ready()?;
        (&self.0.socket).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&self.0.socket).flush()
    }
}
impl SyncStream for ClientStream {
    fn relay_socket(&self) -> Option<&TcpStream> {
        self.0
            .replied
            .load(Ordering::Acquire)
            .then_some(&self.0.socket)
    }

    fn on_relay_ready(&mut self) -> io::Result<()> {
        if !self.0.replied.load(Ordering::Acquire) {
            self.0.replied.store(true, Ordering::Release);
            (self.0.reply)(&self.0.socket, Ok(None)).map_err(io::Error::other)?;
        }
        Ok(())
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        SyncStream::shutdown(&self.0.socket, how)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.0.socket.peer_addr().ok()
    }
    fn enable_tcp_keepalive(&self) {
        self.0.socket.enable_tcp_keepalive()
    }
    fn shared_handle(&self) -> Option<SharedStream> {
        if self.0.replied.load(Ordering::Acquire) {
            self.0.socket.shared_handle()
        } else {
            None
        }
    }
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.0.socket.set_read_timeout(timeout)
    }
    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.0.socket.set_write_timeout(timeout)
    }
}

pub(crate) fn relay_inbound(
    outbound: &dyn OutboundProxy,
    accepted: crate::common::listener::Accepted,
    target: &TargetAddr,
    tracker: Arc<ConnectionTracker>,
    tracked: Arc<TrackedConnection>,
    reply: Option<Reply>,
) -> Result<()> {
    let client = accepted.stream;
    let slot = accepted.slot;
    let token = tracked.cancellation_token();
    let _lifetime = (
        ConnectionHandle::new(tracker.clone(), tracked.clone()),
        slot.cancel_session(token.clone()),
        slot,
    );
    #[cfg(any(unix, windows))]
    if let Some(direct) = outbound.as_direct() {
        let opened = check_cancelled(&token)
            .and_then(|()| direct.open_tcp(target))
            .and_then(|server| check_cancelled(&token).map(|()| server));
        if let Some(reply) = reply {
            reply(
                &client,
                opened.as_ref().map(|dial| dial.stream.local_addr().ok()),
            )?;
        }
        let mut dial = opened?;
        // Some systems translate a wildcard destination into a local address.
        // Keep an unknown peer ineligible for receive queue tuning.
        if dial.address.ip().to_canonical().is_unspecified()
            && let Ok(peer) = dial.stream.peer_addr()
        {
            dial.address = peer;
        }
        if !dial.address.ip().to_canonical().is_unspecified() {
            tracked.set_destination_ip(Some(dial.address.ip().to_string()));
        }
        // The dialer already applied the outbound keepalive policy.
        crate::common::socket::enable_tcp_keepalive(&client);
        let inbound = crate::common::socket::ConnectedTcp {
            stream: client,
            address: accepted.peer,
        };
        return crate::common::stream::handoff_tcp(
            [inbound, dial],
            token,
            accounting(tracker.clone(), Some(tracked), true),
            tracker.tcp_idle_timeout(),
            _lifetime,
        )
        .map_err(|e| Error::network_io("DIRECT relay failed", e));
    }
    #[cfg(any(unix, windows))]
    if matches!(outbound.tcp_hop(), Some(super::TcpHop::Shadowsocks(_)))
        && let Some(dialer) = outbound.tcp_dialer()
    {
        let opened = dial(dialer, &token, target, Some(&tracked));
        if let Some(reply) = reply {
            reply(&client, opened.as_ref().map(|_| None))?;
        }
        let server = opened?;
        if guard_relay(|| Ok(server.relay_socket().is_some()))? {
            let idle = tracker.tcp_idle_timeout();
            return crate::common::stream::handoff_framed(
                [Box::new(client), server],
                token,
                accounting(tracker, Some(tracked), false),
                idle,
                _lifetime,
            )
            .map_err(|e| Error::network_io("Shadowsocks relay failed", e));
        }
        return relay_classified(
            Box::new(client),
            server,
            tracker,
            Some(tracked),
            token,
            false,
            Default::default(),
        );
    }
    let Some(reply) = reply else {
        return outbound.relay_tcp_with_connection(Box::new(client), target.clone(), Some(tracked));
    };
    let pending = Arc::new(PendingClient {
        socket: client,
        reply,
        replied: AtomicBool::new(false),
    });
    let result = outbound.relay_tcp_with_connection(
        Box::new(ClientStream(pending.clone())),
        target.clone(),
        Some(tracked),
    );
    if !pending.replied.load(Ordering::Acquire) {
        let error = result
            .err()
            .unwrap_or_else(|| Error::protocol("Outbound closed before relay"));
        reply(&pending.socket, Err(&error))?;
        return Err(error);
    }
    result
}

/// Bidirectional relay between two owned streams with traffic statistics and
/// optional connection tracking.
///
/// `a` is the client side and `b` the upstream. The [relay](crate::common::stream::relay_with)
/// chooses the I/O strategy and propagates half-closes in both directions.
pub fn relay_bidirectional_with_connection(
    a: BoxStream,
    b: BoxStream,
    tracker: Arc<ConnectionTracker>,
    connection: Option<Arc<TrackedConnection>>,
    token: CancellationToken,
) -> Result<()> {
    relay_classified(a, b, tracker, connection, token, false, Default::default())
}

fn relay_classified(
    mut a: BoxStream,
    b: BoxStream,
    tracker: Arc<ConnectionTracker>,
    connection: Option<Arc<TrackedConnection>>,
    token: CancellationToken,
    direct: bool,
    prefixes: [PrefixObserver; 2],
) -> Result<()> {
    check_cancelled(&token)?;
    guard_relay(|| a.on_relay_ready())?;
    if direct
        && let Some(tracked) = &connection
        && let Some(peer) = guard_relay(|| Ok(b.peer_addr()))?
    {
        tracked.set_destination_ip(Some(peer.ip().to_string()));
    }
    let idle_timeout = tracker.tcp_idle_timeout();
    let accounting = accounting(tracker, connection, direct);
    match crate::common::stream::relay_with_idle_timeout(
        a,
        b,
        token.clone(),
        accounting,
        idle_timeout,
        prefixes,
    ) {
        Ok(_) => Ok(()),
        Err(_) if token.is_cancelled() => Err(Error::network("relay cancelled")),
        Err(error) if is_relay_teardown(&error) => Ok(()),
        Err(error) => Err(Error::network_io("TCP relay failed", error)),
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
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[derive(Default)]
    struct Stub {
        attempts: AtomicUsize,
        upstream: Mutex<Option<TcpStream>>,
        cancel_on_success: bool,
        destination_peer: bool,
    }

    impl TcpDialer for Stub {
        fn peer_is_destination(&self) -> bool {
            self.destination_peer
        }

        fn dial_tcp(&self, cancel: &CancellationToken, _: &TargetAddr) -> Result<BoxStream> {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            let stream = self
                .upstream
                .lock()
                .take()
                .ok_or_else(|| Error::network("dial failed"))?;
            if self.cancel_on_success {
                cancel.cancel();
            }
            Ok(Box::new(stream))
        }
    }

    impl OutboundProxy for Stub {
        fn connect(&self) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            Ok(())
        }
        fn tag(&self) -> &str {
            "stub"
        }
        fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
            Some(self)
        }
        fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
            unreachable!()
        }
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        for stream in [&client, &server] {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        (client, server)
    }

    fn track(tracker: &ConnectionTracker) -> Arc<TrackedConnection> {
        tracker.track(TrackedConnection::new(
            "client".into(),
            "stub".into(),
            "target.invalid".into(),
            80,
            "test".into(),
            "tcp".into(),
            String::new(),
            String::new(),
        ))
    }

    #[test]
    fn failed_dial_and_cancellation_leave_inbound_unread() {
        for (before, during) in [(false, false), (true, false), (false, true)] {
            let (mut client, mut inbound) = pair();
            client.write_all(b"pending request").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let tracker = ConnectionTracker::new();
            let tracked = track(&tracker);
            if before {
                tracked.cancellation_token().cancel();
            }
            let stub = Stub {
                upstream: Mutex::new(during.then(|| pair().0)),
                cancel_on_success: during,
                destination_peer: true,
                ..Default::default()
            };
            let proxy: &dyn OutboundProxy = &stub;
            let result = proxy.relay_tcp_with_connection(
                Box::new(inbound.try_clone().unwrap()),
                TargetAddr::Domain("target.invalid".into(), 80),
                Some(tracked.clone()),
            );
            assert!(result.is_err());
            assert_eq!(stub.attempts.load(Ordering::Relaxed), usize::from(!before));
            let mut unread = Vec::new();
            inbound.read_to_end(&mut unread).unwrap();
            assert_eq!(unread, b"pending request");
            assert_eq!((tracked.get_upload(), tracked.get_download()), (0, 0));
            assert!(tracked.destination_ip().is_none());
            assert_eq!(tracker.route_totals(), (0, 0, 0, 0));
        }
    }

    #[test]
    fn metered_tunnel_records_the_final_peer_without_charging_direct_traffic() {
        use crate::engine::outbound::{GroupOutbound, metered::MeteredOutbound};
        for strategy in [None, Some("selector"), Some("fallback")] {
            let (mut client, inbound) = pair();
            let (upstream, mut server) = pair();
            let tracker = Arc::new(ConnectionTracker::new());
            let tracked = track(&tracker);
            let leaf: Arc<dyn OutboundProxy> = Arc::new(MeteredOutbound::new(
                Arc::new(Stub {
                    upstream: Mutex::new(Some(upstream)),
                    destination_peer: true,
                    ..Default::default()
                }),
                false,
                tracker.clone(),
                crate::common::socket::DialContext::new(None, false),
            ));
            let outbound: Arc<dyn OutboundProxy> = if let Some(strategy) = strategy {
                let config = nextjson::from_str(&format!(
                    r#"{{"type":"{strategy}","tag":"pool","outbounds":["stub"]}}"#
                ))
                .unwrap();
                let registry = crate::engine::outbound::ProxyRegistry::default();
                registry.write().insert("stub".into(), leaf);
                Arc::new(GroupOutbound::new(config, registry).unwrap())
            } else {
                leaf
            };
            client.write_all(b"ask").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            server.write_all(b"reply").unwrap();
            server.shutdown(Shutdown::Write).unwrap();
            outbound
                .relay_tcp_with_connection(
                    Box::new(inbound),
                    TargetAddr::Domain("target.invalid".into(), 80),
                    Some(tracked.clone()),
                )
                .unwrap();
            assert_eq!(tracked.destination_ip().as_deref(), Some("127.0.0.1"));
            assert_eq!((tracked.get_upload(), tracked.get_download()), (3, 5));
            assert_eq!(tracker.route_totals(), (0, 0, 3, 5));
        }
    }

    #[test]
    fn tracked_relay_dials_once_and_keeps_downlink_after_client_half_close() {
        let (mut client, inbound) = pair();
        let (upstream, mut server) = pair();
        let stub = Stub {
            upstream: Mutex::new(Some(upstream)),
            ..Default::default()
        };
        let tracker = ConnectionTracker::new();
        let tracked = track(&tracker);
        let proxy: &dyn OutboundProxy = &stub;
        let connection = tracked.clone();
        std::thread::scope(move |scope| {
            let relay = scope.spawn(move || {
                proxy.relay_tcp_with_connection(
                    Box::new(inbound),
                    TargetAddr::Domain("target.invalid".into(), 80),
                    Some(connection),
                )
            });
            client.write_all(b"ask").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut received = Vec::new();
            server.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"ask");
            server.write_all(b"reply").unwrap();
            server.shutdown(Shutdown::Write).unwrap();
            received.clear();
            client.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"reply");
            relay.join().unwrap().unwrap();
        });
        assert_eq!(stub.attempts.load(Ordering::Relaxed), 1);
        assert_eq!((tracked.get_upload(), tracked.get_download()), (3, 5));
        assert_eq!(tracker.route_totals(), (0, 0, 3, 5));
        assert!(tracked.destination_ip().is_none());
    }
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
                    client,
                    &target,
                    counters.clone(),
                    tracked,
                    None,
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
        assert_eq!(
            tracker.get(&second).unwrap().destination_ip().as_deref(),
            Some("127.0.0.1")
        );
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
