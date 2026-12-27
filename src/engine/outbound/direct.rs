//! DIRECT outbound: connect straight to the target.
//!
//! TCP uses the common bidirectional relay. Each UDP association gets a
//! connected socket per destination. Nonblocking sinks can share a reader.

#[cfg(any(unix, windows))]
mod replies;

use super::udp_sessions::{SessionSink, UdpSession, UdpSessions};
use crate::common::socket::{ConnectedTcp, DialContext};
use crate::common::stream::BoxStream;
use crate::common::{CancellationToken, datagram};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a DIRECT UDP session may stay silent before it folds.
const DIRECT_UDP_SESSION_IDLE: Duration = Duration::from_secs(120);
/// Read timeout of the session reader between liveness checks.
const DIRECT_UDP_POLL: Duration = Duration::from_millis(500);
const READER_NAME: &str = "corduit-direct-udp";

pub struct DirectOutbound {
    config: OutboundConfig,
    dial: DialContext,
    udp_sessions: UdpSessions<DirectUdpSession>,
    #[cfg(any(unix, windows))]
    readers: replies::Pool,
}

impl OutboundProxy for DirectOutbound {
    fn connect(&self) -> Result<()> {
        // Direct outbound doesn't need to maintain persistent connections
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        self.udp_sessions.disconnect();
        #[cfg(any(unix, windows))]
        self.readers.wake();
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

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        super::udp_sessions::validate(target, data.len())?;
        let timeout = Duration::from_secs(5);

        let start = Instant::now();
        let socket = self.connect_udp(target, timeout, timeout)?;
        let remaining = timeout
            .checked_sub(start.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| Error::network("UDP setup timed out"))?;
        socket.set_read_timeout(Some(remaining))?;
        datagram::send(&socket, data)?;
        datagram::recv(&socket, timeout.saturating_sub(start.elapsed()))
            .map(|packet| packet.to_vec())
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    Error::network_with_source("UDP response timeout", e)
                } else {
                    Error::network_io("Failed to exchange UDP packet", e)
                }
            })
    }

    #[cfg(any(unix, windows))]
    fn try_udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        let Some(session) = self.udp_sessions.try_existing(sink, target) else {
            return Ok(false);
        };
        self.dial.ensure_active()?;
        session.try_send(data)
    }

    /// Session-based submission; replies stream back through `sink`.
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        #[cfg(any(unix, windows))]
        if sink.nonblocking {
            super::udp_sessions::validate(target, data.len())?;
            let session = self.udp_sessions.get_or_schedule(
                sink,
                target,
                |sink| Ok((self.open_udp(sink, target)?, ())),
                |session, (), register| self.readers.schedule(session, register),
            )?;
            return session.send(data);
        }
        self.udp_sessions
            .submit(sink, target, data, READER_NAME, |sink| {
                self.open_udp(sink, target)
            })
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let tcp = self
            .dial
            .connect_host(&probe.url.host, probe.url.port, probe.remaining()?)
            .map_err(|e| Error::network_io("Probe connect failed", e))?;
        probe.finish(&tcp)
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::TcpDialer for DirectOutbound {
    fn dial_tcp(&self, cancel: &CancellationToken, target: &TargetAddr) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        Ok(Box::new(self.open_tcp(target)?.stream))
    }
}

impl DirectOutbound {
    pub fn new(config: OutboundConfig) -> Self {
        Self::with_dial(
            config,
            DialContext::current().for_role(crate::common::socket::DnsRole::Direct),
        )
    }

    pub(super) fn with_dial(config: OutboundConfig, dial: DialContext) -> Self {
        Self {
            config,
            dial,
            udp_sessions: UdpSessions::new(),
            #[cfg(any(unix, windows))]
            readers: replies::Pool::default(),
        }
    }

    // The native handoff path reaches this socket without the factory wrapper.
    pub(super) fn open_tcp(&self, target: &TargetAddr) -> Result<ConnectedTcp> {
        let timeout = Duration::from_secs(30);
        let socket = match target {
            TargetAddr::Ip(addr) => {
                self.dial.ensure_active()?;
                crate::common::socket::connect_addr(addr, timeout)
            }
            TargetAddr::Domain(host, port) => self.dial.connect_host_addr(host, *port, timeout),
        }?;
        tracing::debug!("Direct connection to {target} established");
        Ok(socket)
    }

    fn connect_udp(
        &self,
        target: &TargetAddr,
        timeout: Duration,
        poll: Duration,
    ) -> Result<UdpSocket> {
        let connect = |addr: &std::net::SocketAddr| -> std::io::Result<UdpSocket> {
            let socket =
                crate::common::socket::udp_bind_for(([0; 4], 0).into(), poll, Some(addr.ip()))?;
            socket.connect(addr)?;
            Ok(socket)
        };
        match target {
            TargetAddr::Ip(addr) => {
                self.dial.ensure_active()?;
                Ok(connect(addr)?)
            }
            TargetAddr::Domain(domain, port) => {
                let addresses = self.dial.resolve_host(domain, *port, timeout)?;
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

    fn open_udp(&self, sink: SessionSink, target: &TargetAddr) -> Result<DirectUdpSession> {
        let socket = self.connect_udp(target, Duration::from_secs(10), DIRECT_UDP_POLL)?;
        // The reply reader waits for readiness before receiving on these platforms.
        #[cfg(any(unix, windows))]
        socket.set_nonblocking(true)?;
        let target = if sink
            .upgrade()
            .is_some_and(|sink| sink.prefers_ip_reply(target))
        {
            TargetAddr::Ip(socket.peer_addr()?)
        } else {
            target.clone()
        };
        Ok(DirectUdpSession {
            socket,
            sink,
            last_active: parking_lot::Mutex::new(Instant::now()),
            target,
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

impl UdpSession for DirectUdpSession {
    fn read_replies(session: Arc<Self>) {
        while session.sink.active() {
            if !session.receive(datagram::recv(&session.socket, DIRECT_UDP_POLL)) {
                break;
            }
        }
    }

    fn send(&self, data: &[u8]) -> Result<()> {
        if self.try_send(data)? {
            return Ok(());
        }
        #[cfg(any(unix, windows))]
        {
            use crate::common::readiness::{Events, wait};
            let write = Events {
                read: false,
                write: true,
            };
            if wait([&self.socket], [write], DIRECT_UDP_POLL)?[0].write && self.try_send(data)? {
                return Ok(());
            }
        }
        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into())
    }
}

impl DirectUdpSession {
    fn receive_burst(&self, packet: datagram::Datagram) -> std::io::Result<()> {
        let deliver = |packet: &[u8]| {
            let sink = self.sink.upgrade()?;
            *self.last_active.lock() = Instant::now();
            sink.deliver_direct(&self.target, packet);
            Some(())
        };
        if deliver(&packet).is_none() {
            return Ok(());
        }
        #[cfg(any(unix, windows))]
        {
            // Yield the pooled buffer after at most 16 replies. Report errors
            // from the nonblocking reads through the same path as the first.
            let mut packet = packet;
            for _ in 1..16 {
                packet.refill(&self.socket)?;
                if deliver(&packet).is_none() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn receive(&self, first: std::io::Result<datagram::Datagram>) -> bool {
        match first.and_then(|packet| self.receive_burst(packet)) {
            Ok(()) => self.sink.active(),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                self.live()
            }
            Err(e) => {
                tracing::debug!("DIRECT UDP session ended: {e}");
                false
            }
        }
    }

    fn live(&self) -> bool {
        self.sink.active() && self.last_active.lock().elapsed() < DIRECT_UDP_SESSION_IDLE
    }

    fn try_send(&self, data: &[u8]) -> Result<bool> {
        if !self.sink.active() {
            return Err(Error::network("DIRECT UDP association closed"));
        }
        match datagram::send(&self.socket, data) {
            Ok(()) => {
                *self.last_active.lock() = Instant::now();
                Ok(true)
            }
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::socket::HostResolver;
    use crate::engine::connection_tracker::ConnectionTracker;
    use crate::engine::outbound::OutboundManager;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    #[derive(Default)]
    struct Loopback(AtomicUsize);

    impl HostResolver for Loopback {
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            assert_eq!(host, "local.invalid");
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(vec![([127, 0, 0, 1], port).into()])
        }
    }

    fn manager(resolver: Arc<Loopback>) -> OutboundManager {
        let config = nextjson::from_str(
            r#"{"outbounds":[
            {"type":"reject","tag":"deny"}, {"type":"direct","tag":"local"},
            {"type":"selector","tag":"group","outbounds":["deny","local"]}
        ]}"#,
        )
        .unwrap();
        OutboundManager::new_isolated(
            Arc::new(parking_lot::RwLock::new(config)),
            vec![],
            Arc::new(ConnectionTracker::new()),
            DialContext::new(Some(resolver), true),
        )
        .unwrap()
    }

    #[test]
    fn native_dial_and_selection_keep_their_instance_across_reload() {
        let resolver = Arc::new(Loopback::default());
        let first = manager(resolver.clone());
        let other = manager(Arc::default());
        first.set_selector_proxy("group", "local").unwrap();
        first.reload().unwrap();
        assert_eq!(first.get_selector_proxy("group").as_deref(), Some("local"));
        assert_eq!(other.get_selector_proxy("group"), None);
        assert!(first.get_proxy("group").unwrap().supports_udp());
        assert!(!other.get_proxy("group").unwrap().supports_udp());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let target = TargetAddr::Domain("local.invalid".into(), addr.port());
        let proxy = first.get_proxy("local").unwrap();
        let tcp = proxy.as_direct().unwrap().open_tcp(&target).unwrap();
        assert_eq!(tcp.address, addr);
        assert_eq!(tcp.stream.peer_addr().unwrap(), addr);
        assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn nonblocking_submission_only_uses_the_live_mapping_of_its_owner() {
        let manager = manager(Arc::default());
        let proxy = manager.get_proxy("local").unwrap();
        let tracker = manager.connection_tracker();
        let client = || UdpReplySink::with_tracker(tracker.clone(), |_, _| ());
        let sink = client();
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        origin
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let target = TargetAddr::Ip(origin.local_addr().unwrap());
        let send = |s: &Arc<UdpReplySink>| proxy.try_udp_submit(&target, b"warm", s).unwrap();
        assert!(!send(&sink));
        proxy.udp_submit(&target, b"open", &sink).unwrap();
        let mut bytes = [0; 16];
        let (n, first) = origin.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], b"open");
        assert!(!send(&client()));
        assert!(send(&sink));
        let (n, peer) = origin.recv_from(&mut bytes).unwrap();
        assert_eq!(first, peer);
        assert_eq!(&bytes[..n], b"warm");
        assert!(
            proxy
                .try_udp_submit(&target, &vec![0; 65_508], &sink)
                .is_err()
        );
        proxy.disconnect().unwrap();
        assert!(!send(&sink));
        assert_eq!(tracker.route_totals(), (8, 0, 0, 0));
    }

    #[test]
    fn udp_reuses_one_session_and_counts_each_reply_once() {
        let resolver = Arc::new(Loopback::default());
        let manager = manager(resolver.clone());
        manager.set_selector_proxy("group", "local").unwrap();
        let group = manager.get_proxy("group").unwrap();
        let tracker = manager.connection_tracker();
        let gate = Arc::new(parking_lot::Mutex::new(()));
        let held = gate.lock();
        let reader = gate.clone();
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::with_tracker(tracker.clone(), move |addr, bytes| {
            tx.send((addr.clone(), bytes.to_vec())).unwrap();
            if bytes == b"bc" {
                // Hold the reader's socket open for the delayed reply.
                drop(reader.lock());
            }
        });
        let timeout = Duration::from_secs(3);
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        origin.set_read_timeout(Some(timeout)).unwrap();
        let target =
            TargetAddr::Domain("local.invalid".into(), origin.local_addr().unwrap().port());
        assert!(group.udp_submit(&target, &vec![0; 65_528], &sink).is_err());
        assert_eq!(resolver.0.load(Ordering::Relaxed), 0);
        assert_eq!(tracker.route_totals(), (0, 0, 0, 0));
        let submit = |data: &[u8]| {
            group.udp_submit(&target, data, &sink).unwrap();
            let mut packet = [0; 32];
            let (len, peer) = origin.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..len], data);
            peer
        };
        let peer = submit(b"one");
        assert_eq!(submit(b"two"), peer);
        assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
        for reply in [b"a".as_slice(), b"bc"] {
            origin.send_to(reply, peer).unwrap();
            assert_eq!(
                rx.recv_timeout(timeout).unwrap(),
                (target.clone(), reply.to_vec())
            );
        }
        assert_eq!(tracker.route_totals(), (6, 3, 0, 0));
        manager.get_proxy("local").unwrap().disconnect().unwrap();
        origin.send_to(b"late", peer).unwrap();
        let replacement = submit(b"three");
        assert_ne!(replacement, peer);
        drop(held);
        assert_eq!(resolver.0.load(Ordering::Relaxed), 2);
        origin.send_to(b"ok", replacement).unwrap();
        assert_eq!(rx.recv_timeout(timeout).unwrap(), (target, b"ok".to_vec()));
        assert_eq!(tracker.route_totals(), (11, 5, 0, 0));
        drop(sink);
        let proxy = manager.get_proxy("local").unwrap();
        let table = &proxy.as_direct().unwrap().udp_sessions;
        let end = Instant::now() + timeout;
        while table.live() > 0 {
            assert!(
                Instant::now() < end,
                "silent DIRECT UDP reader did not exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
