//! Wait for socket input, a producer or a protocol timer in one driver thread.
use std::io;
use std::net::UdpSocket;
#[cfg(any(unix, windows))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(any(unix, windows))]
use super::readiness::{Events, wait};

#[cfg(any(unix, windows))]
const READ: Events = Events {
    read: true,
    write: false,
};

// The connected loopback socket carries a one-byte signal, never tunnel data.
// The outer socket retains its read timeout if a signal socket cannot be opened.
#[derive(Default)]
pub(crate) struct DriverWake {
    #[cfg(any(unix, windows))]
    socket: Option<UdpSocket>,
    #[cfg(any(unix, windows))]
    armed: AtomicBool,
}

impl DriverWake {
    pub(crate) fn new() -> Self {
        #[cfg(any(unix, windows))]
        fn open() -> io::Result<UdpSocket> {
            let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
            socket.connect(socket.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        }
        Self {
            #[cfg(any(unix, windows))]
            socket: open().ok(),
            #[cfg(any(unix, windows))]
            armed: AtomicBool::new(false),
        }
    }

    /// Called with the protocol state locked, after draining outbound work.
    /// Only the first producer after this point needs to interrupt the wait.
    pub(crate) fn arm(&self, delay: Duration, fallback: Duration) -> Duration {
        if delay.is_zero() {
            return delay;
        }
        #[cfg(any(unix, windows))]
        if self.socket.is_some() {
            self.armed.store(true, Ordering::Release);
            return delay;
        }
        fallback
    }

    pub(crate) fn notify(&self) {
        #[cfg(any(unix, windows))]
        if let Some(socket) = &self.socket
            && self.armed.swap(false, Ordering::AcqRel)
        {
            let _ = socket.send(&[1]);
        }
    }

    /// Arm before inspecting a queue. A producer either observes the
    /// arm or its earlier publication is visible to the following queue check.
    #[cfg(feature = "tailscale")]
    pub(crate) fn arm_queue(&self) {
        #[cfg(any(unix, windows))]
        if self.socket.is_some() {
            self.armed.swap(true, Ordering::AcqRel);
        }
    }

    #[cfg(feature = "tailscale")]
    pub(crate) fn disarm(&self) {
        #[cfg(any(unix, windows))]
        self.armed.store(false, Ordering::Release);
    }

    /// Only an armed reader may sleep. Once TLS has made a socket read or a
    /// producer has published work, further reads in this turn only drain
    /// ready input. If loopback is unavailable the socket retains its timeout.
    #[cfg(all(feature = "tailscale", any(unix, windows)))]
    pub(crate) fn queued_tcp_readable(
        &self,
        socket: &std::net::TcpStream,
        timeout: Duration,
    ) -> io::Result<bool> {
        let delay = if self.armed.load(Ordering::Acquire) {
            timeout
        } else {
            Duration::ZERO
        };
        self.wait_socket(&socket2::SockRef::from(socket), delay)
    }

    /// Append both transports and stack producers to the driver's reusable
    /// set of service sockets. Only consume notifications, never network data.
    #[cfg(all(feature = "tailscale", any(unix, windows)))]
    pub(crate) fn wait_datagrams(
        set: &mut super::readiness::PollSet,
        v4: &UdpSocket,
        v6: Option<&UdpSocket>,
        signals: [Option<&Self>; 2],
        delay: Duration,
    ) -> io::Result<[bool; 2]> {
        let first = set.watch(v4, READ);
        let second = v6.and_then(|s| set.watch(s, READ));
        let sockets = signals.map(|s| s.and_then(|w| w.socket.as_ref()));
        let indices = sockets.map(|s| s.and_then(|s| set.watch(s, READ)));
        let result = set.poll(delay);
        for signal in signals.into_iter().flatten() {
            signal.disarm();
        }
        result?;
        for (socket, index) in sockets.into_iter().zip(indices) {
            if let Some(socket) = socket.filter(|_| set.ready(index).read) {
                let _ = socket.recv(&mut [0]);
            }
        }
        Ok([set.ready(first).read, set.ready(second).read])
    }

    #[cfg(any(unix, windows))]
    fn wait_socket(&self, transport: &socket2::Socket, delay: Duration) -> io::Result<bool> {
        if let Some(signal) = &self.socket {
            let events = wait(
                [transport, &socket2::SockRef::from(signal)],
                [READ; 2],
                delay,
            );
            self.armed.store(false, Ordering::Release);
            return match events {
                Ok([network, wake]) => {
                    if wake.read {
                        let _ = signal.recv(&mut [0]);
                    }
                    Ok(network.read)
                }
                Err(e) if transient(&e) => Ok(false),
                Err(e) => Err(e),
            };
        }
        Ok(true)
    }

    #[cfg(feature = "tls-mitm")]
    pub(crate) fn tcp_readable(
        &self,
        socket: &std::net::TcpStream,
        delay: Duration,
    ) -> io::Result<bool> {
        #[cfg(any(unix, windows))]
        if self.socket.is_some() {
            return self.wait_socket(&socket2::SockRef::from(socket), delay);
        }
        // The TLS record reader can resume a partial record after a timeout.
        socket.set_read_timeout(Some(delay))?;
        Ok(true)
    }

    #[cfg(all(feature = "ip-tunnel", any(unix, windows)))]
    pub(crate) fn stream_readable(
        &self,
        source: &super::stream::PollSource,
        delay: Duration,
    ) -> io::Result<bool> {
        self.wait_socket(&socket2::SockRef::from(source.0.as_ref()), delay)
    }

    #[cfg(any(
        test,
        feature = "quic",
        feature = "ip-tunnel",
        feature = "ikev2",
        feature = "tailscale"
    ))]
    pub(crate) fn readable(&self, transport: &UdpSocket, delay: Duration) -> io::Result<bool> {
        #[cfg(any(unix, windows))]
        if self.socket.is_some() {
            return self.wait_socket(&socket2::SockRef::from(transport), delay);
        }
        if delay.is_zero() {
            queued(transport)
        } else {
            Ok(true)
        }
    }

    /// Collect readiness for up to 16 nonblocking UDP paths and the producer.
    #[cfg(all(feature = "ip-tunnel", any(unix, windows)))]
    pub(crate) fn readable_paths<'a>(
        &self,
        poll: &mut super::readiness::PollSet,
        sockets: impl Iterator<Item = &'a UdpSocket>,
        delay: Duration,
    ) -> io::Result<u16> {
        poll.clear();
        let mut paths = [None; 16];
        for (slot, socket) in paths.iter_mut().zip(sockets) {
            *slot = poll.watch(socket, READ);
        }
        let wake = self
            .socket
            .as_ref()
            .and_then(|socket| poll.watch(socket, READ));
        let result = poll.poll(delay);
        self.armed.store(false, Ordering::Release);
        match result {
            Ok(()) => (),
            Err(error) if transient(&error) => return Ok(0),
            Err(error) => return Err(error),
        }
        if poll.ready(wake).read
            && let Some(socket) = &self.socket
        {
            let _ = socket.recv(&mut [0]);
        }
        Ok(paths.into_iter().enumerate().fold(0, |ready, (i, socket)| {
            ready | (u16::from(poll.ready(socket).read) << i)
        }))
    }

    /// Wait until either the UDP transport or an optional raw protocol socket
    /// is readable. Returns `(udp_ready, raw_ready)`.
    #[cfg(feature = "ikev2")]
    pub(crate) fn readable_pair(
        &self,
        transport: &UdpSocket,
        raw: Option<&socket2::Socket>,
        delay: Duration,
    ) -> io::Result<(bool, bool)> {
        #[cfg(any(unix, windows))]
        {
            let Some(raw) = raw else {
                return self.readable(transport, delay).map(|ready| (ready, false));
            };
            let mut set = super::readiness::PollSet::default();
            let udp_index = set.watch(transport, READ);
            let raw_index = set.watch(raw, READ);
            let signal_index = self
                .socket
                .as_ref()
                .and_then(|signal| set.watch(signal, READ));
            match set.poll(delay) {
                Ok(()) => {}
                Err(err) if transient(&err) => return Ok((false, false)),
                Err(err) => return Err(err),
            }
            if let Some(index) = signal_index
                && set.ready(Some(index)).read
                && let Some(signal) = &self.socket
            {
                let _ = signal.recv(&mut [0]);
            }
            self.armed.store(false, Ordering::Release);
            Ok((
                udp_index.is_some_and(|index| set.ready(Some(index)).read),
                raw_index.is_some_and(|index| set.ready(Some(index)).read),
            ))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = raw;
            self.readable(transport, delay).map(|ready| (ready, false))
        }
    }
}

pub(crate) fn transient(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

#[cfg(any(
    test,
    feature = "quic",
    feature = "ip-tunnel",
    feature = "ikev2",
    feature = "tailscale"
))]
pub(crate) fn queued(socket: &UdpSocket) -> io::Result<bool> {
    #[cfg(any(unix, windows))]
    match wait([socket], [READ], Duration::ZERO) {
        Ok([ready]) => Ok(ready.read),
        Err(e) if transient(&e) => Ok(false),
        Err(e) => Err(e),
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        Ok(false)
    }
}

#[cfg(all(test, any(unix, windows)))]
#[test]
fn coalesces_writes_and_preserves_simultaneous_network_input() {
    let signal = DriverWake::new();
    let wake = signal.socket.as_ref().unwrap();
    let transport = UdpSocket::bind("127.0.0.1:0").unwrap();
    transport.connect(transport.local_addr().unwrap()).unwrap();
    transport.set_nonblocking(true).unwrap();
    let delay = Duration::from_secs(1);
    let fallback = Duration::from_millis(5);
    // A successful loopback send can precede read readiness. Establish the
    // inputs to each poll without consuming either datagram.
    let ready = |socket: &UdpSocket| assert!(wait([socket], [READ], delay).unwrap()[0].read);
    assert_eq!(signal.arm(delay, fallback), delay);
    for _ in 0..16 {
        signal.notify();
    }
    ready(wake);
    assert!(!signal.readable(&transport, delay).unwrap());
    assert!(!queued(wake).unwrap());
    signal.arm(delay, fallback);
    transport.send(b"x").unwrap();
    signal.notify();
    ready(&transport);
    ready(wake);
    assert!(signal.readable(&transport, delay).unwrap());
    let mut byte = [0];
    assert_eq!(transport.recv(&mut byte).unwrap(), 1);
    assert_eq!(byte, *b"x");
    assert!(!queued(wake).unwrap());
    assert_eq!(signal.arm(Duration::ZERO, fallback), Duration::ZERO);
    assert_eq!(DriverWake::default().arm(delay, fallback), fallback);
}

#[cfg(all(test, feature = "tailscale", any(unix, windows)))]
#[test]
fn derp_dual_stack_wait_keeps_both_inputs_and_coalesces_producers() {
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    let signals = [DriverWake::new(), DriverWake::new()];
    let mut set = super::readiness::PollSet::default();
    let delay = Duration::from_secs(2);
    for signal in &signals {
        signal.arm_queue();
        for _ in 0..64 {
            signal.notify();
        }
        assert!(wait([signal.socket.as_ref().unwrap()], [READ], delay).unwrap()[0].read);
    }
    for socket in [&v4, &v6] {
        socket
            .send_to(b"udp", socket.local_addr().unwrap())
            .unwrap();
        assert!(wait([socket], [READ], delay).unwrap()[0].read);
    }
    let both = signals.each_ref().map(Some);
    assert_eq!(
        DriverWake::wait_datagrams(&mut set, &v4, Some(&v6), both, delay).unwrap(),
        [true, true]
    );
    for signal in &signals {
        assert!(!queued(signal.socket.as_ref().unwrap()).unwrap());
        assert!(!signal.armed.load(Ordering::Acquire));
    }
    for socket in [&v4, &v6] {
        assert_eq!(socket.recv_from(&mut [0; 3]).unwrap().0, 3);
    }
    set.clear();
    signals[1].arm_queue();
    signals[1].notify();
    assert_eq!(
        DriverWake::wait_datagrams(&mut set, &v4, None, [None, both[1]], delay).unwrap(),
        [false, false]
    );
    assert!(!queued(signals[1].socket.as_ref().unwrap()).unwrap());
    set.clear();
    v4.send_to(b"fallback", v4.local_addr().unwrap()).unwrap();
    let fallback = DriverWake::default();
    fallback.arm_queue();
    assert_eq!(
        DriverWake::wait_datagrams(&mut set, &v4, None, [Some(&fallback), None], delay).unwrap(),
        [true, false]
    );
}
