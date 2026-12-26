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
        feature = "wireguard",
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
    feature = "wireguard",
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
