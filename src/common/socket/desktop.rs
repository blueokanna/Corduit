//! Outbound protection for native desktop TUN capture.
use parking_lot::RwLock;
use socket2::{Domain, Socket, Type};
use std::{io, net::IpAddr};

#[cfg(target_os = "linux")]
type Interface = String;
#[cfg(target_os = "macos")]
type Interface = std::num::NonZeroU32;

static EGRESS: RwLock<Option<[Option<Interface>; 2]>> = RwLock::new(None);
static TRANSITION: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

#[cfg(target_os = "linux")]
fn interface(name: &str) -> io::Result<Interface> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid interface name",
        ));
    }
    Ok(name.into())
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn interface(name: &str) -> io::Result<Interface> {
    let name = std::ffi::CString::new(name)?;
    // SAFETY: if_nametoindex reads the terminated name during this call only.
    Interface::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
        .ok_or_else(io::Error::last_os_error)
}

fn bind(socket: &Socket, interface: &Interface, ipv6: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = ipv6;
        socket.bind_device(Some(interface.as_bytes()))
    }
    #[cfg(target_os = "macos")]
    if ipv6 {
        socket.bind_device_by_index_v6(Some(*interface))
    } else {
        socket.bind_device_by_index_v4(Some(*interface))
    }
}

// Courierust's factory is write-once and has no accessor. Probe both callbacks
// on this thread before capture, including when engine DNS is disabled.
thread_local! {
    static PROBING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn verify_factory() -> io::Result<()> {
    use courierust::courierust_net::outbound;
    super::transport::install();
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let reached = |probe: &dyn Fn()| {
        PROBING.set(true);
        probe();
        !PROBING.replace(false)
    };
    if !reached(&|| {
        let _ = outbound::connect(&local, Some(std::time::Duration::ZERO));
    }) || !reached(&|| {
        let _ = outbound::udp_bind(local, local);
    }) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Courierust outbound sockets bypass TUN protection",
        ));
    }
    Ok(())
}

pub(crate) fn install_egress(
    names: [Option<&str>; 2],
    capture: impl FnOnce([bool; 2]),
) -> io::Result<()> {
    verify_factory()?;
    let interfaces = [
        names[0].map(interface).transpose()?,
        names[1].map(interface).transpose()?,
    ];
    for (i, interface) in interfaces.iter().enumerate() {
        let Some(interface) = interface else { continue };
        let domain = if i == 1 { Domain::IPV6 } else { Domain::IPV4 };
        for kind in [Type::STREAM, Type::DGRAM] {
            bind(&Socket::new(domain, kind, None)?, interface, i == 1)?;
        }
    }
    let _transition = TRANSITION.lock();
    if EGRESS.read().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "TUN egress already installed",
        ));
    }
    capture(interfaces.each_ref().map(Option::is_some));
    *EGRESS.write() = Some(interfaces);
    courierust::courierust_net::outbound::network_changed();
    Ok(())
}

pub(crate) fn clear_egress(release: impl FnOnce()) {
    let _transition = TRANSITION.lock();
    release();
    *EGRESS.write() = None;
    courierust::courierust_net::outbound::network_changed();
}

pub(super) fn apply_outbound_interface(socket: &Socket, destination: IpAddr) -> io::Result<()> {
    let peer = destination.to_canonical();
    if peer.is_loopback() {
        if PROBING.replace(false) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        return Ok(());
    }
    let state = EGRESS.read();
    let Some(interfaces) = &*state else {
        return Ok(());
    };
    let interface = interfaces[usize::from(peer.is_ipv6())]
        .as_ref()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "No physical TUN egress for address family",
            )
        })?;
    // A mapped UDP peer uses the IPv4 route but an AF_INET6 socket on Darwin.
    bind(socket, interface, destination.is_ipv6())
}

#[cfg(test)]
mod tests {
    use super::*;
    use courierust::courierust_net::outbound;
    use std::net::{SocketAddr, TcpListener, UdpSocket};
    use std::time::Duration;

    #[test]
    fn courierust_probe_leaves_mapped_loopback_usable() {
        verify_factory().unwrap();
        let timeout = Duration::from_secs(2);
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let mapped = |port| SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), port);
        let peer = mapped(tcp.local_addr().unwrap().port());
        let stream = outbound::connect(&peer, Some(timeout)).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), tcp.local_addr().unwrap());
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(timeout)).unwrap();
        let peer = mapped(udp.local_addr().unwrap().port());
        let client = outbound::udp_bind("0.0.0.0:0".parse().unwrap(), peer).unwrap();
        client.send_to(b"ok", peer).unwrap();
        let mut buf = [0; 2];
        assert_eq!(udp.recv_from(&mut buf).unwrap().0, 2);
        assert_eq!(&buf, b"ok");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_bound_loopback_supports_both_socket_families() {
        let lo = interface("lo0").unwrap();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(address).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let peer = receiver.local_addr().unwrap();
            let domain = if peer.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            };
            let socket = Socket::new(domain, Type::DGRAM, None).unwrap();
            bind(&socket, &lo, peer.is_ipv6()).unwrap();
            socket.send_to(b"x", &peer.into()).unwrap();
            assert_eq!(receiver.recv_from(&mut [0]).unwrap().0, 1);
        }
    }
}
