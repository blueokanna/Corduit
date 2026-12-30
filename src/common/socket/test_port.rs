use std::io;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

/// Spread reservations below the usual ephemeral range to avoid retrying a
/// contiguous range excluded for either transport.
pub(crate) fn reserve_test_port<T>(mut bind: impl FnMut(u16) -> io::Result<T>) -> T {
    static OFFSET: AtomicU32 = AtomicU32::new(0);
    for _ in 0..32 {
        let slot = std::process::id().wrapping_add(OFFSET.fetch_add(509, Ordering::Relaxed));
        let port = 16_384 + (slot % 16_384) as u16;
        match bind(port) {
            Ok(bound) => return bound,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) => {}
            Err(e) => panic!("cannot reserve loopback port {port}: {e}"),
        }
    }
    panic!("no available loopback port")
}

pub(crate) fn reserve_tcp_udp() -> (u16, (TcpListener, UdpSocket)) {
    reserve_test_port(|port| {
        let address = (Ipv4Addr::LOCALHOST, port);
        let tcp = TcpListener::bind(address)?;
        let udp = UdpSocket::bind(address)?;
        Ok((port, (tcp, udp)))
    })
}
