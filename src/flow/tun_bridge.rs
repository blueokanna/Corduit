//! One-shot metadata for the local SOCKS bridge. No extension on the wire.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct BridgeSocket {
    client: SocketAddr,
    server: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Flow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub dscp: u8,
}

enum Pending {
    Tcp(Flow, Option<String>, Option<String>),
    Udp(Flow, SocketAddr),
}

static PENDING: LazyLock<Mutex<HashMap<BridgeSocket, Pending>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn loopback(addr: SocketAddr) -> Option<SocketAddr> {
    let ip = addr.ip().to_canonical();
    ip.is_loopback().then(|| SocketAddr::new(ip, addr.port()))
}

/// Keep the observation available until the local SOCKS handshake completes.
pub(crate) struct Registration(BridgeSocket);

impl Registration {
    fn register(stream: &TcpStream, entry: Pending) -> Option<Self> {
        let socket = BridgeSocket {
            client: loopback(stream.local_addr().ok()?)?,
            server: loopback(stream.peer_addr().ok()?)?,
        };
        PENDING.lock().insert(socket, entry);
        Some(Self(socket))
    }

    pub(crate) fn tcp(
        stream: &TcpStream,
        flow: Flow,
        domain: Option<&str>,
        observed: Option<String>,
    ) -> Option<Self> {
        Self::register(
            stream,
            Pending::Tcp(flow, domain.map(str::to_owned), observed),
        )
    }

    pub(crate) fn udp(stream: &TcpStream, flow: Flow, peer: SocketAddr) -> Option<Self> {
        Self::register(stream, Pending::Udp(flow, loopback(peer)?))
    }

    fn take(stream: &TcpStream) -> Option<Pending> {
        let socket = BridgeSocket {
            client: loopback(stream.peer_addr().ok()?)?,
            server: loopback(stream.local_addr().ok()?)?,
        };
        PENDING.lock().remove(&socket)
    }

    pub(crate) fn take_tcp(
        stream: &TcpStream,
        domain: Option<&str>,
        ip: Option<std::net::IpAddr>,
        port: u16,
    ) -> Option<(Flow, Option<String>)> {
        let Pending::Tcp(flow, expected, observed) = Self::take(stream)? else {
            return None;
        };
        (flow.dst.port() == port
            && domain == expected.as_deref()
            && (domain.is_some() || ip == Some(flow.dst.ip())))
        .then_some((flow, observed))
    }

    pub(crate) fn take_udp(stream: &TcpStream) -> Option<(Flow, SocketAddr)> {
        let Pending::Udp(flow, peer) = Self::take(stream)? else {
            return None;
        };
        Some((flow, peer))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        PENDING.lock().remove(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn loopback_hint_is_bound_to_one_destination_and_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let flow = Flow {
            src: "10.0.0.2:1234".parse().unwrap(),
            dst: "192.0.2.1:443".parse().unwrap(),
            dscp: 46,
        };
        let register =
            || Registration::tcp(&client, flow, None, Some("site.example".into())).unwrap();
        let take = |port| Registration::take_tcp(&server, None, Some(flow.dst.ip()), port);

        let hint = register();
        assert_eq!(take(443), Some((flow, Some("site.example".into()))));
        assert_eq!(take(443), None);
        drop(hint);

        let hint = register();
        assert_eq!(take(80), None);
        assert_eq!(take(443), None);
        drop(hint);

        drop(register());
        assert_eq!(take(443), None);
        let _guard = Registration::tcp(&client, flow, Some("fake.example"), None).unwrap();
        assert_eq!(
            Registration::take_tcp(&server, Some("other.example"), None, 443),
            None
        );
        let pinned = "127.0.0.1:1234".parse().unwrap();
        let _udp = Registration::udp(&client, flow, pinned).unwrap();
        assert_eq!(Registration::take_udp(&server), Some((flow, pinned)));
        assert_eq!(Registration::take_udp(&server), None);
    }
}
