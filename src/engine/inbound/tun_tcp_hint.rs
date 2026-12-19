//! Pass a DNS observation to the local SOCKS inbound for one TUN flow.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct BridgeSocket {
    client: SocketAddr,
    server: SocketAddr,
}

static PENDING: LazyLock<Mutex<HashMap<BridgeSocket, (SocketAddr, String)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn loopback(addr: SocketAddr) -> Option<SocketAddr> {
    let ip = addr.ip().to_canonical();
    ip.is_loopback().then(|| SocketAddr::new(ip, addr.port()))
}

/// Keep the observation available until the local SOCKS handshake completes.
pub(crate) struct TunTcpHint(BridgeSocket);

impl TunTcpHint {
    pub(crate) fn register(
        stream: &TcpStream,
        destination: SocketAddr,
        name: String,
    ) -> Option<Self> {
        let socket = BridgeSocket {
            client: loopback(stream.local_addr().ok()?)?,
            server: loopback(stream.peer_addr().ok()?)?,
        };
        PENDING.lock().insert(socket, (destination, name));
        Some(Self(socket))
    }

    pub(super) fn take(stream: &TcpStream, destination: SocketAddr) -> Option<String> {
        let socket = BridgeSocket {
            client: loopback(stream.peer_addr().ok()?)?,
            server: loopback(stream.local_addr().ok()?)?,
        };
        let (expected, name) = PENDING.lock().remove(&socket)?;
        (expected == destination).then_some(name)
    }
}

impl Drop for TunTcpHint {
    fn drop(&mut self) {
        PENDING.lock().remove(&self.0);
    }
}
