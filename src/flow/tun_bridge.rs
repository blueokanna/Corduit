//! One-shot registration for the local SOCKS bridge. External SOCKS peers use RFC 1928.

use crate::common::datagram::Frame;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, LazyLock};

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

/// Feedback stays in-process and belongs to the pinned SOCKS association.
pub(crate) type UdpReject = Arc<dyn Fn(&[u8], &[u8]) + Send + Sync>;

/// Both ends of this association live in the same process. Move complete
/// frames through a bounded FIFO. A single byte on the local TCP control
/// connection wakes the poller on the empty-to-nonempty transition.
pub(crate) struct UdpBridge {
    pending: Mutex<Batch>,
    pub reject: UdpReject,
}

#[derive(Default)]
struct Batch {
    frames: VecDeque<(Frame, usize)>,
    bytes: usize,
}

const MAX_BATCH: usize = 64;
const MAX_BATCH_BYTES: usize = 128 * 1024;

impl UdpBridge {
    pub fn new(reject: UdpReject) -> Self {
        Self {
            pending: Mutex::default(),
            reject,
        }
    }

    pub fn send(
        &self,
        frame: Frame,
        wire_len: usize,
        notify: impl FnOnce() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut pending = self.pending.lock();
        if pending.frames.len() >= MAX_BATCH || frame.capacity() > MAX_BATCH_BYTES - pending.bytes {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        // Keep the lock through the nonblocking write. The reader cannot
        // consume the wake and drain an empty queue before the first push.
        if pending.frames.is_empty() {
            notify()?;
        }
        pending.bytes += frame.capacity();
        pending.frames.push_back((frame, wire_len));
        Ok(())
    }

    pub fn drain(&self, batch: &mut VecDeque<(Frame, usize)>) {
        debug_assert!(batch.is_empty());
        let mut pending = self.pending.lock();
        std::mem::swap(batch, &mut pending.frames);
        pending.bytes = 0;
    }
}

pub(crate) struct UdpHint {
    pub flow: Flow,
    pub peer: SocketAddr,
    pub bridge: Option<Arc<UdpBridge>>,
}

pub(crate) enum TcpRejection {
    Silent,
    Reset,
}

pub(crate) struct TcpHint {
    pub flow: Flow,
    pub observed: Option<String>,
    pub reject: Option<Box<dyn FnOnce(TcpRejection) + Send>>,
}

enum Pending {
    Tcp(TcpHint, Option<String>),
    Udp(UdpHint),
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
        reject: Option<Box<dyn FnOnce(TcpRejection) + Send>>,
    ) -> Option<Self> {
        Self::register(
            stream,
            Pending::Tcp(
                TcpHint {
                    flow,
                    observed,
                    reject,
                },
                domain.map(str::to_owned),
            ),
        )
    }

    pub(crate) fn udp(
        stream: &TcpStream,
        flow: Flow,
        peer: SocketAddr,
        bridge: Option<Arc<UdpBridge>>,
    ) -> Option<Self> {
        Self::register(
            stream,
            Pending::Udp(UdpHint {
                flow,
                peer: loopback(peer)?,
                bridge,
            }),
        )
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
    ) -> Option<TcpHint> {
        let Pending::Tcp(hint, expected) = Self::take(stream)? else {
            return None;
        };
        (hint.flow.dst.port() == port
            && domain == expected.as_deref()
            && (domain.is_some() || ip == Some(hint.flow.dst.ip())))
        .then_some(hint)
    }

    pub(crate) fn take_udp(stream: &TcpStream) -> Option<UdpHint> {
        let Pending::Udp(hint) = Self::take(stream)? else {
            return None;
        };
        Some(hint)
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
    fn udp_headers_follow_their_datagram_across_bursts_and_send_failure() {
        let bridge = UdpBridge::new(Arc::new(|_, _| unreachable!()));
        let wakes = std::cell::Cell::new(0);
        let send = |id, marker| {
            let frame = Frame::copy_from(&[0, id, marker]);
            bridge.send(frame, 2, || {
                if id == 0 {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                wakes.set(wakes.get() + 1);
                Ok(())
            })
        };
        assert!(send(0, 1).is_err());
        let mut batch = VecDeque::new();
        bridge.drain(&mut batch);
        assert!(batch.is_empty());
        for marker in 0..MAX_BATCH {
            send(1, marker as u8).unwrap();
        }
        assert_eq!(
            send(2, 3).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(wakes.get(), 1);
        bridge.drain(&mut batch);
        assert_eq!(batch.len(), MAX_BATCH);
        for (i, (frame, end)) in batch.drain(..).enumerate() {
            assert_eq!(&frame[..end], &[0, 1]);
            assert_eq!(&frame[end..], &[i as u8]);
        }
        bridge.drain(&mut batch);
        assert!(batch.is_empty());
        send(3, 4).unwrap();
        assert_eq!(wakes.get(), 2);
    }

    #[test]
    fn udp_batch_byte_limit_preserves_accepted_large_frames() {
        let bridge = UdpBridge::new(Arc::new(|_, _| unreachable!()));
        let large = |b| Frame::copy_from(&vec![b; 65_560]);
        bridge.send(large(1), 65_512, || Ok(())).unwrap();
        assert_eq!(
            bridge
                .send(large(2), 65_512, || unreachable!())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        let mut batch = VecDeque::new();
        bridge.drain(&mut batch);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].1, 65_512);
        assert!(batch[0].0.iter().all(|b| *b == 1));
        bridge.send(large(3), 65_512, || Ok(())).unwrap();
    }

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
            || Registration::tcp(&client, flow, None, Some("site.example".into()), None).unwrap();
        let take = |port| {
            Registration::take_tcp(&server, None, Some(flow.dst.ip()), port)
                .map(|hint| (hint.flow, hint.observed))
        };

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
        let _guard = Registration::tcp(&client, flow, Some("fake.example"), None, None).unwrap();
        assert!(Registration::take_tcp(&server, Some("other.example"), None, 443).is_none());
        let pinned = "127.0.0.1:1234".parse().unwrap();
        let _udp = Registration::udp(&client, flow, pinned, None).unwrap();
        let hint = Registration::take_udp(&server).unwrap();
        assert_eq!((hint.flow, hint.peer), (flow, pinned));
        assert!(Registration::take_udp(&server).is_none());
    }
}
