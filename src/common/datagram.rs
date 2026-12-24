//! Single-send UDP writes and scratch storage for single-reader sockets.

use super::error::{Error, Result};
use parking_lot::Mutex;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::ops::Deref;
use std::time::{Duration, Instant};

const MAX_DATAGRAM: usize = u16::MAX as usize;
// The UDP length includes its header. IPv4 total length includes the IP
// header as well. A mapped address uses the IPv4 limit, even on a v6 socket.
pub(crate) const MAX_PAYLOAD: usize = MAX_DATAGRAM - 8;
const MAX_IPV4: usize = MAX_PAYLOAD - 20;

pub(crate) fn payload_limit(ip: IpAddr) -> usize {
    if ip.to_canonical().is_ipv4() {
        MAX_IPV4
    } else {
        MAX_PAYLOAD
    }
}

/// Check the complete wire packet against the connected peer. Only packets
/// in the twenty-byte gap between families require a peer address query.
pub(crate) fn send(socket: &UdpSocket, packet: &[u8]) -> Result<()> {
    if packet.len() > MAX_PAYLOAD
        || (packet.len() > MAX_IPV4 && packet.len() > payload_limit(socket.peer_addr()?.ip()))
    {
        return Err(Error::protocol(
            "UDP packet exceeds the peer address family's limit",
        ));
    }
    if socket.send(packet)? != packet.len() {
        return Err(Error::network("Short UDP write"));
    }
    Ok(())
}

const MAX_CACHED: usize = 16;
static RECEIVE: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());

const FRAME_SIZE: usize = 2048;
const FRAME_CACHE_LIMIT: usize = 128;
static FRAMES: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Queue and framing storage. Oversize packets bypass the small-frame cache.
pub(crate) struct Frame(Vec<u8>);

impl Frame {
    pub(crate) fn with_capacity(size: usize) -> Self {
        if size > FRAME_SIZE {
            return Self(Vec::with_capacity(size));
        }
        let cached = FRAMES.lock().pop();
        Self(cached.unwrap_or_else(|| Vec::with_capacity(FRAME_SIZE)))
    }

    pub(crate) fn copy_from(data: &[u8]) -> Self {
        let mut frame = Self::with_capacity(data.len());
        frame.extend_from_slice(data);
        frame
    }
}

impl Deref for Frame {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Frame {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.0.fill(0);
        if self.0.capacity() == FRAME_SIZE {
            self.0.clear();
            let mut free = FRAMES.lock();
            if free.len() < FRAME_CACHE_LIMIT {
                free.push(std::mem::take(&mut self.0));
            }
        }
    }
}

pub(crate) struct Datagram {
    bytes: Box<[u8]>,
    len: usize,
}

impl Datagram {
    /// Drain a connected nonblocking socket without returning this buffer to
    /// the shared pool between packets. A shorter packet must clear the old tail.
    #[cfg(any(unix, windows))]
    pub(crate) fn refill(&mut self, socket: &UdpSocket) -> io::Result<()> {
        let len = socket.recv(&mut self.bytes)?;
        if len < self.len {
            self.bytes[len..self.len].fill(0);
        }
        self.len = len;
        Ok(())
    }
}

impl Deref for Datagram {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl std::ops::DerefMut for Datagram {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

impl Drop for Datagram {
    fn drop(&mut self) {
        self.bytes[..self.len].fill(0);
        let mut free = RECEIVE.lock();
        if free.len() < MAX_CACHED {
            free.push(std::mem::take(&mut self.bytes));
        }
    }
}

fn receive<T>(
    socket: &UdpSocket,
    timeout: Duration,
    mut read: impl FnMut(&mut [u8]) -> io::Result<(usize, T)>,
) -> io::Result<(Datagram, T)> {
    let start = Instant::now();
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        #[cfg(any(unix, windows))]
        {
            use super::readiness::{Events, wait};
            let events = Events {
                read: true,
                write: false,
            };
            match wait([socket], [events], remaining) {
                Ok([event]) if event.read => (),
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        #[cfg(not(any(unix, windows)))]
        let _ = socket;
        match read_ready(&mut read) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn read_ready<T>(
    read: impl FnOnce(&mut [u8]) -> io::Result<(usize, T)>,
) -> io::Result<(Datagram, T)> {
    let cached = RECEIVE.lock().pop();
    let mut packet = Datagram {
        bytes: cached.unwrap_or_else(|| vec![0; MAX_DATAGRAM].into_boxed_slice()),
        len: 0,
    };
    let (len, peer) = read(&mut packet.bytes)?;
    packet.len = len;
    Ok((packet, peer))
}

pub(crate) fn recv_ready(socket: &UdpSocket) -> io::Result<Datagram> {
    read_ready(|buf| socket.recv(buf).map(|len| (len, ()))).map(|(packet, ())| packet)
}

pub(crate) fn recv_from_ready(socket: &UdpSocket) -> io::Result<(Datagram, SocketAddr)> {
    read_ready(|buf| socket.recv_from(buf))
}

pub(crate) fn recv(socket: &UdpSocket, timeout: Duration) -> io::Result<Datagram> {
    receive(socket, timeout, |buf| socket.recv(buf).map(|n| (n, ()))).map(|(packet, ())| packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_limit_applies_after_encapsulation() {
        for (addr, max) in [("127.0.0.1:0", 65_507), ("[::1]:0", 65_527)] {
            let peer = UdpSocket::bind(addr).unwrap();
            let socket = UdpSocket::bind(addr).unwrap();
            socket.connect(peer.local_addr().unwrap()).unwrap();
            assert_eq!(payload_limit(socket.peer_addr().unwrap().ip()), max);
            assert!(matches!(
                send(&socket, &vec![0; max + 1]),
                Err(Error::Protocol { .. })
            ));
            peer.set_nonblocking(true).unwrap();
            assert_eq!(
                peer.recv_from(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(payload_limit("::ffff:192.0.2.1".parse().unwrap()), 65_507);
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn one_buffer_drains_a_burst_including_empty_datagrams() {
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let a = UdpSocket::bind(bind).unwrap();
        let b = UdpSocket::bind(bind).unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        b.set_nonblocking(true).unwrap();
        for data in [b"first".as_slice(), b"x", b"", b"last"] {
            send(&a, data).unwrap();
        }
        let mut packet = recv(&b, Duration::from_secs(2)).unwrap();
        assert_eq!(&*packet, b"first");
        for data in [b"x".as_slice(), b"", b"last"] {
            packet.refill(&b).unwrap();
            assert_eq!(&*packet, data);
            assert!(packet.bytes[data.len()..5].iter().all(|&b| b == 0));
        }
        assert_eq!(
            packet.refill(&b).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn full_size_and_empty_datagrams_keep_their_boundaries() {
        let timeout = Duration::from_secs(2);
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let a = crate::common::socket::udp_bind(bind, timeout).unwrap();
        let b = crate::common::socket::udp_bind(bind, timeout).unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        let large: Vec<_> = (0..60_000).map(|n| n as u8).collect();
        send(&a, &large).unwrap();
        let (first, peer) = recv_from_ready(&b).unwrap();
        assert_eq!(peer, a.local_addr().unwrap());
        b.connect(peer).unwrap();
        send(&a, &[]).unwrap();
        assert!(recv(&b, timeout).unwrap().is_empty());
        a.send(b"next").unwrap();
        assert_eq!(&*recv(&b, timeout).unwrap(), b"next");
        assert_eq!(&*first, large);
    }
}
