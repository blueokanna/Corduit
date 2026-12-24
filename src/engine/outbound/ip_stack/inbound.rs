//! Tunnel-only listeners. The IP driver owns the sockets, including the
//! nonblocking loopback connections, so no flow worker survives the driver.
use super::*;
use socket2::{Domain, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream, UdpSocket};

const MAX_SESSIONS: usize = 128;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Service {
    pub protocol: u8,
    pub port: u16,
    pub target: SocketAddr,
}

impl IpLink {
    // Do not allocate a client port that would capture a service's replies.
    pub(crate) fn reserve_services(&self, services: &[Service]) -> IpAddr {
        let mut stack = self.stack.lock();
        stack.ports.extend(services.iter().map(|s| s.port));
        stack.local
    }
}

struct Tcp {
    handle: SocketHandle,
    target: SocketAddr,
    stream: Option<TcpStream>,
    connected: bool,
    write_closed: bool,
    active: Instant,
}

fn loopback(target: SocketAddr) -> SocketAddr {
    if target.is_ipv4() {
        (Ipv4Addr::LOCALHOST, 0).into()
    } else {
        (Ipv6Addr::LOCALHOST, 0).into()
    }
}

fn connect(target: SocketAddr) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(target), Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.bind(&loopback(target).into())?;
    if socket.local_addr()?.as_socket() == Some(target) {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    if let Err(err) = socket.connect(&target.into()) {
        #[cfg(unix)]
        let pending = err.raw_os_error() == Some(libc::EINPROGRESS);
        #[cfg(not(unix))]
        let pending = false;
        if !pending && err.kind() != io::ErrorKind::WouldBlock {
            return Err(err);
        }
    }
    Ok(socket.into())
}

fn transfer(result: io::Result<usize>) -> (usize, io::Result<Option<usize>>) {
    match result {
        Ok(n) => (n, Ok(Some(n))),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            (0, Ok(None))
        }
        Err(e) => (0, Err(e)),
    }
}

impl Tcp {
    fn advance(&mut self, socket: &mut tcp::Socket<'_>, now: Instant) -> io::Result<bool> {
        if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) {
            return Ok(false);
        }
        let timeout = if self.connected {
            TCP_IDLE
        } else {
            CONNECT_TIMEOUT
        };
        if now.duration_since(self.active) >= timeout {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if socket.state() == tcp::State::SynReceived {
            return Ok(true);
        }
        // Only an established, checksum-validated TCP connection can dial a service.
        if self.stream.is_none() {
            if !matches!(
                socket.state(),
                tcp::State::Established | tcp::State::CloseWait
            ) {
                return Ok(false);
            }
            self.stream = Some(connect(self.target)?);
        }
        let stream = self.stream.as_mut().unwrap();
        if !self.connected {
            if let Some(err) = stream.take_error()? {
                return Err(err);
            }
            if TcpStream::peer_addr(stream).is_err() {
                return Ok(true);
            }
            self.connected = true;
        }
        // Commit only bytes actually transferred, leaving the remainder in the
        // TCP windows to apply backpressure on both sides.
        if socket.can_recv() {
            match socket
                .recv(|bytes| transfer(stream.write(bytes)))
                .map_err(|_| io::ErrorKind::ConnectionReset)??
            {
                Some(0) => return Err(io::ErrorKind::WriteZero.into()),
                Some(_) => self.active = now,
                None => (),
            }
        }
        if !self.write_closed && !socket.may_recv() {
            stream.shutdown(Shutdown::Write)?;
            self.write_closed = true;
        }
        if socket.can_send() {
            match socket
                .send(|bytes| transfer(stream.read(bytes)))
                .map_err(|_| io::ErrorKind::BrokenPipe)??
            {
                Some(0) => socket.close(),
                Some(_) => self.active = now,
                None => (),
            }
        }
        Ok(true)
    }
}

struct Datagram {
    socket: UdpSocket,
    handle: SocketHandle,
    active: Instant,
}

impl Datagram {
    fn new(target: SocketAddr, handle: SocketHandle, now: Instant) -> io::Result<Self> {
        let socket = UdpSocket::bind(loopback(target))?;
        if socket.local_addr()? == target {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        socket.connect(target)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            handle,
            active: now,
        })
    }
}

// Service sockets live in a separate namespace. Only packets admitted by
// the caller's peer and packet-filter checks enter this interface.
pub(crate) struct Inbound {
    stack: Stack,
    listeners: Vec<(Service, SocketHandle)>,
    streams: Vec<Tcp>,
    datagrams: HashMap<(u16, SocketAddr), Datagram>,
    scratch: Vec<u8>,
}

impl Inbound {
    pub(crate) fn new(local: IpAddr, mtu: usize, services: &[Service]) -> Self {
        let mut stack = Stack::new(local, mtu);
        let mut listeners = Vec::new();
        for service in services {
            let address = SocketAddr::new(local, service.port);
            let handle = if service.protocol == 6 {
                Self::listen(&mut stack, address)
            } else {
                let buffer = || {
                    udp::PacketBuffer::new(
                        vec![udp::PacketMetadata::EMPTY; 16],
                        vec![0; (mtu * 16).min(UDP_QUEUE_BYTES)],
                    )
                };
                let mut socket = udp::Socket::new(buffer(), buffer());
                socket.bind(address).expect("validated tunnel UDP endpoint");
                stack.sockets.add(socket)
            };
            listeners.push((*service, handle));
        }
        Self {
            stack,
            listeners,
            streams: Vec::new(),
            datagrams: HashMap::new(),
            scratch: vec![0; 65536],
        }
    }

    fn listen(stack: &mut Stack, address: SocketAddr) -> SocketHandle {
        let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_congestion_control(tcp::CongestionControl::Reno);
        socket.set_timeout(Some(NetDuration::from_secs(60)));
        socket
            .listen(address)
            .expect("validated tunnel TCP endpoint");
        stack.sockets.add(socket)
    }

    pub(crate) fn poll(&mut self, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let (output, _, _) = self.stack.poll(packets);
        let now = Instant::now();
        let local = self.stack.local;
        self.datagrams
            .retain(|_, flow| now.duration_since(flow.active) < UDP_IDLE);
        for (service, handle) in &mut self.listeners {
            if service.protocol == 6 {
                let socket = self.stack.sockets.get::<tcp::Socket>(*handle);
                if socket.state() == tcp::State::Listen {
                    continue;
                }
                if self.streams.len() + self.datagrams.len() >= MAX_SESSIONS {
                    self.stack.sockets.remove(*handle);
                } else {
                    self.streams.push(Tcp {
                        handle: *handle,
                        target: service.target,
                        stream: None,
                        connected: false,
                        write_closed: false,
                        active: now,
                    });
                }
                *handle = Self::listen(&mut self.stack, SocketAddr::new(local, service.port));
                continue;
            }
            let socket = self.stack.sockets.get_mut::<udp::Socket>(*handle);
            while let Ok((bytes, meta)) = socket.recv() {
                if meta.local_address != Some(local.into()) || meta.endpoint.port == 0 {
                    continue;
                }
                let remote = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                let key = (service.port, remote);
                let full = self.datagrams.len() + self.streams.len() >= MAX_SESSIONS;
                let flow = match self.datagrams.entry(key) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        if full {
                            continue;
                        }
                        let Ok(flow) = Datagram::new(service.target, *handle, now) else {
                            continue;
                        };
                        entry.insert(flow)
                    }
                };
                if flow.socket.send(bytes).is_ok() {
                    flow.active = now;
                }
            }
        }
        self.streams.retain_mut(|flow| {
            let socket = self.stack.sockets.get_mut::<tcp::Socket>(flow.handle);
            match flow.advance(socket, now) {
                Ok(true) => true,
                Ok(false) => {
                    self.stack.sockets.remove(flow.handle);
                    false
                }
                Err(_) => {
                    // Keep the socket for one more poll to emit its reset.
                    socket.abort();
                    flow.stream.take();
                    true
                }
            }
        });
        let max_payload = self.stack.mtu - if local.is_ipv4() { 28 } else { 48 };
        self.datagrams.retain(|&(_, remote), flow| {
            let socket = self.stack.sockets.get_mut::<udp::Socket>(flow.handle);
            for _ in 0..UDP_QUEUE_PACKETS {
                if !socket.can_send() {
                    break;
                }
                match flow.socket.recv(&mut self.scratch) {
                    Ok(n) if n <= max_payload => {
                        if socket.send_slice(&self.scratch[..n], remote).is_err() {
                            break;
                        }
                        flow.active = now;
                    }
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return false,
                }
            }
            true
        });
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_udp_reclaims_idle_slots_without_evicting_live_associations() {
        let service = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let rule = Service {
            protocol: 17,
            port: 5300,
            target: service.local_addr().unwrap(),
        };
        let local = IpAddr::from([100, 64, 0, 1]);
        let remote = IpAddr::from([100, 64, 0, 2]);
        let mut inbound = Inbound::new(local, 1280, &[rule]);
        let mut peer = Stack::new(remote, 1280);
        let mut request = |inbound: &mut Inbound| {
            let (socket, port) = peer.open_udp(peer.local).unwrap();
            peer.send_udp(socket, SocketAddr::new(local, rule.port), b"request")
                .unwrap();
            let (packets, _, _) = peer.poll([]);
            inbound.poll(packets);
            (rule.port, SocketAddr::new(remote, port))
        };
        let idle = request(&mut inbound);
        let live = request(&mut inbound);
        for _ in 2..MAX_SESSIONS {
            request(&mut inbound);
        }
        assert_eq!(inbound.datagrams.len(), MAX_SESSIONS);
        let rejected = request(&mut inbound);
        assert!(!inbound.datagrams.contains_key(&rejected));
        inbound.datagrams.get_mut(&idle).unwrap().active -= UDP_IDLE;
        let replacement = request(&mut inbound);
        assert!(!inbound.datagrams.contains_key(&idle));
        assert!(inbound.datagrams.contains_key(&live));
        assert!(inbound.datagrams.contains_key(&replacement));
    }
}
