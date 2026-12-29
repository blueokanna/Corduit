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
    tcp: TcpFlow,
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
    fn advance(
        &mut self,
        socket: &mut tcp::Socket<'_>,
        now: Instant,
        flush: &mut bool,
    ) -> io::Result<bool> {
        // A FIN can arrive with the last application bytes, including while
        // the loopback writer is blocked. Drain that receive window even if
        // the TCP state machine has already finished the close handshake.
        // An aborted stream must never cause a new loopback connection.
        if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait)
            && (self.stream.is_none() || !socket.can_recv())
        {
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
                Some(_) => {
                    self.active = now;
                    *flush = true;
                }
                None => (),
            }
        }
        if !self.write_closed && !socket.may_recv() {
            stream.shutdown(Shutdown::Write)?;
            self.write_closed = true;
        }
        if socket.can_send()
            && let Some(n) = socket
                .send(|bytes| transfer(stream.read(bytes)))
                .map_err(|_| io::ErrorKind::BrokenPipe)??
        {
            if n == 0 {
                socket.close();
            } else {
                self.active = now;
            }
            *flush = true;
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
    /// Only watch directions that can progress. In particular, do not keep
    /// polling a half-closed service or a stream with a full tunnel window.
    #[cfg(any(unix, windows))]
    pub(crate) fn watch(&self, set: &mut crate::common::readiness::PollSet) {
        use crate::common::readiness::Events;
        for flow in &self.streams {
            if let Some(stream) = &flow.stream {
                let socket = self.stack.sockets.get::<tcp::Socket>(flow.tcp.handle);
                set.watch(
                    stream,
                    Events {
                        read: flow.connected && socket.can_send(),
                        write: !flow.connected || (!flow.write_closed && socket.can_recv()),
                    },
                );
            }
        }
        for flow in self.datagrams.values() {
            if self
                .stack
                .sockets
                .get::<udp::Socket>(flow.handle)
                .can_send()
            {
                set.watch(
                    &flow.socket,
                    Events {
                        read: true,
                        write: false,
                    },
                );
            }
        }
    }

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
            scratch: Vec::new(),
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

    pub(crate) fn poll(&mut self, packets: impl IntoIterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
        let (mut output, _, _) = self.stack.poll(packets);
        let mut flush = false;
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
                if self.streams.len() + self.datagrams.len() < MAX_SESSIONS
                    && let (Some(local), Some(remote)) =
                        (socket.local_endpoint(), socket.remote_endpoint())
                {
                    self.streams.push(Tcp {
                        tcp: self.stack.sequences.register(*handle, local, remote),
                        target: service.target,
                        stream: None,
                        connected: false,
                        write_closed: false,
                        active: now,
                    });
                } else {
                    self.stack.sockets.remove(*handle);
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
            let socket = self.stack.sockets.get_mut::<tcp::Socket>(flow.tcp.handle);
            match flow.advance(socket, now, &mut flush) {
                Ok(true) => true,
                Ok(false) => {
                    self.stack.sequences.remove(flow.tcp);
                    self.stack.sockets.remove(flow.tcp.handle);
                    false
                }
                Err(_) => {
                    // Keep the socket for one more poll to emit its reset.
                    socket.abort();
                    flush = true;
                    flow.stream.take();
                    true
                }
            }
        });
        if self.datagrams.is_empty() {
            self.scratch = Vec::new();
        } else {
            flush |= self.receive_replies(local, now);
        }
        // Service data, resets and window updates were queued after the
        // input poll. Emit them before the driver parks on the next event.
        if flush {
            let (replies, _, _) = self.stack.poll([]);
            if output.is_empty() {
                return replies;
            }
            output.extend(replies);
        }
        output
    }

    fn receive_replies(&mut self, local: IpAddr, now: Instant) -> bool {
        let mut flush = false;
        // A truncated UDP reply must never look like an in-MTU datagram.
        // Keep one full-size read buffer only while UDP mappings are live.
        self.scratch.resize(65536, 0);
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
                        flush = true;
                    }
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return false,
                }
            }
            true
        });
        flush
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(unix, windows))]
    #[test]
    fn mesh_tcp_drains_a_wrapped_window_over_multiple_polls_after_fin() {
        // Hold back application reads while real smoltcp peers exchange the
        // last segment and FIN. The remaining bytes straddle the ring boundary.
        let endpoint = SocketAddr::from(([100, 64, 0, 1], 443));
        let mut inbound = Inbound::new(endpoint.ip(), 1280, &[]);
        let mut peer = Stack::new(IpAddr::from([100, 64, 0, 2]), 1280);
        let socket = || {
            let window = || tcp::SocketBuffer::new(vec![0; 1536]);
            let mut s = tcp::Socket::new(window(), window());
            s.set_ack_delay(None);
            s.set_nagle_enabled(false);
            s
        };
        let mut listener = socket();
        listener.listen(endpoint).unwrap();
        let handle = inbound.stack.sockets.add(listener);
        let mut sender = socket();
        sender
            .connect(peer.interface.context(), endpoint, 40000)
            .unwrap();
        let remote = peer.sockets.add(sender);
        let exchange = |peer: &mut Stack, receiver: &mut Stack| {
            let mut replies = Vec::new();
            for _ in 0..6 {
                replies = receiver.poll(peer.poll(replies).0).0;
            }
            assert!(replies.is_empty());
        };
        exchange(&mut peer, &mut inbound.stack);
        let sender = peer.sockets.get_mut::<tcp::Socket>(remote);
        assert_eq!(sender.send_slice(&[1; 1024]).unwrap(), 1024);
        exchange(&mut peer, &mut inbound.stack);
        let receiver = inbound.stack.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(receiver.recv_slice(&mut [0; 1000]).unwrap(), 1000);
        receiver.close();
        exchange(&mut peer, &mut inbound.stack);
        let sender = peer.sockets.get_mut::<tcp::Socket>(remote);
        assert_eq!(sender.state(), tcp::State::CloseWait);
        assert_eq!(sender.send_slice(&[2; 1024]).unwrap(), 1024);
        sender.close();
        exchange(&mut peer, &mut inbound.stack);
        let receiver = inbound.stack.sockets.get::<tcp::Socket>(handle);
        assert_eq!(receiver.state(), tcp::State::TimeWait);
        assert_eq!(receiver.recv_queue(), 1048);

        let service = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = service.local_addr().unwrap();
        let stream = TcpStream::connect(target).unwrap();
        stream.set_nonblocking(true).unwrap();
        let (mut sink, _) = service.accept().unwrap();
        let limit = Duration::from_secs(2);
        sink.set_read_timeout(Some(limit)).unwrap();
        inbound.streams.push(Tcp {
            tcp: inbound.stack.sequences.register(
                handle,
                endpoint.into(),
                (peer.local, 40000).into(),
            ),
            target,
            stream: Some(stream),
            connected: true,
            write_closed: false,
            active: Instant::now(),
        });
        inbound.poll([]);
        assert!(!inbound.streams[0].write_closed);
        assert_eq!(
            inbound
                .stack
                .sockets
                .get::<tcp::Socket>(handle)
                .recv_queue(),
            512
        );
        let mut set = crate::common::readiness::PollSet::default();
        inbound.watch(&mut set);
        set.poll(limit).unwrap();
        assert!(set.ready(Some(0)).write);
        inbound.poll([]);
        assert!(inbound.streams[0].write_closed);
        let mut tail = Vec::new();
        sink.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, [&[1; 24][..], &[2; 1024]].concat());
        inbound.poll([]);
        assert!(inbound.streams.is_empty());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn mesh_udp_ready_reply_is_emitted_in_the_same_poll() {
        let service = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let rule = Service {
            protocol: 17,
            port: 5300,
            target: service.local_addr().unwrap(),
        };
        let local = IpAddr::from([100, 64, 0, 1]);
        let mut inbound = Inbound::new(local, 1280, &[rule]);
        let mut peer = Stack::new(IpAddr::from([100, 64, 0, 2]), 1280);
        let (handle, _) = peer.open_udp(peer.local).unwrap();
        peer.send_udp(handle, SocketAddr::new(local, rule.port), b"question")
            .unwrap();
        assert!(inbound.poll(peer.poll([]).0).is_empty());
        let mut buf = [0; 8];
        let (n, source) = service.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"question");
        let mut set = crate::common::readiness::PollSet::default();
        inbound.watch(&mut set);
        service.send_to(b"answer", source).unwrap();
        set.poll(Duration::from_secs(2)).unwrap();
        assert!(set.ready(Some(0)).read);
        let replies = inbound.poll([]);
        assert_eq!(replies.len(), 1);
        assert_eq!(&replies[0][28..], b"answer");
        assert!(inbound.poll([]).is_empty());
    }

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
        assert_eq!(inbound.scratch.capacity(), 0);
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
        assert_eq!(inbound.scratch.len(), 65536);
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
        for flow in inbound.datagrams.values_mut() {
            flow.active -= UDP_IDLE;
        }
        assert!(inbound.poll([]).is_empty());
        assert!(inbound.datagrams.is_empty());
        assert_eq!(inbound.scratch.capacity(), 0);
    }
}
