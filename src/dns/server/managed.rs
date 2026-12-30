//! Select the current network's resolver for each UDP datagram or TCP frame,
//! including queries on TCP connections established before a handover.
use super::{BindFirst, MAX_TCP_CONNECTIONS, allowed_client_networks, bind_pair};
use crate::common::listener::ConnectionListener;
use crate::dns::engine_resolver::{ClientPolicy, EngineResolver};
use recurse_x::{Message, Rcode};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

impl ManagedServer {
    pub(crate) fn start(
        engine: &EngineResolver,
        listen: SocketAddr,
        lan: bool,
    ) -> io::Result<Self> {
        let unavailable = || io::Error::other("DNS upstream unavailable");
        let policy = engine.client_policy().ok_or_else(unavailable)?;
        Self::bind(policy, listen, lan)
    }

    pub(crate) fn addr(&self) -> Option<SocketAddr> {
        Some(self.tcp.addr())
    }

    pub(crate) fn stop(self) {
        drop(self);
    }
}

const POLL: Duration = Duration::from_millis(100);
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_CAPACITY: usize = 4096;

struct Handler {
    policy: ClientPolicy,
    lan: Vec<recurse_x::cidr::IpCidr>,
    stopped: AtomicBool,
}

impl Handler {
    fn allows(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || self.lan.iter().any(|net| net.contains(ip))
    }

    fn answer(&self, packet: &[u8], ip: IpAddr, udp: bool) -> Option<Vec<u8>> {
        let Ok(query) = Message::parse(packet) else {
            let id = u16::from_be_bytes(packet.get(..2)?.try_into().ok()?);
            let mut request = Message::new(id);
            request.flags.rd = packet.get(2).is_some_and(|b| b & 1 != 0);
            return request.error_response(Rcode::FORMERR).to_bytes().ok();
        };
        let server = self.policy.udp_size.clamp(512, UDP_CAPACITY as u16);
        let encode = |mut reply: Message| {
            if let Some(opt) = &mut reply.edns {
                opt.udp_payload_size = server;
            }
            let bytes = if udp {
                let limit = query
                    .edns
                    .as_ref()
                    .map_or(512, |e| e.udp_payload_size.max(512));
                reply.to_udp_bytes(usize::from(limit.min(server)))
            } else {
                reply.to_bytes()
            };
            bytes.ok().filter(|b| b.len() <= u16::MAX as usize)
        };
        encode(self.policy.answer(&query, ip))
            .or_else(|| encode(query.error_response(Rcode::SERVFAIL)))
    }

    fn udp(&self, socket: &UdpSocket) {
        let mut packet = [0; UDP_CAPACITY + 1];
        while !self.stopped.load(Ordering::Acquire) {
            match socket.recv_from(&mut packet) {
                Ok((n, peer)) if n < packet.len() => {
                    let ip = peer.ip().to_canonical();
                    if self.allows(ip)
                        && let Some(reply) = self.answer(&packet[..n], ip, true)
                    {
                        let _ = socket.send_to(&reply, peer);
                    }
                }
                Ok(_) => (),
                Err(e) if transient(&e) => (),
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    fn tcp(&self, mut stream: TcpStream, ip: IpAddr) -> io::Result<()> {
        if !self.allows(ip) {
            return Ok(());
        }
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(POLL))?;
        stream.set_nodelay(true)?;
        let mut packet = Vec::new();
        while !self.stopped.load(Ordering::Acquire) {
            let deadline = Instant::now() + FRAME_TIMEOUT;
            let mut len = [0; 2];
            self.read(&mut stream, &mut len, deadline)?;
            packet.resize(u16::from_be_bytes(len) as usize, 0);
            self.read(&mut stream, &mut packet, deadline)?;
            let Some(reply) = self.answer(&packet, ip, false) else {
                break;
            };
            stream.write_all(&(reply.len() as u16).to_be_bytes())?;
            stream.write_all(&reply)?;
        }
        Ok(())
    }

    fn read(
        &self,
        stream: &mut TcpStream,
        mut bytes: &mut [u8],
        deadline: Instant,
    ) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.stopped.load(Ordering::Acquire) || Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match stream.read(bytes) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => bytes = &mut bytes[n..],
                Err(e) if transient(&e) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

pub(crate) struct ManagedServer {
    handler: Arc<Handler>,
    tcp: ConnectionListener,
    workers: Vec<JoinHandle<()>>,
}

fn bind_sockets(listen: SocketAddr, first: BindFirst) -> io::Result<(UdpSocket, TcpListener)> {
    match first {
        BindFirst::Udp => {
            let udp = UdpSocket::bind(listen)?;
            let tcp = TcpListener::bind(udp.local_addr()?)?;
            Ok((udp, tcp))
        }
        BindFirst::Tcp => {
            let tcp = TcpListener::bind(listen)?;
            let udp = UdpSocket::bind(tcp.local_addr()?)?;
            Ok((udp, tcp))
        }
    }
}

impl ManagedServer {
    fn bind(policy: ClientPolicy, listen: SocketAddr, lan: bool) -> io::Result<Self> {
        let (udp, tcp) = bind_pair(listen, bind_sockets)?;
        let udp = Arc::new(udp);
        udp.set_read_timeout(Some(POLL))?;
        udp.set_write_timeout(Some(POLL))?;
        let handler = Arc::new(Handler {
            policy,
            lan: allowed_client_networks(lan),
            stopped: AtomicBool::new(false),
        });
        let mut server = Self {
            handler: handler.clone(),
            tcp: ConnectionListener::new(tcp, udp.local_addr()?, MAX_TCP_CONNECTIONS),
            workers: Vec::new(),
        };
        server.tcp.start("corduit-dns-tcp", move |stream, peer| {
            let _ = handler.tcp(stream, peer.ip().to_canonical());
        })?;
        for _ in 0..8 {
            let handler = server.handler.clone();
            let socket = udp.clone();
            server.workers.push(
                thread::Builder::new()
                    .name("corduit-dns-udp".into())
                    .spawn(move || handler.udp(&socket))?,
            );
        }
        server.handler.policy.start_maintenance();
        Ok(server)
    }
}

impl Drop for ManagedServer {
    fn drop(&mut self) {
        self.handler.stopped.store(true, Ordering::Release);
        self.tcp.stop();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[test]
fn tcp_can_choose_the_shared_port_when_udp_picks_a_reserved_tcp_range() {
    use crate::common::socket::reserve_test_port;

    let listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut attempts = Vec::new();
    let (udp, tcp) = bind_pair(listen, |addr, first| {
        assert_eq!(addr, listen);
        attempts.push(first);
        if first == BindFirst::Udp {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(reserve_test_port(|port| {
            bind_sockets(SocketAddr::new(addr.ip(), port), first)
        }))
    })
    .unwrap();
    assert_eq!(attempts, [BindFirst::Udp, BindFirst::Tcp]);
    let addr = tcp.local_addr().unwrap();
    assert_ne!(addr.port(), 0);
    assert_eq!(addr, udp.local_addr().unwrap());
}

#[test]
fn live_listener_limits_udp_by_edns_and_keeps_the_full_tcp_answer() {
    use crate::dns::engine_resolver::EngineDnsSettings;
    use recurse_x::{Name, RData, Record, RrType, edns::Edns, qtype::RrClass};
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    let timeout = Duration::from_secs(5);
    upstream.set_read_timeout(Some(timeout)).unwrap();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        policy: [(
            "rule-set:large".into(),
            vec![upstream.local_addr().unwrap().to_string()],
        )]
        .into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, _| Some(true)));
    let server = ManagedServer::bind(
        engine.client_policy().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        false,
    )
    .unwrap();
    let addr = server.tcp.addr();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(timeout)).unwrap();
    udp.connect(addr).unwrap();
    let mut buf = [0; UDP_CAPACITY];
    let mut query = Message::query(42, Name::from_ascii("large.test").unwrap(), RrType::A, true);
    let plain = query.to_bytes().unwrap();
    udp.send(&plain).unwrap();
    let (n, peer) = upstream.recv_from(&mut buf).unwrap();
    let mut response = Message::parse(&buf[..n]).unwrap();
    response.flags.qr = true;
    response.flags.ra = true;
    let name = response.question().unwrap().qname.clone();
    response.answers = (1..=40)
        .map(|i| Record {
            name: name.clone(),
            rr_type: RrType::A,
            class: RrClass::IN,
            ttl: 60,
            rdata: RData::A([192, 0, 2, i].into()),
        })
        .collect();
    upstream
        .send_to(&response.to_bytes().unwrap(), peer)
        .unwrap();
    let n = udp.recv(&mut buf).unwrap();
    assert!(n <= 512 && Message::parse(&buf[..n]).unwrap().flags.tc);
    for size in [512, 1232, u16::MAX] {
        query.edns = Some(Edns::new(size));
        udp.send(&query.to_bytes().unwrap()).unwrap();
        let n = udp.recv(&mut buf).unwrap();
        let answer = Message::parse(&buf[..n]).unwrap();
        let cap = answer.edns.unwrap().udp_payload_size;
        assert!(n <= usize::from(cap.min(size)) && cap <= UDP_CAPACITY as u16);
        assert_eq!(answer.flags.tc, size == 512);
        assert_eq!(answer.answers.len(), if size == 512 { 0 } else { 40 });
    }
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).unwrap();
    tcp.set_read_timeout(Some(timeout)).unwrap();
    tcp.write_all(&(plain.len() as u16).to_be_bytes()).unwrap();
    tcp.write_all(&plain).unwrap();
    let mut len = [0; 2];
    tcp.read_exact(&mut len).unwrap();
    let reply = &mut buf[..usize::from(u16::from_be_bytes(len))];
    tcp.read_exact(reply).unwrap();
    let answer = Message::parse(reply).unwrap();
    assert!(!answer.flags.tc);
    assert_eq!(answer.answers.len(), 40);
}
