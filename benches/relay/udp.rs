//! IPv4 SOCKS5 UDP ASSOCIATE. Measure one batch through the last verified
//! reply, including the driver. Only the proxy process is sampled for CPU/RSS.
use crate::{IO_TIMEOUT, configure, sample, start_proxy};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const CLIENTS: usize = 8;
const DESTINATIONS: usize = 2;
const WARMUP: usize = 32;
const BATCHES: usize = 512;
const BODY: usize = 256;
const HEADER: usize = 10;

fn local_socket() -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    socket.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    socket
}

struct Client {
    _control: TcpStream,
    udp: UdpSocket,
    peers: [Option<SocketAddr>; DESTINATIONS],
}

impl Client {
    fn connect(proxy: SocketAddr) -> Self {
        assert!(proxy.is_ipv4() && proxy.ip().is_loopback());
        let udp = local_socket();
        let mut control = TcpStream::connect_timeout(&proxy, IO_TIMEOUT).unwrap();
        configure(&control);
        control.write_all(&[5, 1, 0]).unwrap();
        let mut hello = [0; 2];
        control.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 0]);
        let [hi, lo] = udp.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[5, 3, 0, 1, 127, 0, 0, 1, hi, lo])
            .unwrap();
        let mut reply = [0; HEADER];
        control.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        assert!(ip.is_loopback() || ip.is_unspecified());
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        assert_ne!(port, 0);
        udp.connect((
            if ip.is_unspecified() {
                proxy.ip()
            } else {
                ip.into()
            },
            port,
        ))
        .unwrap();
        Self {
            _control: control,
            udp,
            peers: [None; DESTINATIONS],
        }
    }
}

fn request(port: u16, index: usize, round: usize) -> [u8; HEADER + BODY] {
    let [hi, lo] = port.to_be_bytes();
    let mut bytes = [index as u8; HEADER + BODY];
    bytes[..HEADER].copy_from_slice(&[0, 0, 0, 1, 127, 0, 0, 1, hi, lo]);
    bytes[HEADER + 1..HEADER + 5].copy_from_slice(&(round as u32).to_be_bytes());
    bytes[HEADER + 5] = 0;
    bytes
}

fn batch(clients: &mut [Client], origins: &[UdpSocket; DESTINATIONS], round: usize) {
    let destination = round % DESTINATIONS;
    let origin = &origins[destination];
    let port = origin.local_addr().unwrap().port();
    for (id, client) in clients.iter().enumerate() {
        let bytes = request(port, id, round);
        assert_eq!(client.udp.send(&bytes).unwrap(), bytes.len());
    }
    let mut received = [false; CLIENTS];
    let mut buf = [0; HEADER + BODY + 1];
    for _ in 0..CLIENTS {
        let (n, peer) = origin.recv_from(&mut buf).unwrap();
        assert!(peer.ip().is_loopback());
        let index = buf[0] as usize;
        assert!(index < CLIENTS && !received[index]);
        received[index] = true;
        assert_eq!(&buf[..n], &request(port, index, round)[HEADER..]);
        if let Some(old) = clients[index].peers[destination] {
            assert_eq!(old, peer, "source mapping changed");
        } else {
            assert!(
                clients
                    .iter()
                    .all(|client| client.peers[destination] != Some(peer))
            );
            clients[index].peers[destination] = Some(peer);
        }
    }
    // Respond in reverse client order. Either reply can arrive first.
    for marker in [1, 2] {
        for (id, client) in clients.iter().enumerate().rev() {
            let mut bytes = request(port, id, round);
            bytes[HEADER + 5] = marker;
            assert_eq!(
                origin
                    .send_to(&bytes[HEADER..], client.peers[destination].unwrap())
                    .unwrap(),
                BODY
            );
        }
    }
    for (id, client) in clients.iter().enumerate() {
        let mut expected = request(port, id, round);
        let mut seen = 0;
        for _ in 0..2 {
            let n = client.udp.recv(&mut buf).unwrap();
            assert_eq!(n, expected.len());
            let marker = buf[HEADER + 5];
            assert!(matches!(marker, 1 | 2));
            seen |= marker;
            expected[HEADER + 5] = marker;
            assert_eq!(&buf[..n], expected.as_slice());
        }
        assert_eq!(seen, 3, "missing or duplicate reply");
    }
}

pub(crate) fn run() {
    let (proxy, pid, _child) = start_proxy();
    let origins = std::array::from_fn(|_| local_socket());
    let mut clients: Vec<_> = (0..CLIENTS).map(|_| Client::connect(proxy)).collect();
    for round in 0..WARMUP {
        batch(&mut clients, &origins, round);
    }
    let warm = sample(pid);
    let mut times = [Duration::ZERO; BATCHES];
    let start = Instant::now();
    for (i, duration) in times.iter_mut().enumerate() {
        let begin = Instant::now();
        batch(&mut clients, &origins, WARMUP + i);
        *duration = begin.elapsed();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let loaded = sample(pid);
    drop(clients);
    std::thread::sleep(Duration::from_secs(4));
    let closed = sample(pid);
    times.sort_unstable();
    let [p50, p95, p99] =
        [50, 95, 99].map(|p| times[(BATCHES * p).div_ceil(100) - 1].as_secs_f64() * 1e6);
    let requests = CLIENTS * BATCHES;
    let replies = 2 * requests;
    let rate = requests as f64 / elapsed;
    let cpu = loaded.cpu_ms.checked_sub(warm.cpu_ms).unwrap();
    #[cfg(windows)]
    print!(
        "warm_private={} loaded_private={} closed_private={} ",
        warm.private, loaded.private, closed.private
    );
    println!(
        "clients={CLIENTS} destinations={DESTINATIONS} payload={BODY} batches={BATCHES} requests={requests} replies={replies} requests_s={rate:.1} batch_p50_us={p50:.1} batch_p95_us={p95:.1} batch_p99_us={p99:.1} cpu_ms={cpu} warm_rss={} loaded_rss={} closed_rss={}",
        warm.rss, loaded.rss, closed.rss
    );
}
