//! Run the same download, short TCP exchange and DNS load through each path.

use super::udp::Client;
use crate::{CHUNK, IO_TIMEOUT, accept, configure, connect, sample, start_child, start_proxy};
use corduit::netstack::solidtcp::{
    ClientDnsMode, ClientDnsSettings, DnsHandler, DnsVerdict, FakeIpPool,
};
use corduit::netstack::{DEFAULT_TUN_MTU, TunConfig, TunDevice, TunPacketProcessor};
use recurse_x::{Message, Name, RData, Rcode, RrType};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LANES: usize = 4;
const ADAPTER: Ipv4Addr = Ipv4Addr::new(198, 19, 91, 1);
const DNS: Ipv4Addr = Ipv4Addr::new(198, 19, 91, 2);
const HOST: &str = "download.corduit-load.test";
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);

pub(crate) fn child(parent: SocketAddr) {
    let mut control = TcpStream::connect_timeout(&parent, IO_TIMEOUT).unwrap();
    configure(&control);
    control
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = corduit::engine::Config::import_yaml(&format!(
        "socks-port: {port}\nmode: direct\nlog-level: warning\nhosts: {{{HOST}: 127.0.0.1}}\nrules: ['MATCH,DIRECT']"
    )).unwrap();
    let engine = corduit::Corduit::from_profile(profile).unwrap();
    drop(listener);
    engine.start().unwrap();

    let mut device = TunDevice::with_config(TunConfig {
        name: format!("ctload{}", std::process::id()),
        address: ADAPTER,
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        mtu: DEFAULT_TUN_MTU,
        gateway: None,
        dns: Vec::new(),
    })
    .unwrap();
    device
        .start()
        .expect("start the dedicated TUN adapter with elevated privileges");
    let dns =
        ClientDnsSettings::from_parts(ClientDnsMode::FakeIp, "198.19.91.0/24", &[], &[]).unwrap();
    let sender = device.get_sender().unwrap();
    let processor = Arc::new(TunPacketProcessor::new_with_dns(
        (Ipv4Addr::LOCALHOST, port).into(),
        DEFAULT_TUN_MTU,
        sender.clone(),
        dns,
    ));
    let mut packets = device.take_receiver().unwrap();
    let worker = {
        let processor = Arc::clone(&processor);
        std::thread::spawn(move || {
            while let Ok(packet) = packets.recv() {
                if !processor.is_running() {
                    break;
                }
                let _ = processor.process_owned(packet);
            }
        })
    };
    control.write_all(&[1]).unwrap();
    #[cfg(windows)]
    let mut printed = 0;
    loop {
        match control.read(&mut [0]) {
            Ok(_) => break,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("benchmark controller disconnected: {error}"),
        }
        #[cfg(windows)]
        if let Some(window) = device.windows_io_sample()
            && window.sample > printed
        {
            printed = window.sample;
            println!("wintun_io={}", nextjson::to_string(&window).unwrap());
        }
    }
    let stats = processor.stats().snapshot();
    println!(
        "tun_udp_packets={} tun_udp_non_unicast_drops={} tun_udp_lease_drops={}",
        stats.udp_packets, stats.udp_non_unicast_drops, stats.udp_lease_drops
    );
    println!(
        "tun_dns_queries={} tun_dns_responses={}",
        stats.dns_queries, stats.dns_responses
    );
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    {
        let (drops, dns) = device.fastun_ingress_drops();
        println!("fastun_ingress_drops={drops} fastun_ingress_dns_drops={dns}");
        if let Ok(devices) = std::fs::read_to_string("/proc/net/dev") {
            for line in devices.lines().filter(|line| line.contains("ctload")) {
                if let Some((_, row)) = line.split_once(':') {
                    let fields: Vec<_> = row.split_whitespace().collect();
                    if fields.len() >= 12 {
                        println!(
                            "linux_tun_rx_dropped={} linux_tun_tx_dropped={}",
                            fields[3], fields[11]
                        );
                    }
                }
            }
        }
    }
    println!(
        "tun_stack_rx={} tun_stack_submitted={} tun_stack_drops={} tun_egress_drops={} tun_tcp_retransmissions={} dns_upstream_rejected={} dns_upstream_deadlines={} tcp_dns_flow_limit={}",
        stats.packets_received,
        stats.packets_sent,
        stats.packets_dropped,
        sender.dropped_packets(),
        stats.tcp_retransmitted_packets,
        stats.dns_upstream_rejected,
        stats.dns_upstream_deadlines,
        stats.tcp_dns_flow_limit
    );
    println!(
        "tun_tcp_opened={} tun_tcp_queue_ns={} tun_tcp_loopback_connect_ns={} tun_tcp_socks_ns={} tun_udp_admission_drops={} tun_udp_opened={} tun_udp_open_ns={}",
        stats.tcp_proxy_opened,
        stats.tcp_proxy_queue_ns,
        stats.tcp_proxy_connect_ns,
        stats.tcp_proxy_socks_ns,
        stats.udp_relay_admission_drops,
        stats.udp_relay_opened,
        stats.udp_relay_open_ns
    );
    processor.stop();
    device.stop().unwrap();
    worker.join().unwrap();
    engine.stop().unwrap();
}

fn listener() -> TcpListener {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}

fn lookup(id: u16, host: &str) -> Vec<u8> {
    Message::query(id, Name::from_ascii(host).unwrap(), RrType::A, true)
        .to_bytes()
        .unwrap()
}

#[derive(Default)]
struct Latency {
    good: Vec<Duration>,
    failed: u64,
}

impl Latency {
    fn run(end: Instant, mut probe: impl FnMut() -> io::Result<()>) -> Self {
        let mut result = Self::default();
        while Instant::now() < end {
            let start = Instant::now();
            if let Err(error) = probe() {
                if result.failed < 4 {
                    eprintln!(
                        "probe_error={:?} elapsed_us={} detail={error}",
                        error.kind(),
                        start.elapsed().as_micros()
                    );
                }
                result.failed += 1;
            } else {
                result.good.push(start.elapsed());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        result
    }

    fn print(mut self, kind: &str) {
        self.good.sort_unstable();
        let p99 = (self.good.len() * 99)
            .div_ceil(100)
            .checked_sub(1)
            .map_or_else(|| "null".into(), |i| self.good[i].as_micros().to_string());
        print!(
            " {kind}_ok={} {kind}_failed={} {kind}_p99_us={p99}",
            self.good.len(),
            self.failed
        );
    }
}

fn exchange_dns(
    socket: &UdpSocket,
    proxy: Option<&Client<0>>,
    dst: SocketAddrV4,
    id: u16,
    host: &str,
) -> io::Result<Ipv4Addr> {
    let query = lookup(id, host);
    let mut wire = [0; 1232];
    let n = if let Some(proxy) = proxy {
        proxy.exchange(dst, &query, &mut wire)?
    } else {
        socket.send(&query)?;
        socket
            .recv(&mut wire)
            .map_err(|e| io::Error::new(e.kind(), format!("DNS id={id} receive: {e}")))?
    };
    let answer = Message::parse(&wire[..n]).map_err(io::Error::other)?;
    if answer.id != id
        || !answer.flags.qr
        || answer.flags.rcode != Rcode::NOERROR
        || answer.question().map(|q| &q.qname) != Some(&Name::from_ascii(host).unwrap())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "DNS expected id={id} received id={} qr={} rcode={:?}",
                answer.id, answer.flags.qr, answer.flags.rcode
            ),
        ));
    }
    match answer.answers.first().map(|a| &a.rdata) {
        Some(RData::A(ip)) => Ok(*ip),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DNS id={id} missing A reply"),
        )),
    }
}

fn download(mut reader: TcpStream, mut writer: TcpStream, end: Instant) -> (u64, Option<u64>) {
    std::thread::scope(|scope| {
        let send = scope.spawn(|| {
            let bytes = [0x6d; CHUNK];
            let mut sent = 0;
            while Instant::now() < end {
                writer.write_all(&bytes).unwrap();
                sent += bytes.len() as u64;
            }
            let retries = retransmissions(&writer);
            writer.shutdown(Shutdown::Write).unwrap();
            (sent, retries)
        });
        let mut bytes = [0; CHUNK];
        let mut received = 0;
        loop {
            let len = reader.read(&mut bytes).unwrap();
            if len == 0 {
                break;
            }
            assert!(
                bytes[..len].iter().all(|&b| b == 0x6d),
                "download payload changed"
            );
            received += len as u64;
        }
        let (sent, retries) = send.join().unwrap();
        assert_eq!(sent, received);
        (received, retries)
    })
}

#[cfg(windows)]
fn retransmissions(socket: &TcpStream) -> Option<u64> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{SIO_TCP_INFO, SOCKET, TCP_INFO_v0, WSAIoctl};
    let version = 0u32;
    let mut info = TCP_INFO_v0::default();
    let mut length = 0;
    // Synchronous Winsock query, with disjoint input and output valid for the call.
    let result = unsafe {
        WSAIoctl(
            SOCKET(socket.as_raw_socket() as usize),
            SIO_TCP_INFO,
            Some((&raw const version).cast()),
            size_of::<u32>() as u32,
            Some((&raw mut info).cast()),
            size_of::<TCP_INFO_v0>() as u32,
            &mut length,
            None,
            None,
        )
    };
    (result == 0 && length as usize >= size_of::<TCP_INFO_v0>())
        .then_some(u64::from(info.BytesRetrans))
}

#[cfg(target_os = "linux")]
fn retransmissions(socket: &TcpStream) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut length = size_of::<libc::tcp_info>() as libc::socklen_t;
    // The kernel receives the full initialized output capacity via length.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut length,
        )
    };
    // Older kernels may return the stable prefix of the libc structure.
    let needed = std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + size_of::<u32>();
    if result != 0 || (length as usize) < needed {
        return None;
    }
    // SAFETY: The integer-only struct was zero-initialized before the kernel filled its prefix.
    Some(u64::from(unsafe { info.assume_init() }.tcpi_total_retrans))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn retransmissions(_: &TcpStream) -> Option<u64> {
    None
}

pub(crate) fn run() {
    let mode = std::env::args()
        .nth(2)
        .expect("--mixed-direct raw|socks|tun [seconds]");
    assert!(matches!(mode.as_str(), "raw" | "socks" | "tun"));
    let seconds: u64 = std::env::args().nth(3).map_or(15, |s| s.parse().unwrap());
    assert!((1..=300).contains(&seconds));
    let wall = Duration::from_secs(seconds);
    let mut tun = (mode == "tun").then(|| start_child("--mixed-tun-child"));
    if let Some((_, _, control)) = &mut tun {
        let mut signal = [0];
        control.read_exact(&mut signal).unwrap();
        assert_eq!(signal, [1]);
    }
    let socks = (mode == "socks").then(start_proxy);
    let proxy = socks.as_ref().map(|s| s.0);
    let pid = socks
        .as_ref()
        .map(|s| s.1)
        .or_else(|| tun.as_ref().map(|t| t.0.0.id()));

    let dns_origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    dns_origin
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let dst = SocketAddrV4::new(
        if tun.is_some() {
            DNS
        } else {
            Ipv4Addr::LOCALHOST
        },
        if tun.is_some() {
            53
        } else {
            dns_origin.local_addr().unwrap().port()
        },
    );
    // The Wintun path must choose its own source address.
    let dns_source = if tun.is_some() {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let dns_client = UdpSocket::bind((dns_source, 0)).unwrap();
    dns_client.connect(dst).unwrap();
    dns_client.set_read_timeout(Some(PROBE_TIMEOUT)).unwrap();
    let socks_dns = proxy.map(Client::<0>::connect);
    let ip = if tun.is_some() {
        exchange_dns(&dns_client, None, dst, 0, HOST).expect("TUN Fake-IP query")
    } else {
        Ipv4Addr::LOCALHOST
    };
    if tun.is_some() {
        assert_eq!(&ip.octets()[..3], &ADAPTER.octets()[..3]);
    }

    let open = |target: &TcpListener| {
        let port = target.local_addr().unwrap().port();
        let start = Instant::now();
        let mut reader = match proxy {
            Some(proxy) => connect(proxy, ip, port).expect("SOCKS5 DIRECT"),
            None => TcpStream::connect_timeout(&(ip, port).into(), IO_TIMEOUT).unwrap(),
        };
        let opened = start.elapsed();
        configure(&reader);
        let mut writer = accept(target);
        configure(&writer);
        writer.write_all(&[0x6d]).unwrap();
        let mut first = [0];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(first, [0x6d]);
        (reader, writer, opened, start.elapsed())
    };
    let target = listener();
    let flows: Vec<_> = (0..LANES).map(|_| open(&target)).collect();
    let (mut ping, mut echo, _, _) = open(&target);
    let parent = std::process::id();
    let harness_before = sample(parent);
    let before = pid.map(sample);
    let start = Instant::now();
    let end = start + wall;
    let (tcp, dns, bytes, replays) = std::thread::scope(|scope| {
        scope.spawn(move || {
            let handler =
                DnsHandler::new(Arc::new(FakeIpPool::new()), &ClientDnsSettings::default());
            let mut bytes = [0; 1232];
            while Instant::now() < end {
                if let Ok((n, from)) = dns_origin.recv_from(&mut bytes)
                    && let DnsVerdict::Answer { bytes, .. } =
                        handler.handle_query(&bytes[..n]).unwrap()
                {
                    dns_origin.send_to(&bytes, from).unwrap();
                }
            }
        });
        scope.spawn(move || {
            let mut byte = [0];
            while echo.read_exact(&mut byte).is_ok() {
                echo.write_all(&byte).unwrap();
            }
        });
        let tcp = scope.spawn(move || {
            Latency::run(end, || {
                ping.write_all(&[0xa7])?;
                let mut byte = [0];
                ping.read_exact(&mut byte)?;
                if byte != [0xa7] {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(())
            })
        });
        let dns = scope.spawn(move || {
            let mut id = 10u16;
            Latency::run(end, || {
                id = id.wrapping_add(1);
                exchange_dns(
                    &dns_client,
                    socks_dns.as_ref(),
                    dst,
                    id,
                    "probe.corduit-load.test",
                )
                .map(drop)
            })
        });
        let lanes: Vec<_> = flows
            .into_iter()
            .enumerate()
            .map(|(lane, (reader, writer, opened, first))| {
                println!(
                    "mode={mode} lane={lane} connect_us={} first_payload_us={}",
                    opened.as_micros(),
                    first.as_micros()
                );
                scope.spawn(move || download(reader, writer, end))
            })
            .collect();
        let mut bytes = 0;
        let mut replayed = Some(0);
        for lane in lanes {
            let (received, retransmitted) = lane.join().unwrap();
            bytes += received;
            replayed = replayed.zip(retransmitted).map(|(a, b)| a + b);
        }
        (tcp.join().unwrap(), dns.join().unwrap(), bytes, replayed)
    });
    let elapsed = start.elapsed();
    let harness_after = sample(parent);
    let retransmit_unit = if cfg!(windows) { "bytes" } else { "segments" };
    print!(
        "mode={mode} lanes={LANES} bytes={bytes} workload_ms={} elapsed_ms={} harness_cpu_ms={} origin_retransmitted_{retransmit_unit}={}",
        wall.as_millis(),
        elapsed.as_millis(),
        harness_after.cpu_ms - harness_before.cpu_ms,
        replays.map_or_else(|| "null".into(), |n| n.to_string())
    );
    if let Some((before, after)) = before.zip(pid.map(sample)) {
        print!(
            " proxy_cpu_ms={} rss={}",
            after.cpu_ms - before.cpu_ms,
            after.rss
        );
        #[cfg(windows)]
        print!(" private={}", after.private);
    }
    tcp.print("short_tcp");
    dns.print("dns");
    println!();
    if let Some((child, _, mut control)) = tun.take() {
        control.write_all(&[0]).unwrap();
        let mut child = child;
        assert!(child.0.wait().unwrap().success());
    }
}
