//! Exercise the bounded TUN DNS queue and Fake-IP leases without a system VPN.
use crate::{IO_TIMEOUT, checkpoint, configure, sample, start_child};
use bytes::Bytes;
use corduit::netstack::solidtcp::packet::{build_ipv4_udp, parse_packet};
use corduit::netstack::{DEFAULT_TUN_MTU, TunPacketProcessor, packet_queue};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const NAMES: usize = 16384;
const PASSES: usize = 4;
const BATCH: usize = 32;
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const QUERY: &[u8] =
    b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x040000\x04test\x00\x00\x01\x00\x01";

fn question(id: usize) -> [u8; QUERY.len()] {
    let mut query = [0; QUERY.len()];
    query.copy_from_slice(QUERY);
    query[..2].copy_from_slice(&(id as u16).to_be_bytes());
    for (index, byte) in query[13..17].iter_mut().enumerate() {
        *byte = b"0123456789abcdef"[(id >> (12 - 4 * index)) & 15];
    }
    query
}

pub(crate) fn child(addr: SocketAddr) {
    assert!(addr.ip().is_loopback());
    let mut control = TcpStream::connect_timeout(&addr, IO_TIMEOUT).unwrap();
    configure(&control);
    let (tx, rx) = packet_queue::channel(BATCH);
    let processor = TunPacketProcessor::new(addr.port(), DEFAULT_TUN_MTU, tx.clone());
    let mut leases = vec![0u16; NAMES];
    let mut used = vec![false; 1 << 16];
    checkpoint(&mut control, 1);
    for pass in 0..PASSES {
        for base in (0..NAMES).step_by(BATCH) {
            for id in base..base + BATCH {
                let packet = build_ipv4_udp(CLIENT, SERVER, 40000, 53, &question(id));
                processor
                    .process_owned(Bytes::from(packet).try_into_mut().unwrap())
                    .unwrap();
            }
            let mut seen = [false; BATCH];
            for _ in 0..BATCH {
                let packet = rx.recv_timeout(IO_TIMEOUT).unwrap();
                let parsed = parse_packet(&packet).unwrap();
                assert_eq!(parsed.src_socket(), Some((SERVER, 53).into()));
                assert_eq!(parsed.dst_socket(), Some((CLIENT, 40000).into()));
                let answer = &packet[parsed.payload_offset + 8..];
                assert_eq!(answer.len(), QUERY.len() + 16);
                let id = usize::from(u16::from_be_bytes([answer[0], answer[1]]));
                assert!((base..base + BATCH).contains(&id));
                assert!(!std::mem::replace(&mut seen[id - base], true));
                assert_eq!(&answer[2..12], &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                assert_eq!(&answer[12..QUERY.len()], &question(id)[12..]);
                let record = &answer[QUERY.len()..];
                assert_eq!(
                    &record[..14],
                    &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 198, 18]
                );
                let offset = u16::from_be_bytes([record[14], record[15]]);
                assert!(offset >= 3);
                if pass == 0 {
                    assert!(!std::mem::replace(&mut used[usize::from(offset)], true));
                    leases[id] = offset;
                } else {
                    assert_eq!(leases[id], offset);
                }
            }
        }
    }
    let stats = processor.stats().snapshot();
    assert_eq!(stats.dns_responses, (NAMES * PASSES) as u64);
    assert_eq!(stats.packets_dropped, 0);
    assert_eq!(tx.dropped_packets(), 0);
    checkpoint(&mut control, 2);
    checkpoint(&mut control, 3);
    processor.reset_fake_ip_pool();
    checkpoint(&mut control, 4);
    processor.stop();
}

pub(crate) fn run() {
    let (mut child, _listener, mut control) = start_child("--tun-dns-child");
    let pid = child.0.id();
    println!("dns_pid={pid}");
    let mut measure = |id| {
        let mut ready = [0];
        control.read_exact(&mut ready).unwrap();
        let arrived = Instant::now();
        assert_eq!(ready, [id]);
        if id == 3 {
            println!("dns_idle_checkpoint");
            std::thread::sleep(Duration::from_secs(4));
        }
        let snapshot = sample(pid);
        let released = Instant::now();
        control.write_all(&[id]).unwrap();
        (snapshot, if id == 1 { released } else { arrived })
    };
    let (warm, start) = measure(1);
    let (loaded, end) = measure(2);
    let (idle, _) = measure(3);
    let (cleared, _) = measure(4);
    assert!(child.0.wait().unwrap().success());
    let elapsed = end.duration_since(start);
    #[cfg(windows)]
    print!(
        "warm_private={} loaded_private={} idle_private={} cleared_private={} ",
        warm.private, loaded.private, idle.private, cleared.private
    );
    println!(
        "names={NAMES} queries={} batch={BATCH} warm_rss={} loaded_rss={} idle_rss={} cleared_rss={} elapsed_ms={} cpu_ms={} queries_per_s={:.0}",
        NAMES * PASSES,
        warm.rss,
        loaded.rss,
        idle.rss,
        cleared.rss,
        elapsed.as_millis(),
        loaded.cpu_ms.checked_sub(warm.cpu_ms).unwrap(),
        (NAMES * PASSES) as f64 / elapsed.as_secs_f64()
    );
}
