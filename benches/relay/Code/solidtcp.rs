//! Synthetic raw IPv4/TCP client in the measured stack process. The parent
//! terminates the SOCKS connections locally and verifies both directions.
use crate::{CONNECTIONS, IO_TIMEOUT, Sample, accept, checkpoint, configure, sample, start_child};
use corduit::netstack::packet_queue::{self, PacketReceiver};
use corduit::netstack::solidtcp::SolidStack;
use corduit::netstack::solidtcp::packet::{
    TcpFlags, TcpInfo, TransportInfo, build_ipv4_tcp, parse_packet,
};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const DST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const BLOCK: usize = 16 * 1024;
const ROUNDS: usize = 1024;

struct Client {
    port: u16,
    seq: u32,
    ack: u32,
}

impl Client {
    fn send(&mut self, stack: &SolidStack, flags: TcpFlags, payload: &[u8]) {
        let syn = flags.syn;
        stack
            .process_packet(&build_ipv4_tcp(
                CLIENT,
                DST,
                self.port,
                443,
                self.seq,
                self.ack,
                flags,
                65535,
                payload,
                syn.then_some(1340),
            ))
            .unwrap();
        self.seq = self.seq.wrapping_add(payload.len() as u32 + u32::from(syn));
    }

    fn receive(&self, rx: &PacketReceiver) -> (TcpInfo, packet_queue::QueuedPacket) {
        let packet = rx.recv_timeout(IO_TIMEOUT).unwrap();
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(parsed.src_addr, DST);
        assert_eq!(parsed.dst_addr, CLIENT);
        let TransportInfo::Tcp(tcp) = parsed.transport else {
            panic!("expected TCP")
        };
        assert_eq!((tcp.src_port, tcp.dst_port), (443, self.port));
        assert!(tcp.flags.ack && !tcp.flags.rst && !tcp.flags.fin);
        (tcp, packet)
    }

    fn echo(&mut self, stack: &SolidStack, rx: &PacketReceiver, bytes: &[u8]) {
        for segment in bytes.chunks(1024) {
            self.send(stack, TcpFlags::psh_ack(), segment);
        }
        let mut expected = bytes;
        let deadline = Instant::now() + IO_TIMEOUT;
        while !expected.is_empty() {
            assert!(Instant::now() < deadline, "echo timed out");
            let (tcp, packet) = self.receive(rx);
            if tcp.payload_len == 0 {
                continue;
            }
            assert_eq!(tcp.seq, self.ack);
            assert_eq!(tcp.ack, self.seq);
            let (prefix, rest) = expected.split_at(tcp.payload_len);
            assert_eq!(&packet[packet.len() - prefix.len()..], prefix);
            self.ack = self.ack.wrapping_add(tcp.payload_len as u32);
            expected = rest;
        }
        self.send(stack, TcpFlags::ack_only(), &[]);
    }

    /// Drop the first data segment, keep the contiguous suffix and ACK the gap.
    fn echo_with_loss(
        &mut self,
        stack: &SolidStack,
        rx: &PacketReceiver,
        bytes: &[u8],
    ) -> Duration {
        for segment in bytes.chunks(1024) {
            self.send(stack, TcpFlags::psh_ack(), segment);
        }
        let deadline = Instant::now() + IO_TIMEOUT;
        let base = self.ack;
        let mut lost = None;
        let mut suffix = 0;
        let mut recovered = None;
        while suffix < bytes.len() || recovered.is_none() {
            assert!(Instant::now() < deadline, "loss recovery timed out");
            let (tcp, packet) = self.receive(rx);
            if tcp.payload_len == 0 {
                continue;
            }
            assert_eq!(tcp.ack, self.seq);
            let start = tcp.seq.wrapping_sub(base) as usize;
            let end = start + tcp.payload_len;
            if let Some((when, missing)) = lost {
                assert_eq!(
                    &packet[packet.len() - tcp.payload_len..],
                    &bytes[start..end]
                );
                if start == 0 {
                    assert!(end >= missing && recovered.is_none());
                    recovered = Some(Instant::now() - when);
                } else {
                    assert_eq!(start, suffix);
                }
                suffix = suffix.max(end);
                if recovered.is_some() {
                    self.ack = base.wrapping_add(suffix as u32);
                }
                self.send(stack, TcpFlags::ack_only(), &[]);
            } else {
                assert_eq!(start, 0);
                lost = Some((Instant::now(), end));
                suffix = end;
            }
        }
        recovered.unwrap()
    }
}

pub(crate) fn child(addr: SocketAddr, loss: bool) {
    assert!(addr.ip().is_loopback());
    let mut control = TcpStream::connect_timeout(&addr, IO_TIMEOUT).unwrap();
    configure(&control);
    let (tx, rx) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
    let mut stack = SolidStack::builder().proxy_addr(addr).mtu(1400).build();
    stack.set_tun_tx(tx.clone());
    stack.start();
    let mut first = None;
    for id in 0..CONNECTIONS {
        let mut client = Client {
            port: 40000 + id as u16,
            seq: 1,
            ack: 0,
        };
        client.send(&stack, TcpFlags::syn_only(), &[]);
        let (syn, _) = client.receive(&rx);
        assert!(syn.flags.syn && syn.ack == client.seq);
        client.ack = syn.seq.wrapping_add(1);
        client.echo(&stack, &rx, &[id as u8]);
        if id == 0 {
            first = Some(client);
            checkpoint(&mut control, 1);
        }
    }
    assert_eq!(stack.connection_count(), CONNECTIONS);
    checkpoint(&mut control, 2);
    let mut first = first.unwrap();
    let mut payload = [0; BLOCK];
    let mut recoveries = Vec::new();
    for id in 0..ROUNDS {
        fill(&mut payload, id);
        if loss && id % 128 == 0 {
            recoveries.push(first.echo_with_loss(&stack, &rx, &payload));
        } else {
            first.echo(&stack, &rx, &payload);
        }
    }
    assert_eq!(tx.dropped_packets(), 0);
    checkpoint(&mut control, 3);
    if loss {
        println!(
            "injected_losses={} recovery_us={:?}",
            recoveries.len(),
            recoveries
                .iter()
                .map(Duration::as_micros)
                .collect::<Vec<_>>()
        );
    }
    stack.stop();
    assert_eq!(stack.connection_count(), 0);
    checkpoint(&mut control, 4);
}

fn fill(block: &mut [u8], id: usize) {
    for (offset, byte) in block.iter_mut().enumerate() {
        *byte = ((offset * 17 + id) % 251) as u8;
    }
}

fn measure(control: &mut TcpStream, pid: u32, id: u8) -> (Sample, Instant) {
    let mut ready = [0];
    control.read_exact(&mut ready).unwrap();
    let arrived = Instant::now();
    assert_eq!(ready, [id]);
    if id <= 2 {
        // Allow the transient dialers to retire at both idle checkpoints.
        println!("idle_checkpoint={id}");
        std::thread::sleep(Duration::from_secs(4));
    }
    let snapshot = sample(pid);
    let released = Instant::now();
    control.write_all(&[id]).unwrap();
    (snapshot, if id <= 2 { released } else { arrived })
}

pub(crate) fn run(loss: bool) {
    let (mut child, listener, mut control) = start_child(if loss {
        "--solidtcp-loss-child"
    } else {
        "--solidtcp-child"
    });
    let pid = child.0.id();
    println!("solidtcp_pid={pid}");
    let mut peers = Vec::with_capacity(CONNECTIONS);
    let mut warm = None;
    for id in 0..CONNECTIONS {
        let mut stream = accept(&listener);
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request, [5, 1, 0, 1, 203, 0, 113, 1, 1, 187]);
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        let mut marker = [0];
        stream.read_exact(&mut marker).unwrap();
        assert_eq!(marker, [id as u8]);
        stream.write_all(&marker).unwrap();
        peers.push(stream);
        if id == 0 {
            warm = Some(measure(&mut control, pid, 1).0);
        }
    }
    let warm = warm.unwrap();
    let (idle, start) = measure(&mut control, pid, 2);
    let mut received = [0; BLOCK];
    let mut expected = [0; BLOCK];
    for id in 0..ROUNDS {
        peers[0].read_exact(&mut received).unwrap();
        fill(&mut expected, id);
        assert!(received == expected, "invalid upload at block {id}");
        peers[0].write_all(&received).unwrap();
    }
    let (loaded, end) = measure(&mut control, pid, 3);
    let elapsed = end.duration_since(start);
    let (closed, _) = measure(&mut control, pid, 4);
    assert!(child.0.wait().unwrap().success());
    #[cfg(windows)]
    print!(
        "warm_private={} idle_private={} delta_private={} loaded_private={} closed_private={} ",
        warm.private,
        idle.private,
        i128::from(idle.private) - i128::from(warm.private),
        loaded.private,
        closed.private
    );
    println!(
        "connections={CONNECTIONS} warm_rss={} idle_rss={} loaded_rss={} closed_rss={} echo_bytes_per_direction={} elapsed_ms={} cpu_ms={}",
        warm.rss,
        idle.rss,
        loaded.rss,
        closed.rss,
        ROUNDS * BLOCK,
        elapsed.as_millis(),
        loaded.cpu_ms.checked_sub(idle.cpu_ms).unwrap()
    );
}
