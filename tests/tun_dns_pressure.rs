#![cfg(feature = "std")]

mod tun_peer;

use bytes::BytesMut;
use corduit::netstack::solidtcp::packet::{
    TcpFlags, TransportInfo, build_ipv4_tcp, build_ipv4_udp, parse_packet,
};
use corduit::netstack::solidtcp::{ClientDnsMode, ClientDnsSettings};
use corduit::netstack::{DEFAULT_TUN_MTU, TunPacketProcessor};
use recurse_x::edns::{Ecs, Edns, EdnsOption};
use recurse_x::{Message, Name, RData, Rcode, RrType};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const BUDGET: Duration = Duration::from_millis(1500);

fn fill_tcp_dns_slots(processor: &TunPacketProcessor, rx: &mpsc::Receiver<BytesMut>) {
    const TCP_FLOWS: u16 = 16;
    const FIRST_PORT: u16 = 41000;
    for port in FIRST_PORT..=FIRST_PORT + TCP_FLOWS {
        processor
            .process_packet(&build_ipv4_tcp(
                CLIENT,
                SERVER,
                port,
                53,
                1000,
                0,
                TcpFlags::syn_only(),
                64240,
                &[],
                None,
            ))
            .unwrap();
        let response = rx.recv_timeout(tun_peer::TIMEOUT).unwrap();
        let packet = parse_packet(&response).unwrap();
        assert_eq!(packet.src_socket(), Some((SERVER, 53).into()));
        assert_eq!(packet.dst_socket(), Some((CLIENT, port).into()));
        let TransportInfo::Tcp(tcp) = packet.transport else {
            panic!("expected a TCP DNS handshake response");
        };
        assert!(tcp.flags.syn && tcp.flags.ack && !tcp.flags.rst);
        if port < FIRST_PORT + TCP_FLOWS {
            processor
                .process_packet(&build_ipv4_tcp(
                    CLIENT,
                    SERVER,
                    port,
                    53,
                    1001,
                    tcp.seq.wrapping_add(1),
                    TcpFlags::ack_only(),
                    64240,
                    &[],
                    None,
                ))
                .unwrap();
        } else {
            let response = rx.recv_timeout(tun_peer::TIMEOUT).unwrap();
            let packet = parse_packet(&response).unwrap();
            let TransportInfo::Tcp(tcp) = packet.transport else {
                panic!("expected a TCP DNS reset after exhausting the slots");
            };
            assert!(tcp.flags.rst);
            assert_eq!(tcp.dst_port, port);
        }
    }
    assert_eq!(processor.connection_count(), usize::from(TCP_FLOWS));
    assert_eq!(processor.stats().snapshot().tcp_dns_flow_limit, 1);
}

#[test]
fn local_dns_keeps_answering_when_the_proxied_doh_workers_and_queue_are_full() {
    let egress = TcpListener::bind("127.0.0.1:0").unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    let bootstrap = UdpSocket::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    bootstrap.set_nonblocking(true).unwrap();
    let upstream = direct.local_addr().unwrap();
    let bootstrap_addr = bootstrap.local_addr().unwrap();
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let inbound_port = inbound.local_addr().unwrap().port();
    let config = format!(
        r##"{{
            "inbounds": [{{"type":"socks5","tag":"local","listen":"127.0.0.1","port":{inbound_port}}}],
            "outbounds": [{{"type":"direct","tag":"DIRECT"}},
                          {{"type":"socks5","tag":"peer","server":"127.0.0.1","port":{}}},
                          {{"type":"selector","tag":"exit","outbounds":["peer"]}}],
            "dns": {{"enhanced-mode":"fake-ip","query-budget-ms":{},
                     "default-nameserver":["{bootstrap_addr}"],
                     "proxy-server-nameserver":["{bootstrap_addr}"],
                     "nameservers":["https://{upstream}/dns-query#localhost#proxy=exit"]}},
            "rules": [{{"type":"match","outbound":"DIRECT"}}]
        }}"##,
        egress.local_addr().unwrap().port(),
        BUDGET.as_millis()
    );
    drop(inbound);
    corduit::api::start_proxy_from_yaml(config).unwrap();
    let (tx, rx) = mpsc::channel::<BytesMut>();
    let local_v6: Ipv6Addr = "2001:db8::123".parse().unwrap();
    let dns = ClientDnsSettings::from_parts(
        ClientDnsMode::FakeIp,
        "198.18.0.0/16",
        &[],
        &[("v6.local.test".into(), vec![local_v6.into()])],
    )
    .unwrap()
    .with_ipv6(true);
    let processor = TunPacketProcessor::new_with_dns(
        (Ipv4Addr::LOCALHOST, inbound_port).into(),
        DEFAULT_TUN_MTU,
        tx,
        dns,
    );

    let send = |id: u16, name: &str, kind| {
        let mut query = Message::query(id, Name::from_ascii(name).unwrap(), kind, true);
        let mut edns = Edns::new(1232);
        edns.options.push(EdnsOption::Ecs(
            Ecs::ipv4([192, 0, 2, 0].into(), 24).unwrap(),
        ));
        query.edns = Some(edns);
        processor
            .process_packet(&build_ipv4_udp(
                CLIENT,
                SERVER,
                40000,
                53,
                &query.to_bytes().unwrap(),
            ))
            .unwrap();
    };
    let receive = |timeout| {
        let bytes = rx.recv_timeout(timeout).unwrap();
        let packet = parse_packet(&bytes).unwrap();
        assert_eq!(packet.src_socket(), Some((SERVER, 53).into()));
        assert_eq!(packet.dst_socket(), Some((CLIENT, 40000).into()));
        let answer = Message::parse(&bytes[packet.payload_offset + 8..]).unwrap();
        assert!(answer.flags.qr);
        assert!(answer.edns.as_ref().and_then(Edns::ecs).is_none());
        answer
    };
    let local = |first: u16, deadline: Instant| {
        let mut a = [Duration::ZERO; 128];
        let mut aaaa = [Duration::ZERO; 128];
        for (index, (a, aaaa)) in a.iter_mut().zip(aaaa.iter_mut()).enumerate() {
            let id = first + 2 * index as u16;
            for (id, name, kind, elapsed) in [
                (id, "local.test", RrType::A, a),
                (id + 1, "v6.local.test", RrType::AAAA, aaaa),
            ] {
                let start = Instant::now();
                send(id, name, kind);
                let answer = receive(deadline.saturating_duration_since(Instant::now()));
                *elapsed = start.elapsed();
                assert_eq!((answer.id, answer.flags.rcode), (id, Rcode::NOERROR));
                assert_eq!(answer.answers.len(), 1);
                match &answer.answers[0].rdata {
                    RData::A(ip) if kind == RrType::A => assert_eq!(&ip.octets()[..2], &[198, 18]),
                    RData::Aaaa(ip) if kind == RrType::AAAA => assert_eq!(*ip, local_v6),
                    data => panic!("unexpected local {kind:?} response {data:?}"),
                }
            }
        }
        a.sort_unstable();
        aaaa.sort_unstable();
        (a[126], aaaa[126])
    };
    let idle_p99 = local(1000, Instant::now() + BUDGET);
    fill_tcp_dns_slots(&processor, &rx);

    let start = Instant::now();
    for id in 0..4 {
        send(id, &format!("slot{id}.test"), RrType::TXT);
    }
    let stalled: Vec<_> = (0..4)
        .map(|_| tun_peer::accept(&egress, upstream))
        .collect();
    let queued = Instant::now();
    for id in 4..69 {
        send(id, &format!("queue{id}.test"), RrType::TXT);
    }
    let refused = receive((start + BUDGET).saturating_duration_since(Instant::now()));
    assert_eq!((refused.id, refused.flags.rcode), (68, Rcode::SERVFAIL));
    let loaded_p99 = local(2000, start + BUDGET);
    eprintln!(
        "local_a_idle_p99_us={} local_aaaa_idle_p99_us={} local_a_saturated_p99_us={} local_aaaa_saturated_p99_us={}",
        idle_p99.0.as_micros(),
        idle_p99.1.as_micros(),
        loaded_p99.0.as_micros(),
        loaded_p99.1.as_micros()
    );

    let finish = queued + BUDGET + Duration::from_millis(500);
    let mut seen = [false; 68];
    for _ in 0..seen.len() {
        let answer = receive(finish.saturating_duration_since(Instant::now()));
        assert_eq!(answer.flags.rcode, Rcode::SERVFAIL);
        assert!(answer.answers.is_empty());
        assert!(!std::mem::replace(&mut seen[usize::from(answer.id)], true));
    }
    let stats = processor.stats().snapshot();
    assert_eq!(stats.dns_upstream_rejected, 1);
    assert!(stats.dns_upstream_deadlines > 0);
    eprintln!(
        "upstream_budget_ms={} answers_drained_ms={} upstream_rejected={} upstream_deadlines={} tcp_dns_flow_limit={}",
        BUDGET.as_millis(),
        queued.elapsed().as_millis(),
        stats.dns_upstream_rejected,
        stats.dns_upstream_deadlines,
        stats.tcp_dns_flow_limit,
    );
    drop(stalled);
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(direct.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    assert_eq!(
        bootstrap.recv(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    processor.stop();
    corduit::api::stop_proxy().unwrap();
}
