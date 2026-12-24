//! Real peer checks for the profile importer and the UDP submission contract.
#![cfg(feature = "std")]

use corduit::engine::config::UdpDelivery;
use corduit::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use corduit::engine::{Config, Corduit};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);

#[path = "../src/engine/outbound/test_peer.rs"]
mod test_peer;

fn check_tcp(proxy: &dyn OutboundProxy, http: &TcpListener, chained: bool) {
    let addr = http.local_addr().unwrap();
    http.set_nonblocking(true).unwrap();
    let host = if chained {
        "probe.invalid:80".to_string()
    } else {
        addr.to_string()
    };
    thread::scope(|scope| {
        let probe = scope.spawn(|| proxy.test_http_latency(&format!("http://{host}/probe"), WAIT));
        let deadline = Instant::now() + WAIT;
        let mut connection = loop {
            match http.accept() {
                Ok((io, _)) => break io,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    if probe.is_finished() {
                        panic!("probe ended before reaching origin: {:?}", probe.join());
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("origin accept failed: {e}"),
            }
        };
        connection.set_nonblocking(false).unwrap();
        connection.set_read_timeout(Some(WAIT)).unwrap();
        connection.set_write_timeout(Some(WAIT)).unwrap();
        if chained {
            let expected = format!(
                "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\n\r\n"
            );
            let mut head = vec![0; expected.len()];
            connection.read_exact(&mut head).unwrap();
            assert_eq!(head, expected.as_bytes());
            connection.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        }
        let request = format!("GET /probe HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let mut bytes = vec![0; request.len()];
        connection.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, request.as_bytes());
        connection
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
        drop(connection);
        probe.join().unwrap().unwrap();
    });
}

fn check_udp(proxy: &dyn OutboundProxy, udp: &UdpSocket, target: TargetAddr) {
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |source, payload| {
        let _ = tx.send((source.clone(), payload.to_vec()));
    });
    let replies = 2;
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut previous = None;
            for seq in [1, 2] {
                let mut packet = [0; 64];
                let (n, peer) = udp.recv_from(&mut packet).unwrap();
                assert_eq!(&packet[..n], &[seq]);
                if let Some(last) = previous.replace(peer) {
                    assert_eq!(peer, last, "the UDP mapping changed between submissions");
                }
                for part in 0..replies {
                    udp.send_to(&[seq, part], peer).unwrap();
                }
            }
        });
        for seq in [1, 2] {
            proxy.udp_submit(&target, &[seq], &sink).unwrap();
            for part in 0..replies {
                let (source, payload) = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(source, target);
                assert_eq!(payload, [seq, part]);
            }
        }
    });
}

fn check_isolated_datagrams(proxy: &dyn OutboundProxy, udp: UdpSocket) {
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let target = TargetAddr::Ip(udp.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let sinks = [0, 1].map(|id| {
        let tx = tx.clone();
        UdpReplySink::new(move |addr, bytes| {
            let _ = tx.send((id, addr.clone(), bytes.to_vec()));
        })
    });
    let mut peers = Vec::new();
    for (id, sink) in sinks.iter().enumerate() {
        proxy.udp_submit(&target, &[id as u8], sink).unwrap();
        let mut bytes = [0; 8];
        let (size, peer) = udp.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], &[id as u8]);
        peers.push(peer);
    }
    assert_ne!(peers[0], peers[1]);
    for (id, part) in [(1, 1), (0, 1), (0, 2), (1, 2)] {
        udp.send_to(&[part], peers[id]).unwrap();
        assert_eq!(
            rx.recv_timeout(WAIT).unwrap(),
            (id, target.clone(), vec![part])
        );
    }
    thread::scope(|scope| {
        scope.spawn(|| {
            for seq in [8, 9] {
                let mut bytes = [0; 8];
                let (size, peer) = udp.recv_from(&mut bytes).unwrap();
                assert_eq!(&bytes[..size], &[seq]);
                assert!(!peers.contains(&peer));
                udp.send_to(&[seq], peer).unwrap();
                udp.send_to(&[42], peer).unwrap();
            }
        });
        for seq in [8, 9] {
            assert_eq!(proxy.relay_udp_packet(&target, &[seq]).unwrap(), [seq]);
        }
    });
    udp.send_to(&[7], peers[0]).unwrap();
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), (0, target, vec![7]));
}

fn check_peer(inbound: &str, outbound: &str, expected: UdpDelivery) {
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp_port = http.local_addr().unwrap().port();
    let udp_port = udp.local_addr().unwrap().port();
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    let inbound = format!(r#"{inbound},"listen":"127.0.0.1","listen_port":{port}"#);
    let dual_stack = outbound.starts_with("type: vmess,") || outbound.contains("2022-blake3-");
    let udp6 = dual_stack.then(|| UdpSocket::bind("[::1]:0").unwrap());
    let settings = match &udp6 {
        Some(socket) => test_peer::addressed_settings(
            &inbound,
            tcp_port,
            udp_port,
            socket.local_addr().unwrap().port(),
        ),
        None => test_peer::loopback_settings(&inbound, tcp_port, udp_port, false),
    };
    let profile = Config::import_yaml(&format!(
        "proxies:\n  - {{name: peer, server: 127.0.0.1, port: {port}, udp: true, {outbound}}}\n  - {{name: exit, type: http, server: 127.0.0.1, port: {tcp_port}}}\nproxy-groups:\n  - {{name: chain, type: relay, proxies: [peer, exit]}}\nrules: ['MATCH,peer']"
    )).unwrap();
    let index = profile
        .config
        .outbounds
        .iter()
        .position(|o| o.tag == "peer")
        .unwrap();
    let caps = profile
        .config
        .endpoint_capabilities()
        .nth(profile.config.inbounds.len() + index)
        .unwrap();
    assert!(caps.tcp);
    assert_eq!(caps.udp, expected);
    let engine = Corduit::from_profile(profile).unwrap();
    let proxy = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("peer")
        .unwrap();
    assert!(proxy.supports_udp());
    drop(reservation);
    let _peer = test_peer::temporary(settings);
    check_tcp(&*proxy, &http, false);
    let chain = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("chain")
        .unwrap();
    check_tcp(&*chain, &http, true);
    check_udp(&*proxy, &udp, TargetAddr::Ip(udp.local_addr().unwrap()));
    if let Some(udp6) = udp6 {
        check_udp(&*proxy, &udp6, TargetAddr::Ip(udp6.local_addr().unwrap()));
        for (socket, name) in [(&udp, "v4.test"), (&udp6, "v6.test")] {
            let target = TargetAddr::Domain(name.into(), socket.local_addr().unwrap().port());
            if outbound.contains("packet-encoding: packetaddr") {
                assert!(!proxy.accepts_udp_domain(false));
                let sink = UdpReplySink::new(|_, _| panic!("PacketAddr sent a domain"));
                assert!(proxy.udp_submit(&target, b"no", &sink).is_err());
            } else {
                assert!(proxy.accepts_udp_domain(false));
                check_udp(&*proxy, socket, target);
            }
        }
        check_isolated_datagrams(&*proxy, udp);
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn authenticated_socks5_tcp_and_udp() {
    check_peer(
        r#""type":"socks","users":[{"username":"user","password":"local-test"}]"#,
        "type: socks5, username: user, password: local-test",
        UdpDelivery::Association,
    );
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn shadowsocks_tcp_and_udp() {
    check_peer(
        r#""type":"shadowsocks","method":"aes-128-gcm","password":"local-test""#,
        "type: ss, cipher: aes-128-gcm, password: local-test",
        UdpDelivery::Association,
    );
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn shadowsocks_2022_tcp_and_udp() {
    use courierust::courierust_crypto::base64;
    for (method, len, identity, uot) in [
        ("2022-blake3-aes-128-gcm", 16, false, 0),
        ("2022-blake3-aes-256-gcm", 32, false, 0),
        ("2022-blake3-chacha20-poly1305", 32, false, 0),
        ("2022-blake3-aes-128-gcm", 16, true, 0),
        ("2022-blake3-aes-256-gcm", 32, true, 0),
        ("2022-blake3-aes-128-gcm", 16, false, 1),
        ("2022-blake3-chacha20-poly1305", 32, false, 2),
    ] {
        eprintln!("{method} identity={identity} uot={uot}");
        let key = || {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).unwrap();
            base64::encode(&bytes[..len])
        };
        let user = key();
        let (password, users, client) = if identity {
            let server = key();
            (
                server.clone(),
                format!(r#", "users":[{{"name":"test","password":"{user}"}}]"#),
                format!("{server}:{user}"),
            )
        } else {
            (user.clone(), String::new(), user)
        };
        let extra = if uot == 0 {
            String::new()
        } else {
            format!(", udp-over-tcp: true, udp-over-tcp-version: {uot}")
        };
        check_peer(
            &format!(r#""type":"shadowsocks","method":"{method}","password":"{password}"{users}"#),
            &format!("type: ss, cipher: {method}, password: '{client}'{extra}"),
            UdpDelivery::Association,
        );
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn vmess_tcp_and_udp() {
    for encoding in ["plain", "xudp", "packetaddr"] {
        eprintln!("VMess UDP encoding={encoding}");
        check_peer(
            r#""type":"vmess","users":[{"uuid":"5f717c6c-365f-48f3-b721-a30f114c8b47"}]"#,
            &format!(
                "type: vmess, uuid: 5f717c6c-365f-48f3-b721-a30f114c8b47, cipher: aes-128-gcm, alterId: 0, packet-encoding: {encoding}"
            ),
            UdpDelivery::Association,
        );
    }
}
