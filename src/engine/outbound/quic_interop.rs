//! Optional wire tests. The server binaries are supplied by the test runner.
use super::{OutboundProxy, TargetAddr, test_tls::CERT};
use crate::engine::config::{OutboundConfig, OutboundType};
use std::net::UdpSocket;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Server(Child, tempfile::TempDir);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const UUID: &str = "f8a3a191-6215-459d-9220-670f062f39a0";
fn start(kind: OutboundType) -> (Server, OutboundConfig) {
    start_with(kind, false, false)
}

fn start_with(kind: OutboundType, tuic_v4: bool, disable_udp: bool) -> (Server, OutboundConfig) {
    launch(kind, tuic_v4, disable_udp, None)
}

fn launch(
    kind: OutboundType,
    tuic_v4: bool,
    disable_udp: bool,
    sing_box: Option<&str>,
) -> (Server, OutboundConfig) {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    super::test_tls::write_fixture(dir.path());
    let addr = UdpSocket::bind(sing_box.unwrap_or("127.0.0.1:0"))
        .unwrap()
        .local_addr()
        .unwrap();
    let (env, args, settings) = match kind {
        OutboundType::Hysteria | OutboundType::Hysteria2 | OutboundType::Tuic
            if sing_box.is_some() =>
        {
            let (inbound, alpn) = if kind == OutboundType::Hysteria {
                (r#""type":"hysteria","up_mbps":100,"down_mbps":100,"users":[{"auth_str":"local-test"}]"#.to_string(), "hysteria")
            } else if kind == OutboundType::Hysteria2 {
                (
                    r#""type":"hysteria2","users":[{"password":"local-test"}]"#.to_owned(),
                    "h3",
                )
            } else {
                (
                    format!(
                        r#""type":"tuic","users":[{{"uuid":"{UUID}","password":"local-test"}}]"#
                    ),
                    "h3",
                )
            };
            let ip = addr.ip();
            let port = addr.port();
            let config = format!(
                r#"{{
                "log":{{"level":"info","output":"peer.log"}},
                "inbounds":[{{{inbound},"listen":"{ip}","listen_port":{port},
                "tls":{{"enabled":true,"alpn":["{alpn}"],"certificate_path":"cert.pem","key_path":"key.pem"}}}}],
                "outbounds":[{{"type":"direct","tag":"origin"}}],
                "route":{{"rules":[{{"ip_cidr":["127.0.0.1/32","::1/128"],"action":"route","outbound":"origin"}},{{"action":"reject"}}]}}
            }}"#
            );
            ("CORDUIT_SING_BOX", vec!["run"], config)
        }
        OutboundType::Masque => ("CORDUIT_MASQUE_GO", vec![], String::new()),
        OutboundType::Hysteria => (
            "CORDUIT_HYSTERIA_V1",
            vec!["server", "--no-check"],
            format!(
                r#"{{"listen":"{addr}","cert":"cert.pem","key":"key.pem","alpn":"hysteria","disable_udp":{disable_udp},"auth":{{"mode":"passwords","config":["local-test"]}}}}"#
            ),
        ),
        OutboundType::Hysteria2 => (
            "CORDUIT_HYSTERIA_V2",
            vec!["server", "--disable-update-check"],
            format!(
                r#"{{"listen":"{addr}","tls":{{"cert":"cert.pem","key":"key.pem"}},"auth":{{"type":"password","password":"local-test"}}}}"#
            ),
        ),
        OutboundType::Tuic if tuic_v4 => (
            "CORDUIT_TUIC_V4",
            vec![],
            format!(
                r#"{{"ip":"127.0.0.1","port":{},"token":["local-test"],"certificate":"cert.pem","private_key":"key.pem","alpn":["h3"],"max_udp_relay_packet_size":4096}}"#,
                addr.port()
            ),
        ),
        OutboundType::Tuic => (
            "CORDUIT_TUIC_V5",
            vec![],
            format!(
                r#"{{"server":"{addr}","certificate":"cert.pem","private_key":"key.pem","users":{{"{UUID}":"local-test"}},"alpn":["h3"],"udp_relay_ipv6":false,"max_external_packet_size":4096,"log_level":"debug"}}"#
            ),
        ),
        _ => unreachable!(),
    };
    let reference = std::fs::canonicalize(std::env::var_os(env).expect(env)).unwrap();
    let mut command = Command::new(&reference);
    if kind == OutboundType::Masque {
        command
            .args([
                "-b",
                &addr.to_string(),
                "-c",
                "cert.pem",
                "-k",
                "key.pem",
                "-t",
            ])
            .arg(format!(
                "https://localhost:{}/.well-known/masque/udp/{{target_host}}/{{target_port}}/",
                addr.port()
            ));
    } else {
        std::fs::write(dir.path().join("server.json"), settings).unwrap();
        command.args(args).args(["--config", "server.json"]);
    }
    let mut server = Server(command.current_dir(dir.path()).spawn().unwrap(), dir);
    let start = Instant::now();
    if sing_box.is_some() {
        super::test_peer::wait_ready(&mut server.0, server.1.path());
        if matches!(kind, OutboundType::Tuic | OutboundType::Hysteria2) {
            // Run the same profile through the reference parser, Corduit's
            // importer and the persisted profile loader before wire testing.
            use crate::engine::config::Config;
            let protocol = if kind == OutboundType::Tuic {
                format!(
                    r#""type":"tuic","uuid":"{UUID}","congestion_control":"new_reno","udp_relay_mode":"native","heartbeat":"10s""#
                )
            } else {
                r#""type":"hysteria2","up_mbps":1"#.to_owned()
            };
            let source = format!(
                r#"{{"outbounds":[{{{protocol},"tag":"edge","server":"{}","server_port":{},"password":"local-test","tls":{{"enabled":true,"server_name":"localhost","alpn":["h3"]}}}}]}}"#,
                addr.ip(),
                addr.port()
            );
            std::fs::write(server.1.path().join("client.json"), &source).unwrap();
            assert!(
                Command::new(&reference)
                    .current_dir(server.1.path())
                    .args(["check", "-c", "client.json"])
                    .status()
                    .unwrap()
                    .success()
            );
            let bytes = Config::import_json(&source).unwrap().to_binary().unwrap();
            let mut profile = Config::import_binary(&bytes).unwrap().config;
            let node = profile.outbounds.remove(0);
            assert_eq!(node.outbound_type, kind);
            return (server, node);
        }
    } else {
        while UdpSocket::bind(addr).is_ok() {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "{env} exited before binding {addr}"
            );
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{env} startup timed out"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let mut options = std::collections::HashMap::new();
    for (key, value) in [("password", "local-test"), ("sni", "localhost")] {
        options.insert(key.to_string(), nextjson::Value::String(value.into()));
    }
    if tuic_v4 {
        options.remove("password");
        options.insert("token".into(), nextjson::Value::from("local-test"));
        options.insert("version".into(), nextjson::Value::from(4));
    } else if kind == OutboundType::Tuic {
        options.insert("uuid".into(), nextjson::Value::String(UUID.into()));
    }
    if kind == OutboundType::Masque {
        options.insert("username".into(), nextjson::Value::String("local".into()));
        options.insert("alpn".into(), nextjson::from_str(r#"["h3"]"#).unwrap());
    }
    (
        server,
        OutboundConfig {
            tag: env.into(),
            outbound_type: kind,
            server: Some(addr.ip().to_string()),
            port: Some(addr.port()),
            options,
        },
    )
}

#[test]
#[ignore = "set CORDUIT_MASQUE_GO to masque-go cmd/proxy v0.7.0"]
fn reference_server_masque_http3_datagrams() {
    let (_server, cfg) = start(OutboundType::Masque);
    let mut proxy = super::MasqueOutbound::new(cfg).unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = TargetAddr::Ip(echo.local_addr().unwrap());
    let failure = proxy.relay_udp_packet(&target, b"untrusted").unwrap_err();
    assert!(
        failure
            .to_string()
            .to_ascii_lowercase()
            .contains("certificate"),
        "{failure}"
    );
    proxy.fixture_root = Some(CERT);
    echo.set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let sink = super::UdpReplySink::new(move |addr, bytes| {
        tx.send((addr.clone(), bytes.to_vec())).unwrap()
    });
    let mut previous = None;
    for size in [17, 1100, 1150, 0, 64] {
        if size == 1100 {
            // Oversized QUIC datagrams must leave the original mapping usable.
            for len in [1151, 2400] {
                let error = proxy.udp_submit(&target, &vec![0; len], &sink).unwrap_err();
                assert!(error.to_string().contains("exceeds packet size"), "{error}");
            }
        }
        let data = vec![size as u8; size];
        proxy.udp_submit(&target, &data, &sink).unwrap();
        let mut buf = [0; 1200];
        let (n, peer) = echo.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], data);
        assert_eq!(previous.get_or_insert(peer), &peer);
        for reply in [&data[..], b"second response"] {
            echo.send_to(reply, peer).unwrap();
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                (target.clone(), reply.to_vec())
            );
        }
    }

    // quic-go v0.67.0 initiates its first key update after 100 packets.
    // Keep the same request and UDP mapping across that transition.
    for seq in 0u32..220 {
        let data = seq.to_be_bytes();
        proxy.udp_submit(&target, &data, &sink).unwrap();
        let mut buf = [0; 5];
        let (n, peer) = echo.recv_from(&mut buf).unwrap();
        assert_eq!(previous, Some(peer));
        assert_eq!(buf[..n], data);
        echo.send_to(&data, peer).unwrap();
        let reply = rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_else(|e| panic!("missing response at sequence {seq}: {e}"));
        assert_eq!(reply, (target.clone(), data.to_vec()));
    }
    drop(sink);
    let worker = std::thread::spawn(move || {
        let mut buf = [0; 1200];
        let (n, peer) = echo.recv_from(&mut buf).unwrap();
        echo.send_to(&buf[..n], peer).unwrap();
    });
    assert_eq!(
        proxy.relay_udp_packet(&target, b"one-shot").unwrap(),
        b"one-shot"
    );
    worker.join().unwrap();
}

#[test]
#[ignore = "MASQUE UDP latency measurement, requires CORDUIT_MASQUE_GO"]
fn measure_masque_http3_datagrams() {
    let (_server, cfg) = start(OutboundType::Masque);
    let mut proxy = super::MasqueOutbound::new(cfg).unwrap();
    proxy.fixture_root = Some(CERT);
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let target = TargetAddr::Ip(echo.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    let sink = super::UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
    let mut packet = [0x55; 256];
    let mut buf = [0; 512];
    let mut samples = Vec::with_capacity(200);
    let mut mapping = None;
    for seq in 0u32..220 {
        packet[..4].copy_from_slice(&seq.to_be_bytes());
        let start = Instant::now();
        proxy.udp_submit(&target, &packet, &sink).unwrap();
        let (len, peer) = echo.recv_from(&mut buf).unwrap();
        assert_eq!(mapping.get_or_insert(peer), &peer);
        assert_eq!(buf[..len], packet);
        echo.send_to(&buf[..len], peer).unwrap();
        let reply = rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("missing response at sequence {seq}: {e}"));
        let elapsed = start.elapsed();
        assert_eq!(reply, packet);
        if seq >= 20 {
            samples.push(elapsed.as_nanos());
        }
    }
    println!("masque_udp_256_ns={samples:?}");
}

/// Span many QUIC packets and reuse the same stream after each acknowledged
/// block. Change the response so a local echo cannot satisfy the check.
pub(super) fn verify_stream_bytes(
    mut stream: impl std::io::Read + std::io::Write,
    mut origin: std::net::TcpStream,
) {
    use std::io::{Read, Write};
    const BLOCK: usize = 65_537;
    let timeout = Some(Duration::from_secs(10));
    origin.set_read_timeout(timeout).unwrap();
    origin.set_write_timeout(timeout).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut block = vec![0; BLOCK];
            for _ in 0..4 {
                origin.read_exact(&mut block).unwrap();
                for byte in &mut block {
                    *byte ^= 0xa5;
                }
                origin.write_all(&block).unwrap();
            }
        });
        let mut reply = vec![0; BLOCK];
        for round in 0..4 {
            let data: Vec<_> = (0..BLOCK).map(|i| ((i + round * 37) % 251) as u8).collect();
            stream.write_all(&data).unwrap();
            stream.flush().unwrap();
            stream.read_exact(&mut reply).unwrap();
            assert!(
                reply.iter().zip(&data).all(|(rx, tx)| *rx == *tx ^ 0xa5),
                "corrupt QUIC stream block {round}"
            );
        }
    });
}

#[cfg(any(feature = "hysteria", feature = "hysteria2", feature = "tuic"))]
mod tcp {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[cfg(all(feature = "tuic", feature = "hysteria", feature = "hysteria2"))]
    mod loss;

    fn rejects_untrusted_certificate(proxy: &dyn OutboundProxy) {
        let dest = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/probe?q=1", dest.local_addr().unwrap());
        let budget = Duration::from_secs(10);
        let err = proxy.test_http_latency(&url, budget).unwrap_err();
        assert!(
            matches!(err, crate::engine::error::Error::Tls { .. }),
            "{err}"
        );
        assert!(
            err.to_string().to_lowercase().contains("certificate"),
            "{err}"
        );
    }

    fn rejects_password(proxy: &dyn OutboundProxy) {
        let dest = TcpListener::bind("127.0.0.1:0").unwrap();
        dest.set_nonblocking(true).unwrap();
        let url = format!("http://{}/private", dest.local_addr().unwrap());
        let error = proxy
            .test_http_latency(&url, Duration::from_secs(5))
            .unwrap_err()
            .to_string()
            .to_lowercase();
        assert!(!error.contains("incorrect-test-password"));
        assert!(
            error.contains("reject") || error.contains("closed") || error.contains("reset"),
            "{error}"
        );
        assert_eq!(
            dest.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        proxy.disconnect().unwrap();
    }

    fn wrong_password(cfg: &OutboundConfig) -> OutboundConfig {
        let mut bad = cfg.clone();
        let key = if cfg.options.contains_key("token") {
            "token"
        } else {
            "password"
        };
        bad.options.insert(
            key.into(),
            nextjson::Value::String("incorrect-test-password".into()),
        );
        bad
    }

    const IPV4_ORIGIN: &str = "127.0.0.1:0";
    const IPV6_ORIGIN: &str = "[::1]:0";

    fn verify_chain_entry(proxy: std::sync::Arc<dyn OutboundProxy>, origin: &str) {
        use super::super::{ProxyRegistry, build_outbound_proxy, chain};
        let exit = TcpListener::bind(origin).unwrap();
        let addr = exit.local_addr().unwrap();
        exit.set_nonblocking(true).unwrap();
        let node = OutboundConfig {
            tag: "exit".into(),
            outbound_type: OutboundType::Http,
            server: Some(addr.ip().to_string()),
            port: Some(addr.port()),
            options: Default::default(),
        };
        let registry = ProxyRegistry::default();
        let members = [proxy.tag().to_owned(), node.tag.clone()];
        registry.write().insert(members[0].clone(), proxy.clone());
        registry.write().insert(
            members[1].clone(),
            build_outbound_proxy(&node).unwrap().unwrap(),
        );
        let budget = Duration::from_secs(10);
        let worker = std::thread::spawn(move || {
            let end = Instant::now() + budget;
            let mut io = loop {
                match exit.accept() {
                    Ok((io, _)) => break io,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("missing chained CONNECT: {e}"),
                }
            };
            io.set_nonblocking(false).unwrap();
            io.set_read_timeout(Some(budget)).unwrap();
            let expected = b"CONNECT final.invalid:443 HTTP/1.1\r\nHost: final.invalid:443\r\nProxy-Connection: keep-alive\r\n\r\n";
            let mut request = vec![0; expected.len()];
            io.read_exact(&mut request).unwrap();
            assert_eq!(request, expected);
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
            let mut data = [0; 4];
            io.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ping");
            io
        });
        let target = TargetAddr::Domain("final.invalid".into(), 443);
        let mut stream = chain::open(&registry, &members, &target, budget).unwrap();
        stream.set_read_timeout(Some(budget)).unwrap();
        stream.set_write_timeout(Some(budget)).unwrap();
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"hello");
        stream.write_all(b"ping").unwrap();
        stream.flush().unwrap();
        verify_stream_bytes(stream, worker.join().unwrap());
        proxy.disconnect().unwrap();
    }

    fn verified(
        proxy: &dyn OutboundProxy,
        [tcp_origin, udp_origin]: [&str; 2],
        large_udp: bool,
        extra_packets: usize,
    ) {
        let dest = TcpListener::bind(tcp_origin).unwrap();
        let url = format!("http://{}/probe?q=1", dest.local_addr().unwrap());
        dest.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let start = Instant::now();
            for status in [204, 204, 503] {
                let mut stream = loop {
                    match dest.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::WouldBlock
                                && start.elapsed() < Duration::from_secs(30) =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(err) => panic!("target accept: {err}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut buf = [0; 512];
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0 && request.len() < 4096);
                    request.extend_from_slice(&buf[..n]);
                }
                assert!(request.starts_with(b"GET /probe?q=1 HTTP/1.1\r\n"));
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n"
                )
                .unwrap();
            }
        });
        let budget = Duration::from_secs(10);
        for _ in 0..2 {
            proxy.test_http_latency(&url, budget).unwrap();
        }
        let err = proxy
            .test_http_latency(&url, budget)
            .unwrap_err()
            .to_string();
        assert!(err.contains("503"), "{err}");
        worker.join().unwrap();
        assert!(proxy.supports_udp());
        let sizes = [17, if large_udp { 2400 } else { 900 }];
        {
            let echo = UdpSocket::bind(udp_origin).unwrap();
            echo.set_read_timeout(Some(budget)).unwrap();
            let target = TargetAddr::Ip(echo.local_addr().unwrap());
            let worker = std::thread::spawn(move || {
                let mut buf = [0; 4096];
                for len in sizes.into_iter().chain(1..=extra_packets) {
                    let (n, addr) = echo.recv_from(&mut buf).unwrap();
                    assert_eq!(n, len);
                    echo.send_to(&buf[..n], addr).unwrap();
                }
            });
            for len in sizes.into_iter().chain(1..=extra_packets) {
                let payload: Vec<_> = (0..len).map(|i| i as u8).collect();
                assert_eq!(proxy.relay_udp_packet(&target, &payload).unwrap(), payload);
            }
            worker.join().unwrap();
        }
        proxy.disconnect().unwrap();
    }

    fn multiple_replies(proxy: &dyn OutboundProxy, udp_origin: &str) {
        let echo = UdpSocket::bind(udp_origin).unwrap();
        let target = TargetAddr::Ip(echo.local_addr().unwrap());
        let budget = Duration::from_secs(5);
        echo.set_read_timeout(Some(budget)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = super::super::UdpReplySink::new(move |from, data| {
            tx.send((from.clone(), data.to_vec())).unwrap()
        });
        let mut previous = None;
        for request in [b"first".as_slice(), b"next"] {
            proxy.udp_submit(&target, request, &sink).unwrap();
            let mut buf = [0; 16];
            let (n, addr) = echo.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], request);
            assert_eq!(previous.get_or_insert(addr), &addr);
            for response in [b"one".as_slice(), b"two"] {
                echo.send_to(response, addr).unwrap();
                assert_eq!(
                    rx.recv_timeout(budget).unwrap(),
                    (target.clone(), response.to_vec())
                );
            }
        }
    }

    // The pinned peer suite runs serially. Exercise the same process-wide
    // notification the host sends when a TUN binding changes.
    #[cfg(feature = "hysteria2")]
    fn change_network(proxy: &dyn OutboundProxy, origin: &str) {
        use courierust::courierust_net::outbound::network_changed;
        let echo = UdpSocket::bind(origin).unwrap();
        let target = TargetAddr::Ip(echo.local_addr().unwrap());
        let timeout = Duration::from_secs(5);
        echo.set_read_timeout(Some(timeout)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = super::super::UdpReplySink::new(move |_, data| tx.send(data.to_vec()).unwrap());
        let mut bytes = [0; 32];
        proxy.udp_submit(&target, b"old", &sink).unwrap();
        let (n, old) = echo.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], b"old");
        std::thread::scope(|scope| {
            let (done, result) = std::sync::mpsc::channel();
            let target = &target;
            scope.spawn(move || {
                done.send(proxy.relay_udp_packet(target, b"waiting"))
                    .unwrap()
            });
            let (n, waiting) = echo.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..n], b"waiting");
            network_changed();
            echo.send_to(b"late", waiting).unwrap();
            echo.send_to(b"old mapping", old).unwrap();
            assert!(result.recv_timeout(timeout).unwrap().is_err());
        });
        assert!(proxy.supports_udp());
        proxy.udp_submit(&target, b"new", &sink).unwrap();
        let (n, fresh) = echo.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], b"new");
        echo.send_to(b"current", fresh).unwrap();
        assert_eq!(rx.recv_timeout(timeout).unwrap(), b"current");
    }

    #[cfg(feature = "hysteria")]
    #[test]
    #[ignore = "requires CORDUIT_SING_BOX with Hysteria v1"]
    fn sing_box_hysteria_v1_tcp_and_udp() {
        for origin in [IPV4_ORIGIN, IPV6_ORIGIN] {
            let (_server, cfg) = launch(OutboundType::Hysteria, false, false, Some(origin));
            let mut bad = super::super::HysteriaOutbound::new(wrong_password(&cfg)).unwrap();
            bad.fixture_root = Some(CERT);
            rejects_password(&bad);
            let mut proxy = super::super::HysteriaOutbound::new(cfg).unwrap();
            rejects_untrusted_certificate(&proxy);
            proxy.fixture_root = Some(CERT);
            multiple_replies(&proxy, origin);
            verified(&proxy, [origin; 2], true, 0);
            verify_chain_entry(std::sync::Arc::new(proxy), origin);
        }
    }

    #[cfg(feature = "tuic")]
    #[test]
    #[ignore = "requires CORDUIT_SING_BOX with TUIC v5"]
    fn sing_box_tuic_v5_tcp_and_udp() {
        for origin in [IPV4_ORIGIN, IPV6_ORIGIN] {
            let (_server, cfg) = launch(OutboundType::Tuic, false, false, Some(origin));
            check_tuic(cfg, false, origin);
        }
    }

    #[cfg(feature = "hysteria")]
    #[test]
    #[ignore = "set CORDUIT_HYSTERIA_V1 to Hysteria v1.3.5"]
    fn reference_server_v1_tcp_roundtrip() {
        let (_server, cfg) = start(OutboundType::Hysteria);
        let mut bad = super::super::HysteriaOutbound::new(wrong_password(&cfg)).unwrap();
        bad.fixture_root = Some(CERT);
        rejects_password(&bad);
        let mut proxy = super::super::HysteriaOutbound::new(cfg).unwrap();
        rejects_untrusted_certificate(&proxy);
        proxy.fixture_root = Some(CERT);
        multiple_replies(&proxy, IPV4_ORIGIN);
        verified(&proxy, [IPV4_ORIGIN; 2], true, 0);
    }

    #[cfg(feature = "hysteria")]
    #[test]
    #[ignore = "set CORDUIT_HYSTERIA_V1 to Hysteria v1.3.5"]
    fn reference_server_v1_rejects_disabled_udp() {
        let (_server, cfg) = start_with(OutboundType::Hysteria, false, true);
        let mut proxy = super::super::HysteriaOutbound::new(cfg).unwrap();
        proxy.fixture_root = Some(CERT);
        let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = TargetAddr::Ip(echo.local_addr().unwrap());
        let sink = super::super::UdpReplySink::new(|_, _| panic!("UDP was refused"));
        let error = proxy
            .udp_submit(&target, b"denied", &sink)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("rejected UDP") || error.contains("did not negotiate"),
            "{error}"
        );
        echo.set_nonblocking(true).unwrap();
        assert_eq!(
            echo.recv(&mut [0; 8]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[cfg(feature = "hysteria2")]
    #[test]
    #[ignore = "set CORDUIT_HYSTERIA_V2 to Hysteria v2"]
    fn reference_server_v2_roundtrip() {
        let (_server, cfg) = start(OutboundType::Hysteria2);
        check_hysteria2(cfg, IPV4_ORIGIN);
    }

    #[cfg(feature = "hysteria2")]
    #[test]
    #[ignore = "requires CORDUIT_SING_BOX with Hysteria2 and IPv6 loopback"]
    fn sing_box_hysteria_v2_falls_back_from_silent_ipv4_to_ipv6() {
        use crate::common::socket::{DialContext, HostResolver};
        use std::net::SocketAddr;
        struct Mixed;
        impl HostResolver for Mixed {
            fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
                assert_eq!(host, "dual.test");
                Ok(vec![
                    ([127, 0, 0, 1], port).into(),
                    (std::net::Ipv6Addr::LOCALHOST, port).into(),
                ])
            }
        }
        let (_server, mut cfg) = launch(OutboundType::Hysteria2, false, false, Some(IPV6_ORIGIN));
        let silent = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, cfg.port.unwrap())).unwrap();
        silent.set_nonblocking(true).unwrap();
        cfg.server = Some("dual.test".into());
        let mut proxy = super::super::Hysteria2Outbound::new(cfg).unwrap();
        proxy.fixture_root = Some(CERT);
        DialContext::new(Some(std::sync::Arc::new(Mixed)), false).scope(|| {
            verified(&proxy, [IPV6_ORIGIN; 2], true, 0);
        });
        assert!(silent.recv(&mut [0; 2048]).unwrap() >= 1200);
    }

    #[cfg(feature = "hysteria2")]
    #[test]
    #[ignore = "requires CORDUIT_SING_BOX with Hysteria2"]
    fn sing_box_hysteria_v2_tcp_and_udp() {
        for origin in [IPV4_ORIGIN, IPV6_ORIGIN] {
            let (_server, cfg) = launch(OutboundType::Hysteria2, false, false, Some(origin));
            check_hysteria2(cfg, origin);
        }
    }

    #[cfg(feature = "hysteria2")]
    fn check_hysteria2(mut cfg: OutboundConfig, origin: &str) {
        cfg.options.insert("up".into(), nextjson::Value::from(1));
        let mut bad = super::super::Hysteria2Outbound::new(wrong_password(&cfg)).unwrap();
        bad.fixture_root = Some(CERT);
        rejects_password(&bad);
        let mut proxy = super::super::Hysteria2Outbound::new(cfg).unwrap();
        rejects_untrusted_certificate(&proxy);
        proxy.fixture_root = Some(CERT);
        multiple_replies(&proxy, origin);
        change_network(&proxy, origin);
        verified(&proxy, [origin; 2], true, 0);
        verify_chain_entry(std::sync::Arc::new(proxy), origin);
    }

    #[cfg(feature = "tuic")]
    #[test]
    #[ignore = "set CORDUIT_TUIC_V5 to tuic-server 1.0.0"]
    fn reference_server_tuic_roundtrip() {
        tuic_roundtrip(false);
    }

    #[cfg(feature = "tuic")]
    #[test]
    #[ignore = "set CORDUIT_TUIC_V4 to tuic-server 0.8.5"]
    fn reference_server_tuic_v4_roundtrip() {
        tuic_roundtrip(true);
    }

    #[cfg(feature = "tuic")]
    fn tuic_roundtrip(v4: bool) {
        let (_server, cfg) = start_with(OutboundType::Tuic, v4, false);
        check_tuic(cfg, v4, IPV4_ORIGIN);
    }

    #[cfg(feature = "tuic")]
    fn check_tuic(mut cfg: OutboundConfig, v4: bool, tcp_origin: &str) {
        let mut bad = super::super::TuicOutbound::new(wrong_password(&cfg)).unwrap();
        bad.fixture_root = Some(CERT);
        rejects_password(&bad);
        for mode in ["native", "quic"] {
            cfg.options.insert(
                "udp-relay-mode".into(),
                nextjson::Value::String(mode.into()),
            );
            let mut proxy = super::super::TuicOutbound::new(cfg.clone()).unwrap();
            rejects_untrusted_certificate(&proxy);
            proxy.fixture_root = Some(CERT);
            // tuic-server 0.8.5 uses an IPv6 socket for every UDP destination.
            // Winsock rejects IPv4 send_to on that socket with WSAEFAULT.
            let udp_origin = if v4 && cfg!(windows) {
                IPV6_ORIGIN
            } else {
                tcp_origin
            };
            multiple_replies(&proxy, udp_origin);
            verified(
                &proxy,
                [tcp_origin, udp_origin],
                !v4 || mode == "quic",
                if mode == "quic" { 105 } else { 0 },
            );
            verify_chain_entry(std::sync::Arc::new(proxy), tcp_origin);
        }
    }
}
