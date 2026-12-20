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
    let dir = tempfile::tempdir().unwrap();
    super::test_tls::write_fixture(dir.path());
    let addr = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (env, args, settings) = match kind {
        OutboundType::Masque => ("CORDUIT_MASQUE_GO", vec![], String::new()),
        OutboundType::Hysteria => (
            "CORDUIT_HYSTERIA_V1",
            vec!["server", "--no-check"],
            format!(
                r#"{{"listen":"{addr}","cert":"cert.pem","key":"key.pem","alpn":"hysteria","auth":{{"mode":"passwords","config":["local-test"]}}}}"#
            ),
        ),
        OutboundType::Hysteria2 => (
            "CORDUIT_HYSTERIA_V2",
            vec!["server", "--disable-update-check"],
            format!(
                r#"{{"listen":"{addr}","tls":{{"cert":"cert.pem","key":"key.pem"}},"auth":{{"type":"password","password":"local-test"}}}}"#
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
    let mut command = Command::new(reference);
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
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "{env} exited before binding in {:?}",
            server.1.path()
        );
        if UdpSocket::bind(addr).is_err() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut options = std::collections::HashMap::new();
    for (key, value) in [("password", "local-test"), ("sni", "localhost")] {
        options.insert(key.to_string(), nextjson::Value::String(value.into()));
    }
    if kind == OutboundType::Tuic {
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
            // One UDP payload cannot span multiple QUIC DATAGRAM frames.
            // Rejection must leave the original UDP mapping usable.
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

#[cfg(any(feature = "hysteria", feature = "hysteria2", feature = "tuic"))]
mod tcp {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn rejects_untrusted_certificate(proxy: &dyn OutboundProxy) {
        let dest = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/probe?q=1", dest.local_addr().unwrap());
        let budget = Duration::from_secs(10);
        let err = proxy
            .test_http_latency(&url, budget)
            .unwrap_err()
            .to_string();
        assert!(err.to_lowercase().contains("certificate"), "{err}");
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
        bad.options.insert(
            "password".into(),
            nextjson::Value::String("incorrect-test-password".into()),
        );
        bad
    }

    fn verified(proxy: &dyn OutboundProxy, udp: bool, extra_packets: usize) {
        let dest = TcpListener::bind("127.0.0.1:0").unwrap();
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
        assert_eq!(proxy.supports_udp(), udp);
        if udp {
            let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
            echo.set_read_timeout(Some(budget)).unwrap();
            let target = TargetAddr::Ip(echo.local_addr().unwrap());
            let worker = std::thread::spawn(move || {
                let mut buf = [0; 4096];
                for len in [17, 2400].into_iter().chain(1..=extra_packets) {
                    let (n, addr) = echo.recv_from(&mut buf).unwrap();
                    assert_eq!(n, len);
                    echo.send_to(&buf[..n], addr).unwrap();
                }
            });
            for len in [17, 2400].into_iter().chain(1..=extra_packets) {
                let payload: Vec<_> = (0..len).map(|i| i as u8).collect();
                assert_eq!(proxy.relay_udp_packet(&target, &payload).unwrap(), payload);
            }
            worker.join().unwrap();
        }
        proxy.disconnect().unwrap();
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
        verified(&proxy, false, 0);
    }

    #[cfg(feature = "hysteria2")]
    #[test]
    #[ignore = "set CORDUIT_HYSTERIA_V2 to Hysteria v2"]
    fn reference_server_v2_roundtrip() {
        let (_server, mut cfg) = start(OutboundType::Hysteria2);
        cfg.options.insert("up".into(), nextjson::Value::from(1));
        let mut bad = super::super::Hysteria2Outbound::new(wrong_password(&cfg)).unwrap();
        bad.fixture_root = Some(CERT);
        rejects_password(&bad);
        let mut proxy = super::super::Hysteria2Outbound::new(cfg).unwrap();
        rejects_untrusted_certificate(&proxy);
        proxy.fixture_root = Some(CERT);
        verified(&proxy, true, 0);
    }

    #[cfg(feature = "tuic")]
    #[test]
    #[ignore = "set CORDUIT_TUIC_V5 to tuic-server 1.0.0"]
    fn reference_server_tuic_roundtrip() {
        let (_server, mut cfg) = start(OutboundType::Tuic);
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
            verified(&proxy, true, if mode == "quic" { 105 } else { 0 });
        }
    }
}
