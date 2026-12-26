//! Optional end-to-end check of stream UDP carriers on loopback.

use super::{NaiveOutbound, OutboundConfig, OutboundProxy};
use crate::engine::config::OutboundType;
use crate::engine::outbound::uot::interop::check_associations;
use crate::engine::outbound::{ShadowsocksOutbound, TrojanOutbound, test_peer, test_tls};
use courierust::courierust_crypto::base64;
use std::net::{TcpListener, UdpSocket};

fn launch(ports: [TcpListener; 5]) -> ((test_peer::Peer, tempfile::TempDir), [u16; 5]) {
    let [ss, naive, trojan, http, socks] = ports.each_ref().map(|l| l.local_addr().unwrap().port());
    let cert = base64::encode(test_tls::CERT);
    let key = base64::encode(include_bytes!(
        "../../../protocol/tls13/testdata/ec_key.der"
    ));
    let tls = format!(
        r#"{{"enabled":true,
        "certificate":["-----BEGIN CERTIFICATE-----\n{cert}\n-----END CERTIFICATE-----\n"],
        "key":["-----BEGIN PRIVATE KEY-----\n{key}\n-----END PRIVATE KEY-----\n"]}}"#
    );
    // Legacy UoT starts with an unspecified destination. An override would
    // rewrite the reply address and would defeat the source-address check.
    let config = format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "inbounds":[
          {{"type":"socks","listen":"127.0.0.1","listen_port":{socks}}},
          {{"type":"http","listen":"127.0.0.1","listen_port":{http},"users":[{{"username":"u","password":"test"}}]}},
          {{"type":"shadowsocks","listen":"127.0.0.1","listen_port":{ss},"network":"tcp",
            "method":"aes-128-gcm","password":"test"}},
          {{"type":"naive","listen":"127.0.0.1","listen_port":{naive},"network":"tcp",
            "users":[{{"username":"u","password":"test"}}],"tls":{tls}}},
          {{"type":"trojan","listen":"127.0.0.1","listen_port":{trojan},
            "users":[{{"password":"test"}}],"tls":{tls}}}],
        "outbounds":[{{"type":"direct","tag":"echo"}}],
        "route":{{"rules":[{{"network":"udp","ip_cidr":["127.0.0.1/32","::1/128","0.0.0.0/32","::/128"],
          "action":"route","outbound":"echo"}},{{"action":"reject"}}]}}
    }}"#
    );
    drop(ports);
    (
        test_peer::temporary(config),
        [ss, naive, trojan, http, socks],
    )
}

#[test]
#[ignore = "set CORDUIT_SING_BOX to a verified local sing-box with Naive, Shadowsocks and Trojan"]
fn reference_server_stream_udp() {
    let (_peer, [ss, naive, trojan, http, socks]) = launch(std::array::from_fn(|_| {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }));
    for (kind, port, version) in [
        (OutboundType::Shadowsocks, ss, 1u64),
        (OutboundType::Shadowsocks, ss, 2),
        (OutboundType::Naive, naive, 1),
        (OutboundType::Naive, naive, 2),
        (OutboundType::Trojan, trojan, 0),
        (OutboundType::Http, http, 1),
        (OutboundType::Http, http, 2),
        (OutboundType::Socks4, socks, 1),
        (OutboundType::Socks4, socks, 2),
    ] {
        let mut cfg = OutboundConfig {
            tag: "loopback".into(),
            outbound_type: kind,
            server: Some("127.0.0.1".into()),
            port: Some(port),
            options: [("password".into(), "test".into())].into(),
        };
        if version != 0 {
            cfg.options.insert("udp-over-tcp".into(), true.into());
            cfg.options
                .insert("udp-over-tcp-version".into(), version.into());
        }
        let proxy: Box<dyn OutboundProxy> = match cfg.outbound_type {
            OutboundType::Socks4 => {
                cfg.options.remove("password");
                Box::new(crate::engine::outbound::Socks4Outbound::new(cfg).unwrap())
            }
            OutboundType::Http => {
                cfg.options.insert("username".into(), "u".into());
                Box::new(crate::engine::outbound::HttpOutbound::new(cfg).unwrap())
            }
            OutboundType::Shadowsocks => {
                cfg.options.insert("cipher".into(), "aes-128-gcm".into());
                Box::new(ShadowsocksOutbound::new(cfg).unwrap())
            }
            OutboundType::Naive => {
                cfg.options.insert("username".into(), "u".into());
                cfg.options.insert("sni".into(), "localhost".into());
                cfg.options.insert(
                    "certificate-public-key-sha256".into(),
                    super::tests::EC_PIN.into(),
                );
                let mut proxy = NaiveOutbound::new(cfg).unwrap();
                proxy.trust_fixture(test_tls::CERT);
                Box::new(proxy)
            }
            OutboundType::Trojan => {
                cfg.options.insert("sni".into(), "localhost".into());
                cfg.options.insert("skip-cert-verify".into(), true.into());
                Box::new(TrojanOutbound::new(cfg).unwrap())
            }
            _ => unreachable!(),
        };
        for address in ["127.0.0.1:0", "[::1]:0"] {
            check_associations(proxy.as_ref(), &UdpSocket::bind(address).unwrap());
        }
        proxy.disconnect().unwrap();
    }
}

#[cfg(feature = "quic")]
struct QuicPeer {
    peer: test_peer::Peer,
    events: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    addr: std::net::SocketAddr,
    _dir: tempfile::TempDir,
}

#[cfg(feature = "quic")]
impl QuicPeer {
    fn launch() -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        test_tls::write_fixture(dir.path());
        let exe =
            std::fs::canonicalize(std::env::var_os("CORDUIT_NAIVE_H3_PEER").unwrap()).unwrap();
        let mut peer = test_peer::Peer(
            Command::new(exe)
                .current_dir(dir.path())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut events = BufReader::new(peer.0.stdout.take().unwrap()).lines();
        let addr: std::net::SocketAddr = events.next().unwrap().unwrap().parse().unwrap();
        Self {
            peer,
            events,
            addr,
            _dir: dir,
        }
    }

    fn client(&self, pin: &str, header: &str) -> NaiveOutbound {
        let addr = self.addr;
        let mut imported = crate::engine::Config::import_yaml(&format!(
            "proxies: [{{type: naive+quic, name: h3, server: {}, port: {}, sni: localhost, username: u, password: p, certificate-public-key-sha256: '{pin}', extra_headers: {{X-Extra: '{header}'}}}}]",
            addr.ip(), addr.port()
        )).unwrap();
        let config = imported.config.outbounds.remove(0);
        let mut proxy = NaiveOutbound::new(config).unwrap();
        proxy.trust_fixture(test_tls::CERT);
        proxy
    }
}

#[cfg(feature = "quic")]
#[test]
#[ignore = "set CORDUIT_NAIVE_H3_PEER to the loopback quic-go fixture"]
fn naive_h3_fixed_output_handles_segmented_records_and_truncated_fin() {
    use crate::engine::outbound::TargetAddr;
    use std::io::{ErrorKind, Read, Write};
    use std::time::Duration;

    let server = QuicPeer::launch();
    let target = TargetAddr::Domain("origin.invalid".into(), 443);
    let wait = Duration::from_secs(5);
    for mode in ["records", "short-header", "short-data", "short-padding"] {
        let client = server.client(super::tests::EC_PIN, mode);
        let mut stream = client.open_tunnel(&target, wait).unwrap();
        stream.set_read_timeout(Some(wait)).unwrap();
        stream.set_write_timeout(Some(wait)).unwrap();
        for n in 1..=8 {
            stream.write_all(&vec![n as u8; n]).unwrap();
        }
        stream.write_all(b"plain-upload").unwrap();
        stream.finish_write().unwrap();
        let mut output = Vec::new();
        let mut dst = [0; 257];
        for limit in [1, 2, 17, 3, 257].into_iter().cycle() {
            match stream.read(&mut dst[..limit]) {
                Ok(0) => {
                    assert_eq!(mode, "records");
                    assert_eq!(stream.read(&mut dst).unwrap(), 0);
                    break;
                }
                Ok(n) => {
                    output.extend_from_slice(&dst[..n]);
                    assert!(output.len() < 72 * 1024);
                }
                Err(e) => {
                    assert_ne!(mode, "records", "{e}");
                    assert_eq!(e.kind(), ErrorKind::InvalidData, "{mode}: {e}");
                    assert!(e.to_string().contains("Truncated NaiveProxy record"));
                    assert_eq!(
                        stream.read(&mut dst).unwrap_err().kind(),
                        ErrorKind::BrokenPipe
                    );
                    assert_eq!(stream.flush().unwrap_err().kind(), ErrorKind::BrokenPipe);
                    break;
                }
            }
        }
        let expected = match mode {
            "short-header" => Vec::new(),
            "short-data" => b"a".to_vec(),
            "short-padding" => b"abc".to_vec(),
            _ => {
                let mut expected = Vec::new();
                for (i, size) in [1, 0, 259, 0, 4097, 65535, 3, 9].into_iter().enumerate() {
                    expected.extend((0..size).map(|j| (29 * i + 7 * j) as u8));
                }
                expected.extend_from_slice(b"\x00\x00\x03plain-download");
                expected
            }
        };
        assert_eq!(output.len(), expected.len(), "{mode}");
        assert!(output == expected, "{mode} payload mismatch");
    }
}

#[cfg(feature = "quic")]
#[test]
#[ignore = "set CORDUIT_NAIVE_H3_PEER to the loopback quic-go fixture"]
fn naive_h3_pending_connect_observes_cancellation_and_deadline() {
    use crate::common::CancellationToken;
    use crate::engine::error::Error;
    use crate::engine::outbound::{RelayEntry, TargetAddr};
    use std::io::ErrorKind;
    use std::time::{Duration, Instant};

    let mut server = QuicPeer::launch();
    // The peer exits on any CONNECT with this marker. Both a request leak
    // and a retained cancellation hook must fail the test.
    let rejected = server.client(super::tests::OTHER_PIN, "must-never-arrive");
    let token = CancellationToken::new();
    let error = rejected
        .dial_entry(
            &token,
            &TargetAddr::Domain("origin.invalid".into(), 443),
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .unwrap();
    assert!(
        matches!(error, Error::Tls { .. }) && error.to_string().contains("public key mismatch"),
        "{error}"
    );
    assert_eq!(token.pending_hooks(), 0);
    for cancelled in [true, false] {
        let proxy = server.client(super::tests::EC_PIN, "verified");
        let signal = CancellationToken::new();
        let token = signal.clone();
        let end = Instant::now() + Duration::from_secs(if cancelled { 10 } else { 2 });
        let worker = std::thread::spawn(move || {
            proxy
                .dial_entry(
                    &token,
                    &TargetAddr::Domain("origin.invalid".into(), 443),
                    end,
                )
                .err()
                .expect("103 is informational")
        });
        // The peer has decoded the request and sent 103, with no final status.
        assert_eq!(server.events.next().unwrap().unwrap(), "pending");
        let start = Instant::now();
        if cancelled {
            signal.cancel();
        }
        let error = worker.join().unwrap();
        assert_eq!(signal.pending_hooks(), 0);
        if cancelled {
            assert!(error.to_string().contains("cancelled"), "{error}");
            assert!(start.elapsed() < Duration::from_secs(2));
        } else {
            assert!(
                matches!(&error, Error::Io(e) if e.kind() == ErrorKind::TimedOut),
                "{error}"
            );
            assert!(Instant::now() >= end && end.elapsed() < Duration::from_secs(2));
        }
        assert!(server.peer.0.try_wait().unwrap().is_none());
    }
}

#[cfg(feature = "quic")]
#[test]
#[ignore = "set CORDUIT_SING_BOX to a sing-box binary with Naive HTTP/3 and UoT"]
fn reference_server_naive_h3_uot() {
    let addr = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    test_tls::write_fixture(dir.path());
    let settings = format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "inbounds":[{{"type":"naive","listen":"127.0.0.1","listen_port":{},"network":"udp",
            "users":[{{"username":"u","password":"p"}}],
            "tls":{{"enabled":true,"certificate_path":"cert.pem","key_path":"key.pem"}}}}],
        "outbounds":[{{"type":"direct","tag":"echo"}}],
        "route":{{"rules":[{{"network":"udp","ip_cidr":["127.0.0.1/32","::1/128","0.0.0.0/32","::/128"],
            "action":"route","outbound":"echo"}},{{"action":"reject"}}]}}
    }}"#,
        addr.port()
    );
    let _peer = test_peer::launch(dir.path(), settings);
    for version in [1u64, 2] {
        let mut config = super::tests::config(addr);
        config.options.insert(
            "certificate-public-key-sha256".into(),
            super::tests::EC_PIN.into(),
        );
        config
            .options
            .insert("alpn".into(), nextjson::from_str(r#"["h3"]"#).unwrap());
        config.options.insert("udp-over-tcp".into(), true.into());
        config
            .options
            .insert("udp-over-tcp-version".into(), version.into());
        let mut proxy = NaiveOutbound::new(config).unwrap();
        proxy.trust_fixture(test_tls::CERT);
        for address in ["127.0.0.1:0", "[::1]:0"] {
            check_associations(&proxy, &UdpSocket::bind(address).unwrap());
        }
        proxy.disconnect().unwrap();
    }
}
