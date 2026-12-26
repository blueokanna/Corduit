//! Exercise the complete ShadowTLS -> Shadowsocks -> UoT stack over loopback.
use super::*;
use crate::engine::config::{Config, UdpDelivery};
use crate::engine::outbound::{test_peer, test_tls, uot::interop::check_associations};
use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor, TlsVersion};
use std::net::{TcpListener, UdpSocket};
use std::thread;

fn profile(port: u16, version: u8, extra: &str) -> String {
    format!(
        r#"proxies:
  - name: local
    type: shadowtls
    server: 127.0.0.1
    port: {port}
    version: {version}
    sni: localhost
    password: outer
    skip-cert-verify: true
    {extra}"#
    )
}

const INNER: &str = "ss-opts: {cipher: aes-128-gcm, password: inner}";
const WAIT: Duration = Duration::from_secs(8);

fn proxy(port: u16, version: u8, extra: &str) -> ShadowTlsOutbound {
    let mut config = Config::import_yaml(&profile(port, version, extra))
        .unwrap()
        .config;
    ShadowTlsOutbound::new(config.outbounds.remove(0)).unwrap()
}

#[test]
fn shadowtls_cancellation_interrupts_a_silent_tls_peer() {
    for version in [1, 2, 3] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let node = proxy(listener.local_addr().unwrap().port(), version, INNER);
        let cancel = CancellationToken::new();
        let signal = cancel.clone();
        let worker = thread::spawn(move || {
            let target = TargetAddr::Domain("only-at-peer.invalid".into(), 443);
            assert!(
                node.tcp_dialer()
                    .unwrap()
                    .dial_tcp(&signal, &target)
                    .is_err()
            );
        });
        let mut socket = test_peer::accept(&listener, WAIT);
        let mut header = [0; 5];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        let now = Instant::now();
        cancel.cancel();
        worker.join().unwrap();
        assert!(now.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn datagrams_require_an_addressed_inner_protocol() {
    for flags in [
        "udp: true\n    udp-over-tcp: false",
        "udp: false\n    udp-over-tcp: true",
        "udp: false\n    udp-over-tcp-version: 2",
        "udp: true\n    udp-over-tcp-version: 3",
    ] {
        assert!(
            Config::import_yaml(&profile(443, 3, &format!("{INNER}\n    {flags}"))).is_err(),
            "{flags}"
        );
    }
    for extra in [
        "udp: true",
        "udp-over-tcp: true",
        "udp-over-tcp-version: 1",
        "ss-opts: {cipher: aes-128-gcm}",
        "ss-opts: {cipher: aes-128-gcm, password: x, server: invalid}",
        "ss-opts: {cipher: bad, password: x}",
    ] {
        assert!(
            Config::import_yaml(&profile(443, 3, extra)).is_err(),
            "{extra}"
        );
    }
    for (extra, udp) in [
        ("".to_owned(), false),
        (INNER.into(), false),
        (format!("{INNER}\n    udp: false"), false),
        (format!("{INNER}\n    udp: true"), true),
        (format!("{INNER}\n    udp-over-tcp: true"), true),
    ] {
        let mut config = Config::import_yaml(&profile(443, 3, &extra))
            .unwrap()
            .config;
        let caps = config
            .endpoint_capabilities()
            .find(|c| c.protocol == "shadowtls")
            .unwrap();
        assert_eq!(caps.udp == UdpDelivery::Association, udp);
        let node = ShadowTlsOutbound::new(config.outbounds.remove(0)).unwrap();
        assert_eq!(node.supports_udp(), udp);
        assert_eq!(node.supports_http_probe(), !extra.is_empty());
        assert_eq!(node.tcp_hop().is_some(), !extra.is_empty());
        let debug = format!("{node:?}");
        assert!(!debug.contains("outer") && !debug.contains("inner"));
    }
}

fn cover_server(listener: TcpListener, tls: TlsVersion, count: usize) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for index in 0..count {
            let mut socket = test_peer::accept(&listener, WAIT);
            let key = include_bytes!("../../../protocol/tls13/testdata/ec_key.der");
            let acceptor = TlsAcceptor::new(ServerConfig {
                identity: Identity::from_der(vec![test_tls::CERT.to_vec()], key.to_vec()).unwrap(),
                alpn: vec![],
                min_version: tls,
                max_version: tls,
                session_ticket_key: None,
                client_auth: None,
            });
            let connection = acceptor.accept(&socket, &socket);
            if index == 0 {
                // The first client rejects this untrusted certificate before Finished.
                assert!(connection.is_err());
                continue;
            }
            drop(connection.unwrap());
            let _ = socket.read(&mut [0]);
        }
    })
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX with ShadowTLS and Shadowsocks"]
fn reference_server_shadowtls_udp() {
    for version in [1, 2, 3] {
        let cover = TcpListener::bind("127.0.0.1:0").unwrap();
        let cover_port = cover.local_addr().unwrap().port();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let auth = if version == 3 {
            r#""users":[{"name":"test","password":"outer"}]"#
        } else {
            r#""password":"outer""#
        };
        let (_peer, dir) = test_peer::temporary(format!(
            r#"{{
            "log":{{"level":"info","output":"peer.log"}},
            "inbounds":[{{"type":"shadowtls","tag":"edge","listen":"127.0.0.1","listen_port":{port},
                "version":{version},{auth},"handshake":{{"server":"127.0.0.1","server_port":{cover_port}}},"detour":"ss"}},
              {{"type":"shadowsocks","tag":"ss","listen":"127.0.0.1","listen_port":0,"network":"tcp",
                "method":"aes-128-gcm","password":"inner"}}],
            "outbounds":[{{"type":"direct","tag":"echo"}}],
            "route":{{"rules":[{{"network":"tcp","ip_cidr":"127.0.0.1/32","port":{tcp_port},"action":"route","outbound":"echo"}},
              {{"network":"udp","ip_cidr":["127.0.0.1/32","::1/128","0.0.0.0/32","::/128"],
                "action":"route","outbound":"echo"}},{{"action":"reject"}}]}}
        }}"#
        ));
        let _diagnostics = test_peer::Diagnostics(dir.path());
        let tls = if version == 1 {
            TlsVersion::Tls12
        } else {
            TlsVersion::Tls13
        };
        let worker = cover_server(cover, tls, 12);
        let target = TargetAddr::Ip(tcp.local_addr().unwrap());
        let strict = profile(port, version, INNER).replace("    skip-cert-verify: true\n", "");
        let config = Config::import_yaml(&strict)
            .unwrap()
            .config
            .outbounds
            .remove(0);
        let untrusted = ShadowTlsOutbound::new(config).unwrap();
        assert!(!untrusted.shadowtls_config().insecure);
        let error = untrusted
            .tunnel(&target, Instant::now() + WAIT)
            .err()
            .unwrap()
            .to_string()
            .to_ascii_lowercase();
        assert!(
            error.contains("cert") || error.contains("issuer") || error.contains("trust"),
            "{error}"
        );
        let node = proxy(port, version, INNER);
        let mut stream = node
            .tcp_dialer()
            .unwrap()
            .dial_tcp(&CancellationToken::new(), &target)
            .unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let data: Vec<_> = (0..65537).map(|n| (n % 251) as u8).collect();
        stream.write_all(&data).unwrap();
        stream.flush().unwrap();
        let mut origin = test_peer::accept(&tcp, WAIT);
        let mut buf = vec![0; data.len()];
        origin.read_exact(&mut buf).unwrap();
        assert!(buf == data);
        origin.write_all(&data).unwrap();
        buf.fill(0);
        stream.read_exact(&mut buf).unwrap();
        assert!(buf == data);
        drop(stream);
        let probe = thread::spawn(move || {
            node.test_http_latency(&format!("http://127.0.0.1:{tcp_port}/probe?test=1"), WAIT)
        });
        let mut http = test_peer::accept(&tcp, WAIT);
        let mut request = [0; 28];
        http.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"GET /probe?test=1 HTTP/1.1\r\n");
        http.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        probe.join().unwrap().unwrap();
        let wrong = proxy(port, version, &INNER.replace("inner", "wrong"));
        let mut rejected = wrong.tunnel(&target, Instant::now() + WAIT).unwrap();
        rejected.set_read_timeout(Some(WAIT)).unwrap();
        let _ = rejected.write_all(&data[..512]);
        match rejected.read(&mut [0]) {
            Ok(0) => (),
            Err(e) if !matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => (),
            other => panic!("Expected a closed stream for invalid inner credentials: {other:?}"),
        }
        assert_eq!(tcp.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        for uot in [1, 2] {
            let extra = format!("{INNER}\n    udp: true\n    udp-over-tcp-version: {uot}");
            let proxy = proxy(port, version, &extra);
            for address in ["127.0.0.1:0", "[::1]:0"] {
                eprintln!("ShadowTLS v{version}, UoT v{uot}, {address}");
                check_associations(&proxy, &UdpSocket::bind(address).unwrap());
            }
            proxy.disconnect().unwrap();
        }
        worker.join().unwrap();
    }
}
