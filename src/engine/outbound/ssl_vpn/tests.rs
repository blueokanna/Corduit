use super::*;
use crate::engine::config::Config;
use crate::engine::outbound::{build_outbound_proxy, test_tls};
use crate::protocol::cert::pem_encode;
use crate::protocol::tls::TlsStream;
use recurse_x::{Message, Name, RData, Record, RrClass, RrType};
use smoltcp::socket::{tcp, udp};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::mpsc;
use std::thread;

fn node(listener: &TcpListener) -> OutboundConfig {
    node_at(listener.local_addr().unwrap().port())
}

fn node_at(port: u16) -> OutboundConfig {
    let ca = nextjson::to_string(&pem_encode("CERTIFICATE", test_tls::CERT)).unwrap();
    let profile = Config::import_portable_text(&format!(
        "proxies: [{{name: office, type: cstp, server: 127.0.0.1, port: {port}, sni: localhost, cookie: 'session+private/abc==', ca-cert: {ca}}}]\nrules: ['MATCH,office']"
    )).unwrap();
    let cap = profile
        .config
        .endpoint_capabilities()
        .find(|c| c.protocol == "anyconnect")
        .unwrap();
    assert!(cap.tcp && cap.missing_feature.is_none());
    assert_eq!(cap.version, Some(1));
    assert_eq!(cap.udp, crate::engine::config::UdpDelivery::Association);
    let restored = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    assert_eq!(profile.config.outbounds[0], restored.config.outbounds[0]);
    profile.config.outbounds[0].clone()
}

fn gpst_node(port: u16) -> OutboundConfig {
    let mut config = node_at(port);
    config.outbound_type = crate::engine::config::OutboundType::GlobalProtect;
    let cookie = config.options.remove("cookie").unwrap();
    config.options.insert("authcookie".into(), cookie);
    for (key, value) in [
        ("username", r"test\a+b&c"),
        ("portal", "employee"),
        ("domain", "a&b"),
        ("computer", "test host"),
    ] {
        config.options.insert(key.into(), value.into());
    }
    config
}

#[test]
fn credentials_and_tls_are_checked_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = node(&listener);
    assert!(!format!("{config:?}").contains("session+private"));
    for (key, value) in [
        ("cookie", "".into()),
        ("cookie", "abc; session=x".into()),
        ("cookie", "webvpn=abc".into()),
        ("cookie", "abc\r\nX-Fake: yes".into()),
        ("cookie", "a".repeat(4097).into()),
        ("skip-cert-verify", true.into()),
        ("sni", "bad\r\n.test".into()),
        ("server-name", "localhost".into()),
        ("ca-cert", "private.pem".into()),
        ("mtu", 1279.into()),
        ("dtls", true.into()),
    ] {
        let mut bad = config.clone();
        bad.options.insert(key.into(), value);
        assert!(build_outbound_proxy(&bad).is_err(), "{key}");
    }
}

#[test]
fn stalled_tls_setup_is_interruptible_and_never_published() {
    for disconnect in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SslVpnOutbound::new(node(&listener)).unwrap();
        let token = CancellationToken::new();
        thread::scope(|scope| {
            let worker = scope.spawn(|| client.session(Instant::now() + SETUP, &token));
            let mut socket =
                crate::engine::outbound::test_peer::accept(&listener, Duration::from_secs(5));
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 22);
            let start = Instant::now();
            if disconnect {
                client.disconnect().unwrap();
            } else {
                token.cancel();
            }
            assert!(worker.join().unwrap().is_err());
            assert!(start.elapsed() < Duration::from_secs(3));
            assert!(client.ready().is_none());
        });
    }
}

fn accept_request(listener: &TcpListener) -> (TlsStream, String) {
    let raw = Arc::new(crate::engine::outbound::test_peer::accept(
        listener,
        Duration::from_secs(10),
    ));
    raw.set_nodelay(true).unwrap();
    let tls = test_tls::acceptor(b"http/1.1")
        .accept(raw.clone(), raw.clone())
        .unwrap();
    let mut tls = TlsStream::new(tls, raw);
    let mut reader = BufReader::new(&mut tls);
    let mut header = String::new();
    while !header.ends_with("\r\n\r\n") {
        assert_ne!(reader.read_line(&mut header).unwrap(), 0);
        assert!(header.len() < 8192);
    }
    let length: usize = header
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |len| len.parse().unwrap());
    assert!(length < 8192);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    header.push_str(std::str::from_utf8(&body).unwrap());
    (tls, header)
}

fn accept(listener: &TcpListener) -> TlsStream {
    let (tls, header) = accept_request(listener);
    assert!(header.starts_with("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n"));
    assert!(header.contains(&format!(
        "\r\nHost: localhost:{}\r\n",
        listener.local_addr().unwrap().port()
    )));
    assert!(header.contains("\r\nCookie: webvpn=session+private/abc==\r\n"));
    assert!(header.contains("\r\nX-CSTP-Address-Type: IPv6,IPv4\r\n"));
    assert!(!header.contains("X-DTLS-") && !header.contains("Accept-Encoding"));
    tls
}

#[test]
fn untrusted_certificate_or_name_mismatch_prevents_cookie_disclosure() {
    for wrong_name in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut config = node(&listener);
        if wrong_name {
            config.options.insert("sni".into(), "wrong.invalid".into());
        } else {
            config.options.remove("ca-cert");
        }
        let client = SslVpnOutbound::new(config).unwrap();
        let server = thread::spawn(move || {
            let raw = Arc::new(crate::engine::outbound::test_peer::accept(
                &listener,
                Duration::from_secs(10),
            ));
            if let Ok(tls) = test_tls::acceptor(b"http/1.1").accept(raw.clone(), raw.clone()) {
                let mut tls = TlsStream::new(tls, raw);
                assert!(!matches!(tls.read(&mut [0; 1]), Ok(1)));
            }
        });
        assert!(client.connect().is_err());
        server.join().unwrap();
        assert!(client.ready().is_none());
    }
}

#[test]
fn refusal_redirect_and_invalid_assignment_never_open_a_link() {
    for response in [
        "401 Unauthorized",
        "302 Found\r\nLocation: https://elsewhere.invalid/",
        "200 OK\r\nX-CSTP-MTU: 1400",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SslVpnOutbound::new(node(&listener)).unwrap();
        let server = thread::spawn(move || {
            let mut tls = accept(&listener);
            write!(tls, "HTTP/1.1 {response}\r\n\r\n").unwrap();
            tls.flush().unwrap();
        });
        let err = client.connect().unwrap_err();
        assert!(!err.to_string().contains("session+private"));
        assert!(client.ready().is_none());
        server.join().unwrap();
    }
}

#[test]
fn gpst_refused_configuration_or_tunnel_never_publishes_a_session() {
    let body = "<response><ip-address>10.42.0.2</ip-address></response>";
    let valid = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let credential = "authcookie=session%2Bprivate%2Fabc%3D%3D";
    for (response, tunnel) in [
        (
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
            None,
        ),
        (
            "HTTP/1.1 302 Found\r\nLocation: https://other.invalid/\r\n\r\n",
            None,
        ),
        ("HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n", None),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40001\r\n",
            None,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 88\r\n\r\n<response>",
            None,
        ),
        (&valid, Some("HTTP/1.1 403 Forbidden\r\n\r\n")),
        (&valid, Some("START_TUNNE")),
        (&valid, Some("START_TUNNE!")),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SslVpnOutbound::new(gpst_node(listener.local_addr().unwrap().port())).unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                let (mut tls, form) = accept_request(&listener);
                assert!(form.starts_with("POST /ssl-vpn/getconfig.esp HTTP/1.1\r\n"));
                assert!(form.ends_with(credential));
                tls.write_all(response.as_bytes()).unwrap();
                tls.flush().unwrap();
                drop(tls);
                if let Some(reply) = tunnel {
                    let (mut tls, request) = accept_request(&listener);
                    assert_eq!(request, format!("GET /ssl-tunnel-connect.sslvpn?user=test%5Ca%2Bb%26c&{credential} HTTP/1.1\r\n\r\n"));
                    tls.write_all(reply.as_bytes()).unwrap();
                    tls.flush().unwrap();
                }
            });
            let err = client
                .session(
                    Instant::now() + Duration::from_secs(4),
                    &CancellationToken::new(),
                )
                .err()
                .unwrap();
            assert!(!format!("{err:?}").contains("private"));
            assert!(client.ready().is_none());
        });
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

// The peer reads and writes its own wire format, including frames split across
// TLS records and multiple frames in one record. It never calls the CSTP codec.
fn gateway(listener: TcpListener) {
    let mut tls = accept(&listener);
    tls.write_all(b"HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: 1380\r\nX-CSTP-Address: 10.42.0.2\r\nX-CSTP-Address-IP6: fd00::2/64\r\nX-CSTP-DNS: 10.42.0.1\r\n\r\nSTF\x01\0").unwrap();
    tls.write_all(b"\0\x03\0STF\x01\0\0\x07\0").unwrap();
    tls.flush().unwrap();
    let peer = IpLink::dual_stack(
        [10, 42, 0, 1].into(),
        "fd00::1".parse().unwrap(),
        1380,
        generation(),
    )
    .unwrap();
    let mut stack = peer.stack.lock();
    let socket = |port| {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 8192]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(port).unwrap();
        socket
    };
    let dns = stack.test_sockets().add(socket(53u16));
    let udp = stack.test_sockets().add(socket(9123u16));
    let mut streams = [8100u16, 8101].map(|port| {
        let buffer = || tcp::SocketBuffer::new(vec![0; 8192]);
        let mut stream = tcp::Socket::new(buffer(), buffer());
        stream.listen(port).unwrap();
        stack.test_sockets().add(stream)
    });
    let mut probes = 0;
    let mut lookups = 0;
    loop {
        let mut head = [0; 8];
        if tls.read_exact(&mut head).is_err() {
            break;
        }
        assert_eq!(&head[..4], b"STF\x01");
        assert_eq!(head[7], 0);
        let len = u16::from_be_bytes([head[4], head[5]]) as usize;
        if head[6] == 4 {
            assert_eq!(len, 0);
            probes += 1;
            continue;
        }
        assert_eq!(head[6], 0);
        assert!((20..=1380).contains(&len));
        let mut input = vec![0; len];
        tls.read_exact(&mut input).unwrap();
        let mut out = stack.poll(Some(input)).0;
        let resolver = stack.test_sockets().get_mut::<udp::Socket>(dns);
        while let Ok((query, meta)) = resolver.recv() {
            let mut answer = Message::parse(query).unwrap();
            let name = Name::from_ascii("private.invalid").unwrap();
            assert_eq!(answer.questions[0].qname, name);
            assert_eq!(answer.questions[0].qtype, RrType::A);
            answer.flags.qr = true;
            answer.answers.push(Record {
                name,
                rr_type: RrType::A,
                class: RrClass::IN,
                ttl: 60,
                rdata: RData::A([10, 42, 0, 1].into()),
            });
            resolver
                .send_slice(&answer.to_bytes().unwrap(), meta.endpoint)
                .unwrap();
            lookups += 1;
        }
        let echo = stack.test_sockets().get_mut::<udp::Socket>(udp);
        while let Ok((payload, meta)) = echo.recv() {
            let bytes = payload.to_vec();
            echo.send_slice(&bytes, meta.endpoint).unwrap();
            if bytes == b"multi" {
                echo.send_slice(b"extra", meta.endpoint).unwrap();
            }
        }
        for id in &mut streams {
            let stream = stack.test_sockets().get_mut::<tcp::Socket>(*id);
            if stream.can_recv() {
                let mut buffer = [0; 8192];
                let n = stream.recv_slice(&mut buffer).unwrap();
                assert_eq!(stream.send_slice(&buffer[..n]).unwrap(), n);
            }
            if stream.state() == tcp::State::CloseWait {
                stream.close();
            }
        }
        out.extend(stack.poll(None).0);
        let mut wire = Vec::new();
        for packet in out {
            wire.extend_from_slice(b"STF\x01");
            wire.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            wire.extend_from_slice(&[0, 0]);
            wire.extend_from_slice(&packet);
        }
        if !wire.is_empty()
            && tls
                .write_all(&wire[..6])
                .and_then(|_| tls.write_all(&wire[6..]))
                .and_then(|_| tls.flush())
                .is_err()
        {
            break;
        }
    }
    assert_eq!(probes, 1);
    assert_eq!(lookups, 1);
}

#[test]
fn dual_stack_tcp_udp_multi_reply_and_tunneled_dns_share_one_authenticated_link() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = node(&listener);
    let client = build_outbound_proxy(&config).unwrap().unwrap();
    let worker = thread::spawn(move || gateway(listener));
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |addr, data| tx.send((addr.clone(), data.to_vec())).unwrap());
    let domain = TargetAddr::Domain("private.invalid".into(), 9123);
    assert!(!client.try_udp_submit(&domain, b"cold", &sink).unwrap());
    for (index, ip) in ["10.42.0.1", "fd00::1"].into_iter().enumerate() {
        let target = |port| TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), port));
        let addr = target(9123);
        assert_eq!(client.relay_udp_packet(&addr, b"echo").unwrap(), b"echo");
        client.udp_submit(&addr, b"multi", &sink).unwrap();
        for payload in [b"multi", b"extra"] {
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(3))
                    .unwrap_or_else(|e| panic!("{ip} {payload:?}: {e}")),
                (addr.clone(), payload.to_vec())
            );
        }
        let token = CancellationToken::new();
        let mut stream = client
            .tcp_dialer()
            .unwrap()
            .dial_tcp(&token, &target(8100 + index as u16))
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let data = vec![0x5a; 4097];
        stream.write_all(&data).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut result = Vec::new();
        stream.read_to_end(&mut result).unwrap();
        assert_eq!(result, data);
    }
    for data in [b"one", b"two"] {
        if data == b"one" {
            client.udp_submit(&domain, data, &sink).unwrap();
        } else {
            let other = UdpReplySink::new(|_, _| panic!("wrong client"));
            assert!(!client.try_udp_submit(&domain, data, &other).unwrap());
            let end = Instant::now() + Duration::from_secs(1);
            while !client.try_udp_submit(&domain, data, &sink).unwrap() {
                assert!(Instant::now() < end, "live association not reused");
                thread::yield_now();
            }
        }
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            (domain.clone(), data.to_vec())
        );
    }
    client.disconnect().unwrap();
    assert!(!client.try_udp_submit(&domain, b"closed", &sink).unwrap());
    worker.join().unwrap();
}

#[test]
#[ignore = "changes the process network generation, run serially"]
fn cstp_network_change_releases_waiters_and_reauthenticates() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = SslVpnOutbound::new(node(&listener)).unwrap();
    let (sent, received) = mpsc::channel();
    let server = thread::spawn(move || {
        for lease in [0, 1] {
            let mut tls = accept(&listener);
            write!(tls, "HTTP/1.1 200 CONNECTED\r\nX-CSTP-MTU: 1400\r\nX-CSTP-Address: 10.75.0.2\r\nX-CSTP-Lease-Duration: {lease}\r\n\r\n").unwrap();
            tls.flush().unwrap();
            let mut head = [0; 8];
            tls.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], b"STF\x01");
            assert_eq!(&head[6..], &[0; 2]);
            let mut packet = vec![0; u16::from_be_bytes([head[4], head[5]]) as usize];
            tls.read_exact(&mut packet).unwrap();
            assert_eq!(&packet[28..], b"pending");
            sent.send(lease).unwrap();
            assert!(!matches!(tls.read(&mut head), Ok(n) if n > 0));
        }
    });
    let target = TargetAddr::Ip("10.75.0.1:8081".parse().unwrap());
    for lease in [0, 1] {
        client.connect().unwrap();
        let session = client.ready().unwrap();
        let name = TargetAddr::Domain("localhost".into(), 80);
        let err = client.relay_udp_packet(&name, b"no-host-dns").unwrap_err();
        assert!(err.to_string().contains("Tunnel DNS"), "{err}");
        assert!(
            client
                .relay_udp_packet(&TargetAddr::Ip("[fd75::1]:8081".parse().unwrap()), b"no-v6")
                .is_err()
        );
        thread::scope(|scope| {
            let worker = scope.spawn(|| client.relay_udp_packet(&target, b"pending"));
            assert_eq!(
                received.recv_timeout(Duration::from_secs(3)).unwrap(),
                lease
            );
            let start = Instant::now();
            if lease == 0 {
                socket::transport::network_changed();
                assert!(!session.link.active());
            }
            assert!(worker.join().unwrap().is_err());
            assert!(start.elapsed() < Duration::from_secs(3));
            assert!(client.ready().is_none());
        });
    }
    server.join().unwrap();
}

#[test]
#[ignore = "build tests/fixtures/cstp and set CORDUIT_CSTP_PEER"]
fn cstp_independent_tls_dual_stack_and_server_termination() {
    independent_peer(false);
}

#[test]
#[ignore = "build tests/fixtures/cstp and set CORDUIT_CSTP_PEER"]
fn gpst_independent_tls_dual_stack_and_server_termination() {
    independent_peer(true);
}

fn independent_peer(gpst: bool) {
    use crate::engine::outbound::test_peer::Peer;
    use std::process::{Command, Stdio};
    let exe = std::fs::canonicalize(std::env::var_os("CORDUIT_CSTP_PEER").unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    test_tls::write_fixture(dir.path());
    for version in ["1.2", "1.3"] {
        let mut peer = Peer(
            Command::new(&exe)
                .arg(version)
                .args(gpst.then_some("gpst"))
                .current_dir(dir.path())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut port = String::new();
        BufReader::new(peer.0.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let port = port.trim().parse().unwrap();
        let config = if gpst { gpst_node(port) } else { node_at(port) };
        let client = SslVpnOutbound::new(config).unwrap();
        thread::scope(|scope| {
            for ip in ["10.75.0.1", "fd75::1"] {
                let proxy = &client;
                scope.spawn(move || {
                    let ip: IpAddr = ip.parse().unwrap();
                    let target = |port| TargetAddr::Ip(SocketAddr::new(ip, port));
                    let (tx, rx) = mpsc::channel();
                    let sink = UdpReplySink::new(move |source, payload| {
                        let _ = tx.send((source.clone(), payload.to_vec()));
                    });
                    let limit = 1340 - if ip.is_ipv4() { 28 } else { 48 };
                    let addr = target(8081);
                    let err = proxy
                        .udp_submit(&addr, &vec![0; limit + 1], &sink)
                        .unwrap_err();
                    assert!(
                        err.to_string().contains("exceeds inner MTU"),
                        "TLS {version}: {err}"
                    );
                    for len in [0, 1, limit - 1, limit] {
                        let data = vec![0x71; len];
                        proxy.udp_submit(&addr, &data, &sink).unwrap();
                        for bytes in [&data[..], b"extra"] {
                            assert_eq!(
                                rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                                (addr.clone(), bytes.to_vec())
                            );
                        }
                    }
                    let token = CancellationToken::new();
                    let mut stream = proxy.dial_tcp(&token, &target(8080)).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let data: Vec<_> = (0..65537usize).map(|i| i as u8).collect();
                    stream.write_all(&data).unwrap();
                    stream.shutdown(Shutdown::Write).unwrap();
                    let mut echoed = Vec::new();
                    stream.read_to_end(&mut echoed).unwrap();
                    assert_eq!(echoed.len(), data.len());
                    assert_eq!(echoed, data);
                });
            }
        });
        for target in [
            "10.75.0.9:8081",
            "192.0.2.1:8081",
            "[fd75::9]:8081",
            "[fd76::1]:8081",
        ] {
            let rejected = TargetAddr::Ip(target.parse().unwrap());
            let err = client
                .relay_udp_packet(&rejected, b"restricted")
                .unwrap_err();
            assert!(err.to_string().contains("Unreachable"));
        }
        for name in ["mixed.invalid", "ipv6.invalid"] {
            let target = TargetAddr::Domain(name.into(), 8081);
            assert_eq!(
                client.relay_udp_packet(&target, name.as_bytes()).unwrap(),
                name.as_bytes()
            );
        }
        let token = CancellationToken::new();
        let mut idle = client
            .dial_tcp(&token, &TargetAddr::Ip("[fd75::1]:8080".parse().unwrap()))
            .unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(16)))
            .unwrap();
        assert_eq!(
            idle.read(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::NotConnected
        );
        assert!(client.ready().is_none());
        assert!(peer.0.wait().unwrap().success(), "TLS {version}");
    }
}
