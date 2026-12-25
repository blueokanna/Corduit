use super::*;
use crate::engine::config::OutboundType;
use crate::engine::outbound::test_tls;
use crate::protocol::tls::TlsStream;
use nextjson::Value;
use std::net::{TcpListener, UdpSocket};
use std::thread;

const WAIT: Duration = Duration::from_secs(5);
const UPDATE: &[u8] = b"stop=3\n0=17-17\n1=128-128\n2=10-10,c,100-100";

fn config(addr: SocketAddr) -> OutboundConfig {
    OutboundConfig {
        outbound_type: OutboundType::AnyTls,
        tag: "anytls".to_owned(),
        server: Some(addr.ip().to_string()),
        port: Some(addr.port()),
        options: [
            ("password".into(), Value::from("test-pass")),
            ("sni".into(), Value::from("localhost")),
        ]
        .into(),
    }
}

fn trusted(addr: SocketAddr) -> AnyTlsOutbound {
    let mut out = AnyTlsOutbound::new(config(addr)).unwrap();
    out.tls.trust_fixture(test_tls::CERT);
    out
}

pub(super) fn setup() -> (TcpListener, AnyTlsOutbound) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let out = trusted(listener.local_addr().unwrap());
    (listener, out)
}

fn dial(out: &AnyTlsOutbound) -> Result<BoxStream> {
    out.dial_tcp(
        &CancellationToken::new(),
        &TargetAddr::Domain("test.local".into(), 443),
    )
}

fn accept(listener: &TcpListener) -> TlsStream {
    let raw = Arc::new(listener.accept().unwrap().0);
    raw.set_read_timeout(Some(WAIT)).unwrap();
    raw.set_write_timeout(Some(WAIT)).unwrap();
    let tls = test_tls::acceptor(b"h2")
        .accept(raw.clone(), raw.clone())
        .unwrap();
    TlsStream::new(tls, raw)
}

fn expect(io: &mut TlsStream, command: u8, id: u32) -> Vec<u8> {
    loop {
        let mut header = [0; 7];
        io.read_exact(&mut header).unwrap();
        let mut body = vec![0; u16::from_be_bytes([header[5], header[6]]) as usize];
        io.read_exact(&mut body).unwrap();
        if header[0] == 0 {
            continue;
        }
        assert_eq!(header[0], command);
        assert_eq!(header[1..5], id.to_be_bytes());
        return body;
    }
}

fn send(io: &mut TlsStream, command: u8, id: u32, body: &[u8]) {
    let mut bytes = vec![command];
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(body);
    io.write_all(&bytes).unwrap();
    io.flush().unwrap();
}

fn handshake(io: &mut TlsStream, padding: usize) -> String {
    let mut auth = vec![0; 34 + padding];
    io.read_exact(&mut auth).unwrap();
    assert_eq!(&auth[..32], &Sha256::digest(b"test-pass"));
    assert_eq!(&auth[32..34], &(padding as u16).to_be_bytes());
    let settings = String::from_utf8(expect(io, 4, 0)).unwrap();
    assert!(settings.starts_with(concat!(
        "v=2\nclient=corduit/",
        env!("CARGO_PKG_VERSION"),
        "\npadding-md5="
    )));
    settings
}

fn opening(io: &mut TlsStream, id: u32) {
    assert!(expect(io, 1, id).is_empty());
    assert_eq!(expect(io, 2, id), b"\x03\x0atest.local\x01\xbb");
}

#[test]
fn reuses_tls_with_new_ids_and_discards_late_frames() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        send(&mut io, 10, 0, b"v=2");
        send(&mut io, 8, 0, &[]);
        assert!(expect(&mut io, 9, 0).is_empty());
        send(&mut io, 7, 1, &[]);
        assert_eq!(expect(&mut io, 2, 1), b"hello");
        assert!(expect(&mut io, 3, 1).is_empty());
        send(&mut io, 2, 1, b"stale");
        send(&mut io, 3, 1, &[]);
        opening(&mut io, 2);
        send(&mut io, 7, 2, &[]);
        send(&mut io, 2, 2, b"fresh");
        send(&mut io, 3, 2, &[]);
        opening(&mut io, 3);
        send(&mut io, 7, 3, b"refused by target");
        assert!(expect(&mut io, 3, 3).is_empty());
    });
    let mut first = dial(&out).unwrap();
    first.write_all(b"hello").unwrap();
    drop(first);
    let mut second = dial(&out).unwrap();
    second.set_read_timeout(Some(WAIT)).unwrap();
    let mut reply = Vec::new();
    second.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"fresh");
    drop(second);
    let error = dial(&out).err().unwrap();
    assert!(error.denied() && !error.retryable_dial());
    assert!(!error.to_string().contains("refused by target"));
    server.join().unwrap();
}

#[test]
fn adopts_padding_only_on_new_sessions_for_this_server_and_prefers_newest() {
    let (listener, out) = setup();
    let other = trusted(listener.local_addr().unwrap());
    assert!(Arc::ptr_eq(
        &out.pool.scheme.read(),
        &other.pool.scheme.read()
    ));
    let server = thread::spawn(move || {
        let mut first = accept(&listener);
        let original = handshake(&mut first, 30);
        opening(&mut first, 1);
        send(&mut first, 6, 0, UPDATE);
        send(&mut first, 10, 0, b"v=2");
        send(&mut first, 7, 1, &[]);
        let mut second = accept(&listener);
        let changed = handshake(&mut second, 17);
        assert!(changed.ends_with(&crate::crypto::codec::hex_encode(
            &crate::crypto::hash::Md5::digest(UPDATE)
        )));
        opening(&mut second, 1);
        send(&mut second, 10, 0, b"v=2");
        send(&mut second, 7, 1, &[]);
        let mut third = accept(&listener);
        assert_eq!(handshake(&mut third, 30), original);
        opening(&mut third, 1);
        send(&mut third, 10, 0, b"v=2");
        send(&mut third, 7, 1, &[]);
        assert!(expect(&mut second, 3, 1).is_empty());
        assert!(expect(&mut first, 3, 1).is_empty());
        opening(&mut second, 2);
        send(&mut second, 7, 2, &[]);
        assert!(expect(&mut second, 3, 2).is_empty());
    });
    let first = dial(&out).unwrap();
    assert!(!Arc::ptr_eq(
        &out.pool.scheme.read(),
        &other.pool.scheme.read()
    ));
    let second = dial(&out).unwrap();
    drop(dial(&other).unwrap());
    drop(second);
    drop(first);
    drop(dial(&out).unwrap());
    server.join().unwrap();
}

#[test]
fn v1_allows_client_first_payload_without_server_settings() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        assert_eq!(expect(&mut io, 2, 1), b"client request");
        send(&mut io, 2, 1, b"response");
        assert!(expect(&mut io, 3, 1).is_empty());
    });
    let mut client = dial(&out).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.write_all(b"client request").unwrap();
    let mut data = [0; 8];
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"response");
    drop(client);
    server.join().unwrap();
}

#[test]
fn late_v2_settings_apply_to_the_current_stream_and_next_lease() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        assert_eq!(expect(&mut io, 2, 1), b"client first");
        send(&mut io, 10, 0, b"v=2");
        send(&mut io, 7, 1, &[]);
        send(&mut io, 2, 1, b"ok");
        assert!(expect(&mut io, 3, 1).is_empty());
        opening(&mut io, 2);
        send(&mut io, 7, 2, b"private reason");
        assert!(expect(&mut io, 3, 2).is_empty());
    });
    let mut client = dial(&out).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.write_all(b"client first").unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ok");
    drop(client);
    let error = dial(&out).err().expect("v2 must await the next SYNACK");
    assert!(error.denied() && !error.retryable_dial());
    assert!(!error.to_string().contains("private reason"));
    server.join().unwrap();
}

#[test]
fn disconnect_discards_buffered_plaintext_and_allows_a_new_connection() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        for message in [b"old".as_slice(), b"new"] {
            let mut io = accept(&listener);
            handshake(&mut io, 30);
            opening(&mut io, 1);
            send(&mut io, 10, 0, b"v=2");
            send(&mut io, 7, 1, &[]);
            send(&mut io, 2, 1, message);
            if message == b"new" {
                assert!(expect(&mut io, 3, 1).is_empty());
            }
        }
    });
    let mut old = dial(&out).unwrap();
    old.set_read_timeout(Some(WAIT)).unwrap();
    let mut bytes = [0; 3];
    old.read_exact(&mut bytes[..1]).unwrap();
    assert_eq!(bytes[0], b'o');
    out.disconnect().unwrap();
    let mut fresh = dial(&out).unwrap();
    assert_eq!(
        old.read(&mut bytes).unwrap_err().kind(),
        ErrorKind::NotConnected
    );
    assert_eq!(bytes, [b'o', 0, 0]);
    assert!(old.write_all(b"stale").is_err());
    fresh.set_read_timeout(Some(WAIT)).unwrap();
    fresh.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"new");
    drop(fresh);
    server.join().unwrap();
}

#[test]
fn pooled_session_answers_heartbeats_and_disconnect_wakes_the_peer() {
    let (listener, out) = setup();
    let (sent, received) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        send(&mut io, 10, 0, b"v=2");
        send(&mut io, 7, 1, &[]);
        assert!(expect(&mut io, 3, 1).is_empty());
        send(&mut io, 8, 0, &[]);
        assert!(expect(&mut io, 9, 0).is_empty());
        sent.send(()).unwrap();
        let mut data = [0; 1024];
        loop {
            match io.read(&mut data) {
                Ok(0) => break,
                Ok(_) => (),
                Err(e) => {
                    assert_ne!(e.kind(), ErrorKind::TimedOut);
                    break;
                }
            }
        }
    });
    drop(dial(&out).unwrap());
    received.recv_timeout(WAIT).unwrap();
    out.disconnect().unwrap();
    server.join().unwrap();
}

#[test]
fn legacy_uot_rejection_precedes_the_first_datagram() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cfg = config(listener.local_addr().unwrap());
    cfg.options
        .insert("udp-over-tcp-version".into(), 1u64.into());
    let mut out = AnyTlsOutbound::new(cfg).unwrap();
    out.tls.trust_fixture(test_tls::CERT);
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        assert!(expect(&mut io, 1, 1).is_empty());
        assert_eq!(
            expect(&mut io, 2, 1),
            b"\x03\x14sp.udp-over-tcp.arpa\x00\x00"
        );
        send(&mut io, 10, 0, b"v=2");
        send(&mut io, 7, 1, b"UDP denied");
        assert!(expect(&mut io, 3, 1).is_empty());
    });
    let addr = TargetAddr::Ip("[::1]:53".parse().unwrap());
    let error = out.relay_udp_packet(&addr, b"blocked").unwrap_err();
    assert!(error.denied() && !error.retryable_dial());
    assert!(!error.to_string().contains("UDP denied"));
    server.join().unwrap();
}

#[test]
fn uot_v2_request_precedes_synack_and_decodes_split_reply() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        assert!(expect(&mut io, 1, 1).is_empty());
        assert_eq!(
            expect(&mut io, 2, 1),
            b"\x03\x17sp.v2.udp-over-tcp.arpa\x00\x00"
        );
        send(&mut io, 10, 0, b"v=2");
        assert_eq!(expect(&mut io, 2, 1), b"\x01\x01\x7f\0\0\x01\0\x35");
        send(&mut io, 7, 1, &[]);
        assert_eq!(expect(&mut io, 2, 1), b"\0\x04ping");
        send(&mut io, 2, 1, b"\0");
        send(&mut io, 2, 1, b"\x04pong");
        assert!(expect(&mut io, 3, 1).is_empty());
        assert!(expect(&mut io, 1, 2).is_empty());
        expect(&mut io, 2, 2);
        assert_eq!(expect(&mut io, 2, 2), b"\x01\x01\x7f\0\0\x01\0\x35");
        send(&mut io, 7, 2, b"UDP denied");
        // An unsuccessful association never sends the user's datagram.
        assert!(expect(&mut io, 3, 2).is_empty());
    });
    let addr = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    assert_eq!(out.relay_udp_packet(&addr, b"ping").unwrap(), b"pong");
    let error = out.relay_udp_packet(&addr, b"blocked").unwrap_err();
    assert!(error.denied() && !error.retryable_dial());
    assert!(!error.to_string().contains("UDP denied"));
    server.join().unwrap();
}

#[test]
fn fragmented_frames_survive_read_timeouts_and_large_writes_are_split() {
    let (listener, out) = setup();
    let (resume, resumed) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        send(&mut io, 10, 0, b"v=2");
        send(&mut io, 7, 1, &[]);
        assert_eq!(expect(&mut io, 2, 1), vec![7; 65535]);
        assert_eq!(expect(&mut io, 2, 1), [7]);
        io.write_all(b"\x02\0\0\0").unwrap();
        io.flush().unwrap();
        resumed.recv_timeout(WAIT).unwrap();
        io.write_all(b"\x01\0\x03abc").unwrap();
        io.flush().unwrap();
        assert!(expect(&mut io, 3, 1).is_empty());
    });
    let mut client = dial(&out).unwrap();
    client.write_all(&vec![7; 65536]).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let mut buf = [0; 3];
    assert_eq!(
        client.read(&mut buf).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    resume.send(()).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"abc");
    drop(client);
    server.join().unwrap();
}

#[test]
fn v2_deadline_rejects_a_silent_synack_and_alert_ends_session() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        send(&mut io, 10, 0, b"v=2");
        // The initial TLS record may still contain a padding frame.
        let mut leftover = [0; 1024];
        while matches!(io.read(&mut leftover), Ok(n) if n != 0) {}
        let mut second = accept(&listener);
        handshake(&mut second, 30);
        opening(&mut second, 1);
        send(&mut second, 5, 0, b"session rejected");
    });
    let end = Instant::now() + Duration::from_secs(1);
    let addr = TargetAddr::Domain("test.local".into(), 443);
    assert!(
        out.open(&addr, end, &CancellationToken::new(), false)
            .is_err()
    );
    let error = dial(&out).err().unwrap();
    assert!(error.denied() && !error.retryable_dial());
    assert!(!error.to_string().contains("session rejected"));
    server.join().unwrap();
}

#[test]
fn buffered_verdict_after_settings_or_synack_precedes_handover() {
    for (version, ack, command) in [(1, false, 5), (2, true, 5), (2, false, 3)] {
        let (listener, out) = setup();
        let server = thread::spawn(move || {
            let mut io = accept(&listener);
            handshake(&mut io, 30);
            opening(&mut io, 1);
            let mut frames = vec![10, 0, 0, 0, 0, 0, 3, b'v', b'=', b'0' + version];
            if ack {
                frames.extend([7, 0, 0, 0, 1, 0, 0]);
            }
            if command == 5 {
                frames.extend([5, 0, 0, 0, 0, 0xff, 0xff]);
            } else {
                frames.extend([3, 0, 0, 0, 1, 0, 0]);
            }
            io.write_all(&frames).unwrap();
            io.flush().unwrap();
        });
        let error = dial(&out).err().expect("stream ended during negotiation");
        if command == 5 {
            assert!(error.denied() && !error.retryable_dial());
        } else {
            assert_eq!(
                error.io_cause().unwrap().kind(),
                ErrorKind::ConnectionRefused
            );
        }
        server.join().unwrap();
    }
}

#[test]
fn partial_synack_cannot_turn_into_legacy_success() {
    let (listener, out) = setup();
    let server = thread::spawn(move || {
        let mut io = accept(&listener);
        handshake(&mut io, 30);
        opening(&mut io, 1);
        io.write_all(&[7, 0, 0, 0, 1, 0]).unwrap();
        io.flush().unwrap();
        // The first six header bytes arrive before the 500 ms compatibility
        // window ends. No payload may be handed over during the gap.
        thread::sleep(Duration::from_millis(750));
        io.write_all(&[1]).unwrap();
        io.flush().unwrap();
        assert!(expect(&mut io, 3, 1).is_empty());
    });
    let error = dial(&out).err().expect("split refusal must stop setup");
    assert!(error.denied() && !error.retryable_dial());
    server.join().unwrap();
}

#[test]
fn rejection_header_alone_is_terminal_even_before_version_negotiation() {
    for (command, id) in [(7, 1), (5, 0)] {
        let (listener, out) = setup();
        let server = thread::spawn(move || {
            let mut io = accept(&listener);
            handshake(&mut io, 30);
            opening(&mut io, 1);
            io.write_all(&[command, 0, 0, 0, id, 0xff, 0xff]).unwrap();
            io.flush().unwrap();
            if command == 7 {
                assert!(expect(&mut io, 3, 1).is_empty());
            } else {
                let mut buf = [0; 1024];
                while matches!(io.read(&mut buf), Ok(n) if n != 0) {}
            }
        });
        let error = dial(&out)
            .err()
            .expect("a refusal must not enable legacy mode");
        assert!(error.denied() && !error.retryable_dial());
        server.join().unwrap();
    }
}

#[test]
fn tls_verifies_the_server_and_config_rejects_invalid_wire_options() {
    let (listener, _) = setup();
    let addr = listener.local_addr().unwrap();
    for (key, value) in [
        ("tls", Value::Bool(false)),
        ("password", Value::from("")),
        ("udp-over-tcp-version", Value::from(3u64)),
        ("idle-session-check-interval", Value::from(0u64)),
        ("min-idle-session", Value::from(33u64)),
    ] {
        let mut invalid = config(addr);
        invalid.options.insert(key.into(), value);
        assert!(AnyTlsOutbound::new(invalid).is_err(), "accepted {key}");
    }
    let mut config = config(addr);
    config.options.insert("udp".into(), Value::Bool(false));
    config
        .options
        .insert("sni".into(), Value::from("other.invalid"));
    let mut out = AnyTlsOutbound::new(config).unwrap();
    out.tls.trust_fixture(test_tls::CERT);
    assert!(!out.supports_udp());
    let server = thread::spawn(move || {
        let socket = listener.accept().unwrap().0;
        socket.set_read_timeout(Some(WAIT)).unwrap();
        let _ = test_tls::acceptor(b"h2").accept(&socket, &socket);
    });
    assert!(matches!(dial(&out), Err(Error::Tls { .. })));
    server.join().unwrap();
}

#[test]
fn padding_splits_at_checks_and_rejects_oversized_rules() {
    let scheme = padding::Scheme::parse(UPDATE).unwrap();
    for size in [9, 10, 11, 150] {
        let mut records = Vec::new();
        scheme
            .write(2, &vec![1; size], |b| {
                records.push(b.to_vec());
                Ok(())
            })
            .unwrap();
        let lengths: Vec<_> = records.iter().map(Vec::len).collect();
        match size {
            9 => assert_eq!(lengths, [9]),
            10 => assert_eq!(lengths, [10]),
            11 => {
                assert_eq!(lengths, [10, 100]);
                assert_eq!(&records[1][..8], &[1, 0, 0, 0, 0, 0, 0, 92]);
            }
            _ => assert_eq!(lengths, [10, 100, 40]),
        }
    }
    for rule in [
        "stop=1\n0=65536-65536",
        "stop=2\n1=1-9999999",
        "stop=2\n1=100-1",
        "stop=2\n0=c",
        "stop=2\nstop=1",
        "stop=2\n1=1-1\n1=2-2",
    ] {
        assert!(padding::Scheme::parse(rule.as_bytes()).is_err());
    }
}

#[test]
#[ignore = "set CORDUIT_SING_BOX to the release pinned in scripts/check_sing_box.py"]
fn reference_server_anytls_tcp_and_uot() {
    let dir = tempfile::Builder::new()
        .prefix("anytls-peer-")
        .tempdir_in(".")
        .unwrap();
    test_tls::write_fixture(dir.path());
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp6 = UdpSocket::bind("[::1]:0").unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    let inbound = format!(
        r#""type":"anytls","listen":"127.0.0.1","listen_port":{},
        "users":[{{"name":"test","password":"test-pass"}}],
        "tls":{{"enabled":true,"certificate_path":"cert.pem","key_path":"key.pem"}}"#,
        addr.port()
    );
    let settings = super::super::test_peer::addressed_settings(
        &inbound,
        tcp.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port(),
        udp6.local_addr().unwrap().port(),
    );
    drop(reservation);
    let _peer = super::super::test_peer::launch(dir.path(), settings);
    let end = Instant::now() + WAIT;
    let out = trusted(addr);
    let tcp_target = TargetAddr::Ip(tcp.local_addr().unwrap());
    let mut stream = out
        .open(&tcp_target, end, &CancellationToken::new(), false)
        .unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let (mut echo, _) = tcp.accept().unwrap();
    echo.set_read_timeout(Some(WAIT)).unwrap();
    let mut buf = [0; 4];
    stream.write_all(b"ping").unwrap();
    echo.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    echo.write_all(b"pong").unwrap();
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
    drop(stream);
    // This ignored peer suite runs serially. Prove that a healthy TLS lease
    // becomes unusable across a host route change, then open UoT afresh.
    let lease = out
        .pool
        .take(&out.pool.begin_dial(), Instant::now() + WAIT)
        .unwrap()
        .unwrap();
    lease.release(Instant::now() + WAIT).unwrap();
    courierust::courierust_net::outbound::network_changed();
    assert!(
        out.pool
            .take(&out.pool.begin_dial(), Instant::now() + WAIT)
            .unwrap()
            .is_none()
    );
    let udp_target = TargetAddr::Ip(udp.local_addr().unwrap());
    let socket = udp.try_clone().unwrap();
    let echo = thread::spawn(move || {
        let mut buf = [0; 16];
        let (n, client) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"query");
        socket.send_to(b"reply", client).unwrap();
    });
    assert_eq!(
        out.relay_udp_packet(&udp_target, b"query").unwrap(),
        b"reply"
    );
    echo.join().unwrap();
    out.disconnect().unwrap();
    for version in [1u64, 2] {
        let mut cfg = config(addr);
        cfg.options
            .insert("udp-over-tcp-version".into(), version.into());
        let mut out = AnyTlsOutbound::new(cfg).unwrap();
        out.tls.trust_fixture(test_tls::CERT);
        eprintln!("AnyTLS UoT v{version}");
        for origin in [&udp, &udp6] {
            uot::interop::check_associations(&out, origin);
            uot::interop::check_remote_name(&out, origin);
        }
        out.disconnect().unwrap();
    }
}
