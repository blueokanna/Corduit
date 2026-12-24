use super::*;
use crate::crypto::codec::hex_decode;
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::outbound::OutboundProxy;
use nextjson::Value;
use std::io::{self, Read};
use std::net::TcpListener;
use std::sync::mpsc;

fn config(port: u16, version: u8) -> OutboundConfig {
    OutboundConfig {
        tag: "snell".into(),
        outbound_type: OutboundType::Snell,
        server: Some("127.0.0.1".into()),
        port: Some(port),
        options: [
            ("psk".into(), Value::String("test-psk".into())),
            ("version".into(), Value::Number(u64::from(version).into())),
        ]
        .into(),
    }
}

fn accept(server: TcpListener, version: u8) -> SnellStream {
    accept_raw(server, version).0
}

fn accept_raw(server: TcpListener, version: u8) -> (SnellStream, std::net::TcpStream) {
    let (tcp, _) = server.accept().unwrap();
    tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
    tcp.set_write_timeout(Some(TIMEOUT)).unwrap();
    (
        SnellStream::new(
            Box::new(tcp.try_clone().unwrap()),
            b"test-psk",
            version,
            Arc::default(),
        ),
        tcp,
    )
}

#[test]
fn v3_tcp_uses_connect_and_keeps_the_first_application_bytes() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let out = SnellOutbound::new(config(server.local_addr().unwrap().port(), 3)).unwrap();
    let peer = std::thread::spawn(move || {
        let mut peer = accept(server, 3);
        assert_eq!(
            peer.record().unwrap().unwrap(),
            b"\x01\x01\x00\x07example\x01\xbb"
        );
        peer.write_all(b"\x00hello").unwrap();
    });
    let mut conn = out
        .tcp_dialer()
        .unwrap()
        .dial_tcp(
            &crate::common::CancellationToken::new(),
            &TargetAddr::Domain("example".into(), 443),
        )
        .unwrap();
    let mut greeting = Vec::new();
    conn.read_to_end(&mut greeting).unwrap();
    assert_eq!(greeting, b"hello");
    peer.join().unwrap();
}

#[test]
fn connect_v2_allows_client_first_and_never_exposes_the_verdict() {
    use crate::engine::outbound::RelayEntry;
    for version in [4, 5] {
        for success in [true, false] {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let out =
                SnellOutbound::new(config(server.local_addr().unwrap().port(), version)).unwrap();
            let peer = std::thread::spawn(move || {
                let mut peer = accept(server, version);
                assert_eq!(
                    peer.record().unwrap().unwrap(),
                    b"\x01\x05\0\x07example\x01\xbb"
                );
                assert_eq!(peer.record().unwrap().unwrap(), b"hello");
                if success {
                    peer.write_all(b"\0greeting").unwrap();
                } else {
                    peer.write_all(b"\x02\xff\x06secret").unwrap();
                }
            });
            let mut stream = out
                .dial_entry(
                    &Default::default(),
                    &TargetAddr::Domain("example".into(), 443),
                    Instant::now() + TIMEOUT,
                )
                .unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream.write_all(b"hello").unwrap();
            let mut body = [0; 8];
            if success {
                stream.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"greeting");
            } else {
                let error = stream.read(&mut body).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::PermissionDenied);
                assert!(!error.to_string().contains("secret"));
                assert!(stream.read(&mut body).is_err());
                assert!(stream.write_all(b"again").is_err());
                assert_eq!(body, [0; 8]);
            }
            peer.join().unwrap();
        }
    }
}

#[test]
fn cancellation_interrupts_the_entry_while_waiting_for_the_server() {
    use crate::common::CancellationToken;
    use crate::engine::outbound::{RelayEntry, TcpDialer};
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let out = SnellOutbound::new(config(server.local_addr().unwrap().port(), 3)).unwrap();
    let target = TargetAddr::Domain("exit.invalid".into(), 443);
    let cancel = CancellationToken::new();
    assert!(
        matches!(out.dial_entry(&cancel, &target, Instant::now()), Err(Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut)
    );
    let token = cancel.clone();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = out.dial_tcp(&token, &target);
        tx.send(result.is_err()).unwrap();
    });
    let mut peer = accept(server, 3);
    assert!(peer.record().unwrap().is_some());
    cancel.cancel();
    assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap());
    worker.join().unwrap();
}

#[test]
fn snell_carries_the_http_exit_handshake_and_response_prefix() {
    use crate::engine::outbound::chain::tests::{CONNECT, CONNECTED, check_http_exit};
    for version in 3..=5 {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let entry = config(server.local_addr().unwrap().port(), version);
        let peer = std::thread::spawn(move || {
            let mut peer = accept(server, version);
            let mut request = *b"\x01\x01\x00\x0cexit.invalid\x01\xbb";
            if version >= 4 {
                request[1] = 5;
            }
            assert_eq!(peer.record().unwrap().unwrap(), request);
            if version == 3 {
                peer.write_all(&[0]).unwrap();
            }
            assert_eq!(peer.record().unwrap().unwrap(), CONNECT);
            if version == 3 {
                peer.write_all(CONNECTED).unwrap();
            } else {
                peer.write_all(&[&[0][..], CONNECTED].concat()).unwrap();
            }
        });
        check_http_exit(entry, "exit.invalid");
        peer.join().unwrap();
    }
}

#[test]
fn multiple_replies_and_successive_datagrams_follow_each_versions_handshake() {
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    for version in 3..=5 {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let out = SnellOutbound::new(config(server.local_addr().unwrap().port(), version)).unwrap();
        let peer = std::thread::spawn(move || {
            let (mut peer, mut raw) = accept_raw(server, version);
            assert_eq!(peer.record().unwrap().unwrap(), [1, 6, 0]);
            if version >= 4 {
                peer.write_all(&[0]).unwrap();
            }
            assert_eq!(
                peer.record().unwrap().unwrap(),
                b"\x01\x00\x04\x7f\x00\x00\x01\x00\x35first"
            );
            if version == 3 {
                peer.write_all(b"\x00\x04\x7f\x00\x00\x01\x00\x35a")
                    .unwrap();
            } else {
                peer.write_all(b"\x04\x7f\x00\x00\x01\x00\x35a").unwrap();
            }
            peer.write_all(b"\x04\x7f\x00\x00\x02\x00\x35wrong")
                .unwrap();
            peer.write_all(b"\x04\x7f\x00\x00\x01\x00\x35b").unwrap();
            assert_eq!(&peer.record().unwrap().unwrap()[9..], b"second");
            peer.write_all(b"\x04\x7f\x00\x00\x01\x00\x35c").unwrap();
            raw.write_all(&[0; 3]).unwrap();
        });
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |addr, data| {
            tx.send((addr.clone(), data.to_vec())).unwrap();
        });
        assert!(out.supports_udp());
        out.udp_submit(&target, b"first", &sink).unwrap();
        for b in *b"ab" {
            assert_eq!(rx.recv_timeout(TIMEOUT).unwrap(), (target.clone(), vec![b]));
        }
        out.udp_submit(&target, b"second", &sink).unwrap();
        assert_eq!(
            rx.recv_timeout(TIMEOUT).unwrap(),
            (target.clone(), vec![b'c'])
        );
        peer.join().unwrap();
        let start = Instant::now();
        let sessions = out.sessions.as_ref().unwrap();
        while sessions.live() > 0 && start.elapsed() < TIMEOUT {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(sessions.live(), 0);
        assert!(rx.try_recv().is_err());
    }
}

#[test]
fn v3_http_obfs_one_shot_accepts_an_ipv6_reply_for_a_domain() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cfg = config(server.local_addr().unwrap().port(), 3);
    cfg.options
        .insert("obfs".into(), Value::String("http".into()));
    let out = SnellOutbound::new(cfg).unwrap();
    let peer = std::thread::spawn(move || {
        let (mut peer, mut raw) = accept_raw(server, 3);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            raw.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
            assert!(head.len() < 4096);
        }
        assert!(head.starts_with(b"GET "));
        assert_eq!(peer.record().unwrap().unwrap(), [1, 6, 0]);
        assert_eq!(peer.record().unwrap().unwrap(), b"\x01\x03dns\x00\x35q");
        raw.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .unwrap();
        let mut response = vec![0, 6];
        response.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        response.extend_from_slice(b"\x00\x35answer");
        peer.write_all(&response).unwrap();
    });
    let answer = out
        .relay_udp_packet(&TargetAddr::Domain("dns".into(), 53), b"q")
        .unwrap();
    assert_eq!(answer, b"answer");
    peer.join().unwrap();
}

#[test]
fn newer_versions_wait_for_acceptance_before_sending_udp_payload() {
    for version in [4, 5] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let out = SnellOutbound::new(config(server.local_addr().unwrap().port(), version)).unwrap();
        let peer = std::thread::spawn(move || {
            let mut peer = accept(server, version);
            assert_eq!(peer.record().unwrap().unwrap(), [1, 6, 0]);
            peer.write_all(b"\x02\x05\x04nope").unwrap();
            assert!(peer.record().unwrap().is_none());
        });
        let target = TargetAddr::Domain("dns.test".into(), 53);
        let error = out.relay_udp_packet(&target, b"query").unwrap_err();
        assert!(error.denied() && !error.retryable_dial());
        assert!(!error.to_string().contains("nope"));
        peer.join().unwrap();
    }
}

#[test]
fn invalid_or_disabled_datagrams_are_rejected_before_connecting() {
    let target = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
    let mut cfg = config(1, 3);
    cfg.options.insert("udp".into(), Value::Bool(false));
    let out = SnellOutbound::new(cfg).unwrap();
    assert!(!out.supports_udp());
    assert!(matches!(
        out.relay_udp_packet(&target, b"q"),
        Err(Error::Config { .. })
    ));
    assert!(
        out.udp_submit(&target, b"q", &UdpReplySink::new(|_, _| {}))
            .is_err()
    );
    let max = packet(&target, &vec![0; MAX_PAYLOAD_LEN - 21]).unwrap();
    assert_eq!(max.len(), MAX_PAYLOAD_LEN);
    assert_eq!(&max[..3], &[1, 0, 6]);
    assert!(packet(&target, &vec![0; MAX_PAYLOAD_LEN - 20]).is_err());
    for name in [String::new(), "x".repeat(256)] {
        assert!(packet(&TargetAddr::Domain(name, 53), b"q").is_err());
    }
    for data in [&[6; 18][..], &[4; 6], &[3; 12]] {
        assert!(payload(&target, data).is_err());
    }
}

struct Fragmented {
    bytes: io::Cursor<Vec<u8>>,
    pending: bool,
}

impl Read for Fragmented {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.pending = !self.pending;
        if self.pending {
            return Err(ErrorKind::WouldBlock.into());
        }
        self.bytes.read(&mut buf[..1])
    }
}

impl Write for Fragmented {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        unreachable!()
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Fragmented {
    fn shutdown(&self, _: Shutdown) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn independent_record_vectors_survive_partial_reads_and_stop_at_a_zero_header() {
    // Node crypto Argon2id(8 KiB, 3, 1, 32) + AES-128-GCM. Fixed salt,
    // tunnel status with first datagram, second datagram, and sealed EOF.
    let v3 = "30313233343536373839616263646566cddcd2ad7c1b52b1ad6c4b3aad08b6163188bec8713968ac71cb9ad73b422167c57b7ba21727c7d72be97b86ba9162ed14fa20a65d1b450b75c9064718266c2cbfa7b0629d512ee1c3457662723ae450d35241c832aa3c5b9e401097159e315babf2603d0a95a4";
    let padded = "30313233343536373839616263646566c9d5a590d99bd123bd1257cff21b4fc69a2c24e57004e1beab71ab68abc8ab39abac71cb9ad73b422167c57b7ba21727c7d72be97b82b20475785c15413443100ce4fb5e8813995eb56c6993266c2cbfa7b0629d512ee1c3457662723ae450d35241c832ae3c08bd8725f1cbf68b34f4c36772a949a0ba4db46e07";
    for (version, hex) in [(3, v3), (4, padded), (5, padded)] {
        let wire = hex_decode(hex.as_bytes()).unwrap();
        if version != 3 {
            let input = Fragmented {
                bytes: io::Cursor::new(wire.clone()),
                pending: false,
            };
            let mut stream =
                SnellStream::new(Box::new(input), b"test-psk", version, Arc::default());
            stream.expect_connect_reply().unwrap();
            let mut received = Vec::new();
            let mut byte = [0];
            for _ in 0..wire.len() * 3 {
                match stream.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => received.push(byte[0]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => (),
                    Err(e) => panic!("split verdict failed: {e}"),
                }
            }
            assert_eq!(received, b"\x04\x7f\0\0\x01\0\x35a\x04\x7f\0\0\x01\0\x35b");
            assert_eq!(stream.read(&mut byte).unwrap(), 0);
        }
        // Corrupt the header and the body independently. No unauthenticated
        // bytes may remain available to a subsequent read of the same stream.
        for corrupt in [None, Some(30), Some(52)] {
            let mut bytes = wire.clone();
            if let Some(offset) = corrupt {
                bytes[offset] ^= 1;
            }
            let input = Fragmented {
                bytes: io::Cursor::new(bytes),
                pending: false,
            };
            let mut stream =
                SnellStream::new(Box::new(input), b"test-psk", version, Arc::default());
            let mut read = || {
                for _ in 0..=wire.len() {
                    match stream.record() {
                        Err(Error::Io(e)) if e.kind() == ErrorKind::WouldBlock => continue,
                        result => return result.map(|record| record.map(<[u8]>::to_vec)),
                    }
                }
                panic!("record failed to progress");
            };
            if corrupt.is_some() {
                assert!(matches!(read(), Err(Error::Protocol { .. })));
                assert!(read().unwrap().is_none());
            } else {
                assert_eq!(
                    read().unwrap().unwrap(),
                    b"\x00\x04\x7f\x00\x00\x01\x00\x35a"
                );
                assert_eq!(read().unwrap().unwrap(), b"\x04\x7f\x00\x00\x01\x00\x35b");
                assert!(read().unwrap().is_none());
                assert!(read().unwrap().is_none());
            }
        }
    }
}
