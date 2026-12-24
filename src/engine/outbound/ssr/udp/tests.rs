use super::*;
use crate::crypto::codec::hex_decode;
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::outbound::{OutboundProxy, SsrOutbound};
use nextjson::Value;
use std::sync::mpsc;

fn outbound(port: u16, protocol: &str) -> Result<SsrOutbound> {
    SsrOutbound::new(OutboundConfig {
        tag: "ssr".into(),
        outbound_type: OutboundType::ShadowsocksR,
        server: Some("127.0.0.1".into()),
        port: Some(port),
        options: [
            ("password".into(), Value::String("pass".into())),
            ("cipher".into(), Value::String("aes-128-cfb".into())),
            ("protocol".into(), Value::String(protocol.into())),
            ("protocol-param".into(), Value::String("42:secret".into())),
            ("obfs".into(), Value::String("http_simple".into())),
        ]
        .into(),
    })
}

#[test]
fn independent_cfb_vectors_use_distinct_upload_and_reply_keys() {
    // Node crypto AES-128-CFB with MD5("pass") and fixed IV. Request uid 42,
    // user secret "secret". The payload crosses the CFB feedback boundary.
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    for (name, request, reply) in [
        (
            "auth_aes128_sha1",
            "303132333435363738396162636465664ab4f284ec5db3d82ec3017cbb6fee65fd611409a3fd48aaeb86b70b32",
            "303132333435363738396162636465664ab4f284ec5db3d82ec3017cbb6fee65fd611409a3df4747ac",
        ),
        (
            "auth_aes128_md5",
            "303132333435363738396162636465664ab4f284ec5db3d82ec3017cbb6fee65fd611409a3fd48aaeb3dd92cd9",
            "303132333435363738396162636465664ab4f284ec5db3d82ec3017cbb6fee65fd611409a31fc403d8",
        ),
    ] {
        let out = outbound(1, name).unwrap();
        let codec = &out.udp.as_ref().unwrap().codec;
        let packet = codec
            .encode(&target, b"payload-123456", b"0123456789abcdef".to_vec())
            .unwrap();
        assert_eq!(packet, hex_decode(request.as_bytes()).unwrap());
        let mut wire = hex_decode(reply.as_bytes()).unwrap();
        let (source, data) = codec.decode(&target, &wire).unwrap();
        assert_eq!(source, target);
        assert_eq!(data, b"payload-123456");
        assert!(
            codec
                .decode(&TargetAddr::Ip("192.0.2.2:53".parse().unwrap()), &wire)
                .is_err()
        );
        for end in 0..wire.len() {
            assert!(codec.decode(&target, &wire[..end]).is_err());
        }
        *wire.last_mut().unwrap() ^= 1;
        assert!(codec.decode(&target, &wire).is_err());
        assert!(codec.decode(&target, &packet).is_err());
    }
}

#[test]
fn single_user_identity_cipher_authenticates_with_the_password() {
    let method = SsrMethod::parse("none").unwrap();
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    for (sha1, tag) in [(false, b"1c12a69c"), (true, b"4de59673")] {
        let codec = Codec::new(method, b"pass", &SsrProtocol::AuthAes128 { sha1 }, "").unwrap();
        let mut response = b"\x01\xc0\x00\x02\x01\x00\x35payload-123456".to_vec();
        response.extend_from_slice(&hex_decode(tag).unwrap());
        assert_eq!(
            codec.decode(&target, &response).unwrap().1,
            b"payload-123456"
        );
    }
    let plain = Codec::new(method, b"pass", &SsrProtocol::Origin, "").unwrap();
    assert!(plain.packet(&target, &vec![0; 65_508]).is_err());
}

#[test]
fn same_port_destinations_have_independent_sockets_and_drop_late_replies() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(TIMEOUT)).unwrap();
    let out = outbound(server.local_addr().unwrap().port(), "origin").unwrap();
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |addr, data| {
        tx.send((addr.clone(), data.to_vec())).unwrap();
    });
    let request = |host: &str| {
        let target = TargetAddr::Domain(host.into(), 53);
        out.udp_submit(&target, host.as_bytes(), &sink).unwrap();
        let mut packet = vec![0; 256];
        let (n, peer) = server.recv_from(&mut packet).unwrap();
        packet.truncate(n);
        (target, packet, peer)
    };
    let (first, a, addr_a) = request("a.test");
    let (second, b, addr_b) = request("b.test");
    assert_ne!(addr_a, addr_b);
    server.send_to(&a, addr_b).unwrap();
    server.send_to(&b, addr_b).unwrap();
    assert_eq!(
        rx.recv_timeout(TIMEOUT).unwrap(),
        (second, b"b.test".to_vec())
    );
    server.send_to(&a, addr_a).unwrap();
    assert_eq!(
        rx.recv_timeout(TIMEOUT).unwrap(),
        (first, b"a.test".to_vec())
    );
    out.disconnect().unwrap();
    assert_eq!(out.udp.as_ref().unwrap().sessions.live(), 0);
    server.send_to(&a, addr_a).unwrap();
    let reopened = TargetAddr::Domain("a.test".into(), 53);
    out.udp_submit(&reopened, b"new", &sink).unwrap();
    let mut packet = [0; 256];
    let (n, peer) = server.recv_from(&mut packet).unwrap();
    server.send_to(&packet[..n], peer).unwrap();
    assert_eq!(
        rx.recv_timeout(TIMEOUT).unwrap(),
        (reopened, b"new".to_vec())
    );
    drop(sink);
    server.send_to(&packet[..n], peer).unwrap();
    assert!(matches!(
        rx.recv_timeout(TIMEOUT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn origin_and_sha1_use_fresh_ivs_and_no_stream_obfs() {
    let target = TargetAddr::Ip("[2001:db8::3]:1234".parse().unwrap());
    for name in ["origin", "auth_sha1_v4", "auth_sha1_v4_compatible"] {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(TIMEOUT)).unwrap();
        let out = outbound(server.local_addr().unwrap().port(), name).unwrap();
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |addr, data| {
            tx.send((addr.clone(), data.to_vec())).unwrap();
        });
        assert!(out.supports_udp());
        let mut previous = None;
        for _ in 0..2 {
            out.udp_submit(&target, b"question", &sink).unwrap();
            let mut buf = [0; 256];
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            assert_eq!(n, 16 + 19 + 8);
            if let Some((addr, iv)) = previous {
                assert_eq!(addr, peer);
                assert_ne!(&buf[..16], iv);
            }
            previous = Some((peer, buf[..16].to_vec()));
            server.send_to(b"bad", peer).unwrap();
            for _ in 0..2 {
                server.send_to(&buf[..n], peer).unwrap();
                assert_eq!(
                    rx.recv_timeout(TIMEOUT).unwrap(),
                    (target.clone(), b"question".to_vec())
                );
            }
        }
        drop(sink);
        let start = Instant::now();
        while out.udp.as_ref().unwrap().sessions.live() > 0 && start.elapsed() < TIMEOUT {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(out.udp.as_ref().unwrap().sessions.live(), 0);
    }
}

#[test]
fn one_shot_accepts_remote_resolution_and_drops_an_invalid_tag() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(TIMEOUT)).unwrap();
    let out = outbound(server.local_addr().unwrap().port(), "auth_aes128_sha1").unwrap();
    let peer = std::thread::spawn(move || {
        let mut buf = [0; 256];
        let (_, remote) = server.recv_from(&mut buf).unwrap();
        let mut reply = hex_decode(
            b"303132333435363738396162636465664ab4f284ec5db3d82ec3017cbb6fee65fd611409a3df4747ac",
        )
        .unwrap();
        reply[17] ^= 1;
        server.send_to(&reply, remote).unwrap();
        reply[17] ^= 1;
        server.send_to(&reply, remote).unwrap();
    });
    assert_eq!(
        out.relay_udp_packet(&TargetAddr::Domain("example.org".into(), 53), b"query")
            .unwrap(),
        b"payload-123456"
    );
    peer.join().unwrap();
}

#[test]
fn rejects_invalid_credentials_destinations_and_timeouts() {
    let method = SsrMethod::parse("aes-128-cfb").unwrap();
    for bad in ["x:key", "1:", "4294967296:key", "no-colon"] {
        assert!(
            Codec::new(
                method,
                b"pass",
                &SsrProtocol::AuthAes128 { sha1: false },
                bad
            )
            .is_err()
        );
    }
    let relay = Relay::new(method, b"pass", &SsrProtocol::Origin, "").unwrap();
    for host in [String::new(), "x".repeat(256)] {
        assert!(
            relay
                .codec
                .packet(&TargetAddr::Domain(host, 53), b"")
                .is_err()
        );
    }
    let target = TargetAddr::Domain("test".into(), 53);
    assert!(relay.codec.packet(&target, &vec![0; 65507]).is_err());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(POLL)).unwrap();
    socket.connect(socket.local_addr().unwrap()).unwrap();
    assert!(
        matches!(relay.receive(&socket, &target, Duration::from_millis(10)), Err(Error::Io(e)) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock)
    );
}
