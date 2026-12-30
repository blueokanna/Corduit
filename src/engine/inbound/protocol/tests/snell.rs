use super::{Config, PASSWORD, WAIT, accept, closed, expect, receive, udp_socket};
use crate::engine::Corduit;
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::outbound::{OutboundProxy, SnellOutbound, TargetAddr};
use crate::protocol::snell::SnellStream;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;

fn profile(addr: SocketAddr, version: u8, udp: bool) -> crate::engine::config::ImportedConfig {
    let id = if version == 3 { "" } else { "device" };
    Config::import_json(&format!(r#"{{
        "dns":{{"hosts":{{"origin.test":"127.0.0.1"}}}},
        "inbounds":[{{"type":"snell","tag":"edge","listen":"127.0.0.1","port":{},
            "psk":"{PASSWORD}","version":{version},"client-id":"{id}","user":"alice","udp":{udp}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}},{{"type":"reject","tag":"DENY"}}],
        "rules":[{{"type":"in-user","payload":"alice","outbound":"DIRECT"}},{{"type":"match","outbound":"DENY"}}]
    }}"#, addr.port())).unwrap()
}

fn local() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn socket(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream
}

fn client(addr: SocketAddr, version: u8) -> SnellStream {
    if version == 6 {
        return SnellStream::new_v6(
            Box::new(socket(addr)),
            PASSWORD.as_bytes(),
            Arc::default(),
            crate::protocol::snell::V6Codec::new(
                crate::protocol::snell_v6::Mode::Default,
                PASSWORD.as_bytes(),
            ),
        );
    }
    SnellStream::new(
        Box::new(socket(addr)),
        PASSWORD.as_bytes(),
        version,
        Arc::default(),
    )
}

#[test]
fn snell_versions_route_authenticated_tcp_and_multiple_udp_destinations() {
    for version in 3..=6 {
        let addr = local();
        let engine = Corduit::from_profile(profile(addr, version, true)).unwrap();
        engine.start().unwrap();
        let entry = SnellOutbound::new(OutboundConfig {
            tag: "entry".into(),
            outbound_type: OutboundType::Snell,
            server: Some(addr.ip().to_string()),
            port: Some(addr.port()),
            options: [
                ("version".into(), u64::from(version).into()),
                ("psk".into(), PASSWORD.into()),
                (
                    "client-id".into(),
                    if version == 3 { "" } else { "device" }.into(),
                ),
            ]
            .into(),
        })
        .unwrap();
        entry.connect().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let mut stream = entry
            .tcp_dialer()
            .unwrap()
            .dial_tcp(
                &crate::common::CancellationToken::new(),
                &TargetAddr::Ip(origin.local_addr().unwrap()),
            )
            .unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut remote = accept(&origin);
        let bytes = vec![42; 33_000];
        stream.write_all(&bytes).unwrap();
        expect(&mut remote, &bytes);
        remote.write_all(b"accepted").unwrap();
        expect(&mut stream, b"accepted");
        drop((remote, stream));

        let mut udp = client(addr, version);
        udp.use_datagram_records();
        let header: &[u8] = if version == 3 {
            &[1, 6, 0]
        } else {
            b"\x01\x06\x06device"
        };
        udp.write_all(header).unwrap();
        udp.read_reply(false).unwrap();
        let v4 = udp_socket();
        let v6 = UdpSocket::bind("[::1]:0").unwrap();
        v6.set_read_timeout(Some(WAIT)).unwrap();
        let mut first = b"\x01\x0borigin.test".to_vec();
        first.extend(v4.local_addr().unwrap().port().to_be_bytes());
        let mut second = vec![1, 0, 6];
        second.extend(std::net::Ipv6Addr::LOCALHOST.octets());
        second.extend(v6.local_addr().unwrap().port().to_be_bytes());
        second.push(42);
        udp.write_all(&first).unwrap();
        udp.write_all(&second).unwrap();
        let source4 = receive(&v4, &[]);
        let source6 = receive(&v6, &[42]);
        v6.send_to(&[42], source6).unwrap();
        assert_eq!(udp.record().unwrap().unwrap(), &second[2..]);
        let mut expected = vec![4, 127, 0, 0, 1];
        expected.extend(v4.local_addr().unwrap().port().to_be_bytes());
        v4.send_to(&[], source4).unwrap();
        v4.send_to(b"more", source4).unwrap();
        assert_eq!(udp.record().unwrap().unwrap(), expected);
        expected.extend(b"more");
        assert_eq!(udp.record().unwrap().unwrap(), expected);
        udp.write_all(&first).unwrap();
        assert_eq!(receive(&v4, &[]), source4);
        engine.stop().unwrap();
        closed(&mut udp);
    }
}

#[test]
fn snell_fallback_uses_the_remote_udp_source_across_xudp_trojan_and_uot() {
    use crate::engine::outbound::{UdpReplySink, build_outbound_proxy};
    use crate::protocol::cert::{pem_encode, pkcs8_pem};
    use std::sync::mpsc;
    let dir = tempfile::Builder::new()
        .prefix(".corduit-udp-")
        .tempdir_in(".")
        .unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, pem_encode("CERTIFICATE", super::CERT)).unwrap();
    std::fs::write(&key, pkcs8_pem(super::KEY)).unwrap();
    let cert = nextjson::to_string(cert.to_str().unwrap()).unwrap();
    let key = nextjson::to_string(key.to_str().unwrap()).unwrap();
    let uuid = super::UUID;
    let skipped = TcpListener::bind("127.0.0.1:0").unwrap();
    skipped.set_nonblocking(true).unwrap();
    let plain_port = skipped.local_addr().unwrap().port();
    let health = TcpListener::bind("127.0.0.1:0").unwrap();
    health.set_nonblocking(true).unwrap();
    let health_addr = health.local_addr().unwrap();
    for mode in ["xudp", "trojan", "1", "2"] {
        let (inbound, outbound) = if mode == "trojan" {
            let auth = format!(r#""type":"trojan","password":"{PASSWORD}""#);
            (
                format!(r#"{auth},"cert-file":{cert},"key-file":{key}"#),
                format!(r#"{auth},"sni":"localhost","skip-cert-verify":true"#),
            )
        } else if mode == "xudp" {
            (
                format!(r#""type":"vless","uuid":"{uuid}","cert-file":{cert},"key-file":{key}"#),
                format!(
                    r#""type":"vless","uuid":"{uuid}","sni":"localhost","skip-cert-verify":true,"packet-encoding":"xudp""#
                ),
            )
        } else {
            let ss = format!(r#""type":"ss","cipher":"aes-128-gcm","password":"{PASSWORD}""#);
            (
                ss.clone(),
                format!(r#"{ss},"udp-over-tcp":true,"udp-over-tcp-version":{mode}"#),
            )
        };
        let (tcp_reservation, upstream, udp_reservation) = super::loopback_pair();
        let remote = Corduit::from_profile(
            Config::import_json(&format!(
                r#"{{
            "general":{{"ipv6":true}},
            "dns":{{"hosts":{{"origin.test":"127.0.0.1","origin6.test":"::1"}}}},
            "inbounds":[{{{inbound},"tag":"remote","listen":"127.0.0.1","port":{},"udp":true}}],
            "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
            "rules":[{{"type":"match","outbound":"DIRECT"}}]
        }}"#,
                upstream.port()
            ))
            .unwrap(),
        )
        .unwrap();
        drop((tcp_reservation, udp_reservation));
        remote.start().unwrap();
        let addr = local();
        let node = format!(
            r#"{{{outbound},"tag":"relay","server":"127.0.0.1","port":{}}}"#,
            upstream.port()
        );
        let edge = Corduit::from_profile(Config::import_json(&format!(r#"{{
            "dns":{{"hosts":{{"origin.test":"127.0.0.2","origin6.test":"127.0.0.2"}}}},
            "inbounds":[{{"type":"snell","tag":"edge","listen":"127.0.0.1","port":{},"psk":"{PASSWORD}","version":4,"udp":true}}],
            "outbounds":[{node},{{"type":"direct","tag":"DIRECT"}},
                {{"type":"vless","tag":"plain","server":"127.0.0.1","port":{plain_port},"uuid":"{uuid}","packet-encoding":"plain","udp":true}},
                {{"type":"fallback","tag":"pool","url":"http://{health_addr}/health","outbounds":["plain","relay"]}}],
            "rules":[{{"type":"match","outbound":"plain"}},{{"type":"match","outbound":"pool"}}]
        }}"#, addr.port())).unwrap()).unwrap();
        edge.start().unwrap();
        // Keep the first member's startup probe pending so health cannot cause the skip.
        let _pending_probe = accept(&skipped);
        let mut probe = accept(&health);
        expect(&mut probe, b"GET /health ");
        probe.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        let origin = udp_socket();
        let port = origin.local_addr().unwrap().port();
        let origin6 = UdpSocket::bind("[::1]:0").unwrap();
        origin6.set_read_timeout(Some(WAIT)).unwrap();
        let port6 = origin6.local_addr().unwrap().port();
        let mut udp = client(addr, 4);
        udp.write_all(&[1, 6, 0]).unwrap();
        udp.read_reply(false).unwrap();
        let mut request = b"\x01\x0borigin.test".to_vec();
        request.extend(port.to_be_bytes());
        request.push(42);
        udp.write_all(&request).unwrap();
        let mut request6 = b"\x01\x0corigin6.test".to_vec();
        request6.extend(port6.to_be_bytes());
        request6.push(61);
        udp.write_all(&request6).unwrap();
        let source = receive(&origin, &[42]);
        let source6 = receive(&origin6, &[61]);
        // The connected exit socket must discard a packet from the wrong
        // source port even when a valid reply is already in flight elsewhere.
        let unrelated = udp_socket();
        unrelated.send_to(b"unrelated", source).unwrap();
        let mut expected6 = vec![6];
        expected6.extend(std::net::Ipv6Addr::LOCALHOST.octets());
        expected6.extend(port6.to_be_bytes());
        origin6.send_to(&[], source6).unwrap();
        assert_eq!(udp.record().unwrap().unwrap(), expected6, "{mode}");
        for payload in [b"".as_slice(), b"again"] {
            origin.send_to(payload, source).unwrap();
            let mut expected = vec![4, 127, 0, 0, 1];
            expected.extend(port.to_be_bytes());
            expected.extend(payload);
            assert_eq!(udp.record().unwrap().unwrap(), expected, "{mode}");
        }
        udp.write_all(&request).unwrap();
        assert_eq!(receive(&origin, &[42]), source);
        udp.write_all(&request6).unwrap();
        assert_eq!(receive(&origin6, &[61]), source6);
        origin6.send_to(b"last", source6).unwrap();
        expected6.extend(b"last");
        assert_eq!(udp.record().unwrap().unwrap(), expected6, "{mode}");
        assert_eq!(
            skipped.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "{mode}"
        );
        edge.stop().unwrap();

        // A regular consumer still receives the original name on the same transport.
        let proxy = build_outbound_proxy(&nextjson::from_str(&node).unwrap())
            .unwrap()
            .unwrap();
        let (tx, rx) = mpsc::channel();
        let sink =
            UdpReplySink::new(move |addr, body| tx.send((addr.clone(), body.to_vec())).unwrap());
        let name = TargetAddr::Domain("origin.test".into(), port);
        proxy.udp_submit(&name, b"normal", &sink).unwrap();
        origin.send_to(b"ok", receive(&origin, b"normal")).unwrap();
        assert_eq!(rx.recv_timeout(WAIT).unwrap(), (name, b"ok".to_vec()));
        proxy.disconnect().unwrap();
        remote.stop().unwrap();
    }
}

#[test]
fn snell_rejects_mismatched_identity_replay_after_reload_and_disabled_udp() {
    let addr = local();
    let mut engine = Corduit::from_profile(profile(addr, 4, false)).unwrap();
    engine.start().unwrap();
    let mut wrong = client(addr, 4);
    wrong.write_all(b"\x01\0\x05alice").unwrap();
    closed(&mut wrong);
    let mut disabled = client(addr, 4);
    disabled.write_all(b"\x01\x06\x06device").unwrap();
    assert!(disabled.read_reply(false).is_err());
    let capture = TcpListener::bind("127.0.0.1:0").unwrap();
    capture.set_nonblocking(true).unwrap();
    let mut writer = client(capture.local_addr().unwrap(), 4);
    writer.write_all(b"\x01\0\x06device").unwrap();
    drop(writer);
    let mut ping = Vec::new();
    accept(&capture).read_to_end(&mut ping).unwrap();
    let mut corrupt = ping.clone();
    corrupt[16] ^= 1;
    let mut bad = socket(addr);
    bad.write_all(&corrupt).unwrap();
    closed(&mut bad);
    let mut valid = socket(addr);
    valid.write_all(&ping).unwrap();
    let mut response = SnellStream::new(Box::new(valid), PASSWORD.as_bytes(), 4, Arc::default());
    response.read_reply(true).unwrap();
    engine.reload_profile(profile(addr, 4, true)).unwrap();
    let mut replay = socket(addr);
    replay.write_all(&ping).unwrap();
    closed(&mut replay);
    let mut fresh = client(addr, 4);
    fresh.write_all(b"\x01\x06\x06device").unwrap();
    fresh.read_reply(false).unwrap();
    engine.stop().unwrap();
}

#[test]
fn snell_strict_import_checks_credentials_and_listener_options() {
    let import = |options: &str| {
        Config::import_json(&format!(
            r#"{{
            "inbounds":[{{"type":"snell","tag":"edge","listen":"127.0.0.1","port":8443,{options}}}],
            "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
            "rules":[{{"type":"match","outbound":"DIRECT"}}]
        }}"#
        ))
    };
    assert!(import(r#""psk":"test""#).is_ok());
    assert!(import(r#""psk":"test","version":6,"mode":"unshaped""#).is_ok());
    assert!(import(r#""psk":"""#).is_err());
    assert!(import(r#""password":"test""#).is_err());
    for option in [
        r#""version":2"#,
        r#""version":7"#,
        r#""version":6,"mode":"unknown""#,
        r#""version":"4"#,
        r#""version":3,"client-id":"device""#,
        r#""client-id":false"#,
        r#""udp":"true""#,
        r#""user":"""#,
        r#""obfs":"http""#,
        r#""reuse":true"#,
        r#""unknown":0"#,
    ] {
        assert!(
            import(&format!(r#""psk":"test",{option}"#)).is_err(),
            "accepted {option}"
        );
    }
    let id = "é".repeat(128);
    assert!(import(&format!(r#""psk":"test","client-id":"{id}""#)).is_err());
}

#[test]
fn snell_rejects_malformed_forward_records_and_oversized_replies() {
    use super::super::{snell::datagram, wire::Framing};
    use crate::protocol::snell::MAX_PAYLOAD_LEN;
    for packet in [
        &[][..],
        &[0],
        &[1, 0, 5],
        &[1, 0, 4, 127, 0, 0, 1, 0, 0],
        &[1, 2, b'x', b'\n', 0, 53],
        &[1, 0, 6, 1],
    ] {
        assert!(datagram(packet).is_err());
    }
    let addr = TargetAddr::Ip("[::1]:53".parse().unwrap());
    let data = vec![42; MAX_PAYLOAD_LEN - 18];
    assert!(Framing::Snell.reply(0, &addr, &data).is_none());
    assert_eq!(
        Framing::Snell.reply(0, &addr, &data[1..]).unwrap().len(),
        MAX_PAYLOAD_LEN
    );
}
