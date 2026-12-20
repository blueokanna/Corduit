use super::*;
use crate::engine::config::Config;
use crate::engine::outbound::{ip_stack::Stack, test_tls};
use courierust::courierust_io::{BufReader, Write as CourierWrite};
use smoltcp::socket::{tcp, udp};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

fn client(listener: &TcpListener, alpn: &str) -> Result<ConnectIpOutbound> {
    let port = listener.local_addr()?.port();
    let profile = Config::import_json(&format!(
        r#"{{"proxies":[{{"name":"ip","type":"connect-ip","server":"127.0.0.1","port":{port},"sni":"localhost","username":"u","password":"p","alpn":["{alpn}"]}}],"rules":["MATCH,ip"]}}"#
    ))?;
    let mut client = ConnectIpOutbound::new(profile.config.outbounds[0].clone())?;
    match &mut client.endpoint.transport {
        super::super::Transport::Tls { connector, .. } => connector.trust_fixture(test_tls::CERT),
        #[cfg(feature = "quic")]
        _ => panic!("stream transport required"),
    }
    Ok(client)
}

fn addresses(v6: bool) -> (IpAddr, IpAddr) {
    if v6 {
        (
            "2001:db8::2".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        )
    } else {
        ([10, 42, 0, 2].into(), [10, 42, 0, 1].into())
    }
}

fn assignment(v6: bool) -> Vec<u8> {
    let (local, remote) = addresses(v6);
    let octets = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let version = if v6 { 6 } else { 4 };
    let mut bytes = vec![3, if v6 { 34 } else { 10 }, version];
    bytes.extend(octets(remote));
    bytes.extend(octets(remote));
    bytes.extend([0, 1, if v6 { 19 } else { 7 }, 1, version]);
    bytes.extend(octets(local));
    bytes.push(if v6 { 128 } else { 32 });
    bytes
}

#[test]
fn h2_replaces_routes_and_withdrawing_the_address_wakes_a_pending_exchange() {
    use courierust::courierust_hpack::Decoder;
    use courierust::courierust_io::Read as CourierRead;

    fn read_frame<R: CourierRead>(tls: &mut R, kind: u8, stream: u8) -> Vec<u8> {
        let mut reader = BufReader::new(tls, 1);
        let mut head = [0; 9];
        reader.read_exact_into(&mut head).unwrap();
        assert_eq!(head[3], kind);
        assert_eq!(head[5..], [0, 0, 0, stream]);
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        assert!(len <= 16384);
        let mut payload = vec![0; len];
        reader.read_exact_into(&mut payload).unwrap();
        payload
    }

    fn send_frame(tls: &mut impl CourierWrite, kind: u8, flags: u8, stream: u8, payload: &[u8]) {
        let [hi, lo] = u16::try_from(payload.len()).unwrap().to_be_bytes();
        tls.write_all(&[0, hi, lo, kind, flags, 0, 0, 0, stream])
            .unwrap();
        tls.write_all(payload).unwrap();
        tls.flush().unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = client(&listener, "h2").unwrap();
    let (barrier, ready) = mpsc::channel();
    let (advance, next) = mpsc::channel();
    let (_, remote) = addresses(false);
    let server = thread::spawn(move || {
        let socket = listener.accept().unwrap().0;
        socket.set_read_timeout(Some(SETUP)).unwrap();
        socket.set_write_timeout(Some(SETUP)).unwrap();
        let acceptor = test_tls::acceptor(b"h2");
        let mut tls = acceptor.accept(&socket, &socket).unwrap();
        let mut preface = [0; 24];
        BufReader::new(&mut tls, 1)
            .read_exact_into(&mut preface)
            .unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        read_frame(&mut tls, 4, 0);
        send_frame(&mut tls, 4, 0, 0, &[0, 8, 0, 0, 0, 1]);
        assert!(read_frame(&mut tls, 4, 0).is_empty());
        let headers = Decoder::new(4096, 65536)
            .decode(&read_frame(&mut tls, 1, 1))
            .unwrap();
        for (key, value) in [
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":path", "/.well-known/masque/ip/*/*/"),
            ("capsule-protocol", "?1"),
            ("proxy-authorization", "Basic dTpw"),
        ] {
            let field = headers.iter().find(|f| f.name.as_str() == key).unwrap();
            assert_eq!(field.value.to_str().unwrap(), value);
            if key == "proxy-authorization" {
                assert!(field.never_indexed);
            }
        }
        // HPACK static :status 200 and a literal capsule-protocol header.
        send_frame(&mut tls, 1, 4, 1, b"\x88\x00\x10capsule-protocol\x02?1");
        assert_eq!(read_frame(&mut tls, 0, 1), [2, 7, 1, 4, 0, 0, 0, 0, 32]);
        let mut config = assignment(false);
        config[11] = UDP;
        for part in config.chunks(3) {
            send_frame(&mut tls, 0, 0, 1, part);
        }
        for (id, payload) in [(1, b"before".as_slice()), (2, b"after")] {
            let packet = read_frame(&mut tls, 0, 1);
            assert_eq!(&packet[..3], &[0, (payload.len() + 29) as u8, 0]);
            assert_eq!(&packet[3 + 28..], payload);
            if id == 2 {
                break;
            }
            // The negative assignment acknowledging each peer request is
            // ordered after the routing change, so no timing sleeps are needed.
            for (request, routes) in [(7, &[3, 0][..]), (8, &config[..12])] {
                let command = [routes, &[2, 7, request, 4, 0, 0, 0, 0, 32]].concat();
                send_frame(&mut tls, 0, 0, 1, &command);
                assert_eq!(
                    read_frame(&mut tls, 0, 1),
                    [1, 7, request, 4, 0, 0, 0, 0, 32]
                );
                barrier.send(request).unwrap();
                next.recv_timeout(SETUP).unwrap();
            }
        }
        send_frame(&mut tls, 0, 0, 1, &[1, 0]);
        assert!(BufReader::new(&mut tls, 1).read_u8().is_err());
    });
    let sink = UdpReplySink::new(|_, _| panic!("no UDP replies expected"));
    let target = TargetAddr::Ip(SocketAddr::new(remote, 8123));
    proxy.udp_submit(&target, b"before", &sink).unwrap();
    assert_eq!(ready.recv_timeout(SETUP).unwrap(), 7);
    let session = proxy.slots[0].lock().clone().unwrap();
    let denied = proxy.udp_submit(&target, b"forbidden", &sink).unwrap_err();
    assert!(denied.to_string().contains("outside advertised routes"));
    advance.send(()).unwrap();
    assert_eq!(ready.recv_timeout(SETUP).unwrap(), 8);
    assert!(!session.routes.read().allows(remote, TCP));
    assert!(session.routes.read().allows(remote, UDP));
    advance.send(()).unwrap();
    let error = proxy.relay_udp_packet(&target, b"after").unwrap_err();
    assert!(error.to_string().contains("disconnected"), "{error}");
    assert!(!session.link.active());
    server.join().unwrap();
}

fn echo(listener: TcpListener, v6: bool) {
    let (local, remote) = addresses(v6);
    let socket = listener.accept().unwrap().0;
    socket.set_read_timeout(Some(SETUP)).unwrap();
    socket.set_write_timeout(Some(SETUP)).unwrap();
    let acceptor = test_tls::acceptor(b"http/1.1");
    let mut tls = acceptor.accept(&socket, &socket).unwrap();
    let mut reader = BufReader::new(&mut tls, 4096);
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 4096);
        request.push(reader.read_u8().unwrap());
    }
    let request = String::from_utf8(request).unwrap();
    assert!(request.starts_with("GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: localhost:"));
    assert!(request.contains(
        "Upgrade: connect-ip\r\nCapsule-Protocol: ?1\r\nProxy-Authorization: Basic dTpw\r\n"
    ));
    let response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n";
    let config = assignment(v6);
    tls.write_all(&[&response[..], &config[..5]].concat())
        .unwrap();
    tls.flush().unwrap();
    let mut reader = BufReader::new(&mut tls, 4096);
    let mut expected = vec![2, if v6 { 19 } else { 7 }, 1, if v6 { 6 } else { 4 }];
    expected.extend(vec![0; if v6 { 16 } else { 4 }]);
    expected.push(if v6 { 128 } else { 32 });
    assert_eq!(
        reader.read_exact(expected.len()).unwrap(),
        expected.as_slice()
    );
    tls.write_all(&config[5..]).unwrap();
    tls.flush().unwrap();
    let mut stack = Stack::new(remote, MTU);
    let buffer = || tcp::SocketBuffer::new(vec![0; 32768]);
    let mut tcp = tcp::Socket::new(buffer(), buffer());
    tcp.listen(8080).unwrap();
    let tcp_id = stack.test_sockets().add(tcp);
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 8192]);
    let mut udp = udp::Socket::new(buffer(), buffer());
    udp.bind(8123).unwrap();
    let udp_id = stack.test_sockets().add(udp);
    let mut body = Vec::new();
    let mut datagrams = 0;
    let mut fin = false;
    let end = Instant::now() + SETUP * 2;
    let mut input = BytesMut::new();
    loop {
        assert!(Instant::now() < end);
        // Keep the test peer independent of the client's capsule decoder.
        let mut reader = BufReader::new(&mut tls, 1);
        let Ok(kind) = reader.read_u8() else { break };
        assert_eq!(kind, 0);
        let first = reader.read_u8().unwrap();
        let size = match first >> 6 {
            0 => usize::from(first),
            1 => (usize::from(first & 63) << 8) | usize::from(reader.read_u8().unwrap()),
            _ => panic!("unexpected capsule size"),
        };
        assert_eq!(reader.read_u8().unwrap(), 0);
        assert!((1..=MTU + 1).contains(&size));
        input.resize(size - 1, 0);
        reader.read_exact_into(&mut input).unwrap();
        let mut packets = stack.poll(Some(input.to_vec())).0;
        let udp = stack.test_sockets().get_mut::<udp::Socket>(udp_id);
        while let Ok((data, meta)) = udp.recv() {
            assert_eq!(meta.endpoint.addr, local.into());
            let data = data.to_vec();
            udp.send_slice(&data, meta.endpoint).unwrap();
            if data == b"multi" {
                udp.send_slice(b"extra", meta.endpoint).unwrap();
            }
            datagrams += 1;
        }
        let tcp = stack.test_sockets().get_mut::<tcp::Socket>(tcp_id);
        while tcp.can_recv() {
            let mut buf = [0; 4096];
            let n = tcp.recv_slice(&mut buf).unwrap();
            body.extend_from_slice(&buf[..n]);
        }
        if !fin && tcp.state() == tcp::State::CloseWait {
            assert_eq!(body, vec![0x55; 65537]);
            assert_eq!(tcp.send_slice(b"after FIN").unwrap(), 9);
            tcp.close();
            fin = true;
        }
        packets.extend(stack.poll(None).0);
        for packet in packets {
            let size = u16::try_from(packet.len() + 1).unwrap();
            let mut wire = vec![0];
            wire.extend((size | 0x4000).to_be_bytes());
            wire.push(0);
            wire.extend(packet);
            tls.write_all(&wire).unwrap();
        }
        tls.flush().unwrap();
    }
    assert!(fin);
    assert_eq!(datagrams, 2);
}

#[test]
fn connect_ip_upgrade_carries_both_families_full_mtu_multi_reply_and_tcp_fin() {
    for v6 in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(client(&listener, "h3").is_err());
        let proxy = client(&listener, "http/1.1").unwrap();
        let server = thread::spawn(move || echo(listener, v6));
        let (local, remote) = addresses(v6);
        let target = TargetAddr::Ip(SocketAddr::new(remote, 8123));
        let data = vec![0x61; MTU - if v6 { 48 } else { 28 }];
        assert_eq!(proxy.relay_udp_packet(&target, &data).unwrap(), data);
        assert!(
            proxy
                .relay_udp_packet(&target, &vec![1; data.len() + 1])
                .is_err()
        );
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |_, data| tx.send(data.to_vec()).unwrap());
        proxy.udp_submit(&target, b"multi", &sink).unwrap();
        for data in [b"multi", b"extra"] {
            assert_eq!(rx.recv_timeout(SETUP).unwrap(), data);
        }
        assert!(
            proxy
                .relay_udp_packet(&TargetAddr::Ip(SocketAddr::new(local, 8123)), b"forbidden")
                .is_err()
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        app.set_read_timeout(Some(SETUP)).unwrap();
        app.set_write_timeout(Some(SETUP)).unwrap();
        let inbound = listener.accept().unwrap().0;
        thread::scope(|scope| {
            let relay = scope.spawn(|| {
                proxy.relay_tcp(
                    Box::new(inbound),
                    TargetAddr::Ip(SocketAddr::new(remote, 8080)),
                )
            });
            app.write_all(&vec![0x55; 65537]).unwrap();
            app.shutdown(std::net::Shutdown::Write).unwrap();
            let mut reply = [0; 9];
            app.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"after FIN");
            relay.join().unwrap().unwrap();
        });
        proxy.disconnect().unwrap();
        server.join().unwrap();
    }
}
