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
fn chain_validation_requires_numeric_unicast_and_an_entry_position() {
    let profile = |host: &str, order: &str| {
        Config::import_json(&format!(
            r#"{{
        "proxies":[{{"name":"ip","type":"connect-ip","server":"proxy.invalid","port":443}},
                   {{"name":"exit","type":"http","server":"{host}","port":3128}}],
        "proxy-groups":[{{"name":"serial","type":"relay","proxies":[{order}]}}],
        "rules":["MATCH,serial"]}}"#
        ))
    };
    let forward = r#""ip","exit""#;
    for address in ["10.42.0.1", "2001:db8::1"] {
        profile(address, forward).unwrap();
        assert!(profile(address, r#""exit","ip""#).is_err());
    }
    for address in [
        "second.invalid",
        "127.0.0.1",
        "0.1.2.3",
        "169.254.1.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
        "::ffff:10.42.0.1",
    ] {
        assert!(profile(address, forward).is_err(), "accepted {address}");
    }
}

#[test]
fn cancellation_interrupts_a_stalled_tls_handshake_before_publication() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = client(&listener, "h2").unwrap();
    let cancel = CancellationToken::new();
    let start = Instant::now();
    thread::scope(|scope| {
        let setup = scope.spawn(|| proxy.session(false, start + SETUP, &cancel));
        let mut peer = listener.accept().unwrap().0;
        peer.set_read_timeout(Some(SETUP)).unwrap();
        let mut header = [0; 5];
        peer.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        // Leave the client blocked in recv, including on Winsock where
        // shutdown alone only stops future reads on the socket.
        thread::sleep(Duration::from_millis(50));
        assert!(!setup.is_finished());
        cancel.cancel();
        assert!(setup.join().unwrap().is_err());
        assert!(start.elapsed() < SETUP / 2);
        assert!(proxy.slots[0].try_write().unwrap().is_none());
    });
}

#[test]
#[ignore = "requires CORDUIT_XRAY with the MASQUE HTTP/2 server"]
fn reference_server_connect_ip_http2() {
    use std::net::UdpSocket;
    use std::process::{Child, Command};

    struct Peer(Child);
    impl Drop for Peer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let exe = std::fs::canonicalize(std::env::var_os("CORDUIT_XRAY").unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    test_tls::write_fixture(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let proxy = client(&listener, "h2").unwrap();
    let mut wrong = client(&listener, "h2").unwrap();
    wrong.endpoint.auth = Some("dTpx".into()); // u:q
    let mut untrusted = client(&listener, "h2").unwrap();
    match &mut untrusted.endpoint.transport {
        super::super::Transport::Tls { connector, .. } => {
            *connector = crate::engine::tls::TlsConnector::new(connector.config().clone()).unwrap();
        }
        #[cfg(feature = "quic")]
        _ => unreachable!(),
    }
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(SETUP)).unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let tcp_port = tcp_addr.port();
    let udp_port = udp_addr.port();
    // Both families terminate on the same private echo sockets. There is no
    // general purpose direct route, OS tunnel or external destination.
    let config = format!(
        r#"{{
        "log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"masque",
          "settings":{{"users":[{{"email":"u","pass":"p"}}],"address":["10.42.0.1/24","fd42::1/64"],"mtu":1280}},
          "streamSettings":{{"network":"masque","security":"tls","masqueSettings":{{"path":"{PATH}"}},
            "tlsSettings":{{"alpn":["h2"],"certificates":[{{"certificateFile":"cert.pem","keyFile":"key.pem"}}]}}}}}}],
        "outbounds":[{{"protocol":"blackhole","tag":"deny"}},
          {{"protocol":"freedom","tag":"tcp","settings":{{"redirect":"{tcp_addr}",
            "finalRules":[{{"action":"allow","ip":["127.0.0.1/32"],"port":{tcp_port}}}]}}}},
          {{"protocol":"freedom","tag":"udp","settings":{{"redirect":"{udp_addr}",
            "finalRules":[{{"action":"allow","ip":["127.0.0.1/32"],"port":{udp_port}}}]}}}}],
        "routing":{{"rules":[{{"network":"tcp","port":3128,"outboundTag":"tcp"}},
          {{"network":"udp","port":8123,"outboundTag":"udp"}}]}}
    }}"#
    );
    std::fs::write(dir.path().join("config.json"), config).unwrap();
    drop(listener);
    let mut peer = Peer(
        Command::new(exe)
            .args(["run", "-c", "config.json"])
            .env("xray.location.cert", dir.path())
            .current_dir(dir.path())
            .spawn()
            .unwrap(),
    );
    let end = Instant::now() + SETUP;
    while TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err() {
        assert!(peer.0.try_wait().unwrap().is_none() && Instant::now() < end);
        thread::sleep(Duration::from_millis(20));
    }
    for (client, expected) in [(&untrusted, "TLS handshake"), (&wrong, "status 401")] {
        let err = client
            .session(false, Instant::now() + SETUP, &CancellationToken::new())
            .err()
            .unwrap();
        assert!(err.to_string().contains(expected), "{err}");
        assert!(client.slots[0].read().is_none());
    }
    for remote in ["192.0.2.7", "2001:db8::7"] {
        let ip: IpAddr = remote.parse().unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(ip, 8123));
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |_, data| tx.send(data.to_vec()).unwrap());
        let mut sender = None;
        for n in [MTU - if ip.is_ipv6() { 48 } else { 28 }, 17] {
            let data: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
            proxy.udp_submit(&target, &data, &sink).unwrap();
            let mut buf = [0; MTU];
            let (len, from) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len], data);
            assert_eq!(*sender.get_or_insert(from), from);
            udp.send_to(&data, from).unwrap();
            assert_eq!(rx.recv_timeout(SETUP).unwrap(), data);
        }
        let end = Instant::now() + SETUP;
        let mut flow = proxy
            .open_hop(&TargetAddr::Ip(SocketAddr::new(ip, 3128)), end, None)
            .unwrap();
        flow.set_read_timeout(Some(SETUP)).unwrap();
        flow.set_write_timeout(Some(SETUP)).unwrap();
        thread::scope(|scope| {
            let data: Vec<_> = (0..131_073).map(|i| (i % 251) as u8).collect();
            let tcp = &tcp;
            let echo = scope.spawn(move || {
                let mut socket = loop {
                    match tcp.accept() {
                        Ok((s, _)) => break s,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < end =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("{e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(SETUP)).unwrap();
                socket.set_write_timeout(Some(SETUP)).unwrap();
                let mut bytes = vec![0; 131_073];
                socket.read_exact(&mut bytes).unwrap();
                socket.write_all(&bytes).unwrap();
            });
            flow.write_all(&data).unwrap();
            let mut back = vec![0; data.len()];
            flow.read_exact(&mut back).unwrap();
            assert!(back == data, "{ip} TCP payload mismatch");
            echo.join().unwrap();
        });
    }
    proxy.disconnect().unwrap();
}

fn extended_ipv6(packet: &[u8]) -> Vec<u8> {
    // Hop-by-Hop, completed routing, atomic fragment and Destination Options.
    let mut extended = packet[..40].to_vec();
    extended[6] = 0;
    extended.extend([43, 0, 1, 4, 0, 0, 0, 0]);
    extended.extend([44, 0, 253, 0, 0, 0, 0, 0]);
    extended.extend([60, 0, 0, 0, 0, 0, 0, 7]);
    extended.extend([packet[6], 0, 0, 0, 0, 0, 0, 0]);
    extended.extend(&packet[40..]);
    let size = (extended.len() - 40) as u16;
    extended[4..6].copy_from_slice(&size.to_be_bytes());
    extended
}

#[test]
fn ipv6_routes_match_the_final_protocol_and_invalid_extensions_are_dropped() {
    let (local, remote) = addresses(true);
    let mut control = Control::new(true);
    let mut config = assignment(true);
    config[35] = UDP;
    control.update(3, &config[2..36]).unwrap();
    let network = crate::common::socket::transport::begin_dial();
    let session = Session {
        link: Arc::new(IpLink::new(local, MTU, network)),
        routes: RwLock::new(control.routes.take().unwrap()),
        local,
    };
    let peer = IpLink::new(remote, MTU, network);
    let target = TargetAddr::Ip(SocketAddr::new(local, 8123));
    let sink = UdpReplySink::new(|_, _| unreachable!());
    peer.submit(&target, b"hello", &sink, || {
        Ok(SocketAddr::new(local, 8123))
    })
    .unwrap();
    let packet = peer.stack.lock().poll(None).0.pop().unwrap();
    let extended = extended_ipv6(&packet);
    assert_eq!(session.incoming(&extended).unwrap(), packet);
    for (i, value) in [
        (6, 50),
        (40, 0),
        (41, 255),
        (42, 0x40),
        (43, 5),
        (50, 0),
        (51, 1),
        (56, 44),
        (59, 1),
        (59, 8),
        (64, TCP),
        (64, 59),
        (64, 51),
        (65, 255),
        (71, 1),
    ] {
        let mut bad = extended.clone();
        bad[i] = value;
        assert!(session.incoming(&bad).is_none(), "accepted {i} = {value}");
    }
    for n in 40..72 {
        let mut bad = extended[..n].to_vec();
        bad[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
        assert!(session.incoming(&bad).is_none());
    }
    config[35] = TCP;
    control.update(3, &config[2..36]).unwrap();
    *session.routes.write() = control.routes.take().unwrap();
    assert!(session.incoming(&extended).is_none());
}

fn install_session(proxy: &ConnectIpOutbound, v6: bool) -> (Arc<Session>, SocketAddr) {
    let (local, remote) = addresses(v6);
    let mut control = Control::new(v6);
    let config = assignment(v6);
    control
        .update(3, &config[2..2 + config[1] as usize])
        .unwrap();
    let network = crate::common::socket::transport::begin_dial();
    let session = Arc::new(Session {
        link: Arc::new(IpLink::new(local, MTU, network)),
        routes: RwLock::new(control.routes.take().unwrap()),
        local,
    });
    *proxy.slots[usize::from(v6)].write() = Some(session.clone());
    (session, SocketAddr::new(remote, 8123))
}

#[test]
fn simultaneous_ipv4_and_ipv6_results_publish_one_udp_association() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = client(&listener, "h2").unwrap();
    let answers = [false, true].map(|v6| install_session(&proxy, v6));
    let target = TargetAddr::Domain("both.invalid".into(), 8123);
    let sink = UdpReplySink::new(|_, _| panic!("unexpected reply"));
    let start = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        for (session, remote) in &answers {
            scope.spawn(|| {
                start.wait();
                proxy
                    .publish_udp(
                        &target,
                        &[u8::from(remote.is_ipv6())],
                        &sink,
                        session,
                        *remote,
                    )
                    .unwrap();
            });
        }
    });
    proxy.udp_submit(&target, &[2], &sink).unwrap();
    let mut payloads = Vec::new();
    let mut tuple = None;
    for (session, remote) in answers {
        let mut stack = session.link.stack.lock();
        for _ in 0..3 {
            for packet in stack.poll(None).0 {
                let offset = if remote.is_ipv6() { 40 } else { 20 };
                let peer = (remote, packet[offset], packet[offset + 1]);
                assert_eq!(*tuple.get_or_insert(peer), peer);
                payloads.extend_from_slice(&packet[offset + 8..]);
            }
        }
    }
    payloads.sort_unstable();
    assert_eq!(payloads, [0, 1, 2]);
}

#[test]
fn domain_datagrams_stay_on_the_pinned_peer_until_its_route_is_withdrawn() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = client(&listener, "h2").unwrap();
    let target = TargetAddr::Domain("already-resolved.invalid".into(), 8123);
    let sink = UdpReplySink::new(|_, _| panic!("unexpected reply"));
    for v6 in [false, true] {
        let (session, remote) = install_session(&proxy, v6);
        let link = &session.link;
        proxy
            .publish_udp(&target, b"first", &sink, &session, remote)
            .unwrap();
        let first = link.stack.lock().poll(None).0.pop().unwrap();
        assert!(session.permits(&first, true));
        assert!(!session.permits(&first, false));
        proxy.udp_submit(&target, b"again", &sink).unwrap();
        let packets = link.stack.lock().poll(None).0;
        let [second] = packets.as_slice() else {
            panic!("expected one datagram")
        };
        let (addresses, udp) = if v6 { (8, 40) } else { (12, 20) };
        // Compare the IP pair and UDP ports, excluding lengths and checksums.
        assert_eq!(&first[addresses..udp + 4], &second[addresses..udp + 4]);
        assert_eq!(&second[udp + 8..], b"again");
        let mut control = Control::new(v6);
        control.update(3, &[]).unwrap();
        *session.routes.write() = control.routes.take().unwrap();
        assert!(!session.permits(&first, true));
        let err = proxy.udp_submit(&target, b"forbidden", &sink).unwrap_err();
        assert!(err.to_string().contains("outside advertised routes"));
        assert!(link.stack.lock().poll(None).0.is_empty());
        proxy.disconnect().unwrap();
    }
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
            ("authorization", "Basic dTpw"),
        ] {
            let field = headers.iter().find(|f| f.name.as_str() == key).unwrap();
            assert_eq!(field.value.to_str().unwrap(), value);
            if key == "authorization" {
                assert!(field.never_indexed);
            }
        }
        assert!(
            !headers
                .iter()
                .any(|f| f.name.as_str() == "proxy-authorization")
        );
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
    let session = proxy.slots[0].read().clone().unwrap();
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
    assert!(
        request.contains(
            "Upgrade: connect-ip\r\nCapsule-Protocol: ?1\r\nAuthorization: Basic dTpw\r\n"
        )
    );
    assert!(!request.contains("Proxy-Authorization:"));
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
    let mut requests = [3128, 8081, 8082].map(|port| {
        let mut tcp = tcp::Socket::new(buffer(), buffer());
        tcp.listen(port).unwrap();
        (port, stack.test_sockets().add(tcp), Vec::new())
    });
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
        for (port, handle, request) in &mut requests {
            let sock = stack.test_sockets().get_mut::<tcp::Socket>(*handle);
            while sock.can_recv() {
                let mut buffer = [0; 1024];
                let n = sock.recv_slice(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..n]);
                assert!(request.len() <= 2048);
                if !request.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let reply = if *port == 3128 {
                    assert_eq!(request, b"CONNECT only-at-exit.invalid:443 HTTP/1.1\r\nHost: only-at-exit.invalid:443\r\nProxy-Connection: keep-alive\r\n\r\n");
                    "HTTP/1.1 200 OK\r\n\r\nearly"
                } else {
                    assert!(request.starts_with(b"GET /probe?q=1 HTTP/1.1\r\n"));
                    if *port == 8081 {
                        "HTTP/1.1 204 OK\r\n\r\n"
                    } else {
                        "HTTP/1.1 503 Down\r\n\r\n"
                    }
                };
                assert_eq!(sock.send_slice(reply.as_bytes()).unwrap(), reply.len());
                if *port != 3128 {
                    sock.close();
                }
            }
        }
        packets.extend(stack.poll(None).0);
        for packet in packets {
            let packet = if v6 && packet.len() + 32 <= MTU {
                extended_ipv6(&packet)
            } else {
                packet
            };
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
    assert!(
        requests
            .iter()
            .all(|(_, _, req)| req.ends_with(b"\r\n\r\n"))
    );
    assert_eq!(datagrams, 2);
}

#[test]
fn connect_ip_upgrade_carries_both_families_full_mtu_multi_reply_and_tcp_fin() {
    use crate::engine::outbound::{ProxyRegistry, build_outbound_proxy, chain};
    for v6 in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(client(&listener, "h3").is_err());
        let proxy = Arc::new(client(&listener, "http/1.1").unwrap());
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
        let registry = ProxyRegistry::default();
        let http = OutboundConfig {
            tag: "exit".into(),
            outbound_type: OutboundType::Http,
            server: Some(remote.to_string()),
            port: Some(3128),
            options: Default::default(),
        };
        registry.write().insert("ip".into(), proxy.clone());
        registry
            .write()
            .insert("exit".into(), build_outbound_proxy(&http).unwrap().unwrap());
        let token = CancellationToken::new();
        let mut chain = chain::open_cancellable(
            &registry,
            &["ip".into(), "exit".into()],
            &TargetAddr::Domain("only-at-exit.invalid".into(), 443),
            SETUP,
            Some(token.clone()),
        )
        .unwrap();
        let mut early = [0; 5];
        chain.set_read_timeout(Some(SETUP)).unwrap();
        chain.read_exact(&mut early).unwrap();
        assert_eq!(&early, b"early");
        token.cancel();
        assert!(chain.write_all(b"closed").is_err());
        drop(chain);
        // The same TLS tunnel must survive cancellation of the chain.
        for port in [8081, 8082] {
            let url = format!("http://{}/probe?q=1", SocketAddr::new(remote, port));
            let result = proxy.test_http_latency(&url, SETUP);
            if port == 8081 {
                assert!(result.unwrap() < SETUP);
            } else {
                assert!(result.unwrap_err().to_string().contains("503"));
            }
        }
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
