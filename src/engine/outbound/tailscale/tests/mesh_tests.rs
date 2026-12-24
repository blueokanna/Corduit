use super::*;
use crate::common::socket::DialContext;
use crate::common::stream::SyncStream;
use crate::engine::outbound::ManagedService;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::thread;

const WAIT: Duration = Duration::from_secs(8);
const LOCAL: [u8; 4] = [100, 64, 0, 1];
const REMOTE: [u8; 4] = [100, 64, 0, 2];

fn node(rules: &str) -> OutboundConfig {
    OutboundConfig {
        tag: "mesh".into(),
        outbound_type: OutboundType::Tailscale,
        server: None,
        port: None,
        options: HashMap::from([
            ("control-url".into(), Value::from("https://control.invalid")),
            ("mesh-inbound".into(), nextjson::from_str(rules).unwrap()),
        ]),
    }
}

#[test]
fn mesh_requires_explicit_unambiguous_loopback_mappings_and_authenticated_control() {
    let rule = r#"{"network":"tcp","port":80,"target":"127.0.0.1:8080"}"#;
    let mut valid = node(&format!(
        r#"[{rule},{{"network":"udp","port":80,"target":"[::1]:9090"}}]"#
    ));
    TailscaleOutbound::validate_mesh_options(&valid).unwrap();
    for bad in [
        "null".into(),
        "[]".into(),
        format!("[{rule},{rule}]"),
        format!("[{}]", rule.replace("tcp", "both")),
        format!("[{}]", rule.replace(":80,", ":0,")),
        format!("[{}]", rule.replace(":80,", ":65536,")),
        format!("[{}]", rule.replace(":80,", ":\"80\",")),
        format!("[{}]", rule.replace("127.0.0.1", "0.0.0.0")),
        format!("[{}]", rule.replace("127.0.0.1", "localhost")),
        format!("[{}]", rule.replace("127.0.0.1", "10.0.0.1")),
        format!("[{}]", rule.replace("8080", "0")),
        format!("[{}]", rule.replace("8080\"", "8080\",\"allow\":true")),
    ] {
        assert!(
            TailscaleOutbound::validate_mesh_options(&node(&bad)).is_err(),
            "accepted {bad}"
        );
    }
    valid
        .options
        .insert("peer-public-key".into(), Value::from("static"));
    assert!(TailscaleOutbound::validate_mesh_options(&valid).is_err());
    valid.options.remove("peer-public-key");
    valid
        .options
        .insert("control-url".into(), Value::from("http://control.invalid"));
    assert!(TailscaleOutbound::validate_mesh_options(&valid).is_err());
    valid.options.remove("mesh-inbound");
    let lazy = TailscaleOutbound::new(valid).unwrap();
    lazy.prepare_service(DialContext::current(), Arc::new(AtomicBool::new(true)))
        .unwrap();
    let Mode::Control(control) = &lazy.mode else {
        panic!()
    };
    assert!(control.link.lock().is_none() && control.supervisor.lock().is_none());
}

#[test]
fn mesh_cancel_before_activation_does_not_dial_or_reactivate_a_stale_outbound() {
    let config = node(r#"[{"network":"tcp","port":443,"target":"127.0.0.1:8443"}]"#);
    let node = Arc::new(TailscaleOutbound::new(config).unwrap());
    let retained = crate::engine::outbound::metered::MeteredOutbound::new(
        node.clone(),
        false,
        Arc::new(crate::engine::connection_tracker::ConnectionTracker::new()),
        DialContext::current(),
    );
    let ready = Arc::new(AtomicBool::new(false));
    let touched = Arc::new(AtomicBool::new(false));
    let observe = touched.clone();
    let dial = DialContext::live(move || {
        observe.store(true, Ordering::Release);
        None
    });
    node.prepare_service(dial, ready.clone()).unwrap();
    thread::sleep(Duration::from_millis(30));
    retained.disconnect().unwrap();
    ready.store(true, Ordering::Release);
    drop(node);
    assert!(!touched.load(Ordering::Acquire));
    assert!(retained.connect().is_err());
    assert!(
        retained
            .relay_udp_packet(&TargetAddr::Ip((REMOTE, 53).into()), b"stale")
            .is_err()
    );
}

#[test]
fn mesh_disconnect_interrupts_a_stalled_control_handshake() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let mut config = node(r#"[{"network":"tcp","port":443,"target":"127.0.0.1:8443"}]"#);
    config.options.insert(
        "control-url".into(),
        Value::from(format!("http://{}", server.local_addr().unwrap())),
    );
    let (_, public) = generate_keypair().unwrap();
    config.options.insert(
        "control-key".into(),
        Value::from(key::format_machine_public(&public)),
    );
    let node = TailscaleOutbound::new(config).unwrap();
    node.prepare_service(DialContext::current(), Arc::new(AtomicBool::new(true)))
        .unwrap();
    let deadline = Instant::now() + WAIT;
    let mut control = loop {
        if let Ok((stream, _)) = server.accept() {
            break stream;
        }
        assert!(Instant::now() < deadline, "no control handshake");
        thread::sleep(POLL);
    };
    control.set_nonblocking(false).unwrap();
    control.set_read_timeout(Some(WAIT)).unwrap();
    let mut header = Vec::new();
    let mut byte = [0];
    while !header.ends_with(b"\r\n\r\n") {
        control.read_exact(&mut byte).unwrap();
        header.push(byte[0]);
        assert!(header.len() < 65536);
    }
    assert!(header.starts_with(b"POST /ts2021 "));
    control.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n").unwrap();
    thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    node.disconnect().unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(node.connect().is_err());
}

struct Mesh {
    node: TailscaleOutbound,
    mock: MockControl,
    tunnel: WireGuardTunnel,
    transport: UdpSocket,
}

impl Mesh {
    fn start(rules: &str) -> Self {
        let (private, public) = generate_keypair().unwrap();
        let (peer_private, peer_public) = generate_keypair().unwrap();
        let transport = UdpSocket::bind("127.0.0.1:0").unwrap();
        transport.set_read_timeout(Some(WAIT)).unwrap();
        let mock = MockControl::spawn(Some(format!(
            r#"{{
            "Node":{{"ID":1,"Key":"{}","Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]}},
            "Peers":[{{"ID":2,"Key":"{}","Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],
                "AllowedIPs":["100.64.0.2/32","fd7a:115c:a1e0::2/128","10.0.0.0/8"],"Endpoints":["{}"]}}],
            "PacketFilter":[{{"SrcIPs":["*"],"DstPorts":[{{"IP":"*","Ports":{{"First":8443,"Last":8443}}}}]}}]
        }}"#,
            key::format_node_public(&public),
            key::format_node_public(&peer_public),
            transport.local_addr().unwrap()
        )));
        let mut config = node(rules);
        config
            .options
            .insert("control-url".into(), Value::from(mock.url.clone()));
        config.options.insert(
            "control-key".into(),
            Value::from(key::format_machine_public(&mock.control_public)),
        );
        config.options.insert(
            "node-key".into(),
            Value::from(key::format_private(&private)),
        );
        let node = TailscaleOutbound::new(config).unwrap();
        assert!(mock.state.lock().unwrap().map_bodies.is_empty());
        let ready = Arc::new(AtomicBool::new(false));
        node.prepare_service(DialContext::current(), ready.clone())
            .unwrap();
        node.prepare_service(DialContext::current(), ready.clone())
            .unwrap();
        assert!(node.connect().is_err());
        assert!(mock.state.lock().unwrap().register_bodies.is_empty());
        ready.store(true, Ordering::Release);
        let deadline = Instant::now() + WAIT;
        let endpoint = loop {
            if let Some(map) = mock.state.lock().unwrap().map_bodies.first() {
                break map["Endpoints"][0]
                    .as_str()
                    .unwrap()
                    .parse::<SocketAddr>()
                    .unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "mesh did not start without outbound traffic"
            );
            thread::sleep(POLL);
        };
        transport.connect(endpoint).unwrap();
        let mut tunnel = WireGuardTunnel::new(peer_private, public, None, endpoint);
        transport
            .send(&tunnel.initiate_handshake().unwrap())
            .unwrap();
        let mut buf = [0; 2048];
        let n = transport.recv(&mut buf).unwrap();
        tunnel.process_handshake_response(&buf[..n]).unwrap();
        assert_eq!(mock.state.lock().unwrap().map_bodies.len(), 1);
        Self {
            node,
            mock,
            tunnel,
            transport,
        }
    }

    fn send(&self, bytes: &[u8]) {
        self.transport
            .send(&self.tunnel.encrypt_packet(bytes).unwrap())
            .unwrap();
    }

    fn receive(&self) -> Option<Vec<u8>> {
        let mut buf = [0; 2048];
        match self.transport.recv(&mut buf) {
            Ok(n) => Some(self.tunnel.decrypt_packet(&buf[..n]).unwrap()),
            Err(e) if transient(&e) => None,
            Err(e) => panic!("mesh receive: {e}"),
        }
    }
}

#[test]
fn mesh_udp_checks_identity_and_grants_preserves_multiple_replies_and_revokes_live_flows() {
    let service = UdpSocket::bind("127.0.0.1:0").unwrap();
    service.set_read_timeout(Some(WAIT)).unwrap();
    let target = service.local_addr().unwrap();
    let mesh = Mesh::start(&format!(
        r#"[{{"network":"udp","port":8443,"target":"{target}"}},{{"network":"udp","port":8444,"target":"{target}"}}]"#
    ));
    let mut buf = [0; 64];
    mesh.send(&build_udp_reply(
        [10, 0, 0, 5],
        LOCAL,
        5001,
        8443,
        b"subnet",
    ));
    mesh.send(&build_udp_reply(REMOTE, LOCAL, 5001, 8444, b"denied"));
    mesh.send(&build_udp_reply(
        REMOTE,
        [100, 64, 0, 9],
        5001,
        8443,
        b"foreign",
    ));
    let request = build_udp_reply(REMOTE, LOCAL, 5001, 8443, b"one");
    mesh.send(&request);
    let (n, client) = service.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"one");
    assert!(client.ip().is_loopback());
    for payload in [b"first".as_slice(), b"second"] {
        service.send_to(payload, client).unwrap();
    }
    for payload in [b"first".as_slice(), b"second"] {
        assert_eq!(
            parse_udp(&mesh.receive().unwrap()).unwrap(),
            (LOCAL, REMOTE, 8443, 5001, payload.to_vec())
        );
    }
    mesh.send(&request);
    assert_eq!(service.recv_from(&mut buf).unwrap().1, client);
    let v6 = |last| Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, last).octets();
    mesh.send(&build_udp_reply_v6(v6(2), v6(1), 5001, 8443, b"v6"));
    let (n, other) = service.recv_from(&mut buf).unwrap();
    assert_ne!(other, client);
    assert_eq!(&buf[..n], b"v6");
    service.send_to(b"v6 reply", other).unwrap();
    assert_eq!(
        parse_udp_v6(&mesh.receive().unwrap()).unwrap(),
        (v6(1), v6(2), 8443, 5001, b"v6 reply".to_vec())
    );
    let Mode::Control(control) = &mesh.node.mode else {
        panic!()
    };
    let link = control.link.lock().clone().unwrap();
    let generation = link.runtime.generation.load(Ordering::Acquire);
    mesh.mock.push_map_frame(r#"{"PacketFilter":[]}"#);
    let deadline = Instant::now() + WAIT;
    while link.runtime.generation.load(Ordering::Acquire) == generation {
        assert!(Instant::now() < deadline, "filter delta was not applied");
        thread::sleep(POLL);
    }
    let quiet = Some(Duration::from_millis(200));
    mesh.transport.set_read_timeout(quiet).unwrap();
    service.set_read_timeout(quiet).unwrap();
    service.send_to(b"late", client).unwrap();
    mesh.send(&request);
    assert!(mesh.receive().is_none());
    assert!(service.recv_from(&mut buf).is_err());
    mesh.node.disconnect().unwrap();
    assert!(!link.reusable());
    assert!(mesh.node.connect().is_err());
    assert!(control.supervisor.lock().is_none() && control.link.lock().is_none());
}

#[test]
fn mesh_tcp_forwards_an_initiated_connection_and_reply_after_fin() {
    let service = TcpListener::bind("127.0.0.1:0").unwrap();
    service.set_nonblocking(true).unwrap();
    let mesh = Mesh::start(&format!(
        r#"[{{"network":"tcp","port":8443,"target":"{}"}}]"#,
        service.local_addr().unwrap()
    ));
    mesh.transport.set_read_timeout(Some(POLL)).unwrap();
    let peer = Arc::new(IpLink::new(
        REMOTE.into(),
        1280,
        courierust::courierust_net::outbound::generation(),
    ));
    let deadline = Instant::now() + WAIT;
    thread::scope(|scope| {
        let client = scope.spawn(|| {
            let mut channel = peer
                .tcp(
                    (LOCAL, 8443).into(),
                    deadline,
                    &CancellationToken::new(),
                    Some(deadline),
                )
                .unwrap();
            channel.write_all(&vec![0x5a; 40000]).unwrap();
            channel.shutdown(Shutdown::Write).unwrap();
            let mut bytes = vec![];
            channel.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"after-fin");
        });
        let server = scope.spawn(|| {
            let mut stream = loop {
                if let Ok((stream, _)) = service.accept() {
                    break stream;
                }
                assert!(Instant::now() < deadline, "no loopback TCP connection");
                thread::sleep(POLL);
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let mut bytes = vec![];
            stream.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, vec![0x5a; 40000]);
            stream.write_all(b"after-fin").unwrap();
        });
        while !client.is_finished() && Instant::now() < deadline {
            let incoming = mesh.receive();
            let (packets, _, _) = peer.stack.lock().poll(incoming);
            peer.changed.notify_all();
            for packet in packets {
                mesh.send(&packet);
            }
        }
        peer.stop();
        client.join().unwrap();
        server.join().unwrap();
    });
    mesh.node.disconnect().unwrap();
}
