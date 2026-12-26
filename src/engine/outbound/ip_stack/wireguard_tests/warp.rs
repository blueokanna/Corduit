use super::*;
use crate::engine::Config;
use crate::engine::outbound::{RelayEntry, test_peer};
use recurse_x::{Message, Name, RData, Record, RrClass, RrType};

fn profile(port: u16, private: &[u8; 32], public: &[u8; 32]) -> String {
    format!(
        r#"- name: Warp01
  type: wireguard
  server: 127.0.0.1
  port: {port}
  ip: 172.16.0.2
  ipv6: 2606:4700:110:8abc::2
  private-key: {}
  public-key: {}
  udp: true
  mtu: 1280
  remote-dns-resolve: true
  dns: [1.1.1.1, 1.0.0.1]
"#,
        encode(private),
        encode(public)
    )
}

#[test]
fn warp2clash_list_checks_families_dns_mtu_and_reserved() {
    let yaml = profile(
        2408,
        &generate_keypair().unwrap().0,
        &generate_keypair().unwrap().1,
    );
    let v6 = "  ipv6: 2606:4700:110:8abc::2\n";
    for extra in ["", "  reserved: [1, 2, 3]\n", "  reserved: AQID\n"] {
        let node = Config::import_yaml(&format!("{yaml}{extra}"))
            .unwrap()
            .config
            .outbounds
            .remove(0);
        let out = WireguardOutbound::new(node).unwrap();
        assert!(out.accepts_next_hop(&TargetAddr::Domain("exit.test".into(), 443)));
        for target in ["192.0.2.1:80", "[2001:db8::7]:80"] {
            assert!(out.accepts_next_hop(&TargetAddr::Ip(target.parse().unwrap())));
        }
        for target in ["172.16.0.2:80", "[2606:4700:110:8abc::2]:80"] {
            assert!(!out.accepts_next_hop(&TargetAddr::Ip(target.parse().unwrap())));
        }
    }
    Config::import_portable_text(&yaml.replace(v6, "")).unwrap();
    for invalid in [
        yaml.replace("1280", "1279"),
        yaml.replace(v6, "  ipv6: ::1\n"),
        yaml.replace("1.1.1.1", "172.16.0.2"),
        yaml.replace("1.1.1.1", "dns.test"),
        yaml.replace("  dns: [1.1.1.1, 1.0.0.1]", ""),
        yaml.replace("remote-dns-resolve: true", "remote-dns-resolve: false"),
        format!("{yaml}  local-address: 172.16.0.2"),
        format!("{yaml}  reserved: [0, 1]"),
        format!("{yaml}  reserved: [1, 2, 256]"),
        format!("{yaml}  reserved: AQI="),
        format!("{yaml}  reserved: AQID\n  amnezia-wg-option: {{}}"),
    ] {
        assert!(Config::import_yaml(&invalid).is_err());
    }
}

fn dns_peer(udp: UdpSocket, tcp: TcpListener, secondary: UdpSocket) -> UdpSocket {
    let mut buf = [0; 512];
    udp.set_read_timeout(Some(SETUP)).unwrap();
    secondary.set_read_timeout(Some(SETUP)).unwrap();
    let name = Name::from_ascii("only-v6.test").unwrap();
    for kind in [RrType::A, RrType::AAAA] {
        let (n, source) = udp.recv_from(&mut buf).unwrap();
        let mut packet = Message::parse(&buf[..n]).unwrap();
        assert_eq!(packet.questions[0].qname, name);
        assert_eq!(packet.questions[0].qtype, kind);
        packet.flags.qr = true;
        packet.flags.tc = kind == RrType::AAAA;
        udp.send_to(&packet.to_bytes().unwrap(), source).unwrap();
    }
    let mut socket = test_peer::accept(&tcp, SETUP);
    let mut size = [0; 2];
    socket.read_exact(&mut size).unwrap();
    let bytes = &mut buf[..u16::from_be_bytes(size) as usize];
    socket.read_exact(bytes).unwrap();
    let mut reply = Message::parse(bytes).unwrap();
    assert_eq!(reply.questions[0].qname, name);
    assert_eq!(reply.questions[0].qtype, RrType::AAAA);
    let alias = Name::from_ascii("alias.test").unwrap();
    reply.flags.qr = true;
    for (owner, rr_type, rdata) in [
        (
            Name::from_ascii("unrelated.test").unwrap(),
            RrType::AAAA,
            RData::Aaaa("2001:db8::8".parse().unwrap()),
        ),
        (name, RrType::CNAME, RData::Cname(alias.clone())),
        (
            alias,
            RrType::AAAA,
            RData::Aaaa("2001:db8::7".parse().unwrap()),
        ),
    ] {
        reply.answers.push(Record {
            name: owner,
            rr_type,
            class: RrClass::IN,
            ttl: 60,
            rdata,
        });
    }
    let bytes = reply.to_bytes().unwrap();
    socket
        .write_all(&(bytes.len() as u16).to_be_bytes())
        .unwrap();
    socket.write_all(&bytes).unwrap();
    drop(socket);
    // Ignore an NXDOMAIN with a mismatched transaction. Only the second
    // server's authenticated tunnel reply can terminate the lookup here.
    for (index, server) in [&udp, &secondary].into_iter().enumerate() {
        let (n, source) = server.recv_from(&mut buf).unwrap();
        let mut negative = Message::parse(&buf[..n]).unwrap();
        assert_eq!(
            negative.questions[0].qname,
            Name::from_ascii("localhost").unwrap()
        );
        assert_eq!(negative.questions[0].qtype, RrType::A);
        if index == 0 {
            negative.id ^= 1;
        }
        negative.flags.qr = true;
        negative.flags.rcode = recurse_x::Rcode::NXDOMAIN;
        server
            .send_to(&negative.to_bytes().unwrap(), source)
            .unwrap();
    }
    udp
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX with the WireGuard and gVisor features"]
fn warp2clash_sing_box_dual_stack_and_tunneled_dns() {
    let dns_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns_port = dns_udp.local_addr().unwrap().port();
    let dns_tcp = TcpListener::bind(("127.0.0.1", dns_port)).unwrap();
    let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second_port = secondary.local_addr().unwrap().port();
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(SETUP)).unwrap();
    let udp_port = echo.local_addr().unwrap().port();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let proxy = UdpSocket::bind("127.0.0.1:0").unwrap();
    let entry = proxy.local_addr().unwrap();
    let backend = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (client, identity) = generate_keypair().unwrap();
    let (secret, public) = generate_keypair().unwrap();
    let settings = format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "endpoints":[{{"type":"wireguard","tag":"wg","system":false,"listen_port":{},"mtu":1280,
          "address":["172.16.0.1/32","2606:4700:110:8abc::1/128"],"private_key":"{}","peers":[{{"public_key":"{}",
          "allowed_ips":["172.16.0.2/32","2606:4700:110:8abc::2/128"]}}]}}],
        "outbounds":[{{"type":"direct","tag":"local"}}],
        "route":{{"rules":[{{"ip_cidr":"1.1.1.1/32","port":53,"action":"route","outbound":"local",
          "override_address":"127.0.0.1","override_port":{dns_port}}},
          {{"ip_cidr":"1.0.0.1/32","port":53,"action":"route","outbound":"local",
          "override_address":"127.0.0.1","override_port":{second_port}}},
          {{"ip_cidr":["192.0.2.7/32","2001:db8::7/128"],"port":[{udp_port},{tcp_port}],
          "action":"route","outbound":"local","override_address":"127.0.0.1"}},{{"action":"reject"}}]}}
    }}"#,
        backend.port(),
        encode(&secret),
        encode(&identity)
    );
    let (_peer, _dir) = test_peer::temporary(settings);
    let yaml = profile(entry.port(), &client, &public) + "  reserved: [1, 2, 3]\n";
    let node = Config::import_portable_text(&yaml)
        .unwrap()
        .config
        .outbounds
        .remove(0);
    let out = WireguardOutbound::new(node).unwrap();
    // Model WARP's routing layer separately from the independent WireGuard peer.
    let (done, stop) = mpsc::channel();
    let bridge = thread::spawn(move || {
        proxy
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut client = None;
        let mut wire = [0; 2048];
        let mut seen = [false; 5];
        while matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            let (n, src) = match proxy.recv_from(&mut wire) {
                Err(e) if transient(&e) => continue,
                other => other.unwrap(),
            };
            seen[wire[0] as usize] = true;
            let target = if src == backend {
                wire[1..4].copy_from_slice(&[1, 2, 3]);
                client.unwrap()
            } else {
                assert_eq!(*client.get_or_insert(src), src);
                assert_eq!(&wire[1..4], &[1, 2, 3]);
                wire[1..4].fill(0);
                backend
            };
            proxy.send_to(&wire[..n], target).unwrap();
        }
        assert!(seen[1] && seen[2] && seen[4]);
    });
    let dns = thread::spawn(move || dns_peer(dns_udp, dns_tcp, secondary));
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |_, bytes| {
        let _ = tx.send(bytes.to_vec());
    });
    let mut payload = [0x5a; 1200];
    payload[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    for target in [
        TargetAddr::Domain("only-v6.test".into(), udp_port),
        TargetAddr::Ip(([192, 0, 2, 7], udp_port).into()),
    ] {
        out.udp_submit(&target, &payload, &sink).unwrap();
        let mut bytes = [0; 1500];
        let (n, addr) = echo.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], &payload);
        for _ in 0..2 {
            echo.send_to(&payload, addr).unwrap();
            assert_eq!(rx.recv_timeout(SETUP).unwrap(), payload);
        }
    }
    let negative = TargetAddr::Domain("localhost".into(), tcp_port);
    let refusal = out
        .open_hop(&negative, Instant::now() + SETUP, None)
        .err()
        .unwrap()
        .to_string();
    assert!(
        refusal.contains("Tunnel DNS name does not exist"),
        "{refusal}"
    );
    let dns = dns.join().unwrap();
    thread::scope(|scope| {
        let cancel = CancellationToken::new();
        let signal = cancel.clone();
        let node = &out;
        let lookup = scope.spawn(move || {
            let target = TargetAddr::Domain("cancel.test".into(), tcp_port);
            node.open_hop(&target, Instant::now() + SETUP, Some(&signal))
                .err()
                .unwrap()
                .to_string()
        });
        let mut packet = [0; 512];
        let n = dns.recv(&mut packet).unwrap();
        assert_eq!(
            Message::parse(&packet[..n]).unwrap().questions[0].qname,
            Name::from_ascii("cancel.test").unwrap()
        );
        let start = Instant::now();
        cancel.cancel();
        let error = lookup.join().unwrap();
        assert!(error.contains("cancelled"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(1));
    });
    // Cancelling one query must leave the shared dual-stack link usable.
    for ip in ["192.0.2.7", "2001:db8::7"] {
        let target = TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), tcp_port));
        let mut stream = out.open_hop(&target, Instant::now() + SETUP, None).unwrap();
        stream.set_read_timeout(Some(SETUP)).unwrap();
        stream.write_all(b"ping").unwrap();
        let mut peer = test_peer::accept(&tcp, SETUP);
        let mut data = [0; 4];
        peer.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ping");
        peer.write_all(b"pong").unwrap();
        stream.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"pong");
    }
    done.send(()).unwrap();
    bridge.join().unwrap();
    out.disconnect().unwrap();
}
