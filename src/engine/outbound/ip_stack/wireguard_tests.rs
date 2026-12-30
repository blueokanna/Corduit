use super::*;
use crate::common::driver_wake::transient;
use crate::engine::config::OutboundConfig;
use crate::engine::config::OutboundType;
use crate::engine::outbound::{OutboundProxy, wireguard::*};
use crate::protocol::wireguard::WireGuardTunnel;
use crate::protocol::wireguard::{
    HandshakeInitiation, HandshakeState, WireguardSession, generate_keypair,
};
use courierust::courierust_crypto::base64::encode;
use std::net::UdpSocket;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

mod warp;

fn config(local: &str, server: SocketAddr, peer: [u8; 32]) -> OutboundConfig {
    OutboundConfig {
        tag: "wg-test".into(),
        outbound_type: OutboundType::Wireguard,
        server: Some(server.ip().to_string()),
        port: Some(server.port()),
        options: [
            ("private-key", encode(&generate_keypair().unwrap().0)),
            ("public-key", encode(&peer)),
            ("local-address", local.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), nextjson::Value::String(v)))
        .collect(),
    }
}

#[test]
fn test_decode_base64_key() {
    let key = generate_keypair().unwrap().0;
    assert_eq!(decode_base64_key(&encode(&key)).unwrap(), key);
}
#[test]
fn test_decode_base64_key_invalid() {
    assert!(decode_base64_key("not-valid-base64!!!").is_err());
}
#[test]
fn test_decode_base64_key_wrong_length() {
    assert!(decode_base64_key("AAAA").is_err());
}

#[test]
fn test_wireguard_outbound_new() {
    let cfg = config(
        "10.0.0.2/32",
        "127.0.0.1:51820".parse().unwrap(),
        generate_keypair().unwrap().1,
    );
    for (key, value) in [
        ("mtu", 0.into()),
        ("mtu", 575.into()),
        ("mtu", 65473.into()),
        ("mtu", 65536.into()),
        ("local-address", "garbage".into()),
        ("local-address", "::".into()),
        ("local-address", "10.0.0.1/45".into()),
        ("localAddress", "10.0.0.3".into()),
        ("reserved", true.into()),
        ("privateKey", encode(&[9; 32]).into()),
    ] {
        let mut invalid = cfg.clone();
        invalid.options.insert(key.into(), value);
        assert!(WireguardOutbound::new(invalid).is_err(), "{key}");
    }
    let proxy = WireguardOutbound::new(cfg).unwrap();
    assert_eq!(proxy.tag(), "wg-test");
    assert!(proxy.supports_http_probe());
    assert!(
        proxy
            .test_http_latency("http://example.com/", Duration::ZERO)
            .is_err()
    );
    assert!(
        proxy
            .open_hop(
                &TargetAddr::Ip("[2001:db8::1]:80".parse().unwrap()),
                Instant::now() + SETUP,
                None
            )
            .is_err()
    );
}

#[test]
fn test_wireguard_outbound_missing_private_key() {
    let mut cfg = config(
        "10.0.0.2",
        "127.0.0.1:51820".parse().unwrap(),
        generate_keypair().unwrap().1,
    );
    cfg.options.remove("private-key");
    assert!(WireguardOutbound::new(cfg).is_err());
}

#[test]
fn amneziawg_signature_junk_and_handshake_are_separate_datagrams() {
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    target.set_read_timeout(Some(SETUP)).unwrap();
    let mut cfg = config(
        "10.0.0.2",
        target.local_addr().unwrap(),
        generate_keypair().unwrap().1,
    );
    cfg.options.insert("amnezia-wg-option".into(), nextjson::from_str(
        r#"{"s1":12,"h1":"101-110","jc":2,"jmin":13,"jmax":13,"i1":"<b 0x507265><rc 12><rd 3>","i4":"<b 0x5678>"}"#,
    ).unwrap());
    let proxy = WireguardOutbound::new(cfg.clone()).unwrap();
    let cancel = CancellationToken::new();
    thread::scope(|scope| {
        let setup = scope.spawn(|| proxy.connected(Instant::now() + SETUP, &cancel));
        let mut packet = [0; 256];
        assert_eq!(target.recv_from(&mut packet).unwrap().0, 18);
        assert_eq!(&packet[..3], b"Pre");
        assert!(packet[3..15].iter().all(u8::is_ascii_alphabetic));
        assert!(packet[15..18].iter().all(u8::is_ascii_digit));
        assert_eq!(target.recv_from(&mut packet).unwrap().0, 2);
        assert_eq!(&packet[..2], b"Vx");
        for _ in 0..2 {
            assert_eq!(target.recv_from(&mut packet).unwrap().0, 13);
        }
        assert_eq!(target.recv_from(&mut packet).unwrap().0, 160);
        assert!((101..=110).contains(&u32::from_le_bytes(packet[12..16].try_into().unwrap())));
        cancel.cancel();
        assert!(setup.join().unwrap().is_err());
    });
    for invalid in [
        r#"{"h1":"1-3"}"#,
        r#"{"s4":65500}"#,
        r#"{"i1":"<r 65508>"}"#,
        r#"{"jmin":30,"jmax":1}"#,
    ] {
        cfg.options.insert(
            "amnezia-wg-option".into(),
            nextjson::from_str(invalid).unwrap(),
        );
        assert!(WireguardOutbound::new(cfg.clone()).is_err());
    }
}

#[test]
#[ignore = "requires the Go peer in tests/fixtures/amneziawg"]
fn amneziawg_interop_with_official_device() {
    use crate::crypto::codec::hex_encode;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    let exe = std::fs::canonicalize(std::env::var_os("CORDUIT_AMNEZIAWG_PEER").unwrap()).unwrap();
    let wait = Duration::from_secs(5);
    for (wire, options) in [
        (
            "s1=14\ns2=27\nh1=101\nh2=102\nh3=103\nh4=104",
            r#"{"S1":14,"S2":27,"H1":101,"H2":102,"H3":103,"H4":104,"Jc":2,"Jmin":30,"Jmax":120}"#,
        ),
        (
            "s1=21\ns2=19\ns3=17\ns4=13\nh1=201-210\nh2=301-310\nh3=401-410\nh4=501-510",
            r#"{"s1":21,"s2":19,"s3":17,"s4":13,"h1":"201-210","h2":"301-310","h3":"401-410","h4":"501-510","jc":3,"jmin":51,"jmax":59,"i1":"<b 0x5170><t><r 8><rc 12><rd 4>"}"#,
        ),
    ] {
        let (client_key, client_public) = generate_keypair().unwrap();
        let (server_key, server_public) = generate_keypair().unwrap();
        let mut psk = [0u8; 32];
        getrandom::fill(&mut psk).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("peer.conf");
        std::fs::write(&file, format!(
            "private_key={}\n{wire}\npublic_key={}\npreshared_key={}\nallowed_ip=198.18.0.1/32\n",
            hex_encode(&server_key), hex_encode(&client_public), hex_encode(&psk),
        )).unwrap();
        let mut peer = crate::engine::outbound::test_peer::Peer(
            Command::new(&exe)
                .arg(file)
                .env("GOMAXPROCS", "2")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = peer.0.stdout.take().unwrap();
        let (ready, port) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line).unwrap();
            let _ = ready.send(line.trim().parse::<u16>());
        });
        let port = port.recv_timeout(wait).unwrap().unwrap();
        let mut cfg = config("198.18.0.1", ([127, 0, 0, 1], port).into(), server_public);
        cfg.options
            .insert("private-key".into(), encode(&client_key).into());
        cfg.options
            .insert("preshared-key".into(), encode(&psk).into());
        cfg.options.insert(
            "amnezia-wg-option".into(),
            nextjson::from_str(options).unwrap(),
        );
        let out = WireguardOutbound::new(cfg).unwrap();
        let tcp = TargetAddr::Ip("198.18.0.2:8080".parse().unwrap());
        let mut stream = out.open_hop(&tcp, Instant::now() + wait, None).unwrap();
        stream.set_read_timeout(Some(wait)).unwrap();
        stream.set_write_timeout(Some(wait)).unwrap();
        let payload: Vec<_> = (0..33_013).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).unwrap();
        let mut reply = vec![0; payload.len()];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply, payload);
        let udp = TargetAddr::Ip("198.18.0.2:8081".parse().unwrap());
        let (send, receive) = mpsc::channel();
        let sink = UdpReplySink::new(move |source, bytes| {
            send.send((source.clone(), bytes.to_vec())).unwrap()
        });
        for bytes in [b"first".as_slice(), b"second", &[]] {
            out.udp_submit(&udp, bytes, &sink).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    receive.recv_timeout(wait).unwrap(),
                    (udp.clone(), bytes.to_vec())
                );
            }
        }
        out.disconnect().unwrap();
        drop(peer);
    }
}

#[test]
fn test_wireguard_outbound_server_addr() {
    let mut cfg = config(
        "10.0.0.2",
        "127.0.0.1:51820".parse().unwrap(),
        generate_keypair().unwrap().1,
    );
    cfg.server = Some("wg.example.com".into());
    let proxy = WireguardOutbound::new(cfg).unwrap();
    assert_eq!(proxy.server_addr(), Some(("wg.example.com".into(), 51820)));
}

#[test]
fn handshake_deadline_and_cancellation_release_the_setup_lock() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    silent.set_read_timeout(Some(SETUP)).unwrap();
    let proxy = WireguardOutbound::new(config(
        "10.0.0.2",
        silent.local_addr().unwrap(),
        generate_keypair().unwrap().1,
    ))
    .unwrap();
    let cancel = CancellationToken::new();
    thread::scope(|scope| {
        let setup = scope.spawn(|| proxy.connected(Instant::now() + SETUP, &cancel));
        let mut packet = [0; 148];
        assert_eq!(silent.recv_from(&mut packet).unwrap().0, 148);
        cancel.cancel();
        let start = Instant::now();
        assert!(setup.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    });
    let start = Instant::now();
    assert!(
        proxy
            .test_http_latency("http://10.0.0.1/", Duration::from_millis(125))
            .is_err()
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(proxy.link.lock().is_none());
}

#[test]
fn abandoned_associations_release_ports_and_disconnect_wakes_waiters() {
    let network = crate::common::socket::transport::begin_dial();
    let link = Arc::new(IpLink::new("10.0.0.2".parse().unwrap(), 1420, network));
    let target = "10.0.0.1:1234".parse().unwrap();
    let udp = TargetAddr::Ip(target);
    let sink = UdpReplySink::new(|_, _| panic!("unexpected reply"));
    assert!(!link.try_submit_existing(&udp, b"cold", &sink).unwrap());
    link.submit(&udp, b"a", &sink, || Ok(target)).unwrap();
    assert!(link.try_submit_existing(&udp, b"warm", &sink).unwrap());
    link.submit(&udp, b"b", &sink, || panic!("association was not reused"))
        .unwrap();
    {
        let mut stack = link.stack.lock();
        assert!(!link.try_submit_existing(&udp, b"busy", &sink).unwrap());
        assert_eq!(stack.ports.len(), 1);
        stack.udp.values_mut().next().unwrap().active -= UDP_IDLE;
    }
    assert!(!link.try_submit_existing(&udp, b"expired", &sink).unwrap());
    assert!(link.stack.lock().idle());
    link.submit(&udp, b"c", &sink, || Ok(target)).unwrap();
    drop(sink);
    link.stack.lock().poll(None);
    assert!(link.stack.lock().idle());
    thread::scope(|scope| {
        let udp = scope.spawn(|| link.exchange(target, b"outstanding"));
        let tcp = scope.spawn(|| {
            link.tcp(
                target,
                Instant::now() + SETUP,
                &CancellationToken::new(),
                None,
            )
        });
        let mut stack = link.stack.lock();
        let end = Instant::now() + SETUP;
        while stack.ports.len() != 2 {
            link.changed.wait_for(&mut stack, remaining(end).unwrap());
        }
        drop(stack);
        link.stop();
        assert!(udp.join().unwrap().is_err());
        assert!(tcp.join().unwrap().is_err());
    });
    let mut stack = link.stack.lock();
    assert!(stack.idle());
    for _ in 0..MAX_FLOWS {
        stack.reserve().unwrap();
    }
    assert!(stack.reserve().is_err());
}

#[test]
fn rekey_delivers_late_packets_once_and_keeps_the_association() {
    use crate::protocol::wireguard::{REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES};
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = peer.local_addr().unwrap();
    client.connect(endpoint).unwrap();
    peer.connect(client.local_addr().unwrap()).unwrap();
    client.set_read_timeout(Some(POLL)).unwrap();
    peer.set_read_timeout(Some(SETUP)).unwrap();
    let (secret, public) = generate_keypair().unwrap();
    let respond = |request: &[u8]| {
        let mut state = HandshakeState::new_responder(secret, public, None).unwrap();
        state
            .process_initiation(&HandshakeInitiation::from_bytes(request).unwrap())
            .unwrap();
        let (response, keys) = state.create_response().unwrap();
        (response.to_bytes(), WireguardSession::new(keys))
    };
    let mut tunnel = WireGuardTunnel::new(generate_keypair().unwrap().0, public, None, endpoint);
    let (response, before) = respond(&tunnel.initiate_handshake().unwrap());
    tunnel.process_handshake_response(&response).unwrap();
    let old = tunnel.session.as_ref().unwrap().clone();
    old.send_nonce
        .store(REKEY_AFTER_MESSAGES, Ordering::Relaxed);
    let local = "10.0.0.2".parse().unwrap();
    let network = crate::common::socket::transport::begin_dial();
    let link = Link::new(IpLink::new(local, 1420, network), &tunnel);
    let stale = Link::new(IpLink::new(local, 1420, network.wrapping_add(1)), &tunnel);
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |_, data| tx.send(data.to_vec()).unwrap());
    let mut server = Stack::new("10.0.0.1".parse().unwrap(), 1420);
    let (socket, port) = server.open_udp(server.local).unwrap();
    let remote = SocketAddr::new(server.local, port);
    let target = TargetAddr::Ip(remote);
    assert!(!stale.reusable());
    assert!(stale.submit(&target, b"stale", &sink, || panic!()).is_err());
    assert!(link.reusable());
    link.submit(&target, b"before", &sink, || Ok(remote))
        .unwrap();
    let addr = SocketAddr::new(local, *link.stack.lock().ports.iter().next().unwrap());
    thread::scope(|scope| {
        let outer = Outer::new(client, None, tunnel.public_key, None);
        let worker = scope.spawn(|| link.drive(outer, tunnel, 1420));
        struct Stop<'a>(&'a Link);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.stop();
            }
        }
        let guard = Stop(&link);
        let mut buf = [0; 2048];
        let n = peer.recv(&mut buf).unwrap();
        let (mut response, after) = respond(&buf[..n]);
        let n = peer.recv(&mut buf).unwrap();
        server.poll(Some(before.decrypt_packet(&buf[..n]).unwrap()));
        assert_eq!(
            Stack::receive_udp(server.sockets.get_mut(socket), remote.ip(), addr).unwrap(),
            b"before"
        );
        response[60] ^= 1;
        peer.send(&response).unwrap();
        response[60] ^= 1;
        peer.send(&response).unwrap();
        let n = peer.recv(&mut buf).unwrap();
        assert!(after.decrypt_packet(&buf[..n]).unwrap().is_empty());
        let mut packet = |session: &WireguardSession, data: &[u8]| {
            server.send_udp(socket, addr, data).unwrap();
            session
                .encrypt_packet(&server.poll(None).0.pop().unwrap())
                .unwrap()
        };
        let late = packet(&before, b"late");
        peer.send(&late).unwrap();
        peer.send(&late).unwrap();
        peer.send(&packet(&after, b"new")).unwrap();
        assert_eq!(rx.recv_timeout(SETUP).unwrap(), b"late");
        assert_eq!(rx.recv_timeout(SETUP).unwrap(), b"new");
        old.send_nonce
            .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
        assert!(old.create_keepalive().is_err());
        assert!(link.reusable());
        peer.send(&packet(&before, b"expired")).unwrap();
        peer.send(&packet(&after, b"current")).unwrap();
        assert_eq!(rx.recv_timeout(SETUP).unwrap(), b"current");
        link.submit(&target, b"after", &sink, || panic!()).unwrap();
        let n = peer.recv(&mut buf).unwrap();
        server.poll(Some(after.decrypt_packet(&buf[..n]).unwrap()));
        assert_eq!(
            Stack::receive_udp(server.sockets.get_mut(socket), remote.ip(), addr).unwrap(),
            b"after"
        );
        let active = link.session.lock().upgrade().unwrap();
        active
            .send_nonce
            .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
        assert!(!link.reusable());
        drop(guard);
        worker.join().unwrap().unwrap();
    });
    assert!(link.stack.lock().idle());
}

#[test]
#[cfg(any(unix, windows))]
fn idle_driver_rechecks_generation_and_polls_pending_packets() {
    let mut stack = Stack::new("10.0.0.2".parse().unwrap(), 1420);
    let (udp, _) = stack.open_udp(stack.local).unwrap();
    assert_eq!(stack.next_poll(), Duration::from_secs(1));
    stack
        .send_udp(udp, "10.0.0.1:53".parse().unwrap(), b"pending")
        .unwrap();
    assert!(stack.next_poll() <= POLL);
}

#[test]
fn mesh_udp_blocked_submission_rechecks_expiry_and_disconnect() {
    for stop in [false, true] {
        let link = IpLink::new(
            "10.0.0.2".parse().unwrap(),
            1280,
            crate::common::socket::transport::begin_dial(),
        );
        let remote = "10.0.0.1:443".parse().unwrap();
        let target = TargetAddr::Ip(remote);
        let sink = UdpReplySink::new(|_, _| {});
        let key = (Arc::as_ptr(&sink) as usize, target.clone());
        for _ in 0..8 {
            link.submit(&target, &[1], &sink, || Ok(remote)).unwrap();
        }
        let (ready, locked) = std::sync::mpsc::sync_channel(0);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut stack = link.stack.lock();
                ready.send(()).unwrap();
                link.submit_queued(&mut stack, &key, &[2])
            });
            locked.recv().unwrap();
            if stop {
                link.stop();
                assert!(
                    worker
                        .join()
                        .unwrap()
                        .unwrap_err()
                        .to_string()
                        .contains("disconnected")
                );
            } else {
                let mut stack = link.stack.lock();
                stack.udp.get_mut(&key).unwrap().active -= UDP_IDLE;
                link.changed.notify_all();
                drop(stack);
                assert!(!worker.join().unwrap().unwrap());
                assert!(link.stack.lock().idle());
            }
        });
    }
}

#[test]
fn mesh_udp_full_queue_defers_only_unaccepted_datagrams() {
    let link = IpLink::new(
        "10.0.0.2".parse().unwrap(),
        1280,
        crate::common::socket::transport::begin_dial(),
    );
    let remote = "10.0.0.1:443".parse().unwrap();
    let target = TargetAddr::Ip(remote);
    let sink = UdpReplySink::new(|_, _| {});
    for n in 0..8 {
        link.submit(&target, &[n], &sink, || Ok(remote)).unwrap();
    }
    assert!(!link.try_submit_existing(&target, &[8], &sink).unwrap());
    assert!(
        link.submit(&target, &[9; 1280], &sink, || panic!())
            .is_err()
    );
    let packets = thread::scope(|scope| {
        let worker = scope.spawn(|| link.submit(&target, &[8], &sink, || panic!()));
        let (packets, _, changed) = link.stack.lock().poll([]);
        assert!(changed);
        link.changed.notify_all();
        worker.join().unwrap().unwrap();
        packets
    });
    let sent: Vec<_> = packets
        .into_iter()
        .chain(link.stack.lock().poll([]).0)
        .map(|p| p[28])
        .collect();
    assert_eq!(sent, (0..=8).collect::<Vec<_>>());
    for _ in 0..4 {
        link.submit(&target, &[8; 1252], &sink, || panic!())
            .unwrap();
    }
    assert!(
        !link
            .try_submit_existing(&target, &[9; 1252], &sink)
            .unwrap()
    );
    assert!(
        link.submit(&target, &[9; 1252], &sink, || panic!())
            .is_err()
    );
    assert_eq!(link.stack.lock().poll([]).0.len(), 4);
}

#[test]
fn mesh_udp_drains_a_relay_burst_without_growing_each_association() {
    for (local, remote) in [("10.0.0.2", "10.0.0.1"), ("fd01::2", "fd01::1")] {
        let local: IpAddr = local.parse().unwrap();
        let link = IpLink::new(local, 1280, crate::common::socket::transport::begin_dial());
        let mut server = Stack::new(remote.parse().unwrap(), 1280);
        let (socket, port) = server.open_udp(server.local).unwrap();
        let remote = SocketAddr::new(server.local, port);
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
        link.submit(&TargetAddr::Ip(remote), b"open", &sink, || Ok(remote))
            .unwrap();
        let mut stack = link.stack.lock();
        let target = SocketAddr::new(local, *stack.ports.iter().next().unwrap());
        let mut batch = Vec::new();
        for n in 0..32 {
            let data = vec![n; if n < 16 { 256 } else { 1232 }];
            server.send_udp(socket, target, &data).unwrap();
            batch.extend(server.poll([]).0);
        }
        assert_eq!(batch.len(), 32);
        let (_, deliveries, changed) = stack.poll(batch);
        drop(stack);
        assert!(changed);
        assert_eq!(deliveries.len(), 32);
        for (n, delivery) in deliveries.into_iter().enumerate() {
            delivery.deliver();
            assert_eq!(
                rx.try_recv().unwrap(),
                vec![n as u8; if n < 16 { 256 } else { 1232 }]
            );
        }
    }
}

#[test]
fn one_poll_delivers_a_full_udp_batch_in_order_at_each_mtu() {
    for mtu in [576, 1420, 16384, 20000, 32768, 65472] {
        let mut client = Stack::new("10.0.0.2".parse().unwrap(), mtu);
        let mut server = Stack::new("10.0.0.1".parse().unwrap(), mtu);
        let (a, port) = client.open_udp(client.local).unwrap();
        let (b, peer) = server.open_udp(server.local).unwrap();
        let remote = SocketAddr::new(server.local, peer);
        let local = SocketAddr::new(client.local, port);
        let count = receive_batch(mtu);
        assert!((1..=4).contains(&count));
        let mut batch = Vec::new();
        for i in 0..count {
            server.send_udp(b, local, &vec![i as u8; mtu - 28]).unwrap();
            batch.extend(server.poll(None).0);
        }
        assert_eq!(batch.len(), count);
        assert!(client.poll(batch).2);
        for i in 0..count {
            let payload =
                Stack::receive_udp(client.sockets.get_mut(a), client.local, remote).unwrap();
            assert_eq!(payload, vec![i as u8; mtu - 28]);
        }
        assert!(!client.sockets.get::<udp::Socket>(a).can_recv());
    }
}

#[test]
#[ignore = "manual release benchmark of an established WireGuard association"]
fn wireguard_udp_round_trip_benchmark() {
    const WARMUP: usize = 32;
    const SAMPLES: usize = 512;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(SETUP)).unwrap();
    let keys = generate_keypair().unwrap();
    let proxy =
        WireguardOutbound::new(config("10.0.0.2", socket.local_addr().unwrap(), keys.1)).unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    let sink = UdpReplySink::new(move |_, data| tx.send(data.to_vec()).unwrap());
    let (ready, target) = mpsc::channel();
    let peer = thread::spawn(move || {
        let mut server = Stack::new("10.0.0.1".parse().unwrap(), 1420);
        let (handle, port) = server.open_udp(server.local).unwrap();
        ready
            .send(TargetAddr::Ip(SocketAddr::new(server.local, port)))
            .unwrap();
        let mut buf = [0; 2048];
        let (n, addr) = socket.recv_from(&mut buf).unwrap();
        socket.connect(addr).unwrap();
        let mut state = HandshakeState::new_responder(keys.0, keys.1, None).unwrap();
        state
            .process_initiation(&HandshakeInitiation::from_bytes(&buf[..n]).unwrap())
            .unwrap();
        let (response, keys) = state.create_response().unwrap();
        let session = WireguardSession::new(keys);
        socket.send(&response.to_bytes()).unwrap();
        let n = socket.recv(&mut buf).unwrap();
        assert!(session.decrypt_packet(&buf[..n]).unwrap().is_empty());
        for _ in 0..WARMUP + SAMPLES {
            let n = socket.recv(&mut buf).unwrap();
            server.poll(Some(session.decrypt_packet(&buf[..n]).unwrap()));
            let udp = server.sockets.get_mut::<udp::Socket>(handle);
            let (data, meta) = udp.recv().unwrap();
            let answer = data.to_vec();
            udp.send_slice(&answer, meta.endpoint).unwrap();
            let mut packet = server.poll(None).0.pop().unwrap();
            packet.resize(packet.len().next_multiple_of(16), 0);
            socket
                .send(&session.encrypt_packet(&packet).unwrap())
                .unwrap();
        }
    });
    let remote = target.recv_timeout(SETUP).unwrap();
    let mut times = Vec::with_capacity(SAMPLES);
    for seq in 0..WARMUP + SAMPLES {
        let mut data = [0x4a; 256];
        data[..4].copy_from_slice(&(seq as u32).to_be_bytes());
        let start = Instant::now();
        proxy.udp_submit(&remote, &data, &sink).unwrap();
        assert_eq!(rx.recv_timeout(SETUP).unwrap(), data);
        if seq >= WARMUP {
            times.push(start.elapsed().as_nanos());
        }
    }
    proxy.disconnect().unwrap();
    peer.join().unwrap();
    times.sort_unstable();
    println!(
        "WireGuard UDP IPv4 256B n={SAMPLES} p50_ns={} p95_ns={} p99_ns={}",
        times[SAMPLES / 2 - 1],
        times[(SAMPLES * 95).div_ceil(100) - 1],
        times[(SAMPLES * 99).div_ceil(100) - 1]
    );
}

#[test]
fn udp_discards_wrong_peer_bad_checksum_truncation_and_padding() {
    for (source, peer) in [("10.0.0.2", "10.0.0.1"), ("2001:db8::2", "2001:db8::1")] {
        let mut client = Stack::new(source.parse().unwrap(), 1420);
        let mut server = Stack::new(peer.parse().unwrap(), 1420);
        let (a, port) = client.open_udp(client.local).unwrap();
        let (b, p) = server.open_udp(server.local).unwrap();
        let remote = SocketAddr::new(server.local, p);
        let local = SocketAddr::new(client.local, port);
        server.send_udp(b, local, b"payload").unwrap();
        let packet = server.poll(None).0.pop().unwrap();
        let mut corrupt = packet.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        for invalid in [corrupt, packet[..packet.len() - 1].to_vec()] {
            client.poll(Some(invalid));
            assert!(!client.sockets.get::<udp::Socket>(a).can_recv());
        }
        for invalid in [
            SocketAddr::new(server.local, p - 1),
            SocketAddr::new(client.local, p),
        ] {
            client.poll(Some(packet.clone()));
            assert!(Stack::receive_udp(client.sockets.get_mut(a), client.local, invalid).is_none());
        }
        let mut padded = packet;
        padded.extend_from_slice(&[0; 9]);
        client.poll(Some(padded));
        assert_eq!(
            Stack::receive_udp(client.sockets.get_mut(a), client.local, remote).unwrap(),
            b"payload"
        );
        assert!(client.send_udp(a, remote, &[0; 1420]).is_err());
    }
}

// A second IP stack terminates the inner TCP and UDP sockets. Only the
// encrypted transport packets are carried over the host loopback interface.
fn peer(socket: UdpSocket, keys: ([u8; 32], [u8; 32]), ip: IpAddr, done: mpsc::Receiver<()>) {
    let mut packet = [0u8; 2048];
    socket.set_read_timeout(Some(SETUP)).unwrap();
    let (n, addr) = socket.recv_from(&mut packet).unwrap();
    socket.connect(addr).unwrap();
    let mut responder = HandshakeState::new_responder(keys.0, keys.1, None).unwrap();
    responder
        .process_initiation(&HandshakeInitiation::from_bytes(&packet[..n]).unwrap())
        .unwrap();
    let (response, transport) = responder.create_response().unwrap();
    let session = WireguardSession::new(transport);
    let mut server = Stack::new(ip, 1420);
    let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
    let mut tcp = tcp::Socket::new(buffer(), buffer());
    tcp.listen(443).unwrap();
    let tcp_handle = server.sockets.add(tcp);
    let udp_buf = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]);
    let mut udp = udp::Socket::new(udp_buf(), udp_buf());
    udp.bind(53).unwrap();
    let udp_handle = server.sockets.add(udp);
    socket.send(&response.to_bytes()).unwrap();
    socket.set_read_timeout(Some(POLL)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut got_fin = false;
    let mut bytes = Vec::new();
    let mut replies = 0;
    let mut dropped_syn = false;
    while matches!(done.try_recv(), Err(mpsc::TryRecvError::Empty)) {
        assert!(Instant::now() < deadline, "tunnel test deadline");
        let incoming = match socket.recv(&mut packet) {
            Ok(n) => Some(session.decrypt_packet(&packet[..n]).unwrap()).filter(|v| !v.is_empty()),
            Err(e) if transient(&e) => None,
            Err(e) => panic!("{e}"),
        };
        // Force TCP to retransmit the first SYN in each address family.
        if !dropped_syn && let Some(ip) = &incoming {
            let (protocol, header) = if ip[0] >> 4 == 4 {
                (ip[9], 20)
            } else {
                (ip[6], 40)
            };
            if protocol == 6 && ip[header + 13] & 2 != 0 {
                dropped_syn = true;
                continue;
            }
        }
        let mut output = server.poll(incoming).0;
        let udp = server.sockets.get_mut::<udp::Socket>(udp_handle);
        while let Ok((data, metadata)) = udp.recv() {
            let data = data.to_vec();
            udp.send_slice(&data, metadata.endpoint).unwrap();
            if data == b"double" {
                udp.send_slice(b"extra", metadata.endpoint).unwrap();
            }
            replies += 1;
        }
        let tcp = server.sockets.get_mut::<tcp::Socket>(tcp_handle);
        while tcp.can_recv() {
            let mut part = [0; 4096];
            let n = tcp.recv_slice(&mut part).unwrap();
            bytes.extend_from_slice(&part[..n]);
        }
        if tcp.state() == tcp::State::CloseWait && !got_fin {
            got_fin = true;
            assert_eq!(bytes, vec![0x5a; 70000]);
            assert_eq!(tcp.send_slice(b"after-fin").unwrap(), 9);
            tcp.close();
        }
        output.extend(server.poll(None).0);
        for mut data in output {
            data.resize(data.len().next_multiple_of(16).min(1420), 0);
            socket
                .send(&session.encrypt_packet(&data).unwrap())
                .unwrap();
        }
    }
    assert!(got_fin && dropped_syn);
    assert_eq!(replies, 10);
}

#[test]
fn encrypted_tunnel_demultiplexes_concurrent_udp_and_tcp_half_close_in_both_families() {
    for (source, dest) in [("10.0.0.2", "10.0.0.1"), ("2001:db8::2", "2001:db8::1")] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let keys = generate_keypair().unwrap();
        let proxy =
            WireguardOutbound::new(config(source, socket.local_addr().unwrap(), keys.1)).unwrap();
        let (done, shutdown) = mpsc::channel();
        let ip = dest.parse().unwrap();
        let server = thread::spawn(move || peer(socket, keys, ip, shutdown));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut inbound = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        inbound.set_read_timeout(Some(SETUP)).unwrap();
        inbound.set_write_timeout(Some(SETUP)).unwrap();
        let (relay, _) = listener.accept().unwrap();
        let udp = TargetAddr::Ip(SocketAddr::new(ip, 53));
        thread::scope(|scope| {
            let stream = scope.spawn(|| {
                proxy.relay_tcp(Box::new(relay), TargetAddr::Ip(SocketAddr::new(ip, 443)))
            });
            for i in 0..8u8 {
                let (proxy, udp) = (&proxy, &udp);
                scope.spawn(move || assert_eq!(proxy.relay_udp(udp, &[i; 64]).unwrap(), [i; 64]));
            }
            let (tx, rx) = mpsc::channel();
            let sink = UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
            proxy.udp_submit(&udp, b"double", &sink).unwrap();
            proxy.udp_submit(&udp, b"next", &sink).unwrap();
            inbound.write_all(&[0x5a; 70000]).unwrap();
            inbound.shutdown(Shutdown::Write).unwrap();
            let mut reply = vec![];
            inbound.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"after-fin");
            for msg in ["double", "extra", "next"] {
                assert_eq!(rx.recv_timeout(SETUP).unwrap(), msg.as_bytes());
            }
            stream.join().unwrap().unwrap();
        });
        proxy.disconnect().unwrap();
        done.send(()).unwrap();
        server.join().unwrap();
    }
}

fn with_sing_box(run: impl FnOnce(Arc<WireguardOutbound>, UdpSocket, TcpListener)) {
    let dir = tempfile::tempdir().unwrap();
    let addr = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(SETUP)).unwrap();
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    http.set_nonblocking(true).unwrap();
    let tcp_port = http.local_addr().unwrap().port();
    let udp_port = echo.local_addr().unwrap().port();
    let (secret, public) = generate_keypair().unwrap();
    let (client, identity) = generate_keypair().unwrap();
    let psk = encode(&generate_keypair().unwrap().0);
    let mut cfg = config("10.73.0.2/32", addr, public);
    cfg.options
        .insert("private-key".into(), encode(&client).into());
    cfg.options
        .insert("preshared-key".into(), psk.clone().into());
    let proxy = Arc::new(WireguardOutbound::new(cfg).unwrap());
    let settings = format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "endpoints":[{{"type":"wireguard","tag":"wg","system":false,"listen_port":{},
          "address":["10.73.0.1/32"],"private_key":"{}","peers":[{{"public_key":"{}",
          "pre_shared_key":"{psk}","allowed_ips":["10.73.0.2/32"]}}]}}],
        "outbounds":[{{"type":"direct","tag":"local"}}],
        "route":{{"rules":[{{"ip_cidr":"192.0.2.7/32","port":[{udp_port},{tcp_port}],
          "action":"route","outbound":"local","override_address":"127.0.0.1"}},{{"action":"reject"}}]}}
    }}"#,
        addr.port(),
        encode(&secret),
        encode(&identity)
    );
    let _peer = super::super::test_peer::launch(dir.path(), settings);
    proxy.connect().unwrap();
    run(proxy.clone(), echo, http);
    proxy.disconnect().unwrap();
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX with the WireGuard and gVisor features"]
fn wireguard_interop_with_sing_box() {
    with_sing_box(|proxy, echo, http| check_datagrams_and_http(&proxy, echo, http));
}

#[test]
fn wireguard_relay_validates_position_and_inner_peer_before_dialling() {
    use crate::engine::config::Config;
    let profile = format!(
        r#"{{
      "proxies":[{{"type":"wireguard","name":"entry","server":"127.0.0.1","port":51820,
                  "ip":"10.73.0.2/32","private-key":"{}","public-key":"{}"}},
                 {{"type":"http","name":"exit","server":"192.0.2.7","port":3128}}],
      "proxy-groups":[{{"type":"relay","name":"chain","proxies":["entry","exit"]}}],
      "rules":["MATCH,chain"]
    }}"#,
        encode(&generate_keypair().unwrap().0),
        encode(&generate_keypair().unwrap().1)
    );
    Config::import_json(&profile).unwrap();
    let v6 = profile.replace(r#""ip":"10.73.0.2/32""#, r#""ipv6":"2001:db8::2/128""#);
    Config::import_json(&v6.replace("192.0.2.7", "2001:db8::1")).unwrap();
    assert!(Config::import_json(&v6).is_err());
    let reversed = profile.replace(r#"["entry","exit"]"#, r#"["exit","entry"]"#);
    assert!(Config::import_json(&reversed).is_err());
    for host in [
        "exit.invalid",
        "10.73.0.2",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "2001:db8::7",
    ] {
        assert!(
            Config::import_json(&profile.replace("192.0.2.7", host)).is_err(),
            "{host}"
        );
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX with the WireGuard and gVisor features"]
fn wireguard_interop_chain_negotiates_inside_the_tunnel_and_cancels_only_one_flow() {
    use crate::engine::outbound::{ProxyRegistry, build_outbound_proxy, chain};
    with_sing_box(|proxy, _udp, listener| {
        let registry = ProxyRegistry::default();
        let http = OutboundConfig {
            tag: "exit".into(),
            outbound_type: OutboundType::Http,
            server: Some("192.0.2.7".into()),
            port: Some(listener.local_addr().unwrap().port()),
            options: Default::default(),
        };
        registry.write().insert(proxy.tag().into(), proxy.clone());
        registry.write().insert(
            http.tag.clone(),
            build_outbound_proxy(&http).unwrap().unwrap(),
        );
        let members = [proxy.tag().to_owned(), http.tag];
        let target = TargetAddr::Domain("only-at-exit.invalid".into(), 443);
        let link = proxy
            .connected(Instant::now() + SETUP, &CancellationToken::new())
            .unwrap();
        for mode in ["cancel", "timeout", "success"] {
            let token = CancellationToken::new();
            let timeout = if mode == "timeout" {
                Duration::from_secs(1)
            } else {
                SETUP
            };
            thread::scope(|scope| {
                let start = Instant::now();
                let dial = scope.spawn(|| {
                    chain::open_cancellable(
                        &registry,
                        &members,
                        &target,
                        timeout,
                        Some(token.clone()),
                    )
                });
                let mut exit = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if transient(&e) && start.elapsed() < SETUP && !dial.is_finished() =>
                        {
                            thread::sleep(POLL)
                        }
                        Err(e) => panic!("missing tunneled CONNECT: {e}"),
                    }
                };
                exit.set_nonblocking(false).unwrap();
                exit.set_read_timeout(Some(SETUP)).unwrap();
                let request = b"CONNECT only-at-exit.invalid:443 HTTP/1.1\r\nHost: only-at-exit.invalid:443\r\nProxy-Connection: keep-alive\r\n\r\n";
                let mut bytes = vec![0; request.len()];
                exit.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, request);
                if mode == "success" {
                    exit.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
                    let mut stream = dial.join().unwrap().unwrap();
                    let mut banner = [0; 5];
                    stream.set_read_timeout(Some(SETUP)).unwrap();
                    stream.read_exact(&mut banner).unwrap();
                    assert_eq!(&banner, b"hello");
                    stream.set_read_timeout(None).unwrap();
                    stream.write_all(b"world").unwrap();
                    exit.read_exact(&mut banner).unwrap();
                    assert_eq!(&banner, b"world");
                } else {
                    if mode == "cancel" {
                        token.cancel();
                    }
                    assert!(dial.join().unwrap().is_err());
                    assert!(start.elapsed() < Duration::from_secs(4));
                }
            });
            assert!(Arc::ptr_eq(
                &link,
                &proxy
                    .connected(Instant::now() + SETUP, &CancellationToken::new())
                    .unwrap()
            ));
        }
    });
}

fn check_datagrams_and_http(proxy: &WireguardOutbound, echo: UdpSocket, http: TcpListener) {
    let udp_port = echo.local_addr().unwrap().port();
    let tcp_port = http.local_addr().unwrap().port();
    let remote = TargetAddr::Ip(SocketAddr::from(([192, 0, 2, 7], udp_port)));
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |_, data| tx.send(data.to_vec()).unwrap());
    proxy
        .udp_submit(&remote, b"through-wireguard", &sink)
        .unwrap();
    let mut bytes = [0; 128];
    let (n, client) = echo.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"through-wireguard");
    for answer in [b"one", b"two"] {
        echo.send_to(answer, client).unwrap();
        assert_eq!(rx.recv_timeout(SETUP).unwrap(), answer);
    }
    let url = format!("http://192.0.2.7:{tcp_port}/probe?q=1");
    for status in [204, 503] {
        thread::scope(|scope| {
            let probe = scope.spawn(|| proxy.test_http_latency(&url, SETUP));
            let end = Instant::now() + SETUP;
            let mut stream = loop {
                match http.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if transient(&e) && Instant::now() < end && !probe.is_finished() => {
                        thread::sleep(POLL)
                    }
                    Err(e) => panic!("missing HTTP probe: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(SETUP)).unwrap();
            let mut request = [0; 29];
            stream.read_exact(&mut request).unwrap();
            assert!(request.starts_with(b"GET /probe?q=1 HTTP/1.1\r\n"));
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n"
            )
            .unwrap();
            let result = probe.join().unwrap();
            if status == 204 {
                assert!(result.unwrap() < SETUP);
            } else {
                assert!(result.unwrap_err().to_string().contains("503"));
            }
        });
    }
}

#[cfg(windows)]
fn process_cpu_time() -> Duration {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: current-process pseudo handle, four distinct writable outputs.
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    }
    .unwrap();
    let ticks = |t: FILETIME| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
    Duration::from_nanos((ticks(kernel) + ticks(user)) * 100)
}

#[test]
#[ignore = "manual release benchmark with a separate CORDUIT_SING_BOX peer"]
fn wireguard_tcp_bulk_benchmark() {
    // Both endpoints check a deterministic byte pattern and a unique ordinal
    // per chunk. Finish timing only after the last chunk has been verified.
    fn transfer(tx: &mut (impl Write + Send), rx: &mut impl Read, chunks: u32, pattern: u8) {
        thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let mut data = [pattern; TCP_BUFFER];
                for seq in 0..chunks {
                    data[..4].copy_from_slice(&seq.to_be_bytes());
                    tx.write_all(&data).unwrap();
                }
                tx.flush().unwrap();
            });
            let mut data = [0; TCP_BUFFER];
            let mut expected = [pattern; TCP_BUFFER];
            for seq in 0..chunks {
                expected[..4].copy_from_slice(&seq.to_be_bytes());
                rx.read_exact(&mut data).unwrap();
                assert!(data == expected, "unexpected data in chunk {seq}");
            }
            writer.join().unwrap();
        });
    }
    with_sing_box(|proxy, _udp, listener| {
        let token = CancellationToken::new();
        let end = Instant::now() + SETUP;
        let remote = SocketAddr::from(([192, 0, 2, 7], listener.local_addr().unwrap().port()));
        let mut inner = proxy
            .connected(end, &token)
            .unwrap()
            .tcp(remote, end, &token, Some(end + Duration::from_secs(90)))
            .unwrap();
        inner.write_all(b"start").unwrap();
        let mut outer = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if transient(&e) && Instant::now() < end => thread::sleep(POLL),
                Err(e) => panic!("missing TCP connection: {e}"),
            }
        };
        outer.set_nonblocking(false).unwrap();
        outer.set_read_timeout(Some(SETUP)).unwrap();
        outer.set_write_timeout(Some(SETUP)).unwrap();
        let mut greeting = [0; 5];
        outer.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"start");
        transfer(&mut inner, &mut outer, 8, 0x15);
        transfer(&mut outer, &mut inner, 8, 0x51);
        const CHUNKS: u32 = 512;
        let bytes = TCP_BUFFER * CHUNKS as usize;
        for direction in ["upload", "download"] {
            #[cfg(windows)]
            let cpu = process_cpu_time();
            let start = Instant::now();
            if direction == "upload" {
                transfer(&mut inner, &mut outer, CHUNKS, 0x2a);
            } else {
                transfer(&mut outer, &mut inner, CHUNKS, 0xa2);
            }
            let duration = start.elapsed();
            #[cfg(windows)]
            let cpu = format!(" cpu_ns={}", (process_cpu_time() - cpu).as_nanos());
            #[cfg(not(windows))]
            let cpu = "";
            println!(
                "WireGuard TCP IPv4 {direction} bytes={bytes} elapsed_ns={}{}",
                duration.as_nanos(),
                cpu
            );
        }
    });
}
