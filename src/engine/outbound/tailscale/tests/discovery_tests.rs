use super::*;
use crate::protocol::tailscale::map::{DerpNode, DerpRegion};

fn device() -> DataDriver {
    let ip: IpAddr = std::env::var("CORDUIT_LOCAL_MESH_IP")
        .expect("local unicast test interface")
        .parse()
        .unwrap();
    assert!(ip.is_ipv4() && candidate(SocketAddr::new(ip, 1)));
    device_on(ip)
}

fn device_on(ip: IpAddr) -> DataDriver {
    let udp = UdpSocket::bind((ip, 0)).unwrap();
    udp.set_nonblocking(true).unwrap();
    let private = key::generate_private_key().unwrap();
    let runtime = Runtime::new(courierust::courierust_net::outbound::generation(), None);
    DataDriver::new(
        Arc::new(runtime),
        None,
        None,
        udp,
        None,
        DriverKeys {
            node_private: private,
            node_public: key::public_from_private(&private),
            disco_private: [0; 32],
            disco_public: [0; 32],
            local_endpoints: Vec::new(),
            extra_roots: Arc::from([]),
            services: Arc::from([]),
            mtu: 1280,
        },
    )
}

fn configure(
    driver: &mut DataDriver,
    peers: &[(Node, Option<SocketAddr>)],
    stun: Option<SocketAddr>,
) {
    let mut map = Netmap::default();
    for (i, &(key, addr)) in peers.iter().enumerate() {
        let id = i as i64 + 2;
        map.peers.insert(
            id,
            Peer {
                id,
                name: format!("device{id}.mesh"),
                key,
                allowed_ips: vec![],
                endpoints: addr.into_iter().collect(),
                home_derp: 1,
                online: true,
                disco_key: None,
            },
        );
    }
    if stun.is_some() {
        let endpoint: SocketAddr = std::env::var("CORDUIT_DERP_ENDPOINT")
            .unwrap()
            .parse()
            .unwrap();
        assert!(endpoint.ip().is_loopback());
        let node = DerpNode {
            name: "local".into(),
            host_name: "localhost".into(),
            ipv4: Some(endpoint.ip()),
            ipv6: None,
            derp_port: endpoint.port(),
            stun_only: false,
            stun_port: -1,
            cert_name: Some(format!(
                "sha256-raw:{}",
                std::env::var("CORDUIT_DERP_PIN").unwrap()
            )),
        };
        map.derp.insert(
            1,
            DerpRegion {
                id: 1,
                nodes: vec![node],
            },
        );
    }
    let options = PrivateMesh {
        cloudflare_stun: false,
        redundant_udp: false,
        map,
        port: driver.udp.local_addr().unwrap().port(),
        stun: stun.into_iter().collect(),
        turn: None,
        grants: HashMap::new(),
    };
    driver.discovery = Some(Box::new(Discovery::new(
        &options,
        &driver.keys.node_private,
    )));
    driver.runtime.netmap.lock().network = options.map;
    driver.sync_netmap();
}

fn pump(d: &mut DataDriver) {
    d.derp.maintain(&d.runtime, &d.keys);
    d.discover();
    d.poll_derp();
    let mut buf = [0u8; 1500];
    for _ in 0..32 {
        match d.udp.recv_from(&mut buf) {
            Ok((n, src)) => d.receive_udp(&buf[..n], src),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
}

fn checked(driver: &DataDriver, key: Node, endpoint: SocketAddr) -> bool {
    let peer = &driver.peers[&key];
    driver.discovery.as_ref().unwrap().devices[&key]
        .seen
        .is_some()
        && !peer.use_derp
        && peer.direct == Some(endpoint)
}

#[test]
fn private_mesh_upgrade_limits_candidates_to_the_sender_and_one_per_family() {
    let node = [1; 32];
    let v4 = "192.0.2.1:8001".parse().unwrap();
    let v6 = "[2001:db8::1]:8002".parse().unwrap();
    let contacts = [
        Contact {
            node: [2; 32],
            endpoint: "192.0.2.2:1234".parse().unwrap(),
        },
        Contact {
            node,
            endpoint: "127.0.0.1:1234".parse().unwrap(),
        },
        Contact { node, endpoint: v4 },
        Contact {
            node,
            endpoint: "192.0.2.3:8003".parse().unwrap(),
        },
        Contact { node, endpoint: v6 },
    ];
    let now = Instant::now();
    let mut mapped = [Some((v4, now)), Some((v6, now))];
    assert_eq!(
        upgrade_targets(node, &contacts, &mapped, true),
        Some((v4, Some(v6)))
    );
    mapped[0] = Some((v4, now - Duration::from_secs(46)));
    assert_eq!(
        upgrade_targets(node, &contacts, &mapped, true),
        Some((v6, Some(v4)))
    );
    assert_eq!(
        upgrade_targets(node, &contacts, &mapped, false),
        Some((v4, None))
    );
    assert_eq!(upgrade_targets(node, &contacts[4..], &mapped, false), None);
    assert_eq!(upgrade_targets(node, &contacts[..2], &mapped, true), None);
}

#[test]
fn private_mesh_learned_candidate_survives_a_lost_first_check() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    let mut local = device_on(ip);
    let other = device_on(ip);
    let node = other.keys.node_public;
    let endpoint = other.udp.local_addr().unwrap();
    configure(&mut local, &[(node, None)], None);
    let mut discovery = local.discovery.take().unwrap();
    discovery.devices.get_mut(&node).unwrap().hint = Some(endpoint);
    let local_key = local.keys.node_public;
    let start = Instant::now();
    let mut last = None;
    for attempt in 0..=3 {
        discovery.probe(
            &mut local,
            local_key,
            start + Duration::from_millis(attempt * Upgrade::PROBE_INTERVAL_MS),
        );
        let (id, addr, _) = discovery.devices[&node].pending.unwrap();
        assert_eq!(addr, endpoint);
        assert_eq!(discovery.checks.len(), 1);
        assert_eq!(last == Some(id), attempt == 3);
        last = Some(id);
    }
    let id = last.unwrap();
    let reply = ice::Check {
        transaction: id,
        role: ice::Role::Controlled(1),
        nominated: false,
        priority: 1,
    }
    .reply(
        local.udp.local_addr().unwrap(),
        &discovery.devices[&node].tx.ice,
    );
    assert!(local.peers[&node].direct.is_none());
    discovery.receive(&mut local, &reply, Some(endpoint), None);
    assert_eq!(local.peers[&node].direct, Some(endpoint));
    assert!(discovery.checks.is_empty());
}

#[test]
fn private_mesh_verified_contact_advances_gossip_once() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    let mut local = device_on(ip);
    let other = device_on(ip);
    let node = other.keys.node_public;
    let addr = "192.0.2.1:1234".parse().unwrap();
    configure(&mut local, &[(node, None)], None);
    let mut discovery = local.discovery.take().unwrap();
    let local_key = local.keys.node_public;
    discovery.gossip(&mut local, local_key, Instant::now());
    let periodic = discovery.next_gossip;
    for first in [true, false] {
        let id = random_id();
        discovery.checks.insert(id, 0);
        let d = discovery.devices.get_mut(&node).unwrap();
        d.pending = Some((id, addr, Instant::now()));
        let reply = ice::Check {
            transaction: id,
            role: ice::Role::Controlled(1),
            nominated: false,
            priority: 1,
        }
        .reply(local.udp.local_addr().unwrap(), &d.tx.ice);
        discovery.receive(&mut local, &reply, Some(addr), None);
        assert_eq!(discovery.next_gossip < periodic, first);
        discovery.next_gossip = periodic;
    }
}

#[test]
fn private_mesh_ice_rechecks_a_changed_port_before_switching() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    let mut local = device_on(ip);
    let mut peer = device_on(ip);
    let node = peer.keys.node_public;
    let own = local.keys.node_public;
    let old_socket = UdpSocket::bind((ip, 0)).unwrap();
    let old = old_socket.local_addr().unwrap();
    let new = peer.udp.local_addr().unwrap();
    let source = local.udp.local_addr().unwrap();
    configure(&mut local, &[(node, Some(old))], None);
    configure(&mut peer, &[(own, Some(source))], None);
    let now = Instant::now();
    let d = local
        .discovery
        .as_mut()
        .unwrap()
        .devices
        .get_mut(&node)
        .unwrap();
    d.seen = Some(now);
    d.next = now + Duration::from_secs(8);
    let remote = &peer.discovery.as_ref().unwrap().devices[&own];
    let role = if node > own {
        ice::Role::Controlling(1)
    } else {
        ice::Role::Controlled(1)
    };
    let request = ice::request(random_id(), &remote.user, &remote.tx.ice, role, 10, false).unwrap();
    let mut damaged = request.clone();
    damaged[20] ^= 1;
    local.receive_udp(&damaged, new);
    assert!(
        local.discovery.as_ref().unwrap().devices[&node]
            .hint
            .is_none()
    );
    local.receive_udp(&request, new);
    assert!(checked(&local, node, old));
    local.discover();
    let d = &local.discovery.as_ref().unwrap().devices[&node];
    let (tx, addr, _) = d.pending.unwrap();
    assert_eq!(addr, new);
    let reply = ice::Check {
        transaction: tx,
        role,
        nominated: false,
        priority: 10,
    }
    .reply(source, &d.tx.ice);
    local.receive_udp(&reply, old);
    assert!(checked(&local, node, old));
    local.receive_udp(&reply, new);
    assert!(checked(&local, node, new));
    assert!(local.discovery.as_ref().unwrap().checks.is_empty());
    // Replaying the old request from a different port must not move the pair.
    let d = local
        .discovery
        .as_mut()
        .unwrap()
        .devices
        .get_mut(&node)
        .unwrap();
    d.next_check = now;
    d.next_hint = now;
    local.receive_udp(&request, old);
    assert!(
        local.discovery.as_ref().unwrap().devices[&node]
            .hint
            .is_none()
    );
    assert!(checked(&local, node, new));
}

#[test]
fn private_mesh_direct_data_needs_a_transport_reply_even_with_fresh_ice() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    let mut a = device_on(ip);
    let mut b = device_on(ip);
    let (left, right) = (a.keys.node_public, b.keys.node_public);
    let (aa, ba) = (a.udp.local_addr().unwrap(), b.udp.local_addr().unwrap());
    configure(&mut a, &[(right, Some(ba))], None);
    configure(&mut b, &[(left, Some(aa))], None);
    a.start_handshake(&right, Instant::now());
    let deadline = Instant::now() + Duration::from_secs(3);
    while !b.peers[&left].tunnel.has_session() || !checked(&a, right, ba) {
        assert!(Instant::now() < deadline);
        pump(&mut a);
        pump(&mut b);
        std::thread::yield_now();
    }
    assert!(matches!(a.peers[&right].activity, relay::Activity::Idle));
    a.send_ip_packet(&right, vec![0x45; 40]);
    assert!(matches!(
        a.peers[&right].activity,
        relay::Activity::Awaiting(_)
    ));
    while !matches!(b.peers[&left].activity, relay::Activity::ReplyDue(_)) {
        assert!(Instant::now() < deadline);
        pump(&mut b);
        std::thread::yield_now();
    }
    b.peers.get_mut(&left).unwrap().activity = relay::Activity::ReplyDue(Instant::now());
    b.service_timers();
    while !matches!(a.peers[&right].activity, relay::Activity::Idle) {
        assert!(Instant::now() < deadline);
        pump(&mut a);
        std::thread::yield_now();
    }
    assert!(matches!(b.peers[&left].activity, relay::Activity::Idle));
    a.send_ip_packet(&right, vec![0x45; 40]);
    a.peers.get_mut(&right).unwrap().activity = relay::Activity::Awaiting(Instant::now());
    a.send_ip_packet(&right, vec![0x45; 48]);
    assert!(checked(&a, right, ba));
    let peer = &a.peers[&right];
    assert!(matches!(peer.activity, relay::Activity::Departed));
    assert_eq!(peer.pending_bytes, 48);
    assert!(peer.tunnel.handshake_state.is_some());
}

#[test]
fn private_mesh_ice_cannot_renew_an_unanswered_relay_session() {
    let mut d = device_on(IpAddr::from([127, 0, 0, 1]));
    let other = device_on(IpAddr::from([127, 0, 0, 1]));
    let node = other.keys.node_public;
    let endpoint = other.udp.local_addr().unwrap();
    configure(&mut d, &[(node, Some(endpoint))], None);
    let deadline = Instant::now() + Duration::from_secs(15);
    for (until, expired) in [(deadline, false), (Instant::now(), true)] {
        let peer = d.peers.get_mut(&node).unwrap();
        peer.use_derp = true;
        peer.activity = relay::Activity::Awaiting(until);
        let disc = d.discovery.as_mut().unwrap();
        let id = random_id();
        disc.checks.insert(id, 0);
        let device = disc.devices.get_mut(&node).unwrap();
        device.pending = Some((id, endpoint, Instant::now()));
        let reply = ice::Check {
            transaction: id,
            role: ice::Role::Controlled(1),
            nominated: false,
            priority: 1,
        }
        .reply(d.udp.local_addr().unwrap(), &device.tx.ice);
        d.receive_udp(&reply, endpoint);
        assert!(checked(&d, node, endpoint));
        let activity = &d.peers[&node].activity;
        if expired {
            assert!(matches!(activity, relay::Activity::Departed));
        } else {
            assert!(matches!(activity, relay::Activity::Awaiting(at) if *at == deadline));
        }
    }
}

#[test]
fn private_mesh_simultaneous_handshakes_confirm_the_same_session() {
    let mut devices = std::array::from_fn(|_| device_on(IpAddr::from([127, 0, 0, 1])));
    let [a, b] = devices.each_ref().map(|d| d.keys.node_public);
    let [aa, ba] = devices.each_ref().map(|d| d.udp.local_addr().unwrap());
    configure(&mut devices[0], &[(b, Some(ba))], None);
    configure(&mut devices[1], &[(a, Some(aa))], None);
    // Start both flights before processing either datagram.
    devices[0].start_handshake(&b, Instant::now());
    devices[1].start_handshake(&a, Instant::now());
    let deadline = Instant::now() + Duration::from_secs(2);
    while !devices[0].peers[&b].tunnel.has_session() || !devices[1].peers[&a].tunnel.has_session() {
        assert!(Instant::now() < deadline);
        for d in &mut devices {
            pump(d);
        }
        std::thread::yield_now();
    }
    let left = &devices[0].peers[&b];
    let right = &devices[1].peers[&a];
    assert!(left.unconfirmed.is_none() && right.unconfirmed.is_none());
    for (tx, rx) in [(left, right), (right, left)] {
        let data = tx.tunnel.encrypt_packet(b"crossed").unwrap();
        assert_eq!(rx.tunnel.decrypt_packet(&data).unwrap(), b"crossed");
    }
}

#[test]
#[ignore = "requires CORDUIT_MESH_PEER built from tests/fixtures/mesh/main.go"]
fn private_mesh_go_peer_checks_ice_and_encrypted_lookup() {
    use crate::engine::outbound::test_peer::Peer as TestPeer;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let ip = IpAddr::from([127, 0, 0, 1]);
    let mut local = device_on(ip);
    let mut target = device_on(ip);
    let own = local.keys.node_public;
    let other = target.keys.node_public;
    let addr = local.udp.local_addr().unwrap();
    let endpoint = target.udp.local_addr().unwrap();
    let mut go = TestPeer(
        Command::new(std::env::var_os("CORDUIT_MESH_PEER").unwrap())
            .args([
                key::format_node_public(&own),
                addr.to_string(),
                key::format_node_public(&other),
                endpoint.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = go.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let hello = rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap()
        .unwrap();
    let (key, address) = hello.split_once(' ').unwrap();
    let node = key::parse_public_key(key).unwrap();
    let remote: SocketAddr = address.parse().unwrap();
    assert_eq!(remote.ip(), ip);
    configure(
        &mut local,
        &[(node, Some(remote)), (other, Some(endpoint))],
        None,
    );
    configure(&mut target, &[(own, Some(addr))], None);
    let end = Instant::now() + Duration::from_secs(8);
    // Isolate the Go peer's Find from unsolicited periodic messages. Both
    // contacts must first complete real checks over their own UDP sockets.
    let discovery = local.discovery.as_mut().unwrap();
    discovery.next_search = end;
    discovery.next_gossip = end;
    let mut ready = go.0.stdin.take();
    loop {
        pump(&mut local);
        pump(&mut target);
        if checked(&local, node, remote)
            && checked(&local, other, endpoint)
            && let Some(mut stdin) = ready.take()
        {
            stdin.write_all(&[1]).unwrap();
        }
        if let Some(status) = go.0.try_wait().unwrap() {
            assert!(
                status.success() && ready.is_none(),
                "Go fixture exited {status}"
            );
            assert!(
                local.discovery.as_ref().unwrap().devices[&node]
                    .last_query
                    .is_some()
            );
            break;
        }
        assert!(Instant::now() < end, "Go contact exchange timed out");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
#[ignore = "requires CORDUIT_LOCAL_MESH_IP bound to a non-loopback interface"]
fn private_mesh_three_devices_discover_each_other_over_udp() {
    for kind in [Kind::Find, Kind::Gossip, Kind::Flood] {
        let mut devices = [device(), device(), device()];
        let [a, b, c] = devices.each_ref().map(|d| d.keys.node_public);
        let [a_addr, b_addr, c_addr] = devices.each_ref().map(|d| d.udp.local_addr().unwrap());
        configure(&mut devices[0], &[(b, Some(b_addr)), (c, None)], None);
        configure(&mut devices[1], &[(a, None), (c, None)], None);
        configure(&mut devices[2], &[(a, None), (b, Some(b_addr))], None);
        let end = Instant::now() + Duration::from_secs(6);
        // Isolate each admission path. The two leaves never have a configured
        // endpoint for each other. All paths still require a live ICE exchange.
        for d in &mut devices {
            let discovery = d.discovery.as_mut().unwrap();
            if kind != Kind::Find {
                discovery.next_search = end;
            }
        }
        while !checked(&devices[0], c, c_addr) || !checked(&devices[2], a, a_addr) {
            assert!(Instant::now() < end, "failed discovery via {kind:?}");
            for d in &mut devices {
                if kind != Kind::Gossip {
                    d.discovery.as_mut().unwrap().next_gossip = end;
                }
                if kind != Kind::Flood {
                    d.discovery.as_mut().unwrap().floods.clear();
                }
                pump(d);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let discovery = devices[0].discovery.as_mut().unwrap();
        let c = discovery.devices.get_mut(&c).unwrap();
        c.seen = Some(Instant::now() - Duration::from_secs(30));
        c.next = Instant::now();
        discovery.next_tick = Instant::now();
        discovery.next_probe = discovery.next_tick;
        devices[0].discover();
        assert!(
            devices[0].peers[&devices[2].keys.node_public]
                .direct
                .is_none()
        );
    }
}

#[test]
#[ignore = "requires a local test IP and an isolated pinned Tailscale derpserver"]
fn private_mesh_derp_upgrade_checks_observed_endpoints_over_real_udp() {
    check_derp_upgrade(None);
}

#[test]
#[ignore = "requires a local test IP and two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_upgrade_replies_in_the_callers_reachable_region() {
    check_derp_upgrade(Some(1));
}

#[test]
#[ignore = "requires a local test IP and two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_upgrade_retries_an_unreachable_peer_home() {
    check_derp_upgrade(Some(0));
}

fn check_derp_upgrade(stale_home: Option<usize>) {
    let mut devices = [device(), device()];
    // Device zero has the larger key and initiates CONNECT. Only one device
    // can reach region 2, and it expects the other device to be there.
    devices.sort_unstable_by_key(|d| std::cmp::Reverse(d.keys.node_public));
    let [a, b] = devices.each_ref().map(|d| d.keys.node_public);
    let [a_addr, b_addr] = devices.each_ref().map(|d| d.udp.local_addr().unwrap());
    let remotes = [b, a];
    let stun = UdpSocket::bind((a_addr.ip(), 0)).unwrap();
    stun.set_nonblocking(true).unwrap();
    let server = Some(stun.local_addr().unwrap());
    configure(&mut devices[0], &[(b, None)], server);
    configure(&mut devices[1], &[(a, None)], server);
    if let Some(index) = stale_home {
        let d = &mut devices[index];
        let endpoint: SocketAddr = std::env::var("CORDUIT_DERP_SECOND")
            .unwrap()
            .parse()
            .unwrap();
        assert!(endpoint.ip().is_loopback());
        {
            let mut snapshot = d.runtime.netmap.lock();
            let map = &mut snapshot.network;
            let mut second = map.derp[&1].clone();
            second.id = 2;
            second.nodes[0].ipv4 = Some(endpoint.ip());
            second.nodes[0].derp_port = endpoint.port();
            second.nodes[0].cert_name = Some(format!(
                "sha256-raw:{}",
                std::env::var("CORDUIT_DERP_SECOND_PIN").unwrap()
            ));
            map.derp.insert(2, second);
            map.peers.get_mut(&2).unwrap().home_derp = 2;
        }
        d.runtime.generation.fetch_add(1, Ordering::Release);
        d.sync_netmap();
        assert_eq!(d.derp.route(&d.peers[&remotes[index]]), Some(2));
    }
    let end = Instant::now() + Duration::from_secs(22);
    let mut seen = std::collections::HashSet::new();
    while !checked(&devices[0], b, b_addr) || !checked(&devices[1], a, a_addr) {
        assert!(
            Instant::now() < end,
            "DERP signalling did not establish a verified direct path"
        );
        for d in &mut devices {
            pump(d);
        }
        let mut buf = [0; 512];
        while let Ok((n, src)) = stun.recv_from(&mut buf) {
            assert!([a_addr, b_addr].contains(&src));
            seen.insert(src);
            let mut m = Message::decode(&buf[..n]).unwrap();
            assert_eq!(m.class, stun::MessageClass::Request);
            m.class = stun::MessageClass::SuccessResponse;
            m.attributes = vec![stun::Attribute::XorMappedAddress(src)];
            stun.send_to(&m.encode(None), src).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(seen.len(), 2);
    for (d, key) in devices.iter().zip(remotes) {
        let peer = &d.peers[&key];
        assert_eq!(peer.relay_connection, 0);
        assert!(peer.tunnel.session.is_none());
        assert_eq!(peer.relay_override, 0);
    }
    if let Some(index) = stale_home {
        let d = &devices[index];
        assert_eq!(d.derp.route(&d.peers[&remotes[index]]), Some(2));
        assert_eq!(devices[1 - index].derp.count(), 1);
        if index == 0 {
            assert!(
                d.derp
                    .status()
                    .iter()
                    .any(|r| r.id == 2 && r.connections == 1)
            );
        }
    }
}
