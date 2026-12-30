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
const DERP_ECHOES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Direct,
    Turn,
    Derp,
    CrossRegion,
    FailedRegion,
    LocalFailedRegion,
    DisconnectInitiator,
    ReconnectInitiator,
    DisconnectPublisher,
    ReconnectPublisher,
    DelayedPublisher,
    RemoteFailedRegion,
    RestartPeer,
}

fn duplex_service(client: &TailscaleOutbound, listener: &TcpListener) {
    let Mode::Control(control) = &client.mode else {
        panic!()
    };
    listener.set_nonblocking(true).unwrap();
    let cancel = CancellationToken::new();
    // Both bodies exceed the two tunnel TCP windows. The client withholds
    // reads until it has sent its body, then sends a trailer after peer FIN.
    let upload: Vec<_> = (0..131_081).map(|i| (i % 251) as u8).collect();
    let download: Vec<_> = (0..131_101).map(|i| (i % 239) as u8).collect();
    let trailer = b"received-fin";
    for target in [
        SocketAddr::from((REMOTE, 9443)),
        "[fd01::2]:9443".parse().unwrap(),
    ] {
        let end = Instant::now() + SETUP;
        let mut channel = control
            .connected(end, &cancel)
            .unwrap()
            .tcp(target, end, &cancel, Some(end))
            .unwrap();
        let mut service = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    thread::sleep(POLL)
                }
                Err(e) => panic!("service accept failed: {e}"),
            }
        };
        service.set_nonblocking(false).unwrap();
        service.set_read_timeout(Some(SETUP)).unwrap();
        service.set_write_timeout(Some(SETUP)).unwrap();
        let mut writer = service.try_clone().unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                writer.write_all(&download).unwrap();
                writer.shutdown(Shutdown::Write).unwrap();
            });
            scope.spawn(|| {
                let mut request = vec![0; upload.len()];
                service.read_exact(&mut request).unwrap();
                assert!(request == upload);
                let mut last = vec![];
                service
                    .take((trailer.len() + 1) as u64)
                    .read_to_end(&mut last)
                    .unwrap();
                assert_eq!(last, trailer);
            });
            channel.write_all(&upload).unwrap();
            let mut reply = vec![0; download.len()];
            channel.read_exact(&mut reply).unwrap();
            assert!(reply == download);
            assert_eq!(channel.read(&mut [0]).unwrap(), 0);
            channel.write_all(trailer).unwrap();
            channel.shutdown(Shutdown::Write).unwrap();
        });
    }
}

fn private_pair(path: Path) {
    let cross = path == Path::CrossRegion;
    let derp = !matches!(path, Path::Direct | Path::Turn);
    let publisher_loses_link = matches!(path, Path::DisconnectPublisher | Path::ReconnectPublisher);
    let reconnect = matches!(path, Path::ReconnectInitiator | Path::ReconnectPublisher);
    let interrupt = publisher_loses_link
        || matches!(path, Path::DisconnectInitiator | Path::ReconnectInitiator);
    let delayed = path == Path::DelayedPublisher;
    let mut gate = (interrupt || delayed).then(|| TcpListener::bind("127.0.0.1:0").unwrap());
    let a = key::generate_private_key().unwrap();
    let b = key::generate_private_key().unwrap();
    let service = UdpSocket::bind("127.0.0.1:0").unwrap();
    service.set_read_timeout(Some(WAIT)).unwrap();
    let tcp = (interrupt || matches!(path, Path::Direct | Path::Derp | Path::LocalFailedRegion))
        .then(|| TcpListener::bind("127.0.0.1:0").unwrap());
    let extra = tcp.as_ref().map_or_else(String::new, |listener| {
        format!(
            r#",{{"network":"tcp","port":9443,"target":"{}"}}"#,
            listener.local_addr().unwrap()
        )
    });
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let relay_node = |key: &str, pin: &str, gate: Option<&TcpListener>| {
        let endpoint: SocketAddr = match gate {
            Some(listener) => listener.local_addr().unwrap(),
            None => std::env::var(key).unwrap().parse().unwrap(),
        };
        assert!(endpoint.ip().is_loopback());
        let family = if endpoint.is_ipv4() { "ipv4" } else { "ipv6" };
        format!(
            r#"{{"host":"relay.invalid","{family}":"{}","port":{},"pin":"{}"}}"#,
            endpoint.ip(),
            endpoint.port(),
            std::env::var(pin).unwrap()
        )
    };
    let create = |private: &[u8; 32], public: [u8; 32], local: u8, remote: u8, serving: bool| {
        let mut config = node(&format!(
            r#"[{{"network":"udp","port":8443,"target":"{}"}}{extra}]"#,
            service.local_addr().unwrap()
        ));
        config.options.remove("control-url");
        if !serving {
            config.options.remove("mesh-inbound");
        }
        let listen = if serving {
            format!(r#", "listen-port":{port}"#)
        } else {
            String::new()
        };
        let grants = if serving && tcp.is_some() {
            r#", "allow-services":["udp/8443","tcp/9443"]"#
        } else if serving {
            r#", "allow-services":["udp/8443"]"#
        } else {
            ""
        };
        let endpoints = if cross {
            format!(r#", "home-derp":{remote}"#)
        } else if serving || derp {
            String::new()
        } else {
            format!(r#", "endpoints":["127.0.0.1:{port}"]"#)
        };
        let relay = if derp {
            let node = relay_node(
                "CORDUIT_DERP_ENDPOINT",
                "CORDUIT_DERP_PIN",
                gate.as_ref()
                    .filter(|_| serving == (publisher_loses_link || delayed)),
            );
            if reconnect && serving == publisher_loses_link {
                // The next node reaches the very same server without the
                // bridge. Only the TLS connection changes, not the region ID.
                let retry = relay_node("CORDUIT_DERP_ENDPOINT", "CORDUIT_DERP_PIN", None);
                format!(r#", "derp":{{"home":1,"regions":[{{"id":1,"nodes":[{node},{retry}]}}]}}"#)
            } else if matches!(
                path,
                Path::FailedRegion
                    | Path::LocalFailedRegion
                    | Path::RemoteFailedRegion
                    | Path::DisconnectInitiator
                    | Path::DisconnectPublisher
                    | Path::DelayedPublisher
            ) {
                // A whole primary region with an untrusted certificate must be
                // skipped without relaxing either pin or announcing a new home.
                let reject_primary = match path {
                    Path::LocalFailedRegion => !serving,
                    Path::RemoteFailedRegion => serving,
                    Path::DisconnectInitiator
                    | Path::DisconnectPublisher
                    | Path::DelayedPublisher => false,
                    _ => true,
                };
                let primary = if reject_primary {
                    node.replace(
                        &std::env::var("CORDUIT_DERP_PIN").unwrap(),
                        &"00".repeat(32),
                    )
                } else {
                    node
                };
                let second = relay_node("CORDUIT_DERP_SECOND", "CORDUIT_DERP_SECOND_PIN", None);
                format!(
                    r#", "derp":{{"home":1,"regions":[{{"id":1,"nodes":[{primary}]}},{{"id":2,"nodes":[{second}]}}]}}"#
                )
            } else if cross {
                let second = relay_node("CORDUIT_DERP_SECOND", "CORDUIT_DERP_SECOND_PIN", None);
                format!(
                    r#", "derp":{{"home":{local},"regions":[{{"id":1,"nodes":[{node}]}},{{"id":2,"nodes":[{second}]}}]}}"#
                )
            } else {
                format!(r#", "derp":{node}"#)
            }
        } else if path == Path::Turn && !serving {
            let endpoint: SocketAddr = std::env::var("CORDUIT_TURN_ENDPOINT")
                .unwrap()
                .parse()
                .unwrap();
            assert!(endpoint.ip().is_loopback());
            format!(
                r#", "turn":{{"server":"{endpoint}","username":"test","password":"interoperability"}}"#
            )
        } else {
            String::new()
        };
        config
            .options
            .insert("node-key".into(), Value::from(key::format_private(private)));
        config.options.insert("mesh".into(),nextjson::from_str(&format!(r#"{{"addresses":["100.64.0.{local}","fd01::{local}"],"peers":[{{"name":"host{remote}","key":"{}","addresses":["100.64.0.{remote}","fd01::{remote}"]{endpoints}{grants}}}]{listen}{relay}}}"#,key::format_node_public(&public))).unwrap());
        TailscaleOutbound::new(config).unwrap()
    };
    let server = create(&b, key::public_from_private(&a), 2, 1, true);
    let client = create(&a, key::public_from_private(&b), 1, 2, false);
    server
        .prepare_service(DialContext::current(), Arc::new(AtomicBool::new(true)))
        .unwrap();
    let Mode::Control(control) = &server.mode else {
        panic!()
    };
    let end = Instant::now() + WAIT;
    while control.link.lock().is_none() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    let accept = |gate| {
        let target = std::env::var("CORDUIT_DERP_ENDPOINT")
            .unwrap()
            .parse()
            .unwrap();
        relay::tests::Bridge::accept(gate, target, Instant::now() + WAIT)
    };
    let registered = |node: &TailscaleOutbound, region| {
        let end = Instant::now() + WAIT;
        loop {
            let status = node.mesh_status().unwrap();
            if let Some(link) = status
                .derp_regions
                .iter()
                .find(|r| r.id == region && r.state == "connected")
            {
                assert_eq!(link.connections, 1);
                break;
            }
            assert!(
                Instant::now() < end,
                "DERP registration timed out in region {region}"
            );
            thread::sleep(POLL);
        }
    };
    // A TCP accept is earlier than authenticated DERP registration. Establish
    // the intended primary before testing a cut to a live session. A separate
    // case below deliberately withholds the publisher's primary registration.
    let mut bridge = if interrupt {
        let start_client = || {
            registered(&server, 1);
            client.connect().unwrap();
        };
        let gate = gate.take().unwrap();
        let bridge = if publisher_loses_link {
            let bridge = accept(gate);
            start_client();
            bridge
        } else {
            start_client();
            accept(gate)
        };
        registered(&client, 1);
        Some(bridge)
    } else {
        if delayed || cross {
            // Cross-region routing requires a registered publisher in its
            // advertised home. Before that, fallback to region 1 is valid.
            registered(&server, 2);
        }
        None
    };
    let mut late_bridge = None;
    let echo = thread::spawn(move || {
        for _ in 0..if path == Path::RestartPeer { 3 } else { 2 } {
            let mut buf = [0; 128];
            let (n, source) = service.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"private-mesh");
            service.send_to(b"verified", source).unwrap();
        }
        if path == Path::Derp {
            let mut buf = [0; 1500];
            for index in 0..DERP_ECHOES {
                let (n, source) = service.recv_from(&mut buf).unwrap();
                assert_eq!(n, 1200);
                assert!(buf[..n].iter().all(|&byte| byte == index as u8));
                buf[..n].fill(!(index as u8));
                service.send_to(&buf[..n], source).unwrap();
            }
        }
    });
    for target in [
        TargetAddr::Domain("host2.mesh".into(), 8443),
        TargetAddr::Ip("[fd01::2]:8443".parse().unwrap()),
    ] {
        assert_eq!(
            client.relay_udp_packet(&target, b"private-mesh").unwrap(),
            b"verified"
        );
        if delayed && late_bridge.is_none() {
            let status = client.mesh_status().unwrap();
            assert_eq!(status.peers[0].selected_derp, Some(2));
            assert!(status.peers[0].session_valid);
            assert!(
                server
                    .mesh_status()
                    .unwrap()
                    .derp_regions
                    .iter()
                    .any(|r| r.id == 1 && r.connections == 0)
            );
            late_bridge = gate.take().map(accept);
            registered(&server, 1);
        }
        if let Some(connection) = bridge.take() {
            let status = client.mesh_status().unwrap();
            assert_eq!(status.peers[0].selected_derp, Some(1));
            assert!(status.peers[0].session_valid);
            assert_eq!(status.derp_regions.len(), 1);
            drop(connection);
            let end = Instant::now() + WAIT;
            loop {
                let (interrupted, observer) = if publisher_loses_link {
                    (&server, &client)
                } else {
                    (&client, &server)
                };
                let status = interrupted.mesh_status().unwrap();
                let (region, count) = if reconnect { (1, 2) } else { (2, 1) };
                if status
                    .derp_regions
                    .iter()
                    .any(|r| r.id == region && r.connections == count && r.state == "connected")
                    && observer
                        .mesh_status()
                        .unwrap()
                        .derp_regions
                        .iter()
                        .any(|r| r.id == 1 && r.peer_gone > 0)
                {
                    assert!(status.peers[0].session_valid);
                    break;
                }
                assert!(Instant::now() < end, "disconnect not observed on both ends");
                thread::sleep(POLL);
            }
        }
    }
    if let Some(listener) = tcp {
        duplex_service(&client, &listener);
    }
    if path == Path::Derp {
        // Cover the client stack, both WireGuard drivers and the service
        // sockets in addition to the region-only ordered batch test.
        let targets = [
            TargetAddr::Ip((REMOTE, 8443).into()),
            TargetAddr::Ip("[fd01::2]:8443".parse().unwrap()),
        ];
        let mut samples = [0; DERP_ECHOES];
        for (i, sample) in samples.iter_mut().enumerate() {
            let start = Instant::now();
            let response = client
                .relay_udp_packet(&targets[i % 2], &[i as u8; 1200])
                .unwrap();
            *sample = start.elapsed().as_nanos();
            assert_eq!(response, [!(i as u8); 1200]);
        }
        for node in [&client, &server] {
            let status = node.mesh_status().unwrap();
            let region = &status.derp_regions[0];
            assert_eq!(region.connections, 1);
            assert_eq!(region.send_drops, 0);
            assert_eq!(region.receive_drops, 0);
            assert_eq!(status.peers[0].selected_derp, Some(1));
            assert!(status.peers[0].direct_endpoint.is_none());
        }
        println!("mesh_derp_echo bytes=1200 round_trip_ns={samples:?}");
    }
    if path == Path::RestartPeer {
        server.disconnect().unwrap();
        let end = Instant::now() + WAIT;
        while !client
            .mesh_status()
            .unwrap()
            .derp_regions
            .iter()
            .any(|r| r.peer_gone > 0)
        {
            assert!(Instant::now() < end, "no PeerGone after endpoint shutdown");
            thread::sleep(Duration::from_millis(10));
        }
        // The region remains up, but the restarted peer no longer has the
        // old WireGuard keys. The first new payload must survive rekeying.
        assert!(client.mesh_status().unwrap().peers[0].session_valid);
        server
            .prepare_service(DialContext::current(), Arc::new(AtomicBool::new(true)))
            .unwrap();
        while !server
            .mesh_status()
            .is_ok_and(|s| s.derp_regions.iter().any(|r| r.state == "connected"))
        {
            assert!(Instant::now() < end, "server did not reconnect");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            client
                .relay_udp_packet(
                    &TargetAddr::Domain("host2.mesh".into(), 8443),
                    b"private-mesh"
                )
                .unwrap(),
            b"verified"
        );
    }
    echo.join().unwrap();
    let status = client.mesh_status().unwrap();
    assert_eq!(
        status.public_key,
        key::format_node_public(&key::public_from_private(&a))
    );
    assert_eq!(status.peers.len(), 1);
    let peer = &status.peers[0];
    assert_eq!(peer.name, "host2.mesh");
    assert!(peer.session_valid);
    if cross {
        let status = server.mesh_status().unwrap();
        assert_eq!(status.peers[0].selected_derp, Some(2));
        assert!(status.peers[0].session_valid);
    }
    assert_eq!(
        peer.selected_derp,
        match path {
            Path::CrossRegion
            | Path::FailedRegion
            | Path::LocalFailedRegion
            | Path::DisconnectInitiator
            | Path::DisconnectPublisher
            | Path::DelayedPublisher
            | Path::RemoteFailedRegion => Some(2),
            Path::Derp
            | Path::RestartPeer
            | Path::ReconnectInitiator
            | Path::ReconnectPublisher => Some(1),
            _ => None,
        }
    );
    if matches!(
        path,
        Path::RemoteFailedRegion
            | Path::LocalFailedRegion
            | Path::DisconnectInitiator
            | Path::DisconnectPublisher
            | Path::DelayedPublisher
    ) {
        let healthy_server =
            (!matches!(path, Path::RemoteFailedRegion | Path::DisconnectPublisher))
                .then(|| server.mesh_status().unwrap());
        let status = healthy_server.as_ref().unwrap_or(&status);
        assert_eq!(status.peers[0].selected_derp, Some(2));
        assert!(
            status
                .derp_regions
                .iter()
                .any(|r| r.id == 1 && r.state == "connected")
        );
        assert!(
            status
                .derp_regions
                .iter()
                .any(|r| r.id == 2 && r.state == "connected")
        );
    }
    assert_eq!(status.turn_ready, path == Path::Turn);
    assert_eq!(status.turn_relay.is_some(), path == Path::Turn);
    assert_eq!(peer.direct_endpoint.is_some(), path == Path::Direct);
    assert!(
        !nextjson::to_string(&status)
            .unwrap()
            .contains(&key::format_private(&a))
    );
    assert!(
        client
            .relay_udp_packet(&TargetAddr::Domain("unknown.mesh".into(), 8443), b"deny")
            .is_err()
    );
    client.disconnect().unwrap();
    assert!(client.mesh_status().is_err());
    server.disconnect().unwrap();
    assert!(control.link.lock().is_none());
}

#[test]
fn private_mesh_two_devices_direct_dual_stack() {
    private_pair(Path::Direct);
}

#[test]
#[ignore = "requires isolated UDP TURN server on CORDUIT_TURN_ENDPOINT"]
fn private_mesh_two_devices_turn_dual_stack() {
    private_pair(Path::Turn);
}

#[test]
#[ignore = "requires isolated Tailscale derpserver with certificate pin"]
fn private_mesh_two_devices_derp_dual_stack() {
    private_pair(Path::Derp);
}

#[test]
#[ignore = "requires isolated Tailscale derpserver with certificate pin"]
fn private_mesh_derp_peer_restart_rekeys_before_first_new_datagram() {
    private_pair(Path::RestartPeer);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_two_devices_derp_cross_region() {
    private_pair(Path::CrossRegion);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_two_devices_derp_failed_home_region() {
    private_pair(Path::FailedRegion);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_only_remote_loses_home_region() {
    private_pair(Path::RemoteFailedRegion);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_only_initiator_loses_home_region() {
    private_pair(Path::LocalFailedRegion);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_first_datagram_after_live_initiator_disconnect() {
    private_pair(Path::DisconnectInitiator);
}

#[test]
#[ignore = "requires an isolated pinned Tailscale derpserver"]
fn private_mesh_derp_first_datagram_after_same_region_reconnect() {
    private_pair(Path::ReconnectInitiator);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_first_datagram_after_live_publisher_disconnect() {
    private_pair(Path::DisconnectPublisher);
}

#[test]
#[ignore = "requires two independent pinned Tailscale derpserver instances"]
fn private_mesh_derp_first_datagram_while_publisher_primary_is_registering() {
    private_pair(Path::DelayedPublisher);
}

#[test]
#[ignore = "requires an isolated pinned Tailscale derpserver"]
fn private_mesh_derp_first_datagram_after_same_region_publisher_reconnect() {
    private_pair(Path::ReconnectPublisher);
}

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
    assert!(retained.as_tailscale().is_some());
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
