//! Real peer checks for the profile importer and the UDP submission contract.
#![cfg(feature = "std")]

use corduit::engine::config::UdpDelivery;
use corduit::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use corduit::engine::{Config, Corduit};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);

#[path = "../src/engine/outbound/test_peer.rs"]
mod test_peer;

fn reserve_tcp_udp() -> (u16, (TcpListener, UdpSocket)) {
    // TCP and UDP have independent port allocations. A TCP-only reservation
    // can collide with the UDP origin or a peer's previous association.
    for _ in 0..32 {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        match TcpListener::bind(addr) {
            Ok(tcp) => return (addr.port(), (tcp, udp)),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                ) => {}
            Err(error) => panic!("Cannot reserve TCP port at {addr}: {error}"),
        }
    }
    panic!("Could not reserve a loopback port for both TCP and UDP");
}

fn check_tcp(proxy: &dyn OutboundProxy, http: &TcpListener, chained: bool) {
    probe_tcp(proxy, http, chained, WAIT).unwrap();
}

fn probe_tcp(
    proxy: &dyn OutboundProxy,
    http: &TcpListener,
    chained: bool,
    timeout: Duration,
) -> Result<(), corduit::engine::Error> {
    let addr = http.local_addr().unwrap();
    http.set_nonblocking(true).unwrap();
    let host = if chained {
        "probe.invalid:80".to_string()
    } else {
        addr.to_string()
    };
    thread::scope(|scope| {
        let probe =
            scope.spawn(|| proxy.test_http_latency(&format!("http://{host}/probe"), timeout));
        let deadline = Instant::now() + timeout;
        let mut connection = loop {
            match http.accept() {
                Ok((io, _)) => break io,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if probe.is_finished() || Instant::now() >= deadline {
                        return match probe.join().unwrap() {
                            Err(error) => Err(error),
                            Ok(_) => {
                                panic!("HTTP probe succeeded without reaching the expected origin")
                            }
                        };
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("origin accept failed: {e}"),
            }
        };
        connection.set_nonblocking(false).unwrap();
        connection.set_read_timeout(Some(timeout)).unwrap();
        connection.set_write_timeout(Some(timeout)).unwrap();
        if chained {
            let expected = format!(
                "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\n\r\n"
            );
            let mut head = vec![0; expected.len()];
            connection.read_exact(&mut head).unwrap();
            assert_eq!(head, expected.as_bytes());
            connection.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        }
        let request = format!("GET /probe HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let mut bytes = vec![0; request.len()];
        connection.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, request.as_bytes());
        connection
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
        drop(connection);
        probe.join().unwrap().map(drop)
    })
}

fn check_udp(proxy: &dyn OutboundProxy, udp: &UdpSocket, target: TargetAddr) {
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |source, payload| {
        let _ = tx.send((source.clone(), payload.to_vec()));
    });
    let replies = 2;
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut previous = None;
            for seq in [1, 2] {
                let mut packet = [0; 64];
                let (n, peer) = udp.recv_from(&mut packet).unwrap();
                assert_eq!(&packet[..n], &[seq]);
                if let Some(last) = previous.replace(peer) {
                    assert_eq!(peer, last, "the UDP mapping changed between submissions");
                }
                for part in 0..replies {
                    udp.send_to(&[seq, part], peer).unwrap();
                }
            }
        });
        for seq in [1, 2] {
            proxy.udp_submit(&target, &[seq], &sink).unwrap();
            for part in 0..replies {
                let (source, payload) = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(source, target);
                assert_eq!(payload, [seq, part]);
            }
        }
    });
}

fn check_isolated_datagrams(proxy: &dyn OutboundProxy, udp: UdpSocket) {
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let target = TargetAddr::Ip(udp.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let sinks = [0, 1].map(|id| {
        let tx = tx.clone();
        UdpReplySink::new(move |addr, bytes| {
            let _ = tx.send((id, addr.clone(), bytes.to_vec()));
        })
    });
    let mut peers = Vec::new();
    for (id, sink) in sinks.iter().enumerate() {
        proxy.udp_submit(&target, &[id as u8], sink).unwrap();
        let mut bytes = [0; 8];
        let (size, peer) = udp.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], &[id as u8]);
        peers.push(peer);
    }
    assert_ne!(peers[0], peers[1]);
    for (id, part) in [(1, 1), (0, 1), (0, 2), (1, 2)] {
        udp.send_to(&[part], peers[id]).unwrap();
        assert_eq!(
            rx.recv_timeout(WAIT).unwrap(),
            (id, target.clone(), vec![part])
        );
    }
    thread::scope(|scope| {
        scope.spawn(|| {
            for seq in [8, 9] {
                let mut bytes = [0; 8];
                let (size, peer) = udp.recv_from(&mut bytes).unwrap();
                assert_eq!(&bytes[..size], &[seq]);
                assert!(!peers.contains(&peer));
                udp.send_to(&[seq], peer).unwrap();
                udp.send_to(&[42], peer).unwrap();
            }
        });
        for seq in [8, 9] {
            assert_eq!(proxy.relay_udp_packet(&target, &[seq]).unwrap(), [seq]);
        }
    });
    udp.send_to(&[7], peers[0]).unwrap();
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), (0, target, vec![7]));
}

fn check_peer(inbound: &str, outbound: &str, expected: UdpDelivery) {
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp_port = http.local_addr().unwrap().port();
    let udp_port = udp.local_addr().unwrap().port();
    let (port, reservation) = reserve_tcp_udp();
    let inbound = format!(r#"{inbound},"listen":"127.0.0.1","listen_port":{port}"#);
    let dual_stack = outbound.starts_with("type: vmess,")
        || outbound.contains("2022-blake3-")
        || outbound.contains("udp-over-tcp: true");
    let udp6 = dual_stack.then(|| UdpSocket::bind("[::1]:0").unwrap());
    let settings = match &udp6 {
        Some(socket) => test_peer::addressed_settings(
            &inbound,
            tcp_port,
            udp_port,
            socket.local_addr().unwrap().port(),
        ),
        None => test_peer::loopback_settings(&inbound, tcp_port, udp_port, false),
    };
    let profile = Config::import_yaml(&format!(
        "proxies:\n  - {{name: peer, server: 127.0.0.1, port: {port}, udp: true, {outbound}}}\n  - {{name: exit, type: http, server: 127.0.0.1, port: {tcp_port}}}\nproxy-groups:\n  - {{name: chain, type: relay, proxies: [peer, exit]}}\nrules: ['MATCH,peer']"
    )).unwrap();
    let index = profile
        .config
        .outbounds
        .iter()
        .position(|o| o.tag == "peer")
        .unwrap();
    let caps = profile
        .config
        .endpoint_capabilities()
        .nth(profile.config.inbounds.len() + index)
        .unwrap();
    assert!(caps.tcp);
    assert_eq!(caps.udp, expected);
    let engine = Corduit::from_profile(profile).unwrap();
    let proxy = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("peer")
        .unwrap();
    assert!(proxy.supports_udp());
    drop(reservation);
    let _peer = test_peer::temporary(settings);
    let _diagnostics = test_peer::Diagnostics(_peer.1.path());
    check_tcp(&*proxy, &http, false);
    let chain = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("chain")
        .unwrap();
    check_tcp(&*chain, &http, true);
    check_udp(&*proxy, &udp, TargetAddr::Ip(udp.local_addr().unwrap()));
    if let Some(udp6) = udp6 {
        check_udp(&*proxy, &udp6, TargetAddr::Ip(udp6.local_addr().unwrap()));
        for (socket, name) in [(&udp, "v4.test"), (&udp6, "v6.test")] {
            let target = TargetAddr::Domain(name.into(), socket.local_addr().unwrap().port());
            if outbound.contains("packet-encoding: packetaddr") {
                assert!(!proxy.accepts_udp_domain(false));
                let sink = UdpReplySink::new(|_, _| panic!("PacketAddr sent a domain"));
                assert!(proxy.udp_submit(&target, b"no", &sink).is_err());
            } else {
                assert!(proxy.accepts_udp_domain(false));
                check_udp(&*proxy, socket, target);
            }
        }
        check_isolated_datagrams(&*proxy, udp);
    }
}

#[test]
#[ignore = "requires CORDUIT_GOST pointing to GOST v3.3.3"]
fn gost_v1_external_peer() {
    let binary = std::fs::canonicalize(std::env::var_os("CORDUIT_GOST").unwrap()).unwrap();
    for (bind, immediate) in [
        ("127.0.0.1:0", false),
        ("127.0.0.1:0", true),
        ("[::1]:0", false),
        ("[::1]:0", true),
    ] {
        let reservation = TcpListener::bind(bind).unwrap();
        let endpoint = reservation.local_addr().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut key = [0; 16];
        getrandom::fill(&mut key).unwrap();
        let password = format!("p{:032x}", u128::from_ne_bytes(key));
        let listen = format!("relay://corduit:{password}@{endpoint}?nodelay={immediate}");
        drop(reservation);
        let mut server = test_peer::Peer(
            Command::new(&binary)
                .args(["-L", &listen])
                .current_dir(directory.path())
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + WAIT;
        loop {
            assert!(server.0.try_wait().unwrap().is_none(), "GOST exited");
            if TcpStream::connect_timeout(&endpoint, Duration::from_millis(100)).is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "GOST failed to listen at {endpoint}"
            );
            thread::sleep(Duration::from_millis(20));
        }

        let ip = endpoint.ip();
        let port = endpoint.port();
        let profile = Config::import_yaml(&format!(
            "proxies:\n  - {{name: eager, type: gost-relay, server: '{ip}', port: {port}, username: corduit, password: {password}, nodelay: true}}\n  - {{name: deferred, type: gost-relay, server: '{ip}', port: {port}, username: corduit, password: {password}, nodelay: false}}\n  - {{name: denied, type: gost-relay, server: '{ip}', port: {port}, username: corduit, password: incorrect, nodelay: true}}"
        )).unwrap();
        let corduit = Corduit::from_profile(profile).unwrap();
        let manager = corduit.proxy_manager();
        let manager = manager.outbound_manager();
        let denied = manager.get_proxy("denied").unwrap();
        let origin = TcpListener::bind(bind).unwrap();
        let url = format!("http://{}/probe", origin.local_addr().unwrap());
        let error = denied.test_http_latency(&url, WAIT).unwrap_err();
        assert!(error.to_string().contains("GOST"), "{error}");
        origin.set_nonblocking(true).unwrap();
        assert_eq!(origin.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

        // A default peer can hold success until the first downstream payload.
        // Eager dials require the peer to send status before application data.
        let modes: &[&str] = if immediate {
            &["eager", "deferred"]
        } else {
            &["deferred"]
        };
        for &tag in modes {
            let proxy = manager.get_proxy(tag).unwrap();
            for origin in ["127.0.0.1:0", "[::1]:0"] {
                check_tcp(&*proxy, &TcpListener::bind(origin).unwrap(), false);
                let udp = UdpSocket::bind(origin).unwrap();
                check_udp(&*proxy, &udp, TargetAddr::Ip(udp.local_addr().unwrap()));
                check_isolated_datagrams(&*proxy, udp);
            }
            proxy.disconnect().unwrap();
        }
    }
}

#[test]
#[ignore = "requires a loopback Mieru v3 server allowing TCP and UDP to loopback origins"]
fn mieru_v3_loopback() {
    let port: u16 = std::env::var("CORDUIT_MIERU_PORT")
        .unwrap()
        .parse()
        .unwrap();
    check_mieru(
        port,
        &std::env::var("CORDUIT_MIERU_USER").unwrap(),
        &std::env::var("CORDUIT_MIERU_PASSWORD").unwrap(),
        std::env::var("CORDUIT_MIERU_LOW_ENTROPY")
            .ok()
            .map(|mode| mode.parse().unwrap()),
    );
}

#[test]
#[ignore = "build tests/fixtures/mieru and set CORDUIT_MIERU_PEER"]
fn mieru_v3_upstream_record_modes() {
    use std::io::{BufRead, BufReader};
    let exe = std::env::var_os("CORDUIT_MIERU_PEER").unwrap();
    for (client, server) in [
        (None, "OFF"),
        (Some(32), "56"),
        (Some(40), "48"),
        (Some(48), "40"),
        (Some(56), "32"),
    ] {
        eprintln!("Mieru TCP client {client:?}, server {server}");
        let mut peer = test_peer::Peer(
            Command::new(&exe)
                .arg(server)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut ready = String::new();
        BufReader::new(peer.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let (port, password) = ready.trim().split_once(' ').expect("mita startup");
        check_mieru(port.parse().unwrap(), "corduit", password, client);
        drop(peer.0.stdin.take());
        assert!(peer.0.wait().unwrap().success());
    }
}

fn check_mieru(port: u16, user: &str, secret: &str, mode: Option<u8>) {
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = http.local_addr().unwrap().port();
    let username = nextjson::to_string(&user).unwrap();
    let password = nextjson::to_string(&secret).unwrap();
    let low_entropy = mode.map_or_else(String::new, |mode| {
        assert!(matches!(mode, 32 | 40 | 48 | 56));
        format!(r#", "low-entropy-mode":{mode}, "low-entropy-rotation":-7"#)
    });
    let profile = Config::import_json(&format!(
        r#"{{"proxies":[
            {{"name":"peer","type":"mieru","server":"127.0.0.1","port":{port},
              "username":{username},"password":{password}{low_entropy}}},
            {{"name":"exit","type":"http","server":"127.0.0.1","port":{tcp_port}}}],
            "proxy-groups":[{{"name":"chain","type":"relay","proxies":["peer","exit"]}}],
            "rules":["MATCH,peer"]}}"#
    ))
    .unwrap();
    let engine = Corduit::from_profile(profile).unwrap();
    let proxies = engine.proxy_manager();
    let manager = proxies.outbound_manager();
    let proxy = manager.get_proxy("peer").unwrap();
    check_tcp(&*proxy, &http, false);
    check_tcp(&*manager.get_proxy("chain").unwrap(), &http, true);
    // Cross the largest possible low-entropy record boundary and check data
    // after a partial second record in both directions.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tunnel = proxy
        .tcp_dialer()
        .unwrap()
        .dial_tcp(
            &corduit::common::CancellationToken::new(),
            &TargetAddr::Ip(origin.local_addr().unwrap()),
        )
        .unwrap();
    tunnel.set_read_timeout(Some(WAIT)).unwrap();
    tunnel.set_write_timeout(Some(WAIT)).unwrap();
    let mut peer = test_peer::accept(&origin, WAIT);
    let payload: Vec<_> = (0..33_013).map(|i| (i % 251) as u8).collect();
    tunnel.write_all(&payload).unwrap();
    let mut echo = vec![0; payload.len()];
    peer.read_exact(&mut echo).unwrap();
    assert!(echo == payload);
    peer.write_all(&echo).unwrap();
    tunnel.read_exact(&mut echo).unwrap();
    assert!(echo == payload);
    drop(tunnel);
    for addr in ["127.0.0.1:0", "[::1]:0"] {
        let udp = UdpSocket::bind(addr).unwrap();
        check_udp(&*proxy, &udp, TargetAddr::Ip(udp.local_addr().unwrap()));
        check_isolated_datagrams(&*proxy, udp);
    }
    proxy.disconnect().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires CORDUIT_SUDOKU and a disposable Linux network namespace"]
fn sudoku_official_socks5_bridge() {
    let executable = std::fs::canonicalize(std::env::var_os("CORDUIT_SUDOKU").unwrap()).unwrap();
    let work = tempfile::tempdir().unwrap();
    let keys = Command::new(&executable).arg("-keygen").output().unwrap();
    assert!(keys.status.success(), "Sudoku key generation failed");
    let key_output = [keys.stdout, keys.stderr].concat();
    let key_output = std::str::from_utf8(&key_output).unwrap();
    let key = |label| {
        let value = key_output
            .lines()
            .find_map(|line| line.split_once(label))
            .map(|(_, key)| key.trim())
            .expect("expected Sudoku key output");
        assert!(!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
        value
    };
    let public = key("Master Public Key:");
    let private = key("Available Private Key:");
    let (server_port, server_reservation) = reserve_tcp_udp();
    let (client_port, client_reservation) = reserve_tcp_udp();
    let launch = |file, config: String, port| {
        std::fs::write(work.path().join(file), config).unwrap();
        let mut peer = test_peer::Peer(
            Command::new(&executable)
                .args(["-c", file])
                .current_dir(work.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let until = Instant::now() + WAIT;
        loop {
            assert!(
                peer.0.try_wait().unwrap().is_none(),
                "Sudoku exited starting {file}"
            );
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return peer;
            }
            assert!(Instant::now() < until, "Sudoku did not start {file}");
            thread::sleep(Duration::from_millis(10));
        }
    };
    let common = r#""transport":"tcp","aead":"chacha20-poly1305","ascii":"prefer_entropy",
        "padding_min":5,"padding_max":15,"multiplex":"off",
        "httpmask":{"disable":true}"#;
    drop(server_reservation);
    let server = launch(
        "server.json",
        format!(
            r#"{{"mode":"server","local_port":{server_port},"key":"{public}",
        "suspicious_action":"silent",{common}}}"#
        ),
        server_port,
    );
    drop(client_reservation);
    let _client = launch(
        "client.json",
        format!(
            r#"{{"mode":"client","local_port":{client_port},"key":"{private}",
        "server_address":"127.0.0.1:{server_port}","rule_urls":["global"],{common}}}"#
        ),
        client_port,
    );
    let profile = Config::import_yaml(&format!(
        "proxies: [{{name: sudoku, type: socks5, server: 127.0.0.1, port: {client_port}, udp: true}}]\n\
         rules: ['MATCH,sudoku']"
    )).unwrap();
    let engine = Corduit::from_profile(profile).unwrap();
    let proxy = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("sudoku")
        .unwrap();
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    check_tcp(&*proxy, &http, false);
    let target = TargetAddr::Ip(http.local_addr().unwrap());
    let cancel = corduit::common::CancellationToken::new();
    let mut stream = proxy
        .tcp_dialer()
        .unwrap()
        .dial_tcp(&cancel, &target)
        .unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let mut origin = test_peer::accept(&http, WAIT);
    let payload: Vec<_> = (0..33_013).map(|i| (i % 251) as u8).collect();
    let mut received = vec![0; payload.len()];
    stream.write_all(&payload).unwrap();
    stream.finish_write().unwrap();
    origin.read_exact(&mut received).unwrap();
    assert!(received == payload);
    assert_eq!(origin.read(&mut [0]).unwrap(), 0);
    origin.write_all(&received).unwrap();
    origin.shutdown(std::net::Shutdown::Write).unwrap();
    received.clear();
    stream.read_to_end(&mut received).unwrap();
    assert!(received == payload);
    for addr in ["127.0.0.1:0", "[::1]:0"] {
        let udp = UdpSocket::bind(addr).unwrap();
        check_udp(&*proxy, &udp, TargetAddr::Ip(udp.local_addr().unwrap()));
        check_isolated_datagrams(&*proxy, udp);
    }
    drop(server);
    assert!(probe_tcp(&*proxy, &http, false, Duration::from_secs(1)).is_err());
    proxy.disconnect().unwrap();
}

fn check_clash_client(binary: &str, args: &[&str], uot: Option<u8>) {
    eprintln!("Testing {binary}, UoT version {uot:?}");
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp6 = UdpSocket::bind("[::1]:0").unwrap();
    let (socks_port, socks_reservation) = reserve_tcp_udp();
    let (inbound_port, ss_reservation) = reserve_tcp_udp();
    let mut key = [0; 16];
    getrandom::fill(&mut key).unwrap();
    let password = format!("p{:032x}", u128::from_ne_bytes(key));
    let listener = Corduit::from_profile(
        Config::import_yaml(&format!(
            "inbounds: [{{tag: ss-in, type: shadowsocks, listen: 127.0.0.1, port: {inbound_port}, cipher: aes-128-gcm, password: {password}, udp: true}}]\n\
             outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]\n\
             rules:\n  - {{type: ip-cidr, payload: 127.0.0.1/32, outbound: DIRECT, no-resolve: true}}\n  - {{type: ip-cidr, payload: '::1/128', outbound: DIRECT, no-resolve: true}}\n  - {{type: match, outbound: REJECT}}"
        ))
        .unwrap(),
    )
    .unwrap();
    drop(ss_reservation);
    listener.start().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let extra = uot.map_or_else(String::new, |version| {
        format!(", udp-over-tcp: true, udp-over-tcp-version: {version}")
    });
    std::fs::write(
        dir.path().join("config.yaml"),
        format!(
            "socks-port: {socks_port}\n\
             allow-lan: false\n\
             bind-address: 127.0.0.1\n\
             ipv6: true\n\
             mode: rule\n\
             log-level: warning\n\
             dns: {{enable: false}}\n\
             tun: {{enable: false}}\n\
             geo-auto-update: false\n\
             proxies: [{{name: edge, type: ss, server: 127.0.0.1, port: {inbound_port}, cipher: aes-128-gcm, password: {password}, udp: true{extra}}}]\n\
             rules: ['IP-CIDR,127.0.0.1/32,edge,no-resolve', 'IP-CIDR6,::1/128,edge,no-resolve', 'MATCH,REJECT']"
        ),
    )
    .unwrap();
    let executable = std::fs::canonicalize(std::env::var_os(binary).expect(binary)).unwrap();
    drop(socks_reservation);
    let mut peer = test_peer::Peer(
        Command::new(executable)
            .current_dir(dir.path())
            .args(args)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let client = Corduit::from_profile(
        Config::import_yaml(&format!(
            "proxies: [{{name: peer, type: socks5, server: 127.0.0.1, port: {socks_port}, udp: true}}]"
        ))
        .unwrap(),
    )
    .unwrap();
    let proxy = client
        .proxy_manager()
        .outbound_manager()
        .get_proxy("peer")
        .unwrap();
    // mihomo binds the SOCKS port before its tunnel starts accepting work.
    // Probe a separate origin so a startup reset cannot consume a test case.
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(peer.0.try_wait().unwrap().is_none(), "{binary} exited");
        let ready = TcpListener::bind("127.0.0.1:0").unwrap();
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500));
        match probe_tcp(&*proxy, &ready, false, timeout) {
            Ok(()) => break,
            Err(error) if Instant::now() >= deadline => {
                panic!("{binary} did not forward a readiness request: {error}")
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
    check_tcp(&*proxy, &http, false);
    for origin in [udp4, udp6] {
        check_udp(
            &*proxy,
            &origin,
            TargetAddr::Ip(origin.local_addr().unwrap()),
        );
    }
    proxy.disconnect().unwrap();
    drop(peer);
    listener.stop().unwrap();
}

#[test]
#[ignore = "requires CORDUIT_MIHOMO"]
fn mihomo_shadowsocks_and_uot() {
    for uot in [None, Some(1), Some(2)] {
        check_clash_client("CORDUIT_MIHOMO", &["-d", ".", "-f", "config.yaml"], uot);
    }
}

#[test]
#[ignore = "requires CORDUIT_CONCORD"]
fn concord_shadowsocks() {
    check_clash_client(
        "CORDUIT_CONCORD",
        &["run", "-c", "config.yaml", "-d", "."],
        None,
    );
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn authenticated_socks5_tcp_and_udp() {
    check_peer(
        r#""type":"socks","users":[{"username":"user","password":"local-test"}]"#,
        "type: socks5, username: user, password: local-test",
        UdpDelivery::Association,
    );
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn authenticated_socks5_uot_versions() {
    for version in [1, 2] {
        check_peer(
            r#""type":"socks","users":[{"username":"user","password":"local-test"}]"#,
            &format!(
                "type: socks5, username: user, password: local-test, udp-over-tcp: true, udp-over-tcp-version: {version}"
            ),
            UdpDelivery::Association,
        );
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn socks5_ingress_uot_with_sing_box() {
    for (kind, version) in [("socks5", 1), ("socks5", 2), ("mixed", 1), ("mixed", 2)] {
        eprintln!("{kind} listener with UoT v{version}");
        let udp4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp6 = UdpSocket::bind("[::1]:0").unwrap();
        let ports = [
            udp4.local_addr().unwrap().port(),
            udp6.local_addr().unwrap().port(),
        ];
        let (port, inbound) = reserve_tcp_udp();
        let (front_port, front) = reserve_tcp_udp();
        let listener = Corduit::from_profile(Config::import_yaml(&format!(
            "general: {{ipv6: true, authentication: [{{username: tester, password: local-test}}]}}\n\
             inbounds: [{{type: {kind}, tag: edge, listen: 127.0.0.1, port: {port}}}]\n\
             outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]\n\
             rules:\n  - {{match: 'AND,((IN-NAME,edge),(IN-USER,tester),(NETWORK,UDP),(OR,((IP-CIDR,127.0.0.1/32),(IP-CIDR6,::1/128))))', action: direct}}\n  - {{type: match, outbound: REJECT}}"
        )).unwrap()).unwrap();
        drop(inbound);
        listener.start().unwrap();

        let settings = format!(
            r#"{{"log":{{"level":"info","output":"peer.log"}},
                "inbounds":[{{"type":"socks","listen":"127.0.0.1","listen_port":{front_port}}}],
                "outbounds":[{{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":{port},
                    "username":"tester","password":"local-test","udp_over_tcp":{{"enabled":true,"version":{version}}}}}],
                "route":{{"rules":[
                    {{"network":"udp","ip_cidr":["127.0.0.1/32","::1/128"],"port":[{},{}],"action":"route","outbound":"edge"}},
                    {{"action":"reject"}}]}}}}"#,
            ports[0], ports[1]
        );
        drop(front);
        let (peer, _directory) = test_peer::temporary(settings);

        let client = Corduit::from_profile(
            Config::import_yaml(&format!(
                "proxies: [{{name: front, type: socks5, server: 127.0.0.1, port: {front_port}}}]"
            ))
            .unwrap(),
        )
        .unwrap();
        let proxy = client
            .proxy_manager()
            .outbound_manager()
            .get_proxy("front")
            .unwrap();
        for socket in [&udp4, &udp6] {
            check_udp(
                &*proxy,
                socket,
                TargetAddr::Ip(socket.local_addr().unwrap()),
            );
        }
        check_isolated_datagrams(&*proxy, udp4);
        proxy.disconnect().unwrap();
        drop(peer);
        listener.stop().unwrap();
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn relay_uot_with_sing_box() {
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    for (kind, properties, inbound) in [
        (
            "socks5",
            "username: tester, password: local-test",
            r#""type":"socks","users":[{"username":"tester","password":"local-test"}]"#,
        ),
        (
            "ss",
            "cipher: aes-128-gcm, password: local-test",
            r#""type":"shadowsocks","method":"aes-128-gcm","password":"local-test""#,
        ),
        (
            "ss",
            "cipher: 2022-blake3-aes-128-gcm, password: 'AAECAwQFBgcICQoLDA0ODw=='",
            r#""type":"shadowsocks","method":"2022-blake3-aes-128-gcm","password":"AAECAwQFBgcICQoLDA0ODw==""#,
        ),
    ] {
        for version in [1, 2] {
            eprintln!(
                "{kind} relay exit ({}) with UoT v{version}",
                properties.split_once(',').unwrap().0
            );
            let udp4 = UdpSocket::bind("127.0.0.1:0").unwrap();
            let udp6 = UdpSocket::bind("[::1]:0").unwrap();
            let (exit_port, exit) = reserve_tcp_udp();
            let (entry_port, entry) = reserve_tcp_udp();
            let entry_engine = Corduit::from_profile(Config::import_yaml(&format!(
                "socks-port: {entry_port}\n\
                 dns: {{nameserver: [], hosts: {{exit.invalid: 127.0.0.1}}}}\n\
                 rules: ['AND,((DOMAIN,exit.invalid),(DST-PORT,{exit_port}),(NETWORK,tcp)),DIRECT', 'MATCH,REJECT']"
            )).unwrap()).unwrap();
            drop(entry);
            entry_engine.start().unwrap();
            let settings = test_peer::addressed_settings(
                &format!(r#"{inbound},"listen":"127.0.0.1","listen_port":{exit_port}"#),
                http.local_addr().unwrap().port(),
                udp4.local_addr().unwrap().port(),
                udp6.local_addr().unwrap().port(),
            );
            drop(exit);
            let (peer, _directory) = test_peer::temporary(settings);

            let profile = Config::import_yaml(&format!(
                "dns: {{nameserver: []}}\n\
                 proxies:\n  - {{name: entry, type: socks5, server: 127.0.0.1, port: {entry_port}, udp: false}}\n  - {{name: exit, type: {kind}, server: exit.invalid, port: {exit_port}, {properties}, udp-over-tcp: true, udp-over-tcp-version: {version}}}\n\
                 proxy-groups:\n  - {{name: path, type: relay, proxies: [entry, exit]}}\n\
                 rules: ['MATCH,path']"
            )).unwrap();
            let caps = profile
                .config
                .endpoint_capabilities()
                .find(|caps| caps.protocol == "relay")
                .unwrap();
            assert_eq!(caps.udp, UdpDelivery::Association);
            let client = Corduit::from_profile(profile).unwrap();
            let path = client
                .proxy_manager()
                .outbound_manager()
                .get_proxy("path")
                .unwrap();
            assert!(path.supports_udp());
            check_tcp(&*path, &http, false);
            for (socket, name) in [(&udp4, "v4.test"), (&udp6, "v6.test")] {
                let addr = socket.local_addr().unwrap();
                check_udp(&*path, socket, TargetAddr::Ip(addr));
                check_udp(&*path, socket, TargetAddr::Domain(name.into(), addr.port()));
            }
            check_isolated_datagrams(&*path, udp4);
            path.disconnect().unwrap();
            drop(peer);
            entry_engine.stop().unwrap();
        }
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn shadowsocks_tcp_and_udp() {
    check_peer(
        r#""type":"shadowsocks","method":"aes-128-gcm","password":"local-test""#,
        "type: ss, cipher: aes-128-gcm, password: local-test",
        UdpDelivery::Association,
    );
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn shadowsocks_2022_tcp_and_udp() {
    use courierust::courierust_crypto::base64;
    for (method, len, identity, uot) in [
        ("2022-blake3-aes-128-gcm", 16, false, 0),
        ("2022-blake3-aes-256-gcm", 32, false, 0),
        ("2022-blake3-chacha20-poly1305", 32, false, 0),
        ("2022-blake3-aes-128-gcm", 16, true, 0),
        ("2022-blake3-aes-256-gcm", 32, true, 0),
        ("2022-blake3-aes-128-gcm", 16, false, 1),
        ("2022-blake3-chacha20-poly1305", 32, false, 2),
    ] {
        eprintln!("{method} identity={identity} uot={uot}");
        let key = || {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).unwrap();
            base64::encode(&bytes[..len])
        };
        let user = key();
        let (password, users, client) = if identity {
            let server = key();
            (
                server.clone(),
                format!(r#", "users":[{{"name":"test","password":"{user}"}}]"#),
                format!("{server}:{user}"),
            )
        } else {
            (user.clone(), String::new(), user)
        };
        let extra = if uot == 0 {
            String::new()
        } else {
            format!(", udp-over-tcp: true, udp-over-tcp-version: {uot}")
        };
        check_peer(
            &format!(r#""type":"shadowsocks","method":"{method}","password":"{password}"{users}"#),
            &format!("type: ss, cipher: {method}, password: '{client}'{extra}"),
            UdpDelivery::Association,
        );
    }
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn vmess_tcp_and_udp() {
    for encoding in ["plain", "xudp", "packetaddr"] {
        eprintln!("VMess UDP encoding={encoding}");
        check_peer(
            r#""type":"vmess","users":[{"uuid":"5f717c6c-365f-48f3-b721-a30f114c8b47"}]"#,
            &format!(
                "type: vmess, uuid: 5f717c6c-365f-48f3-b721-a30f114c8b47, cipher: aes-128-gcm, alterId: 0, packet-encoding: {encoding}"
            ),
            UdpDelivery::Association,
        );
    }
}
