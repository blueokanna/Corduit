use super::*;
use crate::engine::{Config, outbound::test_peer::Peer};
use std::{
    io::BufRead,
    process::{Command, Stdio},
};

#[test]
fn option_contract() {
    let key = format!("01{}", "00".repeat(31));
    let parse = |args: &str| {
        Config::import_yaml(&format!(
            "proxies: [{{name: sdk, type: sudoku, server: localhost, port: 9999, {args}}}]"
        ))
    };
    let config = parse(&format!("key: '{key}', udp: false")).unwrap();
    let outbound = SudokuOutbound::new(config.config.outbounds[0].clone()).unwrap();
    assert!(matches!(outbound.options.mask, HttpMask::Raw));
    assert!(!outbound.options.packed_uplink);
    for option in ["packed-uplink", "packed_uplink"] {
        let profile = parse(&format!(
            "key: '{key}', {option}: true, enable-pure-downlink: true"
        ))
        .unwrap();
        let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
        let node = &profile.config.outbounds[0];
        assert_eq!(node.options["packed-uplink"].as_bool(), Some(true));
        let options = Options::parse(node).unwrap();
        assert!(options.packed_uplink && options.pure);
    }
    for option in [
        "http-mask: true",
        "httpmask: {mode: legacy}",
        "http_mask: {disable: false, multiplex: auto}",
    ] {
        let config = parse(&format!("key: '{key}', {option}")).unwrap();
        let options = Options::parse(&config.config.outbounds[0]).unwrap();
        assert!(matches!(&options.mask, HttpMask::Legacy(head)
            if head.starts_with(b"GET / HTTP/1.1\r\nHost: localhost:9999\r\n")));
    }
    assert!(!outbound.supports_udp());
    assert!(
        outbound
            .relay_udp_packet(&TargetAddr::Domain("example.org".into(), 53), b"test")
            .is_err()
    );
    for extra in [
        "aead: none",
        "packed-uplink: 'true'",
        "packed-uplink: 1",
        "packed-uplink: true, packed_uplink: false",
        "padding-min: 4, padding-max: 3",
        "padding-max: 101",
        "http-mask: {mode: poll, disable: true}",
        "http-mask: {mode: auto, host: 'host.test:65536'}",
        "http-mask: {mode: poll, multiplex: 'invalid'}",
        "http-mask: {mode: stream, disable: true}",
        "http-mask: {mode: stream, host: 'example.org:0'}",
        "http-mask: {mode: legacy, tls: true}",
        "http-mask: {mode: ws, disable: true}",
        "http-mask: {mode: ws, tls: 'true'}",
        "http-mask: {mode: ws, host: 'host.test:0'}",
        "http-mask: {mode: ws, host: 'host.test:65536'}",
        "http-mask: {mode: ws, host: 'host.test:+80'}",
        "http-mask: {mode: ws, host: '[host.test]:80'}",
        "http-mask: {mode: ws, host: 'https://host.test'}",
        "http-mask: {mode: ws, host: 'user@host.test'}",
        "http-mask: {mode: ws, host: \"host.test\\r\\nBad: header\"}",
        "http-mask: {path-root: 'a/b'}",
        "http-mask: {path-root: '..'}",
        "http-mask: {path-root: 'one', path_root: 'two'}",
        "http-mask: {path-root: \"x\\r\\nHost: bad\"}",
        "http-mask: {unknown: true}",
        "httpmask: true, http-mask: true",
        "http-mask: {multiplex: 'on'}",
        "multiplex: on",
        "ascii: bad",
        "transport: udp",
        "custom-table: invalid",
        "custom-tables: []",
        "custom-table: xpxvvpvv, custom-tables: [xpxvvpvv]",
    ] {
        assert!(parse(&format!("key: '{key}', {extra}")).is_err(), "{extra}");
    }
    for invalid in ["00".repeat(32), "ff".repeat(64), "malformed".into()] {
        assert!(parse(&format!("key: '{invalid}'")).is_err());
    }
}

#[test]
fn websocket_authority_and_tls_relay_position_are_checked_offline() {
    let key = format!("01{}", "00".repeat(31));
    for (override_name, tls, port, host, sni) in [
        ("edge.test:443", true, 443, "edge.test", Some("edge.test")),
        ("edge.test", false, 9999, "edge.test:9999", None),
        ("[2001:db8::1]:80", false, 80, "[2001:db8::1]", None),
        ("[::1]:8443", true, 8443, "[::1]:8443", Some("::1")),
    ] {
        let doc = format!(
            "proxies: [{{name: sdk, type: sudoku, server: 127.0.0.1, port: 9999, key: '{key}', http-mask: {{mode: ws, host: '{override_name}', tls: {tls}}}}}, {{name: s, type: socks5, server: localhost, port: 1080}}]"
        );
        let config = Config::import_yaml(&doc).unwrap();
        let out = SudokuOutbound::new(config.config.outbounds[0].clone()).unwrap();
        assert_eq!(out.server_addr(), Some(("127.0.0.1".into(), port)));
        assert_eq!(out.options.mask.tls_name(), sni);
        assert!(
            matches!(&out.options.mask, HttpMask::WebSocket { authority, path, .. } if authority == host && path == "/ws")
        );
        assert_eq!(
            matches!(
                out.tcp_hop(),
                Some(crate::engine::outbound::TcpHop::SudokuTls(_))
            ),
            tls
        );
        let chain = |order| {
            Config::import_yaml(&format!(
                "{doc}\nproxy-groups: [{{name: r, type: relay, proxies: [{order}]}}]\nrules: ['MATCH,r']"
            ))
        };
        chain("sdk,s").unwrap();
        assert_eq!(chain("s,sdk").is_ok(), !tls);
    }
}

#[test]
fn cancelling_a_pending_sudoku_reply_releases_the_socket() {
    for mask in [
        "false",
        "true",
        "{mode: ws}",
        "{mode: stream-one}",
        "{mode: poll}",
        "{mode: auto}",
        "{mode: stream}",
        "{mode: stream, tls: true, host: corduit.test}",
        "{mode: ws, tls: true, host: corduit.test}",
    ] {
        cancel_handshake(mask);
    }
}

fn cancel_handshake(mask: &str) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = format!("01{}", "00".repeat(31));
    let profile = Config::import_yaml(&format!(
        "proxies: [{{name: sdk, type: sudoku, server: 127.0.0.1, port: {port}, key: '{key}', http-mask: {mask}}}]"
    ))
    .unwrap();
    let client = SudokuOutbound::new(profile.config.outbounds[0].clone()).unwrap();
    let cancel = CancellationToken::new();
    let signal = cancel.clone();
    let peer = std::thread::spawn(move || {
        let mut io = crate::engine::outbound::test_peer::accept(&listener, Duration::from_secs(5));
        io.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        io.read_exact(&mut [0; 1]).unwrap();
        signal.cancel();
        let result = io::copy(&mut io, &mut io::sink());
        if let Err(error) = result {
            assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                ),
                "{error}"
            );
        }
    });
    let end = Instant::now() + Duration::from_secs(10);
    let error = client.open(&cancel, None, end).err().unwrap();
    assert!(error.to_string().contains("cancelled"), "{mask}: {error}");
    peer.join().unwrap();
    assert!(cancel.is_cancelled());
}

#[test]
fn http_masks_check_the_certificate_chain_and_override_name_before_fallback() {
    use crate::engine::outbound::{test_peer, test_tls};
    let key = format!("01{}", "00".repeat(31));
    for (mode, host, trust) in [
        ("ws", "corduit.test", false),
        ("ws", "unrelated.invalid", true),
        ("auto", "corduit.test", false),
        ("auto", "unrelated.invalid", true),
        ("stream-one", "unrelated.invalid", true),
        ("poll", "unrelated.invalid", true),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let profile = Config::import_yaml(&format!(
            "proxies: [{{name: sdk, type: sudoku, server: 127.0.0.1, port: {port}, key: '{key}', http-mask: {{mode: {mode}, tls: true, host: {host}}}}}]"
        )).unwrap();
        let mut proxy = SudokuOutbound::new(profile.config.outbounds[0].clone()).unwrap();
        if trust {
            proxy.tls.as_mut().unwrap().trust_fixture(test_tls::CERT);
        }
        let peer = std::thread::spawn(move || {
            let socket = test_peer::accept(&listener, Duration::from_secs(5));
            let _ = test_tls::acceptor(b"http/1.1").accept(&socket, &socket);
        });
        let result = proxy.open(
            &CancellationToken::new(),
            None,
            Instant::now() + Duration::from_secs(5),
        );
        peer.join().unwrap();
        assert!(matches!(result, Err(Error::Tls { .. })), "{mode} {host}");
    }
}

#[test]
fn auto_never_falls_back_after_a_download_certificate_error() {
    use crate::engine::outbound::{test_peer, test_tls};
    use crate::protocol::cert::CertificateAuthority;
    use courierust::courierust_io::{BufReader, Write as TlsWrite};
    use courierust::courierust_tls::{ServerConfig, TlsAcceptor, TlsVersion};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = format!("01{}", "00".repeat(31));
    let profile = Config::import_yaml(&format!(
        "proxies: [{{name: sdk, type: sudoku, server: 127.0.0.1, port: {port}, key: '{key}', http-mask: {{mode: auto, tls: true, host: corduit.test}}}}]"
    )).unwrap();
    let mut proxy = SudokuOutbound::new(profile.config.outbounds[0].clone()).unwrap();
    proxy.tls.as_mut().unwrap().trust_fixture(test_tls::CERT);
    let identity = CertificateAuthority::generate("Untrusted")
        .unwrap()
        .issue_server("corduit.test", &["corduit.test".into()], &[])
        .unwrap()
        .identity;
    let bad = TlsAcceptor::new(ServerConfig {
        identity,
        alpn: vec![b"http/1.1".to_vec()],
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        session_ticket_key: None,
        client_auth: None,
    });
    let peer = std::thread::spawn(move || {
        let timeout = Duration::from_secs(4);
        let good = test_tls::acceptor(b"http/1.1");
        let socket = test_peer::accept(&listener, timeout);
        let mut tls = good.accept(&socket, &socket).unwrap();
        let mut reader = BufReader::new(&mut tls, 4096);
        assert_eq!(
            reader.read_until(b'\n', 1024).unwrap(),
            b"GET /session HTTP/1.1\r\n"
        );
        while reader.read_until(b'\n', 1024).unwrap() != b"\r\n" {}
        let token = b"token=probe\ncap=upload-seq";
        tls.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                token.len()
            )
            .as_bytes(),
        )
        .unwrap();
        tls.write_all(token).unwrap();
        tls.flush().unwrap();
        let pull = test_peer::accept(&listener, timeout);
        assert!(bad.accept(&pull, &pull).is_err());
        // A valid third connection may only clean up the issued token.
        let close = test_peer::accept(&listener, timeout);
        let mut tls = good.accept(&close, &close).unwrap();
        let mut reader = BufReader::new(&mut tls, 4096);
        assert_eq!(
            reader.read_until(b'\n', 1024).unwrap(),
            b"POST /api/v1/upload?token=probe&close=1 HTTP/1.1\r\n"
        );
        while reader.read_until(b'\n', 1024).unwrap() != b"\r\n" {}
        tls.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        tls.flush().unwrap();
    });
    let result = proxy.open(
        &CancellationToken::new(),
        None,
        Instant::now() + Duration::from_secs(5),
    );
    peer.join().unwrap();
    assert!(matches!(result, Err(Error::Tls { .. })));
}

#[test]
#[ignore = "build tests/fixtures/sudoku and set CORDUIT_SUDOKU_PEER"]
fn native_sudoku_tcp_and_datagrams() {
    use crate::engine::outbound::test_tls;
    let exe = std::env::var_os("CORDUIT_SUDOKU_PEER").unwrap();
    let dir = tempfile::tempdir().unwrap();
    test_tls::write_fixture(dir.path());
    let classic = [
        ("chacha20-poly1305", "prefer_entropy", "packed", ""),
        ("aes-128-gcm", "prefer_ascii", "pure", ""),
        ("aes-128-gcm", "up_ascii_down_entropy", "packed", ""),
        ("chacha20-poly1305", "up_entropy_down_ascii", "pure", ""),
        ("chacha20-poly1305", "prefer_entropy", "pure", "xpxvvpvv"),
        ("aes-128-gcm", "prefer_entropy", "packed", "vpvxpxvv"),
        ("chacha20-poly1305", "prefer_ascii", "packed", ""),
        (
            "aes-128-gcm",
            "up_ascii_down_entropy",
            "packed",
            "xpxvvpvv,vpvxpxvv",
        ),
        (
            "chacha20-poly1305",
            "up_ascii_down_entropy",
            "pure",
            "xpxvvpvv,vpvxpxvv",
        ),
    ]
    .into_iter()
    .map(|(a, l, m, p)| (a, l, m, p, None))
    .chain([
        (
            "aes-128-gcm",
            "prefer_entropy",
            "packed",
            "",
            Some("stream-one"),
        ),
        (
            "chacha20-poly1305",
            "prefer_ascii",
            "pure",
            "",
            Some("stream-one-tls"),
        ),
        ("aes-128-gcm", "prefer_entropy", "packed", "", Some("poll")),
        (
            "chacha20-poly1305",
            "prefer_ascii",
            "pure",
            "",
            Some("poll-tls"),
        ),
        ("aes-128-gcm", "prefer_entropy", "packed", "", Some("auto")),
        (
            "aes-128-gcm",
            "prefer_entropy",
            "packed",
            "",
            Some("auto-pull-fallback"),
        ),
        (
            "aes-128-gcm",
            "prefer_entropy",
            "packed",
            "",
            Some("stream-h2-tls"),
        ),
        (
            "chacha20-poly1305",
            "prefer_ascii",
            "pure",
            "",
            Some("poll-h2-tls"),
        ),
        (
            "chacha20-poly1305",
            "prefer_ascii",
            "pure",
            "",
            Some("auto-fallback-tls"),
        ),
        (
            "aes-128-gcm",
            "prefer_entropy",
            "packed",
            "",
            Some("stream"),
        ),
        (
            "chacha20-poly1305",
            "prefer_ascii",
            "pure",
            "",
            Some("stream-tls"),
        ),
        ("aes-128-gcm", "prefer_entropy", "packed", "", Some("ws")),
        (
            "chacha20-poly1305",
            "up_ascii_down_entropy",
            "pure",
            "vpvxpxvv",
            Some("wss"),
        ),
    ]);
    // Upstream links only describe the downlink. Exercise the additional
    // local uplink selection on both imported links and ordinary profiles.
    let packed = [
        (
            ("chacha20-poly1305", "prefer_entropy", "packed", "", None),
            (0u8, 0u8),
        ),
        (
            ("aes-128-gcm", "prefer_ascii", "packed", "", None),
            (100, 100),
        ),
        (
            (
                "aes-128-gcm",
                "up_entropy_down_ascii",
                "pure",
                "xpxvvpvv",
                None,
            ),
            (5, 15),
        ),
        (
            (
                "chacha20-poly1305",
                "up_ascii_down_entropy",
                "pure",
                "xpxvvpvv,vpvxpxvv",
                None,
            ),
            (0, 100),
        ),
        (
            (
                "aes-128-gcm",
                "prefer_entropy",
                "packed",
                "vpvxpxvv",
                Some("wss"),
            ),
            (100, 100),
        ),
        (
            (
                "chacha20-poly1305",
                "prefer_ascii",
                "pure",
                "",
                Some("stream-one-tls"),
            ),
            (5, 15),
        ),
        (
            (
                "aes-128-gcm",
                "prefer_entropy",
                "packed",
                "",
                Some("stream-h2-tls"),
            ),
            (0, 0),
        ),
        (
            (
                "chacha20-poly1305",
                "up_entropy_down_ascii",
                "packed",
                "vvvvppxx",
                Some("poll"),
            ),
            (10, 20),
        ),
    ];
    let ascii = ("aes-128-gcm", "prefer_ascii", "pure", "", None);
    for ((aead, layout, mode, pattern, transport), packed_up, rate) in classic
        .map(|case| (case, false, None))
        .chain([0, 100].map(|percent| (ascii, false, Some((percent, percent)))))
        .chain(
            packed
                .into_iter()
                .map(|(case, rate)| (case, true, Some(rate))),
        )
    {
        let use_link = mode == "packed" || layout == "prefer_ascii" || transport.is_some();
        let legacy = mode == "packed" && layout == "prefer_ascii";
        let secure = transport.is_some_and(|mode| mode == "wss" || mode.ends_with("-tls"));
        let ws = matches!(transport, Some("ws" | "wss"));
        let single = matches!(transport, Some("stream-one" | "stream-one-tls"));
        let split = transport.is_some() && !ws && !single;
        let directions = if packed_up {
            format!("packed-up/{mode}")
        } else if let Some((percent, _)) = rate {
            format!("classic-{percent}/{mode}")
        } else {
            mode.to_owned()
        };
        eprintln!("Sudoku peer {aead} {layout} {directions} {transport:?}");
        let mut peer = Peer(
            Command::new(&exe)
                .args([aead, layout, &directions, pattern])
                .args(
                    transport
                        .or_else(|| use_link.then_some(if legacy { "legacy" } else { "link" })),
                )
                .args(secure.then_some(dir.path()))
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut info = String::new();
        let mut events = io::BufReader::new(peer.0.stdout.take().unwrap());
        events.read_line(&mut info).unwrap();
        let mut config = if use_link {
            Config::import_portable_text(info.trim()).expect("upstream Sudoku link")
        } else {
            let (port, key) = info.trim().split_once(' ').unwrap();
            let pure = mode == "pure";
            let custom = if pattern.is_empty() {
                String::new()
            } else if pure && pattern.contains(',') {
                // Force the second table even if random rotation chose the first
                // for every connection in the packed test above.
                ", custom_table: VPVXPXVV".to_owned()
            } else if pure {
                format!(", custom_table: {pattern}")
            } else {
                format!(", custom-tables: [{pattern}]")
            };
            Config::import_yaml(&format!("proxies: [{{name: sdk, type: sudoku, server: 127.0.0.1, port: {port}, key: '{key}', aead: {aead}, ascii: {layout}, enable-pure-downlink: {pure}, padding-min: 3, padding-max: 12{custom}}}]")).unwrap()
        };
        if let Some((min, max)) = rate {
            let options = &mut config.config.outbounds[0].options;
            options.insert("packed-uplink".into(), packed_up.into());
            options.insert("padding-min".into(), min.into());
            options.insert("padding-max".into(), max.into());
            config = Config::import_binary(&config.to_binary().unwrap()).unwrap();
        }
        if ws {
            let mut wrong = config.config.outbounds[0].clone();
            wrong.options.insert(
                "key".into(),
                nextjson::Value::String(format!("01{}", "00".repeat(31))),
            );
            let mut rejected = SudokuOutbound::new(wrong).unwrap();
            if let Some(tls) = &mut rejected.tls {
                tls.trust_fixture(test_tls::CERT);
            }
            assert!(
                rejected
                    .open(
                        &CancellationToken::new(),
                        None,
                        Instant::now() + Duration::from_secs(5)
                    )
                    .is_err()
            );
        }
        if matches!(transport, Some("poll" | "stream-tls" | "poll-h2-tls")) {
            let reuse = if transport == Some("poll") {
                "off"
            } else {
                "on"
            };
            config.config.outbounds[0]
                .options
                .insert("multiplex".into(), nextjson::Value::from(reuse));
        }
        if single {
            let mask = config.config.outbounds[0]
                .options
                .get_mut("http-mask")
                .unwrap();
            mask.as_object_mut()
                .unwrap()
                .insert("mode".into(), nextjson::Value::from("stream-one"));
        }
        let mut proxy = SudokuOutbound::new(config.config.outbounds.remove(0)).unwrap();
        assert_eq!(proxy.tls.is_some(), secure);
        assert_eq!(
            matches!(proxy.options.mask, HttpMask::StreamOne { .. }),
            single
        );
        assert_eq!(matches!(proxy.options.mask, HttpMask::Session(_)), split);
        if let Some(tls) = &mut proxy.tls {
            tls.trust_fixture(test_tls::CERT);
        }
        assert_eq!(matches!(proxy.options.mask, HttpMask::Legacy(_)), legacy);
        let mut stream = proxy
            .dial_tcp(
                &CancellationToken::new(),
                &TargetAddr::Ip("1.2.3.4:8080".parse().unwrap()),
            )
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut data = vec![0; 65534];
        getrandom::fill(&mut data).unwrap();
        stream.write_all(&data).unwrap();
        // An upload EOF must leave the WebSocket open for the echo, unlike
        // dropping the completed UDP associations below.
        stream.finish_write().unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).unwrap();
        assert_eq!(proxy.table.get().is_some(), !packed_up || mode == "pure");
        assert_eq!(echoed.len(), data.len());
        assert!(data == echoed);
        drop(stream);
        let proxy = Arc::new(proxy);
        if transport.is_some() {
            check_http_chain(proxy.clone(), &mut events, ws || split);
        }
        let packet = &data[..60000];
        let reply = proxy
            .relay_udp_packet(&TargetAddr::Domain("peer.example".into(), 5353), packet)
            .unwrap();
        assert!(reply == packet);
        let target = TargetAddr::Ip("[2001:db8::1]:5353".parse().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = UdpReplySink::new(move |source, bytes| {
            tx.send((source.clone(), bytes.to_vec())).unwrap()
        });
        let room = record::MAX_WRITE - 4 - 19;
        let max = target.udp_payload_limit();
        assert!(proxy.udp_submit(&target, &data[..=max], &sink).is_err());
        for (i, size) in [0, 1, 255, room - 1, room, room + 1, 16384, 60000, max]
            .into_iter()
            .enumerate()
        {
            proxy.udp_submit(&target, &data[..size], &sink).unwrap();
            for expected in [&data[..size], &[i as u8][..]] {
                let (source, reply) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(source, target);
                assert_eq!(reply.as_slice(), expected);
            }
        }
        proxy.disconnect().unwrap();
        drop(sink);
        assert!(peer.0.wait().unwrap().success());
    }
}

fn check_http_chain(
    entry: Arc<SudokuOutbound>,
    events: &mut impl BufRead,
    cancellable_probe: bool,
) {
    use crate::engine::outbound::{HttpOutbound, ProxyRegistry, chain};
    let exit =
        Config::import_yaml("proxies: [{name: exit, type: http, server: 1.2.3.4, port: 8080}]")
            .unwrap();
    let exit = HttpOutbound::new(exit.config.outbounds[0].clone()).unwrap();
    let registry = ProxyRegistry::default();
    registry.write().insert("entry".into(), entry);
    registry.write().insert("exit".into(), Arc::new(exit));
    for stall in [true, false]
        .into_iter()
        .filter(|&stall| !stall || cancellable_probe)
    {
        let token = CancellationToken::new();
        let signal = token.clone();
        let path = registry.clone();
        let worker = std::thread::spawn(move || {
            chain::open_cancellable(
                &path,
                &["entry".into(), "exit".into()],
                &TargetAddr::Domain("origin.invalid".into(), 443),
                Duration::from_secs(10),
                Some(token),
            )
        });
        if stall {
            let mut event = String::new();
            events.read_line(&mut event).unwrap();
            assert_eq!(event.trim(), "pending");
            let start = Instant::now();
            signal.cancel();
            assert!(worker.join().unwrap().is_err());
            assert!(start.elapsed() < Duration::from_secs(2));
        } else {
            let mut tunnel = worker.join().unwrap().unwrap();
            signal.cancel();
            tunnel
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut bytes = [0; 5];
            tunnel.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"ready");
            tunnel.write_all(b"again").unwrap();
            tunnel.flush().unwrap();
            tunnel.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"again");
        }
    }
}
