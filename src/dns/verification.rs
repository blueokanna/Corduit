use super::*;
use crate::crypto::codec::hex_decode;
use recurse_x::qtype::{DnssecAlgorithm, RrClass};
use recurse_x::{Message, RData, Record};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};

fn address(name: Name) -> Record {
    Record {
        name,
        rr_type: RrType::A,
        class: RrClass::IN,
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 18)),
    }
}

fn answer(request: &Message) -> Message {
    let mut reply = Message::new(request.id);
    reply.flags.qr = true;
    reply.flags.ra = true;
    reply.flags.rd = request.flags.rd;
    reply.questions.clone_from(&request.questions);
    reply
}

#[test]
fn live_policy_is_deterministic_pinned_for_both_families_and_fails_closed() {
    use crate::common::domain::DomainSelector;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let capture = UdpSocket::bind("127.0.0.1:0").unwrap();
    capture.set_nonblocking(true).unwrap();
    let route = capture.local_addr().unwrap().to_string();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![route.clone()],
        policy: [
            ("geosite:one".to_owned(), vec![route.clone()]),
            ("rule-set:z".to_owned(), vec![route.clone()]),
            (
                "rule-set:a".to_owned(),
                vec!["invalid..server:0".to_owned()],
            ),
            ("fixed.test".to_owned(), vec![route]),
        ]
        .into(),
        ..Default::default()
    })
    .unwrap();
    assert!(engine.resolve("live.test", 443).is_err());
    assert!(engine.client_resolver().is_none());
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    engine.bind_policy(Arc::new(move |selector, domain| {
        assert_eq!(selector, DomainSelector::RuleSet("a"));
        assert_eq!(domain, "live.test");
        observed.fetch_add(1, Ordering::Relaxed);
        Some(true)
    }));
    assert!(engine.uses_policy("fixed.test"));
    assert!(engine.resolve("live.test", 443).is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let request = Message::query(
        123,
        Name::from_ascii("live.test").unwrap(),
        RrType::TXT,
        true,
    );
    assert_eq!(engine.answer_record(&request).flags.rcode, Rcode::SERVFAIL);
    assert_eq!(
        engine
            .client_policy()
            .unwrap()
            .answer(&request, Ipv4Addr::LOCALHOST.into())
            .flags
            .rcode,
        Rcode::SERVFAIL
    );
    assert_eq!(
        capture.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn live_listener_checks_client_quota_before_dynamic_selection() {
    use recurse_x::policy::RateLimiter;
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        policy: [("rule-set:local".into(), vec!["127.0.0.1:53".into()])].into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, _| {
        panic!("invalid or rate-limited query reached the index")
    }));
    let client = engine.client_policy().unwrap();
    *client.primary.shared().client_limiter.lock() = RateLimiter::new(1.0, 0.0, 4);
    let ip = Ipv4Addr::LOCALHOST.into();
    let mut query = Message::query(1, Name::from_ascii("localhost").unwrap(), RrType::A, true);
    assert_eq!(client.answer(&query, ip).flags.rcode, Rcode::NOERROR);
    query.questions[0].qname = Name::from_ascii("live.test").unwrap();
    assert_eq!(client.answer(&query, ip).flags.rcode, Rcode::REFUSED);
    query.flags.qr = true;
    assert_eq!(client.answer(&query, ip).flags.rcode, Rcode::FORMERR);
}

#[test]
fn live_refresh_does_not_join_a_previous_groups_inflight_lookup() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let bind = || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        socket
    };
    let old = bind();
    let new = bind();
    let fallback = bind();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![new.local_addr().unwrap().to_string()],
        policy: [(
            "rule-set:local".into(),
            vec![old.local_addr().unwrap().to_string()],
        )]
        .into(),
        fallback: vec![fallback.local_addr().unwrap().to_string()],
        fallback_domain: vec!["pinned.test".into()],
        ..Default::default()
    })
    .unwrap();
    let member = Arc::new(AtomicBool::new(true));
    let current = member.clone();
    engine.bind_policy(Arc::new(move |_, name| {
        Some(name == "pinned.test" || current.load(Ordering::Acquire))
    }));
    let receive = |socket: &UdpSocket, last| {
        let mut buf = [0; 4096];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        let request = Message::parse(&buf[..n]).unwrap();
        let mut reply = answer(&request);
        let mut record = address(request.question().unwrap().qname.clone());
        // Explicit fallback rejects documentation ranges on the default route.
        // Only the answer needs to be public. Both servers stay on loopback.
        record.rdata = RData::A(Ipv4Addr::new(1, 1, 1, last));
        reply.answers.push(record);
        (reply.to_bytes().unwrap(), peer)
    };
    let lookup = || engine.resolve_ips("switch.test", false).unwrap();
    assert_eq!(engine.live_policy_stats().count(), 0);
    assert!(engine.stats().is_none());
    let expected = |last| [IpAddr::from([1, 1, 1, last])];
    std::thread::scope(|scope| {
        let first = scope.spawn(lookup);
        let (reply, peer) = receive(&old, 1);
        member.store(false, Ordering::Release);
        let second = scope.spawn(lookup);
        let (next, to) = receive(&new, 2);
        new.send_to(&next, to).unwrap();
        assert_eq!(second.join().unwrap(), expected(2));
        old.send_to(&reply, peer).unwrap();
        assert_eq!(first.join().unwrap(), expected(1));
        assert_eq!(lookup(), expected(2));
        member.store(true, Ordering::Release);
        assert_eq!(lookup(), expected(1));
        let pinned = scope.spawn(|| engine.resolve_ips("pinned.test", false).unwrap());
        let (reply, peer) = receive(&old, 3);
        old.send_to(&reply, peer).unwrap();
        assert_eq!(pinned.join().unwrap(), expected(3));
    });
    let (_, id, stats) = engine.live_policy_stats().next().unwrap();
    assert_eq!((id, stats.queries, stats.cache_hits), (2, 3, 1));
    assert_eq!(engine.stats().unwrap().0.queries, 2);
    fallback.set_nonblocking(true).unwrap();
    assert_eq!(
        fallback.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn dual_stack_policy_sends_both_questions_before_waiting_and_reuses_the_answers() {
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        policy: [(
            "+.private.test".into(),
            vec![upstream.local_addr().unwrap().to_string()],
        )]
        .into(),
        fallback: vec!["127.0.0.1:9".into()],
        fallback_domain: vec!["+.private.test".into()],
        ..Default::default()
    })
    .unwrap();
    let host = "node.private.test";
    let addresses = std::thread::scope(|scope| {
        let lookup = scope.spawn(|| engine.resolve(host, 443));
        let mut buf = [0; 4096];
        let mut replies = Vec::new();
        for _ in 0..2 {
            let (n, peer) = upstream.recv_from(&mut buf).unwrap();
            let request = Message::parse(&buf[..n]).unwrap();
            let question = request.question().unwrap();
            assert_eq!(question.qname, Name::from_ascii(host).unwrap());
            let mut reply = answer(&request);
            let mut record = address(question.qname.clone());
            if question.qtype == RrType::AAAA {
                record.rr_type = RrType::AAAA;
                record.rdata = RData::Aaaa("2001:db8::18".parse().unwrap());
            } else {
                assert_eq!(question.qtype, RrType::A);
            }
            reply.answers.extend([record.clone(), record]);
            replies.push((reply, peer));
        }
        for (reply, peer) in replies {
            upstream.send_to(&reply.to_bytes().unwrap(), peer).unwrap();
        }
        lookup.join().unwrap().unwrap()
    });
    drop(upstream);
    let expected = [
        IpAddr::from([192, 0, 2, 18]),
        "2001:db8::18".parse().unwrap(),
    ];
    assert_eq!(addresses, expected.map(|ip| SocketAddr::new(ip, 443)));
    assert_eq!(
        engine.resolve("NODE.private.test.", 80).unwrap(),
        expected.map(|ip| SocketAddr::new(ip, 80))
    );
    assert_eq!(engine.stats().unwrap().0.cache_hits, 2);
}

// Independent Ed25519 fixture for signed.example, generated with Node's crypto.sign.
// Only the public DNSKEY, DS digest and signatures are retained.
fn signed_reply(request: &Message, modified: bool) -> Message {
    let mut reply = answer(request);
    let question = request.question().unwrap();
    let name = Name::from_ascii("signed.example").unwrap();
    assert_eq!(question.qname, name);
    assert!(request.flags.cd && request.edns.as_ref().is_some_and(|e| e.dnssec_ok));
    let mut record = address(name.clone());
    let signature = match question.qtype {
        RrType::DNSKEY => {
            record.rr_type = RrType::DNSKEY;
            record.rdata = RData::Dnskey {
                flags: 257,
                protocol: 3,
                algorithm: DnssecAlgorithm(15),
                public_key: hex_decode(
                    b"ed8c53741b62cd3154443087a3b4629dc96fd3af6ea4d2e896102973a0847550",
                )
                .unwrap(),
            };
            "c35177faad50442149c54261e334df27b0ee4885a8b6f2dff92408dab83644f7cc65a2c0039fcd3a9e4f5c4f2206b08af08bf644673e823e1abcca17b934ec09"
        }
        RrType::A => {
            if modified {
                record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, 19));
            }
            "e78141f3966cf8949715c4ada250e5179c1df0d4703a34c00871c3a1a199679630366d1f0d87019f2f92a955269df302f582aa770d7ba0ae097755962de94701"
        }
        _ => panic!("unexpected question {question:?}"),
    };
    reply.flags.ad = modified;
    reply.answers.push(record);
    reply.answers.push(Record {
        name: name.clone(),
        rr_type: RrType::RRSIG,
        class: RrClass::IN,
        ttl: 60,
        rdata: RData::Rrsig {
            type_covered: question.qtype,
            algorithm: DnssecAlgorithm(15),
            labels: 2,
            original_ttl: 60,
            inception: 1_577_836_800,
            expiration: 2_082_758_400,
            key_tag: 27848,
            signer: name,
            signature: hex_decode(signature.as_bytes()).unwrap(),
        },
    });
    reply
}

#[test]
fn local_dnssec_accepts_signed_answers_and_rejects_modified_data_even_with_ad() {
    for modified in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let dns = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![socket.local_addr().unwrap().to_string()],
            dnssec: true,
            dnssec_trust_anchors: Some(nextjson::from_str(r#"[{"name":"signed.example","keyTag":27848,"algorithm":15,"digestType":2,"digest":"9fc6895fd5704c6977ed17a66ccfde249087846efcdf37930277618409aad2bf"}]"#).unwrap()),
            ..Default::default()
        }).unwrap();
        let server = std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buffer).unwrap();
                let request = Message::parse(&buffer[..n]).unwrap();
                let reply = signed_reply(&request, modified).to_bytes().unwrap();
                socket.send_to(&reply, peer).unwrap();
            }
        });
        let result = dns.resolve_ips("signed.example", false);
        server.join().unwrap();
        if modified {
            assert!(result.is_err(), "unverified data returned: {result:?}");
            assert_eq!(dns.stats().unwrap().0.cache_hits, 0);
        } else {
            assert_eq!(result.unwrap(), [IpAddr::from([192, 0, 2, 18])]);
        }
    }
}

#[test]
fn masque_upgrade_delivers_dns_through_a_verified_tls_connection() {
    use courierust::courierust_io::{BufReader, Write};
    use courierust::courierust_quic::varint;
    use courierust::courierust_tls::{Identity, RootStore, ServerConfig, TlsAcceptor, TlsVersion};
    let cert = include_bytes!("../protocol/tls13/testdata/ec_cert.der").to_vec();
    let key = include_bytes!("../protocol/tls13/testdata/ec_key.der").to_vec();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let proxy = tcp.local_addr().unwrap();
    let target = udp.local_addr().unwrap();
    let dns = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![format!("masque://{proxy}/{target}#localhost")],
        ..Default::default()
    })
    .unwrap();
    let mut cfg = dns
        .plan
        .resolver_config(Role::Engine, dns.plan.upstream_groups(None))
        .unwrap();
    let mut roots = RootStore::new();
    roots.add_der(cert.clone());
    cfg.engine.forwarder_roots = roots;
    let acceptor = TlsAcceptor::new(ServerConfig {
        identity: Identity::from_der(vec![cert], key).unwrap(),
        alpn: vec![b"http/1.1".to_vec()],
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        session_ticket_key: None,
        client_auth: None,
    });
    let timeout = Some(Duration::from_secs(5));
    udp.set_read_timeout(timeout).unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let (n, peer) = udp.recv_from(&mut buffer).unwrap();
        let request = Message::parse(&buffer[..n]).unwrap();
        assert_eq!(n % 128, 0);
        let mut response = answer(&request);
        response
            .answers
            .push(address(request.question().unwrap().qname.clone()));
        udp.send_to(&response.to_bytes().unwrap(), peer).unwrap();
    });
    let tunnel = std::thread::spawn(move || {
        tcp.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match tcp.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        let mut tls = acceptor.accept(&stream, &stream).unwrap();
        let mut reader = BufReader::new(&mut tls, 4096);
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 4096);
            request.push(reader.read_u8().unwrap());
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.contains(&format!(
            "/.well-known/masque/udp/127.0.0.1/{}/ HTTP/1.1",
            target.port()
        )));
        assert!(request.contains("Upgrade: connect-udp\r\n"));
        tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n").unwrap();
        tls.flush().unwrap();
        let mut reader = BufReader::new(&mut tls, 4096);
        assert_eq!(reader.read_u8().unwrap(), 0);
        let mut size = [0_u8; 8];
        size[0] = reader.read_u8().unwrap();
        let width = 1 << (size[0] >> 6);
        reader.read_exact_into(&mut size[1..width]).unwrap();
        let n = varint::read(&size[..width]).unwrap() as usize;
        assert!((2..=4097).contains(&n));
        assert_eq!(reader.read_u8().unwrap(), 0);
        let mut bytes = [0; 4096];
        reader.read_exact_into(&mut bytes[..n - 1]).unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay.set_read_timeout(timeout).unwrap();
        relay.connect(target).unwrap();
        relay.send(&bytes[..n - 1]).unwrap();
        let n = relay.recv(&mut bytes).unwrap();
        let mut capsule = vec![0];
        capsule.extend(varint::encode(n as u64 + 1));
        capsule.push(0);
        capsule.extend_from_slice(&bytes[..n]);
        tls.write_all(&capsule).unwrap();
        tls.flush().unwrap();
    });
    let resolver = Resolver::new(cfg);
    let result = resolver.resolve(&Name::from_ascii("masque.example").unwrap(), RrType::A);
    tunnel.join().unwrap();
    server.join().unwrap();
    assert_eq!(
        addresses_of(&result.unwrap()),
        [IpAddr::from([192, 0, 2, 18])]
    );
}

#[test]
fn invalid_tunnel_and_explicit_bootstrap_cannot_use_system_dns() {
    for (server, bootstrap) in [
        ("masque://invalid", vec![]),
        (
            "127.0.0.1:9",
            vec!["https://bootstrap.invalid/query".into()],
        ),
    ] {
        let dns = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![server.into()],
            default_nameserver: bootstrap,
            ..Default::default()
        })
        .unwrap();
        assert!(!dns.hosts_only());
        assert!(dns.resolve_ips("blocked.example", false).is_err());
        assert!(dns.client_resolver().is_none());
    }
}

#[cfg(unix)]
#[test]
fn snapshot_store_rejects_shared_files_and_aliases() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = std::env::temp_dir().join(format!(
        "corduit-private-{:016x}",
        getrandom::u64().unwrap()
    ));
    let settings = EngineDnsSettings {
        persist: Some(DnsPersistence {
            path: dir.to_string_lossy().into_owned(),
            save_interval_ms: 0,
            frame_limit: 1024,
        }),
        ..Default::default()
    };
    let store = SnapshotStore::for_profile(&settings).unwrap();
    let path = store.config("engine").unwrap().path;
    let alias = dir.join("alias");
    std::fs::write(&path, b"private").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.config("engine").is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    store.config("engine").unwrap();
    std::fs::hard_link(&path, &alias).unwrap();
    assert!(store.config("engine").is_err());
    std::fs::remove_file(&path).unwrap();
    symlink(&alias, &path).unwrap();
    assert!(store.config("engine").is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dial_caches_survive_restart_in_separate_files_even_for_identical_servers() {
    let dir = tempfile::tempdir().unwrap();
    let (port, _worker) = testing::spawn_udp_server(|_| Some(Ipv4Addr::new(192, 0, 2, 18)));
    let servers = vec![format!("127.0.0.1:{port}")];
    let settings = EngineDnsSettings {
        nameservers: servers.clone(),
        direct_servers: servers.clone(),
        proxy_servers: servers,
        persist: Some(DnsPersistence {
            path: dir.path().to_string_lossy().into_owned(),
            save_interval_ms: 0,
            frame_limit: 1024 * 1024,
        }),
        ..Default::default()
    };
    for restart in [false, true] {
        let dns = EngineResolver::from_settings(settings.clone()).unwrap();
        for (role, name, plan) in [
            (DnsRole::General, "general.test", &dns),
            (
                DnsRole::Direct,
                "direct.test",
                dns.direct.as_deref().unwrap(),
            ),
            (
                DnsRole::ProxyServer,
                "node.test",
                dns.proxy.as_deref().unwrap(),
            ),
        ] {
            dns.resolve_socket(role, name, 443).unwrap();
            assert_eq!(plan.stats().unwrap().0.cache_hits > 0, restart);
        }
        assert!(dns.persist_cache().unwrap() >= 3);
        dns.retire_writers();
        assert!(dns.proxy.as_ref().unwrap().live().is_none());
        assert!(dns.direct.as_ref().unwrap().live().is_none());
        assert_eq!(dir.path().read_dir().unwrap().count(), 3);
    }
}

#[test]
fn snapshots_survive_restart_but_never_cross_roles_or_policies() {
    let dir = std::env::temp_dir().join(format!(
        "corduit-snapshots-{:016x}",
        getrandom::u64().unwrap()
    ));
    let (port, _worker) = testing::spawn_udp_server(|_| Some(Ipv4Addr::new(192, 0, 2, 18)));
    let mut settings = EngineDnsSettings {
        nameservers: vec![format!("127.0.0.1:{port}")],
        persist: Some(DnsPersistence {
            path: dir.to_string_lossy().into_owned(),
            save_interval_ms: 0,
            frame_limit: 1024 * 1024,
        }),
        ..Default::default()
    };
    let dns = EngineResolver::from_settings(settings.clone()).unwrap();
    assert_eq!(dns.persist_cache().unwrap(), 0);
    assert!(!dir.exists());
    dns.resolve_ips("hot.example", false).unwrap();
    assert!(dns.persist_cache().unwrap() > 0);
    dns.resolve_ips("final.example", false).unwrap();
    let (active, _) = dns.live().unwrap();
    let snapshot = active.config().persist.as_ref().unwrap().path.clone();
    let listener = dns.client_resolver().unwrap();
    assert_ne!(listener.config().persist.as_ref().unwrap().path, snapshot);
    let server =
        crate::dns::DnsServer::start_managed(listener, "127.0.0.1:0".parse().unwrap(), false)
            .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let name = Name::from_ascii("listener.example").unwrap();
    let packet = Message::query(1, name.clone(), RrType::A, true)
        .to_bytes()
        .unwrap();
    socket.send_to(&packet, server.bound()[0]).unwrap();
    let mut buf = [0; 4096];
    let (n, _) = socket.recv_from(&mut buf).unwrap();
    assert_eq!(Message::parse(&buf[..n]).unwrap().answers.len(), 1);
    server.stop();
    let restored_listener = dns.client_resolver().unwrap();
    restored_listener.resolve(&name, RrType::A).unwrap();
    assert_eq!(restored_listener.stats_snapshot().cache_hits, 1);
    let fallback = dns
        .plan
        .build_fallback(active.config().dns.upstreams.default.clone())
        .unwrap();
    assert_ne!(fallback.config().persist.as_ref().unwrap().path, snapshot);
    dns.retire_writers();
    assert!(active.is_shutting_down());
    assert!(dns.live().is_none());
    let restored = EngineResolver::from_settings(settings.clone()).unwrap();
    let result = restored.address_answer("final.example", false).unwrap();
    assert!(result.ttl > 0 && result.ttl <= 60);
    assert_eq!(restored.stats().unwrap().0.cache_hits, 1);
    drop(restored);
    settings
        .policy
        .insert("+.private.test".into(), vec!["127.0.0.1:9".into()]);
    let changed = EngineResolver::from_settings(settings.clone()).unwrap();
    changed.resolve_ips("final.example", false).unwrap();
    assert_eq!(changed.stats().unwrap().0.cache_hits, 0);
    drop(changed);
    settings.policy.clear();
    settings.dnssec = true;
    let secured = EngineResolver::from_settings(settings.clone()).unwrap();
    assert_ne!(
        secured
            .live()
            .unwrap()
            .0
            .config()
            .persist
            .as_ref()
            .unwrap()
            .path,
        snapshot
    );
    drop(secured);
    settings.dnssec = false;
    let large = EngineResolver::from_settings(settings.clone()).unwrap();
    for id in 0..24 {
        large
            .resolve_ips(&format!("entry-{id}.example"), false)
            .unwrap();
    }
    large.retire_writers();
    assert!(snapshot.metadata().unwrap().len() > 1024);
    settings.persist.as_mut().unwrap().frame_limit = 1024;
    let limited = EngineResolver::from_settings(settings.clone()).unwrap();
    limited.resolve_ips("entry-0.example", false).unwrap();
    assert_eq!(limited.stats().unwrap().0.cache_misses, 1);
    drop(limited);
    settings.persist.as_mut().unwrap().frame_limit = 1024 * 1024;
    std::fs::write(&snapshot, b"damaged snapshot").unwrap();
    let fresh = EngineResolver::from_settings(settings).unwrap();
    fresh.resolve_ips("hot.example", false).unwrap();
    assert_eq!(fresh.stats().unwrap().0.cache_misses, 1);
    drop(fresh);
    std::fs::remove_dir_all(dir).unwrap();
}
