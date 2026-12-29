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
fn explicit_proxy_dns_and_empty_answers_never_fall_back_to_a_direct_query() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec!["https://192.0.2.1/dns-query#proxy=出口".into()],
        proxy_servers: vec!["192.0.2.2".into()],
        policy: [("rule-set:block".into(), vec!["rcode://success".into()])].into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, host| Some(host == "block.test")));
    assert!(
        engine
            .requires_empty_answer(&Name::from_ascii("block.test").unwrap())
            .unwrap()
    );
    assert!(
        !engine
            .requires_empty_answer(&Name::from_ascii("open.test").unwrap())
            .unwrap()
    );
    assert!(engine.client_resolver().is_none());
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let dial: proxied::Connector = Arc::new(move |address, _| {
        assert_eq!(address, "192.0.2.1:443".parse().unwrap());
        seen.fetch_add(1, Ordering::Relaxed);
        Err(io::Error::other("offline"))
    });
    engine.bind_dns_dial(Arc::new(move |group| {
        assert_eq!(group.group, Some("出口"));
        Ok(proxied::DnsRoute::Pinned(dial.clone()))
    }));
    let client = engine.client_policy().unwrap();
    assert!(client.primary().config().dns.upstreams.default.is_empty());
    assert!(
        engine
            .live()
            .unwrap()
            .0
            .config()
            .dns
            .upstreams
            .default
            .is_empty()
    );
    let ip = Ipv4Addr::LOCALHOST.into();
    for (host, expected) in [
        ("block.test", Rcode::NOERROR),
        ("open.test", Rcode::SERVFAIL),
    ] {
        let request = Message::query(71, Name::from_ascii(host).unwrap(), RrType::TXT, true);
        assert_eq!(engine.answer_record(&request).flags.rcode, expected);
        assert_eq!(client.answer(&request, ip).flags.rcode, expected);
        let error = engine.resolve_ips(host, false).unwrap_err();
        if host == "block.test" {
            assert_eq!(negative_dns_answer(&error), Some(NegativeDnsAnswer::NoData));
            assert_eq!(calls.load(Ordering::Relaxed), 0);
        }
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);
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
    *client.limiter.lock() = RateLimiter::new(1.0, 0.0, 4);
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
fn imported_host_ordered_patterns_and_system_snapshot_route_engine_and_client_queries() {
    use crate::dns::server::ManagedServer;
    use crate::engine::{Config, ProfileEdits};
    use std::io::{Read, Write};
    let bind = || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
    };
    let default = bind();
    let system = bind();
    let domain = bind();
    let source = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns: {{nameserver: ['{}']}}",
        default.local_addr().unwrap()
    ))
    .unwrap();
    let text = format!(
        "[Host]\nstatic.test = 192.0.2.9\nstun?.lan.test = server:syslib\n*.lan.test = server:{0}\n*.edge.* = server:system\n*.test = server:{0}\nlate.test = server:{1}",
        domain.local_addr().unwrap(),
        system.local_addr().unwrap()
    );
    let (edits, _) = ProfileEdits::parse_module_with_system_dns(
        &text,
        &Default::default(),
        false,
        &[system.local_addr().unwrap()],
    )
    .unwrap();
    let (copy, report) = edits.apply(source).unwrap();
    assert_eq!(report.system_dns_lines, [3, 5]);
    let copy = Config::import_binary(&copy.to_binary().unwrap()).unwrap();
    let dns = &copy.config.dns;
    assert_eq!(dns.nameserver_policy.len(), 2);
    let engine = EngineResolver::from_settings(dns.resolver_settings()).unwrap();
    let server = ManagedServer::start(&engine, "127.0.0.1:0".parse().unwrap(), false).unwrap();
    let client = bind();
    let addr = server.addr().unwrap();
    client.connect(addr).unwrap();
    let timeout = Duration::from_secs(3);
    let mut tcp = std::net::TcpStream::connect_timeout(&addr, timeout).unwrap();
    tcp.set_read_timeout(Some(timeout)).unwrap();
    tcp.set_write_timeout(Some(timeout)).unwrap();
    let respond = |socket: &UdpSocket, host: &str, last: u8| {
        let mut buf = [0; 4096];
        let (n, from) = socket
            .recv_from(&mut buf)
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        let query = Message::parse(&buf[..n]).unwrap();
        let name = query.question().unwrap().qname.clone();
        assert_eq!(name, Name::from_ascii(host).unwrap());
        let mut response = answer(&query);
        let mut record = address(name);
        record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, last));
        response.answers.push(record);
        socket.send_to(&response.to_bytes().unwrap(), from).unwrap();
    };
    for (host, socket, last) in [
        ("STUN7.lan.test.", &system, 10),
        ("stun21.lan.test", &domain, 11),
        ("stun.lan.test", &domain, 11),
        ("stun.a.lan.test", &domain, 11),
        ("v2.api.edge.test", &system, 10),
        ("api.edge.lan.test", &domain, 11),
        ("edge.test", &domain, 11),
        ("late.test", &domain, 11),
        ("example.net", &default, 12),
    ] {
        let expected = Ipv4Addr::new(192, 0, 2, last);
        std::thread::scope(|scope| {
            let result = scope.spawn(|| engine.resolve_ips(host, false));
            respond(socket, host, last);
            assert_eq!(result.join().unwrap().unwrap(), [IpAddr::V4(expected)]);
            let name = Name::from_ascii(host).unwrap();
            let query = Message::query(31, name.clone(), RrType::A, true)
                .to_bytes()
                .unwrap();
            client.send(&query).unwrap();
            respond(socket, host, last);
            let mut buf = [0; 4096];
            let n = client.recv(&mut buf).unwrap();
            let reply = Message::parse(&buf[..n]).unwrap();
            assert_eq!(reply.id, 31);
            assert_eq!(reply.answers[0].rdata, RData::A(expected));
            // A different downstream transport must find the same partition
            // without another upstream request or reusing the old query ID.
            let query = Message::query(32, name, RrType::A, true)
                .to_bytes()
                .unwrap();
            tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
            tcp.write_all(&query).unwrap();
            let mut size = [0; 2];
            tcp.read_exact(&mut size).unwrap();
            let frame = &mut buf[..u16::from_be_bytes(size) as usize];
            tcp.read_exact(frame).unwrap();
            let reply = Message::parse(frame).unwrap();
            assert_eq!(reply.id, 32);
            assert_eq!(reply.answers[0].rdata, RData::A(expected));
        });
    }
    assert_eq!(
        engine.resolve_ips("static.test", false).unwrap(),
        [IpAddr::from([192, 0, 2, 9])]
    );
    assert_eq!(
        engine.resolve_ips("stun7.lan.test", false).unwrap(),
        [IpAddr::from([192, 0, 2, 10])]
    );
    assert_eq!(engine.live_policy_stats().count(), 2);
    drop(tcp);
    server.stop();
    for socket in [default, domain, system] {
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn ordered_dns_selectors_reject_ambiguous_order_and_unavailable_groups() {
    for key in [
        "host-glob:x.test",
        "host-glob:0:x.test",
        "host-glob:+1:x.test",
        "host-glob:1:*",
        "host-glob:1:*.**.test",
        "host-glob:1:a.test,host-glob:01:b.test",
        "host-glob:1:a.test,host-glob:2:A.TEST.",
        "host-glob:1:a.test,A.TEST.",
        "*.*.test,host-glob:2:*.Test.",
    ] {
        assert!(
            compile_nameserver_policy([(key, 2)].into_iter()).is_err(),
            "{key}"
        );
    }
    let default = UdpSocket::bind("127.0.0.1:0").unwrap();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![default.local_addr().unwrap().to_string()],
        policy: [
            ("host-glob:2:*.example.*".into(), vec!["bad:0".into()]),
            (
                "rule-set:all".into(),
                vec![default.local_addr().unwrap().to_string()],
            ),
        ]
        .into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, _| panic!("pinned lookup escaped")));
    assert!(engine.resolve_ips("a.example.test", false).is_err());
    let query = Message::query(
        1,
        Name::from_ascii("a.example.test").unwrap(),
        RrType::AAAA,
        true,
    );
    assert_eq!(
        engine
            .client_policy()
            .unwrap()
            .answer(&query, Ipv4Addr::LOCALHOST.into())
            .flags
            .rcode,
        Rcode::SERVFAIL
    );
    default.set_nonblocking(true).unwrap();
    assert_eq!(
        default.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn imported_dns_qx_alias_uses_target_policy_and_retains_the_question() {
    use crate::engine::{Config, ProfileEdits};
    let default = UdpSocket::bind("127.0.0.1:0").unwrap();
    default.set_nonblocking(true).unwrap();
    let (port, _server) = testing::spawn_udp_server(|name| {
        assert_eq!(name, &Name::from_ascii("target.example").unwrap());
        Some(Ipv4Addr::new(192, 0, 2, 18))
    });
    let base = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns: {{nameserver: ['{}']}}",
        default.local_addr().unwrap()
    ))
    .unwrap();
    let module = format!(
        "[dns]\nno-ipv6\nalias=/Entry.Example./next.example\nalias=/next.example/Target.Example.\nserver=/target.example/127.0.0.1:{port}"
    );
    let (edits, _) = ProfileEdits::parse_module(&module, &Default::default()).unwrap();
    let (profile, report) = edits.apply(base).unwrap();
    assert_eq!(report.dns_aliases, 2);
    assert_eq!(report.hosts, 0);
    let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let engine = EngineResolver::from_settings(copy.config.dns.resolver_settings()).unwrap();
    assert!(engine.client_resolver().is_none());
    assert!(engine.uses_policy("entry.example"));
    assert!(!engine.uses_policy("child.entry.example"));
    for role in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer] {
        assert_eq!(
            engine.resolve_socket(role, "Entry.EXAMPLE.", 443).unwrap(),
            [SocketAddr::from(([192, 0, 2, 18], 443))]
        );
    }
    let client = engine.client_policy().unwrap();
    let source = Name::from_ascii("entry.example").unwrap();
    let next = Name::from_ascii("next.example").unwrap();
    let target = Name::from_ascii("target.example").unwrap();
    let ask = |kind| {
        let request = Message::query(173, source.clone(), kind, true);
        let response = client.answer(&request, Ipv4Addr::LOCALHOST.into());
        let reply = Message::parse(&response.to_bytes().unwrap()).unwrap();
        assert_eq!(reply.id, request.id);
        assert_eq!(reply.question().unwrap().qname, source);
        assert!(!reply.flags.ad && !reply.flags.aa);
        assert_eq!(reply.flags.rcode, Rcode::NOERROR);
        reply.answers
    };
    assert!(ask(RrType::AAAA).is_empty());
    assert_eq!(ask(RrType::CNAME).len(), 1);
    let rows = ask(RrType::A);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].name, source);
    assert_eq!(rows[0].rdata, RData::Cname(next.clone()));
    assert_eq!(rows[1].name, next);
    assert_eq!(rows[1].rdata, RData::Cname(target.clone()));
    assert_eq!(rows[2].name, target);
    assert_eq!(rows[2].rdata, address(target).rdata);
    assert_eq!(
        default.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn imported_dns_qx_alias_rejects_upstream_loops_including_cached_dials() {
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let servers = vec![upstream.local_addr().unwrap().to_string()];
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        aliases: [("alias.test".into(), "target.test".into())].into(),
        ipv6: false,
        direct_servers: servers.clone(),
        proxy_servers: servers.clone(),
        nameservers: servers,
        ..Default::default()
    })
    .unwrap();
    let listener = engine.client_policy().unwrap();
    let alias = Name::from_ascii("alias.test").unwrap();
    let request = Message::query(19, alias.clone(), RrType::A, true);
    let worker = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        for _ in 0..4 {
            let (n, peer) = upstream.recv_from(&mut buf).unwrap();
            let question = Message::parse(&buf[..n]).unwrap();
            let target = question.question().unwrap().qname.clone();
            assert_eq!(target, Name::from_ascii("target.test").unwrap());
            let mut reply = answer(&question);
            reply.answers.push(Record {
                name: target,
                rr_type: RrType::CNAME,
                class: RrClass::IN,
                ttl: 60,
                rdata: RData::Cname(alias.clone()),
            });
            reply.answers.push(address(alias.clone()));
            upstream.send_to(&reply.to_bytes().unwrap(), peer).unwrap();
        }
    });
    for role in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer] {
        assert!(engine.resolve_socket(role, "alias.test", 443).is_err());
    }
    assert_eq!(
        listener
            .answer(&request, Ipv4Addr::LOCALHOST.into())
            .flags
            .rcode,
        Rcode::SERVFAIL
    );
    worker.join().unwrap();
    assert!(engine.resolve_ips("alias.test", false).is_err());
    assert_eq!(engine.answer_record(&request).flags.rcode, Rcode::SERVFAIL);
}

#[test]
fn imported_dns_qx_alias_keeps_aaaa_and_negative_answer_owners() {
    let aliases =
        crate::dns::Aliases::compile(&[("alias.test".into(), "target.test".into())].into())
            .unwrap();
    let alias = Name::from_ascii("alias.test").unwrap();
    let target = Name::from_ascii("target.test").unwrap();
    let request = Message::query(20, alias.clone(), RrType::AAAA, true);
    for code in [Rcode::NOERROR, Rcode::NXDOMAIN, Rcode::SERVFAIL] {
        let reply = aliases.answer(
            &request,
            |_| true,
            |q| {
                assert_eq!(q.question().unwrap().qname, target);
                let mut reply = answer(q);
                reply.flags.aa = true;
                reply.flags.ad = true;
                reply.flags.rcode = code;
                if code == Rcode::NOERROR {
                    reply.answers.push(Record {
                        name: target.clone(),
                        rr_type: RrType::AAAA,
                        class: RrClass::IN,
                        ttl: 17,
                        rdata: RData::Aaaa("2001:db8::18".parse().unwrap()),
                    });
                }
                reply
            },
        );
        assert_eq!(reply.flags.rcode, code);
        assert!(!reply.flags.ad && !reply.flags.aa);
        assert_eq!(reply.question().unwrap().qname, alias);
        if code == Rcode::SERVFAIL {
            assert!(reply.answers.is_empty());
        } else {
            assert_eq!(reply.answers[0].name, alias);
            assert_eq!(reply.answers[0].rdata, RData::Cname(target.clone()));
            if code == Rcode::NOERROR {
                assert_eq!(reply.answers[1].name, target);
                assert_eq!(reply.answers[1].ttl, 17);
            } else {
                assert_eq!(reply.answers.len(), 1);
            }
        }
    }
}

#[test]
fn imported_dns_qx_alias_cannot_bypass_live_dns_rejections() {
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        aliases: [("alias.example".into(), "target.example".into())].into(),
        policy: [("rule-set:block".into(), vec!["rcode://success".into()])].into(),
        nameservers: vec!["127.0.0.1:9".into()],
        hosts: [("target.example".into(), IpAddr::from([192, 0, 2, 2]))].into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, name| Some(name == "alias.example")));
    let client = engine.client_policy().unwrap();
    let request = Message::query(
        1,
        Name::from_ascii("alias.example").unwrap(),
        RrType::A,
        true,
    );
    assert!(engine.resolve_ips("alias.example", false).is_err());
    assert_eq!(
        client
            .answer(&request, Ipv4Addr::LOCALHOST.into())
            .flags
            .rcode,
        Rcode::SERVFAIL
    );
    assert_eq!(engine.answer_record(&request).flags.rcode, Rcode::SERVFAIL);
}

#[test]
fn imported_dns_qx_scopes_keep_the_default_and_system_resolvers_separate() {
    use crate::engine::{Config, ProfileEdits};
    let (tx, rx) = std::sync::mpsc::channel();
    let serve = |id| {
        let tx = tx.clone();
        testing::spawn_udp_server(move |name| {
            tx.send((id, name.clone())).unwrap();
            Some(Ipv4Addr::new(192, 0, 2, id))
        })
    };
    let (default, _d) = serve(10);
    let (scoped, _s) = serve(11);
    let (system, _h) = serve(12);
    let source = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns: {{nameserver: ['127.0.0.1:{default}']}}"
    ))
    .unwrap();
    let text = format!(
        "[dns]\nserver = /api.scope.test/system\nserver = /*.scope.test/127.0.0.1:{scoped}\naddress = /static.test/192.0.2.13"
    );
    let (edits, _) = ProfileEdits::parse_module_with_system_dns(
        &text,
        &Default::default(),
        false,
        &[([127, 0, 0, 1], system).into()],
    )
    .unwrap();
    let (copy, report) = edits.apply(source).unwrap();
    assert_eq!(report.system_dns_lines, [2]);
    let profile = Config::import_binary(&copy.to_binary().unwrap()).unwrap();
    let engine = EngineResolver::from_settings(profile.config.dns.resolver_settings()).unwrap();
    let client = engine.client_policy().unwrap();
    for (name, last) in [
        ("api.scope.test", 12),
        ("child.api.scope.test", 11),
        ("scope.test", 10),
        ("static.test", 13),
    ] {
        let address = Ipv4Addr::new(192, 0, 2, last);
        let question = Name::from_ascii(name).unwrap();
        assert_eq!(
            engine.resolve_ips(name, false).unwrap(),
            [IpAddr::V4(address)]
        );
        let request = Message::query(19, question.clone(), RrType::A, true);
        let reply = client.answer(&request, Ipv4Addr::LOCALHOST.into());
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].rdata, RData::A(address));
        if last != 13 {
            for _ in 0..2 {
                assert_eq!(rx.try_recv().unwrap(), (last, question.clone()));
            }
        }
        assert!(rx.try_recv().is_err());
    }
}

#[test]
fn imported_host_policy_queries_only_the_selected_upstream() {
    use crate::engine::{Config, ProfileEdits};
    let listen = || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
    };
    let default = listen();
    let wildcard = listen();
    let exact = listen();
    let source = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns: {{nameserver: ['{}']}}",
        default.local_addr().unwrap()
    ))
    .unwrap();
    let text = format!(
        "[Host]\napi.scope.test = server:{}\n*.scope.test = server:{}\nstatic.test = 192.0.2.1, 2001:db8::1",
        exact.local_addr().unwrap(),
        wildcard.local_addr().unwrap()
    );
    let (edits, _) = ProfileEdits::parse_module(&text, &Default::default()).unwrap();
    let (profile, _) = edits.apply(source).unwrap();
    let profile = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
    let resolver = EngineResolver::from_settings(profile.config.dns.resolver_settings()).unwrap();
    assert!(resolver.needs_client_dispatch());
    assert!(resolver.client_resolver().is_none());
    assert_eq!(resolver.live_policy_stats().count(), 0);
    let listener = resolver.client_policy().unwrap();
    let respond = |host, socket: &UdpSocket| {
        let mut buf = [0; 4096];
        let (n, client) = socket
            .recv_from(&mut buf)
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        let request = Message::parse(&buf[..n]).unwrap();
        let q = request.question().unwrap();
        assert_eq!(q.qname, Name::from_ascii(host).unwrap());
        assert_eq!(q.qtype, RrType::A);
        let mut reply = answer(&request);
        reply.answers.push(address(q.qname.clone()));
        socket.send_to(&reply.to_bytes().unwrap(), client).unwrap();
    };
    for (host, socket) in [
        ("API.scope.test.", &exact),
        ("cdn.scope.test", &wildcard),
        ("v2.api.scope.test", &wildcard),
        ("scope.test", &default),
    ] {
        std::thread::scope(|scope| {
            let lookup = scope.spawn(|| resolver.resolve_ips(host, false));
            respond(host, socket);
            assert_eq!(
                lookup.join().unwrap().unwrap(),
                [IpAddr::from([192, 0, 2, 18])]
            );
            let lookup = scope.spawn(|| {
                let query = Message::query(73, Name::from_ascii(host).unwrap(), RrType::A, true);
                listener.answer(&query, Ipv4Addr::LOCALHOST.into())
            });
            respond(host, socket);
            let reply = lookup.join().unwrap();
            assert_eq!(reply.flags.rcode, Rcode::NOERROR);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(
                reply.answers[0].rdata,
                RData::A(Ipv4Addr::new(192, 0, 2, 18))
            );
        });
    }
    assert_eq!(
        resolver.resolve_ips("static.test", true).unwrap(),
        ["2001:db8::1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        resolver.resolve_ips("api.SCOPE.test", false).unwrap(),
        [IpAddr::from([192, 0, 2, 18])]
    );
    let stats = resolver
        .live_policy_stats()
        .map(|(_, _, s)| (s.queries, s.cache_hits))
        .collect::<Vec<_>>();
    assert_eq!(stats, [(2, 1)]);
    for socket in [default, wildcard, exact] {
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[cfg(feature = "tls")]
struct DnsPeer(std::process::Child);

#[cfg(feature = "tls")]
impl Drop for DnsPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(feature = "tls")]
fn dns_peer<const N: usize>(args: &[&str]) -> (DnsPeer, [u16; N], Vec<u8>) {
    use crate::protocol::cert::{CertificateAuthority, pem_encode, pkcs8_pem};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let ca = CertificateAuthority::generate("DNS test CA").unwrap();
    let name = "resolver.example";
    let leaf = ca
        .issue_server(name, &[name.into()], &[IpAddr::from([192, 0, 2, 53])])
        .unwrap();
    let certs = nextjson::json!({
        "Cert": pem_encode("CERTIFICATE", &leaf.certificate_der),
        "Key": pkcs8_pem(&leaf.key_pkcs8_der),
    });
    let mut peer = DnsPeer(
        Command::new(std::env::var_os("CORDUIT_DNS_PEER").unwrap())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let control = peer.0.stdin.as_mut().unwrap();
    writeln!(control, "{}", nextjson::to_string(&certs).unwrap()).unwrap();
    let mut ports = String::new();
    BufReader::new(peer.0.stdout.take().unwrap())
        .read_line(&mut ports)
        .unwrap();
    let ports = ports
        .split_whitespace()
        .map(|p| p.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    (peer, ports, ca.certificate_der().to_vec())
}

#[cfg(feature = "tls")]
fn trust_dns_peer(engine: &EngineResolver, ca: &[u8]) {
    let groups = engine.plan.upstream_groups(None);
    let mut config = engine.plan.resolver_config(Role::Engine, groups).unwrap();
    config.engine.forwarder_roots = courierust::courierust_tls::RootStore::new();
    config.engine.forwarder_roots.add_der(ca.to_vec());
    engine.live.write().primary = Some(Arc::new(Resolver::new(config)));
}

#[test]
#[cfg(feature = "quic")]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn imported_dns_qx_concurrent_defaults_with_go_resolvers() {
    use crate::engine::{Config, Corduit, ProfileEdits};
    let (mut peer, [doh, doq], ca) = dns_peer(&["qx-race"]);
    let unused = UdpSocket::bind("127.0.0.1:0").unwrap();
    unused.set_nonblocking(true).unwrap();
    let base = Config::import_yaml(
        "mixed-port: 17890\ndns: {query-budget-ms: 5000}\nrules: ['MATCH,REJECT']",
    )
    .unwrap();
    let text = format!(
        "[dns]\nno-ipv6\nserver={}\ndoh-server=https://resolver.example:{doh}/qx/query\ndoq-server=quic://resolver.example:{doq}\n[Host]\nresolver.example=127.0.0.1",
        unused.local_addr().unwrap()
    );
    let (edits, _) = ProfileEdits::parse_module(&text, &Default::default()).unwrap();
    let (profile, _) = edits.apply(base).unwrap();
    let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    assert!(copy.config.dns.concurrent_encrypted_dns);
    assert!(!copy.config.dns.encrypted_dns_follow_outbound_mode);
    let instance = Corduit::from_profile(copy).unwrap();
    let engine = instance.dns_resolver().unwrap();
    trust_dns_peer(&engine, &ca);
    for _ in 0..2 {
        assert_eq!(
            engine.resolve("doq.example", 443).unwrap(),
            [SocketAddr::from(([192, 0, 2, 11], 443))]
        );
    }
    assert_eq!(instance.proxy_manager().router().rule_hits(), [0]);
    assert_eq!(
        unused.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(peer.0.wait().unwrap().success());
}

#[test]
#[cfg(feature = "tls")]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn imported_dns_qx_encrypted_scopes_with_go_resolvers() {
    use crate::engine::{Config, ProfileEdits};
    let (mut peer, [doh, doq], ca) = dns_peer(&["qx"]);
    let default = UdpSocket::bind("127.0.0.1:0").unwrap();
    default.set_nonblocking(true).unwrap();
    let base = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns: {{nameserver: ['{}']}}",
        default.local_addr().unwrap()
    ))
    .unwrap();
    // A separately reviewed Host entry pins the test resolver to loopback.
    // QX itself forbids assigning 127.0.0.1 through an address directive.
    let text = format!(
        "[dns]\ndoh-server = /*.doh.example/https://resolver.example:{doh}/qx/query\ndoq-server = /doq.example/quic://resolver.example:{doq}\n[Host]\nresolver.example = 127.0.0.1"
    );
    let (edits, _) = ProfileEdits::parse_module(&text, &Default::default()).unwrap();
    let (profile, report) = edits.apply(base).unwrap();
    assert_eq!(report.dns_policies, 2);
    let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let resolver = EngineResolver::from_settings(copy.config.dns.resolver_settings()).unwrap();
    trust_dns_peer(&resolver, &ca);
    assert!(!resolver.uses_policy("doh.example"));
    assert!(!resolver.uses_policy("api.doq.example"));
    for (host, last) in [("api.doh.example", 13), ("doq.example", 11)] {
        assert!(resolver.uses_policy(host));
        assert_eq!(
            resolver.resolve_ips(host, false).unwrap(),
            [IpAddr::from([192, 0, 2, last])]
        );
    }
    assert_eq!(
        default.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(peer.0.wait().unwrap().success());
}

#[test]
#[cfg(feature = "tls")]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn imported_host_transports_with_go_resolvers() {
    use crate::engine::{Config, ProfileEdits};
    let (mut peer, [tcp, doq, h3], ca) = dns_peer(&[]);
    let name = "resolver.example";
    let text = format!(
        "[General]\nencrypted-dns-follow-outbound-mode = false\n[Host]\ntcp.example = server:tcp://{name}:{tcp}\ndoq.example = server:quic://{name}:{doq}\nh3.example = server:h3://{name}:{h3}/test/query\n{name} = 127.0.0.1"
    );
    let (edits, _) = ProfileEdits::parse_module(&text, &Default::default()).unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").unwrap();
    fallback.set_nonblocking(true).unwrap();
    let base = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns: {{nameserver: ['{}']}}",
        fallback.local_addr().unwrap()
    ))
    .unwrap();
    let (copy, report) = edits.apply(base).unwrap();
    assert_eq!(report.dns_policies, 3);
    assert_eq!(report.encrypted_dns_follow_outbound_mode, Some(false));
    let profile = Config::import_binary(&copy.to_binary().unwrap()).unwrap();
    let engine = EngineResolver::from_settings(profile.config.dns.resolver_settings()).unwrap();
    // No bootstrap resolver is available. The module must pin all endpoints
    // while preserving the DNS name used by both encrypted transports.
    let groups = engine.plan.upstream_groups(None);
    assert!(groups.extra.iter().all(|group| group.len() == 1));
    trust_dns_peer(&engine, &ca);
    for (host, last) in [("tcp.example", 10), ("doq.example", 11), ("h3.example", 12)] {
        assert!(engine.uses_policy(host));
        let answer = engine
            .resolve_ips(host, false)
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(answer, [IpAddr::from([192, 0, 2, last])]);
    }
    assert_eq!(
        fallback.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(peer.0.wait().unwrap().success());
}

#[test]
#[cfg(feature = "tls")]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn explicit_proxy_dns_with_go_resolvers() {
    use crate::engine::{Config, Corduit};
    let (mut peer, [port], ca) = dns_peer(&["proxy"]);
    let nodes = UdpSocket::bind("127.0.0.1:0").unwrap();
    nodes.set_nonblocking(true).unwrap();
    let profile = |servers: &[&str], budget| {
        let servers = servers
            .iter()
            .map(|url| format!("'{url}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!(
            r#"mixed-port: 17890
proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}}}]
proxy-groups:
  - {{name: inner, type: select, proxies: [local, REJECT]}}
  - {{name: exit, type: select, proxies: [inner]}}
dns:
  nameserver: [{servers}]
  respect-rules: true
  proxy-server-nameserver: ['{}']
  query-budget-ms: {budget}
rules: ['MATCH,DIRECT']
"#,
            nodes.local_addr().unwrap()
        );
        let profile = Config::import_yaml(&source).unwrap();
        Config::import_binary(&profile.to_binary().unwrap()).unwrap()
    };
    let tcp = "tcp://192.0.2.53#exit";
    let dot = "tls://192.0.2.53#resolver.example#proxy=exit";
    let doh = "https://192.0.2.53#exit";
    let custom =
        |port, name: &str| format!("https://192.0.2.53:{port}/test/query#{name}#proxy=exit");
    let mut engine = Corduit::from_profile(profile(&[tcp], 3000)).unwrap();
    let old = engine.dns_resolver().unwrap();
    assert!(old.stats().is_none());
    let listener = old.client_policy().unwrap();
    let query = Message::query(
        71,
        Name::from_ascii("proxy.example").unwrap(),
        RrType::A,
        true,
    );
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let reply = listener.answer(&query, client);
    assert_eq!(reply.id, query.id);
    assert_eq!(
        reply.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 20))
    );
    let mut second = query.clone();
    second.id += 1;
    assert_eq!(listener.answer(&second, client).id, second.id);
    let mut invalid = profile(&[tcp], 3000);
    invalid.config.dns.proxy_server_nameserver.clear();
    assert!(engine.reload_profile(invalid).is_err());
    assert!(Arc::ptr_eq(&old, &engine.dns_resolver().unwrap()));
    let manager = engine.proxy_manager();
    let choose = |tag| {
        manager
            .outbound_manager()
            .set_selector_proxy("inner", tag)
            .unwrap()
    };
    choose("REJECT");
    assert_eq!(listener.answer(&query, client).flags.rcode, Rcode::SERVFAIL);
    choose("local");
    assert_eq!(listener.answer(&query, client).answers, reply.answers);
    for (url, last) in [
        (dot, 21),
        (doh, 22),
        (&custom(8443, "resolver.example"), 22),
    ] {
        engine.reload_profile(profile(&[url], 3000)).unwrap();
        let dns = engine.dns_resolver().unwrap();
        trust_dns_peer(&dns, &ca);
        let ips = dns
            .resolve_ips("proxy.example", false)
            .unwrap_or_else(|err| panic!("{url}: {err}"));
        assert_eq!(ips, [IpAddr::from([192, 0, 2, last])]);
    }
    assert!(old.resolve_ips("proxy.example", false).is_err());
    assert_eq!(listener.answer(&query, client).flags.rcode, Rcode::SERVFAIL);
    for (port, ttl) in [(8448, 17), (8449, 0)] {
        engine
            .reload_profile(profile(&[&custom(port, "resolver.example")], 3000))
            .unwrap();
        let dns = engine.dns_resolver().unwrap();
        trust_dns_peer(&dns, &ca);
        assert_eq!(dns.address_answer("proxy.example", false).unwrap().ttl, ttl);
    }
    for (port, name) in [
        (8444, "resolver.example"),
        (8445, "resolver.example"),
        (8446, "wrong.example"),
        (8447, "resolver.example"),
    ] {
        engine
            .reload_profile(profile(&[&custom(port, name)], 3000))
            .unwrap();
        let dns = engine.dns_resolver().unwrap();
        if port != 8447 {
            trust_dns_peer(&dns, &ca);
        }
        assert!(
            dns.resolve_ips("proxy.example", false).is_err(),
            "port {port}"
        );
    }
    engine
        .reload_profile(profile(&["tcp://192.0.2.53:54#exit", tcp], 1200))
        .unwrap();
    let started = Instant::now();
    assert_eq!(
        engine
            .dns_resolver()
            .unwrap()
            .resolve_ips("proxy.example", false)
            .unwrap(),
        [IpAddr::from([192, 0, 2, 20])]
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        nodes.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let (resolver_port, _worker) = testing::spawn_udp_server(move |name| {
        tx.send(name.clone()).unwrap();
        Some(Ipv4Addr::LOCALHOST)
    });
    let mut named = profile(&[dot], 3000);
    named
        .config
        .outbounds
        .iter_mut()
        .find(|o| o.tag == "local")
        .unwrap()
        .server = Some("node.invalid".into());
    named.config.dns.proxy_server_nameserver = vec![format!("127.0.0.1:{resolver_port}")];
    engine.reload_profile(named).unwrap();
    let dns = engine.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    assert!(rx.try_recv().is_err());
    assert_eq!(
        dns.resolve_ips("proxy.example", false).unwrap(),
        [IpAddr::from([192, 0, 2, 21])]
    );
    assert_eq!(
        rx.try_recv().unwrap(),
        Name::from_ascii("node.invalid").unwrap()
    );
    assert!(rx.try_recv().is_err());
    assert!(peer.0.wait().unwrap().success());
}

#[test]
fn proxy_dns_follow_requires_independent_bootstrap_for_named_upstreams() {
    use crate::engine::Config;
    let import = |settings: &str| {
        Config::import_yaml(&format!(
            "mixed-port: 17890\ndns:\n  encrypted-dns-follow-outbound-mode: true\n  {settings}\nrules: ['MATCH,REJECT']"
        ))
    };
    let named = "nameserver: ['tls://resolver.example', 'tls://192.0.2.53']";
    let policy = "nameserver-policy: {app.test: ['tcp://resolver.example']}";
    for source in [
        named.to_owned(),
        format!("{named}\n  proxy-server-nameserver: [192.0.2.5]"),
        format!("{named}\n  hosts: {{resolver.example: 192.0.2.2}}\n  use-hosts: false"),
        format!("nameserver: ['tcp://192.0.2.5']\n  {policy}"),
        format!("nameserver: []\n  {policy}"),
    ] {
        let error = import(&source).expect_err("missing bootstrap accepted");
        assert!(
            error.to_string().contains("default-nameserver"),
            "{source}: {error}"
        );
    }
    for source in [
        format!("{named}\n  default-nameserver: [192.0.2.5]"),
        format!("{named}\n  hosts: {{'*.example': [192.0.2.2, 192.0.2.3]}}"),
        format!("nameserver: [192.0.2.5]\n  {policy}"),
        format!("nameserver: []\n  {policy}\n  hosts: {{resolver.example: 192.0.2.2}}"),
    ] {
        let profile = import(&source).unwrap_or_else(|e| panic!("{source}: {e}"));
        Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    }
}

#[test]
fn proxy_dns_follow_rejects_ambiguous_transports_and_preserves_udp() {
    use crate::engine::{Config, Corduit, ProfileEdits};
    let (tx, rx) = std::sync::mpsc::channel();
    let (port, _worker) = testing::spawn_udp_server(move |name| {
        tx.send(name.clone()).unwrap();
        Some(Ipv4Addr::new(192, 0, 2, 40))
    });
    let base = || {
        Config::import_yaml(&format!(
            "mixed-port: 17890\ndns: {{nameserver: ['127.0.0.1:{port}']}}\nrules: ['MATCH,REJECT']"
        ))
        .unwrap()
    };
    let apply = |module: &str| {
        let (edits, _) = ProfileEdits::parse_module(module, &Default::default())?;
        edits.apply(base())
    };
    let enable = "[General]\nencrypted-dns-follow-outbound-mode=true";
    for server in [
        #[cfg(not(feature = "quic"))]
        "h3://192.0.2.53/resolve",
        #[cfg(not(feature = "quic"))]
        "quic://192.0.2.53",
        "192.0.2.53,tcp://192.0.2.53",
        "tls://192.0.2.53,tcp://192.0.2.54",
        "https://192.0.2.53/dns-query,192.0.2.54",
        "tls://192.0.2.53,tcp://192.0.2.53",
        "192.0.2.53,https://192.0.2.53/dns-query",
    ] {
        assert!(
            apply(&format!("{enable}\n[Host]\napi.test=server:{server}")).is_err(),
            "{server}"
        );
    }
    for protocol in ["doh", "DoT", "Dns", "DoH3", "DoQ"] {
        assert!(
            apply(&format!("{enable}\n[Rule]\nPROTOCOL,{protocol},DIRECT")).is_err(),
            "{protocol}"
        );
    }
    let (profile, report) = apply(&format!(
        "{enable}\n[Host]\nblocked.test=server:tcp://192.0.2.53\n[Rule]\nPROTOCOL,DNS,REJECT"
    ))
    .unwrap();
    assert_eq!(report.encrypted_dns_follow_outbound_mode, Some(true));
    let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    assert!(profile.config.dns.encrypted_dns_follow_outbound_mode);
    for option in [
        "fallback: [192.0.2.5]",
        "dnssec: true",
        "nameserver: ['tcp://192.0.2.53#proxy=exit']",
    ] {
        let source = format!(
            "mixed-port: 17890\nproxy-groups: [{{name: exit, type: select, proxies: [DIRECT]}}]\ndns:\n  encrypted-dns-follow-outbound-mode: true\n  proxy-server-nameserver: [192.0.2.1]\n  {option}\n"
        );
        assert!(Config::import_yaml(&source).is_err(), "{option}");
    }
    let engine = Corduit::from_profile(profile).unwrap();
    let dns = engine.dns_resolver().unwrap();
    assert!(dns.resolve_ips("blocked.test", false).is_err());
    assert!(dns.live().unwrap().0.config().dns.upstreams.extra[0].is_empty());
    assert_eq!(
        dns.resolve_ips("regular.test", false).unwrap(),
        [IpAddr::from([192, 0, 2, 40])]
    );
    assert_eq!(
        rx.try_recv().unwrap(),
        Name::from_ascii("regular.test").unwrap()
    );
    assert!(rx.try_recv().is_err());
    let router = engine.proxy_manager().router();
    assert_eq!(router.rule_hits(), [1, 0]);
    assert!(!router.should_sniff("192.0.2.53".parse().unwrap()));
    for port in [53, 443, 853] {
        let decision = router.route(&crate::engine::routing::RouteRequest {
            dst_ip: Some(IpAddr::from([192, 0, 2, 53])),
            dst_port: Some(port),
            ..Default::default()
        });
        assert_eq!(decision.rule_index, Some(1));
    }
}

#[test]
#[cfg(feature = "tls")]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn proxy_dns_racing_doh_and_node_resolution_with_go_resolvers() {
    use crate::engine::{Config, Corduit};
    let (mut peer, [port], ca) = dns_peer(&["proxy"]);
    let (tx, rx) = std::sync::mpsc::channel();
    let (bootstrap, _worker) = testing::spawn_udp_server(move |name| {
        tx.send(name.clone()).unwrap();
        Some(Ipv4Addr::LOCALHOST)
    });
    let profile = |first, server: &str, nodes: &str| {
        let second = if first == 8450 { 8451 } else { 8445 };
        Config::import_yaml(&format!(
            r#"mixed-port: 17890
proxies: [{{name: local, type: socks5, server: {server}, port: {port}}}]
dns:
  encrypted-dns-follow-outbound-mode: true
  nameserver: ['https://192.0.2.53:{first}/test/query#resolver.example', 'https://192.0.2.53:{second}/test/query#resolver.example']
  proxy-server-nameserver: [{nodes}]
  query-budget-ms: 4000
rules: ['PROTOCOL,DOH,local', 'MATCH,REJECT']"#
        )).unwrap()
    };
    // 8450 waits for the wrong-ID connection on 8451 to close, then serves
    // a distinct answer. Both routes must be active before either can win.
    let mut engine = Corduit::from_profile(profile(8450, "127.0.0.1", "")).unwrap();
    let dns = engine.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    let router = engine.proxy_manager().router();
    let expected = [IpAddr::from([192, 0, 2, 23])];
    assert_eq!(dns.resolve_ips("proxy.example", false).unwrap(), expected);
    assert_eq!(router.rule_hits(), [2, 0]);
    assert_eq!(dns.resolve_ips("proxy.example", false).unwrap(), expected);
    assert_eq!(router.rule_hits(), [3, 0]);

    // Resolving the SOCKS node through this same pair must fail before
    // another tunnel starts. A dedicated resolver breaks that recursion.
    engine
        .reload_profile(profile(8450, "node.invalid", ""))
        .unwrap();
    let dns = engine.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    let start = Instant::now();
    assert!(dns.resolve_ips("proxy.example", false).is_err());
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(router.rule_hits(), [2, 0]);
    assert!(rx.try_recv().is_err());
    engine
        .reload_profile(profile(
            8450,
            "node.invalid",
            &format!("'127.0.0.1:{bootstrap}'"),
        ))
        .unwrap();
    let dns = engine.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    assert_eq!(dns.resolve_ips("proxy.example", false).unwrap(), expected);
    assert_eq!(
        rx.try_recv().unwrap(),
        Name::from_ascii("node.invalid").unwrap()
    );
    assert!(rx.try_recv().is_err());

    // A redirect and an invalid DNS reply cannot provide a usable answer.
    engine
        .reload_profile(profile(8444, "127.0.0.1", ""))
        .unwrap();
    let dns = engine.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    let request = Message::query(
        71,
        Name::from_ascii("proxy.example").unwrap(),
        RrType::A,
        true,
    );
    let failed = dns.answer_record(&request);
    assert_eq!(failed.id, 71);
    assert_eq!(failed.flags.rcode, Rcode::SERVFAIL);
    assert!(failed.answers.is_empty());
    assert_eq!(router.rule_hits(), [2, 0]);
    assert!(peer.0.wait().unwrap().success());
}

#[test]
#[cfg(feature = "tls")]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn surge_proxy_dns_follow_with_go_resolvers() {
    use crate::engine::{Config, Corduit, ProfileEdits};
    let (mut peer, [port], ca) = dns_peer(&["proxy"]);
    let (tx, rx) = std::sync::mpsc::channel();
    let (bootstrap, _worker) = testing::spawn_udp_server(move |name| {
        tx.send(name.clone()).unwrap();
        Some(Ipv4Addr::new(192, 0, 2, 53))
    });
    let profile = |lines: &str, rules: &str| {
        let base = Config::import_yaml(&format!(
            r#"mixed-port: 17890
proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}}}]
proxy-groups: [{{name: exit, type: select, proxies: [local, REJECT]}}]
rules: ['MATCH,REJECT']"#
        ))
        .unwrap();
        let module = format!(
            "[General]\ndns-server = 127.0.0.1:{bootstrap}\nencrypted-dns-follow-outbound-mode = true\n{lines}\n[Rule]\n{rules}"
        );
        let (edits, _) = ProfileEdits::parse_module(&module, &Default::default()).unwrap();
        let (profile, report) = edits.apply(base).unwrap();
        assert_eq!(report.encrypted_dns_follow_outbound_mode, Some(true));
        Config::import_binary(&profile.to_binary().unwrap()).unwrap()
    };
    let mut engine = Corduit::from_profile(profile(
        "encrypted-dns-server = tcp://192.0.2.53",
        "PROTOCOL,DNS,exit",
    ))
    .unwrap();
    let router = engine.proxy_manager().router();
    let dns = engine.dns_resolver().unwrap();
    let client = dns.client_policy().unwrap();
    let query = Message::query(
        321,
        Name::from_ascii("proxy.example").unwrap(),
        RrType::A,
        true,
    );
    let ask = || client.answer(&query, Ipv4Addr::LOCALHOST.into());
    let reply = ask();
    assert_eq!(reply.id, 321);
    assert_eq!(
        reply.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 20))
    );
    assert_eq!(
        dns.resolve_ips("proxy.example", false).unwrap(),
        [IpAddr::from([192, 0, 2, 20])]
    );
    assert_eq!(router.rule_hits(), [2, 0]);
    let choose = |tag| {
        engine
            .proxy_manager()
            .outbound_manager()
            .set_selector_proxy("exit", tag)
            .unwrap()
    };
    choose("REJECT");
    assert_eq!(ask().flags.rcode, Rcode::SERVFAIL);
    assert!(dns.resolve_ips("proxy.example", false).is_err());
    choose("local");
    assert_eq!(ask().flags.rcode, Rcode::NOERROR);
    assert!(rx.try_recv().is_err());
    for (lines, rule, last) in [
        (
            "encrypted-dns-server=tls://resolver.example\n[Host]\nresolver.example=192.0.2.53",
            "PROTOCOL,DOT,local",
            21,
        ),
        (
            "[Host]\nresolver.example=192.0.2.53\n*.example=server:https://resolver.example:8443/test/query",
            "AND,((PROTOCOL,DOH),(DOMAIN,resolver.example),(DEST-PORT,8443)),exit",
            22,
        ),
        (
            "[Host]\nproxy.example=server:tcp://resolver.example\nresolver.example=192.0.2.53",
            "DOMAIN,resolver.example,exit",
            20,
        ),
        (
            "encrypted-dns-server=https://resolver.example:8443/test/query",
            "AND,((PROTOCOL,DOH),(IP-CIDR,192.0.2.53/32)),exit",
            22,
        ),
    ] {
        assert!(rx.try_recv().is_err());
        engine.reload_profile(profile(lines, rule)).unwrap();
        assert_eq!(ask().flags.rcode, Rcode::SERVFAIL);
        let current = engine.dns_resolver().unwrap();
        trust_dns_peer(&current, &ca);
        let answer = current
            .resolve_ips("proxy.example", false)
            .unwrap_or_else(|e| panic!("{rule}: {e}"));
        assert_eq!(answer, [IpAddr::from([192, 0, 2, last])]);
        assert_eq!(router.rule_hits(), [1, 0]);
    }
    assert_eq!(
        rx.try_recv().unwrap(),
        Name::from_ascii("resolver.example").unwrap()
    );
    assert!(rx.try_recv().is_err());
    assert!(peer.0.wait().unwrap().success());
}

#[test]
#[cfg(all(feature = "tls", feature = "quic"))]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn proxy_dns_direct_mode_is_instance_local_with_go_resolvers() {
    use crate::engine::{Config, Corduit, proxy_mode};
    let (mut peer, [tcp, doq, h3], ca) = dns_peer(&[]);
    let make = || {
        let profile = Config::import_yaml(&format!(
            r#"mixed-port: 17890
dns:
  encrypted-dns-follow-outbound-mode: true
  nameserver: ['tcp://127.0.0.1:{tcp}']
  nameserver-policy:
    'doq.example': ['quic://127.0.0.1:{doq}#resolver.example']
    'h3.example': ['h3://127.0.0.1:{h3}/test/query#resolver.example']
rules: ['MATCH,REJECT']"#
        ))
        .unwrap();
        Corduit::from_profile(profile).unwrap()
    };
    let direct = make();
    let blocked = make();
    let route = direct.proxy_manager().router();
    route.set_runtime_proxy_mode(proxy_mode::DIRECT);
    let dns = direct.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    let other = blocked.dns_resolver().unwrap();
    trust_dns_peer(&other, &ca);
    for (host, last) in [("tcp.example", 10), ("doq.example", 11), ("h3.example", 12)] {
        assert!(other.resolve_ips(host, false).is_err());
        assert_eq!(
            dns.resolve_ips(host, false).unwrap(),
            [IpAddr::from([192, 0, 2, last])]
        );
        route.set_runtime_proxy_mode(proxy_mode::RULE);
        assert!(dns.resolve_ips(host, false).is_err());
        route.set_runtime_proxy_mode(proxy_mode::DIRECT);
    }
    assert_eq!(blocked.proxy_manager().router().rule_hits(), [3]);
    assert_eq!(route.rule_hits(), [3]);
    assert!(peer.0.wait().unwrap().success());
}

#[test]
#[cfg(all(feature = "tls", feature = "quic"))]
#[ignore = "build tests/fixtures/dns and set CORDUIT_DNS_PEER"]
fn proxy_dns_quic_associations_with_go_resolvers() {
    use crate::engine::{Config, Corduit, ProfileEdits, proxy_mode};
    let (mut peer, [port], ca) = dns_peer(&["quic-proxy"]);
    let fallback = UdpSocket::bind("127.0.0.1:0").unwrap();
    fallback.set_nonblocking(true).unwrap();
    let base = |dns: &str| {
        Config::import_yaml(&format!(
            r#"mixed-port: 17890
proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]
proxy-groups:
  - {{name: inner, type: select, proxies: [local, REJECT]}}
  - {{name: exit, type: fallback, proxies: [inner]}}
  - {{name: disabled, type: select, proxies: [local], disable-udp: true}}
dns:
  proxy-server-nameserver: ['{}']
  {dns}
rules: ['MATCH,REJECT']"#,
            fallback.local_addr().unwrap()
        ))
        .unwrap()
    };
    let module = "[General]\nencrypted-dns-follow-outbound-mode=true\nencrypted-dns-server=quic://resolver.example\n[Host]\nresolver.example=192.0.2.53\nh3.example=server:h3://resolver.example/test/query\n[Rule]\nAND,((PROTOCOL,DOQ),(PROTOCOL,UDP),(DOMAIN,resolver.example)),exit\nAND,((PROTOCOL,DOH3),(IP-CIDR,192.0.2.53/32),(DEST-PORT,443)),inner";
    let (edits, _) = ProfileEdits::parse_module(module, &Default::default()).unwrap();
    let (profile, _) = edits
        .apply(base(&format!(
            "nameserver: ['{}']",
            fallback.local_addr().unwrap()
        )))
        .unwrap();
    let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let mut engine = Corduit::from_profile(profile).unwrap();
    let router = engine.proxy_manager().router();
    let dns = engine.dns_resolver().unwrap();
    trust_dns_peer(&dns, &ca);
    let expect = |resolver: &EngineResolver, host: &str, last| {
        assert_eq!(
            resolver
                .resolve_ips(host, false)
                .unwrap_or_else(|e| panic!("{host}: {e}")),
            [IpAddr::from([192, 0, 2, last])]
        );
    };
    expect(&dns, "doq.example", 31);
    expect(&dns, "h3.example", 32);
    assert_eq!(router.rule_hits(), [1, 1, 0]);
    let choose = |tag| {
        engine
            .proxy_manager()
            .outbound_manager()
            .set_selector_proxy("inner", tag)
            .unwrap()
    };
    choose("REJECT");
    for host in ["doq.example", "h3.example"] {
        assert!(dns.resolve_ips(host, false).is_err());
    }
    choose("local");
    router.set_runtime_proxy_mode(proxy_mode::GLOBAL);
    expect(&dns, "doq.example", 31);
    router.set_runtime_proxy_mode(proxy_mode::RULE);
    let explicit = |url: &str, budget| {
        let profile = base(&format!(
            "nameserver: ['{url}']\n  query-budget-ms: {budget}\n  respect-rules: true"
        ));
        Config::import_binary(&profile.to_binary().unwrap()).unwrap()
    };
    for (url, host, last, ttl) in [
        (
            "quic://192.0.2.53#resolver.example#proxy=exit",
            "doq.example",
            31,
            60,
        ),
        (
            "h3://192.0.2.53/test/query#resolver.example#proxy=inner",
            "h3.example",
            32,
            17,
        ),
        (
            "h3://192.0.2.53:8443/test/query#resolver.example#proxy=inner",
            "h3.example",
            32,
            0,
        ),
    ] {
        engine.reload_profile(explicit(url, 3000)).unwrap();
        let current = engine.dns_resolver().unwrap();
        trust_dns_peer(&current, &ca);
        let query = Message::query(513, Name::from_ascii(host).unwrap(), RrType::A, true);
        let reply = current.answer_record(&query);
        assert_eq!(reply.id, 513);
        assert_eq!(reply.flags.rcode, Rcode::NOERROR, "{url}");
        assert_eq!(reply.answers[0].ttl, ttl);
        assert_eq!(
            reply.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, last))
        );
    }
    for (url, trust) in [
        ("quic://192.0.2.53#resolver.example#proxy=disabled", true),
        ("quic://192.0.2.53#wrong.example#proxy=exit", true),
        (
            "h3://192.0.2.53/test/query#resolver.example#proxy=exit",
            false,
        ),
        ("quic://192.0.2.53:8853#resolver.example#proxy=exit", true),
        ("quic://192.0.2.53:8854#resolver.example#proxy=exit", true),
        ("quic://192.0.2.53:8855#resolver.example#proxy=exit", true),
        ("quic://192.0.2.53:8856#resolver.example#proxy=exit", true),
        (
            "h3://192.0.2.53:8444/test/query#resolver.example#proxy=exit",
            true,
        ),
        (
            "h3://192.0.2.53:8445/test/query#resolver.example#proxy=exit",
            true,
        ),
        (
            "h3://192.0.2.53:8446/test/query#resolver.example#proxy=exit",
            true,
        ),
    ] {
        engine.reload_profile(explicit(url, 1000)).unwrap();
        let current = engine.dns_resolver().unwrap();
        if trust {
            trust_dns_peer(&current, &ca);
        }
        let host = if url.starts_with("quic:") {
            "doq.example"
        } else {
            "h3.example"
        };
        let started = Instant::now();
        assert!(current.resolve_ips(host, false).is_err(), "{url}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    assert_eq!(
        fallback.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(peer.0.wait().unwrap().success());
}

#[test]
fn imported_host_policy_never_falls_through_to_a_live_selector_or_default() {
    let capture = UdpSocket::bind("127.0.0.1:0").unwrap();
    capture.set_nonblocking(true).unwrap();
    let server = capture.local_addr().unwrap().to_string();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![server.clone()],
        policy: [
            ("*.*.scope.test".into(), vec![server.clone()]),
            ("api.scope.test".into(), vec!["invalid..server:0".into()]),
            ("rule-set:local".into(), vec![server]),
        ]
        .into(),
        ..Default::default()
    })
    .unwrap();
    assert!(engine.client_policy().is_none());
    assert!(engine.resolve_ips("api.scope.test", false).is_err());
    engine.bind_policy(Arc::new(|_, _| {
        panic!("static DNS rule reached a live selector")
    }));
    assert!(engine.uses_policy("other.scope.test"));
    assert!(engine.resolve_ips("api.scope.test", true).is_err());
    let query = Message::query(
        1,
        Name::from_ascii("API.scope.test.").unwrap(),
        RrType::TXT,
        true,
    );
    let client = engine.client_policy().unwrap();
    assert_eq!(
        client
            .answer(&query, Ipv4Addr::LOCALHOST.into())
            .flags
            .rcode,
        Rcode::SERVFAIL
    );
    assert_eq!(engine.answer_record(&query).flags.rcode, Rcode::SERVFAIL);
    assert_eq!(engine.live_policy_stats().count(), 0);
    assert_eq!(
        capture.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn no_ipv6_keeps_ipv6_transport_but_sends_only_a_queries() {
    let upstream = UdpSocket::bind("[::1]:0").unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        ipv6: false,
        nameservers: vec![upstream.local_addr().unwrap().to_string()],
        ..Default::default()
    })
    .unwrap();
    let host = "only-a.example";
    let name = Name::from_ascii(host).unwrap();
    let query = Message::query(73, name.clone(), RrType::AAAA, true);
    let client = engine.client_policy().unwrap();
    for response in [
        client.answer(&query, Ipv4Addr::LOCALHOST.into()),
        engine.answer_record(&query),
    ] {
        assert_eq!(response.flags.rcode, Rcode::NOERROR);
        assert!(response.answers.is_empty());
    }
    std::thread::scope(|scope| {
        let lookup = scope.spawn(|| engine.resolve(host, 443));
        let mut buf = [0; 4096];
        let (n, peer) = upstream.recv_from(&mut buf).unwrap();
        let message = Message::parse(&buf[..n]).unwrap();
        assert_eq!(message.question().unwrap().qtype, RrType::A);
        assert_eq!(message.question().unwrap().qname, name);
        let mut reply = answer(&message);
        reply.answers.push(address(name));
        upstream.send_to(&reply.to_bytes().unwrap(), peer).unwrap();
        assert_eq!(
            lookup.join().unwrap().unwrap(),
            [SocketAddr::from(([192, 0, 2, 18], 443))]
        );
    });
    assert!(engine.resolve("::1", 443).unwrap()[0].is_ipv6());
    upstream.set_nonblocking(true).unwrap();
    assert_eq!(
        upstream.recv(&mut [0; 512]).unwrap_err().kind(),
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
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    // Let the store create its own 0700 directory even with a permissive umask.
    let dir = temp.path().join("cache");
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
    assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
    let alias = dir.join("alias");
    std::fs::write(&path, b"private").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.config("engine").is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    store.config("engine").unwrap();
    // Some Android userdebug images deny link(2) to the shell. The emulator
    // runner can stage a shell-owned pair before starting this unprivileged test.
    let staged = cfg!(target_os = "android")
        && std::env::var("CORDUIT_TEST_SNAPSHOT_LINK").as_deref() == Ok("1");
    if staged {
        let staging = std::env::temp_dir().join("snapshot-links");
        std::fs::rename(staging.join("first"), &path).unwrap();
        std::fs::rename(staging.join("second"), &alias).unwrap();
    } else {
        std::fs::hard_link(&path, &alias).unwrap();
    }
    let info = path.symlink_metadata().unwrap();
    let other = alias.symlink_metadata().unwrap();
    assert!(info.is_file() && other.is_file());
    assert_eq!((info.dev(), info.ino()), (other.dev(), other.ino()));
    assert_eq!(info.nlink(), 2);
    assert!(store.config("engine").is_err());
    std::fs::remove_file(&alias).unwrap();
    store.config("engine").unwrap();
    std::fs::rename(&path, &alias).unwrap();
    symlink(&alias, &path).unwrap();
    assert!(store.config("engine").is_err());
}

#[test]
fn volatile_flush_isolates_late_replies_for_default_and_dynamic_lookups() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let upstream = vec![socket.local_addr().unwrap().to_string()];
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: upstream.clone(),
        policy: [("rule-set:local".into(), upstream)].into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, name| Some(name == "dynamic.test")));
    for host in ["default.test", "dynamic.test"] {
        let receive = |last| {
            let mut buf = [0; 4096];
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            let query = Message::parse(&buf[..n]).unwrap();
            let question = query.question().unwrap();
            assert_eq!(question.qname, Name::from_ascii(host).unwrap());
            assert_eq!(question.qtype, RrType::A);
            let mut reply = answer(&query);
            let mut record = address(question.qname.clone());
            record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, last));
            reply.answers.push(record);
            (reply.to_bytes().unwrap(), peer)
        };
        let lookup = || engine.resolve_ips(host, false).unwrap();
        std::thread::scope(|scope| {
            let first = scope.spawn(lookup);
            let (old, to_old) = receive(1);
            engine.clear_memory_cache().unwrap();
            let second = scope.spawn(lookup);
            let (new, to_new) = receive(2);
            socket.send_to(&new, to_new).unwrap();
            assert_eq!(second.join().unwrap(), [IpAddr::from([192, 0, 2, 2])]);
            socket.send_to(&old, to_old).unwrap();
            assert_eq!(first.join().unwrap(), [IpAddr::from([192, 0, 2, 1])]);
            assert_eq!(lookup(), [IpAddr::from([192, 0, 2, 2])]);
        });
    }
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        socket.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn volatile_flush_is_atomic_across_dns_roles_fallback_and_live_groups() {
    use std::sync::atomic::{AtomicU8, Ordering};
    let version = Arc::new(AtomicU8::new(1));
    let answer_version = Arc::clone(&version);
    let (port, _worker) = testing::spawn_udp_server(move |_| {
        Some(Ipv4Addr::new(
            1,
            1,
            1,
            answer_version.load(Ordering::Acquire),
        ))
    });
    let servers = vec![format!("127.0.0.1:{port}")];
    let policy = HashMap::from([("rule-set:test".to_owned(), servers.clone())]);
    let engine = EngineResolver::with_country_lookup(
        EngineDnsSettings {
            nameservers: servers.clone(),
            direct_servers: servers.clone(),
            proxy_servers: servers.clone(),
            policy: policy.clone(),
            proxy_policy: policy,
            fallback: servers,
            fallback_domain: vec!["fallback.test".into()],
            geoip: true,
            ..Default::default()
        },
        |_| Some(Arc::new(|_, _| true)),
    )
    .unwrap();
    engine.bind_policy(Arc::new(|_, host| Some(host == "live.test")));
    let check = |last| {
        for (role, host) in [
            (DnsRole::General, "general.test"),
            (DnsRole::General, "fallback.test"),
            (DnsRole::General, "live.test"),
            (DnsRole::Direct, "direct.test"),
            (DnsRole::ProxyServer, "node.test"),
            (DnsRole::ProxyServer, "live.test"),
        ] {
            let expected = std::net::SocketAddr::from(([1, 1, 1, last], 443));
            assert_eq!(
                engine.resolve_socket(role, host, 443).unwrap(),
                [expected],
                "{role:?} {host}"
            );
        }
        assert_eq!(engine.live_policy_stats().count(), 2);
    };
    check(1);
    let (_, fallback) = engine.live().unwrap();
    let fallback = fallback.unwrap();
    version.store(2, Ordering::Release);
    let held = engine.proxy.as_ref().unwrap().live.read();
    assert_eq!(
        engine.clear_memory_cache().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(held);
    check(1);
    engine.clear_memory_cache().unwrap();
    assert!(fallback.is_shutting_down());
    assert!(engine.stats().is_none());
    assert_eq!(engine.live_policy_stats().count(), 0);
    check(2);

    let hosts = EngineResolver::from_settings(EngineDnsSettings {
        hosts: [("only.test".into(), IpAddr::from([192, 0, 2, 1]))].into(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        hosts.clear_memory_cache().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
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
            path: dir.path().join("dns").to_string_lossy().into_owned(),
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
        assert_eq!(
            dns.clear_memory_cache().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(dns.persist_cache().unwrap() >= 3);
        dns.retire_writers();
        assert!(dns.proxy.as_ref().unwrap().live().is_none());
        assert!(dns.direct.as_ref().unwrap().live().is_none());
        let snapshots = dir
            .path()
            .join("dns")
            .read_dir()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                entry.file_name().into_string().unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(snapshots.len(), 3, "{snapshots:?}");
        for role in ["engine", "direct", "proxy-server"] {
            let suffix = format!("-{role}.rxc");
            assert!(
                snapshots.iter().any(|name| name.ends_with(&suffix)),
                "{snapshots:?}"
            );
        }
    }
}

#[test]
#[ignore = "replaces the physical DNS snapshot, run serially"]
fn network_change_refreshes_physical_dns_without_default_leaks() {
    use crate::dns::physical;
    use crate::engine::Config;
    let catch = UdpSocket::bind("127.0.0.1:0").unwrap();
    catch.set_nonblocking(true).unwrap();
    let profile = Config::import_yaml(&format!(
        "mixed-port: 17890\ndns:\n  nameserver: ['{}']\n  aliases: {{alias.test: lan.test}}\n  nameserver-policy: {{lan.test: ['system://physical']}}",
        catch.local_addr().unwrap()
    )).unwrap();
    let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let engine = EngineResolver::from_settings(copy.config.dns.resolver_settings()).unwrap();
    let default = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![Upstream::PHYSICAL.into()],
        ..Default::default()
    })
    .unwrap();
    let name = Name::from_ascii("lan.test").unwrap();
    let request = Message::query(87, name, RrType::A, true);
    let client = Ipv4Addr::LOCALHOST.into();
    let notify = |servers| {
        crate::rpc::dispatch_trusted(
            "notify_network_change",
            &nextjson::json!({"system_dns": servers}),
        )
    };
    notify(Vec::<String>::new()).unwrap();
    let listener = engine.client_policy().unwrap();
    let plain = default.client_policy().unwrap();
    assert!(default.client_resolver().is_none());
    let (port, _explicit) = testing::spawn_udp_server(|name| {
        assert_eq!(name.to_ascii(), "public.test");
        Some(Ipv4Addr::new(192, 0, 2, 21))
    });
    let mixed = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![format!("127.0.0.1:{port}"), Upstream::PHYSICAL.into()],
        policy: [("+.private.test".into(), vec![Upstream::PHYSICAL.into()])].into(),
        ..Default::default()
    })
    .unwrap();
    let dual = mixed.client_policy().unwrap();
    let closed = || {
        // A standalone literal remains available in the ordinary default
        // group. A private suffix must never leak into that group.
        let public = Message::query(
            88,
            Name::from_ascii("public.test").unwrap(),
            RrType::A,
            true,
        );
        let private = Message::query(
            89,
            Name::from_ascii("db.private.test").unwrap(),
            RrType::A,
            true,
        );
        assert_eq!(
            mixed.resolve_ips("public.test", false).unwrap(),
            [IpAddr::from([192, 0, 2, 21])]
        );
        assert_eq!(
            dual.answer(&public, client).answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 21))
        );
        assert!(mixed.resolve_ips("db.private.test", false).is_err());
        assert_eq!(dual.answer(&private, client).flags.rcode, Rcode::SERVFAIL);
        for resolver in [&engine, &default] {
            assert!(resolver.resolve_ips("lan.test", false).is_err());
        }
        for policy in [&listener, &plain] {
            assert_eq!(policy.answer(&request, client).flags.rcode, Rcode::SERVFAIL);
        }
    };
    closed();
    for last in [17, 18] {
        let ip = Ipv4Addr::new(192, 0, 2, last);
        let (port, _thread) = testing::spawn_udp_server(move |q| {
            assert_eq!(q.to_ascii(), "lan.test");
            Some(ip)
        });
        physical::change(Some(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]));
        for resolver in [&engine, &default] {
            assert_eq!(
                resolver.resolve_ips("lan.test", false).unwrap(),
                [IpAddr::from(ip)]
            );
        }
        assert_eq!(
            engine.resolve_ips("alias.test", false).unwrap(),
            [IpAddr::from(ip)]
        );
        for policy in [&listener, &plain] {
            assert_eq!(
                policy.answer(&request, client).answers[0].rdata,
                RData::A(ip)
            );
        }
    }
    assert!(notify(vec!["127.0.0.1".into()]).is_err());
    closed();
    assert_eq!(
        catch.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    physical::change(None);
}

#[test]
fn physical_dns_accepts_only_bounded_snapshots_and_explicit_groups() {
    use crate::dns::physical::parse;
    use crate::engine::Config;
    let snapshot = parse(&nextjson::json!([
        "10.0.0.53",
        "::ffff:10.0.0.53",
        "2001:db8::1"
    ]))
    .unwrap();
    assert_eq!(
        snapshot,
        [
            "10.0.0.53:53".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:53".parse().unwrap()
        ]
    );
    for bad in [
        "::1",
        "::",
        "fe80::53",
        "::ffff:127.0.0.1",
        "255.255.255.255",
        "ff02::1",
        "host",
        "192.0.2.1:53",
    ] {
        assert!(parse(&nextjson::json!([bad])).is_err(), "{bad}");
    }
    let too_many = vec!["10.0.0.1"; 17];
    assert!(parse(&nextjson::json!(too_many)).is_err());
    for row in [
        "nameserver: ['system://physical', 'https://1.1.1.1/dns-query']",
        "nameserver: ['system://physical'], fallback: [8.8.8.8]",
        "nameserver: ['system://physical'], persist: {path: dns}",
        "default-nameserver: ['system://physical']",
        "nameserver-policy: {lan.test: ['system://physical', '192.0.2.1']}",
        "nameserver: ['system://physical:53']",
    ] {
        assert!(
            Config::import_yaml(&format!("mixed-port: 17890\ndns: {{{row}}}")).is_err(),
            "{row}"
        );
    }
}

#[test]
#[ignore = "changes the process network generation, run serially"]
fn network_change_retires_idle_snapshot_roles_and_separates_overlapping_writers() {
    use std::sync::atomic::{AtomicU8, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let version = Arc::new(AtomicU8::new(1));
    let current = version.clone();
    let (port, _server) = testing::spawn_udp_server(move |_| {
        Some(Ipv4Addr::new(192, 0, 2, current.load(Ordering::Acquire)))
    });
    let servers = vec![format!("127.0.0.1:{port}")];
    let settings = EngineDnsSettings {
        ipv6: false,
        nameservers: servers.clone(),
        direct_servers: servers.clone(),
        proxy_servers: servers,
        persist: Some(DnsPersistence {
            path: dir.path().join("dns").to_string_lossy().into_owned(),
            save_interval_ms: 0,
            frame_limit: 1024 * 1024,
        }),
        ..Default::default()
    };
    let build = || EngineResolver::from_settings(settings.clone()).unwrap();
    let check = |engine: &EngineResolver, role, last| {
        let expected = SocketAddr::from(([192, 0, 2, last], 443));
        assert_eq!(
            engine.resolve_socket(role, "cached.example", 443).unwrap(),
            [expected]
        );
    };
    let first = build();
    for role in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer] {
        check(&first, role, 1);
    }
    assert_eq!(first.persist_cache().unwrap(), 3);
    first.retire_writers();
    version.store(2, Ordering::Release);
    let active = build();
    check(&active, DnsRole::General, 1);
    let overlapping = build();
    check(&overlapping, DnsRole::General, 2);
    assert!(overlapping.persist_cache().is_err());
    overlapping.retire_writers();
    assert_eq!(active.persist_cache().unwrap(), 1);
    // Neither child resolver has opened its snapshot since the last restart.
    crate::signal::network_changed();
    active.retire_writers();
    let next = build();
    for role in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer] {
        check(&next, role, 2);
    }
    next.retire_writers();
    version.store(3, Ordering::Release);
    let restored = build();
    for role in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer] {
        check(&restored, role, 2);
    }
}

#[test]
#[ignore = "changes the process network generation, run serially"]
fn network_change_keeps_udp_and_established_tcp_on_the_same_listener() {
    use crate::dns::server::ManagedServer;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicU8, Ordering};
    let timeout = Duration::from_secs(5);
    let (arrived, wait) = std::sync::mpsc::channel();
    let (finish, release) = std::sync::mpsc::channel();
    let version = Arc::new(AtomicU8::new(1));
    let current = version.clone();
    let (port, _server) = testing::spawn_udp_server(move |host| {
        let value = current.load(Ordering::Acquire);
        if value == 1 && host == &Name::from_ascii("slow.example").unwrap() {
            arrived.send(()).unwrap();
            release.recv_timeout(timeout).unwrap();
        }
        Some(Ipv4Addr::new(192, 0, 2, value))
    });
    let upstream = vec![format!("127.0.0.1:{port}")];
    let engine = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: upstream.clone(),
        policy: [("rule-set:local".into(), upstream)].into(),
        ..Default::default()
    })
    .unwrap();
    engine.bind_policy(Arc::new(|_, name| Some(name == "group.example")));
    let listener = ManagedServer::start(&engine, "127.0.0.1:0".parse().unwrap(), false).unwrap();
    let addr = listener.addr().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(timeout)).unwrap();
    udp.connect(addr).unwrap();
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).unwrap();
    tcp.set_read_timeout(Some(timeout)).unwrap();
    tcp.set_write_timeout(Some(timeout)).unwrap();
    let packet = |id, host: &str| {
        Message::query(id, Name::from_ascii(host).unwrap(), RrType::A, true)
            .to_bytes()
            .unwrap()
    };
    let mut tcp_query = |id, host: &str| {
        let query = packet(id, host);
        tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
        tcp.write_all(&query).unwrap();
        let mut size = [0; 2];
        tcp.read_exact(&mut size).unwrap();
        let mut frame = vec![0; u16::from_be_bytes(size) as usize];
        tcp.read_exact(&mut frame).unwrap();
        let reply = Message::parse(&frame).unwrap();
        assert_eq!(reply.id, id);
        reply.answers[0].rdata.clone()
    };
    let receive = |id| {
        let mut buf = [0; 4096];
        let n = udp.recv(&mut buf).unwrap();
        let reply = Message::parse(&buf[..n]).unwrap();
        assert_eq!(reply.id, id);
        reply
    };
    let address = |last| RData::A(Ipv4Addr::new(192, 0, 2, last));
    assert_eq!(tcp_query(1, "main.example"), address(1));
    udp.send(&packet(2, "group.example")).unwrap();
    assert_eq!(receive(2).answers[0].rdata, address(1));
    udp.send(&packet(3, "slow.example")).unwrap();
    wait.recv_timeout(timeout).unwrap();
    version.store(2, Ordering::Release);
    crate::signal::network_changed();
    finish.send(()).unwrap();
    let late = receive(3);
    assert_eq!(late.flags.rcode, Rcode::SERVFAIL);
    assert!(late.answers.is_empty());
    assert_eq!(tcp_query(4, "group.example"), address(2));
    udp.send(&packet(5, "main.example")).unwrap();
    assert_eq!(receive(5).answers[0].rdata, address(2));
    assert_eq!(tcp_query(6, "slow.example"), address(2));
    assert_eq!(listener.addr(), Some(addr));
    listener.stop();
}

#[test]
#[ignore = "changes the process network generation, run serially"]
fn network_change_rebuilds_listener_and_snapshots_and_rejects_late_answers() {
    use std::sync::atomic::{AtomicU8, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let version = Arc::new(AtomicU8::new(11));
    let current = version.clone();
    let (arrived, wait) = std::sync::mpsc::channel();
    let (finish, release) = std::sync::mpsc::channel();
    let (port, _server) = testing::spawn_udp_server(move |host| {
        let value = current.load(Ordering::SeqCst);
        if value == 11 && host == &Name::from_ascii("late.example").unwrap() {
            arrived.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        Some(Ipv4Addr::new(192, 0, 2, value))
    });
    let settings = EngineDnsSettings {
        nameservers: vec![format!("127.0.0.1:{port}")],
        persist: Some(DnsPersistence {
            // Exercise the production 0700 directory creation even when the
            // Android shell grants group write access to ordinary temp dirs.
            path: dir.path().join("dns").to_string_lossy().into_owned(),
            save_interval_ms: 0,
            frame_limit: 1024 * 1024,
        }),
        ..Default::default()
    };
    let engine = EngineResolver::from_settings(settings.clone()).unwrap();
    let listener = engine.client_policy().unwrap();
    listener.start_maintenance();
    *listener.limiter.lock() = recurse_x::policy::RateLimiter::new(2.0, 0.0, 4);
    let ip = Ipv4Addr::LOCALHOST.into();
    let request = Message::query(
        42,
        Name::from_ascii("cached.example").unwrap(),
        RrType::A,
        true,
    );
    let check = |last| {
        let expected = Ipv4Addr::new(192, 0, 2, last);
        assert_eq!(
            engine.resolve_ips("cached.example", false).unwrap(),
            [IpAddr::V4(expected)]
        );
        assert_eq!(
            listener.answer(&request, ip).answers[0].rdata,
            RData::A(expected)
        );
    };
    check(11);
    assert!(engine.persist_cache().unwrap() > 0);
    assert!(listener.primary().persist_cache().unwrap() > 0);
    let first = listener.primary();
    let queued = engine
        .routed_query(Name::from_ascii("cached.example").unwrap())
        .unwrap();
    std::thread::scope(|scope| {
        let late = scope.spawn(|| engine.resolve_ips("late.example", false));
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        version.store(22, Ordering::SeqCst);
        crate::signal::network_changed();
        finish.send(()).unwrap();
        assert_eq!(
            late.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    });
    assert_eq!(
        engine.persist_cache().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        queued.family(RrType::A).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(queued.answer(&request, None).flags.rcode, Rcode::SERVFAIL);
    check(22);
    assert_eq!(listener.answer(&request, ip).flags.rcode, Rcode::REFUSED);
    assert!(first.is_shutting_down());
    assert!(!Arc::ptr_eq(&first, &listener.primary()));
    assert_eq!(
        engine.resolve_ips("late.example", false).unwrap(),
        [IpAddr::from([192, 0, 2, 22])]
    );
    drop(listener);
    engine.retire_writers();
    version.store(33, Ordering::SeqCst);
    let fresh = EngineResolver::from_settings(settings.clone()).unwrap();
    assert_eq!(
        fresh.resolve_ips("cached.example", false).unwrap(),
        [IpAddr::from([192, 0, 2, 22])]
    );
    let client = fresh.client_policy().unwrap();
    client.start_maintenance();
    assert_eq!(
        client.answer(&request, ip).answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 22))
    );
    // A restart without a query after handover must also retire both final saves.
    crate::signal::network_changed();
    drop(client);
    fresh.retire_writers();
    let restarted = EngineResolver::from_settings(settings).unwrap();
    assert_eq!(
        restarted.resolve_ips("cached.example", false).unwrap(),
        [IpAddr::from([192, 0, 2, 33])]
    );
    assert_eq!(
        restarted
            .client_policy()
            .unwrap()
            .answer(&request, ip)
            .answers[0]
            .rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 33))
    );
    restarted.retire_writers();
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
    let other_handle = (*listener).clone();
    let server =
        crate::dns::DnsServer::start_managed(listener, "127.0.0.1:0".parse().unwrap(), false)
            .unwrap();
    assert!(dns.client_resolver().unwrap().config().persist.is_none());
    assert!(
        dns.client_policy()
            .unwrap()
            .primary()
            .config()
            .persist
            .is_none()
    );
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
    // A Resolver clone still owns the cache even after the listener stops.
    assert!(dns.client_resolver().unwrap().config().persist.is_none());
    drop(other_handle);
    let restored_listener = dns.client_resolver().unwrap();
    assert!(restored_listener.config().persist.is_some());
    restored_listener.resolve(&name, RrType::A).unwrap();
    assert_eq!(restored_listener.stats_snapshot().cache_hits, 1);
    let fallback = dns
        .plan
        .build_fallback(
            active.config().dns.upstreams.default.clone(),
            courierust::courierust_net::outbound::generation(),
            &mut Vec::new(),
        )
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
