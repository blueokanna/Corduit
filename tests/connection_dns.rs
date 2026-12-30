//! Exercise the mixed listener, the final dialer and the live connection list
//! against a loopback DNS server. A remote SOCKS5 target stays a domain.
#![cfg(feature = "std")]

use corduit::engine::connection_tracker::global_tracker;
use recurse_x::{Message, Name, RData, Record, RrType, qtype::RrClass};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

fn connect(proxy: SocketAddr, host: &str, port: u16, http: bool) -> TcpStream {
    let mut client = TcpStream::connect_timeout(&proxy, TIMEOUT).unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    if http {
        write!(
            client,
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = String::new();
        let mut reader = BufReader::new(&client);
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    } else {
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 3, host.len() as u8])
            .unwrap();
        client.write_all(host.as_bytes()).unwrap();
        client.write_all(&port.to_be_bytes()).unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
    }
    client.write_all(b"ping").unwrap();
    let mut reply = [0; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    client
}

fn dns_reply(query: &Message, address: Ipv4Addr) -> Vec<u8> {
    let q = query.question().unwrap();
    let mut reply = Message::new(query.id);
    reply.flags.qr = true;
    reply.flags.ra = true;
    reply.flags.rd = query.flags.rd;
    reply.questions.clone_from(&query.questions);
    if q.qtype == RrType::A {
        reply.answers.push(Record {
            name: q.qname.clone(),
            rr_type: RrType::A,
            class: RrClass::IN,
            ttl: 60,
            rdata: RData::A(address),
        });
    }
    reply.to_bytes().unwrap()
}

struct Nameserver {
    stop: Arc<AtomicBool>,
    wake: UdpSocket,
    worker: Option<JoinHandle<[bool; 2]>>,
}

impl Nameserver {
    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(endpoint) = self.wake.local_addr() {
            let _ = self.wake.send_to(&[], endpoint);
        }
    }

    fn finish(self) {
        self.finish_with_ipv6(true);
    }

    fn finish_with_ipv6(mut self, ipv6: bool) {
        self.signal_stop();
        assert_eq!(self.worker.take().unwrap().join().unwrap(), [true, ipv6]);
    }
}

impl Drop for Nameserver {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.signal_stop();
            let _ = worker.join();
        }
    }
}

fn nameserver(address: Ipv4Addr) -> (SocketAddr, Nameserver) {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    // On Windows a datagram can be lost when it races a receive timeout.
    // Wake the fixture explicitly and keep a timeout only as a shutdown fallback.
    dns.set_read_timeout(Some(TIMEOUT)).unwrap();
    let wake = dns.try_clone().unwrap();
    let endpoint = dns.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let running = stop.clone();
    let worker = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        let mut seen = [false; 2];
        // An empty AAAA answer without an SOA need not be cached. Keep
        // answering while the test uses this upstream across roles and dials.
        while !running.load(Ordering::Acquire) {
            let (n, from) = match dns.recv_from(&mut buf) {
                Ok((0, from)) if from == endpoint && running.load(Ordering::Acquire) => break,
                Ok(packet) => packet,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    continue;
                }
                Err(e) => panic!("loopback DNS receive failed: {e}"),
            };
            let query = Message::parse(&buf[..n]).unwrap();
            let q = query.question().unwrap();
            assert_eq!(q.qname, Name::from_ascii("shared.test").unwrap());
            match q.qtype {
                RrType::A => seen[0] = true,
                RrType::AAAA => seen[1] = true,
                other => panic!("unexpected query type {other:?}"),
            }
            dns.send_to(&dns_reply(&query, address), from).unwrap();
        }
        seen
    });
    (
        endpoint,
        Nameserver {
            stop,
            wake,
            worker: Some(worker),
        },
    )
}

fn profile(port: u16, dns: SocketAddr, concurrent: bool) -> corduit::engine::Config {
    nextjson::from_str(&format!(
        r#"{{
        "general":{{"mode":"rule","tcp_concurrent":{concurrent},"log_level":"warn"}},
        "dns":{{"enable":true,"listen":"127.0.0.1:0","nameservers":["{dns}"]}},
        "inbounds":[{{"type":"mixed","tag":"mixed","listen":"127.0.0.1","port":{port}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
        "rules":[{{"type":"match","outbound":"DIRECT"}}]
    }}"#
    ))
    .unwrap()
}

#[test]
fn live_providers_switch_dial_and_listener_caches_without_restarting() {
    use corduit::common::socket::DnsRole;
    use corduit::engine::Config;
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("domains.txt");
    std::fs::write(&path, "+.shared.test\n").unwrap();
    let path_json = nextjson::to_string(&path.to_string_lossy().as_ref()).unwrap();
    let (general, a) = nameserver(Ipv4Addr::new(192, 0, 2, 1));
    let (private, b) = nameserver(Ipv4Addr::new(192, 0, 2, 2));
    let (node, c) = nameserver(Ipv4Addr::new(192, 0, 2, 3));
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = inbound.local_addr().unwrap().port();
    let source = format!(
        r#"{{"mixed-port":{port},"rule-providers":{{"work":{{"type":"file","behavior":"domain","format":"text","path":{path_json}}}}},
        "geosite-providers":{{"local":"work"}},
        "dns":{{"enable":true,"listen":"127.0.0.1:0","nameserver":["{general}"],
            "nameserver-policy":{{"geosite:local,other.test":"{private}"}},
            "direct-nameserver":["{general}"],"direct-nameserver-follow-policy":true,
            "proxy-server-nameserver-policy":{{"rule-set:work":"{node}"}}}},"rules":["MATCH,DIRECT"]}}"#
    );
    let profile = Config::import_json(&source).unwrap();
    assert!(
        profile
            .config
            .dns
            .nameserver_policy
            .contains_key("rule-set:work,other.test")
    );
    let mut engine = corduit::Corduit::from_profile(profile).unwrap();
    assert!(engine.dns_listener_addr().is_none());
    drop(inbound);
    engine.start().unwrap();
    let listen = engine.dns_listener_addr().unwrap();
    assert_ne!(listen.port(), 0);
    let dial = engine.dial_context();
    let check = |expected: [u8; 3]| {
        for (role, last) in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer]
            .into_iter()
            .zip(expected)
        {
            let ips = dial
                .clone()
                .for_role(role)
                .resolve_host_all("SHARED.test.", TIMEOUT)
                .unwrap();
            assert_eq!(ips, [Ipv4Addr::new(192, 0, 2, last)]);
        }
    };
    let packet = Message::query(
        42,
        Name::from_ascii("shared.test").unwrap(),
        RrType::A,
        true,
    )
    .to_bytes()
    .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut stream = TcpStream::connect_timeout(&listen, TIMEOUT).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut query = |last| {
        let mut buf = [0; 4096];
        client.send_to(&packet, listen).unwrap();
        let n = client.recv(&mut buf).unwrap();
        let udp = Message::parse(&buf[..n]).unwrap();
        stream
            .write_all(&(packet.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&packet).unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        let bytes = &mut buf[..usize::from(u16::from_be_bytes(len))];
        stream.read_exact(bytes).unwrap();
        for answer in [udp, Message::parse(bytes).unwrap()] {
            assert_eq!(answer.id, 42);
            assert_eq!(
                answer.answers[0].rdata,
                RData::A(Ipv4Addr::new(192, 0, 2, last))
            );
        }
    };
    let groups = |engine: &corduit::Corduit| {
        engine
            .dns_resolver()
            .unwrap()
            .live_policy_stats()
            .map(|(role, id, stats)| (role, id, stats.queries))
            .collect::<Vec<_>>()
    };
    assert!(groups(&engine).is_empty());
    check([2, 2, 3]);
    query(2);
    // DIRECT follows the ordinary policy, both families count, and neither
    // the UDP nor the TCP listener shares the engine's counters.
    assert_eq!(
        groups(&engine),
        [(DnsRole::General, 2, 4), (DnsRole::ProxyServer, 2, 2)]
    );
    let router = engine.proxy_manager().router();
    std::fs::write(&path, "other.test\n").unwrap();
    router
        .rule_provider_manager()
        .reload_provider("work")
        .unwrap();
    check([1, 1, 1]);
    query(1);
    std::fs::write(&path, "+.shared.test\n").unwrap();
    router
        .rule_provider_manager()
        .reload_provider("work")
        .unwrap();
    check([2, 2, 3]);
    query(2);
    // A failed refresh must preserve the last good index.
    std::fs::remove_file(&path).unwrap();
    assert!(
        router
            .rule_provider_manager()
            .reload_provider("work")
            .is_err()
    );
    query(2);
    std::fs::write(&path, "+.shared.test\n").unwrap();
    // Leave an incomplete length prefix open when the listener is replaced.
    stream.write_all(&[0]).unwrap();
    let mut invalid = Config::import_json(&source).unwrap();
    invalid.rule_providers.clear();
    assert!(engine.reload_profile(invalid).is_err());
    assert_eq!(engine.dns_listener_addr(), Some(listen));
    check([2, 2, 3]);
    let override_rule = source.replace(
        "\"geosite:local,other.test\"",
        &format!("\"shared.test\":\"{general}\",\"geosite:local,other.test\""),
    );
    engine
        .reload_profile(Config::import_json(&override_rule).unwrap())
        .unwrap();
    check([1, 1, 3]);
    assert_eq!(groups(&engine), [(DnsRole::ProxyServer, 2, 2)]);
    match stream.read(&mut [0]) {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("retired DNS listener kept a partial frame open: {other:?}"),
    }
    let replacement = engine.dns_listener_addr().unwrap();
    client.send_to(&packet, replacement).unwrap();
    let mut bytes = [0; 512];
    let n = client.recv(&mut bytes).unwrap();
    assert_eq!(
        Message::parse(&bytes[..n]).unwrap().answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 1))
    );
    engine.stop().unwrap();
    assert!(engine.dns_listener_addr().is_none());
    for server in [a, b, c] {
        server.finish();
    }
}

#[test]
fn staged_subscriptions_use_the_candidate_domain_provider() {
    use corduit::engine::Config;
    let temp = tempfile::tempdir().unwrap();
    let domains = temp.path().join("feed.txt");
    std::fs::write(&domains, "shared.test\n").unwrap();
    let feed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = feed.local_addr().unwrap().port();
    feed.set_nonblocking(true).unwrap();
    let (upstream, server) = nameserver(Ipv4Addr::LOCALHOST);
    let untouched = UdpSocket::bind("127.0.0.1:0").unwrap();
    let source = format!(
        r#"mixed-port: 7890
rule-providers:
  sites: {{type: file, path: '{}', behavior: domain, format: text}}
dns:
  nameserver: ['{}']
  nameserver-policy: {{'rule-set:sites': '{upstream}'}}
proxy-providers:
  feed: {{type: http, url: 'https://shared.test:{port}/nodes', health-check: {{enable: false}}}}
proxy-groups: [{{name: pool, type: select, use: [feed]}}]
rules: ['MATCH,pool']"#,
        domains.display(),
        untouched.local_addr().unwrap()
    );
    let mut profile = Config::import_yaml(&source).unwrap();
    // The loopback fixture uses plain HTTP only after validating the HTTPS profile.
    profile.proxy_providers[0].url = Some(format!("http://shared.test:{port}/nodes"));
    let worker = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + TIMEOUT;
        for name in ["first", "second"] {
            let mut stream = loop {
                match feed.accept() {
                    Ok((s, _)) => break s,
                    Err(e)
                        if e.kind() == ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("subscription connection failed: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut headers = BufReader::new(&stream).lines().map(Result::unwrap);
            assert_eq!(headers.next().unwrap(), "GET /nodes HTTP/1.1");
            assert!(headers.any(|line| line.is_empty()));
            let body =
                format!("proxies: [{{name: {name}, type: socks5, server: '::1', port: 1080}}]");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let mut engine = corduit::Corduit::from_profile(profile.clone()).unwrap();
    let manager = engine.proxy_manager();
    assert!(manager.outbound_manager().get_proxy("first").is_some());
    engine.reload_profile(profile).unwrap();
    assert!(manager.outbound_manager().get_proxy("second").is_some());
    worker.join().unwrap();
    server.finish();
    untouched.set_nonblocking(true).unwrap();
    assert_eq!(
        untouched.recv(&mut [0; 512]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn per_role_upstreams_isolate_same_name_and_respect_policy_precedence() {
    use corduit::common::socket::DnsRole;
    use corduit::engine::Config;
    let server = |octet| nameserver(Ipv4Addr::new(192, 0, 2, octet));
    let (general, a) = server(1);
    let (direct, b) = server(2);
    let (proxy, c) = server(3);
    let (policy, d) = server(4);
    let unused = UdpSocket::bind("127.0.0.1:0").unwrap();
    let spare = unused.local_addr().unwrap();
    let source = format!(
        r#"mixed-port: 7890
dns:
  nameserver: ['{spare}']
  nameserver-policy: {{'+.test': '{general}'}}
  direct-nameserver: ['{direct}']
  proxy-server-nameserver: ['{proxy}']
  hosts: {{fixed.test: '192.0.2.9'}}
rules: ['MATCH,DIRECT']"#
    );
    let check = |source: &str, expected: [u8; 3]| {
        let profile = Config::import_yaml(source).unwrap();
        let encoded = profile.to_binary().unwrap();
        let engine =
            corduit::Corduit::new(Config::import_binary(&encoded).unwrap().config).unwrap();
        for (role, last) in [DnsRole::General, DnsRole::Direct, DnsRole::ProxyServer]
            .into_iter()
            .zip(expected)
        {
            let dial = engine.dial_context().for_role(role);
            assert_eq!(
                dial.resolve_host_all("shared.test", TIMEOUT).unwrap(),
                [Ipv4Addr::new(192, 0, 2, last)]
            );
            assert_eq!(
                dial.resolve_host_all("fixed.test", TIMEOUT).unwrap(),
                [Ipv4Addr::new(192, 0, 2, 9)]
            );
        }
    };
    check(&source, [1, 2, 3]);
    let (second, e) = server(5);
    let source = source.replace(&general.to_string(), &second.to_string()).replace(&direct.to_string(), &spare.to_string()).replace("  hosts:", &format!("  direct-nameserver-follow-policy: true\n  proxy-server-nameserver-policy: {{'shared.test': '{policy}'}}\n  hosts:"));
    check(&source, [5, 5, 4]);
    for task in [a, b, c, d, e] {
        task.finish();
    }
    unused.set_nonblocking(true).unwrap();
    assert_eq!(
        unused.recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for invalid in [
        "direct-nameserver-follow-policy: true",
        "proxy-server-nameserver: ['bad..address:0']",
        "direct-nameserver: ['127.0.0.1:0']",
        "proxy-server-nameserver-policy: {'+.test': []}",
        "nameserver-policy: {'Example.test': '1.1.1.1', 'example.test.': '8.8.8.8'}",
    ] {
        assert!(
            Config::import_yaml(&format!(
                "mixed-port: 7890\ndns:\n  {invalid}\nrules: ['MATCH,DIRECT']"
            ))
            .is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn node_host_overrides_do_not_change_application_or_listener_answers() {
    use corduit::common::socket::DnsRole;
    use corduit::engine::Config;
    let (ordinary, worker) = nameserver(Ipv4Addr::new(192, 0, 2, 1));
    let source = format!(
        r#"mixed-port: 7890
dns:
  nameserver: ['{ordinary}']
  hosts: {{fixed.test: '192.0.2.8'}}
  proxy-server-hosts: {{'+.test': '2001:db8::1'}}
rules: ['MATCH,DIRECT']"#
    );
    let bytes = Config::import_yaml(&source).unwrap().to_binary().unwrap();
    let mut config = Config::import_binary(&bytes).unwrap().config;
    let engine = corduit::Corduit::new(config.clone()).unwrap();
    let lookup = |role, name| {
        engine
            .dial_context()
            .for_role(role)
            .resolve_host_all(name, TIMEOUT)
            .unwrap()
    };
    assert_eq!(
        lookup(DnsRole::ProxyServer, "SHARED.test."),
        ["2001:db8::1".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(
        lookup(DnsRole::ProxyServer, "fixed.test"),
        [Ipv4Addr::new(192, 0, 2, 8)]
    );
    for role in [DnsRole::Direct, DnsRole::General] {
        assert_eq!(lookup(role, "shared.test"), [Ipv4Addr::new(192, 0, 2, 1)]);
    }
    assert_eq!(
        engine
            .dns_resolver()
            .unwrap()
            .resolve_ips("shared.test", false)
            .unwrap(),
        [Ipv4Addr::new(192, 0, 2, 1)]
    );
    worker.finish();
    config.dns.use_hosts = false;
    assert!(config.dns.resolver_settings().proxy_hosts.is_empty());
    assert!(Config::import_yaml(&source.replace("2001:db8::1", "invalid")).is_err());
}

#[test]
fn role_failure_never_retries_through_the_general_upstream() {
    use corduit::common::socket::DnsRole;
    let untouched = UdpSocket::bind("127.0.0.1:0").unwrap();
    untouched.set_nonblocking(true).unwrap();
    for role in [DnsRole::ProxyServer, DnsRole::Direct] {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(TIMEOUT)).unwrap();
        let address = server.local_addr().unwrap().to_string();
        let mut config = profile(7890, untouched.local_addr().unwrap(), false);
        config.dns.direct_nameserver.push(address.clone());
        config
            .dns
            .proxy_server_nameserver_policy
            .insert("shared.test".into(), vec![address]);
        config.dns.query_budget_ms = 300;
        let engine = corduit::Corduit::new(config).unwrap();
        let dial = engine.dial_context().for_role(role);
        let worker = std::thread::spawn(move || dial.resolve_host_all("shared.test", TIMEOUT));
        let mut buf = [0; 4096];
        for _ in 0..2 {
            let (n, from) = server.recv_from(&mut buf).unwrap();
            let query = Message::parse(&buf[..n]).unwrap();
            assert_eq!(
                query.question().unwrap().qname,
                Name::from_ascii("shared.test").unwrap()
            );
            if role == DnsRole::ProxyServer {
                let response = query.error_response(recurse_x::Rcode::NXDOMAIN);
                server.send_to(&response.to_bytes().unwrap(), from).unwrap();
            } // DIRECT deliberately times out.
        }
        assert!(worker.join().unwrap().is_err());
        assert_eq!(
            untouched.recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn an_explicit_dns_proxy_group_cannot_turn_a_query_into_a_direct_dial() {
    use corduit::engine::Config;

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let endpoint = upstream.local_addr().unwrap();
    for strategy in ["select", "fallback"] {
        let profile = format!(
            "mixed-port: 7890\nproxy-groups: [{{name: exit, type: {strategy}, proxies: [DIRECT]}}]\n\
             dns: {{nameserver: ['tcp://{endpoint}#exit'], proxy-server-nameserver: ['127.0.0.1:9'], query-budget-ms: 300}}\n\
             rules: ['MATCH,DIRECT']"
        );
        let engine = corduit::Corduit::new(Config::import_yaml(&profile).unwrap().config).unwrap();
        assert!(
            engine
                .dial_context()
                .resolve_host_all("private.test", TIMEOUT)
                .is_err()
        );
        assert_eq!(upstream.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
}

#[test]
fn direct_udp_and_proxy_policy_misses_use_their_own_upstreams() {
    use corduit::common::socket::DnsRole;
    use corduit::engine::outbound::TargetAddr;
    let (ordinary, a) = nameserver(Ipv4Addr::new(192, 0, 2, 9));
    let (direct, b) = nameserver(Ipv4Addr::LOCALHOST);
    let unused = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = profile(7890, ordinary, false);
    config.dns.direct_nameserver.push(direct.to_string());
    config.dns.proxy_server_nameserver_policy.insert(
        "other.test".into(),
        vec![unused.local_addr().unwrap().to_string()],
    );
    let engine = corduit::Corduit::new(config).unwrap();
    let dial = engine.dial_context().for_role(DnsRole::ProxyServer);
    assert_eq!(
        dial.resolve_host_all("shared.test", TIMEOUT).unwrap(),
        [Ipv4Addr::new(192, 0, 2, 9)]
    );
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = TargetAddr::Domain("shared.test".into(), peer.local_addr().unwrap().port());
    peer.set_read_timeout(Some(TIMEOUT)).unwrap();
    let echo = std::thread::spawn(move || {
        let mut packet = [0; 64];
        let (len, from) = peer.recv_from(&mut packet).unwrap();
        assert_eq!(&packet[..len], b"ping");
        peer.send_to(b"pong", from).unwrap();
    });
    let outbound = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("DIRECT")
        .unwrap();
    assert_eq!(
        outbound.relay_udp_packet(&target, b"ping").unwrap(),
        b"pong"
    );
    echo.join().unwrap();
    a.finish();
    b.finish();
    unused.set_nonblocking(true).unwrap();
    assert_eq!(
        unused.recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn embedded_engines_keep_distinct_dns_and_live_connections_across_reload_and_stop() {
    use corduit::dns::engine_resolver::resolver;

    let reserve = || TcpListener::bind("127.0.0.1:0").unwrap();
    let a_port = reserve();
    let a_addr = a_port.local_addr().unwrap();
    let b_port = reserve();
    let b_addr = b_port.local_addr().unwrap();
    let peer = reserve();
    let target = peer.local_addr().unwrap();
    let (a_dns, a_server) = nameserver(Ipv4Addr::new(192, 0, 2, 1));
    let (b_dns, b_server) = nameserver(Ipv4Addr::LOCALHOST);
    let mut a = corduit::Corduit::new(profile(a_addr.port(), a_dns, true)).unwrap();
    let b = corduit::Corduit::new(profile(b_addr.port(), b_dns, false)).unwrap();
    drop(a_port);
    a.start().unwrap();
    drop(b_port);
    b.start().unwrap();
    let first = a.dns_listener_addr().unwrap();
    let second = b.dns_listener_addr().unwrap();
    assert_ne!(first.port(), 0);
    assert_ne!(second.port(), 0);
    assert_ne!(first, second);
    let a_dial = a.dial_context();
    let b_dial = b.dial_context();
    assert!(a_dial.tcp_concurrent());
    assert!(!b_dial.tcp_concurrent());
    assert!(resolver().is_none());
    assert_eq!(
        a_dial.resolve_host_all("shared.test", TIMEOUT).unwrap(),
        [Ipv4Addr::new(192, 0, 2, 1)]
    );
    a_server.finish();

    let client = std::thread::spawn(move || connect(b_addr, "shared.test", target.port(), false));
    peer.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    let mut upstream = loop {
        match peer.accept() {
            Ok((stream, _)) => break stream,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("no direct connection from the second engine: {e}"),
        }
    };
    upstream.set_nonblocking(false).unwrap();
    upstream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut message = [0; 4];
    upstream.read_exact(&mut message).unwrap();
    assert_eq!(&message, b"ping");
    upstream.write_all(b"pong").unwrap();
    let mut client = client.join().unwrap();
    let active = b.connection_tracker().get_all();
    assert_eq!(active.len(), 1);
    assert!(a.connection_tracker().get_all().is_empty());
    assert!(global_tracker().get_all().is_empty());
    let b_resolver = b.dns_resolver().unwrap();
    let previous = a.dns_resolver().unwrap();
    let occupied = reserve();
    assert!(
        a.reload(profile(occupied.local_addr().unwrap().port(), b_dns, false))
            .is_err()
    );
    assert!(Arc::ptr_eq(&previous, &a.dns_resolver().unwrap()));
    assert!(a_dial.tcp_concurrent());
    let (next_dns, next_server) = nameserver(Ipv4Addr::new(192, 0, 2, 2));
    a.reload(profile(a_addr.port(), next_dns, false)).unwrap();
    assert!(!a_dial.tcp_concurrent());
    assert_eq!(
        a_dial.resolve_host_all("shared.test", TIMEOUT).unwrap(),
        [Ipv4Addr::new(192, 0, 2, 2)]
    );
    next_server.finish();
    a.stop().unwrap();
    assert_eq!(
        a_dial
            .resolve_host_all("shared.test", TIMEOUT)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotConnected
    );
    assert_eq!(
        a_dial
            .connect_host("127.0.0.1", target.port(), TIMEOUT)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotConnected
    );
    assert!(Arc::ptr_eq(&b_resolver, &b.dns_resolver().unwrap()));
    assert_eq!(
        b_dial.resolve_host_all("shared.test", TIMEOUT).unwrap(),
        [Ipv4Addr::LOCALHOST]
    );
    b_server.finish();
    assert!(!b_dial.tcp_concurrent());
    assert!(b.connection_tracker().get(&active[0].id).is_some());
    client.write_all(b"more").unwrap();
    upstream.read_exact(&mut message).unwrap();
    assert_eq!(&message, b"more");
    upstream.write_all(b"live").unwrap();
    client.read_exact(&mut message).unwrap();
    assert_eq!(&message, b"live");
    drop((client, upstream));
    b.stop().unwrap();
    assert!(resolver().is_none());
}

#[test]
fn remote_names_do_not_reach_local_dns_and_direct_records_the_peer() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = dns.local_addr().unwrap();
    let (node_dns, node_server) = nameserver(Ipv4Addr::LOCALHOST);
    let general = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ordinary = general.local_addr().unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = peer.local_addr().unwrap().port();
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = inbound.local_addr().unwrap();
    let port = proxy.port();
    let config = nextjson::from_str(&format!(
        r#"{{
        "general":{{"mode":"rule","ipv6":false,"log_level":"warn"}},
        "dns":{{"enable":true,"listen":"127.0.0.1:0","nameservers":["{ordinary}"],"ipv6":false,
                 "direct-nameserver":["{endpoint}"],"proxy-server-nameserver":["{node_dns}"]}},
        "inbounds":[{{"type":"mixed","tag":"mixed","listen":"127.0.0.1","port":{port}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}},
                     {{"type":"socks5","tag":"REMOTE","server":"shared.test","port":{remote}}}],
        "rules":[{{"type":"domain","payload":"direct.test","outbound":"DIRECT"}},
                 {{"type":"match","outbound":"REMOTE"}}]
    }}"#
    ))
    .unwrap();
    drop(inbound);
    let engine = corduit::Corduit::new(config).unwrap();
    engine.start().unwrap();
    let server = std::thread::spawn(move || {
        let mut sockets = Vec::new();
        for host in ["http.private.test", "socks.private.test", "direct.test"] {
            let mut stream = peer.accept().unwrap().0;
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            if host != "direct.test" {
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).unwrap();
                let mut target = vec![0; host.len() + 7];
                stream.read_exact(&mut target).unwrap();
                assert_eq!(&target[..5], &[5, 1, 0, 3, host.len() as u8]);
                assert_eq!(&target[5..target.len() - 2], host.as_bytes());
                assert!(target.ends_with(&443u16.to_be_bytes()));
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            }
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").unwrap();
            sockets.push(stream);
        }
        sockets
    });
    let http = connect(proxy, "http.private.test", 443, true);
    let socks = connect(proxy, "socks.private.test", 443, false);
    // A direct dial is the positive control for the same resolver. Any
    // earlier display query would also be queued on this socket.
    let direct = std::thread::spawn(move || connect(proxy, "direct.test", remote, true));
    dns.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut buf = [0; 4096];
    // dns.ipv6 is false for both the direct and proxy-server resolvers.
    // The empty-queue check below catches any additional AAAA query.
    let (n, from) = dns.recv_from(&mut buf).unwrap();
    let query = Message::parse(&buf[..n]).unwrap();
    let q = query.question().unwrap();
    assert_eq!(q.qname, Name::from_ascii("direct.test").unwrap());
    assert_eq!(q.qtype, RrType::A);
    dns.send_to(&dns_reply(&query, Ipv4Addr::LOCALHOST), from)
        .unwrap();
    let direct = direct.join().unwrap();
    let peers = server.join().unwrap();
    node_server.finish_with_ipv6(false);
    general.set_nonblocking(true).unwrap();
    assert_eq!(
        general.recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    dns.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    assert!(matches!(
        dns.recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    let rows = engine.connection_tracker().get_all();
    assert!(global_tracker().get_all().is_empty());
    assert_eq!(rows.len(), 3);
    for (host, expected) in [
        ("http.private.test", None),
        ("socks.private.test", None),
        ("direct.test", Some("127.0.0.1")),
    ] {
        let row = rows.iter().find(|row| row.host == host).unwrap();
        assert_eq!(row.destination_ip().as_deref(), expected, "{host}");
    }
    drop((http, socks, direct, peers));
    engine.stop().unwrap();
}
