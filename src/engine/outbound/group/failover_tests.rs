use super::*;
use crate::common::socket::HostResolver;
use crate::common::stream::SyncStream;
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::outbound::{OutboundManager, build_outbound_proxy};
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = listener.accept().unwrap().0;
    for socket in [&client, &server] {
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    (client, server)
}

#[test]
fn declared_chain_retries_only_the_entry_and_preserves_the_http_exit() {
    use crate::engine::{Corduit, config::Config};
    fn bridge(stream: TcpStream, destination: SocketAddr) {
        let remote = TcpStream::connect_timeout(&destination, Duration::from_secs(3)).unwrap();
        remote
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        fn copy(mut src: &TcpStream, mut dst: &TcpStream) {
            io::copy(&mut src, &mut dst).unwrap();
            dst.shutdown(Shutdown::Write).unwrap();
        }
        thread::scope(|scope| {
            scope.spawn(|| copy(&stream, &remote));
            copy(&remote, &stream);
        });
    }
    let [bad, entry, exit, origin] =
        std::array::from_fn(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let destination = origin.local_addr().unwrap();
    let landing = exit.local_addr().unwrap();
    let profile = Config::import_yaml(&format!(
        r#"mixed-port: 17890
proxies:
  - {{name: first, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: spare, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: landing, type: http, server: 127.0.0.1, port: {}}}
chains:
  - {{name: chain, entry: first, alternate-entries: [spare], exit: landing}}
rules: ['MATCH,chain']"#,
        bad.local_addr().unwrap().port(),
        entry.local_addr().unwrap().port(),
        landing.port()
    ))
    .unwrap();
    let engine = Corduit::new(profile.config).unwrap();
    let group = engine
        .proxy_manager()
        .outbound_manager()
        .get_proxy("chain")
        .unwrap();
    let (mut client, inbound) = pair();
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut socket = accept(bad);
            let mut hello = [0; 3];
            socket.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            // Refusal to reach the next hop is transient. A rejected
            // authentication method would end the dial on this entry.
            socket.write_all(&[5, 0]).unwrap();
            let mut request = [0; 10];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
            assert_eq!(request[8..], landing.port().to_be_bytes());
            socket.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        scope.spawn(|| {
            let mut socket = accept(entry);
            let mut hello = [0; 3];
            socket.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            socket.write_all(&[5, 0]).unwrap();
            let mut request = [0; 10];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
            assert_eq!(request[8..], landing.port().to_be_bytes());
            socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
            bridge(socket, landing);
        });
        scope.spawn(|| {
            let mut socket = accept(exit);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 2048);
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            assert!(head.starts_with(format!("CONNECT {destination} HTTP/1.1\r\n").as_bytes()));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            bridge(socket, destination);
        });
        let relaying =
            scope.spawn(|| group.relay_tcp(Box::new(inbound), TargetAddr::Ip(destination)));
        client.write_all(b"one delivery").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut server = accept(origin);
        let mut payload = Vec::new();
        server.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"one delivery");
        server.write_all(b"via landing").unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"via landing");
        relaying.join().unwrap().unwrap();
    });
}

fn accept(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = std::time::Instant::now();
    loop {
        match listener.accept() {
            Ok((peer, _)) => {
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                return peer;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(3) =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("missing failover connection: {e}"),
        }
    }
}

fn target() -> TargetAddr {
    TargetAddr::Domain("origin.invalid".into(), 443)
}

#[test]
fn replacement_cycles_stop_tcp_probes_and_endpoint_queries() {
    for kind in ["selector", "fallback", "url-test", "load-balance"] {
        let pool = Arc::new(group(&format!(r#""type":"{kind}""#), r#""next""#));
        pool.registry.write().insert("next".into(), pool.clone());
        assert_eq!(pool.server_addr(), None);
        assert!(!pool.supports_http_probe());
        assert!(
            pool.dial_selected_tcp(&CancellationToken::new(), &target(), false)
                .is_err()
        );
        let (_client, inbound) = pair();
        for error in [
            pool.test_http_latency("http://test.invalid/", Duration::from_secs(1))
                .unwrap_err(),
            pool.relay_tcp(Box::new(inbound), target()).unwrap_err(),
        ] {
            assert!(error.to_string().contains("Cyclic"), "{error}");
        }
        insert(
            &pool,
            r#"{"type":"socks5","tag":"next","server":"127.0.0.1","port":1080}"#,
        );
        assert_eq!(pool.server_addr(), Some(("127.0.0.1".into(), 1080)));
        assert!(pool.supports_http_probe());
    }
}

#[test]
fn affinity_hash_preserves_the_textual_mapping_for_both_families() {
    for addr in [
        target(),
        TargetAddr::Ip("192.0.2.1:53".parse().unwrap()),
        TargetAddr::Ip("[2001:db8::1]:65535".parse().unwrap()),
        TargetAddr::Ip("[::ffff:192.0.2.1]:123".parse().unwrap()),
    ] {
        assert_eq!(
            destination_hash(&addr, false),
            fnv1a(addr.host().as_bytes())
        );
        let key = format!("{}:{}", addr.host(), addr.port());
        assert_eq!(destination_hash(&addr, true), fnv1a(key.as_bytes()));
    }
}

fn track(tracker: &ConnectionTracker) -> Arc<TrackedConnection> {
    tracker.track(TrackedConnection::new(
        "client".into(),
        "pool".into(),
        target().host(),
        443,
        "test".into(),
        "tcp".into(),
        String::new(),
        String::new(),
    ))
}

fn group(options: &str, members: &str) -> GroupOutbound {
    let config = nextjson::from_str(&format!(
        r#"{{"tag":"pool",{options},"outbounds":[{members}]}}"#
    ))
    .unwrap();
    GroupOutbound::with_context(
        config,
        Default::default(),
        Default::default(),
        Arc::new(ConnectionTracker::new()),
        DialContext::new(None, true),
    )
    .unwrap()
}

fn insert(group: &GroupOutbound, json: &str) {
    let node = build_outbound_proxy(&nextjson::from_str(json).unwrap())
        .unwrap()
        .unwrap();
    group.registry.write().insert(node.tag().to_owned(), node);
}

type DialFn = fn(&CancellationToken) -> Result<BoxStream>;

struct Dial {
    name: &'static str,
    calls: Arc<Mutex<Vec<&'static str>>>,
    dial: DialFn,
}
impl TcpDialer for Dial {
    fn dial_tcp(&self, cancel: &CancellationToken, _: &TargetAddr) -> Result<BoxStream> {
        assert!(crate::common::socket::tcp_concurrent());
        self.calls.lock().push(self.name);
        (self.dial)(cancel)
    }
}
impl OutboundProxy for Dial {
    fn tag(&self) -> &str {
        self.name
    }
    fn connect(&self) -> Result<()> {
        Ok(())
    }
    fn disconnect(&self) -> Result<()> {
        Ok(())
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
    fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
        Ok(Duration::from_millis(30))
    }
}

fn register(
    group: &GroupOutbound,
    calls: &Arc<Mutex<Vec<&'static str>>>,
    name: &'static str,
    dial: DialFn,
) {
    group.registry.write().insert(
        name.into(),
        Arc::new(Dial {
            name,
            calls: calls.clone(),
            dial,
        }),
    );
}
fn refused(_: &CancellationToken) -> Result<BoxStream> {
    Err(io::Error::from(io::ErrorKind::ConnectionRefused).into())
}

#[test]
fn declared_chain_passive_health_retries_without_background_requests() {
    let pool = Arc::new(group(r#""type":"fallback","passive":true"#, r#""A","B""#));
    let calls = Default::default();
    register(&pool, &calls, "A", refused);
    register(&pool, &calls, "B", |_| Ok(Box::new(pair().0)));
    pool.ensure_prober();
    assert!(pool.prober.lock().is_none());
    let dial = || {
        pool.dial_selected_tcp(&CancellationToken::new(), &target(), true)
            .unwrap()
    };
    for _ in 0..3 {
        drop(dial());
    }
    assert_eq!(*calls.lock(), ["A", "B", "A", "B", "B"]);
    assert_eq!(pool.effective_member().as_deref(), Some("B"));
    pool.health.write().get_mut("A").unwrap().retry_at = Some(Instant::now());
    assert_eq!(pool.effective_member().as_deref(), Some("A"));
    register(&pool, &calls, "A", |_| Ok(Box::new(pair().0)));
    drop(dial());
    assert_eq!(calls.lock().last(), Some(&"A"));
    assert!(pool.health.read()["A"].retry_at.is_none());
    register(&pool, &calls, "A", |_| {
        Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
    });
    calls.lock().clear();
    assert!(
        pool.dial_selected_tcp(&CancellationToken::new(), &target(), true)
            .is_err()
    );
    assert_eq!(*calls.lock(), ["A"]);
    assert_eq!(pool.health.read()["A"].consecutive_failures, 0);
}

#[test]
fn engine_tunnel_dial_follows_nested_group_selections_without_bypass() {
    let parent = group(r#""type":"selector""#, r#""A","auto""#);
    let child = group(r#""type":"url-test""#, r#""B","C""#);
    let calls = Default::default();
    register(&parent, &calls, "A", refused);
    register(&child, &calls, "B", refused);
    register(&child, &calls, "C", refused);
    child.record_success("C", Some(Duration::from_millis(10)));
    parent
        .registry
        .write()
        .insert("auto".into(), Arc::new(child));
    for selected in ["auto", "A"] {
        parent
            .selections
            .write()
            .insert("pool".into(), selected.into());
        assert!(
            parent
                .dial_selected_tcp(&CancellationToken::new(), &target(), false)
                .is_err()
        );
    }
    assert_eq!(*calls.lock(), ["C", "A"]);
}

#[test]
fn retries_distinct_members_in_policy_order_and_preserves_the_dial_error() {
    for (options, expected) in [
        (r#""type":"fallback""#, vec!["A", "B", "C", "D", "E"]),
        (
            r#""type":"fallback","passive":true"#,
            vec!["A", "B", "C", "D", "E", "F"],
        ),
        (r#""type":"url-test""#, vec!["F", "E", "D", "C", "B"]),
        (
            r#""type":"load-balance","strategy":"smart""#,
            vec!["F", "E", "D", "C", "B"],
        ),
        (r#""type":"selector""#, vec!["D"]),
        (
            r#""type":"load-balance","strategy":"round-robin""#,
            vec!["A"],
        ),
    ] {
        let pool = group(options, r#""A","A","B","C","D","E","F""#);
        pool.selections.write().insert("pool".into(), "D".into());
        let calls = Default::default();
        for (index, name) in ["A", "B", "C", "D", "E", "F"].into_iter().enumerate() {
            register(&pool, &calls, name, refused);
            pool.record_success(name, Some(Duration::from_millis(60 - 10 * index as u64)));
        }
        let (mut client, mut inbound) = pair();
        client.write_all(b"unread").unwrap();
        let error = pool
            .relay_tcp(Box::new(inbound.try_clone().unwrap()), target())
            .unwrap_err();
        assert!(matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused));
        assert_eq!(*calls.lock(), expected, "{options}");
        let mut bytes = [0; 6];
        inbound.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"unread");
    }
}

#[test]
fn late_socks_handshake_failure_cannot_retire_the_new_endpoint() {
    for options in [
        r#""type":"fallback""#,
        r#""type":"url-test""#,
        r#""type":"load-balance","strategy":"smart""#,
    ] {
        let pool = Arc::new(group(options, r#""node""#));
        let old = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = |port| {
            format!(r#"{{"type":"socks5","tag":"node","server":"127.0.0.1","port":{port}}}"#)
        };
        insert(&pool, &config(old.local_addr().unwrap().port()));
        let (mut client, inbound) = pair();
        client.write_all(b"not forwarded").unwrap();
        let worker = pool.clone();
        let relay = thread::spawn(move || worker.relay_tcp(Box::new(inbound), target()));
        let mut peer = accept(old);
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        let new = TcpListener::bind("127.0.0.1:0").unwrap();
        insert(&pool, &config(new.local_addr().unwrap().port()));
        drop(peer);
        assert!(relay.join().unwrap().is_err());
        assert!(pool.health.read().is_empty());
        let selected = pool.resolved_for(Some(&target())).unwrap();
        assert_eq!(
            selected.server_addr().unwrap().1,
            new.local_addr().unwrap().port()
        );
        new.set_nonblocking(true).unwrap();
        assert_eq!(new.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }
}

#[test]
fn late_subscription_failure_cannot_update_a_live_parent_or_smart_child() {
    refresh_during_handshake(false);
}

#[test]
fn late_subscription_success_finishes_only_on_the_original_connection() {
    refresh_during_handshake(true);
}

fn refresh_during_handshake(succeed: bool) {
    use crate::engine::proxy_provider::ProxyProviderConfig;
    crate::common::socket::transport::install();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("feed.json");
    let mut feed: ProxyProviderConfig =
        nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap();
    feed.path = Some(path.to_string_lossy().into_owned());
    let endpoint = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::fs::write(
            &path,
            format!(r#"[{{"type":"socks5","tag":"A","server":"127.0.0.1","port":{port}}}]"#),
        )
        .unwrap();
        listener
    };
    let old = endpoint();
    let config = nextjson::from_str(
        r#"{"outbounds":[
        {"type":"fallback","tag":"parent","outbounds":["child"]},
        {"type":"load-balance","strategy":"smart","tag":"child","use":["feed"]}
    ]}"#,
    )
    .unwrap();
    let manager = OutboundManager::new_isolated(
        Arc::new(RwLock::new(config)),
        vec![feed],
        Arc::new(ConnectionTracker::new()),
        DialContext::new(None, false),
    )
    .unwrap();
    let parent = manager.get_proxy("parent").unwrap();
    let child = manager.get_proxy("child").unwrap();
    let (mut client, inbound) = pair();
    client.write_all(b"one delivery").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let relay = thread::spawn(move || parent.relay_tcp(Box::new(inbound), target()));
    let mut upstream = accept(old);
    let mut greeting = [0; 3];
    upstream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    let new = endpoint();
    manager
        .proxy_provider_manager()
        .reload_provider("feed")
        .unwrap();
    manager.sync_provider_proxies().unwrap();
    let live = manager.get_proxy("child").unwrap();
    assert!(!Arc::ptr_eq(&child, &live));
    if succeed {
        upstream.write_all(&[5, 0]).unwrap();
        let mut request = [0; 21];
        upstream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"\x05\x01\x00\x03\x0eorigin.invalid\x01\xbb");
        upstream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .unwrap();
        let mut payload = Vec::new();
        upstream.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"one delivery");
        upstream.write_all(b"old peer").unwrap();
        upstream.shutdown(Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        assert_eq!(answer, b"old peer");
        relay.join().unwrap().unwrap();
    } else {
        drop(upstream);
        assert!(relay.join().unwrap().is_err());
    }
    let parent = manager.get_proxy("parent").unwrap();
    assert!(parent.as_group().unwrap().health.read().is_empty());
    let live = live.as_group().unwrap();
    assert!(live.health.read().is_empty());
    assert_eq!(
        live.resolved_for(Some(&target()))
            .unwrap()
            .server_addr()
            .unwrap()
            .1,
        new.local_addr().unwrap().port()
    );
    new.set_nonblocking(true).unwrap();
    assert_eq!(new.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn nested_groups_share_the_attempt_limit_and_retry_window() {
    let pool = group(r#""type":"fallback""#, r#""A","B","nested""#);
    let nested = group(r#""type":"fallback""#, r#""A","B","C","D","E","F""#);
    let calls = Default::default();
    for name in ["A", "B"] {
        register(&pool, &calls, name, refused);
    }
    for name in ["A", "B", "C", "D", "E", "F"] {
        register(&nested, &calls, name, refused);
    }
    pool.registry
        .write()
        .insert("nested".into(), Arc::new(nested));
    assert!(pool.relay_tcp(Box::new(pair().0), target()).is_err());
    assert_eq!(*calls.lock(), ["A", "B", "C", "D", "E"]);

    calls.lock().clear();
    let error = pool
        .relay_until(
            Box::new(pair().0),
            target(),
            None,
            std::time::Instant::now(),
        )
        .unwrap_err();
    assert!(matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused));
    assert_eq!(*calls.lock(), ["A"]);
}

#[test]
fn exhausted_children_return_the_unread_stream_to_the_parent_once() {
    crate::common::socket::transport::install();
    let pool = group(r#""type":"fallback""#, r#""first","A","second","exit""#);
    let calls = Default::default();
    register(&pool, &calls, "A", refused);
    for (tag, options, members) in [
        ("first", r#""type":"url-test""#, r#""A","B""#),
        (
            "second",
            r#""type":"load-balance","strategy":"smart""#,
            r#""B","C""#,
        ),
    ] {
        let child = group(options, members);
        for name in ["A", "B", "C"] {
            register(&child, &calls, name, refused);
        }
        pool.registry.write().insert(tag.into(), Arc::new(child));
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let site = TargetAddr::Ip(listener.local_addr().unwrap());
    insert(&pool, r#"{"type":"direct","tag":"exit"}"#);
    let (mut client, inbound) = pair();
    client.write_all(b"one delivery").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    thread::scope(|scope| {
        let worker = scope.spawn(|| pool.relay_tcp(Box::new(inbound), site));
        let mut origin = accept(listener);
        let mut payload = Vec::new();
        origin.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"one delivery");
        origin.write_all(b"ack").unwrap();
        origin.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"ack");
        worker.join().unwrap().unwrap();
    });
    assert_eq!(*calls.lock(), ["A", "B", "C"]);
    assert_eq!(pool.tracker.route_totals(), (12, 3, 0, 0));
    let health = pool.health.read();
    assert_eq!(health["first"].consecutive_failures, 1);
    assert_eq!(health["second"].consecutive_failures, 1);
    assert!(!health.contains_key("A"));
}

#[test]
fn nested_tls_identity_failure_never_retires_the_child_or_tries_a_sibling() {
    let parent = group(r#""type":"fallback""#, r#""child","bypass""#);
    let child = group(r#""type":"url-test""#, r#""badcert""#);
    let calls = Default::default();
    register(&parent, &calls, "bypass", refused);
    register(&child, &calls, "badcert", |_| {
        Err(Error::Tls {
            message: "identity mismatch".into(),
            source: None,
        })
    });
    parent
        .registry
        .write()
        .insert("child".into(), Arc::new(child));
    for _ in 0..3 {
        assert!(matches!(
            parent.relay_tcp(Box::new(pair().0), target()),
            Err(Error::Tls { .. })
        ));
    }
    assert_eq!(*calls.lock(), ["badcert"; 3]);
    assert!(parent.health.read().is_empty());
}

#[test]
fn parent_cannot_retry_an_exhausted_pinned_policy_or_a_terminal_denial() {
    for options in [
        r#""type":"selector""#,
        r#""type":"load-balance","strategy":"round-robin""#,
        r#""type":"fallback""#,
    ] {
        let parent = group(r#""type":"fallback""#, r#""child","escape""#);
        let child = group(options, r#""A","deny""#);
        let calls = Default::default();
        register(&parent, &calls, "escape", refused);
        register(&child, &calls, "A", refused);
        insert(&child, r#"{"type":"reject","tag":"deny"}"#);
        parent
            .registry
            .write()
            .insert("child".into(), Arc::new(child));
        let err = parent.relay_tcp(Box::new(pair().0), target()).unwrap_err();
        let expected = if options.contains("fallback") {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::ConnectionRefused
        };
        assert_eq!(err.io_cause().unwrap().kind(), expected);
        assert_eq!(*calls.lock(), ["A"]);
    }
}

#[test]
fn nested_manual_policy_never_redials_a_failed_leaf_or_changes_the_selection() {
    let calls = Default::default();
    let pool = group(r#""type":"fallback""#, r#""A","manual""#);
    let manual = Arc::new(group(r#""type":"selector""#, r#""B","A","child""#));
    let child = group(r#""type":"url-test""#, r#""A","C""#);
    for policy in [&pool, &manual, &child] {
        register(policy, &calls, "A", refused);
    }
    register(&manual, &calls, "B", refused);
    register(&child, &calls, "C", refused);
    manual
        .registry
        .write()
        .insert("child".into(), Arc::new(child));
    pool.registry
        .write()
        .insert("manual".into(), manual.clone());
    for (selected, expected) in [("A", vec!["A"]), ("child", vec!["A", "C"])] {
        calls.lock().clear();
        manual
            .selections
            .write()
            .insert("pool".into(), selected.into());
        let error = pool.relay_tcp(Box::new(pair().0), target()).unwrap_err();
        assert!(matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused));
        assert_eq!(*calls.lock(), expected);
        assert_eq!(manual.effective_member().unwrap(), selected);
    }
}

#[test]
fn smart_retries_before_payload_and_accounts_only_the_winning_tunnel() {
    let pool = group(r#""type":"load-balance","strategy":"smart""#, r#""A","B""#);
    let calls = Default::default();
    register(&pool, &calls, "A", refused);
    pool.record_success("A", Some(Duration::from_millis(3)));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    insert(
        &pool,
        &format!(
            r#"{{"type":"http","tag":"B","server":"127.0.0.1","port":{}}}"#,
            listener.local_addr().unwrap().port()
        ),
    );
    let tracker = ConnectionTracker::new();
    let tracked = track(&tracker);
    let (mut client, inbound) = pair();
    client.write_all(b"only once").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            pool.relay_tcp_with_connection(Box::new(inbound), target(), Some(tracked.clone()))
        });
        let mut peer = accept(listener);
        let connect = b"CONNECT origin.invalid:443 HTTP/1.1\r\nHost: origin.invalid:443\r\nProxy-Connection: keep-alive\r\n\r\n";
        let mut request = vec![0; connect.len()];
        peer.read_exact(&mut request).unwrap();
        assert_eq!(request, connect);
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        request.clear();
        peer.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"only once");
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"hello");
        worker.join().unwrap().unwrap();
    });
    assert_eq!(*calls.lock(), ["A"]);
    assert_eq!((tracked.get_upload(), tracked.get_download()), (9, 5));
    assert_eq!(tracker.route_totals(), (0, 0, 9, 5));
    assert_eq!(pool.tracker.route_totals(), (0, 0, 0, 0));
    assert_eq!(pool.primary_for(Some(&target())).unwrap(), "B");
    assert_eq!(
        pool.primary_for(Some(&TargetAddr::Domain("other.invalid".into(), 443)))
            .unwrap(),
        "A"
    );
}

#[test]
fn smart_uses_split_tls_hellos_only_for_subsequent_dials_to_the_same_site() {
    crate::common::socket::transport::install();
    let pool = group(r#""type":"load-balance","strategy":"smart""#, r#""A","B""#);
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = origin.local_addr().unwrap();
    insert(&pool, r#"{"type":"direct","tag":"A"}"#);
    insert(&pool, r#"{"type":"direct","tag":"B"}"#);
    pool.record_success("A", Some(Duration::from_millis(5)));
    pool.record_success("B", Some(Duration::from_millis(20)));
    let site = TargetAddr::Ip(addr);
    assert_eq!(pool.primary_for(Some(&site)).unwrap(), "A");
    let (mut client, inbound) = pair();
    thread::scope(|scope| {
        let worker = scope.spawn(|| pool.relay_tcp(Box::new(inbound), site.clone()));
        let mut peer = accept(origin);
        let mut bytes = [0; 3];
        for part in [[22, 3, 1], [0, 43, 1]] {
            client.write_all(&part).unwrap();
            peer.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, part);
        }
        thread::sleep(Duration::from_millis(400));
        for part in [[22, 3, 3], [0, 60, 2]] {
            peer.write_all(&part).unwrap();
            client.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, part);
        }
        assert_eq!(pool.primary_for(Some(&site)).unwrap(), "B");
        assert_eq!(pool.primary_for(Some(&target())).unwrap(), "A");
        client.write_all(b"old").unwrap();
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"old");
        client.shutdown(Shutdown::Write).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        worker.join().unwrap().unwrap();
    });
    assert_eq!(pool.primary_for(Some(&site)).unwrap(), "B");
    assert_eq!(pool.tracker.route_totals(), (9, 6, 0, 0));
}

#[test]
fn fallback_to_explicit_direct_preserves_runtime_resolution_and_untracked_accounting() {
    struct Local;
    impl HostResolver for Local {
        fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            match host {
                "down.invalid" => Err(io::ErrorKind::ConnectionRefused.into()),
                "origin.invalid" => Ok(vec![(Ipv4Addr::LOCALHOST, port).into()]),
                _ => panic!("unexpected lookup {host}"),
            }
        }
    }
    let config = nextjson::from_str(
        r#"{"outbounds":[
        {"type":"socks5","tag":"down","server":"down.invalid","port":1080},
        {"type":"direct","tag":"local"},
        {"type":"fallback","tag":"pool","outbounds":["down","local"]}
    ]}"#,
    )
    .unwrap();
    let tracker = Arc::new(ConnectionTracker::new());
    let manager = OutboundManager::new_isolated(
        Arc::new(RwLock::new(config)),
        vec![],
        tracker.clone(),
        DialContext::new(Some(Arc::new(Local)), false),
    )
    .unwrap();
    let pool = manager.get_proxy("pool").unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination =
        TargetAddr::Domain("origin.invalid".into(), origin.local_addr().unwrap().port());
    let (mut client, inbound) = pair();
    client.write_all(b"query").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let worker = thread::spawn(move || pool.relay_tcp(Box::new(inbound), destination));
    let mut peer = accept(origin);
    let mut request = Vec::new();
    peer.read_to_end(&mut request).unwrap();
    assert_eq!(request, b"query");
    peer.write_all(b"ok").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"ok");
    worker.join().unwrap().unwrap();
    assert_eq!(tracker.route_totals(), (5, 2, 0, 0));
}

#[test]
fn socks_credentials_denied_inside_a_child_never_retire_or_bypass_it() {
    let parent = group(r#""type":"fallback""#, r#""child","bypass""#);
    let child = Arc::new(group(r#""type":"fallback""#, r#""socks","backup""#));
    let calls = Default::default();
    register(&parent, &calls, "bypass", refused);
    register(&child, &calls, "backup", refused);
    parent
        .registry
        .write()
        .insert("child".into(), child.clone());
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    insert(
        &child,
        &format!(
            r#"{{"type":"socks5","tag":"socks","server":"127.0.0.1","port":{},"username":"u","password":"p"}}"#,
            server.local_addr().unwrap().port()
        ),
    );
    for method in [0xff, 0, 2] {
        let (mut client, inbound) = pair();
        client.write_all(b"client data").unwrap();
        thread::scope(|scope| {
            let worker = scope.spawn(|| parent.relay_tcp(Box::new(inbound), target()));
            let mut peer = accept(server.try_clone().unwrap());
            let mut hello = [0; 3];
            peer.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 2]);
            peer.write_all(&[5, method]).unwrap();
            if method == 2 {
                let mut auth = [0; 5];
                peer.read_exact(&mut auth).unwrap();
                assert_eq!(auth, [1, 1, b'u', 1, b'p']);
                peer.write_all(&[1, 1]).unwrap();
            }
            assert_eq!(peer.read(&mut hello).unwrap(), 0);
            assert!(matches!(worker.join().unwrap(), Err(Error::Auth { .. })));
        });
        assert!(calls.lock().is_empty());
        assert!(parent.health.read().is_empty());
        assert!(child.health.read().is_empty());
    }
}

#[test]
fn connect_denial_stops_nested_groups_but_a_bad_gateway_can_fail_over() {
    let parent = group(r#""type":"fallback""#, r#""child","bypass""#);
    let child = Arc::new(group(r#""type":"fallback""#, r#""http","backup""#));
    let calls = Default::default();
    register(&parent, &calls, "bypass", refused);
    register(&child, &calls, "backup", refused);
    parent
        .registry
        .write()
        .insert("child".into(), child.clone());
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    insert(
        &child,
        &format!(
            r#"{{"type":"http","tag":"http","server":"127.0.0.1","port":{}}}"#,
            server.local_addr().unwrap().port()
        ),
    );
    for status in [401, 403, 407, 502] {
        let (mut client, inbound) = pair();
        client.write_all(b"private payload").unwrap();
        let error = thread::scope(|scope| {
            let worker = scope.spawn(|| parent.relay_tcp(Box::new(inbound), target()));
            let mut peer = accept(server.try_clone().unwrap());
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 1024);
            }
            assert!(head.starts_with(b"CONNECT origin.invalid:443 HTTP/1.1\r\n"));
            write!(
                peer,
                "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 {status} private reason\r\n\r\n"
            )
            .unwrap();
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            worker.join().unwrap().unwrap_err()
        });
        assert!(!error.to_string().contains("private reason"));
        if status == 502 {
            assert_eq!(*calls.lock(), ["backup", "bypass"]);
            assert_eq!(
                error.io_cause().unwrap().kind(),
                io::ErrorKind::ConnectionRefused
            );
            continue;
        }
        if status == 403 {
            assert_eq!(
                error.io_cause().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
        } else {
            assert!(matches!(error, Error::Auth { username: None, .. }));
        }
        assert!(calls.lock().is_empty());
        assert!(parent.health.read().is_empty());
        assert!(child.health.read().is_empty());
    }
}

#[test]
#[cfg(feature = "sstp")]
fn sstp_denial_stops_both_address_and_member_retries() {
    use crate::engine::outbound::{build_outbound_proxy_with_context, test_tls};
    use crate::protocol::sstp::{ControlMessage, message_type as msg};
    struct Hosts(Vec<SocketAddr>);
    impl HostResolver for Hosts {
        fn resolve(&self, host: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            assert_eq!(host, "vpn.invalid");
            Ok(self.0.clone())
        }
    }
    let root = courierust::courierust_crypto::base64::encode(test_tls::CERT);
    for (status, control) in [
        (0, None),
        (401, None),
        (403, None),
        (407, None),
        (200, Some(msg::CALL_CONNECT_NAK)),
        (200, Some(msg::CALL_ABORT)),
        (200, Some(msg::CALL_DISCONNECT)),
        (502, None),
    ] {
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        second.set_nonblocking(true).unwrap();
        let mut pool = group(r#""type":"fallback""#, r#""vpn","backup""#);
        let mut hosts = vec![first.local_addr().unwrap()];
        if status != 502 {
            hosts.push(second.local_addr().unwrap());
        }
        pool.dial = DialContext::new(Some(Arc::new(Hosts(hosts))), true);
        let mut cfg: OutboundConfig = nextjson::from_str(r#"{"type":"sstp","tag":"vpn","server":"vpn.invalid","port":443,"sni":"localhost","username":"user","password":"secret"}"#).unwrap();
        if status != 0 {
            cfg.options.insert(
                "ca-cert".into(),
                format!("-----BEGIN CERTIFICATE-----\n{root}\n-----END CERTIFICATE-----\n").into(),
            );
        }
        let vpn = build_outbound_proxy_with_context(&cfg, pool.tracker.clone(), pool.dial.clone())
            .unwrap()
            .unwrap();
        pool.registry.write().insert("vpn".into(), vpn);
        let calls = Default::default();
        register(&pool, &calls, "backup", refused);
        let (mut client, mut inbound) = pair();
        let untouched = inbound.try_clone().unwrap();
        client.write_all(b"private application data").unwrap();
        let error = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                pool.relay_tcp(
                    Box::new(untouched),
                    TargetAddr::Ip("10.0.0.9:80".parse().unwrap()),
                )
            });
            let raw = Arc::new(accept(first));
            let tls = test_tls::acceptor(b"").accept(raw.clone(), raw.clone());
            if status != 0 {
                let mut peer = crate::protocol::tls::TlsStream::new(tls.unwrap(), raw);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    peer.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                    assert!(head.len() < 1024);
                }
                assert!(head.starts_with(b"SSTP_DUPLEX_POST "));
                let mut response = format!(
                    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 {status} private reason\r\n\r\n"
                )
                .into_bytes();
                if let Some(msg_type) = control {
                    response.extend(
                        ControlMessage {
                            msg_type,
                            attributes: vec![],
                        }
                        .encode()
                        .unwrap(),
                    );
                }
                peer.write_all(&response).unwrap();
                peer.flush().unwrap();
                if status == 200 {
                    let mut request = [0; 14];
                    peer.read_exact(&mut request).unwrap();
                    assert_eq!(
                        request.as_slice(),
                        crate::protocol::sstp::call_connect_request()
                    );
                }
            }
            worker.join().unwrap().unwrap_err()
        });
        let mut bytes = [0; 24];
        inbound.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"private application data");
        assert!(!error.to_string().contains("private reason"));
        assert_eq!(
            second.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        if status == 502 {
            assert_eq!(*calls.lock(), ["backup"]);
        } else {
            assert!(calls.lock().is_empty());
            assert!(pool.health.read().is_empty());
            match status {
                0 => assert!(matches!(error, Error::Tls { .. }), "{error}"),
                401 | 407 => assert!(
                    matches!(error, Error::Auth { username: None, .. }),
                    "{error}"
                ),
                _ => assert_eq!(
                    error.io_cause().unwrap().kind(),
                    io::ErrorKind::PermissionDenied
                ),
            }
        }
    }
}

#[test]
fn gost_setup_retries_transport_loss_but_stops_at_a_credential_denial() {
    for denied in [true, false] {
        let pool = group(r#""type":"fallback""#, r#""gost","backup""#);
        let entry = TcpListener::bind("127.0.0.1:0").unwrap();
        insert(
            &pool,
            &format!(
                r#"{{"type":"gost-relay","tag":"gost","server":"127.0.0.1","port":{},"nodelay":true}}"#,
                entry.local_addr().unwrap().port()
            ),
        );
        let calls = Default::default();
        register(&pool, &calls, "backup", refused);
        let (mut client, inbound) = pair();
        client.write_all(b"not-for-handshake").unwrap();
        thread::scope(|scope| {
            let worker = scope.spawn(|| pool.relay_tcp(Box::new(inbound), target()));
            let mut peer = accept(entry);
            let mut header = [0; 4];
            peer.read_exact(&mut header).unwrap();
            let mut features = vec![0; u16::from_be_bytes([header[2], header[3]]) as usize];
            peer.read_exact(&mut features).unwrap();
            if denied {
                peer.write_all(&[1, 2, 0, 0]).unwrap();
            }
            peer.shutdown(Shutdown::Write).unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).unwrap();
            assert!(data.is_empty());
            assert!(worker.join().unwrap().is_err());
        });
        assert_eq!(calls.lock().len(), usize::from(!denied));
    }
}

#[test]
fn failed_dials_retire_a_member_until_it_recovers_and_stop_at_reject() {
    let pool = group(r#""type":"fallback""#, r#""A","deny","B""#);
    insert(&pool, r#"{"type":"reject","tag":"deny"}"#);
    let calls = Default::default();
    register(&pool, &calls, "A", refused);
    register(&pool, &calls, "B", refused);
    for _ in 0..3 {
        let outcome = pool.relay_tcp(Box::new(pair().0), target());
        assert!(
            matches!(outcome, Err(Error::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied)
        );
    }
    assert_eq!(*calls.lock(), ["A", "A"]);
    assert_eq!(pool.effective_member().unwrap(), "deny");
    pool.probe_all();
    assert_eq!(pool.effective_member().unwrap(), "A");
}

#[test]
fn rejection_is_terminal_and_never_retires_a_custom_policy_tag() {
    let pool = group(r#""type":"fallback""#, r#""deny","B""#);
    insert(&pool, r#"{"type":"reject","tag":"deny"}"#);
    let calls = Default::default();
    register(&pool, &calls, "B", refused);
    for _ in 0..3 {
        pool.probe_all();
        assert!(
            matches!(pool.relay_tcp(Box::new(pair().0), target()), Err(Error::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied)
        );
    }
    assert!(calls.lock().is_empty());
    assert_eq!(pool.effective_member().unwrap(), "deny");
}

#[test]
fn cancellation_and_non_transport_errors_do_not_fail_over_or_poison_health() {
    let pool = group(r#""type":"fallback""#, r#""A","B""#);
    let calls = Default::default();
    register(&pool, &calls, "B", refused);
    let cases: [DialFn; 8] = [
        |_| {
            Err(Error::Auth {
                message: "denied".into(),
                username: None,
            })
        },
        |_| {
            Err(Error::Tls {
                message: "identity mismatch".into(),
                source: None,
            })
        },
        |cancel| {
            cancel.cancel();
            refused(cancel)
        },
        |cancel| {
            cancel.cancel();
            Ok(Box::new(pair().0))
        },
        |_| Err(io::Error::from(io::ErrorKind::PermissionDenied).into()),
        |_| Err(Error::routing("blocked")),
        |_| Err(Error::config("invalid address")),
        |_| {
            Err(Error::network_io(
                "handshake",
                io::ErrorKind::PermissionDenied.into(),
            ))
        },
    ];
    for dial in cases {
        register(&pool, &calls, "A", dial);
        let tracked = track(&pool.tracker);
        assert!(
            pool.relay_tcp_with_connection(Box::new(pair().0), target(), Some(tracked.clone()))
                .is_err()
        );
        assert_eq!(*calls.lock(), ["A"]);
        calls.lock().clear();
        tracked.cancellation_token().cancel();
        assert!(
            pool.relay_tcp_with_connection(Box::new(pair().0), target(), Some(tracked))
                .is_err()
        );
        assert!(calls.lock().is_empty());
    }
    assert!(pool.health.read().is_empty());
    assert_eq!(pool.tracker.route_totals(), (0, 0, 0, 0));
}

#[test]
fn stopped_owner_cannot_dial_or_mark_the_member_down() {
    let mut pool = group(r#""type":"fallback""#, r#""A","B""#);
    let calls = Default::default();
    register(&pool, &calls, "A", refused);
    register(&pool, &calls, "B", refused);
    pool.dial = DialContext::live(|| None);
    assert!(
        matches!(pool.relay_tcp(Box::new(pair().0), target()), Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotConnected)
    );
    assert!(calls.lock().is_empty());
    assert!(pool.health.read().is_empty());
}

#[test]
fn failed_client_acknowledgement_cannot_redial() {
    struct Client;
    impl Read for Client {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("unexpected payload read")
        }
    }
    impl Write for Client {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("unexpected payload write")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl SyncStream for Client {
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
        fn on_relay_ready(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    let pool = group(r#""type":"fallback""#, r#""A","B""#);
    let calls = Default::default();
    register(&pool, &calls, "A", |_| Ok(Box::new(pair().0)));
    register(&pool, &calls, "B", refused);
    let parent = group(r#""type":"fallback""#, r#""child","C""#);
    parent
        .registry
        .write()
        .insert("child".into(), Arc::new(pool));
    register(&parent, &calls, "C", refused);
    assert!(parent.relay_tcp(Box::new(Client), target()).is_err());
    assert_eq!(*calls.lock(), ["A"]);
}
