//! The public surface, driven the way a host application drives it.
//!
//! Everything under `src/` is tested from inside `src/`, where the private
//! machinery is in reach. This file can only touch what the crate exports, and
//! that is exactly what the C ABI, the localhost JSON-RPC server and the
//! Flutter host call: [`corduit::api`] for the lifecycle and the DTOs,
//! [`corduit::rpc`] for the shared dispatch table.
//!
//! A change that keeps the engine working while breaking the facade — a lock
//! taken twice, a DTO field nobody fills any more, a spelling a UI cannot
//! match, an error swallowed into a success — fails here and nowhere else.
//!
//! One test, deliberately: the facade owns process-global state (the instance,
//! the runtime proxy mode, the console filter), so the steps below are a single
//! lifecycle and must not interleave with one another.
//!
//! Uses loopback peers and an isolated temporary DNS snapshot directory.
#![cfg(feature = "std")]

use corduit::api::{
    get_connections, get_connections_dto, get_proxies, get_proxy_groups, get_rules,
    get_traffic_stats_dto, is_proxy_running, reload_config_from_yaml, select_proxy_in_group,
    set_log_level, set_proxy_mode, start_proxy_from_yaml, stop_proxy,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

#[path = "public_api/relay.rs"]
mod relay;

/// A port that is free *now*.
///
/// Binding port `0` and dropping the listener leaves the OS free to hand the
/// port to the engine a moment later; the window is small, and the alternative
/// — a hard-coded port — collides on a busy runner.
fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .expect("a loopback port")
        .local_addr()
        .expect("a bound address")
        .port()
}

/// The profile the lifecycle test drives: one mixed inbound, a direct outbound,
/// an (unused, never contacted) Shadowsocks node, a selector over both, and a
/// two-rule table.
fn profile(port: u16) -> String {
    format!(
        r#"{{
          "general": {{
            "mode": "rule",
            "mixed_port": {port},
            "bind_address": "127.0.0.1",
            "log_level": "warn"
          }},
          "inbounds": [
            {{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "port": {port} }}
          ],
          "outbounds": [
            {{ "type": "direct", "tag": "DIRECT" }},
            {{ "type": "shadowsocks", "tag": "ss-node", "server": "127.0.0.1", "port": 8388,
               "password": "test-pass", "cipher": "aes-256-gcm" }},
            {{ "type": "selector", "tag": "PROXY", "outbounds": ["DIRECT", "ss-node"] }}
          ],
          "rules": [
            {{ "type": "domain-suffix", "payload": "example.com", "outbound": "ss-node" }},
            {{ "type": "match", "payload": "", "outbound": "PROXY" }}
          ],
          "rule_providers": [],
          "proxy_providers": []
        }}"#
    )
}

/// A TCP echo server on loopback: whatever is written comes back.
fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("an echo port");
    let addr = listener.local_addr().expect("the echo address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Open a SOCKS5 tunnel through the engine's mixed inbound to `target`.
///
/// The client is hand-written on purpose: a test that borrowed the crate's own
/// SOCKS5 code would agree with a bug in it.
fn socks5_connect(proxy_port: u16, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect to the inbound");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("a write timeout");

    stream.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).expect("greeting reply");
    assert_eq!(
        greeting,
        [0x05, 0x00],
        "the inbound must accept no-auth SOCKS5"
    );

    let SocketAddr::V4(v4) = target else {
        panic!("the echo server is IPv4: {target}")
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&v4.ip().octets());
    request.extend_from_slice(&v4.port().to_be_bytes());
    stream.write_all(&request).expect("CONNECT");

    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).expect("CONNECT reply");
    assert_eq!(
        &reply[..2],
        &[0x05, 0x00],
        "CONNECT must succeed: {reply:?}"
    );
    stream
}

fn socks5_round_trip(proxy_port: u16, target: SocketAddr, payload: &[u8]) -> (TcpStream, Vec<u8>) {
    let mut stream = socks5_connect(proxy_port, target);
    stream.write_all(payload).expect("payload");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).expect("echo");
    (stream, echoed)
}

#[test]
fn the_public_facade_drives_a_full_lifecycle() {
    assert!(
        !is_proxy_running().expect("status"),
        "nothing is running yet"
    );
    assert!(
        get_proxies().is_err(),
        "with no engine there are no outbounds to report, and saying so beats an empty list"
    );

    let port = free_port();
    start_proxy_from_yaml(profile(port)).expect("the engine starts from a JSON profile");
    assert!(is_proxy_running().expect("status"));

    let connect = TcpStream::connect(("127.0.0.1", port));
    assert!(
        connect.is_ok(),
        "the mixed inbound must accept on {port}: {connect:?}"
    );
    drop(connect);

    let proxies = get_proxies().expect("outbounds");
    let tags: Vec<&str> = proxies.iter().map(|p| p.tag.as_str()).collect();
    for expected in ["DIRECT", "ss-node", "PROXY"] {
        assert!(tags.contains(&expected), "missing {expected} in {tags:?}");
    }
    let selector = proxies
        .iter()
        .find(|p| p.tag == "PROXY")
        .expect("the group is listed as an outbound");
    assert_eq!(
        selector.protocol_type, "selector",
        "the canonical vocabulary, not the debug name of a Rust variant"
    );

    let groups = get_proxy_groups().expect("groups");
    assert_eq!(groups.len(), 1, "exactly one group was configured");
    let group = &groups[0];
    assert_eq!(group.tag, "PROXY");
    assert_eq!(group.group_type, "selector");
    assert_eq!(group.proxies, vec!["DIRECT", "ss-node"]);

    let rules = get_rules().expect("rules");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].rule_type, "domain-suffix", "{:?}", rules[0]);
    assert_eq!(rules[1].rule_type, "match");
    assert_eq!(rules[1].outbound, "PROXY");
    assert!(select_proxy_in_group("PROXY".to_string(), "ss-node".to_string()).expect("select"));
    assert!(!select_proxy_in_group("missing".to_string(), "DIRECT".to_string()).expect("select"));

    let ambiguous =
        profile(port).replace(r#""tag": "DIRECT""#, r#""tag":"other","t\u0061g":"DIRECT""#);
    assert!(reload_config_from_yaml(ambiguous).is_err());
    for invalid in [
        "UNKNOWN,example.test,REJECT",
        "MATCH,missing",
        "AND,((GEOSITE,corduit-test-missing-db-23c1),(NETWORK,tcp)),DIRECT",
        "OR,((GEOIP,corduit-test-missing-db-23c1),(NETWORK,tcp)),REJECT",
    ] {
        let yaml = format!("mixed-port: {port}\nproxies: []\nrules:\n  - {invalid}\n");
        assert!(reload_config_from_yaml(yaml).is_err());
        assert_eq!(get_proxy_groups().unwrap()[0].selected, "ss-node");
    }
    let yaml = format!(
        "mixed-port: {port}\nproxies: []\nrules:\n  - DOMAIN,blocked.example,REJECT\n  - MATCH,DIRECT\n"
    );
    reload_config_from_yaml(yaml).expect("hot reload a Clash YAML profile");
    assert_eq!(get_rules().unwrap()[0].outbound, "REJECT");
    let flow = format!("{{mixed-port: {port}, rules: ['GEOIP,LAN,DIRECT', 'MATCH,REJECT']}}");
    reload_config_from_yaml(flow).expect("YAML flow mapping with a built-in address category");
    assert_eq!(get_rules().unwrap()[0].outbound, "DIRECT");

    let encoded =
        profile(port).replace(r#"["DIRECT", "ss-node"]"#, r#""[\"ss-node\",\"DIRECT\"]""#);
    reload_config_from_yaml(encoded).expect("reload a string-encoded member list");
    assert_eq!(
        get_proxy_groups().unwrap()[0].proxies,
        ["ss-node", "DIRECT"]
    );

    let stats = get_traffic_stats_dto().expect("stats");
    assert_eq!(stats.connection_count, 0, "nothing has connected yet");

    let echo = spawn_echo_server();
    select_proxy_in_group("PROXY".to_string(), "DIRECT".to_string()).expect("select DIRECT");
    let payload: &[u8] = b"the facade relays";
    let (stream, echoed) = socks5_round_trip(port, echo, payload);
    assert_eq!(
        echoed, payload,
        "the bytes must come back through the engine"
    );

    // Keep the relay open while both APIs snapshot the tracker.
    let typed = get_connections().expect("typed connections");
    let dto = get_connections_dto().expect("dto connections");
    assert_eq!(typed.len(), 1);
    assert_eq!(dto.len(), 1);
    assert_eq!(typed[0].id, dto[0].id);
    let live = corduit::api::get_active_connections().unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].id, typed[0].id);
    assert_eq!(live[0].outbound_tag, dto[0].outbound);
    assert_eq!(live[0].start_time, typed[0].start_time);
    assert_eq!(dto[0].start_time as u64, typed[0].start_time);
    assert_eq!(corduit::api::get_connection_stats().unwrap().3, 1);
    assert_eq!(get_traffic_stats_dto().unwrap().connection_count, 1);
    drop(stream);

    assert!(
        set_log_level("verbose".to_string()).is_err(),
        "`verbose` is not in the vocabulary"
    );
    set_log_level("debug".to_string()).expect("`debug` is");

    for mode in ["global", "rule", "direct", "rule", "global"] {
        corduit::api::set_windows_proxy_mode(mode.to_string()).expect("switch routing mode");
        assert_eq!(
            socks5_round_trip(port, echo, payload).1,
            payload,
            "routing changes must keep the mixed listener alive ({mode})"
        );
    }
    let before = corduit::api::get_proxy_mode().unwrap();
    assert!(set_proxy_mode(99).is_err());
    assert_eq!(corduit::api::get_proxy_mode().unwrap(), before);
    set_proxy_mode(2).expect("direct");
    relay::verify_duplex_tunnels(port);
    set_proxy_mode(0).expect("back to the profile's mode");

    let version = corduit::rpc::dispatch("get_version", &nextjson::Value::Null)
        .expect("dispatch get_version");
    assert!(
        version.as_str().is_some_and(|v| !v.is_empty()),
        "get_version returned {version:?}"
    );

    stop_proxy().expect("stop");
    assert!(
        corduit::dns::engine_resolver::resolver().is_none(),
        "stopping releases the process-owned DNS cache"
    );
    assert!(!is_proxy_running().expect("status"), "stopped");

    stop_proxy().expect("stopping again is a no-op");
    assert!(
        get_proxies().is_err(),
        "with the engine gone the facade says so instead of answering from a stale config"
    );

    verify_toml_rpc_lifecycle();
    verify_installed_providers_survive_plain_reload();
    verify_embedded_dns_shutdown();
}

fn verify_installed_providers_survive_plain_reload() {
    use corduit::engine::{Config, Corduit};
    let root =
        std::env::temp_dir().join(format!("corduit-feeds-{:016x}", getrandom::u64().unwrap()));
    std::fs::create_dir(&root).unwrap();
    let nodes = root.join("nodes.yaml");
    let sites = root.join("sites.yaml");
    std::fs::write(
        &nodes,
        "proxies: [{name: edge, type: socks5, server: 127.0.0.1, port: 1080}]",
    )
    .unwrap();
    std::fs::write(&sites, "payload: ['example.test']").unwrap();
    let profile = Config::import_toml(&format!(
        r#"
mixed-port = 17891
rules = ['RULE-SET,sites,pool', 'MATCH,REJECT']
[proxy-providers.feed]
type = 'file'
path = '{}'
[rule-providers.sites]
type = 'file'
path = '{}'
behavior = 'domain'
[[proxy-groups]]
name = 'pool'
type = 'select'
use = ['feed']
"#,
        nodes.display(),
        sites.display()
    ))
    .unwrap();
    let plain = Config::import_yaml("rules: ['MATCH,DIRECT']")
        .unwrap()
        .config;
    let mut engine = Corduit::new_process_default(plain).unwrap();
    let config = profile.config.clone();
    engine.reload_profile(profile).unwrap();
    assert!(config.validate().is_err());
    engine.reload(config).unwrap();
    let manager = engine.proxy_manager();
    let pool = manager.outbound_manager().get_proxy("pool").unwrap();
    assert_eq!(pool.group_members().unwrap(), ["edge"]);
    assert_eq!(
        manager
            .router()
            .match_outbound(Some("example.test"), None, Some(443), None),
        "pool"
    );
    engine.stop().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

fn verify_embedded_dns_shutdown() {
    use corduit::engine::dns::engine_resolver::resolver;
    use corduit::engine::{Config, Corduit};

    let cache =
        std::env::temp_dir().join(format!("corduit-embed-{:016x}", getrandom::u64().unwrap()));
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let profile = format!(
        "mixed-port = {}\nrules = ['MATCH,DIRECT']\n[dns]\nnameservers = ['{}']\nmax-ttl-cap = 30\n[dns.persist]\npath = '{}'\nsave-interval-ms = 0\n",
        free_port(),
        upstream.local_addr().unwrap(),
        cache.display()
    );
    let config = Config::import_toml(&profile).unwrap().config;
    let engine = Corduit::new_process_default(config.clone()).unwrap();
    engine.start().unwrap();
    let first = resolver().unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &first,
        &corduit::dns::engine_resolver::resolver().unwrap(),
    ));
    let (request, peer) = serve_tun_txt(upstream);
    verify_native_txt(&request);
    peer.join().unwrap();
    engine.stop().unwrap();
    assert!(resolver().is_none());
    assert!(first.persist_cache().is_err());

    // With periodic saves disabled and the only upstream gone, restart needs the final snapshot.
    engine.start().unwrap();
    verify_native_txt(&request);
    assert!(resolver().unwrap().stats().unwrap().0.cache_hits > 0);
    let replacement = Corduit::new_process_default(config).unwrap();
    let active = resolver().unwrap();
    engine.stop().unwrap();
    drop(engine);
    assert!(std::sync::Arc::ptr_eq(&active, &resolver().unwrap()));
    verify_native_txt(&request);
    drop(replacement);
    assert!(resolver().is_none());
    assert!(active.persist_cache().is_err());
    std::fs::remove_dir_all(cache).unwrap();
}

fn verify_toml_rpc_lifecycle() {
    use corduit::rpc::dispatch;
    use nextjson::Value;

    let stats = || dispatch("get_dns_stats", &Value::Null).expect("resolver snapshot");
    let flush = || dispatch("persist_dns_cache", &Value::Null);
    assert!(flush().is_err());
    assert_eq!(stats()["configured"].as_bool(), Some(false));
    let port = free_port();
    let config = format!(
        r#"mixed-port = {port}
        rules = ["MATCH,DIRECT"]
        [dns]
        nameservers = []
        query-budget-ms = 750
        max-ttl-cap = 30
        negative-ttl-cap = 5
        stale-window-secs = 0
        [dns.hosts]
        "*.local.test" = "::1"
        "#
    );
    let args = |text: &str| {
        let mut values = nextjson::Map::new();
        values.insert("toml_config".into(), Value::from(text));
        Value::Object(values)
    };
    dispatch("start_proxy_from_toml", &args(&config)).unwrap();
    assert!(flush().is_err());
    let dns = dispatch("get_dns_config", &Value::Null).unwrap();
    for (field, expected) in [
        ("query_budget_ms", 750),
        ("max_ttl_cap", 30),
        ("negative_ttl_cap", 5),
        ("stale_window_secs", 0),
        ("host_count", 1),
    ] {
        assert_eq!(dns[field].as_u64(), Some(expected), "{field}");
    }
    let snapshot = stats();
    assert_eq!(snapshot["configured"].as_bool(), Some(true));
    assert!(snapshot["live_groups"].as_array().unwrap().is_empty());
    assert!(snapshot["primary"].is_null() && snapshot["fallback"].is_null());
    let engine = corduit::dns::engine_resolver::resolver().unwrap();
    assert_eq!(
        engine.resolve("a.local.test", 443).unwrap(),
        ["[::1]:443".parse::<SocketAddr>().unwrap()]
    );
    assert!(stats()["primary"].is_null());
    let reload = |text: &str| dispatch("reload_config_from_toml", &args(text));
    assert!(reload(&config.replace("query-budget-ms = 750", "query-budget-ms = 60001")).is_err());
    assert_eq!(get_rules().unwrap()[0].outbound, "DIRECT");
    assert!(std::sync::Arc::ptr_eq(
        &engine,
        &corduit::dns::engine_resolver::resolver().unwrap()
    ));
    reload(&config.replace("MATCH,DIRECT", "MATCH,REJECT")).unwrap();
    assert_eq!(get_rules().unwrap()[0].outbound, "REJECT");
    let cache =
        std::env::temp_dir().join(format!("corduit-rpc-{:016x}", getrandom::u64().unwrap()));
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = upstream.local_addr().unwrap();
    let persistent = format!(
        "{}\n[dns.nameserver-policy]\n'+.records.test' = ['{addr}']\n[dns.persist]\npath = '{}'\nsave-interval-ms = 0\n",
        config.replace("nameservers = []", "nameservers = ['127.0.0.1:9']"),
        cache.display()
    );
    reload(&persistent).unwrap();
    assert_eq!(flush().unwrap().as_u64(), Some(0));
    assert!(stats()["primary"].is_null());
    assert!(reload(&persistent.replace("[dns]", "[tun]\nenable = true\n[dns]")).is_err());
    assert!(dispatch("start_corduit", &Value::Null).is_err());
    assert!(is_proxy_running().unwrap());
    let retired = corduit::dns::engine_resolver::resolver().unwrap();
    let (request, peer) = serve_tun_txt(upstream);
    verify_native_txt(&request);
    peer.join().unwrap();
    assert!(flush().unwrap().as_u64().unwrap() > 0);
    let missing_geo = format!(
        "mixed-port: {port}\nrules:\n  - GEOSITE,corduit-test-missing-db-23c1,REJECT\n  - MATCH,DIRECT\n"
    );
    corduit::engine::Config::import_yaml(&missing_geo).unwrap();
    assert!(start_proxy_from_yaml(missing_geo).is_err());
    let file = cache.join("not-a-directory");
    std::fs::write(&file, b"untouched").unwrap();
    assert!(
        reload(&persistent.replace(&*cache.to_string_lossy(), &file.to_string_lossy())).is_err()
    );
    assert_eq!(std::fs::read(file).unwrap(), b"untouched");
    assert!(is_proxy_running().unwrap());
    assert!(std::sync::Arc::ptr_eq(
        &retired,
        &corduit::dns::engine_resolver::resolver().unwrap()
    ));
    assert!(flush().unwrap().as_u64().unwrap() > 0);
    reload(&persistent).unwrap();
    assert!(retired.persist_cache().is_err());
    verify_native_txt(&request);
    assert!(
        corduit::dns::engine_resolver::resolver()
            .unwrap()
            .stats()
            .unwrap()
            .0
            .cache_hits
            > 0
    );
    stop_proxy().unwrap();
    std::fs::remove_dir_all(cache).unwrap();
    assert_eq!(stats()["configured"].as_bool(), Some(false));

    #[cfg(any(
        windows,
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    {
        // An HTTP-only profile fails before any driver or route operation.
        let port = free_port();
        let invalid = format!(
            r#"{{"port":{port},"mode":"rule","tun":{{"enable":true}},"rules":["MATCH,DIRECT"]}}"#
        );
        let profile = corduit::engine::Config::import_json(&invalid).unwrap();
        assert!(
            profile
                .config
                .inbounds
                .iter()
                .all(|i| matches!(i.inbound_type, corduit::engine::InboundType::Http))
        );
        let error = start_proxy_from_yaml(invalid).unwrap_err();
        assert!(error.contains("SOCKS5 or mixed inbound"), "{error}");
        assert!(!is_proxy_running().unwrap());
        assert_eq!(stats()["configured"].as_bool(), Some(false));
        TcpListener::bind(("127.0.0.1", port)).unwrap();
    }
}

fn serve_tun_txt(socket: std::net::UdpSocket) -> (Vec<u8>, std::thread::JoinHandle<()>) {
    use corduit::dns::{Message, Name, RData, Record, RrClass, RrType};
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        let (size, peer) = socket.recv_from(&mut buf).unwrap();
        let mut response = Message::parse(&buf[..size]).unwrap();
        let question = response.question().unwrap();
        assert_eq!(question.qtype, RrType::TXT);
        response.answers.push(Record {
            name: question.qname.clone(),
            rr_type: RrType::TXT,
            class: RrClass::IN,
            ttl: 300,
            rdata: RData::Txt(vec![b"persisted".to_vec()]),
        });
        response.flags.qr = true;
        response.flags.ra = true;
        response.flags.ad = true;
        response.edns = None;
        socket.send_to(&response.to_bytes().unwrap(), peer).unwrap();
    });
    (
        Message::query(
            123,
            Name::from_ascii("a.records.test").unwrap(),
            RrType::TXT,
            true,
        )
        .to_bytes()
        .unwrap(),
        server,
    )
}

fn verify_native_txt(request: &[u8]) {
    use corduit::dns::{Message, RData};
    use corduit::netstack::solidtcp::{ClientDnsSettings, DnsHandler, DnsVerdict};
    let settings = ClientDnsSettings::default()
        .with_interception("native", &[])
        .unwrap();
    let handler = DnsHandler::new(Default::default(), &settings);
    let DnsVerdict::Answer { bytes, .. } = handler.handle_query(request).unwrap() else {
        panic!("native query escaped interception")
    };
    let reply = Message::parse(&bytes).unwrap();
    assert_eq!(reply.id, 123);
    assert!(!reply.flags.ad);
    assert_eq!(
        reply.answers[0].rdata,
        RData::Txt(vec![b"persisted".to_vec()])
    );
    assert!(reply.answers[0].ttl <= 30);
}
