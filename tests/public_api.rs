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
//! Hermetic: loopback ports only, no upstream server, nothing written outside
//! the test process.

use corduit::api::{
    get_connections, get_connections_dto, get_proxies, get_proxy_groups, get_rules,
    get_traffic_stats_dto, is_proxy_running, reload_config_from_yaml, select_proxy_in_group,
    set_log_level, set_proxy_mode, start_proxy_from_yaml, stop_proxy,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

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

/// One SOCKS5 round trip through the engine's mixed inbound to `target`.
///
/// The client is hand-written on purpose: a test that borrowed the crate's own
/// SOCKS5 code would agree with a bug in it.
fn socks5_round_trip(proxy_port: u16, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect to the inbound");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");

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

    stream.write_all(payload).expect("payload");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).expect("echo");
    echoed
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
    assert_eq!(
        socks5_round_trip(port, echo, payload),
        payload,
        "the bytes must come back through the engine"
    );

    assert_eq!(
        get_connections().expect("typed connections").len(),
        get_connections_dto().expect("dto connections").len(),
        "the typed list and the DTO list are the same table"
    );

    assert!(
        set_log_level("verbose".to_string()).is_err(),
        "`verbose` is not in the vocabulary"
    );
    set_log_level("debug".to_string()).expect("`debug` is");

    for mode in ["global", "rule", "direct", "rule", "global"] {
        corduit::api::set_windows_proxy_mode(mode.to_string()).expect("switch routing mode");
        assert_eq!(
            socks5_round_trip(port, echo, payload),
            payload,
            "routing changes must keep the mixed listener alive ({mode})"
        );
    }
    let before = corduit::api::get_proxy_mode().unwrap();
    assert!(set_proxy_mode(99).is_err());
    assert_eq!(corduit::api::get_proxy_mode().unwrap(), before);
    set_proxy_mode(2).expect("direct");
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
}

fn verify_toml_rpc_lifecycle() {
    use corduit::rpc::dispatch;
    use nextjson::Value;

    let stats = || dispatch("get_dns_stats", &Value::Null).expect("resolver snapshot");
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
    stop_proxy().unwrap();
    assert_eq!(stats()["configured"].as_bool(), Some(false));
}
