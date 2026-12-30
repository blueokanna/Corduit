use super::*;
use crate::engine::routing::{Network, RouteRequest};

const PROFILE: &str = r#"{
    "outbounds":[{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":1080,"version":"5"},{"type":"direct","tag":"local"}],
    "route":{"rules":[{"port":443,"port_range":["8000:8002",":80"],"source_port":123,"source_port_range":"49152:","outbound":"edge"}],"final":"local"}
}"#;

#[test]
fn sing_box_ports_are_unions_per_direction_and_intersect_across_directions() {
    let encoded = Config::import_json(PROFILE).unwrap().to_binary().unwrap();
    let engine =
        crate::engine::Corduit::new(Config::import_binary(&encoded).unwrap().config).unwrap();
    let router = engine.proxy_manager().router();
    for (src, dst, expected) in [
        (123, 443, "edge"),
        (123, 8000, "edge"),
        (49152, 8002, "edge"),
        (65535, 80, "edge"),
        (49151, 80, "local"),
        (123, 8003, "local"),
        (123, 81, "local"),
    ] {
        let request = RouteRequest {
            src_port: Some(src),
            dst_port: Some(dst),
            network: Network::Tcp,
            ..Default::default()
        };
        assert_eq!(router.route(&request).outbound, expected, "{src} -> {dst}");
    }
    for bad in [
        "0:80", ":", "1:2:3", "20:10", "-1:2", "1:65536", "80-443", " 80:90",
    ] {
        assert!(
            Config::import_json(&PROFILE.replace("8000:8002", bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn sing_box_grpc_process_paths_and_shadowsocks_framing_round_trip() {
    let source = r#"{"outbounds":[
        {"type":"vless","tag":"rpc","server":"edge.test","server_port":443,"uuid":"186d9288-78d7-48a7-9415-49aca63c5cc6","tls":{"enabled":true},"transport":{"type":"grpc","service_name":"edge.rpc"}},
        {"type":"shadowsocks","tag":"ss","server":"edge.test","server_port":8443,"method":"aes-128-gcm","password":"test","udp_over_tcp":{"enabled":true,"version":2}}
    ],"route":{"rules":[{"process_path_regex":"^/opt/clients/[a-z]+$","outbound":"rpc"}],"final":"ss"}}"#;
    let binary = Config::import_json(source).unwrap().to_binary().unwrap();
    let config = Config::import_binary(&binary).unwrap().config;
    assert_eq!(
        config.outbounds[0].options["transport"]
            .get("grpc-service-name")
            .and_then(Value::as_str),
        Some("edge.rpc")
    );
    assert_eq!(
        exact_u64(&config.outbounds[1].options["udp-over-tcp-version"]),
        Some(2)
    );
    let engine = crate::engine::Corduit::new(config).unwrap();
    for (path, expected) in [
        (Some("/opt/clients/editor"), "rpc"),
        (Some("/tmp/editor"), "ss"),
        (None, "ss"),
    ] {
        let request = RouteRequest {
            process_path: path,
            network: Network::Tcp,
            ..Default::default()
        };
        assert_eq!(
            engine.proxy_manager().router().route(&request).outbound,
            expected
        );
    }
    assert!(
        Config::import_json(&source.replace(
            "\"service_name\"",
            "\"grpc-service-name\":\"other\",\"service_name\""
        ))
        .is_err()
    );
}

#[test]
fn sing_box_preserves_udp_framing_and_rejects_ambiguous_options() {
    let profile =
        |value: &str| PROFILE.replace(r#""version":"5""#, &format!(r#""udp_over_tcp":{value}"#));
    for (value, version) in [
        ("true", None),
        (r#"{"enabled":true,"version":1}"#, Some(1)),
        (r#"{"enabled":true,"version":2}"#, Some(2)),
    ] {
        let config = Config::import_json(&profile(value)).unwrap().config;
        let opts = &config.outbounds[0].options;
        assert_eq!(opts["udp-over-tcp"].as_bool(), Some(true));
        assert_eq!(
            opts.get("udp-over-tcp-version").and_then(exact_u64),
            version
        );
    }
    for value in [
        r#"{"enabled":false,"version":1}"#,
        r#"{"enabled":true,"version":3}"#,
        r#"{"enabled":true,"extra":1}"#,
        r#"true,"udp-over-tcp":false"#,
    ] {
        assert!(Config::import_json(&profile(value)).is_err());
    }
}

#[cfg(all(feature = "tuic", feature = "hysteria2"))]
#[test]
fn sing_box_quic_and_anytls_options_reach_the_native_validator() {
    let source = r#"{"outbounds":[
        {"type":"tuic","tag":"t","server":"127.0.0.1","server_port":10443,"uuid":"186d9288-78d7-48a7-9415-49aca63c5cc6","password":"test","congestion_control":"new_reno","udp_relay_mode":"native","heartbeat":"10s","tls":{"enabled":true,"server_name":"edge.test","alpn":["h3"]}},
        {"type":"hysteria2","tag":"h","server":"127.0.0.1","server_port":10444,"password":"test","obfs":{"type":"salamander","password":"obfstest"},"up_mbps":20,"down_mbps":30,"tls":{"enabled":true,"server_name":"edge.test"}},
        {"type":"anytls","tag":"a","server":"127.0.0.1","server_port":10445,"password":"test","idle_session_check_interval":"30s","idle_session_timeout":"1m","min_idle_session":2,"tls":{"enabled":true,"server_name":"edge.test"}}
    ]}"#;
    let config = Config::import_json(source).unwrap().config;
    let nodes = &config.outbounds;
    assert_eq!(
        exact_u64(&nodes[0].options["heartbeat-interval"]),
        Some(10_000)
    );
    assert_eq!(nodes[0].options["sni"].as_str(), Some("edge.test"));
    assert_eq!(nodes[1].options["obfs-password"].as_str(), Some("obfstest"));
    assert_eq!(exact_u64(&nodes[1].options["down"]), Some(30));
    assert_eq!(
        exact_u64(&nodes[2].options["idle-session-timeout"]),
        Some(60)
    );
    for (from, to) in [
        ("10s", "18446744073709551615h"),
        ("30s", "1501ms"),
        ("salamander", "unknown"),
        ("new_reno", "bbr"),
        ("enabled\":true", "enabled\":false"),
    ] {
        assert!(
            Config::import_json(&source.replace(from, to)).is_err(),
            "{to}"
        );
    }
}
