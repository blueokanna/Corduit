use super::*;

#[test]
fn icons_round_trip_as_metadata_and_invalid_sources_are_rejected() {
    let text = "proxies: [{name: edge, type: socks5, server: edge.test, port: 1080, icon: 'https://icons.example/edge.svg'}]\nproxy-groups: [{name: pool, type: select, proxies: [edge, DIRECT], icon: 'material:auto_awesome'}]\nrules: ['MATCH,pool']";
    let profile = Config::import_yaml(text).unwrap();
    let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let node = profile
        .config
        .outbounds
        .iter()
        .find(|n| n.tag == "edge")
        .unwrap();
    assert_eq!(
        crate::types::ProxyInfoDto::from_outbound_config(node)
            .icon
            .as_deref(),
        Some("https://icons.example/edge.svg")
    );
    let group = profile
        .config
        .outbounds
        .iter()
        .find(|n| n.tag == "pool")
        .unwrap();
    let metadata = crate::types::ProxyGroupDto::from_outbound_config(group).unwrap();
    assert_eq!(metadata.proxies, ["edge", "DIRECT"]);
    assert_eq!(metadata.icon.as_deref(), Some("material:auto_awesome"));
    for invalid in [
        "material:",
        "material:bad/symbol",
        "file:///secret",
        "data:image/svg+xml,abc",
        "http://example.test/a",
        "https://user:secret@icons.example/a",
        "https://icons.example/a?token=secret",
    ] {
        let err = Config::import_yaml(&text.replace("material:auto_awesome", invalid)).unwrap_err();
        assert!(err.to_string().contains("icon"));
        assert!(!err.to_string().contains("secret"));
    }
}

#[test]
fn material_symbol_axes_round_trip_on_nodes_and_groups() {
    let doc = "proxies: [{name: edge, type: socks5, server: edge.test, port: 1080, icon: {source: 'material:public', family: outlined}}]\n\
               proxy-groups: [{name: pool, type: select, proxies: [edge], icon: {source: 'material:auto_awesome', family: sharp, fill: true, weight: 600, grade: -15, optical-size: 32}}]\n\
               rules: ['MATCH,pool']";
    let profile = Config::import_yaml(doc).unwrap();
    let profile = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
    let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let icon = |tag| {
        profile
            .config
            .outbounds
            .iter()
            .find(|node| node.tag == tag)
            .unwrap()
    };
    assert_eq!(icon("edge").icon(), Some("material:public"));
    assert!(matches!(
        icon("edge").icon_metadata(),
        Some(IconMetadata::Material(MaterialIcon {
            family: MaterialSymbolFamily::Outlined,
            fill: false,
            weight: 400,
            grade: 0,
            optical_size: 24,
            ..
        }))
    ));
    assert_eq!(
        icon("pool").icon_metadata(),
        Some(IconMetadata::Material(MaterialIcon {
            name: "auto_awesome",
            family: MaterialSymbolFamily::Sharp,
            fill: true,
            weight: 600,
            grade: -15,
            optical_size: 32,
        }))
    );
    for (old, invalid) in [
        ("weight: 600", "weight: 701"),
        ("grade: -15", "grade: -26"),
        ("optical-size: 32", "optical-size: 49"),
        ("fill: true", "fill: 1"),
        ("family: sharp", "family: bespoke"),
        ("family: sharp", "unknown-field: true"),
        ("material:auto_awesome", "https://icons.example/pool.svg"),
    ] {
        assert!(
            Config::import_yaml(&doc.replace(old, invalid)).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn portable_nodes_cannot_select_local_identity_files_or_tailnet_services() {
    for (kind, field) in [
        ("ikev2", "privateKey"),
        ("ike", "client-certificate"),
        ("ipsec", "key"),
        ("sstp", "server-ca"),
        ("openvpn", "client-cert"),
        ("openvpn", "client-key"),
        ("openvpn", "tls-auth"),
        ("openvpn", "tls-crypt"),
        ("ts", "state"),
        ("tailscale", "stateFile"),
        ("ts", "state-file"),
        ("ts", "mesh-inbound"),
        ("tailscale", "control-ca"),
    ] {
        let source = format!(
            "proxies: [{{name: edge, server: edge.example, port: 443, type: {kind}, {field}: sensitive-file}}]"
        );
        for err in [
            provider_nodes(&source).unwrap_err(),
            Config::import_portable(codec::profile_text(&source).unwrap()).unwrap_err(),
        ] {
            let message = err.to_string();
            assert!(!message.contains("sensitive-file"));
            assert!(
                message.contains("inline PEM") || message.contains("local profile"),
                "{kind}.{field}: {message}"
            );
        }
    }
    for (kind, field, value) in [
        ("ikev2", "client-key", "-----BEGIN PRIVATE KEY-----"),
        ("sstp", "ca-cert", "-----BEGIN CERTIFICATE-----"),
        ("tailscale", "privateKey", "inline-key"),
        ("wireguard", "private-key", "inline-key"),
    ] {
        let source = format!(
            "proxies: [{{name: edge, server: edge.example, port: 443, type: {kind}, {field}: '{value}'}}]"
        );
        let (profile, _) = parse_profile(codec::profile_text(&source).unwrap()).unwrap();
        profile.check_portable_endpoints().unwrap();
    }
}

#[test]
fn local_transparent_listeners_use_the_same_validation_on_import_and_reload() {
    for (kind, udp, allowed) in [
        ("tproxy", "true", true),
        ("tproxy", "false", true),
        ("redir", "false", true),
        ("redir", "true", false),
        ("tproxy", "'true'", false),
        ("tproxy", "true, unsupported: true", false),
    ] {
        let source = format!(
            "inbounds: [{{tag: edge, type: {kind}, listen: 127.0.0.1, port: 12345, udp: {udp}}}]\noutbounds: [{{type: direct, tag: DIRECT}}]"
        );
        let doc = codec::profile_text(&source).unwrap();
        assert!(Config::import_portable(doc.clone()).is_err());
        let (parsed, _) = parse_profile(doc).unwrap();
        assert_eq!(
            parsed.config.inbounds[0].validate_options().is_ok(),
            allowed
        );
        let profile = Config::import_yaml(&source);
        if allowed && cfg!(any(target_os = "linux", target_os = "android")) {
            let profile = profile.unwrap();
            let loaded = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
            assert_eq!(
                loaded.config.inbounds[0].transparent_udp().unwrap(),
                udp == "true"
            );
            Config::import_json(&nextjson::to_string(&profile).unwrap()).unwrap();
        } else {
            assert!(profile.is_err(), "{source}");
        }
    }
}

#[test]
fn remote_profiles_cannot_bind_local_tls_identities() {
    for fields in [
        "type: mitm, ca-cert-file: ca.pem, ca-key-file: key.pem",
        "type: mitm, ca-cert: ca.pem, ca-key: key.pem",
        "type: mitm, upstream-ca-cert: root.pem",
        "type: trojan, password: pass, cert-file: cert.pem, key-file: key.pem",
        "type: gost-relay, username: alice, password: pass, cert-file: cert.pem, key-file: key.pem",
        "type: vless, uuid: 00112233-4455-6677-8899-aabbccddeeff, cert-file: cert.pem, key-file: key.pem",
    ] {
        let source = format!(
            "inbounds: [{{tag: edge, listen: 127.0.0.1, port: 443, {fields}}}]\noutbounds: [{{type: direct, tag: DIRECT}}]"
        );
        let error = Config::import_portable(codec::profile_text(&source).unwrap()).unwrap_err();
        assert!(
            error.to_string().contains("TLS file references"),
            "{fields}: {error}"
        );
    }
}

#[test]
fn explicit_provider_formats_survive_native_round_trips() {
    use crate::engine::ruleset::Format;
    let input = r#"{"rule-providers":{"ports":{"type":"file","format":"binary","path":"rules.blob"}},"rules":[{"match":"RULE-SET,ports","action":"reject"},"MATCH,DIRECT"]}"#;
    for spelling in ["srs", "binary"] {
        let profile = Config::import_json(&input.replace("binary", spelling)).unwrap();
        let expected = &profile.rule_providers;
        assert_eq!(expected[0].format, Some(Format::Srs));
        assert_eq!(expected[0].behavior.as_str(), "classical");
        assert_eq!(
            &Config::import_binary(&profile.to_binary().unwrap())
                .unwrap()
                .rule_providers,
            expected
        );
        assert_eq!(
            &Config::import_yaml(&profile.to_yaml().unwrap())
                .unwrap()
                .rule_providers,
            expected
        );
    }
    assert!(Config::import_json(&input.replace("binary", "unknown")).is_err());
}

#[test]
fn mixed_actions_check_nested_provider_names_and_no_resolve() {
    let source = r#"{
        "rule-providers":{"policy":{"type":"file","format":"srs","path":"policy.srs"}},
        "rules":["DOMAIN,first.example,REJECT",{"match":"AND,((NETWORK,tcp),(NOT,((RULE-SET,policy))))","action":"reject"},{"match":"RULE-SET,policy","action":"direct","no-resolve":true},"MATCH,REJECT"]
    }"#;
    let profile = Config::import_json(source).unwrap();
    let rules = &profile.config.rules;
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].payload, "first.example");
    assert_eq!(rules[1].rule_type, RuleType::And);
    assert!(rules[2].no_resolve);
    assert_eq!(rules[3].rule_type, RuleType::Match);
    for bad in [
        source.replacen("RULE-SET,policy", "RULE-SET,unknown", 1),
        source.replace(
            "\"action\":\"reject\"",
            "\"action\":\"reject\",\"no-resolve\":true",
        ),
        source.replace(
            "\"action\":\"direct\"",
            "\"action\":\"direct\",\"outbound\":\"DIRECT\"",
        ),
        source.replace("NETWORK,tcp", "NETWORK,\\ttcp"),
    ] {
        assert!(Config::import_json(&bad).is_err(), "{bad}");
    }
}

#[test]
fn routing_actions_keep_predicates_targets_and_hop_order() {
    let input = r#"{
        "mixed-port":17890,
        "proxies":[{"type":"socks5","name":"in","server":"127.0.0.1","port":1080},
                   {"type":"http","name":"out","server":"exit.test","port":3128}],
        "proxy-groups":[{"type":"relay","name":"chain","proxies":["in","out"]}],
        "rules":[{"match":"AND,((NETWORK,tcp),(DST-PORT,443))","action":"route","outbound":"chain"},
                 {"match":"IP-CIDR,192.0.2.0/24","no-resolve":true,"action":"direct"},
                 {"match":"MATCH","action":"reject"}]
    }"#;
    let config = Config::import_json(input).unwrap().config;
    assert_eq!(config.rules[0].outbound, "chain");
    assert_eq!(config.rules[0].rules.len(), 2);
    assert!(config.rules[1].no_resolve);
    assert_eq!(config.rules[1].outbound, "DIRECT");
    assert_eq!(config.rules[2].outbound, "REJECT");
    for bad in [
        input.replace("\"route\"", "\"reject\""),
        input.replace("\"reject\"", "\"unknown\""),
        input.replace("\"MATCH\"", "\"MATCH,DIRECT\""),
        input.replace("\"no-resolve\":true", "\"no-resolve\":1"),
        input.replace("\"outbound\":\"chain\"", "\"outbound\":\"missing\""),
        input.replace("\"in\",\"out\"", "\"in\",\"in\""),
        input.replace("\"in\",\"out\"", "\"in\",\"DIRECT\""),
        input.replace("\"port\":3128", "\"port\":3128,\"tls\":true"),
    ] {
        assert!(Config::import_json(&bad).is_err(), "{bad}");
    }
}

#[test]
fn documented_desktop_profiles_import_with_the_same_dns_and_route_policy() {
    let profiles = [
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")),
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.zh-CN.md")),
    ]
    .map(|readme| {
        let yaml = readme
            .split("```yaml")
            .skip(1)
            .filter_map(|block| block.split_once("```").map(|(text, _)| text))
            .find(|block| block.lines().any(|line| line == "tun:"))
            .expect("desktop TUN profile");
        let profile = Config::import_yaml(yaml).unwrap();
        let tun = &profile.config.general.tun;
        assert!(tun.enable && tun.strict_route && tun.dns_mode == "native");
        assert!(profile.config.dns.dnssec && profile.config.dns.persist.is_some());
        nextjson::to_value(&profile).unwrap()
    });
    assert_eq!(profiles[0], profiles[1]);
}

#[test]
fn tunneled_dns_trust_snapshots_and_capture_settings_round_trip_offline() {
    let path =
        std::env::temp_dir().join(format!("corduit-import-{:016x}", getrandom::u64().unwrap()));
    let input = format!(
        r#"
mixed-port = 17890
[tun]
enable = true
stack = 'solidtcp'
device = 'corduit0'
interface = 'eth0'
auto_detect_interface = false
strict-route = true
mtu = 1500
dns-mode = 'native'
dns-hijack = ['any:53','udp://[2001:db8::1]:5353']
route-exclude-address = ['192.168.0.0/16','fd00::/8']
[dns]
nameserver = ['masque://[2001:db8::10]/[2001:db8::53]:53#relay.test']
dnssec = true
[[dns.dnssec-trust-anchors]]
name = '.'
keyTag = 38696
algorithm = 8
digestType = 2
digest = '683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16'
[dns.persist]
path = '{}'
save_interval_ms = 0
frame-limit = 1048576
"#,
        path.display()
    );
    let profile = Config::import_toml(&input).unwrap();
    let tun = &profile.config.general.tun;
    assert!(tun.enable && tun.strict_route && !tun.auto_detect_interface);
    assert_eq!(tun.exclusions().unwrap().len(), 2);
    assert_eq!(tun.dns_mode, "native");
    let dns = &profile.config.dns;
    assert!(dns.dnssec && dns.nameservers[0].starts_with("masque://"));
    assert_eq!(dns.dnssec_trust_anchors.as_ref().unwrap()[0].key_tag, 38696);
    assert_eq!(dns.persist.as_ref().unwrap().save_interval_ms, 0);
    for decoded in [
        Config::import_yaml(&profile.to_yaml().unwrap()).unwrap(),
        Config::import_binary(&profile.to_binary().unwrap()).unwrap(),
        Config::import_json(&nextjson::to_string(&profile).unwrap()).unwrap(),
    ] {
        assert_eq!(
            nextjson::to_value(&decoded).unwrap(),
            nextjson::to_value(&profile).unwrap()
        );
    }
    assert!(!path.exists());
}

#[test]
fn rejects_unusable_trust_anchors_transport_downgrades_and_unsafe_snapshot_limits() {
    for dns in [
        r#""dnssec":true,"dnssec-trust-anchors":[]"#,
        r#""dnssec":false,"dnssec-trust-anchors":[{"name":".","algorithm":8,"keyTag":1,"digestType":2,"digest":"0000000000000000000000000000000000000000000000000000000000000000"}]"#,
        r#""dnssec":true,"dnssec-trust-anchors":[{"name":".","algorithm":8,"keyTag":1,"digestType":2,"digest":"00"}]"#,
        r#""dnssec":true,"nameserver":["https://resolver.test/dns-query"]"#,
        r#""nameserver":["masque://192.0.2.10/192.0.2.53:53#relay.test","1.1.1.1"]"#,
        r#""nameserver":["masque://192.0.2.10/192.0.2.53:53#relay.test"],"fallback":["1.1.1.1"]"#,
        r#""persist":{"path":"cache","save_interval_ms":10}"#,
        r#""persist":{"path":"cache","frame-limit":18446744073709551615}"#,
        r#""persist":{"path":"cache","frame-limit":1024,"frame_limit":1024}"#,
        r#""persist":{"path":"cache","save-interval":1234}"#,
    ] {
        let input = format!(r#"{{"proxies":[],"dns":{{{dns}}}}}"#);
        assert!(Config::import_json(&input).is_err(), "{dns}");
    }
}

#[test]
fn toml_and_binary_preserve_credentials_rules_and_provider_declarations() {
    let text = r#"
mixed-port = 17891
rules = ["RULE-SET,sites,pool", "MATCH,REJECT"]
[proxy-providers.feed]
type = 'file'
path = 'nodes.yaml'
[rule-providers.sites]
type = 'file'
path = 'sites.mrs'
behavior = 'domain'
[[proxies]]
name = 'edge'
type = 'trojan'
server = '2001:db8::1'
port = 443
password = '0009.#={},'
network = 'grpc'
grpcSettings = { serviceName = 'edge' }
[[proxy-groups]]
name = 'pool'
type = 'select'
proxies = ['edge']
use = ['feed']
"#;
    let profile = Config::import_toml(text).unwrap();
    let yaml = profile.to_yaml().unwrap();
    let from_yaml = Config::import_yaml(&yaml).unwrap();
    assert_eq!(
        nextjson::to_value(&profile).unwrap(),
        nextjson::to_value(&from_yaml).unwrap()
    );
    let encoded = profile.to_binary().unwrap();
    let restored = Config::import_binary(&encoded).unwrap();
    assert_eq!(
        restored.config.outbounds[0].options["password"].as_str(),
        Some("0009.#={},")
    );
    assert_eq!(restored.config.rules[0].outbound, "pool");
    assert_eq!(restored.rule_providers[0].name, "sites");
    assert_eq!(restored.proxy_providers[0].name, "feed");
    assert_eq!(
        nextjson::to_string(&profile).unwrap(),
        nextjson::to_string(&restored).unwrap()
    );
    for ext in ["toml", "RBIN"] {
        let file =
            std::env::temp_dir().join(format!("corduit-{}.{ext}", getrandom::u64().unwrap()));
        std::fs::write(
            &file,
            if ext == "toml" {
                text.as_bytes()
            } else {
                &encoded
            },
        )
        .unwrap();
        let decoded = Config::import_file(&file);
        std::fs::remove_file(file).unwrap();
        assert_eq!(decoded.unwrap().config.inbounds[0].port, 17891);
    }
    assert!(Config::import_binary(&[]).is_err());
    assert!(Config::import_binary(&encoded[..encoded.len() - 1]).is_err());
    let mut extra = encoded;
    extra.push(0);
    assert!(Config::import_binary(&extra).is_err());
}

#[test]
fn toml_preserves_multiline_credentials_and_quoted_host_keys() {
    let doc = codec::toml(
        r####"
        # = ignored [
        dns = { hosts = { "a.b" = "::1" } }
        [[proxies]]
        name = "\u8282\u70b9"
        password = """
第一行 # [{
last \t\u0020""" # trailing spaces are part of the password
        secret = '''test'''''
        other = """end""""
    "####,
    )
    .unwrap();
    assert_eq!(doc["dns"]["hosts"]["a.b"].as_str(), Some("::1"));
    let node = &doc["proxies"][0];
    assert_eq!(node["name"].as_str(), Some("节点"));
    assert_eq!(node["password"].as_str(), Some("第一行 # [{\nlast \t "));
    assert_eq!(node["secret"].as_str(), Some("test''"));
    assert_eq!(node["other"].as_str(), Some("end\""));
}

#[test]
fn toml_rejects_ambiguous_keys_and_excessive_paths_without_echoing_values() {
    for s in [
        "mixed-port = 1\nmixed-port = 2",
        "mixed-port = 1\ndns = { enable = true, 'enable' = false }",
        r#"mixed-port = 1
            dns = { enable = true, "en\u0061ble" = false }"#,
        "mixed-port = 1\nsecret = sensitive",
        &format!("[{}x]", "a.".repeat(8192)),
        &format!("[{}x]\na.b.c = [[1]]", "a.".repeat(44)),
        "dns = { hosts = { 'a.b' = '::1', \"a.b\" = '::2' } }",
        &format!("rules = {}{}", "[".repeat(50), "]".repeat(50)),
    ] {
        let error = Config::import_toml(s).unwrap_err().to_string();
        assert!(!error.contains("sensitive"));
    }
}

#[test]
fn imports_clash_settings_nodes_and_rules_and_roundtrips_native_json() {
    let profile = Config::import_json(r#"{
        "mixed-port":17890,"port":18080,"socks-port":11080,"allow-lan":false,
        "tcp-concurrent":true,"mode":"Rule","log-level":"warn","authentication":["user:private:word"],
        "dns":{"enable":true,"nameserver":["1.1.1.1"],"nameserver-policy":{"+.example.org":"8.8.8.8"},"fake-ip-ttl":25},
        "hosts":{"internal.test":"192.0.2.4"},
        "proxies":[{"name":"一","type":"ss","server":"node.example","port":443,"cipher":"aes-128-gcm","password":"private"},
                   {"name":"二","type":"socks5","server":"127.0.0.1","port":1080}],
        "proxy-groups":[{"name":"出口","type":"select","proxies":["智能","REJECT"]},
            {"name":"智能","type":"load-balance","strategy":"smart","urls":["https://example.org/probe"],"proxies":["二","一"]}],
        "rules":["GEOSITE,cn,出口","IP-CIDR6,2001:db8::/32,REJECT,no-resolve","MATCH,智能"]
    }"#).unwrap();
    let c = &profile.config;
    assert_eq!(c.inbounds.len(), 3);
    assert_eq!(
        c.general.authentication.as_ref().unwrap()[0].password,
        "private:word"
    );
    assert!(c.general.tcp_concurrent);
    assert_eq!(c.dns.nameservers, ["1.1.1.1"]);
    assert_eq!(c.dns.fake_ip_ttl, 25);
    assert_eq!(c.dns.nameserver_policy["+.example.org"], ["8.8.8.8"]);
    assert_eq!(c.dns.hosts["internal.test"], "192.0.2.4");
    assert_eq!(c.outbounds[0].options["password"].as_str(), Some("private"));
    assert_eq!(
        c.outbounds[3].group_list("outbounds").unwrap(),
        ["二", "一"]
    );
    assert_eq!(c.outbounds[3].options["strategy"].as_str(), Some("smart"));
    assert_eq!(c.rules[0].rule_type, RuleType::Geosite);
    assert_eq!(c.rules[0].outbound, "出口");
    assert!(c.rules[1].no_resolve);
    assert_eq!(c.rules[2].outbound, "智能");
    assert!(!format!("{profile:?}").contains("private"));
    let json = nextjson::to_string(&profile).unwrap();
    let again = import_config_json(&json).unwrap();
    assert_eq!(nextjson::to_string(&again).unwrap(), json);
}

#[test]
fn geosite_overrides_are_explicit_recursive_and_restricted_to_domain_sets() {
    let raw = r#"{"rule-providers":{"local":{"type":"file","path":"domains.mrs","behavior":"domain"}},
        "geosite-providers":{"work":"local"},
        "dns":{"fake-ip-filter":["geosite:work","geosite:cn","+.local.test"]},
        "rules":["NOT,((GEOSITE,work)),REJECT","GEOSITE,local,DIRECT","MATCH,REJECT"]}"#;
    let profile = Config::import_json(raw).unwrap();
    let rules = &profile.config.rules;
    assert_eq!(rules[0].rules[0]["type"].as_str(), Some("rule-set"));
    assert_eq!(rules[0].rules[0]["payload"].as_str(), Some("local"));
    assert_eq!(rules[1].rule_type, RuleType::Geosite);
    assert_eq!(
        profile.config.dns.fake_ip_filter,
        ["rule-set:local", "geosite:cn", "+.local.test"]
    );
    let native = Config::import_json(&nextjson::to_string(&profile).unwrap()).unwrap();
    assert_eq!(
        native.config.dns.fake_ip_filter,
        profile.config.dns.fake_ip_filter
    );
    for invalid in [
        raw.replace("\"work\":\"local\"", "\"work\":\"missing\""),
        raw.replace("\"domain\"", "\"ipcidr\""),
    ] {
        assert!(Config::import_json(&invalid).is_err());
    }
}

#[test]
fn fake_ip_filter_references_require_declared_domain_providers() {
    let raw = r#"{"rule-providers":{"hosts":{"type":"file","path":"hosts.txt","format":"text","behavior":"domain"}},
        "dns":{"fake-ip-filter":["rule-set:hosts"]},"rules":["MATCH,DIRECT"]}"#;
    let mut profile = Config::import_json(raw).unwrap();
    profile.rule_providers.clear();
    assert!(
        profile
            .validate()
            .unwrap_err()
            .to_string()
            .contains("dns.fake-ip-filter")
    );
    for invalid in [
        raw.replace("\"domain\"", "\"ipcidr\""),
        raw.replace("rule-set:hosts", "rule-set: "),
        raw.replace("rule-set:hosts", "geosite: "),
    ] {
        assert!(Config::import_json(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn dns_policy_validates_both_maps_and_resolves_aliases_before_counting() {
    let raw = r#"{"rule-providers":{"hosts":{"type":"file","path":"hosts.txt","format":"text","behavior":"domain"}},
        "geosite-providers":{"work":"hosts"},
        "dns":{"nameserver-policy":{"geosite:work, +.example":"127.0.0.1:53"}},"rules":["MATCH,DIRECT"]}"#;
    for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        let raw = raw.replace("nameserver-policy", key);
        let parsed = Config::import_json(&raw).unwrap();
        parsed.validate().unwrap();
        // Standalone settings do not carry the profile's declared providers.
        assert!(
            parsed
                .config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("hosts")
        );
        let dns = &parsed.config.dns;
        assert_eq!(
            dns.policy_selectors().collect::<Vec<_>>(),
            ["rule-set:hosts", "+.example"]
        );
        for bad in [
            raw.replace("+.example", "rule-set:hosts"),
            raw.replace("+.example", "rule-set:absent"),
            raw.replace("\"domain\"", "\"ipcidr\""),
            raw.replace("+.example", "geosite:"),
        ] {
            assert!(Config::import_json(&bad).is_err(), "{bad}");
        }
        let selectors = (0..64)
            .map(|i| format!("geosite:c{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(Config::import_json(&raw.replace("geosite:work", &selectors)).is_ok());
        assert!(Config::import_json(&raw.replace("+.example", &selectors)).is_err());
    }
}

#[test]
fn provider_only_groups_and_nested_rules_stay_offline() {
    let raw = r#"{"proxy-providers":{"feed":{"type":"http","url":"https://unreachable.invalid/feed?key=private","health-check":{"enable":false}}},
        "rule-providers":{"sites":{"type":"file","path":"does-not-exist.mrs","behavior":"domain"}},
        "proxy-groups":[{"name":"group","type":"select","use":["feed"]}],
        "rules":["AND,((RULE-SET,sites),(NOT,((GEOSITE,cn)))),group","MATCH,REJECT"]}"#;
    let profile = Config::import_json(raw).unwrap();
    assert!(!profile.proxy_providers[0].health_check.enable);
    let json = nextjson::to_string(&profile).unwrap();
    let mut native = Config::import_json(&json).unwrap();
    native.rule_providers.clear();
    assert!(
        native
            .validate()
            .unwrap_err()
            .to_string()
            .contains("rules[0].rules[0]")
    );
    for (from, to, expected) in [
        (
            "\"use\":[\"feed\"]",
            "\"use\":[\"feed\"],\"proxies\":[\"missing\"]",
            "proxy-groups[0].proxies[0]",
        ),
        ("https://", "http://", "proxy-providers[0].url"),
        (
            "\"use\":[\"feed\"]",
            "\"use\":[\"bad\"]",
            "proxy-groups[0].use[0]",
        ),
    ] {
        let err = Config::import_json(&raw.replace(from, to)).unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
        assert!(!format!("{err:?}").contains("private"));
    }
}

#[test]
fn bad_entries_fail_the_whole_profile_with_their_source_location() {
    for (raw, path) in [
        (
            r#"{"proxies":[{"type":"http","name":"n","server":"host","port":443},{"type":"unknown","password":"private"}]}"#,
            "proxies[1].type",
        ),
        (
            r#"{"proxies":[{"type":"http","name":"n","server":"host","port":443,"dialer-proxy":"x"}]}"#,
            "proxies[0].dialer-proxy",
        ),
        (
            r#"{"proxies":[],"rules":["GEOSITE,cn,DIRECT","MATCH,missing"]}"#,
            "rules[1].outbound",
        ),
        (
            r#"{"proxies":[],"rules":["BAD,foo,DIRECT"]}"#,
            "rules[0].type",
        ),
        (
            r#"{"proxies":[],"rules":["RULE-SET,cn,DIRECT"]}"#,
            "rules[0].payload",
        ),
        (
            r#"{"proxy-groups":[{"type":"select","name":"loop","proxies":["loop"]}]}"#,
            "proxy-groups[0]",
        ),
        (
            r#"{"proxies":[],"dns":{"nameserver":["udp://"]}}"#,
            "dns.nameservers[0]",
        ),
        (
            r#"{"proxies":[],"dns":{"nameserver":[],"nameservers":[]}}"#,
            "dns.nameserver",
        ),
        (
            r#"{"proxies":[],"dns":{"nameserver-policy":{"+.node.test":["1.1.1.1","https://dns.test:abc/?token=private"]}}}"#,
            "dns.nameserver-policy['+.node.test'][1]",
        ),
        (
            r#"{"proxies":[],"dns":{"default-nameserver":["https://dns.test/private"]}}"#,
            "dns.default-nameserver[0]",
        ),
        (r#"{"proxies":[],"tun":{"stack":"mixed"}}"#, "tun.stack"),
        (
            r#"{"proxies":[],"tun":{"auto-route":true,"auto_route":false}}"#,
            "tun",
        ),
        (r#"{"general":{"tun":{}},"tun":{}}"#, "tun"),
        (r#"{"proxies":[],"tun":{"mtu":1279}}"#, "tun.mtu"),
        (
            r#"{"proxies":[],"tun":{"route-exclude-address":["fd01::1/8"]}}"#,
            "tun.route-exclude-address",
        ),
        (
            r#"{"proxies":[],"tun":{"dns-hijack":["[::1]:0"]}}"#,
            "tun.dns",
        ),
        (
            r#"{"proxies":[],"tun":{"auto-detect-interface":false}}"#,
            "tun.interface",
        ),
        (r#"{"proxies":[],"pr\u006fxies":[]}"#, "$"),
        (r#"{"outbounds":[],"proxies":[]}"#, "$.proxies"),
        (r#"{"general":{"mode":"rule","typo":true}}"#, "general.typo"),
        (
            r#"{"outbounds":[{"type":"vless","tag":"node","port":443,"server":"host","uuid":"private"}],"inbounds":[{"tag":"in","type":"mixed","port":7890}]}"#,
            "outbounds[0]",
        ),
    ] {
        let err = Config::import_json(raw).unwrap_err();
        assert!(err.to_string().contains(path), "{err}");
        assert!(!format!("{err:?}").contains("private"));
    }
}

#[test]
fn edited_rules_are_checked_before_router_construction() {
    let mut profile = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']").unwrap();
    profile.config.validate().unwrap();
    for (kind, payload) in [
        (RuleType::DstPort, "53/70000"),
        (RuleType::SrcIpCidr, "2001:db8::/129"),
        (RuleType::Network, "private"),
        (RuleType::ProxyMode, "private"),
    ] {
        profile.config.rules[0].rule_type = kind;
        profile.config.rules[0].payload = payload.into();
        assert!(profile.config.validate().is_err(), "{kind:?}");
        let error = profile.validate().unwrap_err().to_string();
        assert!(error.contains("rules[0].payload"), "{error}");
        assert!(!error.contains(payload), "{error}");
    }
    profile.config.rules[0] = parse_clash_rule("NETWORK,udp,DIRECT").unwrap();
    profile.config.rules[0].no_resolve = true;
    assert!(profile.config.validate().is_err());
}

#[test]
fn named_and_nested_predicates_share_the_import_budget() {
    let module = "0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f03020100070b01076d61746368657300000a0a010800200141bb03460b";
    let mut profile = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']").unwrap();
    let rule = parse_clash_rule(&format!("NOT,((WASM,{module})),DIRECT")).unwrap();
    profile.config.rules = vec![rule.clone(); 63];
    profile
        .config
        .sub_rules
        .insert("nested".into(), vec![rule.clone()]);
    profile.validate().unwrap();
    profile.config.validate().unwrap();
    profile.config.rules.push(rule);
    assert!(profile.config.validate().is_err());
    let error = profile.validate().unwrap_err().to_string();
    assert!(
        error.contains("sub-rules[nested][0].rules[0].payload"),
        "{error}"
    );
    assert!(!error.contains(module));
}

#[test]
fn malformed_rules_cannot_turn_into_catchalls() {
    for rule in [
        "MATCH,DIRECT,extra",
        "DOMAIN,foo,DIRECT,no-resolve",
        "IP-CIDR,invalid,DIRECT",
        "DST-PORT,20-10,DIRECT",
        "DST-PORT,80//443,DIRECT",
        "IN-TYPE,HTTP/,DIRECT",
        "UID,4294967296,DIRECT",
        "UID,1001-1000,DIRECT",
        "DSCP,64,DIRECT",
        "DSCP,-1,DIRECT",
        "IP-ASN,0,DIRECT",
        "IP-SUFFIX,192.0.2.1/33,DIRECT",
        "SRC-IP-SUFFIX,::1/129,DIRECT",
        "GEOIP,CN,DIRECT,src,src",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve,no-resolve",
        "SUB-RULE,NETWORK,tcp,web",
        "AND,((SUB-RULE,(MATCH),web)),DIRECT",
        "GEOIP,cn,DIRECT,extra",
        "NOT,((DOMAIN,a),(DOMAIN,b)),DIRECT",
        "OR,((UNKNOWN,a)),DIRECT",
        "DOMAIN-REGEX,[,DIRECT",
        "DOMAIN-REGEX,(?x)foo# {,DIRECT,REJECT",
        "DOMAIN-REGEX,(?x)foo# {1,extra},DIRECT",
        "NETWORK,bad,DIRECT",
    ] {
        assert!(parse_clash_rule(rule).is_err(), "{rule}");
    }
}

#[cfg(feature = "shadowtls")]
#[test]
fn shadowtls_import_checks_every_handshake_candidate_and_verification_alias() {
    let profile = |opts: &str| {
        format!(
            r#"{{"proxies":[{{"name":"edge","type":"shadowtls","server":"127.0.0.1","port":443,"version":3,"password":"private-value","sni":"a.example,b.example",{opts}}}],"rules":["MATCH,edge"]}}"#
        )
    };
    for flag in [false, true] {
        let raw = profile(&format!(
            r#""skip-cert-verify":{flag},"alpn":"h2,http/1.1""#
        ));
        let imported = Config::import_json(&raw).unwrap();
        let node = &imported.config.outbounds[0];
        let parsed =
            crate::engine::config::shadowtls_options::ShadowTlsOptions::parse(node).unwrap();
        assert_eq!(parsed.settings.insecure, flag);
        assert_eq!(parsed.settings.sni, ["a.example", "b.example"]);
    }
    let names = (0..256)
        .map(|i| format!("s{i}.example"))
        .collect::<Vec<_>>()
        .join(";");
    let protocols = vec!["x".repeat(255); 64].join(",");
    let boundary =
        profile(&format!(r#""alpn":"{protocols}""#)).replace("a.example,b.example", &names);
    let imported = Config::import_json(&boundary).unwrap();
    let parsed = crate::engine::config::shadowtls_options::ShadowTlsOptions::parse(
        &imported.config.outbounds[0],
    )
    .unwrap();
    assert!(!parsed.settings.insecure);
    assert_eq!(parsed.settings.sni.last().unwrap(), "s255.example");
    assert_eq!(parsed.settings.alpn.len(), 64);
    for raw in [
        boundary.replace("s255.example", "s255.example;s256.example"),
        boundary.replace(&protocols, &format!("{protocols},h2")),
        profile(r#""server-name":"extra.example""#),
        profile(r#""tls-host":"extra.example""#),
        profile(r#""insecure":true,"skip-cert-verify":false"#),
        profile(r#""insecure":"true""#),
        profile(r#""alpn":"h2,,http/1.1""#),
        profile(&format!(r#""alpn":"{}""#, "x".repeat(256))),
        profile(r#""insecure":false"#).replace("b.example", "bad name"),
        profile(r#""insecure":false"#).replace("b.example", "b.example:443"),
    ] {
        let error = Config::import_json(&raw).unwrap_err().to_string();
        assert!(
            error.contains("proxies[0]") && !error.contains("private-value"),
            "{error}"
        );
    }
}

#[test]
fn shared_transports_validate_tls_aliases_and_nested_options() {
    for identity in [
        r#""type":"vmess","uuid":"11111111-2222-4333-8444-555555555555","tls":true"#,
        r#""type":"trojan","password":"private""#,
    ] {
        let profile = |opts: &str| {
            format!(
                r#"{{"proxies":[{{"name":"edge","server":"[2001:db8::3]","port":443,{identity},{opts}}}],"rules":["MATCH,edge"]}}"#
            )
        };
        for opts in [
            r#""network":"xhttp","xhttpSettings":{"mode":"stream-up","extra":{"noGRPCHeader":true}}"#,
            r#""network":"grpc","grpcSettings":{"serviceName":"rpc","multiMode":true}"#,
            r#""network":"ws","wsSettings":{"host":"test.example","path":"/ws"}"#,
            r#""transport":{"type":"xhttp","mode":"packet-up","scMaxEachPostBytes":1024}"#,
        ] {
            let imported = Config::import_json(&profile(opts)).unwrap();
            Config::import_json(&nextjson::to_string(&imported).unwrap()).unwrap();
        }
        for opts in [
            r#""network":"xhttp","xhttp-opts":{},"xhttpSettings":{}"#,
            r#""network":"grpc","alpn":["http/1.1"]"#,
            r#""network":"xhttp","xhttp-opts":{"extra":{"downloadSettings":{}}}"#,
            r#""network":"xhttp","xhttp-opts":{"xPaddingBytes":1,"extra":{"xPaddingBytes":2}}"#,
            r#""network":"xhttp","xhttp-opts":{"mode":"packet-up","extra":{"noGRPCHeader":true}}"#,
            r#""network":"ws","ws-opts":{"headers":{"Connection":"close"}}"#,
            r#""network":"grpc","sni":"a.example","servername":"b.example""#,
            r#""network":"grpc","security":"unknown""#,
            r#""network":"grpc","skip-cert-verify":"true""#,
        ] {
            let error = Config::import_json(&profile(opts)).unwrap_err();
            assert!(!error.to_string().contains("private"));
        }
    }
}

#[test]
fn vless_transports_survive_import() {
    for options in [
        r#""network":"xhttp","xhttp-opts":{"path":"/x","mode":"packet-up"}"#,
        r#""network":"grpc","grpc-opts":{"grpc-service-name":"edge.rpc","grpc-mode":"multi"}"#,
        r#""transport":{"type":"xhttp","path":"/x","mode":"stream-one"}"#,
        r#""network":"ws","ws-opts":{"path":"/ws","headers":{"Host":"edge.test"}}"#,
    ] {
        let raw = format!(
            r#"{{"proxies":[{{"name":"node","type":"vless","server":"node.test","port":443,"uuid":"11111111-2222-4333-8444-555555555555",{options}}}],"rules":["MATCH,node"]}}"#
        );
        let imported = Config::import_json(&raw).unwrap();
        let node = &imported.config.outbounds[0];
        assert_eq!(
            node.options.len(),
            if options.starts_with("\"transport") {
                2
            } else {
                3
            }
        );
        imported.validate().unwrap();
    }
}

#[test]
fn clash_reality_options_require_a_supported_unambiguous_identity() {
    let raw = r#"{"proxies":[{"name":"node","type":"vless","server":"node.test","port":443,"uuid":"11111111-2222-4333-8444-555555555555","client-fingerprint":"chrome","reality-opts":{"public-key":"09c0c222c6bad1f39d638b25d3c81d69624241e5331101cf59c8baf5f24ee153","short-id":"0011"}}],"rules":["MATCH,node"]}"#;
    let result = Config::import_json(raw);
    #[cfg(feature = "reality")]
    {
        let profile = result.unwrap();
        let options = &profile.config.outbounds[0].options;
        assert_eq!(options["security"].as_str(), Some("reality"));
        assert_eq!(options["short-id"].as_str(), Some("0011"));
        assert_eq!(options["fingerprint"].as_str(), Some("chrome"));
    }
    #[cfg(not(feature = "reality"))]
    assert!(result.is_err());
    for conflict in [
        r#""security":"tls""#,
        r#""fingerprint":"off""#,
        r#""short-id":"ff""#,
    ] {
        let ambiguous = raw.replace(r#""port":443"#, &format!(r#""port":443,{conflict}"#));
        assert!(Config::import_json(&ambiguous).is_err());
    }
}

#[test]
fn edited_profiles_recheck_each_endpoint_and_preserve_error_locations() {
    let mut profile = Config::import_json(
        r#"{
        "inbounds":[{"type":"mixed","tag":"local","port":7890},
            {"type":"snell","tag":"edge","port":7891,"version":3,"psk":"private"}],
        "outbounds":[{"type":"direct","tag":"DIRECT"},
            {"type":"fallback","tag":"pool","outbounds":["DIRECT"]}],
        "rules":[{"type":"match","outbound":"pool"}]
    }"#,
    )
    .unwrap();
    profile.config.inbounds[1]
        .options
        .insert("client-id".into(), "private".into());
    let error = profile.validate().unwrap_err();
    assert!(error.to_string().contains("inbounds[1]"), "{error}");
    assert!(!format!("{error:?}").contains("private"));
    assert!(profile.config.validate().is_err());
    profile.config.inbounds[1].options.remove("client-id");
    profile.config.outbounds[1]
        .options
        .insert("tag".into(), "private".into());
    let error = profile.validate().unwrap_err();
    assert!(error.to_string().contains("outbounds[1]"), "{error}");
    assert!(!format!("{error:?}").contains("private"));
    assert!(profile.config.validate().is_err());
}

#[test]
fn vless_validation_reports_only_the_tag() {
    let profile: Config = nextjson::from_str(r#"{"inbounds":[{"type":"mixed","port":7890,"tag":"in"}],"outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"vless","tag":"edge","server":"example.org","port":443,"uuid":"not-for-logs"}]}"#).unwrap();
    let error = validator::ConfigValidator::validate_with_providers(&profile, &[]).unwrap_err();
    assert!(error.to_string().contains("edge"));
    assert!(!format!("{error:?}").contains("not-for-logs"));
}
