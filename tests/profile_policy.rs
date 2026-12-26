#![cfg(feature = "std")]

use corduit::engine::rule_provider::RuleProviderBehavior;
use corduit::engine::script::{ProfileScript, ScriptError, TrustedProfileScript};

#[test]
#[ignore = "requires the compiled wasm32 route example"]
fn rust_route_example_matches_visible_http_metadata() {
    use corduit::engine::Config;
    use corduit::engine::routing::{HttpContext, RouteRequest, Router};
    use std::fmt::Write;
    let module = std::fs::read(
        "scripts/profile-policy/target/wasm32-unknown-unknown/release/examples/route.wasm",
    )
    .unwrap();
    let mut hex = String::with_capacity(module.len() * 2);
    for byte in module {
        write!(hex, "{byte:02x}").unwrap();
    }
    let mut profile = Config::import_yaml("mixed-port: 7123\nrules: ['MATCH,REJECT']").unwrap();
    profile.config.wasm_scripts.insert("asset".into(), hex);
    profile.config.rules.insert(
        0,
        corduit::engine::config::RuleConfig {
            rule_type: corduit::engine::RuleType::Script,
            payload: "asset".into(),
            outbound: "DIRECT".into(),
            ..Default::default()
        },
    );
    profile.validate().unwrap();
    let router = Router::new(std::sync::Arc::new(profile.config.into())).unwrap();
    let url = Some("https://example.org/assets/a?x=1");
    let agent = Some("Demo/1.0");
    for (method, url, user_agent, matched) in [
        ("GET", url, agent, true),
        ("HEAD", url, agent, true),
        ("POST", url, agent, false),
        ("GET", None, agent, false),
        ("GET", url, None, false),
        ("GET", url, Some("demo/1.0"), false),
        (
            "GET",
            Some("https://example.org.evil.test/assets/"),
            agent,
            false,
        ),
    ] {
        let http = HttpContext {
            method,
            url,
            user_agent,
        };
        let result = router.route_http(&RouteRequest::default(), None, http);
        assert_eq!(result.rule_index, Some(usize::from(!matched)));
        assert_eq!(result.outbound, if matched { "DIRECT" } else { "REJECT" });
    }
}

// Optional local snapshot of the upstream files. Exercise the same decoder
// as the runtime without introducing live network access into tests.
fn check_snapshot(profile: &corduit::engine::ImportedConfig) {
    let Some(root) = std::env::var_os("CORDUIT_POLICY_MRS_DIR") else {
        return;
    };
    for provider in &profile.rule_providers {
        let (directory, file) = provider.name.split_once('-').unwrap();
        let path = std::path::Path::new(&root)
            .join(directory)
            .join(format!("{file}.mrs"));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let rules = corduit::engine::ruleset::mrs::decode(&bytes)
            .unwrap_or_else(|e| panic!("{}: {e}", provider.name));
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].domains.is_some(),
            provider.behavior == RuleProviderBehavior::Domain
        );
        assert_eq!(
            rules[0].ip_cidr.is_some(),
            provider.behavior == RuleProviderBehavior::IpCidr
        );
    }
}

#[test]
#[ignore = "requires the wasm32-unknown-unknown toolchain"]
fn minimal_policy_with_quic_and_endpoint_dns_passes_the_engine_importer() {
    use std::{fs, path::Path, process::Command};

    // Rebuild a private copy so this test cannot change another build's policy.
    let root = Path::new("scripts/profile-policy");
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path();
    fs::create_dir(dir.join("src")).unwrap();
    fs::create_dir(dir.join("examples")).unwrap();
    for file in [
        "Cargo.toml",
        "Cargo.lock",
        "src/lib.rs",
        "src/nodes.rs",
        "src/dns.rs",
        "examples/route.rs",
    ] {
        fs::copy(root.join(file), dir.join(file)).unwrap();
    }
    let mut settings: nextjson::Value =
        nextjson::from_slice(&fs::read(root.join("policy.json")).unwrap()).unwrap();
    for key in ["minimal", "block-foreign-quic", "import-node-dns"] {
        *settings.as_object_mut().unwrap().get_mut(key).unwrap() = true.into();
    }
    fs::write(
        dir.join("policy.json"),
        nextjson::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let result = Command::new(env!("CARGO"))
        .current_dir(dir)
        .args([
            "build",
            "--release",
            "--locked",
            "--offline",
            "--target",
            "wasm32-unknown-unknown",
            "--target-dir",
            "target",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let wasm =
        fs::read(dir.join("target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm"))
            .unwrap();
    let policy = ProfileScript::compile(&wasm).unwrap();
    let profile = policy
        .apply(
            r#"hosts: {a.example: 192.0.2.10, unused.example: 192.0.2.11}
dns:
  nameserver-policy:
    'ignored.test, +.example': ['https://9.9.9.9/dns-query#dns.quad9.net', 'https://8.8.8.8/dns-query#RULES']
proxies:
  - {name: HK1, type: socks5, server: a.example, port: 1080}
  - {name: JP2, type: socks5, server: b.example, port: 1080}"#,
        )
        .unwrap();
    check_snapshot(&profile);
    let cfg = profile.config;
    assert!(cfg.dns.hosts.is_empty());
    assert_eq!(cfg.dns.proxy_server_hosts.len(), 1);
    assert_eq!(cfg.dns.proxy_server_hosts["a.example"], "192.0.2.10");
    assert!(!cfg.dns.nameserver_policy.contains_key("b.example"));
    assert_eq!(
        cfg.dns.proxy_server_nameserver_policy["b.example"],
        ["https://9.9.9.9/dns-query#dns.quad9.net"]
    );
    assert!(
        !cfg.dns
            .proxy_server_nameserver_policy
            .contains_key("unused.example")
    );
    assert!(
        !cfg.outbounds
            .iter()
            .any(|n| matches!(n.tag.as_str(), "香港" | "Google"))
    );
    assert!(
        cfg.rules
            .iter()
            .any(|rule| rule.rule_type == corduit::engine::RuleType::And
                && rule.outbound == "REJECT"
                && rule.rules.len() == 2
                && rule.rules[0]["payload"].as_str() == Some("QUIC"))
    );
    assert_eq!(cfg.rules.last().unwrap().outbound, "默认代理");
}

fn compiled_policy() -> Vec<u8> {
    std::fs::read(
        "scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm",
    )
    .unwrap()
}

fn subscription(count: usize) -> String {
    let nodes = (0..count)
        .map(|id| {
            format!(
                r#"{{"name":"HK-{id} 0.5x","type":"socks5","server":"s{id}.example","port":1080}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(r#"{{"proxies":[{nodes}]}}"#)
}

fn verify_leaves(profile: &corduit::engine::ImportedConfig, count: usize) {
    let leaves = profile
        .config
        .outbounds
        .iter()
        .filter(|node| node.outbound_type == corduit::engine::OutboundType::Socks5);
    let mut seen = 0;
    for (id, leaf) in leaves.enumerate() {
        assert_eq!(leaf.tag, format!("🇭🇰 HK-{id} 0.5x"));
        assert_eq!(leaf.server.as_ref().unwrap(), &format!("s{id}.example"));
        assert_eq!(leaf.port, Some(1080));
        seen += 1;
    }
    assert_eq!(seen, count);
    let pool = profile
        .config
        .outbounds
        .iter()
        .find(|node| node.tag == "自动选择")
        .unwrap();
    let members = pool.options["outbounds"].as_array().unwrap();
    assert_eq!(members.len(), count);
    for (id, member) in members.iter().enumerate() {
        assert_eq!(member.as_str().unwrap(), format!("🇭🇰 HK-{id} 0.5x"));
    }
}

#[test]
#[ignore = "build scripts/profile-policy for wasm32-unknown-unknown first"]
fn compiled_policy_handles_a_subscription_with_512_endpoints() {
    let policy = ProfileScript::compile(&compiled_policy()).unwrap();
    let (profile, usage) = policy.apply_metered(&subscription(512)).unwrap();
    eprintln!("512 endpoints {usage:?}");
    assert!(usage.fuel > 0 && usage.linear_memory_bytes <= 64 << 20);
    verify_leaves(&profile, 512);
}

#[test]
#[ignore = "requires a freshly built, trusted scripts/profile-policy module"]
fn trusted_policy_preserves_all_endpoints_at_its_limit() {
    let policy = TrustedProfileScript::compile(&compiled_policy()).unwrap();
    let (profile, usage) = policy
        .apply_metered(&subscription(10_000), (), |_, _| Ok(()))
        .unwrap();
    eprintln!("10000 endpoints {usage:?}");
    verify_leaves(&profile, 10_000);
    drop(profile);
    assert_eq!(
        policy
            .apply(&subscription(10_001), (), |_, _| Ok(()))
            .unwrap_err(),
        ScriptError::Output
    );
}

#[test]
#[ignore = "build scripts/profile-policy for wasm32-unknown-unknown first"]
fn compiled_policy_rewrites_nodes_groups_dns_and_rules() {
    let policy = ProfileScript::compile(&compiled_policy()).unwrap();
    let source = r#"allow-lan: true
proxies:
  - {name: ' HK  01 ', type: socks5, server: a.example, port: 1080}
  - {name: 'HK 01', type: socks5, server: a.example, port: 1080}
  - {name: "Tokyo J\u200bP1 10.5x", type: socks5, server: b.example, port: 1080}
  - {name: '住宅 0.25倍', type: socks5, server: d.example, port: 1080}
  - {name: '剩余流量 1GB', type: socks5, server: c.example, port: 1080}
rules: ['MATCH,DIRECT']"#;
    for run in 0..2 {
        let profile = policy.apply(source).unwrap();
        let tags: Vec<_> = profile
            .config
            .outbounds
            .iter()
            .map(|node| node.tag.as_str())
            .collect();
        for name in [
            "🇭🇰 HK 01",
            "香港",
            "日本-自动选择",
            "日本-智能选择",
            "低倍率",
            "高倍率",
            "家宽",
            "AdBlock",
            "GitHub",
            "自动选择",
            "智能选择",
            "默认代理",
        ] {
            assert!(tags.contains(&name));
        }
        assert!(!tags.contains(&"剩余流量 1GB"));
        assert!(
            profile
                .config
                .outbounds
                .iter()
                .filter(|n| n.outbound_type.is_group())
                .all(|n| n.icon().is_some_and(|v| v.starts_with("material:")))
        );
        assert_eq!(profile.rule_providers.len(), 44);
        assert!(profile.rule_providers.iter().all(|p| {
            p.url
                .as_deref()
                .is_some_and(|u| u.starts_with("https://") && u.ends_with(".mrs"))
        }));
        if run == 0 {
            check_snapshot(&profile);
        }
        assert_eq!(profile.config.rules.last().unwrap().outbound, "漏网之鱼");
        assert!(!profile.config.general.allow_lan);
        assert!(profile.config.dns.nameserver_policy.contains_key("+.cn"));
        assert_eq!(
            profile.config.dns.fake_ip_filter,
            [
                "rule-set:geosite-private",
                "rule-set:geosite-geolocation-cn",
                "rule-set:geosite-googlefcm",
            ]
        );
    }
    assert_eq!(
        policy
            .apply(&source.replacen("a.example", "ambiguous.example", 1))
            .unwrap_err(),
        ScriptError::Output
    );
    assert_eq!(
        policy.apply("proxies: []").unwrap_err(),
        ScriptError::Output
    );
    let chained = r#"proxies:
  - {name: ' HKG  01 ', type: socks5, server: a.example, port: 1080}
  - {name: 'JPN1', type: socks5, server: b.example, port: 1080, dialer-proxy: 'HKG 01'}
  - {name: 'USA2', type: socks5, server: c.example, port: 1080, dialer-proxy: 'JPN1'}"#;
    let transformed = policy.apply(chained).unwrap();
    let exit = transformed
        .config
        .outbounds
        .iter()
        .find(|n| n.tag == "🇺🇸 USA2")
        .unwrap();
    assert_eq!(exit.options["outbounds"][0].as_str(), Some("🇭🇰 HKG 01"));
    assert_eq!(exit.options["outbounds"].as_array().unwrap().len(), 3);
    for bad in ["missing", "USA2", "JPN1"] {
        assert_eq!(
            policy.apply(&chained.replace("'HKG 01'", bad)).unwrap_err(),
            ScriptError::Output
        );
    }
}
