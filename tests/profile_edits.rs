#![cfg(feature = "std")]

use corduit::engine::{Config, ProfileEdits, RuleType, presets, resources::*};
use corduit::ffi::{corduit_call, corduit_string_free};
use nextjson::Value;
use std::ffi::{CStr, CString};

const BASE: &str = "mixed-port: 17890\nrules: ['MATCH,DIRECT']";

#[test]
fn toml_rule_arrays_preserve_order_and_reject_partial_edits() {
    for text in [
        "# list\nrules = [\n'DOMAIN,a.example,REJECT', 'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve',\n]",
        "payload=['DOMAIN,a.example,REJECT','IP-CIDR,192.0.2.0/24,no-resolve']",
        "'payload' = [ # local\n'DOMAIN,a.example,REJECT',\n'IP-CIDR,192.0.2.0/24,no-resolve',\n]",
        "[[rules]]\nmatch='DOMAIN,a.example'\naction='reject'\n[[rules]]\nmatch='IP-CIDR,192.0.2.0/24'\naction='direct'\nno-resolve=true",
    ] {
        let batch = ProfileEdits::parse(text, Some("DIRECT"), false).unwrap();
        let (copy, report) = batch.apply(Config::import_yaml(BASE).unwrap()).unwrap();
        assert_eq!(report.rules, 2);
        assert_eq!(copy.config.rules[0].outbound, "REJECT");
        assert!(copy.config.rules[1].no_resolve);
        assert_eq!(copy.config.rules.len(), 3);
    }
    for text in [
        "rules=[]",
        "rules=['MATCH,DIRECT']\nother=true",
        "rules=['MATCH,DIRECT',1]",
        "rules=['MATCH,DIRECT']\nrules=['MATCH,REJECT']",
        "rules=[{match='MATCH',action='direct',action='reject'}]",
        "rules=[{match='MATCH',action='reject',\"action\"='direct'}]",
        "[[rules]]\nmatch='MATCH'\naction='reject'\nextra=true",
        "rules=[\n",
    ] {
        assert!(ProfileEdits::parse(text, None, false).is_err());
    }
}

#[path = "profile_edits/proxy_hosts.rs"]
mod proxy_hosts;

#[path = "profile_edits/qx_resources.rs"]
mod qx_resources;

#[test]
fn imported_quic_rule_returns_tun_errors_without_blocking_other_udp() {
    use corduit::engine::Corduit;
    use corduit::netstack::solidtcp::{StackBuilder, build_udp, parse_packet};
    use std::net::{SocketAddr, TcpListener, UdpSocket};
    use std::time::Duration;

    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let source = Config::import_yaml(&format!(
        "socks-port: {}\nipv6: true\nrules: ['MATCH,DIRECT']",
        proxy.port()
    ))
    .unwrap();
    let module = "[Rule]\nAND,((IN-TYPE,TUN),(PROTOCOL,QUIC),(DSCP,46)),REJECT-NO-DROP\nAND,((IN-TYPE,TUN),(PROTOCOL,QUIC),(DSCP,45)),REJECT-DROP";
    let (edits, _) = ProfileEdits::parse_module(module, &Default::default()).unwrap();
    let (profile, report) = edits.apply(source).unwrap();
    assert_eq!(report.adapted_rules, [2, 3]);
    let profile = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
    assert_eq!(profile.config.rules[0].reject_drop, Some(false));
    assert_eq!(profile.config.rules[1].reject_drop, Some(true));
    let engine = Corduit::from_profile(profile).unwrap();
    drop(reservation);
    engine.start().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut stack = StackBuilder::new().proxy_addr(proxy).build();
    stack.set_tun_tx(tx);
    stack.start();
    let timeout = Duration::from_secs(5);
    for (client, origin, header, code) in [
        // Policy denials use the administratively prohibited codes in both families.
        ("192.0.2.2:50300", "127.0.0.1:0", 20, [3, 13]),
        ("[2001:db8::2]:50301", "[::1]:0", 40, [1, 1]),
    ] {
        let client: SocketAddr = client.parse().unwrap();
        let origin = UdpSocket::bind(origin).unwrap();
        origin.set_read_timeout(Some(timeout)).unwrap();
        let target = origin.local_addr().unwrap();
        let packet = |data: &[u8]| {
            build_udp(client.ip(), target.ip(), client.port(), target.port(), data).unwrap()
        };
        let mut initial = vec![
            0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e,
        ];
        initial.resize(1200, 0);
        // Establish the association with a different traffic class. The
        // duplicate payload must use its own DSCP and original IP headers.
        stack.process_packet(&packet(&initial)).unwrap();
        let mut buf = [0; 1500];
        let (len, _) = origin.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], &initial);
        let marked = |dscp: u8| {
            let mut blocked = packet(&initial);
            if header == 20 {
                blocked[1] = (dscp << 2) | 3;
                blocked[4..6].copy_from_slice(&0x4567u16.to_be_bytes());
                blocked[8] = 51;
                blocked[10..12].fill(0);
                let mut sum: u32 = blocked[..20]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&b| u32::from(u16::from_be_bytes(b)))
                    .sum();
                while sum > 0xffff {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                blocked[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                // A zero UDP checksum is valid on IPv4 and must remain zero.
                blocked[26..28].fill(0);
            } else {
                blocked[..4].copy_from_slice(&[0x60 | (dscp >> 2), (dscp << 6) | 0x31, 0x23, 0x45]);
                blocked[6] = 60;
                blocked[7] = 47;
                blocked.splice(40..40, [17, 0, 1, 4, 0, 0, 0, 0]);
                let size = (blocked.len() - 40) as u16;
                blocked[4..6].copy_from_slice(&size.to_be_bytes());
            }
            blocked
        };
        let router = engine.proxy_manager().router();
        let hits = router.rule_hits()[1];
        stack.process_packet(&marked(45)).unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(150)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(router.rule_hits()[1], hits + 1);
        let blocked = marked(46);
        stack.process_packet(&blocked).unwrap();
        let reply = rx.recv_timeout(timeout).unwrap();
        let parsed = parse_packet(&reply).unwrap();
        assert_eq!(
            (parsed.src_addr, parsed.dst_addr),
            (target.ip(), client.ip())
        );
        assert_eq!(&reply[header..header + 2], &code);
        assert_eq!(&reply[header + 8..], &blocked[..reply.len() - header - 8]);

        // The same association must still deliver unrelated application traffic.
        stack.process_packet(&packet(b"ping")).unwrap();
        let (len, remote) = origin.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"ping");
        origin.send_to(b"pong", remote).unwrap();
        let reply = rx.recv_timeout(timeout).unwrap();
        assert_eq!(parse_packet(&reply).unwrap().dst_socket(), Some(client));
        assert!(reply.ends_with(b"pong"));

        // Alternate byte-identical QUIC packets with different DSCPs while
        // multiple routing workers share the same pinned SOCKS association.
        for _ in 0..16 {
            stack.process_packet(&blocked).unwrap();
            stack.process_packet(&packet(&initial)).unwrap();
        }
        for _ in 0..16 {
            let (n, _) = origin.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], &initial);
        }
        origin
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(matches!(
            origin.recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
    }
    stack.stop();
    engine.stop().unwrap();
}

#[test]
fn string_lists_normalize_explicit_actions_without_rewriting_payloads() {
    for text in [
        "DOMAIN,direct\nDOMAIN,two.test,reject-no-drop\nDOMAIN,three.test,direct",
        r#"["DOMAIN,direct","DOMAIN,two.test,reject-no-drop","DOMAIN,three.test,direct"]"#,
        "payload:\n  - DOMAIN,direct\n  - DOMAIN,two.test,reject-no-drop\n  - DOMAIN,three.test,direct",
    ] {
        let (p, report) = ProfileEdits::parse(text, Some("REJECT"), false)
            .unwrap()
            .apply(Config::import_yaml(BASE).unwrap())
            .unwrap();
        assert_eq!(report.adapted_rules, [2]);
        assert_eq!(p.config.rules[0].payload, "direct");
        assert_eq!(p.config.rules[0].outbound, "REJECT");
        assert_eq!(p.config.rules[1].outbound, "REJECT");
        assert_eq!(p.config.rules[2].outbound, "DIRECT");
    }
}

#[test]
fn list_targets_modifiers_and_module_logic_are_unambiguous() {
    let text = "IP-CIDR,192.0.2.0/24,no-resolve\nIP-CIDR6,2001:db8::/32,DIRECT,no-resolve\nDOMAIN,example.test,DIRECT\n192.0.2.1\n2001:db8::1\n+.example.org\n";
    let (p, _) = ProfileEdits::parse(text, Some("REJECT"), false)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    let rules = &p.config.rules;
    assert!(rules[0].no_resolve && rules[1].no_resolve);
    assert_eq!(rules[0].outbound, "REJECT");
    assert_eq!(rules[1].outbound, "DIRECT");
    assert_eq!(rules[2].outbound, "DIRECT");
    assert_eq!(rules[3].payload, "192.0.2.1/32");
    assert_eq!(rules[4].payload, "2001:db8::1/128");
    assert_eq!(rules[5].rule_type, RuleType::DomainSuffix);
    for bad in [
        "..",
        "a..test",
        "-.test",
        "<html>",
        "IP-CIDR,192.0.2.0/24,DIRECT,garbage",
    ] {
        assert!(ProfileEdits::parse(bad, Some("REJECT"), false).is_err());
    }
    assert!(ProfileEdits::parse("test", Some(&"X".repeat(256)), false).is_err());
    let module = "#!name=Example\n[Rule]\nAND,((DOMAIN,a.test),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT\nDOMAIN,b.test,REJECT-NO-DROP\nDOMAIN,c.test,{{{policy}}}\nDOMAIN,d.test,DIRECT";
    assert!(ProfileEdits::parse(module, None, false).is_err());
    let (p, r) = ProfileEdits::parse(module, None, true)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    assert_eq!(r.skipped_rules, [5]);
    assert_eq!(r.adapted_rules, [4]);
    assert_eq!(p.config.rules[0].rules.len(), 3);
    assert_eq!(p.config.rules[1].payload, "b.test");
    assert_eq!(p.config.rules[1].outbound, "REJECT");
    assert_eq!(p.config.rules[2].payload, "d.test");
    Config::import_json(&nextjson::to_string(&p).unwrap()).unwrap();
}

#[test]
fn extraction_marks_adapted_rejections_and_keeps_priority_stable() {
    let module = "name=Mobile\n[Rule]\nDOMAIN,normal.test,DIRECT\nDOMAIN,one.test,REJECT-NO-DROP,pre-matching // first\nIP-CIDR,192.0.2.0/24,REJECT,no-resolve,pre-matching ; second\nDOMAIN,two.test,REJECT,extended-matching\nAND,((DOMAIN,one.test),(PROTOCOL,UDP)),reject\nPROTOCOL,QUIC,REJECT";
    assert!(ProfileEdits::parse(module, None, false).is_ok());
    let (p, r) = ProfileEdits::parse(module, None, true)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    assert_eq!(r.name.as_deref(), Some("Mobile"));
    assert_eq!(r.adapted_rules, [4]);
    assert!(p.config.rules[..2].iter().all(|r| r.pre_matching));
    assert!(p.config.rules[2..].iter().all(|r| !r.pre_matching));
    assert!(r.skipped_rules.is_empty());
    assert!(p.config.rules[3].extended_matching);
    assert_eq!(p.config.rules[5].rule_type, RuleType::Protocol);
    assert_eq!(p.config.rules[0].payload, "one.test");
    assert!(p.config.rules[1].no_resolve);
    assert_eq!(p.config.rules[2].payload, "normal.test");
    assert_eq!(p.config.rules[4].outbound, "REJECT");
    Config::import_json(&nextjson::to_string(&p).unwrap()).unwrap();
}

#[test]
fn module_early_rules_preserve_port_guards_and_require_checked_providers() {
    let input = "[Rule]\nDOMAIN-SET,https://example.org/list.txt,REJECT,pre-matching\nAND,((DOMAIN,ads.example),(DEST-PORT,443)),REJECT-NO-DROP,pre-matching\nSRC-IP,192.0.2.1,REJECT,pre-matching";
    let edits = ProfileEdits::parse(input, None, false).unwrap();
    let (copy, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!(report.adapted_rules, [3]);
    assert_eq!(report.providers, 1);
    assert!(copy.config.rules[..3].iter().all(|r| r.pre_matching));
    assert_eq!(copy.config.rules[2].payload, "192.0.2.1/32");
    Config::import_json(&nextjson::to_string(&copy).unwrap()).unwrap();
    let (mixed, report) =
        ProfileEdits::parse(&input.replace("DOMAIN-SET", "RULE-SET"), None, false)
            .unwrap()
            .apply(Config::import_yaml(BASE).unwrap())
            .unwrap();
    assert_eq!(report.providers, 1);
    assert!(mixed.config.rules[0].pre_matching);
    assert_eq!(mixed.rule_providers[0].behavior.as_str(), "classical");
    assert!(
        ProfileEdits::parse(
            "[Rule]\nNOT,((PROTOCOL,QUIC)),REJECT,pre-matching",
            None,
            false
        )
        .is_err()
    );
}

#[test]
fn provider_and_host_collisions_never_change_the_source() {
    let module =
        "[Rule]\nRULE-SET,https://rules.test/list,REJECT\nRULE-SET,https://rules.test/list,DIRECT";
    let edits = || ProfileEdits::parse(module, None, false).unwrap();
    let (p, r) = edits().apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!(r.providers, 1);
    let (_, r) = edits().apply(p.clone()).unwrap();
    assert_eq!(r.providers, 0);
    let saved = nextjson::to_string(&p).unwrap();
    let other =
        ProfileEdits::parse(&module.replace("rules.test", "other.test"), None, false).unwrap();
    let (combined, r) = other.apply(p.clone()).unwrap();
    assert_eq!(r.providers, 1);
    assert_ne!(
        combined.config.rules[0].payload,
        combined.config.rules[2].payload
    );
    let mut conflict = p.clone();
    conflict.rule_providers[0].url = Some("https://other.test/list".into());
    assert!(edits().apply(conflict).is_err());
    assert_eq!(saved, nextjson::to_string(&p).unwrap());
    let host = || ProfileEdits::parse("[Host]\nEXAMPLE.org. = 127.0.0.1", None, false).unwrap();
    assert!(host().apply(host().apply(p).unwrap().0).is_err());
}

#[test]
fn standalone_space_delimited_filters_keep_action_order_and_modifiers() {
    let text = "DOMAIN a.test url REJECT\nDOMAIN-SUFFIX example.org DIRECT\nIP-CIDR 192.0.2.0/24 REJECT no-resolve\n^https://a[.]test/ url reject";
    let (edits, http) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
    let (copy, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!(report.rules, 3);
    let rules = &copy.config.rules;
    assert_eq!(rules[0].payload, "a.test");
    assert_eq!(rules[0].outbound, "REJECT");
    assert_eq!(rules[1].rule_type, RuleType::DomainSuffix);
    assert_eq!(rules[1].outbound, "DIRECT");
    assert!(rules[2].no_resolve);
    assert_eq!(http.unwrap().manifest().actions, 1);
    for bad in [
        "DOMAIN a.test url REJECT DIRECT",
        "DOMAIN a.test,DIRECT REJECT",
        "DOMAIN a.test REJECT no-resolve",
        "IP-CIDR 0.0.0.0/0 url REJECT",
        "[Rule]\nDOMAIN a.test REJECT",
    ] {
        assert!(
            ProfileEdits::parse_module(bad, &Default::default()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn module_host_addresses_and_resolvers_keep_scope_and_order() {
    use corduit::dns::engine_resolver::EngineResolver;
    use std::net::IpAddr;

    let input = "[General]\n# no overrides\n[Host]\nexample.test = 192.0.2.1\n*.example.test = 192.0.2.2, 2001:db8::1, 192.0.2.3, 192.0.2.2 // dual stack\n*.dns.test = server:127.0.0.1:5353, 127.0.0.1:5354\napi.test = server:https://dns.example/dns-query";
    let (edits, plan) = ProfileEdits::parse_module(input, &Default::default()).unwrap();
    assert!(plan.is_none());
    let (profile, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!((report.hosts, report.dns_policies), (2, 2));
    assert!(report.skipped_sections.is_empty());
    let copy = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
    let dns = &copy.config.dns;
    assert_eq!(
        dns.nameserver_policy["*.*.dns.test"],
        ["127.0.0.1:5353", "127.0.0.1:5354"]
    );
    let resolver = EngineResolver::from_settings(dns.resolver_settings()).unwrap();
    for name in ["a.example.test", "B.a.example.test."] {
        assert_eq!(
            resolver.resolve_ips(name, false).unwrap(),
            [IpAddr::from([192, 0, 2, 2]), IpAddr::from([192, 0, 2, 3])]
        );
        assert_eq!(
            resolver.resolve_ips(name, true).unwrap(),
            ["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(
        resolver.resolve_ips("example.test", false).unwrap(),
        [IpAddr::from([192, 0, 2, 1])]
    );
    for name in ["a.dns.test", "a.b.dns.test", "api.test"] {
        assert!(resolver.uses_policy(name), "{name}");
    }
    for name in ["dns.test", "a.api.test", "evildns.test", "api.test.other"] {
        assert!(!resolver.uses_policy(name), "{name}");
    }
    let clash =
        Config::import_yaml("mixed-port: 17890\nhosts: {x.test: [192.0.2.1, '2001:db8::1']}")
            .unwrap();
    assert_eq!(
        clash.config.dns.resolver_settings().host_lists["x.test"].len(),
        2
    );
    for bad in [
        "*.test=server:system",
        "*.test=server:syslib",
        "*.test=server:force-syslib",
        "a.test=server:quic://resolver.test/path",
        "a.test=server:quic://resolver.test:0",
        "a.test=server:tcp://resolver.test/dns-query",
        "a.test=server:h3://user@resolver.test/dns-query",
        "a.test=server:quic://resolver.test#other.test",
        "a.test=server:quic://resolver.test,syslib",
        "*=server:1.1.1.1",
        "?.test=192.0.2.1",
        "x.test=192.0.2.1,",
        "*.test=server:1.1.1.1\nx.test=127.0.0.1",
        "x.test=server:1.1.1.1\n*.test=127.0.0.1",
        "a.test=server:8.8.8.8\nA.TEST.=::1",
        "a.test=server:https://user@dns.test/dns-query",
        "x.test=server:1.1.1.1,bad",
    ] {
        assert!(
            ProfileEdits::parse_module(&format!("[Host]\n{bad}"), &Default::default()).is_err(),
            "{bad}"
        );
    }
    let addresses = ["192.0.2.1"; 129].join(",");
    assert!(ProfileEdits::parse(&format!("[Host]\nx.test = {addresses}"), None, false).is_err());
}

#[test]
fn imported_dns_qx_physical_selection_requires_explicit_host_consent() {
    let text =
        "[dns]\nserver=192.0.2.53\nserver=/lan.test/system\n[Host]\nrouter.test=server:syslib";
    let args = |text: &str| nextjson::json!({"source":BASE,"text":text,"module":true,"system_dns":"physical"});
    let run = |text: &str| ffi("profile_copy", &nextjson::to_string(&args(text)).unwrap());
    for out in [run(text).unwrap(), binary_call("profile_copy", &args(text))] {
        assert_eq!(
            out["report"]["system_dns_lines"],
            nextjson::json!([2, 3, 5])
        );
        let profile = Config::import_json(out["json"].as_str().unwrap()).unwrap();
        let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
        let dns = &copy.config.dns;
        assert_eq!(dns.nameservers, ["192.0.2.53:53", "system://physical"]);
        for host in ["lan.test", "router.test"] {
            assert_eq!(dns.nameserver_policy[host], ["system://physical"]);
        }
        let (edits, _) =
            ProfileEdits::parse_module("[dns]\nno-system\nserver=192.0.2.54", &Default::default())
                .unwrap();
        assert!(edits.apply(copy).is_err());
    }
    assert!(ProfileEdits::parse_module(text, &Default::default()).is_err());
    for bad in [
        "[dns]\nno-system\nserver=192.0.2.53\nserver=/lan.test/system",
        "[dns]\nserver=192.0.2.53\ndoh-server=https://192.0.2.1/query",
        "[Host]\nx.test=server:system://physical",
        "[Host]\nx.test=server:system,192.0.2.3",
        "[Host]\nx.test=192.0.2.12",
    ] {
        assert!(run(bad).is_err(), "{bad}");
    }
}

#[test]
fn imported_dns_qx_defaults_respect_transport_and_system_selection() {
    let module = "[dns]\nserver=192.0.2.53\nserver=[2001:db8::53]:5353";
    let args = nextjson::json!({"source":BASE,"text":module,"module":true,"system_dns":["192.0.2.53","192.0.2.54"]});
    for out in [
        ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap(),
        binary_call("profile_copy", &args),
    ] {
        assert_eq!(out["report"]["system_dns_lines"], nextjson::json!([2, 3]));
        let copy = Config::import_json(out["json"].as_str().unwrap()).unwrap();
        assert_eq!(
            copy.config.dns.nameservers,
            ["192.0.2.53:53", "[2001:db8::53]:5353", "192.0.2.54:53"]
        );
    }
    let apply = |text: &str| {
        let (edits, _) = ProfileEdits::parse_module(text, &Default::default())?;
        edits.apply(Config::import_yaml(BASE).unwrap())
    };
    let (plain, report) = apply(&format!("{module}\nno-system")).unwrap();
    assert!(report.system_dns_lines.is_empty());
    assert_eq!(
        plain.config.dns.nameservers,
        ["192.0.2.53:53", "[2001:db8::53]:5353"]
    );
    let doh =
        format!("{module}\nno-system\ndoh-server=https://192.0.2.5/query,https://192.0.2.6/query");
    let (encrypted, _) = apply(&doh).unwrap();
    assert!(encrypted.config.dns.concurrent_encrypted_dns);
    assert_eq!(
        encrypted.config.dns.nameservers,
        ["https://192.0.2.5/query", "https://192.0.2.6/query"]
    );
    let mixed = apply(&format!("{doh}\ndoq-server=quic://192.0.2.7"));
    #[cfg(feature = "quic")]
    {
        let (mixed, _) = mixed.unwrap();
        assert!(mixed.config.dns.concurrent_encrypted_dns);
        assert_eq!(
            mixed.config.dns.nameservers,
            [
                "https://192.0.2.5/query",
                "https://192.0.2.6/query",
                "quic://192.0.2.7"
            ]
        );
    }
    #[cfg(not(feature = "quic"))]
    assert!(mixed.is_err());
    for line in [
        "no-system\nno-system\nserver=192.0.2.1",
        "no-system\nserver=192.0.2.1\nserver=192.0.2.1:53",
        "no-system\nserver=0.0.0.0",
        "doq-server=https://192.0.2.1/query",
        "doh-server=https://dns.test/query",
        "doh-server=https://192.0.2.1/q, included_ssids=work",
        "doh-server=https://192.0.2.1/q\ndoh-server=https://192.0.2.2/q",
    ] {
        assert!(apply(&format!("[dns]\n{line}")).is_err(), "{line}");
    }
}

#[test]
fn imported_dns_qx_default_uses_active_base_hosts_and_requires_a_direct_outbound() {
    let source = format!("{BASE}\ndns:\n  hosts: {{'Ns.Test.': '192.0.2.61'}}");
    let apply = |source: &str, servers: &str| {
        let (edits, _) = ProfileEdits::parse_module(
            &format!("[dns]\ndoh-server={servers}"),
            &Default::default(),
        )?;
        edits.apply(Config::import_yaml(source).unwrap())
    };
    let one = "https://ns.test:8443/custom/query";
    let (profile, _) = apply(&source, one).unwrap();
    assert_eq!(
        profile.config.dns.nameservers,
        ["https://192.0.2.61:8443/custom/query#ns.test"]
    );
    assert!(!profile.config.dns.concurrent_encrypted_dns);
    assert!(apply(&format!("{source}\n  use-hosts: false"), one).is_err());
    let multiple = "https://192.0.2.53/query,https://192.0.2.54/query";
    for extra in ["", ", {type: reject, tag: DIRECT}"] {
        let cfg = format!(
            "inbounds: [{{type: mixed, tag: in, port: 19890}}]\noutbounds: [{{type: direct, tag: custom}}{extra}]\nrules: [{{match: MATCH, action: route, outbound: custom}}]"
        );
        let error = apply(&cfg, multiple).expect_err("invalid DIRECT");
        assert!(
            error.to_string().contains("direct outbound tagged DIRECT"),
            "{error}"
        );
    }
}

#[test]
fn imported_dns_qx_alias_roundtrips_and_rejects_ambiguous_owners() {
    let text = "[dns]\nalias = /Client.Example./next.example\nalias=/next.example/real.example\naddress=/real.example/192.0.2.1";
    let args = nextjson::json!({"source":BASE,"text":text,"module":true});
    for doc in [
        ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap(),
        binary_call("profile_copy", &args),
    ] {
        assert_eq!(doc["report"]["dns_aliases"].as_u64(), Some(2));
        let profile = Config::import_json(doc["json"].as_str().unwrap()).unwrap();
        let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
        assert_eq!(copy.config.dns.aliases["client.example"], "next.example");
        assert_eq!(copy.config.dns.aliases["next.example"], "real.example");
        assert_eq!(copy.config.dns.hosts["real.example"], "192.0.2.1");
    }
    for setting in [
        "use-hosts: false",
        "aliases: {CLIENT.EXAMPLE.: other.test}",
        "hosts: {'*.example': 192.0.2.3}",
        "nameserver-policy: {client.example: 192.0.2.53}",
        "nameserver-policy: {'host-glob:2:*.example': 192.0.2.53}",
    ] {
        let (edits, _) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
        let base = Config::import_yaml(&format!("{BASE}\ndns: {{{setting}}}")).unwrap();
        assert!(edits.apply(base).is_err(), "{setting}");
    }
    let mut chain = String::from("[dns]\n");
    for i in 0..9 {
        chain.push_str(&format!("alias=/a{i}.test/a{}.test\n", i + 1));
    }
    assert!(ProfileEdits::parse_module(&chain, &Default::default()).is_err());
}

#[test]
fn imported_dns_qx_scoped_servers_roundtrip_without_widening_scope() {
    let text = "[general]\ndns_exclusion_list = *.WiFi.test, auth.test\n[dns]\naddress=/ns.test/192.0.2.53\naddress = /v6.test/[2001:db8::1]\ndoH-server = /api.test/https://ns.test:8443/custom/query\ndoq-server=/*.zone.test/quic://ns.test\nserver=/sub.test/[2001:db8::53]:5353\nserver=/intranet.test/system\n[filter_local]\nhost, direct.test, direct";
    let args =
        nextjson::json!({"source":BASE,"text":text,"module":true,"system_dns":["192.0.2.5"]});
    let out = ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap();
    assert_eq!(out["report"]["system_dns_lines"], nextjson::json!([9]));
    assert_eq!(out["report"]["hosts"].as_u64(), Some(2));
    assert_eq!(out["report"]["dns_policies"].as_u64(), Some(4));
    for doc in [out, binary_call("profile_copy", &args)] {
        let profile = Config::import_json(doc["json"].as_str().unwrap()).unwrap();
        let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
        let dns = &profile.config.dns;
        assert_eq!(
            dns.fake_ip_filter,
            ["host-glob:*.wifi.test", "host-glob:auth.test"]
        );
        assert_eq!(dns.hosts["v6.test"], "2001:db8::1");
        assert_eq!(
            dns.nameserver_policy["api.test"],
            ["https://192.0.2.53:8443/custom/query#ns.test"]
        );
        assert_eq!(
            dns.nameserver_policy["*.*.zone.test"],
            ["quic://192.0.2.53:853#ns.test"]
        );
        assert_eq!(dns.nameserver_policy["sub.test"], ["[2001:db8::53]:5353"]);
        assert_eq!(dns.nameserver_policy["intranet.test"], ["192.0.2.5:53"]);
        assert_eq!(profile.config.rules[0].payload, "direct.test");
    }
    assert!(ProfileEdits::parse_module(text, &Default::default()).is_err());
    let (edits, _) = ProfileEdits::parse_module("[dns]\nno-ipv6", &Default::default()).unwrap();
    let source = Config::import_yaml(&format!("{BASE}\ndns: {{ipv6: true}}")).unwrap();
    assert!(source.config.dns.ipv6);
    let (copy, report) = edits.apply(source).unwrap();
    assert!(!copy.config.dns.ipv6);
    assert_eq!(report.dns_ipv6, Some(false));
    for invalid in [
        "server=192.0.2.1",
        "no-ipv6\nno-ipv6",
        "no-system",
        "prefer-doh3",
        "alias=/a.test/A.TEST.",
        "alias=/a.test/b.test\nalias=/B.TEST./a.test",
        "alias=/a.test/127.0.0.1",
        "alias=/*.test/example.org",
        "alias=/a.test/localhost",
        "alias=/a.test/b.test\naddress=/a.test/192.0.2.1",
        "address=/a.test/127.0.0.1",
        "address=/a.test/[::ffff:127.0.0.1]",
        "address=/a.test/192.0.2.1:53",
        "address=/a.test/192.0.2.1,192.0.2.2",
        "server=/a.test/syslib",
        "server=/a.test/udp://192.0.2.53",
        "server=/a.test/https://resolver.test",
        "server=/a.test/192.0.2.1, included_ssids=Home",
        "server=//192.0.2.1",
        "server=/a.test=other/192.0.2.1",
        "server=/a?.test/192.0.2.1",
        "doh-server=/a.test/quic://ns.test",
        "doq-server=/a.test/https://ns.test/resolve",
        "doh-server=/a.test/https://ns.test/dns-query#proxy=exit",
        "doh-server=/a.test/https://ns.test/resolve, excluded_ssids=Home",
        "server=/a.test/192.0.2.1\n[Host]\nA.TEST.=192.0.2.2",
        "server=/*.test/192.0.2.1\naddress=/a.test/192.0.2.2",
    ] {
        assert!(
            ProfileEdits::parse_module(&format!("[dns]\n{invalid}"), &Default::default()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn system_dns_is_supplied_by_the_host_and_never_inferred_from_module_text() {
    let run = |source: &str, text: &str, module: bool, servers: Value| {
        let args =
            nextjson::json!({"source":source,"module":module,"text":text,"system_dns":servers});
        ffi("profile_copy", &nextjson::to_string(&args).unwrap())
    };
    let text = "[Host]\nrouter.example=server:syslib\nlocal.example=server:system";
    let servers = nextjson::json!(["192.0.2.53", "[2001:db8::53]:5353"]);
    let out = run(BASE, text, true, servers.clone()).unwrap();
    assert_eq!(out["report"]["system_dns_lines"], nextjson::json!([2, 3]));
    let copy = Config::import_json(out["json"].as_str().unwrap()).unwrap();
    for host in ["router.example", "local.example"] {
        assert_eq!(
            copy.config.dns.nameserver_policy[host],
            ["192.0.2.53:53", "[2001:db8::53]:5353"]
        );
    }
    for bad in [
        "force-syslib",
        "syslib,1.1.1.1",
        "system:53",
        "127.0.0.1",
        "system#name",
    ] {
        assert!(
            run(
                BASE,
                &format!("[Host]\na.test=server:{bad}"),
                true,
                servers.clone()
            )
            .is_err()
        );
    }
    assert!(run(BASE, text, false, servers.clone()).is_err());
    for bad in [
        "0.0.0.0",
        "[::]:53",
        "ff02::1",
        "fe80::1",
        "224.0.0.1",
        "255.255.255.255",
        "1.1.1.1:0",
        "resolver.test",
        "tcp://127.0.0.1",
    ] {
        assert!(
            run(BASE, text, true, nextjson::json!([bad])).is_err(),
            "{bad}"
        );
    }
    for bad in [
        nextjson::json!([]),
        nextjson::json!([true]),
        nextjson::json!(["1.1.1.1", "[::ffff:1.1.1.1]:53"]),
        nextjson::json!("1.1.1.1"),
    ] {
        assert!(run(BASE, text, true, bad).is_err());
    }
    assert!(
        run(
            "mixed-port: 17890\ndns: {enable: true, listen: '0.0.0.0:5353'}",
            text,
            true,
            nextjson::json!(["127.0.0.1:5353"])
        )
        .is_err()
    );
}

#[test]
fn imported_dns_static_aliases_cannot_merge_unrelated_addresses_or_hide_resolvers() {
    for table in ["hosts", "proxy-server-hosts"] {
        for alias in [".LaN.test.", "+.lan.test", "*.LAN.TEST."] {
            let yaml = format!(
                "mixed-port: 17890\ndns:\n  {table}: {{'*.lan.test': 192.0.2.5, '{alias}': 192.0.2.6}}"
            );
            assert!(Config::import_yaml(&yaml).is_err(), "{table} {alias}");
        }
    }
    for alias in [".*.lan.test.", "+.*.lan.test", "*.*.LAN.TEST."] {
        let yaml = format!("mixed-port: 17890\ndns:\n  hosts: {{'{alias}': 192.0.2.5}}");
        let base = Config::import_yaml(&yaml).unwrap();
        let apply = |line: &str| {
            ProfileEdits::parse_module(&format!("[Host]\n{line}"), &Default::default())
                .unwrap()
                .0
                .apply(base.clone())
        };
        assert!(apply("*.lan.test=192.0.2.6").is_err());
        assert!(apply("*.lan.test=server:192.0.2.7").is_err());
        apply("lan.test=192.0.2.8").unwrap();
    }
}

#[test]
fn ordered_dns_batches_preserve_earlier_choices_and_reject_duplicate_spellings() {
    use corduit::engine::ImportedConfig;
    let apply = |base: ImportedConfig, lines: &str| {
        ProfileEdits::parse_module(&format!("[Host]\n{lines}"), &Default::default())?
            .0
            .apply(base)
    };
    let (base, _) = apply(
        Config::import_yaml(BASE).unwrap(),
        "*.zone.test=server:192.0.2.10\nchild.zone.test=server:192.0.2.11",
    )
    .unwrap();
    let (next, _) = apply(
        base,
        "stun?.test=server:192.0.2.12\n*.test=server:192.0.2.13",
    )
    .unwrap();
    let (next, _) = apply(next, "example.org=server:192.0.2.14").unwrap();
    let copy = Config::import_yaml(&next.to_yaml().unwrap()).unwrap();
    for (i, pattern) in [
        "*.zone.test",
        "child.zone.test",
        "stun?.test",
        "*.test",
        "example.org",
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("host-glob:{}:{pattern}", i + 1);
        assert_eq!(
            copy.config.dns.nameserver_policy[&key],
            [format!("192.0.2.{}", i + 10)]
        );
        assert!(apply(copy.clone(), &format!("{pattern}.=server:192.0.2.18")).is_err());
    }
    assert!(apply(copy, "EXAMPLE.ORG=192.0.2.8").is_err());
    let last = Config::import_yaml(
        "mixed-port: 17890\ndns: {nameserver-policy: {'host-glob:65535:*.example': '192.0.2.44'}}",
    )
    .unwrap();
    assert!(apply(last, "extra.test=server:192.0.2.55").is_err());
}

#[test]
fn ordered_dns_merges_keep_native_policy_and_prevent_static_shadowing() {
    let apply = |key: &str, line: &str| {
        let base = Config::import_yaml(&format!(
            "mixed-port: 17890\ndns: {{nameserver-policy: {{'{key}': '192.0.2.10'}}}}"
        ))
        .unwrap();
        ProfileEdits::parse_module(&format!("[Host]\n{line}"), &Default::default())?
            .0
            .apply(base)
    };
    for (policy, pin) in [
        ("host-glob:9:stun?.lan.test", "STUN1.LAN.TEST."),
        ("host-glob:1:cdn.*.test", "*.site.test"),
        ("host-glob:5:*.example.*", "*.example.org"),
        ("host-glob:2:*.example.org", "*.child.example.org"),
        ("*.lan.test", "lan.test"),
        ("+.LAN.TEST.", "www.lan.test"),
        ("*.*.test", "lan.test"),
        ("+.*.test", "*.test"),
        ("api.*.test", "*.zone.test"),
        ("api.*.test", "api.zone.test"),
        ("api.zone.test", "*.test"),
    ] {
        assert!(
            apply(policy, &format!("{pin}=192.0.2.12")).is_err(),
            "{policy} {pin}"
        );
    }
    for (policy, pin) in [
        ("host-glob:9:stun?.lan.test", "*.other.test"),
        ("host-glob:1:*.example.org", "example.org"),
        ("host-glob:1:stun?.test", "*.stun7.test"),
        ("*.*.lan.test", "lan.test"),
        ("api.*.test", "*.api.lan.test"),
        ("lan.test", "*.lan.test"),
        ("*.lan.test", "unrelated.test"),
    ] {
        apply(policy, &format!("{pin}=192.0.2.12")).unwrap();
    }
    let (copy, _) = apply("*.*.test", "child.test=server:192.0.2.11").unwrap();
    assert_eq!(
        copy.config.dns.nameserver_policy["host-glob:1:child.test"],
        ["192.0.2.11"]
    );
    let text = "[Host]\nstun?.lan.test=server:192.0.2.10\n*.other.test=192.0.2.11";
    ProfileEdits::parse_module(text, &Default::default()).unwrap();
}

#[test]
fn imported_dns_pins_keep_tls_identity_and_bounded_endpoint_counts() {
    let parse = |text: &str| {
        let (edits, _) = ProfileEdits::parse_module(text, &Default::default())?;
        edits.apply(Config::import_yaml(BASE)?)
    };
    let (copy, _) = parse("[Host]\nDNS.TEST. = 192.0.2.53, 2001:db8::53\n*.zone = 192.0.2.1\na.test = server:h3://dns.test:8853/custom, quic://dns.test, tcp://dns.test:5353, tls://other.zone").unwrap();
    let groups = &copy.config.dns.nameserver_policy;
    assert_eq!(
        groups["a.test"],
        [
            "h3://192.0.2.53:8853/custom#dns.test",
            "h3://[2001:db8::53]:8853/custom#dns.test",
            "quic://192.0.2.53:853#dns.test",
            "quic://[2001:db8::53]:853#dns.test",
            "tcp://192.0.2.53:5353",
            "tcp://[2001:db8::53]:5353",
            "tls://other.zone"
        ]
    );
    let pins = (1..=16)
        .map(|i| format!("192.0.2.{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let document = format!("[Host]\ndns.test={pins}\na.test=server:tls://dns.test");
    assert!(parse(&document).is_ok());
    assert!(parse(&format!("{document},127.0.0.1")).is_err());
    let mut ordered = String::from("[Host]\n");
    for i in 1..=256 {
        ordered.push_str(&format!("stun?.n{i}.test=server:192.0.2.3\n"));
    }
    let (copy, report) = parse(&ordered).unwrap();
    assert_eq!(report.dns_policies, 256);
    assert_eq!(copy.config.dns.nameserver_policy.len(), 1);
    assert!(parse(&format!("{ordered}other.test=server:192.0.2.3")).is_err());
    for conflict in [
        "stun?.a.test=server:1.1.1.1\nstun7.a.test=192.0.2.4",
        "*.test=server:1.1.1.1\na?.test=192.0.2.5",
        "x?.test=server:1.1.1.1\nX?.TEST.=server:8.8.8.8",
    ] {
        assert!(parse(&format!("[Host]\n{conflict}")).is_err());
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_fries_dns_preserves_order_and_reports_the_system_snapshot() {
    use corduit::dns::engine_resolver::EngineResolver;
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let text = &rows.iter().find(|r| r.1 == "sg-500").unwrap().2;
    let args =
        nextjson::json!({"source":BASE,"text":text,"module":true,"system_dns":["192.0.2.53"]});
    let out = ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap();
    assert_eq!(out["report"]["skipped_sections"], nextjson::json!([]));
    assert_eq!(out["report"]["skipped_rules"], nextjson::json!([]));
    assert_eq!(
        out["report"]["use_local_host_item_for_proxy"].as_bool(),
        Some(true)
    );
    assert_eq!(
        out["report"]["encrypted_dns_follow_outbound_mode"].as_bool(),
        Some(false)
    );
    let lines: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            line.split("//")
                .next()
                .unwrap()
                .trim_end()
                .ends_with("= server:syslib")
                && !line.starts_with('#')
        })
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(lines.len(), 32);
    assert_eq!(out["report"]["system_dns_lines"], nextjson::json!(lines));
    assert_eq!(out["report"]["hosts"].as_u64(), Some(29));
    assert_eq!(out["report"]["dns_policies"].as_u64(), Some(196));
    let profile = Config::import_json(out["json"].as_str().unwrap()).unwrap();
    for copy in [
        Config::import_binary(&profile.to_binary().unwrap()).unwrap(),
        Config::import_yaml(&profile.to_yaml().unwrap()).unwrap(),
    ] {
        let dns = &copy.config.dns;
        assert!(dns.use_local_host_item_for_proxy);
        assert_eq!(dns.nameserver_policy.len(), 11);
        let (_, alidns) = dns
            .nameserver_policy
            .iter()
            .find(|(key, _)| key.contains(":*.aliyun.*"))
            .unwrap();
        assert_eq!(alidns.len(), 4);
        assert!(alidns.iter().all(|value| value.starts_with("quic://") && value.ends_with(":853#dns.alidns.com")));
        assert_eq!(
            dns.nameserver_policy
                .keys()
                .map(|k| k.split(',').count())
                .sum::<usize>(),
            196
        );
        let engine = EngineResolver::from_settings(dns.resolver_settings()).unwrap();
        for host in [
            "_hotspot_.m2m",
            "stun1.l.google.com",
            "cdn.aliyun.cn",
            "v2.cdn.aliyunddos1234.com",
            "upos-sz-mirrorali12.bilivideo.com",
            "a.toutiaoabc.xyz",
            "url.cn",
        ] {
            assert!(engine.uses_policy(host), "{host}");
        }
        for host in [
            "stun10.l.google.com",
            "aliyun.cn",
            "v2.aliyunddos123.com",
            "upos-sz-mirrorali123.bilivideo.com",
            "a.toutiaoabc.xy",
            "x.url.cn",
        ] {
            assert!(!engine.uses_policy(host), "{host}");
        }
        assert_eq!(
            engine.resolve_ips("dns.alidns.com", false).unwrap(),
            [
                std::net::IpAddr::from([223, 5, 5, 5]),
                std::net::IpAddr::from([223, 6, 6, 6])
            ]
        );
    }
    assert!(ProfileEdits::parse_module_with_options(text, &Default::default(), true).is_err());
    assert!(ProfileEdits::parse_module(text, &Default::default()).is_err());
}

#[test]
fn imported_dns_transports_keep_their_endpoints_and_bootstrap_names() {
    use corduit::dns::{Upstream, UpstreamProtocol};
    let text = "[Host]\n*.api.test = server:quic://dns.alidns.com, h3://doh.example/custom, tcp://[::1]:5353 // ordered\napi.test = server:tls://dns.test";
    let (edits, _) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
    let (profile, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!(report.dns_policies, 2);
    for copy in [
        Config::import_binary(&profile.to_binary().unwrap()).unwrap(),
        Config::import_yaml(&profile.to_yaml().unwrap()).unwrap(),
    ] {
        let groups = &copy.config.dns.nameserver_policy;
        assert_eq!(groups["api.test"], ["tls://dns.test"]);
        let servers = &groups["*.*.api.test"];
        assert_eq!(
            servers,
            &[
                "quic://dns.alidns.com",
                "h3://doh.example/custom",
                "tcp://[::1]:5353"
            ]
        );
        let parsed: Vec<_> = servers
            .iter()
            .map(|s| Upstream::parse(s).unwrap())
            .collect();
        assert_eq!(
            (parsed[0].protocol(), parsed[0].port(), parsed[0].tls_name()),
            (UpstreamProtocol::Quic, 853, Some("dns.alidns.com"))
        );
        assert_eq!(
            (parsed[1].protocol(), parsed[1].port(), parsed[1].path()),
            (UpstreamProtocol::Http3, 443, Some("/custom"))
        );
        assert_eq!(
            (parsed[2].protocol(), parsed[2].port(), parsed[2].tls_name()),
            (UpstreamProtocol::Tcp, 5353, None)
        );
    }
}

#[test]
fn reject_drop_round_trips_for_lists_and_guards_without_leaking_into_children() {
    let mut edits = ProfileEdits::parse("example.test\n192.0.2.0/24\nDOMAIN,a.test\nDOMAIN,b.test,DIRECT\nAND,((DOMAIN,c.test),(NOT,((DEST-PORT,443)))),REJECT-NO-DROP", Some("REJECT-DROP"), false).unwrap();
    edits.rule_preset("ads", "REJECT-DROP").unwrap();
    let (copy, _) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    let copy = Config::import_yaml(&copy.to_yaml().unwrap()).unwrap();
    let rules = &copy.config.rules;
    assert_eq!(
        rules.iter().map(|r| r.reject_drop).collect::<Vec<_>>(),
        [
            Some(true),
            Some(true),
            Some(true),
            None,
            Some(false),
            Some(true),
            None
        ]
    );
    assert_eq!(rules[3].outbound, "DIRECT");
    for child in &rules[4].rules {
        assert_eq!(child["outbound"].as_str(), Some("REJECT"));
        assert!(child.get("reject_drop").is_none_or(Value::is_null));
    }
    let mut invalid = copy.clone();
    invalid.config.rules[4].rules[0]
        .as_object_mut()
        .unwrap()
        .insert("reject_drop".to_owned(), Value::Bool(true));
    assert!(invalid.validate().is_err());
    let mut invalid = copy.clone();
    invalid.config.rules[0].outbound = "DIRECT".into();
    assert!(invalid.validate().is_err());
    let mut invalid = copy;
    invalid.config.rules[0].rule_type = RuleType::UrlRegex;
    invalid.config.rules[0].reject_tinygif = true;
    assert!(invalid.validate().is_err());
    let structured = Config::import_yaml("rules: [{match: 'DOMAIN,a.test', action: reject-no-drop}, {match: 'DOMAIN,b.test', action: reject-drop}]").unwrap();
    assert_eq!(structured.config.rules[0].reject_drop, Some(false));
    assert_eq!(structured.config.rules[1].reject_drop, Some(true));
}

#[test]
fn tinygif_url_rules_survive_export_and_require_a_reject_outbound() {
    let input = r#"[Rule]
URL-REGEX,"^http:\/\/\w{32}\.example\.org\/ad\?",REJECT-TINYGIF,extended-matching"#;
    let (copy, report) = ProfileEdits::parse(input, None, false)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    assert!(report.adapted_rules.is_empty());
    let mut copy = Config::import_yaml(&copy.to_yaml().unwrap()).unwrap();
    let rule = &copy.config.rules[0];
    assert!(rule.reject_tinygif && rule.extended_matching);
    assert_eq!(rule.outbound, "REJECT");
    copy.config.rules[0].outbound = "DIRECT".into();
    assert!(copy.validate().is_err());
    copy.config.rules[0].outbound = "REJECT".into();
    copy.config.rules[0].rule_type = RuleType::Domain;
    assert!(copy.validate().is_err());
    assert!(ProfileEdits::parse("[Rule]\nDOMAIN,a.test,REJECT-TINYGIF", None, false).is_err());
}

#[test]
fn routes_hosts_and_remote_sets_round_trip_in_priority_order() {
    let input = "\u{feff}#!name=Private\r\n[Rule]\r\nDOMAIN,x.test,REJECT\nDEST-PORT,443,DIRECT\nDOMAIN-SET,https://rules.test/domains,REJECT\nRULE-SET,https://rules.test/list,DIRECT,no-resolve\n[Host]\nserver.test = 2001:db8::1";
    let edits = ProfileEdits::parse(input, None, false).unwrap();
    let (copy, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!(report.name.as_deref(), Some("Private"));
    assert_eq!((report.rules, report.providers, report.hosts), (4, 2, 1));
    let json = nextjson::to_string(&copy).unwrap();
    let copy = Config::import_portable_text(&json).unwrap();
    assert_eq!(copy.config.dns.hosts["server.test"], "2001:db8::1");
    assert_eq!(copy.config.rules[1].rule_type, RuleType::DstPort);
    assert_eq!(copy.config.rules[2].payload, copy.rule_providers[0].name);
    assert!(copy.config.rules[3].no_resolve);
    assert_eq!(copy.config.rules[4].rule_type, RuleType::Match);
}

#[test]
fn loon_scripts_require_explicit_extraction_and_quic_is_preserved() {
    let input = "#!name = Ads\n[Rule]\nDOMAIN-SUFFIX,ads.test,REJECT\nPROTOCOL,QUIC,REJECT-NO-DROP\n[Script]\nhttp-response ^https script-path=https://a.test/s.js\n[MITM]\nhostname = ads.test";
    assert!(ProfileEdits::parse(input, None, false).is_err());
    let (copy, report) = ProfileEdits::parse(input, None, true)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    assert_eq!(report.skipped_sections, [5, 7]);
    assert!(report.skipped_rules.is_empty());
    assert_eq!(report.adapted_rules, [4]);
    assert_eq!(copy.config.rules.len(), 3);
    assert_eq!(copy.config.rules[1].payload, "QUIC");
    assert_eq!(copy.config.rules[0].outbound, "REJECT");
    assert!(ProfileEdits::parse("[Script]\nfoo", None, true).is_err());
}

#[test]
fn json_yaml_file_lists_and_presets_are_checked_by_the_engine() {
    for (text, target) in [
        (r#"["DOMAIN,a.test,REJECT"]"#, None),
        (
            r#"{"rules":[{"match":"DOMAIN,a.test","action":"reject"}]}"#,
            None,
        ),
        ("- DOMAIN,a.test,REJECT", None),
        ("payload:\n  - DOMAIN,a.test", Some("REJECT")),
        ("a.test", Some("REJECT")),
        ("rules: ['DOMAIN,a.test,REJECT']", Some("DIRECT")),
    ] {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), text).unwrap();
        let mut edits = ProfileEdits::from_file(tmp.path(), target, false).unwrap();
        for (id, _, _) in presets::RULES {
            edits.rule_preset(id, "DIRECT").unwrap();
        }
        let (copy, _) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
        assert_eq!(copy.config.rules[0].outbound, "REJECT");
        assert_eq!(copy.config.rules[0].payload, "a.test");
        assert_eq!(copy.rule_providers.len(), presets::RULES.len());
        Config::import_json(&nextjson::to_string(&copy).unwrap()).unwrap();
    }
    for &(name, addr) in presets::DNS {
        let mut edits = ProfileEdits::default();
        edits.dns_preset(name).unwrap();
        let (copy, _) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
        assert_eq!(copy.config.dns.nameservers, [addr]);
    }
    for bad in [
        "<html>login</html>",
        "[]",
        "rules: []\nrules: ['MATCH,DIRECT']",
        "[Host]\na = alias",
        "[Rule]\nDOMAIN,x,REJECT\n[Script]\nfoo",
    ] {
        assert!(ProfileEdits::parse(bad, None, false).is_err(), "{bad}");
    }
}

#[test]
fn index_schemas_and_install_wrappers() {
    let relative =
        parse_catalog(r#"{"name":"selection","rawUrl":"/m/xiaocanpure.sgmodule"}"#).unwrap();
    assert_eq!(
        relative[0].url,
        "https://son.zhiaon.top/m/xiaocanpure.sgmodule"
    );
    let rules = parse_catalog(
        r#"{"items":[{"name":"5iTV","desc":"TV","url":"https://rules.test/5iTV.list"}]}"#,
    )
    .unwrap();
    assert_eq!(rules[0].description, "TV");
    assert!(
        catalog_url(SURGE_MODULES)
            .unwrap()
            .ends_with("/data/modules.json")
    );
    assert_eq!(catalog_url(CLASH_MODULE).unwrap(), CLASH_MODULE);
    let page = "<html>\nconst SNAPSHOT = {\"lists\":[{\"name\":\"S\",\"url\":\"https://rules.test/s\"}],\"qx\":{\"modules\":[{\"name\":\"Q\",\"url\":\"https://rules.test/q\"}]}};\nconst DEMO_BASE='https://rules.test';\nconst EXTRA_MODS=[{name:'E',desc:'D',url:DEMO_BASE+'/e'},{name:'invalid',url:runScript()}].map(x=>x);";
    let entries = parse_catalog(page).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[1].kind, "rewrite");
    assert_eq!(entries[2].url, "https://rules.test/e");
    let list = parse_catalog(
        r#"[{"slug":"xiaocanpure","name":"A","tags":["test"]},{"slug":"../x","name":"B"}]"#,
    )
    .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].url, "https://son.zhiaon.top/m/xiaocanpure.sgmodule");
    let list = parse_catalog(r#"{"lists":[{"name":"A","url":"loon://import?plugin=https%3A%2F%2Fa.test%2Ffile.lpx"},{"name":"duplicate","url":"https://a.test/file.lpx"}]}"#).unwrap();
    assert_eq!(list.len(), 1);
    for scheme in [
        "surge:///install-module?url=",
        "loon://import?plugin=",
        "hako://install-module?url=",
    ] {
        let encoded = "https%3A%2F%2Fa.test%2F%25E4%25B8%25AD%3Fv%3Da%2Bb%26n%3D2";
        assert_eq!(
            resource_url(&format!("{scheme}{encoded}")).unwrap(),
            "https://a.test/%E4%B8%AD?v=a+b&n=2"
        );
    }
    for bad in [
        "http://a.test/",
        "https://user:secret@a.test/",
        "https://a.test/#x",
        "loon://import?plugin=https%3A%2F%2Fa.test%0A",
        "hako://install-module?url=https://x.test/&url=https://b.test",
        "file:///tmp/test",
    ] {
        assert!(resource_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn qx_accepts_one_https_resource_and_preserves_escapes() {
    let prefix = "quantumult-x:///add-resource?remote-resource=";
    for kind in ["filter_remote", "rewrite_remote"] {
        let url = format!(
            "{prefix}%7B%22{kind}%22%3A%5B%22https%3A//a.test/file%2520name%3Fq%3D1%2B2%2C%20tag%3Dapp%22%5D%7D"
        );
        assert_eq!(
            resource_url(&url).unwrap(),
            "https://a.test/file%20name?q=1+2"
        );
    }
    for payload in [
        r#"{"filter_remote":["https://a/","https://b/"]}"#,
        r#"{"rewrite_remote":["http://a/"]}"#,
        r#"{"rewrite_remote":["https://a/"],"extra":1}"#,
        r#"{"rewrite_remote":["https://a/, tag=x, https://b/"]}"#,
    ] {
        assert!(resource_url(&format!("{prefix}{payload}")).is_err());
    }
}

#[test]
fn qx_catalog_is_local_and_preserves_kind_order_and_inner_escapes() {
    let method = "profile_catalog";
    let data = r#"{"rewrite_remote":["https://b.invalid/0, tag=重写+1","https://b.invalid/0, tag=重写+1","https://b.invalid/1?x=private"],"filter_remote":["https://a.invalid/f%20x?q=1+2&n=3, tag=规则"]}"#;
    let payload = data
        .replace('%', "%25")
        .replace('&', "%26")
        .replace('"', "%22")
        .replace(' ', "%20");
    let link = format!("quantumult-x:///add-resource?remote-resource={payload}");
    assert!(resource_url(&link).is_err());
    let expected = nextjson::json!([
        {"name":"规则","description":"","kind":"rule","url":"https://a.invalid/f%20x?q=1+2&n=3","tags":[]},
        {"name":"重写+1","description":"","kind":"rewrite","url":"https://b.invalid/0","tags":[]},
        {"name":"b.invalid","description":"","kind":"rewrite","url":"https://b.invalid/1?x=private","tags":[]}
    ]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("resources.json");
    std::fs::write(&path, format!("\u{feff}{data}")).unwrap();
    let sections = "\u{feff}# imported\r\n[rewrite_remote]\r\nhttps://b.invalid/0, enabled=true, tag=重写+1\r\n; skipped\r\n[Filter_Remote]\r\nhttps://a.invalid/f%20x?q=1+2&n=3, tag=规则, opt-parser=false\r\n// note\r\n[rewrite_remote]\r\nhttps://b.invalid/0,tag=重写+1\r\nhttps://b.invalid/1?x=private";
    let config = dir.path().join("resources.conf");
    std::fs::write(&config, sections).unwrap();
    for args in [
        nextjson::json!({"url":link}),
        nextjson::json!({"text":link}),
        nextjson::json!({"text":data}),
        nextjson::json!({"text":sections}),
        nextjson::json!({"file":config.to_str().unwrap()}),
        nextjson::json!({"file":path.to_str().unwrap()}),
    ] {
        assert_eq!(
            ffi(method, &nextjson::to_string(&args).unwrap()).unwrap(),
            expected
        );
        assert_eq!(binary_call(method, &args), expected);
    }
    for input in [
        nextjson::json!({"url":link,"text":data}),
        nextjson::json!({"url":link,"file":path.to_str().unwrap()}),
        nextjson::json!({"file":path.to_str().unwrap(),"text":data}),
        nextjson::json!({"url":"https://arbitrary.invalid/list.json"}),
    ] {
        assert!(ffi(method, &nextjson::to_string(&input).unwrap()).is_err());
    }
}

#[test]
fn qx_catalog_sections_and_links_share_metadata_checks() {
    let entry = "https://example.test/items%20here?q=+";
    for (options, accepted) in [
        ("tag=示例, enabled=true", true),
        ("enabled = true, opt-parser=false, tag=test", true),
        ("enabled=false", false),
        ("opt-parser=true", false),
        ("tag=, tag=new", false),
        ("enabled=true,enabled=true", false),
        ("opt-parser=false,opt-parser=false", false),
        ("force-policy=direct", false),
        ("require-devices=one,two", false),
        ("update-interval=3600", false),
        ("enabled=true,", false),
    ] {
        let row = format!("{entry}, {options}");
        let doc = nextjson::to_string(&nextjson::json!({"filter_remote":[row]})).unwrap();
        let link = format!(
            "quantumult-x://add-resource?remote-resource={}",
            doc.replace('%', "%25")
        );
        let section = format!("[filter_remote]\n{row}");
        for source in [&doc, &link, &section] {
            assert_eq!(parse_catalog(source).is_ok(), accepted, "{source}");
        }
        assert_eq!(
            resource_url(&link).ok().as_deref(),
            accepted.then_some(entry)
        );
        assert!(resource_url(&section).is_err());
    }
    for extra in [
        "[server_remote]",
        "[general]\nno-ipv6",
        "[rewrite_remote]\nhttps://a.test/",
        "https://a.test/,tag=B",
        "http://a.test/",
        "FILTER_LAN, tag=LAN, inserted-resource=true",
    ] {
        assert!(
            parse_catalog(&format!("[filter_remote]\nhttps://a.test/\n{extra}")).is_err(),
            "{extra}"
        );
    }
    for n in [1024, 1025] {
        let input = format!("[rewrite_remote]\n{}", "https://a.test/\n".repeat(n));
        assert_eq!(parse_catalog(&input).is_ok(), n == 1024);
    }
}

#[test]
fn qx_catalog_rejects_ambiguous_or_unsupported_rows_as_a_batch() {
    for bad in [
        r#"{"filter_remote":[]}"#,
        r#"{"rewrite_remote":["https://a.invalid/"],"filter_remote":null}"#,
        r#"{"filter_remote":["https://a.invalid/"],"filter_remote":[]}"#,
        r#"{"rewrite_remote":["https://a.invalid/"],"server_remote":[]}"#,
        r#"{"filter_remote":["https://a.invalid/"],"rewrite_remote":["https://a.invalid/"]}"#,
        r#"{"filter_remote":["https://a.invalid/, tag=A","https://a.invalid/, tag=B"]}"#,
        r#"{"rewrite_remote":["https://a.invalid/","http://bad.invalid/"]}"#,
        r#"{"rewrite_remote":["https://a.invalid/, enabled=false"]}"#,
        r#"{"rewrite_remote":["https://a.invalid/, tag=t, opt-parser=true"]}"#,
        r#"{"filter_remote":["loon://import?plugin=https://a.invalid/"]}"#,
        r#"{"filter_remote":["https://user:pass@a.invalid/"]}"#,
        r#"{"filter_remote":["https://a.invalid/, tag=x\ny"]}"#,
        r#"quantumult-x://add-resource?remote-resource={"filter_remote":["https://a.invalid/"]}&x=1"#,
        r#"quantumult-x://add-resource?remote-resource={"rewrite_remote":["https://a.invalid/"]}#x"#,
        r#"quantumult-x:///add-resource?remote-resource=%GG"#,
    ] {
        assert!(parse_catalog(bad).is_err(), "{bad}");
    }
    let row = r#""https://a.invalid/""#;
    for n in [1024, 1025] {
        let rows = std::iter::repeat_n(row, n).collect::<Vec<_>>().join(",");
        let doc = format!(r#"{{"filter_remote":[{rows}]}}"#);
        assert_eq!(parse_catalog(&doc).is_ok(), n == 1024);
    }
    for n in [1024, 1025] {
        let doc = format!(
            r#"{{"rewrite_remote":["https://a.invalid/, tag={}"]}}"#,
            "t".repeat(n)
        );
        assert_eq!(parse_catalog(&doc).is_ok(), n == 1024);
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_PAGE to the 2026-11-05 ClashModule page"]
fn full_static_catalog() {
    let page = std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_PAGE").unwrap()).unwrap();
    let entries = parse_catalog(&page).unwrap();
    for (kind, n) in [("module", 508), ("rewrite", 304), ("rule", 17)] {
        assert_eq!(
            entries.iter().filter(|row| row.kind == kind).count(),
            n,
            "{kind}"
        );
    }
    assert_eq!(
        entries
            .iter()
            .map(|row| &row.url)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        829
    );
    // Recreate the page's qxInstall payloads and a combined offline selection.
    let mut rules = Vec::new();
    let mut rewrites = Vec::new();
    for entry in entries.iter().filter(|row| row.kind != "module") {
        let tag: String = entry.name.replace(',', "，").chars().take(40).collect();
        let item = format!("{}, tag={tag}", entry.url);
        let single = if entry.kind == "rule" {
            rules.push(item.clone());
            nextjson::json!({"filter_remote":[item]})
        } else {
            rewrites.push(item.clone());
            nextjson::json!({"rewrite_remote":[item]})
        };
        let mut link = String::from("quantumult-x:///add-resource?remote-resource=");
        for byte in nextjson::to_string(&single).unwrap().bytes() {
            use std::fmt::Write;
            write!(&mut link, "%{byte:02X}").unwrap();
        }
        assert_eq!(resource_url(&link).unwrap(), entry.url);
        let result = parse_catalog(&link).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, tag.trim());
        assert_eq!(result[0].url, entry.url);
        assert_eq!(result[0].kind, entry.kind);
    }
    let sections = format!(
        "[rewrite_remote]\n{}\n[filter_remote]\n{}",
        rewrites.join("\n"),
        rules.join("\n")
    );
    let batch = nextjson::json!({"rewrite_remote":rewrites,"filter_remote":rules});
    let batch = parse_catalog(&nextjson::to_string(&batch).unwrap()).unwrap();
    assert_eq!(batch.len(), 321);
    assert!(batch[..17].iter().all(|r| r.kind == "rule"));
    assert!(batch[17..].iter().all(|r| r.kind == "rewrite"));
    let parsed = parse_catalog(&sections).unwrap();
    assert_eq!(
        nextjson::to_string(&parsed).unwrap(),
        nextjson::to_string(&batch).unwrap()
    );
}

#[test]
#[ignore = "set CORDUIT_CLASH_PAGE and CORDUIT_CLASH_CORPUS to the offline reference snapshot"]
fn strict_clash_catalog_imports() {
    use corduit::engine::http_module::HttpModule;
    use std::collections::{HashMap, HashSet};

    let load = |name| std::fs::read_to_string(std::env::var_os(name).unwrap()).unwrap();
    let sites = parse_catalog(&load("CORDUIT_CLASH_PAGE")).unwrap();
    let rows: Vec<(String, String, String)> =
        nextjson::from_str(&load("CORDUIT_CLASH_CORPUS")).unwrap();
    let mut docs: HashMap<_, _> = rows
        .into_iter()
        .map(|(url, id, text)| (url, (id, text)))
        .collect();
    assert_eq!(docs.len(), 827);
    assert_eq!(sites.len(), 829);
    let base = Config::import_yaml(BASE).unwrap();
    let mut accepted = [0; 3];
    let mut dependencies = 0;
    let mut parameterized = 0;
    let mut totals = [0usize; 4];
    let mut http_scripts = HashSet::new();
    let report_scripts = std::env::var_os("CORDUIT_REPORT_HTTP_SCRIPTS").is_some();
    let mut scripted_docs = 0usize;
    let mut tasks = [0usize; 4];
    let mut missing = 0;
    let mut rejected = Vec::new();
    for site in sites {
        let Some((id, text)) = docs.remove(&site.url) else {
            missing += 1;
            continue;
        };
        let kind = match site.kind.as_str() {
            "module" => 0,
            "rewrite" => 1,
            "rule" => 2,
            unknown => panic!("unexpected resource kind {unknown}"),
        };
        let result = if kind == 2 {
            ProfileEdits::parse(&text, Some("DIRECT"), false).map(|e| (e, None))
        } else {
            ProfileEdits::parse_module(&text, &Default::default())
        }
        .and_then(|(edits, plan)| {
            let (_, report) = edits.apply(base.clone())?;
            assert!(
                report.skipped_sections.is_empty() && report.skipped_rules.is_empty(),
                "{id}"
            );
            Ok((plan, report.rules, report.tasks))
        });
        let (plan, routes, jobs) = match result {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("{id} failed strict import: {error}");
                rejected.push(id);
                continue;
            }
        };
        if kind != 2 {
            let fields = corduit::engine::http_module::module_arguments(&text)
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            assert!(fields.iter().all(|f| !f.required), "{id}");
            parameterized += usize::from(!fields.is_empty());
        }
        totals[0] += routes;
        let mut requires_assets = false;
        if let Some(jobs) = jobs {
            let restored = corduit::engine::module_tasks::TaskManifest::parse(jobs.text())
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(
                nextjson::to_value(&jobs).unwrap(),
                nextjson::to_value(&restored).unwrap(),
                "{id}"
            );
            for job in jobs.scripts() {
                tasks[match job.kind.as_str() {
                    "generic" => 0,
                    "cron" => 1,
                    "event" => 2,
                    _ => panic!("unknown task type in {id}"),
                }] += 1;
            }
            tasks[3] += jobs.panels().len();
            requires_assets = jobs.paths().next().is_some();
        }
        if let Some(plan) = plan {
            let manifest = plan.manifest();
            totals[1] += manifest.actions;
            totals[2] += manifest.scripts.len();
            totals[3] += manifest.files.len();
            scripted_docs += usize::from(!manifest.scripts.is_empty());
            http_scripts.extend(manifest.scripts.iter().cloned());
            if report_scripts && !manifest.scripts.is_empty() {
                eprintln!(
                    "HTTP manifest {id} {}",
                    nextjson::to_string(&manifest.scripts).unwrap()
                );
            }
            let restored =
                HttpModule::parse(&manifest.text).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(
                nextjson::to_value(manifest).unwrap(),
                nextjson::to_value(restored.manifest()).unwrap(),
                "{id}"
            );
            requires_assets |= !manifest.scripts.is_empty() || !manifest.files.is_empty();
        }
        dependencies += usize::from(requires_assets);
        accepted[kind] += 1;
    }
    assert!(docs.is_empty());
    assert_eq!(missing, 2);
    eprintln!("Strict imports with optional parameters: {parameterized}");
    assert!(parameterized >= 40);
    eprintln!("Task totals {tasks:?} (generic, cron, event, panels)");
    // One ID can be reused across modules. Keep the denominator separate
    // from job scripts and from the number of HTTP actions on each page.
    eprintln!(
        "HTTP scripts: {} distinct identifiers, {} module/identifier pairs across {scripted_docs} documents",
        http_scripts.len(),
        totals[2]
    );
    assert!(http_scripts.len() <= totals[2] && scripted_docs <= dependencies);
    eprintln!(
        "Accepted {accepted:?} (modules, rewrites, rules), {dependencies} require scripts or files. Totals {totals:?} (routes, HTTP actions, scripts, files). Rejected {}",
        rejected.len()
    );
    assert!(accepted[0] >= 484 && accepted[1] >= 299 && accepted[2] >= 14);
    assert!(tasks[0] >= 16 && tasks[1] >= 9 && tasks[2] >= 1 && tasks[3] >= 15);
    assert!(accepted.iter().sum::<usize>() - dependencies >= 342);
    assert!(totals[0] >= 102_130 && totals[1] >= 7_577);
    assert!(totals[2] >= 555 && totals[3] >= 2);
}

fn ffi(method: &str, input: &str) -> Result<Value, String> {
    let name = CString::new(method).unwrap();
    let input = CString::new(input).unwrap();
    unsafe {
        let result = corduit_call(name.as_ptr(), input.as_ptr());
        let text = CStr::from_ptr(result.data).to_str().unwrap().to_owned();
        corduit_string_free(result.data);
        if result.code == 0 {
            Ok(nextjson::from_str(&text).unwrap())
        } else {
            Err(text)
        }
    }
}

fn binary_call(method: &str, input: &Value) -> Value {
    use corduit::ffi::{corduit_binary_free, corduit_call_binary};
    let encoded = rustbinary::serialize(input).unwrap();
    let method = CString::new(method).unwrap();
    let binary = unsafe { corduit_call_binary(method.as_ptr(), encoded.as_ptr(), encoded.len()) };
    let code = binary.code;
    let bytes = unsafe { std::slice::from_raw_parts(binary.data, binary.len) }.to_vec();
    unsafe { corduit_binary_free(binary) };
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&bytes));
    rustbinary::deserialize(&bytes).unwrap()
}

#[test]
fn module_arguments_preserve_order_without_exposing_free_text_defaults() {
    let method = "profile_module_arguments";
    assert!(corduit::rpc::CORDUIT_METHODS.contains(&method));
    let text = "\u{feff}/*\r\n#!arguments=ignored\r\n*/\r\n#!arguments = Device ID,token:\"private,token\",unused\r\n#!arguments=Lang[1]:\"\"\r\n[Rule]\r\nDOMAIN,{{{Device ID}}},DIRECT\r\n";
    let input = nextjson::json!({"text":text});
    let fields = ffi(method, &nextjson::to_string(&input).unwrap()).unwrap();
    assert_eq!(fields, binary_call(method, &input));
    assert_eq!(
        fields,
        nextjson::json!([
            {"name":"Device ID","line":4,"kind":"text","required":true,"has_default":false,"choices":[]},
            {"name":"token","line":4,"kind":"text","required":false,"has_default":true,"choices":[]},
            {"name":"unused","line":4,"kind":"text","required":false,"has_default":false,"choices":[]},
            {"name":"Lang[1]","line":5,"kind":"text","required":false,"has_default":true,"choices":[]}
        ])
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("parameters.sgmodule");
    std::fs::write(&path, text).unwrap();
    let from_file = ffi(
        method,
        &nextjson::to_string(&nextjson::json!({"file":path.to_str().unwrap()})).unwrap(),
    );
    assert_eq!(from_file.unwrap(), fields);
    for invalid in [
        r#"{}"#,
        r#"{"text":"","url":"https://example.test/a"}"#,
        r#"{"url":"http://example.test/a"}"#,
        r#"{"text":"a","arguments":{}}"#,
        r##"{"text":"#!arguments=token:private,token:private"}"##,
        r##"{"text":"#!arguments=token:private\n{{{missing}}}"}"##,
        r##"{"text":"#!arguments=token:private\n[Argument]"}"##,
    ] {
        assert!(!ffi(method, invalid).unwrap_err().contains("private"));
    }
}

#[test]
fn module_arguments_and_expansion_share_field_and_task_limits() {
    use corduit::engine::http_module::{expand_arguments, module_arguments};
    use std::collections::HashMap;

    let names: Vec<_> = (0..128).map(|i| format!("key{i}")).collect();
    let surge = format!(
        "#!arguments={}\n[Rule]\nDOMAIN,test.example,DIRECT",
        names.join(",")
    );
    let more = format!("#!arguments=extra\n{surge}");
    assert_eq!(module_arguments(&surge).unwrap().len(), 128);
    assert!(ProfileEdits::parse_module(&surge, &HashMap::new()).is_ok());
    assert!(module_arguments(&more).is_err());
    assert!(ProfileEdits::parse_module(&more, &HashMap::new()).is_err());

    let mut values = HashMap::from([("when".to_owned(), "0 0 * * *".to_owned())]);
    let mut items = Vec::new();
    for name in names {
        items.push(format!("{{{name}}}"));
        values.insert(name, "x".to_owned());
    }
    let task = |args: &[String]| {
        format!(
            "[Script]\na=type=cron,cronexp={{when}},script-path=https://a.test/a.js,argument=\"[{}]\"",
            args.join(",")
        )
    };
    let too_many = task(&items);
    assert!(module_arguments(&too_many).is_err());
    assert!(expand_arguments(&too_many, &values).is_err());
    values.remove("key127");
    items.truncate(127);
    items.resize(1023, "{key0}".to_owned());
    let text = task(&items);
    let fields = module_arguments(&text).unwrap();
    assert_eq!(fields.len(), 128);
    assert_eq!(fields[0].name, "when");
    assert_eq!(fields[127].name, "key126");
    assert!(
        fields
            .iter()
            .all(|f| f.line == 2 && f.required && !f.has_default)
    );
    let expected = format!("argument=\"[{}]\"", vec!["x"; 1023].join(","));
    assert!(
        expand_arguments(&text, &values)
            .unwrap()
            .ends_with(&expected)
    );
    assert!(ProfileEdits::parse_module(&text, &values).is_ok());
    items.push("{key0}".to_owned());
    let over = task(&items);
    assert!(module_arguments(&over).is_err());
    assert!(ProfileEdits::parse_module(&over, &values).is_err());
}

#[test]
fn module_arguments_ignore_examples_and_reject_conflicting_task_types() {
    use corduit::engine::http_module::{expand_arguments, module_arguments};
    use std::collections::HashMap;

    let examples = "\u{feff}# {{{secret}}}\r\n  ; {{{unknown}}}\r\n// {{{unfinished\r\n";
    let text = format!(
        "{examples}#!arguments=secret,domain\r\n[Rule]\r\nDOMAIN,{{{{{{domain}}}}}},DIRECT"
    );
    let fields = module_arguments(&text).unwrap();
    assert_eq!(fields.len(), 2);
    assert!(!fields[0].required && fields[1].required);
    let args = HashMap::from([
        ("secret".into(), "private".into()),
        ("domain".into(), "a.test".into()),
    ]);
    let expanded = expand_arguments(&text, &args).unwrap();
    assert!(expanded.starts_with(examples) && !expanded.contains("private"));
    assert!(expanded.ends_with("DOMAIN,a.test,DIRECT"));
    let bad = format!("#!arguments=domain,secret:{}", "x".repeat(4097));
    assert!(module_arguments(&bad).is_err());
    assert!(expand_arguments(&bad, &args).is_err());

    let cron = "a=type=cron,cronexp={when},script-path=https://a.test/a.js";
    let task = format!(
        "{examples}[Script]\n# {cron}\n{cron}\nb=type=cron,cronexp={{when}},script-path=https://b.test/b.js\n[Rule]\nDOMAIN,{{ignored}},DIRECT"
    );
    let fields = module_arguments(&task).unwrap();
    assert_eq!(fields.len(), 1);
    assert_eq!(
        (fields[0].name.as_str(), fields[0].kind, fields[0].line),
        ("when", "cron", 6)
    );
    let args = HashMap::from([("when".into(), "0 0 * * *".into())]);
    let expanded = expand_arguments(&task, &args).unwrap();
    assert_eq!(expanded.matches("cronexp=0 0 * * *").count(), 2);
    assert!(expanded.contains("# a=type=cron,cronexp={when}"));
    assert!(expanded.contains("DOMAIN,{ignored},DIRECT"));
    let conflict = format!("[Script]\n{cron},argument=\"[{{when}}]\"");
    assert!(module_arguments(&conflict).is_err());
    assert!(ProfileEdits::parse_module(&conflict, &args).is_err());
}

#[test]
fn outbound_map_only_resolves_missing_names_in_the_imported_batch() {
    use std::collections::HashMap;
    let input =
        format!("{BASE}\nproxy-groups: [{{name: pool, type: select, proxies: [DIRECT, REJECT]}}]");
    let source = Config::import_yaml(&input).unwrap();
    let module = "[Rule]\nAND,((DOMAIN,api.test),(NOT,((DEST-PORT,80)))),Office\nDOMAIN,sub.test,Office\nDOMAIN,old.test,pool\nDOMAIN,ads.test,REJECT-DROP";
    let edits = || {
        ProfileEdits::parse_module(module, &Default::default())
            .unwrap()
            .0
    };
    assert!(edits().apply(source.clone()).is_err());
    let mappings = HashMap::from([("Office".to_owned(), "pool".to_owned())]);
    let (merged, report) = edits()
        .apply_with_outbound_map(source.clone(), &mappings)
        .unwrap();
    assert_eq!(report.mapped_rules, 2);
    assert_eq!(report.rules, 4);
    let rules = &merged.config.rules;
    assert_eq!(rules[0].rules[0]["outbound"].as_str(), Some("pool"));
    assert_eq!(
        rules[0].rules[1]["rules"][0]["outbound"].as_str(),
        Some("pool")
    );
    assert!(rules[..3].iter().all(|r| r.outbound == "pool"));
    assert_eq!(rules[3].outbound, "REJECT");
    assert_eq!(rules[3].reject_drop, Some(true));
    assert_eq!(rules[4].outbound, "DIRECT");
    for (old, new) in [
        ("pool", "DIRECT"),
        ("DIRECT", "pool"),
        ("REJECT", "pool"),
        ("REJECT-DROP", "pool"),
        ("unused", "pool"),
        ("Office", "missing"),
        ("Office ", "pool"),
        ("Office", "pool\n"),
    ] {
        let mut invalid = mappings.clone();
        invalid.insert(old.into(), new.into());
        assert!(
            edits()
                .apply_with_outbound_map(source.clone(), &invalid)
                .is_err(),
            "{old:?} -> {new:?}"
        );
    }
    let native = r#"[{"type":"not","outbound":"Office","rules":[{"type":"domain","payload":"api.test","outbound":"DIRECT"}]}]"#;
    assert!(
        ProfileEdits::parse(native, None, false)
            .and_then(|e| e.apply_with_outbound_map(source.clone(), &mappings))
            .is_err()
    );
    let request = |map: Value| {
        let input =
            nextjson::json!({"source":input,"text":module,"module":true,"outbound_map":map});
        ffi("profile_copy", &nextjson::to_string(&input).unwrap())
    };
    let out = request(nextjson::json!({"Office":"pool"})).unwrap();
    assert_eq!(out["report"]["mapped_rules"].as_u64(), Some(2));
    assert!(request(nextjson::json!({"Office":true})).is_err());
    assert!(request(nextjson::json!(["Office", "pool"])).is_err());
}

#[test]
#[ignore = "set CORDUIT_CLASH_SAMPLES to the directory prepared by scripts/prepare_clash_corpus.py"]
fn host_supplied_clash_outbound_map_resolves_three_quantumult_lists() {
    let dir = std::path::PathBuf::from(std::env::var_os("CORDUIT_CLASH_SAMPLES").unwrap());
    let source =
        format!("{BASE}\nproxy-groups: [{{name: pool, type: select, proxies: [REJECT, DIRECT]}}]");
    for (id, name, count) in [(304, "网易云音乐", 37), (307, "PROXY", 19), (310, "IP", 79)] {
        let text = std::fs::read_to_string(dir.join(format!("clash-source-qx-{id}.txt"))).unwrap();
        let mut input = nextjson::json!({"source":source,"text":text,"target":"DIRECT"});
        assert!(ffi("profile_copy", &nextjson::to_string(&input).unwrap()).is_err());
        let mut map = nextjson::Map::new();
        map.insert(name.into(), Value::from("pool"));
        input
            .as_object_mut()
            .unwrap()
            .insert("outbound_map".into(), Value::Object(map));
        let out = ffi("profile_copy", &nextjson::to_string(&input).unwrap()).unwrap();
        let copy = Config::import_json(out["json"].as_str().unwrap()).unwrap();
        assert_eq!(out["report"]["mapped_rules"].as_u64(), Some(count as u64));
        assert_eq!(copy.config.rules.len(), count + 1);
        assert!(
            copy.config.rules[..count]
                .iter()
                .all(|r| r.outbound == "pool")
        );
        assert_eq!(copy.config.rules[count].outbound, "DIRECT");
    }
    let text = std::fs::read_to_string(dir.join("clash-source-sg-490.txt")).unwrap();
    let input = nextjson::json!({"source":source, "text":text, "module":true, "outbound_map":{"🇺🇸美国":"pool"}});
    let out = ffi("profile_copy", &nextjson::to_string(&input).unwrap()).unwrap();
    let profile = Config::import_json(out["json"].as_str().unwrap()).unwrap();
    assert_eq!(profile.rule_providers.len(), 1);
    assert_eq!(profile.config.rules.len(), 3);
    assert!(
        profile.config.rules[..2]
            .iter()
            .all(|r| r.outbound == "pool")
    );
    assert_eq!(profile.config.rules[2].outbound, "DIRECT");
    assert_eq!(out["report"]["mapped_rules"].as_u64(), Some(2));
    assert_eq!(out["http"]["actions"].as_u64(), Some(3));
    assert_eq!(out["http"]["scripts"].as_array().unwrap().len(), 1);
}

#[test]
fn mixed_surge_module_round_trips_over_json_and_rustbinary() {
    let module = r#"#!name=Local demo
#!arguments=policy:DIRECT,domain:example.test
[Rule]
DOMAIN,{{{domain}}},{{{policy}}}
HOSTNAME-TYPE,SIMPLE,DIRECT
AND,((HOSTNAME-TYPE,IPv6),(PROTOCOL,UDP)),REJECT
[Map Local]
^https://example\.test/data data-type=text data="{\"ok\": true}" header="Content-Type: application/json"
[Script]
filter = type=http-response, pattern=^https:\/\/example\.test\/v[0-9]{1,3}/, script-path=https://static.test/filter.js, requires-body=true
[MITM]
hostname = %APPEND% {{{domain}}}"#;
    let input = nextjson::json!({"source":BASE,"module":true,"text":module,"arguments":{"policy":"REJECT"}});
    let binary = binary_call("profile_copy", &input);
    let output = ffi("profile_copy", &nextjson::to_string(&input).unwrap()).unwrap();
    for doc in [output, binary] {
        let profile = doc.get("json").unwrap().as_str().unwrap();
        let profile = Config::import_json(profile).unwrap();
        assert_eq!(profile.config.rules[0].outbound, "REJECT");
        assert_eq!(profile.config.rules[1].rule_type, RuleType::HostnameType);
        assert_eq!(profile.config.rules[1].payload, "SIMPLE");
        let nested = &profile.config.rules[2].rules[0];
        assert_eq!(nested["type"].as_str(), Some("hostname-type"));
        assert_eq!(nested["payload"].as_str(), Some("IPv6"));
        assert!(
            profile
                .config
                .inbounds
                .iter()
                .all(|i| i.inbound_type != corduit::engine::InboundType::Mitm)
        );
        let plan = doc.get("http").unwrap();
        assert_eq!(plan.get("actions").unwrap().as_u64(), Some(2));
        let text = plan.get("text").unwrap().as_str().unwrap();
        assert!(!text.contains("[Rule]") && !text.contains("{{{"));
        let parsed = corduit::engine::http_module::HttpModule::parse(text).unwrap();
        assert!(parsed.manifest().script_body);
        assert_eq!(parsed.manifest().scripts, ["https://static.test/filter.js"]);
        assert_eq!(parsed.manifest().hosts, ["example.test"]);
    }
    for key in ["unknown", "domain"] {
        let args = std::collections::HashMap::from([(key.to_owned(), "bad\n[Rule]".into())]);
        assert!(ProfileEdits::parse_module(module, &args).is_err());
    }
}

#[test]
fn additive_real_ip_filters_preserve_scope_and_skip_only_on_request() {
    let text = "[General]\nalways-real-ip = %INSERT% *.test, Api.Live.Example. // TUN\nalways-real-ip = %APPEND% API.live.example, *-edge.test\n[Rule]\nDOMAIN,a.test,DIRECT";
    let base =
        "mixed-port: 17890\ndns: {fake-ip-filter: [base.test, 'host-glob:api.live.example']}";
    for skip in [false, true] {
        let args = nextjson::json!({"source":base,"text":text,"module":true,"skip_general":skip});
        let out = ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap();
        let profile = Config::import_json(out["json"].as_str().unwrap()).unwrap();
        let mut expected = vec!["base.test", "host-glob:api.live.example"];
        if !skip {
            expected.extend(["host-glob:*.test", "host-glob:*-edge.test"]);
        }
        assert_eq!(profile.config.dns.fake_ip_filter, expected);
        assert_eq!(
            out["report"]["real_ip_hosts"].as_u64(),
            Some(if skip { 0 } else { 2 })
        );
        assert_eq!(
            out["report"]["skipped_sections"],
            if skip {
                nextjson::json!([1])
            } else {
                nextjson::json!([])
            }
        );
        assert_eq!(profile.config.rules.len(), 1);
    }
    for value in [
        "foo.test",
        "%APPEND%",
        "%APPEND% -a.test, *.test",
        "%INSERT% :80",
        "%APPEND% a.test:443",
        "%APPEND% a..test",
        "%APPEND% **.test",
        "%APPEND% x.test,",
        "%APPEND% a.test, geosite:ads",
    ] {
        let doc = format!("[General]\nalways-real-ip = {value}");
        assert!(
            ProfileEdits::parse_module(&doc, &Default::default()).is_err(),
            "{doc}"
        );
    }
    let doc = format!(
        "[General]\nalways-real-ip = %APPEND% {}",
        vec!["x.test"; 129].join(",")
    );
    assert!(ProfileEdits::parse_module(&doc, &Default::default()).is_err());
}

#[test]
fn system_proxy_exceptions_select_capture_without_changing_routes_or_resolving_hosts() {
    let text = "[General]\nskip-proxy = %APPEND% *.example, <simple-hostname>, 192.168.2.*, 2001:db8::/32\nskip-proxy = %INSERT% *.local, 10.0.0.0/8\nskip-proxy = %INSERT% -api.local, -10.1.0.0/16 // exception";
    let (edits, http) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
    assert!(http.is_none());
    let base = Config::import_yaml(BASE).unwrap();
    let before = base.to_yaml().unwrap();
    let (profile, report) = edits.apply(base).unwrap();
    assert_eq!(profile.to_yaml().unwrap(), before);
    let edits = report.system_proxy.unwrap();
    let policy = edits.compile(&["-private.example".into()]).unwrap();
    assert_eq!(
        &policy.entries()[..5],
        [
            "-api.local",
            "-10.1.0.0/16",
            "*.local",
            "10.0.0.0/8",
            "-private.example"
        ]
    );
    for (host, bypass) in [
        ("Api.Local.", false),
        ("printer.local", true),
        ("printer", true),
        ("private.example", false),
        ("www.example", true),
        ("10.0.0.9", true),
        ("10.1.0.9", false),
        ("192.168.2.9", true),
        ("2001:db8::9", true),
        ("2001:db9::9", false),
        ("192.0.2.1", false),
        ("localhost.invalid", false),
    ] {
        assert_eq!(policy.bypass(host).unwrap(), bypass, "{host}");
        let args = nextjson::json!({"prepend": &edits.prepend, "base":["-private.example"], "append": &edits.append, "host":host});
        let result = ffi("profile_system_proxy", &nextjson::to_string(&args).unwrap()).unwrap();
        assert_eq!(result["bypass"].as_bool(), Some(bypass), "{host}");
        assert_eq!(
            result["entries"],
            nextjson::to_value(policy.entries()).unwrap()
        );
    }
    assert!(policy.bypass("example.org:443").is_err());
    assert!(edits.compile(&vec!["x".into(); 256]).is_err());
    for bad in [
        "*",
        "%INSERT% 10.0.0.0/33",
        "%APPEND% example.org:80",
        "%APPEND% *,",
        "%APPEND% -",
        "%APPEND% <unknown>",
        "%APPEND% bad..name",
    ] {
        let input = format!("[General]\nskip-proxy = {bad}");
        assert!(
            ProfileEdits::parse_module(&input, &Default::default()).is_err(),
            "{bad}"
        );
    }
    assert!(
        ffi(
            "profile_system_proxy",
            r#"{"append":["*"],"host":"http://a.test/"}"#
        )
        .is_err()
    );
    assert!(
        ffi(
            "profile_system_proxy",
            r#"{"base":["bad..host"],"host":"a.test"}"#
        )
        .is_err()
    );
}

#[test]
fn module_syntax_repairs_require_matching_lines_sections_and_declarations() {
    let run = |text: &str, repairs: Value, module: bool| {
        let args =
            nextjson::json!({"source":BASE,"text":text,"module":module,"syntax_repairs":repairs});
        ffi("profile_copy", &nextjson::to_string(&args).unwrap())
    };
    let qx = "^https://a[.]test/ url script-response-body hhttps://example.org/v.js";
    let cron = r#"job = type=cron,cronexp="0 1 * * *",script-path=https://example.org/j.js,argument="name=hello&n=2"#;
    let source = format!("\u{feff}# first\r\n{qx}\r\nhostname = a.test\r\n[Script]\r\n{cron}");
    let both = nextjson::json!({"5":"cron-argument-quote","2":"qx-script-https"});
    let result = run(&source, both.clone(), true).unwrap();
    assert_eq!(
        result["report"]["repaired_syntax_lines"],
        nextjson::json!([2, 5])
    );
    assert_eq!(
        result["http"]["scripts"],
        nextjson::json!(["https://example.org/v.js"])
    );
    assert_eq!(
        result["report"]["tasks"]["scripts"][0]["argument"].as_str(),
        Some("name=hello&n=2")
    );
    assert!(run(&source, both.clone(), false).is_err());
    for bad in [
        source.replace("hhttps://", "http://"),
        source.replace("hhttps://", "https://"),
        source.replace("hhttps://", "hhttps://u:p@"),
        source.replace("script-response-body", "reject"),
        source.replace("a[.]test", "("),
        source.replace("type=cron", "type=generic"),
        source.replace("0 1 * * *", "0 30 * * *"),
        source.replace("n=2", "n=2,timeout=9"),
        source.replace("n=2", "n=2\""),
        source.replace("n=2", "n=2\\"),
        source.replace("n=2", "no-pair"),
        source.replace("[Script]", "[Rule]"),
    ] {
        assert!(run(&bad, both.clone(), true).is_err(), "{bad}");
    }
    let ok = "# heading\n^https://a[.]test/ url reject";
    for invalid in [
        nextjson::json!({}),
        nextjson::json!([]),
        nextjson::json!({"1":"qx-redirect"}),
        nextjson::json!({"2":"unknown"}),
        nextjson::json!({"2":"qx-script-https"}),
        nextjson::json!({"3":"qx-redirect"}),
        nextjson::json!({"02":"qx-redirect"}),
        nextjson::json!({"0":"cron-argument-quote"}),
        nextjson::json!({"2":true}),
    ] {
        assert!(run(ok, invalid, true).is_err());
    }
    let mut map = nextjson::Map::new();
    for count in 1..=33 {
        map.insert(count.to_string(), "qx-script-https".into());
        if count >= 32 {
            assert_eq!(
                run(
                    &format!("{qx}\n").repeat(count),
                    Value::Object(map.clone()),
                    true
                )
                .is_ok(),
                count == 32
            );
        }
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_syntax_repairs_replay_with_no_omitted_actions() {
    use corduit::engine::{http_module::HttpModule, module_tasks::TaskManifest};
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    for (id, line, kind, actions) in [
        ("qx-192", 7, "qx-script-https", 1),
        // Line 66 is a commented-out duplicate of the subtitle action.
        ("qx-99", 26, "qx-redirect", 26),
        ("sg-164", 8, "cron-argument-quote", 0),
        ("sg-455", 24, "jq-prune-object-values", 16),
        ("sg-456", 24, "jq-prune-object-values", 16),
    ] {
        let text = &rows.iter().find(|row| row.1 == id).unwrap().2;
        assert!(ProfileEdits::parse_module(text, &Default::default()).is_err());
        let mut repairs = nextjson::Map::new();
        repairs.insert(line.to_string(), kind.into());
        let args = nextjson::json!({"source":BASE,"text":text,"module":true,"syntax_repairs":Value::Object(repairs)});
        let result = ffi("profile_copy", &nextjson::to_string(&args).unwrap())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let report = &result["report"];
        assert_eq!(report["repaired_syntax_lines"], nextjson::json!([line]));
        assert_eq!(report["skipped_rules"], nextjson::json!([]));
        assert_eq!(report["skipped_sections"], nextjson::json!([]));
        if actions == 0 {
            let tasks = TaskManifest::parse(report["tasks"]["text"].as_str().unwrap()).unwrap();
            assert_eq!(tasks.scripts().len(), 1);
            let job = &tasks.scripts()[0];
            assert_eq!(job.cronexp.as_deref(), Some("0-59 0 0 * * 0-1"));
            assert_eq!(
                job.argument.as_deref(),
                Some("ProductName=【超特惠】限量-0点秒杀&ProductNum=0&ExchangeNum=100")
            );
            assert!(job.wake_system && job.timeout == 60);
        } else {
            let replay = HttpModule::parse(result["http"]["text"].as_str().unwrap()).unwrap();
            assert_eq!(replay.manifest().actions, actions);
            assert_eq!(
                nextjson::to_value(replay.manifest()).unwrap(),
                result["http"]
            );
            if id == "qx-99" {
                assert!(
                    !replay
                        .manifest()
                        .hosts
                        .iter()
                        .any(|s| s == "app.biliintl.com")
                );
            } else if id == "qx-192" {
                assert_eq!(
                    replay.manifest().scripts,
                    [
                        "https://raw.githubusercontent.com/deezertidal/shadowrocket-rules/main/js/klx.js"
                    ]
                );
            }
        }
    }
}

#[test]
fn qx_encoding_repair_is_explicit_bounded_and_preserves_the_url_pattern() {
    let run = |text: &str, module: bool, repair: Value| {
        let args = nextjson::json!({"source":BASE,"text":text,"module":module,"repair_qx_encoding":repair});
        ffi("profile_copy", &nextjson::to_string(&args).unwrap())
    };
    let rule = r"^https://a[.]test/data url request-header (\r\n)Accept-Encoding:.+ request-header $Accept-Encoding: gzip, deflate, br";
    let text = format!(
        "hostname = a.test\n{rule}\n^https://a[.]test/data url response-body a response-body b"
    );
    assert!(run(&text, true, Value::Bool(false)).is_err());
    assert!(run(&text, false, Value::Bool(true)).is_err());
    assert!(run(&text, true, Value::String("true".into())).is_err());
    let result = run(&text, true, Value::Bool(true)).unwrap();
    assert_eq!(
        result["report"]["repaired_encoding_lines"],
        nextjson::json!([2])
    );
    assert_eq!(result["report"]["skipped_rules"], nextjson::json!([]));
    let manifest = result["http"]["text"].as_str().unwrap();
    assert!(manifest.contains(r"^https://a[.]test/data url request-header (\r\n)Accept-Encoding:.+(\r\n) request-header $1Accept-Encoding: gzip, deflate, br$2"));
    let replay = run(manifest, true, Value::Bool(false)).unwrap();
    assert_eq!(
        replay["report"]["repaired_encoding_lines"],
        nextjson::json!([])
    );
    assert_eq!(replay["http"]["actions"].as_u64(), Some(2));
    for bad in [
        text.replace("$Accept-Encoding", "$Host"),
        text.replace("request-header", "response-header"),
        text.replace("gzip, deflate, br", "gzip, gzip"),
        text.replace("gzip, deflate, br", "br; q=0"),
        text.replace("gzip, deflate, br", r"br\r\nHost: elsewhere"),
        text.replace("gzip, deflate, br", "gzip, *"),
        text.replace("a[.]test/data", "("),
        text.replace(rule, &format!("{rule}\n").repeat(33)),
    ] {
        assert!(run(&bad, true, Value::Bool(true)).is_err(), "{bad}");
    }
}

#[test]
fn skipping_empty_jq_requires_explicit_consent_and_keeps_other_lines_strict() {
    let run = |text: &str, module: bool, skip: bool| {
        let args =
            nextjson::json!({"source":BASE,"text":text,"module":module,"skip_empty_jq":skip});
        ffi("profile_copy", &nextjson::to_string(&args).unwrap())
    };
    let empty = "http-response-jq ^https://a[.]test/x ''";
    let text = format!(
        "[Body Rewrite]\n{empty}\nhttp-response-jq ^https://a[.]test/x 'del(.x)'\n[MITM]\nhostname = a.test"
    );
    assert!(run(&text, false, true).is_err());
    assert!(run(&text, true, false).is_err());
    let copy = run(&text, true, true).unwrap();
    assert_eq!(copy["report"]["skipped_rules"], nextjson::json!([2]));
    assert_eq!(copy["http"]["actions"].as_u64(), Some(1));
    let manifest = copy["http"]["text"].as_str().unwrap();
    assert!(!manifest.contains(empty));
    assert!(corduit::engine::http_module::HttpModule::parse(manifest).is_ok());
    let qx = "hostname = a.test\n^https://a[.]test/x url jsonjq-request-body ''\n^https://a[.]test/y url reject";
    assert_eq!(
        run(qx, true, true).unwrap()["report"]["skipped_rules"],
        nextjson::json!([2])
    );
    for bad in [
        "http-response-jq ( ''",
        "http-response-jq ^https extra ''",
        "http-response-jq ^https ' '",
        "http-response-jq ^https 'bad'",
        "http-response-jq ^https '' extra",
        "unknown ^https ''",
    ] {
        assert!(run(&text.replace(empty, bad), true, true).is_err(), "{bad}");
    }
    assert!(run(&text.replace("a.test", "a..test"), true, true).is_err());
    assert!(
        run(
            &text.replace(empty, &format!("{empty}\n").repeat(33)),
            true,
            true
        )
        .is_err()
    );
    assert!(run(&format!("[Body Rewrite]\n{empty}"), true, true).is_err());
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_empty_jq_omissions_are_reported_and_replayable() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    for id in ["sg-321", "sg-322", "sg-323", "sg-324"] {
        let text = &rows.iter().find(|r| r.1 == id).unwrap().2;
        let args = nextjson::json!({"source":BASE,"text":text,"module":true,"skip_empty_jq":true});
        let copy = ffi("profile_copy", &nextjson::to_string(&args).unwrap())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(copy["report"]["skipped_rules"], nextjson::json!([27]));
        assert_eq!(copy["report"]["rules"].as_u64(), Some(6));
        assert_eq!(copy["http"]["actions"].as_u64(), Some(25));
        let plan =
            corduit::engine::http_module::HttpModule::parse(copy["http"]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(plan.manifest().actions, 25);
        let profile = Config::import_json(copy["json"].as_str().unwrap()).unwrap();
        assert_eq!(profile.config.rules.len(), 7);
        let err = ProfileEdits::parse_module(text, &Default::default())
            .err()
            .unwrap();
        assert!(err.to_string().contains("line 27"), "{id}: {err}");
    }
}

#[test]
fn omitting_global_settings_keeps_every_other_section_strict() {
    let text = "name=Images\n[General]\ntcp-fast-open = true\n[Rule]\nDOMAIN,a.test,DIRECT\n[URL Rewrite]\n^https://a[.]test/x /y header";
    let run = |text: &str, module: bool, skip: bool| {
        let args = nextjson::json!({"source":BASE,"text":text,"module":module,"skip_general":skip});
        ffi("profile_copy", &nextjson::to_string(&args).unwrap())
    };
    assert!(run(text, true, false).is_err());
    assert!(run(text, false, true).is_err());
    let copy = run(text, true, true).unwrap();
    assert_eq!(copy["report"]["skipped_sections"], nextjson::json!([2]));
    assert_eq!(copy["report"]["rules"].as_u64(), Some(1));
    assert_eq!(copy["http"]["actions"].as_u64(), Some(1));
    assert!(
        !copy["http"]["text"]
            .as_str()
            .unwrap()
            .contains("tcp-fast-open")
    );
    let scoped = run(&format!("{text}\n[MITM]\nhostname = api?.test"), true, true).unwrap();
    assert_eq!(scoped["http"]["hosts"], nextjson::json!(["api?.test"]));
    for bad in [
        "[Unknown]",
        "[MITM]\nhostname = api?..test",
        "[Rule]\nBAD,x,REJECT",
        "[Script]\nunsupported",
    ] {
        assert!(run(&format!("{text}\n{bad}"), true, true).is_err(), "{bad}");
    }
}

#[test]
fn loon_typed_arguments_are_expanded_only_in_full_script_slots() {
    let plugin = r##"#!name = Sample
[Argument]
enabled = switch,true,tag=开关
channel = input,"市场/服务",tag=栏目,desc=保留栏目
layout = select,"小","大",tag=布局
[Rule]
DOMAIN,example.test,DIRECT
[Script]
http-response ^https://example\.test/[0-9]{1,3}$ script-path=https://example.test/a.js, requires-body=true, argument=[{enabled},{channel},{layout}], tag=处理
http-request ^https://example\.test/ script-path=https://example.test/b.js, argument="{layout}"
[Rewrite]
^https://example\.test/mock mock-response-body data-type=text data="{\"answer\":1}" status-code=200
[Mitm]
hostname = example.test"##;
    let fields = binary_call(
        "profile_module_arguments",
        &nextjson::json!({"text":plugin}),
    );
    assert_eq!(
        fields,
        nextjson::json!([
            {"name":"enabled","line":3,"kind":"switch","required":false,"has_default":true,"choices":[]},
            {"name":"channel","line":4,"kind":"input","required":false,"has_default":true,"choices":[]},
            {"name":"layout","line":5,"kind":"select","required":false,"has_default":true,"choices":["小","大"]}
        ])
    );
    let call = |text: &str, args: Value| {
        ffi(
            "profile_copy",
            &nextjson::to_string(
                &nextjson::json!({"source":BASE,"module":true,"text":text,"arguments":args}),
            )
            .unwrap(),
        )
    };
    for (args, expected, layout) in [
        (nextjson::json!({}), "[true,市场/服务,小]", "小"),
        (
            nextjson::json!({"enabled":"0","channel":"A/B","layout":"大"}),
            "[false,A/B,大]",
            "大",
        ),
    ] {
        let doc = call(plugin, args).unwrap();
        let source = doc["http"]["text"].as_str().unwrap();
        assert!(source.contains(expected) && source.contains(&format!("argument=\"{layout}\"")));
        assert!(source.contains("[0-9]{1,3}"));
        assert!(!source.contains("[Argument]"));
        let parsed = corduit::engine::http_module::HttpModule::parse(source).unwrap();
        assert_eq!(nextjson::to_value(parsed.manifest()).unwrap(), doc["http"]);
    }
    for args in [
        nextjson::json!({"unknown":"x"}),
        nextjson::json!({"layout":"数字"}),
        nextjson::json!({"enabled":"maybe"}),
        nextjson::json!({"channel":"], timeout=1"}),
        nextjson::json!({"channel":"a\n[Rule]"}),
        nextjson::json!({"channel":"{enabled}"}),
        nextjson::json!({"channel":"x".repeat(4096)}),
    ] {
        assert!(call(plugin, args).is_err());
    }
    for bad in [
        plugin.replace("{channel}", "{missing}"),
        plugin.replace("{channel}", "prefix{channel}"),
        plugin.replace("switch,true", "switch,yes"),
        plugin.replace("[Argument]", "[Argument]\nenabled=switch,true"),
        plugin.replace("[Argument]", "[Argument]\nignored=input,unused"),
        plugin.replace("[Argument]", "#!arguments=other:test\n[Argument]"),
        plugin.replace("[Argument]", "[Argument]\n[Argument]"),
        plugin.replace("[Rewrite]", "[URL Rewrite]"),
        plugin.replace("data-type=text", "data-type=file"),
    ] {
        assert!(call(&bad, nextjson::json!({})).is_err(), "{bad}");
    }
    let invalid = plugin.replace("requires-body=true", "requires-body=unknown");
    assert!(
        call(&invalid, nextjson::json!({}))
            .unwrap_err()
            .contains("line 9")
    );
}

#[test]
fn loon_qx_surge_http_documents_are_compiled_before_install() {
    use corduit::engine::http_module::HttpModule;
    for (input, count) in [
        (
            "[Rewrite]\n^https://a.test/ad reject-dict\n[Script]\nhttp-request ^https://a.test/ script-path=https://a.test/a.js, requires-body=true, tag=filter\n[MitM]\nhostname = a.test",
            2,
        ),
        (
            r#"^https?:\/\/api\.example\.org\/app url reject-img
^https://a.test/ad url response-body "num":\d+ response-body "num":0
^https://a.test/item url script-request-body https://example.org/a.js
hostname = *.example.org, a.test"#,
            3,
        ),
        (
            "[Map Local]\n^https://a.test/ad data-type=tiny-gif\n^https://a.test/list data-type=base64 data=W10=\n[URL Rewrite]\n^https://a.test/legacy/(.*) https://a.test/v2/$1 307",
            3,
        ),
    ] {
        let (edits, compiled) = ProfileEdits::parse_module(input, &Default::default()).unwrap();
        let compiled = compiled.unwrap();
        assert_eq!(compiled.manifest().actions, count);
        HttpModule::parse(&compiled.manifest().text).unwrap();
        let (profile, _) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
        assert_eq!(profile.config.rules.len(), 1);
    }
    for input in [
        "[Map Local]\n^a data-type=file data=private.txt",
        "[Map Local]\n^a data-type=text data=a header=Set-Cookie:value",
        "[Header Rewrite]\n^a header-add Transfer-Encoding chunked",
        "[Header Rewrite]\n^a header-del Host",
        "[Script]\nhttp-request ^a script-path=http://a.test/a.js",
        "[Script]\nhttp-request ^a script-path=https://a.test/a.js, requires-body=true, requires-body=false",
        "[MITM]\nhostname = *\nskip-server-cert-verify = true\n[Rewrite]\n^a reject",
        "[URL Rewrite]\n^(broken _ reject",
        "[Rule]\nDOMAIN,a.test,DIRECT\n[Script]\nunknown = type=cron",
    ] {
        assert!(
            ProfileEdits::parse_module(input, &Default::default()).is_err(),
            "{input}"
        );
    }
}

#[test]
fn qx_echo_response_uses_only_reviewed_names_and_inert_headers() {
    use corduit::engine::http_module::HttpModule;
    let text = r#"hostname = a.test
^https://a[.]test/x url echo-response text/html\r\nCache-Control: no-store echo-response 欢迎.html
^https://a[.]test/y url echo-response text/plain echo-response 欢迎.html"#;
    let args = nextjson::json!({"source":BASE,"module":true,"text":text});
    let copy = ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap();
    assert_eq!(
        copy["http"]["files"],
        nextjson::json!([{"url":"qx-data:欢迎.html", "update_interval":-1}])
    );
    let reviewed = copy["http"]["text"].as_str().unwrap();
    let parse = || HttpModule::parse(reviewed).unwrap();
    assert_eq!(parse().manifest().actions, 2);
    assert!(parse().with_files(Default::default()).is_err());
    assert!(
        parse()
            .with_files([("欢迎.html".into(), vec![1])].into())
            .is_err()
    );
    parse()
        .with_files([("qx-data:欢迎.html".into(), vec![1])].into())
        .unwrap();
    assert!(resource_url("qx-data:欢迎.html").is_err());
    #[cfg(feature = "tls-mitm")]
    assert!(
        ffi(
            "profile_http_module",
            r#"{"action":"fetch","url":"qx-data:欢迎.html"}"#
        )
        .is_err()
    );
    for bad in [
        "",
        "..",
        ".env",
        "a.",
        "../x",
        "x/y",
        "a%2fb",
        "x:y",
        r"dir\x",
        "https://a.test/file",
        "name abc",
        &"x".repeat(256),
    ] {
        assert!(
            HttpModule::parse(&text.replace("欢迎.html", bad)).is_err(),
            "{bad}"
        );
    }
    for bad in [
        "text/javascript",
        "image/svg+xml",
        r"text/plain\r\nContent-Length: 2",
        r"text/html\r\nContent-Security-Policy: *",
        r"text/html\r\nReferrer-Policy: unsafe-url",
        r"text/plain\r\nSet-Cookie: x=1",
        r"text/plain\r\nServer: a\r\nserver: b",
        r"text/plain\r\nX-Test: unchecked",
        r"text/plain\r\nCache-Control: x\nMore: bad",
    ] {
        assert!(
            HttpModule::parse(&text.replace(r"text/html\r\nCache-Control: no-store", bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn map_local_urls_are_reviewed_without_downloading_dependencies() {
    let text = "[Map Local]\n^https://a[.]test/x data=https://assets.invalid/mock.json\n[MitM]\nhostname = a.test";
    let args = nextjson::json!({"source":BASE,"module":true,"text":text});
    let copy = ffi("profile_copy", &nextjson::to_string(&args).unwrap()).unwrap();
    assert_eq!(
        copy["http"]["files"],
        nextjson::json!([{"url":"https://assets.invalid/mock.json", "update_interval":86400}])
    );
    for bad in [
        "file:///settings",
        "http://assets.invalid/mock.json",
        "../settings",
        "https://assets.invalid/mock.json#fragment",
    ] {
        assert!(
            ProfileEdits::parse_module(
                &text.replace("https://assets.invalid/mock.json", bad),
                &Default::default()
            )
            .is_err()
        );
    }
    #[cfg(feature = "tls-mitm")]
    {
        assert!(
            ffi(
                "profile_http_module",
                r#"{"action":"fetch","url":"file:///settings"}"#
            )
            .is_err()
        );
        for files in [
            nextjson::json!({}),
            nextjson::json!({"unknown":"AA=="}),
            nextjson::json!({"https://assets.invalid/mock.json":"!"}),
        ] {
            let args = nextjson::json!({"action":"bind", "tag":"app", "hosts":["a.test"], "text":text, "files":files});
            let err = ffi("profile_http_module", &nextjson::to_string(&args).unwrap()).unwrap_err();
            assert!(err.contains("files"), "{err}");
        }
    }
}

#[test]
fn local_ffi_copy_is_valid_and_remote_dispatch_cannot_read_documents() {
    let args = r#"{"source":"rules: ['MATCH,DIRECT']","text":"DOMAIN,a.test,REJECT","dns":"Quad9","rule_presets":[{"name":"ads","target":"REJECT"}]}"#;
    for name in [
        "profile_copy",
        "profile_system_proxy",
        "profile_presets",
        "profile_catalog",
        "profile_module_arguments",
        "profile_http_module",
        "profile_tasks",
    ] {
        assert!(
            corduit::rpc::dispatch(name, &nextjson::from_str(args).unwrap())
                .unwrap_err()
                .contains("in-process")
        );
    }
    ffi("profile_presets", "{}").unwrap();
    #[cfg(feature = "tls-mitm")]
    {
        let args = r#"{"host":"a.test","text":"[Rewrite]\n^https://a[.]test/ad - reject-dict\n[Script]\ntest = foo\n[MITM]\nhostname = %APPEND% a.test"}"#;
        for action in ["preview", "remove", "install"] {
            let input = nextjson::json!({"action":action,"host":"a.test","port":443.5});
            let err =
                ffi("profile_http_module", &nextjson::to_string(&input).unwrap()).unwrap_err();
            assert!(err.contains("invalid port"), "{action}: {err}");
        }
        assert!(ffi("profile_http_module", args).is_err());
        let result = ffi(
            "profile_http_module",
            &args.replace("\"text\":", "\"extract\":true,\"text\":"),
        )
        .unwrap();
        assert_eq!(result.get("accepted").unwrap().as_array().unwrap().len(), 1);
        assert_eq!(
            result.get("skipped_sections").unwrap().as_array().unwrap()[0].as_u64(),
            Some(3)
        );
    }
    assert!(ffi("profile_copy", &args.replace("\"text\"", "\"tetx\"")).is_err());
    assert!(
        ffi(
            "profile_copy",
            &args.replace("\"text\"", "\"file\":\"unused\",\"text\"")
        )
        .is_err()
    );
    let output = ffi("profile_copy", args).unwrap();
    let copy = Config::import_json(output.get("json").unwrap().as_str().unwrap()).unwrap();
    assert_eq!(copy.config.rules.len(), 3);
    assert_eq!(copy.rule_providers.len(), 1);
    assert!(
        ffi(
            "profile_copy",
            &args.replace("a.test,REJECT", "a.test,unknown")
        )
        .is_err()
    );
}

#[test]
#[ignore = "requires scripts/profile-policy release wasm"]
fn local_ffi_applies_real_wasm_and_preserves_providers() {
    let wasm = std::fs::read(
        "scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm",
    )
    .unwrap();
    let encoded = courierust::courierust_crypto::base64::encode(&wasm);
    let input = format!(
        r#"{{"source":"proxies: [{{name: Tokyo, type: socks5, server: example.org, port: 1080}}]","wasm_base64":"{encoded}","text":"DOMAIN,a.test,REJECT","dns":"Quad9","rule_presets":[{{"name":"private","target":"DIRECT"}}]}}"#
    );
    let output = ffi("profile_copy", &input).unwrap();
    assert!(
        output
            .get("usage")
            .unwrap()
            .get("fuel")
            .unwrap()
            .as_u64()
            .unwrap()
            > 0
    );
    let copy = Config::import_json(output.get("json").unwrap().as_str().unwrap()).unwrap();
    assert_eq!(copy.config.rules[0].payload, "a.test");
    assert!(copy.rule_providers.len() > 1);
    assert_eq!(copy.config.rules[1].payload, "corduit-private");
    assert_eq!(
        copy.config.dns.nameservers,
        ["tls://9.9.9.9:853#dns.quad9.net"]
    );
}

#[test]
#[cfg(feature = "tls-mitm")]
#[ignore = "live third-party HTTPS Map Local resource"]
fn live_map_local_download_returns_a_complete_installable_snapshot() {
    use corduit::engine::http_module::HttpModule;
    let url = "https://0x0021.github.io/ClashModule/qingr.json";
    let module = HttpModule::parse(&format!(
        "[Map Local]\n^https://app[.]test/list$ data={url}\n[MITM]\nhostname=app.test"
    ))
    .unwrap();
    let request =
        nextjson::json!({"action":"fetch", "url":module.manifest().files[0].url.as_str()});
    let result = ffi(
        "profile_http_module",
        &nextjson::to_string(&request).unwrap(),
    )
    .unwrap();
    let bytes = corduit::crypto::codec::base64_decode(result.as_str().unwrap()).unwrap();
    let catalog = parse_catalog(std::str::from_utf8(&bytes).unwrap()).unwrap();
    assert!(!catalog.is_empty());
    eprintln!("{} bytes, {} entries", bytes.len(), catalog.len());
    module.with_files([(url.to_owned(), bytes)].into()).unwrap();
}

#[test]
#[ignore = "live third-party HTTPS catalog"]
fn live_clash_module_index() {
    let result = ffi(
        "profile_catalog",
        r#"{"url":"https://0x0021.github.io/ClashModule/"}"#,
    )
    .unwrap();
    let rows = result.as_array().unwrap();
    assert!(!rows.is_empty());
    eprintln!("{} ClashModule entries", rows.len());
}

#[test]
fn qx_bare_filters_keep_their_position_and_stay_out_of_http_bindings() {
    let input = r#"hostname=*example.test, -private.example.test
host-suffix, one.test, direct
^https://api\.example\.test/x url jsonjq-response-body '.data.items |= map(select(.type!=42)) | del(.ad)'
host, two.test, reject
^https://api\.example\.test/y url reject-dict"#;
    let (edits, plan) = ProfileEdits::parse_module(input, &Default::default()).unwrap();
    let (profile, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert_eq!(report.rules, 2);
    let rules = profile.config.rules;
    assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
    assert_eq!(rules[0].outbound, "DIRECT");
    assert_eq!(rules[1].rule_type, RuleType::Domain);
    assert_eq!(rules[1].outbound, "REJECT");
    let plan = plan.unwrap();
    assert_eq!(plan.manifest().actions, 2);
    assert!(!plan.manifest().text.contains("one.test"));
    corduit::engine::http_module::HttpModule::parse(&plan.manifest().text).unwrap();
    for invalid in [
        "host,broken",
        "[MITM]\nhost,other.test,reject",
        "[rewrite_local]\nhost,other.test,reject",
        "^x url jsonjq-response-body '.x=env'",
    ] {
        assert!(
            ProfileEdits::parse_module(&format!("{input}\n{invalid}"), &Default::default())
                .is_err()
        );
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_SAMPLES to the directory prepared by scripts/prepare_clash_corpus.py"]
fn host_supplied_clash_dns_mappings() {
    use corduit::dns::engine_resolver::EngineResolver;
    let dir = std::path::PathBuf::from(std::env::var_os("CORDUIT_CLASH_SAMPLES").unwrap());
    let text = std::fs::read_to_string(dir.join("clash-source-sg-223.txt")).unwrap();
    let source = Config::import_yaml(BASE).unwrap();
    let input =
        nextjson::json!({"source":BASE,"text":text,"module":true,"arguments":{"Proxy":"DIRECT"}});
    let out = ffi("profile_copy", &nextjson::to_string(&input).unwrap()).unwrap();
    let profile = Config::import_json(out["json"].as_str().unwrap()).unwrap();
    assert_eq!(out["report"]["dns_policies"].as_u64(), Some(14));
    assert_eq!(out["report"]["rules"].as_u64(), Some(42));
    assert_eq!(out["http"]["actions"].as_u64(), Some(124));
    assert_eq!(out["report"]["skipped_rules"], nextjson::json!([]));
    assert_eq!(out["report"]["skipped_sections"], nextjson::json!([]));
    let dns = &profile.config.dns;
    assert_eq!(dns.nameserver_policy.len(), 14);
    assert!(
        dns.nameserver_policy
            .values()
            .all(|v| v.as_slice() == ["https://doh.pub/dns-query"])
    );
    let resolver = EngineResolver::from_settings(dns.resolver_settings()).unwrap();
    for host in ["a.wechat.com", "mp.weixin.qq.com", "url.cn"] {
        assert!(resolver.uses_policy(host), "{host}");
    }
    for host in ["wechat.com", "qq.com", "x.url.cn", "qq.com.example"] {
        assert!(!resolver.uses_policy(host), "{host}");
    }

    // Check the DNS snapshot together with the versioned panel and HTTP
    // rules. Replaying the manifest must preserve the display fields.
    let warp = std::fs::read_to_string(dir.join("clash-source-sg-2.txt")).unwrap();
    let (edits, plan) = ProfileEdits::parse_module(&warp, &Default::default()).unwrap();
    let (profile, report) = edits.apply(source).unwrap();
    let plan = plan.unwrap();
    assert_eq!(plan.manifest().actions, 4);
    assert_eq!(plan.manifest().scripts.len(), 2);
    assert!(report.skipped_sections.is_empty() && report.skipped_rules.is_empty());
    let tasks = report.tasks.unwrap();
    assert_eq!(tasks.scripts().len(), 1);
    assert_eq!(tasks.scripts()[0].profile_version_required, Some(10));
    assert_eq!(
        tasks.panels()[0].initial["icon-color"].as_str(),
        Some("#f48220")
    );
    let restored = corduit::engine::module_tasks::TaskManifest::parse(tasks.text()).unwrap();
    assert_eq!(
        nextjson::to_value(&tasks).unwrap(),
        nextjson::to_value(&restored).unwrap()
    );
    assert_eq!(report.hosts, 2);
    let resolver = EngineResolver::from_settings(profile.config.dns.resolver_settings()).unwrap();
    for host in ["engage.cloudflareclient.com", "engage.nanocat.cloud"] {
        let addresses = resolver.resolve_ips(host, false).unwrap();
        assert_eq!(addresses.len(), 40);
        assert_eq!(addresses[0].to_string(), "162.159.192.1");
        let v6 = resolver.resolve_ips(host, true).unwrap();
        // The source repeats two IPv6 addresses. Keep their first positions.
        assert_eq!(v6.len(), 38);
        assert_eq!(v6[0].to_string(), "2606:4700:d0::a29f:c001");
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_SAMPLES to the directory prepared by scripts/prepare_clash_corpus.py"]
fn host_supplied_clash_documents() {
    let dir = std::path::PathBuf::from(std::env::var_os("CORDUIT_CLASH_SAMPLES").unwrap());
    for (name, routes, actions, scripts) in [
        ("sg-3", 1, 2, 2),
        ("sg-5", 0, 1, 0),
        ("sg-7", 2, 3, 0),
        ("sg-9", 1, 1, 0),
        ("sg-11", 0, 1, 0),
        ("sg-13", 3, 0, 0),
        ("sg-16", 0, 7, 0),
        ("sg-46", 0, 4, 0),
        ("sg-49", 1, 54, 0),
        ("sg-51", 20, 14, 0),
        ("sg-57", 0, 3, 0),
        ("sg-58", 0, 1, 0),
        ("sg-89", 3, 7, 0),
        ("sg-100", 4, 9, 3),
        ("sg-110", 0, 14, 0),
        ("sg-112", 1, 7, 0),
        ("sg-118", 0, 1, 0),
        ("sg-131", 1, 5, 1),
        ("sg-133", 0, 7, 0),
        ("sg-137", 1, 34, 0),
        ("sg-138", 1, 34, 0),
        ("sg-141", 0, 11, 0),
        ("sg-143", 0, 1, 0),
        ("sg-149", 0, 1, 0),
        ("sg-153", 3, 20, 0),
        ("sg-159", 6, 13, 1),
        ("sg-160", 6, 13, 1),
        ("sg-166", 5, 24, 0),
        ("sg-167", 5, 24, 0),
        ("sg-172", 0, 7, 0),
        ("sg-177", 0, 705, 0),
        ("sg-179", 0, 146, 0),
        ("sg-186", 0, 2, 1),
        ("sg-195", 0, 1, 0),
        ("sg-205", 0, 2, 0),
        ("sg-219", 0, 10, 0),
        ("sg-233", 0, 8, 0),
        ("sg-235", 0, 18, 0),
        ("sg-241", 0, 6, 0),
        ("sg-243", 0, 12, 0),
        ("sg-257", 78, 53, 0),
        ("sg-258", 17, 36, 0),
        ("sg-272", 0, 1, 1),
        ("sg-275", 0, 9, 0),
        ("sg-279", 48, 165, 12),
        ("sg-280", 0, 7, 0),
        ("sg-283", 0, 2, 0),
        ("sg-303", 0, 40, 0),
        ("sg-309", 0, 7, 0),
        ("sg-310", 0, 7, 0),
        ("sg-312", 4, 24, 0),
        ("sg-325", 0, 20, 0),
        ("sg-344", 2, 84, 1),
        ("sg-349", 0, 5, 0),
        ("sg-353", 0, 5, 0),
        ("sg-361", 0, 6, 0),
        ("sg-367", 0, 1, 0),
        ("sg-372", 5, 12, 1),
        ("sg-383", 0, 19, 0),
        ("sg-391", 0, 1, 0),
        ("sg-409", 13, 30, 0),
        ("sg-411", 0, 8, 0),
        ("sg-425", 0, 11, 0),
        ("sg-437", 1, 2, 2),
        ("sg-441", 0, 20, 0),
        ("sg-443", 0, 4, 0),
        ("sg-447", 0, 7, 0),
        ("sg-448", 0, 7, 0),
        ("sg-449", 10, 4, 0),
        ("sg-459", 0, 24, 0),
        ("sg-481", 6, 9, 0),
        ("sg-482", 1, 3, 0),
        ("sg-492", 0, 2, 2),
        ("sg-502", 0, 7, 4),
        ("sg-505", 0, 0, 0),
        ("qx-0", 0, 280, 10),
        ("qx-14", 4, 0, 0),
        ("qx-16", 31, 14, 0),
        ("qx-97", 0, 1, 1),
        ("qx-151", 0, 1, 1),
        ("qx-236", 0, 10, 1),
        ("qx-257", 0, 6, 1),
        ("qx-266", 1, 18, 2),
        ("qx-268", 0, 20, 0),
        ("qx-271", 0, 13, 2),
        ("qx-273", 1, 10, 0),
        ("qx-274", 0, 2, 0),
        ("qx-275", 1, 14, 1),
        ("qx-279", 0, 7, 0),
        ("qx-289", 0, 6, 1),
        ("qx-311", 0, 130, 1),
        ("qx-312", 0, 6, 0),
        ("qx-313", 0, 8, 1),
        ("qx-314", 0, 1, 1),
    ] {
        let text = std::fs::read_to_string(dir.join(format!("clash-source-{name}.txt"))).unwrap();
        let input = nextjson::json!({"source":BASE,"text":text,"module":true});
        let out = ffi("profile_copy", &nextjson::to_string(&input).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let copy = Config::import_json(out["json"].as_str().unwrap()).unwrap();
        assert_eq!(copy.config.rules.len(), routes + 1, "{name}");
        if name == "sg-505" {
            assert_eq!(
                out["report"]["system_proxy"]["prepend"]
                    .as_array()
                    .unwrap()
                    .len(),
                20
            );
            assert_eq!(out["report"]["real_ip_hosts"].as_u64(), Some(75));
            assert!(
                copy.config
                    .dns
                    .fake_ip_filter
                    .iter()
                    .any(|s| s == "host-glob:dc._msdcs.*.*")
            );
            assert_eq!(out["http"]["tunnel_only"].as_bool(), Some(true));
            assert_eq!(out["http"]["hosts"].as_array().unwrap().len(), 5);
            assert_eq!(out["http"]["disabled_hosts"].as_array().unwrap().len(), 5);
        }
        if name == "sg-492" {
            let settings = &out["report"]["system_proxy"];
            assert_eq!(
                settings["append"],
                nextjson::json!(["iosapps.itunes.apple.com"])
            );
            let policy = ffi(
                "profile_system_proxy",
                &nextjson::to_string(settings).unwrap(),
            )
            .unwrap();
            assert_eq!(policy["entries"], settings["append"]);
            assert!(policy["bypass"].is_null());
        }
        if name == "sg-51" {
            let rules = &copy.config.rules[..routes];
            assert_eq!(
                rules.iter().filter(|r| r.reject_drop == Some(true)).count(),
                14
            );
            assert_eq!(rules.iter().filter(|r| r.reject_tinygif).count(), 6);
        }
        if name == "sg-437" {
            assert_eq!(copy.config.rules[0].reject_drop, Some(true));
        }
        assert_eq!(
            out["report"]["skipped_rules"],
            nextjson::json!([]),
            "{name}"
        );
        assert_eq!(
            out["report"]["skipped_sections"],
            nextjson::json!([]),
            "{name}"
        );
        if actions == 0 && name != "sg-505" {
            assert!(out.get("http").is_none_or(Value::is_null));
        } else {
            let compiled = corduit::engine::http_module::HttpModule::parse(
                out["http"]["text"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(compiled.manifest().actions, actions, "{name}");
            assert_eq!(compiled.manifest().scripts.len(), scripts, "{name}");
        }
        eprintln!("{name} {routes} routes, {actions} HTTP actions, {scripts} script identifiers");
    }
}

#[cfg(feature = "tls-mitm")]
#[test]
#[ignore = "set CORDUIT_SURGE_SNAPSHOT to a JSON array of [path, status, UTF-8 response body] triples"]
fn host_supplied_surge_documents() {
    let file = std::env::var_os("CORDUIT_SURGE_SNAPSHOT").unwrap();
    let docs: Vec<(String, u16, String)> =
        nextjson::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let body = |url: &str| {
        let (_, status, text) = docs.iter().find(|(path, _, _)| path == url).unwrap();
        assert_eq!(*status, 200);
        text.as_str()
    };
    for (path, expected) in [("/data/modules.json", 1869), ("/data/rulesets.json", 804)] {
        let text = body(path);
        let input = nextjson::json!({"text":text});
        let catalog = ffi("profile_catalog", &nextjson::to_string(&input).unwrap()).unwrap();
        let count = catalog.as_array().unwrap().len();
        eprintln!("{path}: {count} unique resources");
        assert_eq!(count, expected, "{path}");
    }
    for (slug, host, expected, routes, adapted, actions, scripts) in [
        ("xiaocanpure", "web.xinyifm.cn", 5, 94, 59, 7, 2),
        ("amappure", "m5.amap.com", 5, 2, 2, 7, 1),
        ("xianyupure", "acs.m.goofish.com", 1, 32, 31, 3, 1),
        ("twitter-3", "pbs.twimg.com", 7, 75, 0, 7, 0),
        (
            "xiaohongshu-adblock",
            "edith.xiaohongshu.com",
            6,
            1,
            0,
            18,
            1,
        ),
        ("youtube-adblock", "r1.googlevideo.com", 1, 4, 0, 9, 2),
    ] {
        let text = body(&format!("/m/{slug}.sgmodule"));
        let input = nextjson::json!({"host":host,"text":text,"extract":true});
        let report = ffi("profile_http_module", &nextjson::to_string(&input).unwrap()).unwrap();
        let accepted = report.get("accepted").unwrap().as_array().unwrap().len();
        eprintln!("{slug} HTTP {report:?}");
        assert_eq!(accepted, expected, "{slug}");
        let source = if slug == "twitter-3" {
            "proxies: [{name: 國際互聯, type: socks5, server: localhost, port: 1080}]\nrules: ['MATCH,DIRECT']"
        } else {
            BASE
        };
        let input = nextjson::json!({"source":source,"text":text,"routes_only":true});
        let copy = ffi("profile_copy", &nextjson::to_string(&input).unwrap());
        let copy = copy.unwrap_or_else(|e| panic!("{slug}: {e}"));
        let profile = Config::import_json(copy.get("json").unwrap().as_str().unwrap()).unwrap();
        let r = copy.get("report").unwrap();
        let count = r.get("rules").unwrap().as_u64().unwrap() as usize;
        assert_eq!(count, routes, "{slug}");
        assert_eq!(
            r["adapted_rules"].as_array().unwrap().len(),
            adapted,
            "{slug}"
        );
        assert_eq!(profile.config.rules.len(), count + 1);
        assert!(r["skipped_rules"].as_array().unwrap().is_empty(), "{slug}");
        let skip = slug == "twitter-3";
        let input =
            nextjson::json!({"source":source,"text":text,"module":true,"skip_general":skip});
        let mixed = ffi("profile_copy", &nextjson::to_string(&input).unwrap())
            .unwrap_or_else(|error| panic!("{slug}: {error}"));
        assert_eq!(mixed["report"]["rules"].as_u64(), Some(count as u64));
        assert_eq!(mixed["report"]["adapted_rules"], r["adapted_rules"]);
        assert_eq!(
            mixed["report"]["skipped_sections"],
            if skip {
                nextjson::json!([28])
            } else {
                nextjson::json!([])
            }
        );
        let http = &mixed["http"];
        let compiled =
            corduit::engine::http_module::HttpModule::parse(http["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(compiled.manifest().scripts.len(), scripts, "{slug}");
        assert_eq!(compiled.manifest().actions, actions, "{slug}");
        assert_eq!(compiled.manifest().binary_body, slug == "youtube-adblock");
        eprintln!(
            "{slug} routes {count}, adapted {}, skipped {}",
            r.get("adapted_rules").unwrap().as_array().unwrap().len(),
            r.get("skipped_rules").unwrap().as_array().unwrap().len()
        );
    }
}

#[test]
#[ignore = "live third-party HTTPS catalog, may require a platform browser"]
fn live_surge_catalog_and_module() {
    for url in [SURGE_MODULES, SURGE_RULES] {
        let result = ffi("profile_catalog", &format!(r#"{{"url":"{url}"}}"#)).unwrap();
        let rows = result.as_array().unwrap();
        assert!(!rows.is_empty());
        eprintln!("{} entries from {url}", rows.len());
    }
    let result=ffi("profile_copy",r#"{"source":"rules: ['MATCH,DIRECT']","url":"https://son.zhiaon.top/m/xiaocanpure.sgmodule","routes_only":true}"#).unwrap();
    let p = Config::import_json(result.get("json").unwrap().as_str().unwrap()).unwrap();
    assert!(p.config.rules.len() > 1);
}

#[test]
#[ignore = "requires live HTTPS access or CORDUIT_PRESET_DIR with geosite-*.mrs and geoip-*.mrs"]
fn real_mrs_presets_load_into_the_runtime() {
    use corduit::engine::{config::subscriptions::RuleProviderType, rule_provider::RuleProvider};
    let mut edits = ProfileEdits::default();
    for &(id, _, _) in presets::RULES {
        edits.rule_preset(id, "DIRECT").unwrap();
    }
    let (p, _) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    for mut config in p.rule_providers {
        if let Some(dir) = std::env::var_os("CORDUIT_PRESET_DIR") {
            let url = config.url.take().unwrap();
            let name = url.split_once("/geo/").unwrap().1.replace('/', "-");
            config.path = Some(
                std::path::Path::new(&dir)
                    .join(name)
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
            config.provider_type = RuleProviderType::File;
        }
        let provider = RuleProvider::new(config);
        provider.load().unwrap();
        assert!(provider.rule_count() > 0);
    }
}
