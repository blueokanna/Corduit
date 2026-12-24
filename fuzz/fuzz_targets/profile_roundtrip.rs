#![no_main]

//! Generate valid, offline profiles. Check that changing the storage format
//! preserves rule order, destinations, group membership and transport options.
use corduit::engine::{Config, ImportedConfig};
use std::fmt::Write;

fn compare(expected: &ImportedConfig, actual: &ImportedConfig) {
    assert_eq!(expected.config.wasm_scripts, actual.config.wasm_scripts);
    assert_eq!(
        expected.config.outbounds.len(),
        actual.config.outbounds.len()
    );
    let (a, b) = (&expected.config.dns, &actual.config.dns);
    assert_eq!(a.nameserver_policy, b.nameserver_policy);
    assert_eq!(a.fake_ip_filter, b.fake_ip_filter);
    assert_eq!(
        a.proxy_server_nameserver_policy,
        b.proxy_server_nameserver_policy
    );
    assert_eq!(a.proxy_server_hosts, b.proxy_server_hosts);
    assert_eq!(a.proxy_server_nameserver, b.proxy_server_nameserver);
    assert_eq!(a.direct_nameserver, b.direct_nameserver);
    assert_eq!(
        a.direct_nameserver_follow_policy,
        b.direct_nameserver_follow_policy
    );
    assert_eq!(
        expected.config.sub_rules.len(),
        actual.config.sub_rules.len()
    );
    for (left, right) in std::iter::once((&expected.config.rules, &actual.config.rules)).chain(
        expected
            .config
            .sub_rules
            .iter()
            .map(|(name, table)| (table, &actual.config.sub_rules[name])),
    ) {
        assert_eq!(left.len(), right.len());
        for (a, b) in left.iter().zip(right) {
            assert_eq!(a.rule_type, b.rule_type);
            assert_eq!(a.payload, b.payload);
            assert_eq!(a.outbound, b.outbound);
            assert_eq!(a.process_name, b.process_name);
            assert_eq!(a.rules, b.rules);
            assert_eq!(a.no_resolve, b.no_resolve);
        }
    }
    assert!(
        expected
            .config
            .endpoint_capabilities()
            .eq(actual.config.endpoint_capabilities())
    );
    for (a, b) in expected
        .config
        .outbounds
        .iter()
        .zip(&actual.config.outbounds)
    {
        assert_eq!(a.tag, b.tag);
        assert_eq!(a.outbound_type, b.outbound_type);
        assert_eq!(a.server, b.server);
        assert_eq!(a.port, b.port);
        assert_eq!(a.options, b.options);
    }
}

/// # Safety
/// libFuzzer supplies a readable buffer for the duration of the call. Keeping
/// the C ABI non-unwinding turns any failed assertion into a crash artifact.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    if size != 0 && size <= 96 {
        // SAFETY: The nonempty buffer is borrowed only during this callback.
        exercise(unsafe { std::slice::from_raw_parts(data, size) });
    }
    0
}

fn exercise(input: &[u8]) {
    let mut nodes = String::from("mixed-port: 17890\nproxies:\n");
    let mut names = Vec::new();
    let mut rules = String::new();
    for (id, chunk) in input.chunks(3).take(32).enumerate() {
        let flags = chunk[0];
        let port =
            u16::from_be_bytes([*chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)]).max(1);
        let name = format!("node-{id}");
        let transport = match (flags & 1, flags >> 7) {
            (0, _) => "socks5, udp: false",
            (1, 0) => "socks5, udp: true",
            _ if port % 2 == 0 => "anytls, password: test, udp-over-tcp-version: 1",
            _ => "anytls, password: test, udp-over-tcp-version: 2",
        };
        writeln!(
            nodes,
            "  - {{name: {name}, type: {transport}, server: s{id}.example, port: {port}}}"
        )
        .unwrap();
        let target = if flags & 2 == 0 {
            name.as_str()
        } else {
            "pool"
        };
        let predicate = match (flags >> 2) & 15 {
            0 => format!("DOMAIN-SUFFIX,d{port}.example"),
            1 => format!("AND,((NETWORK,tcp),(DST-PORT,{port}))"),
            2 => format!("PROCESS-NAME-REGEX,^app{port}[0-9]{{1,2}}$"),
            3 => format!("IP-CIDR,192.0.2.{id}/32"),
            4 => format!("IP-SUFFIX,2001:db8::{id:x}/{}", port % 129),
            5 => format!("OR,((UID,{port}),(DSCP,{}))", port % 64),
            6 => format!("DOMAIN-WILDCARD,*.d{port}.?xample"),
            7 => format!("SRC-IP-ASN,{port}"),
            8 => format!(r#"URL-REGEX,"^https://d{port}\.example/(a|b),x""#),
            9 => format!(r#"USER-AGENT,"App{port}, (*?""#),
            10 => "HTTP-METHOD,GET/POST".into(),
            11 => "NOT,((SCRIPT,secure))".into(),
            12 => "AND,((SCRIPT,secure),(USER-AGENT,Client*))".into(),
            _ => format!("IP-CIDR,192.0.2.{id}/32"),
        };
        let suffix = if predicate.starts_with("IP-") {
            match flags >> 6 {
                0 => "",
                1 => ",no-resolve",
                2 => ",src,no-resolve",
                _ => ",no-resolve,src",
            }
        } else {
            ""
        };
        writeln!(rules, "    - '{predicate},{target}{suffix}'").unwrap();
        names.push(name);
    }
    let follow = input[0] & 32 != 0;
    let disabled = input[0] & 128 != 0;
    let strategy = match input[0] & 7 {
        0 => "select",
        1 => "fallback",
        2 => "url-test, tolerance: 50",
        3 => "load-balance, strategy: round-robin",
        4 => "load-balance, strategy: consistent-hashing",
        5 => "load-balance, strategy: sticky-sessions",
        6 => "load-balance, strategy: smart",
        _ => "smart",
    };
    let destination = match input.last().unwrap() & 3 {
        0 => "target-rematch-name: checked",
        1 => "target-sub-rule: children",
        2 => "target-sub-rule: children, target-rematch-name: ''",
        _ => "target-rematch-name: checked, target-sub-rule: ''",
    };
    let (filter, providers) = if input[0] & 16 == 0 {
        ("'geosite:private', '+.lan.example'", "")
    } else {
        (
            "'rule-set:private', 'stun.*.example'",
            "rule-providers:\n  private: {type: file, behavior: domain, format: text, path: private.txt}\n",
        )
    };
    let icon = if input[0] & 64 == 0 {
        "'material:public'"
    } else {
        "{source: 'material:public', family: outlined, fill: true, weight: 500, grade: -20, optical-size: 40}"
    };
    let (chain_nodes, chain_group) = if input[0] & 8 == 0 {
        (String::new(), String::new())
    } else {
        let version = if input.last().unwrap() & 8 == 0 { 1 } else { 2 };
        (
            format!(
                concat!(
                    "  - {{name: transit, type: http, server: transit.example, port: 8080}}\n",
                    "  - {{name: exit, type: socks5, server: exit.example, port: 1080, ",
                    "udp-over-tcp: true, udp-over-tcp-version: {version}}}\n",
                ),
                version = version,
            ),
            format!(
                "  - {{name: chain, type: relay, proxies: [transit, exit], disable-udp: {disabled}}}\n"
            ),
        )
    };
    let selector = if providers.is_empty() {
        "geosite:private"
    } else {
        "rule-set:private"
    };
    let source = format!(
        "{nodes}{chain_nodes}  - {{name: reroute, type: rematch, {destination}}}\n\
         proxy-groups:\n  - {{name: pool, type: {strategy}, proxies: [{}], disable-udp: {disabled}, icon: {icon}}}\n\
         {chain_group}wasm-scripts: {{secure: '0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f03020100070b01076d61746368657300000a0a010800200141bb03460b'}}\n\
         dns:\n  nameserver-policy: {{'{selector},+.local.test': '127.0.0.1:5303'}}\n  direct-nameserver: ['127.0.0.1:5301']\n  direct-nameserver-follow-policy: {follow}\n  proxy-server-hosts: {{'s0.example': '2001:db8::7'}}\n  proxy-server-nameserver-policy: {{'+.example': '127.0.0.1:5302'}}\n  fake-ip-filter: [{filter}]\n\
         {providers}sub-rules:\n  children:\n{rules}    - 'MATCH,pool'\nrules:\n  - 'REMATCH-NAME,checked,pool'\n  - 'SUB-RULE,(NETWORK,tcp),children'\n  - 'MATCH,reroute'\n",
        names.join(", ")
    );
    let profile = Config::import_yaml(&source).unwrap();
    let binary = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
    let text = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
    compare(&profile, &binary);
    compare(&profile, &text);
}
