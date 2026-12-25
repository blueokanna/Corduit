//! Compare the file provider with an independently compiled and evaluated SRS.
#![cfg(feature = "std")]

use corduit::engine::rule_provider::{
    RuleMatchInput, RuleProvider, RuleProviderBehavior, RuleProviderConfig, RuleProviderType,
};
use corduit::engine::ruleset::Format;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

fn sing_box(args: &[&OsStr]) -> String {
    let bin = std::env::var_os("CORDUIT_SING_BOX").expect("set CORDUIT_SING_BOX");
    let output = Command::new(bin)
        .args(["--disable-color", "rule-set"])
        .args(args)
        .output()
        .expect("run sing-box rule-set");
    let combined = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    assert!(output.status.success(), "{args:?}: {combined}");
    combined
}

fn compile(path: &Path, version: u8, rules: &str) {
    let source = path.with_extension("json");
    fs::write(
        &source,
        format!(r#"{{"version":{version},"rules":[{rules}]}}"#),
    )
    .unwrap();
    sing_box(&[
        "compile".as_ref(),
        source.as_os_str(),
        "-o".as_ref(),
        path.as_os_str(),
    ]);
    // sing-box can write an earlier version when the fields allow it.
    assert_eq!(&fs::read(path).unwrap()[..4], &[b'S', b'R', b'S', version]);
}

fn provider(path: &Path, format: Option<Format>) -> RuleProvider {
    RuleProvider::new(RuleProviderConfig {
        name: "interop".into(),
        provider_type: RuleProviderType::File,
        behavior: RuleProviderBehavior::Classical,
        format,
        url: None,
        path: Some(path.to_str().unwrap().into()),
        interval: 0,
    })
}

#[test]
#[ignore = "set CORDUIT_SING_BOX to the release pinned in scripts/check_sing_box.py"]
fn sing_box_srs_matches_source_and_preserves_rules_on_unsupported_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.srs");
    let binary = provider(&path, Some(Format::Srs));
    let automatic = provider(&path, None);
    let source = provider(&path.with_extension("json"), None);
    let rules = r#"
        {"domain":["exact.test"],"domain_suffix":["suffix.test",".children.test"]},
        {"ip_cidr":["192.0.2.0/24","2001:db8::/48"]},
        {"type":"logical","mode":"and","rules":[
            {"domain_suffix":["logic.test"]},
            {"domain":["blocked.logic.test"],"invert":true}
        ]},
        {"domain":["mixed.test"],"ip_cidr":["198.51.100.42/32"]}
    "#;
    for version in [1, 2] {
        compile(&path, version, rules);
        for set in [&binary, &automatic, &source] {
            set.load().unwrap();
        }
        for (host, expected) in [
            ("exact.test", true),
            ("www.exact.test", false),
            ("suffix.test", true),
            ("www.suffix.test", true),
            ("notsuffix.test", false),
            ("children.test", false),
            ("www.children.test", true),
            ("blocked.logic.test", false),
            ("allowed.logic.test", true),
            ("192.0.2.0", true),
            ("192.0.2.255", true),
            ("192.0.3.0", false),
            ("2001:db8::1", true),
            ("2001:db8:1::1", false),
            ("mixed.test", true),
            ("198.51.100.42", true),
        ] {
            let output = sing_box(&[
                "match".as_ref(),
                "-f".as_ref(),
                "binary".as_ref(),
                path.as_os_str(),
                host.as_ref(),
            ]);
            assert_eq!(
                output.starts_with("match rules.["),
                expected,
                "{host}: {output}"
            );
            if !expected {
                assert!(output.is_empty(), "unexpected diagnostics: {output}");
            }
            let dst_ip = host.parse().ok();
            let input = RuleMatchInput {
                domain: dst_ip.is_none().then_some(host),
                dst_ip,
                ..Default::default()
            };
            for set in [&binary, &automatic, &source] {
                assert_eq!(
                    set.matches(&input),
                    expected,
                    "v{version} {host} {:?}",
                    set.config()
                );
            }
        }
    }
    for (version, field, value) in [
        (3, "network_type", "wifi"),
        (4, "default_interface_address", "192.0.2.0/24"),
        (5, "package_name_regex", "com[.]example"),
    ] {
        let update = format!(r#"{{"domain":["new.test"]}},{{"{field}":["{value}"]}}"#);
        compile(&path, version, &update);
        for set in [&binary, &automatic] {
            let error = set.load().unwrap_err().to_string();
            assert!(error.contains(field), "{error}");
            for (host, expected) in [("exact.test", true), ("new.test", false)] {
                assert_eq!(
                    set.matches(&RuleMatchInput {
                        domain: Some(host),
                        ..Default::default()
                    }),
                    expected
                );
            }
        }
    }
}
