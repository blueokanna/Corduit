use super::*;
use corduit::engine::routing::{RouteRequest, Router};
use nextjson::json;

fn call(name: &str, args: &Value) -> Result<Value, String> {
    ffi(name, &nextjson::to_string(args).unwrap())
}

#[test]
fn qx_catalog_options_remain_local_and_survive_selected_import() {
    let filters = "https://rules.invalid/filter, tag=分流, force-policy=reject, require-devices=ID1, ID2, enabled=true, update-interval=-1";
    let rewrite = "https://rules.invalid/local, tag=响应, update-interval=172800, enabled=true";
    let disabled = "https://rules.invalid/disabled, enabled=false";
    let body = format!("[rewrite_remote]\n{rewrite}\n{disabled}\n[filter_remote]\n{filters}");
    let decoded = json!({"filter_remote":[filters],"rewrite_remote":[rewrite,disabled]});
    let text = nextjson::to_string(&decoded).unwrap();
    let link = format!(
        "quantumult-x:///add-resource?remote-resource={}",
        text.replace(' ', "%20")
    );
    let args = json!({"text":body,"qx_options":true});
    let catalog = call("profile_catalog", &args).unwrap();
    assert_eq!(catalog, binary_call("profile_catalog", &args));
    for args in [
        json!({"text":text,"qx_options":true}),
        json!({"url":link,"qx_options":true}),
    ] {
        assert_eq!(catalog, call("profile_catalog", &args).unwrap());
    }
    assert!(parse_catalog(&body).is_err());
    assert!(
        resource_url(&format!(
            r#"quantumult-x://add-resource?remote-resource={{"filter_remote":["{filters}"]}}"#
        ))
        .is_err()
    );
    let rows = catalog.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let rule = &rows[0];
    assert_eq!(rule["require_devices"], json!(["ID1", "ID2"]));
    assert_eq!(rule["name"].as_str(), Some("分流"));
    assert_eq!(rule["force_policy"].as_str(), Some("reject"));
    assert_eq!(rule["update_interval"].as_i64(), Some(-1));
    assert_eq!(rows[1]["update_interval"].as_u64(), Some(172800));
    assert_eq!(rows[2]["update_interval"].as_u64(), Some(86400));
    let text = "host, service.test, direct\nhost-suffix, ads.test, old\nip-cidr,192.0.2.0/24,no-resolve\nuser-agent, App*, reject";
    let request = json!({"source":BASE,"text":text,"qx_resource":rule,"qx_device":"ID2"});
    for copy in [
        call("profile_copy", &request).unwrap(),
        binary_call("profile_copy", &request),
    ] {
        assert_eq!(copy["report"]["forced_rules"].as_u64(), Some(4));
        assert_eq!(copy["report"]["mapped_rules"].as_u64(), Some(0));
        let result = copy["json"].as_str().unwrap();
        assert!(!result.contains("ID2") && !result.contains("rules.invalid"));
        let profile = Config::import_json(result).unwrap();
        let profile = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
        assert!(profile.config.rules[2].no_resolve);
        assert!(
            profile.config.rules[..4]
                .iter()
                .all(|r| r.outbound == "REJECT")
        );
        let router = Router::new(std::sync::Arc::new(profile.config.into())).unwrap();
        for (domain, target) in [
            ("service.test", "REJECT"),
            ("sub.ads.test", "REJECT"),
            ("keep.test", "DIRECT"),
        ] {
            let decision = router.route(&RouteRequest {
                domain: Some(domain),
                ..Default::default()
            });
            assert_eq!(decision.outbound, target);
        }
    }
    let http = "hostname = a.test\n^https://a[.]test/ ^GET url-and-header reject";
    let res = call(
        "profile_copy",
        &json!({"source":BASE,"text":http,"qx_resource":rows[1]}),
    )
    .unwrap();
    assert_eq!(res["http"]["actions"].as_u64(), Some(1));
    for args in [
        json!({"source":BASE,"text":text,"qx_resource":rule}),
        json!({"source":BASE,"text":text,"qx_resource":rule,"qx_device":"id2"}),
        json!({"source":BASE,"text":text,"qx_resource":rule,"qx_device":"ID2","target":"DIRECT"}),
        json!({"source":BASE,"text":text,"qx_resource":rule,"qx_device":"ID1","outbound_map":{"old":"DIRECT"}}),
        json!({"source":BASE,"text":text,"qx_resource":rule,"qx_device":"ID1","module":true}),
        json!({"source":BASE,"text":text,"qx_device":"ID1"}),
        json!({"source":BASE,"text":http,"qx_resource":rows[2]}),
        json!({"source":BASE,"text":http,"qx_resource":rows[1],"module":false}),
        json!({"source":BASE,"text":format!("{http}\n[dns]\naddress=/svc.test/192.0.2.1"),"qx_resource":rows[1]}),
        json!({"source":BASE,"url":"https://other.invalid/","qx_resource":rule,"qx_device":"ID1"}),
        json!({"source":BASE,"text":text,"qx_resource":{"kind":"rule","url":"https://a.test"}}),
    ] {
        assert!(call("profile_copy", &args).is_err(), "{args:?}");
    }
}

#[test]
fn qx_catalog_options_reject_ambiguous_rows_and_limit_devices() {
    let prefix = "[filter_remote]\nhttps://a.test/filter, ";
    for bad in [
        "enabled=1",
        "enabled=true,enabled=false",
        "force-policy=",
        "force-policy=direct, force-policy=proxy",
        "update-interval=9999999999",
        "update-interval=-1,update-interval=-1",
        "require-devices=",
        "require-devices=a,a",
        "require-devices=a,require-devices=b",
        "require-devices=a, b, enabled=true, c",
        "require-devices=a/b",
        "opt-parser=true",
        "inserted-resource=true",
        "enabled=false\nhttps://a.test/filter, enabled=true",
        "force-policy=A\nhttps://a.test/filter, force-policy=B",
    ] {
        assert!(
            parse_qx_catalog(&format!("{prefix}{bad}")).is_err(),
            "{bad}"
        );
    }
    assert!(parse_qx_catalog("[rewrite_remote]\nhttps://a.test/r, force-policy=direct").is_err());
    for n in [64, 65] {
        let ids = (0..n)
            .map(|i| format!("phone-{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(
            parse_qx_catalog(&format!("{prefix}require-devices={ids}")).is_ok(),
            n == 64
        );
    }
    assert!(
        call(
            "profile_catalog",
            &json!({"url":CLASH_MODULE,"qx_options":true})
        )
        .is_err()
    );
}

#[test]
fn qx_catalog_filters_keep_predicates_and_exclude_incompatible_modifiers() {
    let text =
        "host,a.test,direct\nhost-wildcard,*.b.test\nip6-cidr,2001:db8::/32,REJECT,no-resolve";
    let (copy, report) = ProfileEdits::parse_qx_filter(text, Some("REJECT"), None)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    assert_eq!(report.forced_rules, 0);
    assert_eq!(copy.config.rules[0].outbound, "DIRECT");
    assert_eq!(copy.config.rules[1].outbound, "REJECT");
    assert!(copy.config.rules[2].no_resolve);
    for bad in [
        "# empty",
        "[Host]\na.test=192.0.2.2",
        "host,a.test,direct,force-cellular",
        "host,a.test,via-interface=pdp_ip0",
        "host,a.test,force-cellular",
        "host,a.test,REJECT-DROP",
        "ip-cidr,192.0.2.1/32,proxy,no-resolve,no-resolve",
        "host,a.test,",
        "host,a.test,direct,another",
        "host,a.test,no-resolve",
        "final,direct",
        "rule-set,https://a.invalid,old",
        "and,((domain,a.test)),old",
        "^https://a.test/ url reject",
    ] {
        assert!(
            ProfileEdits::parse_qx_filter(bad, None, Some("direct")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn qx_catalog_domain_globs_preserve_labels_and_suffix_boundaries() {
    let text = "DOMAIN-SUFFIX,cas.*.criteo.com,reject\nhost-suffix,util-*.example.org,reject\nhost,img?.test.,REJECT\nhost,exact.test.,reject\nhost-wildcard,*.explicit.test,REJECT";
    let (copy, _) = ProfileEdits::parse_qx_filter(text, None, None)
        .unwrap()
        .apply(Config::import_yaml(BASE).unwrap())
        .unwrap();
    let copy = Config::import_binary(&copy.to_binary().unwrap()).unwrap();
    let router = Router::new(std::sync::Arc::new(copy.config.into())).unwrap();
    for (domain, target) in [
        ("cas.a.criteo.com", "REJECT"),
        ("cdn.CAS.a.criteo.com", "REJECT"),
        ("cdn.CAS.a.criteo.com.", "REJECT"),
        ("notcas.a.criteo.com", "DIRECT"),
        ("cas.a.b.criteo.com", "DIRECT"),
        ("cas.a.criteo.com.evil.test", "DIRECT"),
        ("cdn.util-12.example.org", "REJECT"),
        ("util-12.a.example.org", "DIRECT"),
        ("img1.test", "REJECT"),
        ("img1.test.", "REJECT"),
        ("exact.test", "REJECT"),
        ("exact.test.", "REJECT"),
        ("a.b.explicit.test", "REJECT"),
        ("a.b.explicit.test.evil", "DIRECT"),
        ("cdn.img1.test", "DIRECT"),
        ("img12.test", "DIRECT"),
    ] {
        let result = router.route(&RouteRequest {
            domain: Some(domain),
            ..Default::default()
        });
        assert_eq!(result.outbound, target, "{domain}");
    }
    for pattern in [
        "*",
        ".",
        "*..test",
        "a.test..",
        "*.test..",
        "(x|y)*.test",
        "x[0-9]*.test",
        "x*.test/abc",
    ] {
        let input = format!("host-suffix,{pattern},direct");
        assert!(ProfileEdits::parse_qx_filter(&input, None, Some("REJECT")).is_err());
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_PAGE and CORDUIT_CLASH_CORPUS to the local snapshot"]
fn host_supplied_clash_qx_forced_filter_policies() {
    let read = |key| std::fs::read_to_string(std::env::var_os(key).unwrap()).unwrap();
    let sites = parse_catalog(&read("CORDUIT_CLASH_PAGE")).unwrap();
    let docs: Vec<(String, String, String)> =
        nextjson::from_str(&read("CORDUIT_CLASH_CORPUS")).unwrap();
    let filters = sites
        .iter()
        .filter(|s| s.kind == "rule")
        .map(|s| format!("{}, force-policy=reject", s.url))
        .collect::<Vec<_>>();
    let rows = call(
        "profile_catalog",
        &json!({"text":format!("[filter_remote]\n{}", filters.join("\n")), "qx_options":true}),
    )
    .unwrap();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 17);
    let mut total = 0;
    let mut globs = 0;
    for row in rows {
        let (_, id, text) = docs
            .iter()
            .find(|(url, _, _)| Some(url.as_str()) == row["url"].as_str())
            .unwrap();
        let input = json!({"source":BASE,"text":text,"qx_resource":row});
        let out = call("profile_copy", &input).unwrap_or_else(|e| panic!("{id}: {e}"));
        let copy = Config::import_json(out["json"].as_str().unwrap()).unwrap();
        let n = text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with(['#', ';']) && !s.starts_with("//"))
            .count();
        assert_eq!(
            out["report"]["forced_rules"].as_u64(),
            Some(n as u64),
            "{id}"
        );
        assert_eq!(copy.config.rules.len(), n + 1);
        assert!(
            copy.config.rules[..n]
                .iter()
                .all(|r| r.outbound == "REJECT")
        );
        assert_eq!(copy.config.rules[n].outbound, "DIRECT");
        globs += copy.config.rules[..n]
            .iter()
            .filter(|rule| rule.payload.starts_with("(?:^|[.])"))
            .count();
        total += n;
    }
    assert_eq!(globs, 41);
    assert_eq!(total, 100_052);
    eprintln!("QX force-policy: {} filters, {total} rules", rows.len());
}
