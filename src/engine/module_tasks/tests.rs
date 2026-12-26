use super::*;

// Return the guest's input from address zero, with the original length.
fn echo() -> Vec<u8> {
    b"\0asm\x01\0\0\0\x01\x0c\x02\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e\x03\x03\x02\0\x01\x05\x03\x01\0\x01\x07\x1e\x03\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01\x0a\x0c\x02\x04\x00\x41\x00\x0b\x05\x00\x20\x01\xad\x0b".to_vec()
}

const MIXED: &str = r#"#!arguments=WHEN:"0 8,17 * * mon-fri"
[Panel]
notice = title="Local", content="Top\nNext", style=info
pending = script-name=render,title=Wait,update-interval=-1
[Script]
render=script-path=https://a.test/j.js
news=type=event,event-name=network-changed,script-path=https://a.test/j.js,argument="a,b"
task=type=cron,cronexp="{{{WHEN}}}",wake-system=1,script-path=https://a.test/j.js
http-request ^https://a.test/ script-path=https://a.test/http.js, tag=web
[Rule]
DOMAIN,ads.test,REJECT"#;

#[test]
fn task_arguments_are_scoped_to_typed_slots_and_replayed_once() {
    use crate::engine::http_module::expand_arguments;
    let template = "\u{feff}[Script]\r\njob = type=cron, cronexp={when}, script-path=https://a.test/x.js, argument=\"[{login},{secret}]\"\r\n";
    let args = HashMap::from([
        ("when".to_owned(), "0 8,17 * * mon-fri".to_owned()),
        ("login".to_owned(), "guest".to_owned()),
        ("secret".to_owned(), "test=only".to_owned()),
    ]);
    let input = format!("{template}# {{login}} {{when}}\r\n[Rule]\r\nDOMAIN,{{secret}},REJECT\r\n");
    let expanded = expand_arguments(&input, &args).unwrap();
    assert!(expanded.ends_with("# {login} {when}\r\n[Rule]\r\nDOMAIN,{secret},REJECT\r\n"));
    let expanded = expand_arguments(template, &args).unwrap();
    let manifest = TaskManifest::parse(expanded.trim_start_matches('\u{feff}')).unwrap();
    let registry = TaskRegistry::default();
    registry
        .bind(
            "job",
            manifest,
            &HashMap::from([("https://a.test/x.js".into(), echo())]),
        )
        .unwrap();
    let time = registry.next("job", "job", 0, 0).unwrap().unwrap();
    let output = registry
        .run(
            "job",
            "job",
            Trigger::Cron {
                unix_seconds: time,
                offset_minutes: 0,
            },
            &Value::Null,
        )
        .unwrap()
        .unwrap()
        .output;
    assert_eq!(output["argument"].as_str(), Some("[guest,test=only]"));
    assert_eq!(output["script_path"].as_str(), Some("https://a.test/x.js"));
    for (key, value) in [
        ("when", "0 0 * * *,timeout=10"),
        ("secret", "x\",script-path=other"),
        ("secret", "]"),
        ("secret", "x,y"),
        ("secret", "x\n[Rule]"),
        ("secret", "{login}"),
        ("unknown", "x"),
    ] {
        let mut bad = args.clone();
        bad.insert(key.into(), value.into());
        assert!(expand_arguments(template, &bad).is_err());
    }
    let mut missing = args;
    missing.remove("secret");
    assert!(expand_arguments(template, &missing).is_err());
    let interval = HashMap::from([("seconds".into(), "60".into())]);
    for line in [
        "[Panel]\na = title={{{seconds}}}",
        "[Script]\nx=script-path=https://a.test/{{{seconds}}}",
        "[Rule]\nDOMAIN,{{{seconds}}},DIRECT",
        "[Panel]\nx=script-name=x,update-interval={{{seconds}}}\n[Rule]\nDOMAIN,{{{seconds}}},DIRECT",
    ] {
        assert!(expand_arguments(line, &interval).is_err());
    }
}

#[test]
fn mixed_modules_dispatch_only_reviewed_triggers_and_keep_cache_on_failure() {
    use crate::engine::{Config, ProfileEdits};
    let (batch, web) = ProfileEdits::parse_module(MIXED, &Default::default()).unwrap();
    let web = web.unwrap();
    assert_eq!(web.manifest().scripts, ["https://a.test/http.js"]);
    assert!(!web.manifest().text.contains("cronexp"));
    let (_, report) = batch
        .apply(Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap())
        .unwrap();
    let manifest = report.tasks.unwrap();
    let text = manifest.text().to_owned();
    assert!(!text.contains("http.js"));
    assert!(!text.contains("[Rule]"));
    assert!(!format!("{manifest:?}").contains("a,b"));
    let registry = TaskRegistry::default();
    let wasm = HashMap::from([("https://a.test/j.js".into(), echo())]);
    registry.bind("one", manifest, &wasm).unwrap();
    let run = |name, trigger| registry.run("one", name, trigger, &Value::Null);
    assert_eq!(
        run("notice", Trigger::Panel).unwrap().unwrap().output["content"].as_str(),
        Some("Top\nNext")
    );
    assert!(run("pending", Trigger::Refresh).is_err());
    assert_eq!(
        run("pending", Trigger::Panel).unwrap().unwrap().output["title"].as_str(),
        Some("Wait")
    );
    assert!(run("news", Trigger::Event("notification")).is_err());
    assert!(run("render", Trigger::Event("network-changed")).is_err());
    assert!(
        run(
            "render",
            Trigger::Cron {
                unix_seconds: 0,
                offset_minutes: 0
            }
        )
        .is_err()
    );
    let reply = registry
        .run(
            "one",
            "news",
            Trigger::Event("network-changed"),
            &nextjson::json!({"ipv6":true}),
        )
        .unwrap()
        .unwrap();
    assert_eq!(reply.output["event"].as_str(), Some("network-changed"));
    assert_eq!(reply.output["argument"].as_str(), Some("a,b"));
    assert_eq!(reply.output["context"]["ipv6"].as_bool(), Some(true));
    assert!(reply.usage.unwrap().fuel > 0);
    assert_eq!(
        registry.next("one", "task", 0, 480).unwrap(),
        Some(9 * 3600)
    );
    let tick = |unix_seconds| {
        run(
            "task",
            Trigger::Cron {
                unix_seconds,
                offset_minutes: 480,
            },
        )
        .unwrap()
    };
    let large = nextjson::json!({"text":"a".repeat(MAX_JSON)});
    assert!(
        registry
            .run(
                "one",
                "task",
                Trigger::Cron {
                    unix_seconds: 0,
                    offset_minutes: 480
                },
                &large
            )
            .is_err()
    );
    assert_eq!(
        tick(0).unwrap().output["cronexp"].as_str(),
        Some("0 8,17 * * mon-fri")
    );
    assert!(tick(59).is_none());
    assert!(tick(60).is_none());
    assert!(tick(9 * 3600).is_some());
    assert!(tick(0).is_none());
    assert_eq!(registry.next("one", "task", 0, 480).unwrap(), Some(86400));
    assert!(run("task", Trigger::Manual).unwrap().is_some());
    for bad in [
        HashMap::new(),
        HashMap::from([("https://a.test/j.js".into(), vec![1])]),
    ] {
        assert!(
            registry
                .bind("one", TaskManifest::parse(&text).unwrap(), &bad)
                .is_err()
        );
        assert!(tick(9 * 3600).is_none());
    }
    let other = TaskRegistry::default();
    assert!(other.binding("one").is_err());
    assert!(registry.remove("one"));
    assert!(run("news", Trigger::Manual).is_err());
}

#[test]
fn rejects_unknown_parameters_and_ambiguous_task_manifests() {
    for bad in [
        "[Script]\njob=type=cron,script-path=https://a.test/x",
        "[Script]\njob=type=generic,script-path=file:///secret",
        "[Script]\njob=type=event,event-name=other,script-path=https://a.test/x",
        "[Script]\njob=type=cron,cronexp='60 * * * *',script-path=https://a.test/x",
        "[Script]\njob=script-path=https://a.test/x,requires-body=true",
        "[Script]\njob=script-path=https://a.test/x\njob=script-path=https://a.test/y",
        "[Script]\njob=script-path=https://a.test/x,timeout=0",
        "[Panel]\np=script-name=missing",
        "[Panel]\np=title=x,style=html",
        "[Panel]\np=title=x,icon-color=red",
        "[Panel]\np=title=x,content=y,title=z",
        "[Panel]\np=title=x,\"title\":\"y\"",
        "[Panel]\np=title=x, \"title\": \"y\", icon=star",
        "[Panel]\np=title=x, \"icon-color\": \"#f48220\", icon-color=#123456",
        "[Panel]\np=title=x,\"script-name\":\"y\"",
        "[Script]\n#!PROFILE-VERSION-REQUIRED 11 j=script-path=https://a.test/x",
        "[Script]\n#!PROFILE-VERSION-REQUIRED 10 j=type=cron,cronexp='* * * * *',script-path=https://a.test/x",
        "[Panel]\np=script-name=j\n[Script]\nj=type=event,event-name=notification,script-path=https://a.test/x",
        "[Script]\nhttp-response ^https: script-path=https://a.test/x,tag=oops",
        "[Rule]\nMATCH,DIRECT",
    ] {
        assert!(TaskManifest::parse(bad).is_err(), "{bad}");
    }
    let loon = "[Script]\ngeneric script-path=https://a.test/x, tag=检测\ncron \"*/10 * * * *\" script-path=https://a.test/y, tag=refresh";
    let manifest = TaskManifest::parse(loon).unwrap();
    assert_eq!(manifest.paths().count(), 2);
    assert_eq!(manifest.scripts[0].name, "检测");
    let panel = TaskManifest::parse(
        r##"[Panel]
p=title=Day, night, "icon-color": "#f48220",content="a,\"title\":\"b\"""##,
    )
    .unwrap();
    let initial = &panel.panels()[0].initial;
    assert_eq!(initial["title"].as_str(), Some("Day, night"));
    assert_eq!(initial["content"].as_str(), Some(r#"a,"title":"b""#));
    assert_eq!(initial["icon-color"].as_str(), Some("#f48220"));
}

#[test]
fn bounded_inputs_and_outputs_fail_before_consuming_a_tick() {
    let text = "[Script]\njob=type=cron,cronexp='*/5 * * * * *',script-path=https://a.test/j.js";
    let registry = TaskRegistry::default();
    let wasm = HashMap::from([("https://a.test/j.js".into(), echo())]);
    registry
        .bind("one", TaskManifest::parse(text).unwrap(), &wasm)
        .unwrap();
    let tick = |context: &Value| {
        registry.run(
            "one",
            "job",
            Trigger::Cron {
                unix_seconds: 5,
                offset_minutes: -300,
            },
            context,
        )
    };
    let mut nested = Value::Null;
    for _ in 0..MAX_DEPTH {
        nested = Value::Array(vec![nested]);
    }
    let mut map = nextjson::Map::new();
    map.insert("nested".into(), nested);
    for bad in [
        Value::Bool(true),
        Value::Object(map),
        nextjson::json!({"escaped":"\0".repeat(MAX_JSON/5)}),
    ] {
        assert!(tick(&bad).is_err());
    }
    let reply = tick(&Value::Null).unwrap().unwrap();
    assert_eq!(reply.output["unix_seconds"].as_u64(), Some(5));
    assert_eq!(reply.output["offset_minutes"].as_i64(), Some(-300));
    assert!(tick(&Value::Null).unwrap().is_none());
    assert!(registry.next("one", "job", u64::MAX, 0).is_err());
    assert!(registry.next("one", "job", 0, -841).is_err());
    assert_eq!(
        registry.next("one", "job", 253_402_300_799, 840).unwrap(),
        None
    );
    assert!(decode(r#"{"x":1,"\u0078":2}"#).is_err());
    assert!(decode("{}{}").is_err());
    assert!(decode(&format!("{}{}", "[".repeat(33), "]".repeat(33))).is_err());
}

#[test]
fn simultaneous_wakes_execute_once_and_registry_limits_are_recoverable() {
    let text = "[Script]\njob=type=cron,cronexp='* * * * *',script-path=https://a.test/j.js";
    let registry = TaskRegistry::default();
    let wasm = HashMap::from([("https://a.test/j.js".into(), echo())]);
    let install = |tag: &str| registry.bind(tag, TaskManifest::parse(text).unwrap(), &wasm);
    assert!(
        registry
            .bind("empty", TaskManifest::default(), &HashMap::new())
            .is_err()
    );
    for n in 0..32 {
        install(&n.to_string()).unwrap();
    }
    assert!(install("extra").is_err());
    install("0").unwrap();
    assert!(registry.remove("31"));
    install("extra").unwrap();
    let tick = || {
        registry.run(
            "0",
            "job",
            Trigger::Cron {
                unix_seconds: 1234,
                offset_minutes: 0,
            },
            &Value::Null,
        )
    };
    let permits: Vec<_> = (0..4).map(|_| registry.permit().unwrap()).collect();
    assert!(tick().is_err());
    assert!(install("0").is_err());
    drop(permits);
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    match tick() {
                        Ok(reply) => usize::from(reply.is_some()),
                        Err(e) => {
                            assert!(e.to_string().contains("already running"));
                            0
                        }
                    }
                })
            })
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .sum::<usize>(),
            1
        );
    });
    assert!(tick().unwrap().is_none());
    install("0").unwrap();
    assert!(tick().unwrap().is_some());
}

#[test]
fn identical_code_keeps_distinct_task_inputs_and_path_budgets() {
    let registry = TaskRegistry::default();
    let text = "[Script]\na=script-path=https://a.test/one.js,argument=one\nb=script-path=https://a.test/two.js,argument=two";
    let wasm = HashMap::from([
        ("https://a.test/one.js".into(), echo()),
        ("https://a.test/two.js".into(), echo()),
    ]);
    registry
        .bind("local", TaskManifest::parse(text).unwrap(), &wasm)
        .unwrap();
    let binding = registry.bindings.read()["local"].clone();
    assert!(Arc::ptr_eq(
        &binding.programs["https://a.test/one.js"],
        &binding.programs["https://a.test/two.js"]
    ));
    assert_eq!(binding.code_bytes, 2 * echo().len());
    for (name, argument) in [("a", "one"), ("b", "two")] {
        let result = registry
            .run("local", name, Trigger::Manual, &Value::Null)
            .unwrap()
            .unwrap();
        assert_eq!(result.output["argument"].as_str(), Some(argument));
        assert_eq!(result.output["name"].as_str(), Some(name));
    }
}

#[test]
fn code_budget_counts_unique_paths_and_reclaims_replaced_bindings() {
    let registry = TaskRegistry::default();
    let text = "[Script]\na=script-path=https://a.test/j.js\nb=script-path=https://a.test/j.js";
    let install = |tag, bytes| {
        registry.bind(
            tag,
            TaskManifest::parse(text).unwrap(),
            &HashMap::from([("https://a.test/j.js".into(), bytes)]),
        )
    };
    // A valid custom section fills out the wire size without expanding guest memory.
    let padded = |size: usize| {
        let mut code = echo();
        code.push(0);
        let mut remaining = size - code.len() - 4;
        while remaining > 127 {
            code.push(remaining as u8 | 128);
            remaining >>= 7;
        }
        code.push(remaining as u8);
        code.resize(size, 0);
        code
    };
    let limit = crate::engine::wasm_vm::MAX_MODULE;
    install("first", padded(limit)).unwrap();
    install("second", padded(limit)).unwrap();
    assert!(install("third", echo()).is_err());
    assert!(install("first", padded(limit + 1)).is_err());
    assert!(
        registry
            .run("first", "b", Trigger::Manual, &Value::Null)
            .unwrap()
            .is_some()
    );
    install("first", echo()).unwrap();
    install("third", padded(limit - echo().len())).unwrap();
    assert!(install("first", padded(limit)).is_err());
    assert!(registry.remove("second"));
    install("first", padded(limit)).unwrap();
}
