#![cfg(feature = "std")]

use corduit::ffi::{corduit_call, corduit_string_free};
use nextjson::Value;
use std::ffi::{CStr, CString};

static ENGINE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EngineTest {
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl EngineTest {
    fn lock() -> Self {
        Self {
            _guard: ENGINE.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }
}

impl Drop for EngineTest {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = corduit::api::stop_proxy();
        }
    }
}

fn start() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    corduit::api::start_proxy_from_yaml(format!("mixed-port: {port}\nrules: ['MATCH,DIRECT']"))
        .unwrap();
}

fn call(method: &str, args: &Value) -> Result<Value, String> {
    let method = CString::new(method).unwrap();
    let input = CString::new(nextjson::to_string(args).unwrap()).unwrap();
    unsafe {
        let result = corduit_call(method.as_ptr(), input.as_ptr());
        let text = CStr::from_ptr(result.data).to_str().unwrap().to_owned();
        corduit_string_free(result.data);
        if result.code != 0 {
            return Err(text);
        }
        Ok(nextjson::from_str(&text).unwrap())
    }
}

fn guest() -> String {
    let wasm = std::fs::read(
        "scripts/traffic-panel/target/wasm32-unknown-unknown/release/corduit_traffic_panel.wasm",
    )
    .unwrap();
    courierust::courierust_crypto::base64::encode(&wasm)
}

fn corpus() -> Vec<(String, String, String)> {
    std::env::var_os("CORDUIT_CLASH_CORPUS")
        .map(|path| nextjson::from_str(&std::fs::read_to_string(path).unwrap()).unwrap())
        .unwrap_or_default()
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_task_parameters_compile_and_replay_archived_declarations() {
    let rows = corpus();
    let source = "rules: ['MATCH,DIRECT']";
    let schedule = "0 8,17 * * mon-fri";
    for (ids, arguments, expected) in [
        (
            &["sg-29"][..],
            nextjson::json!({"follow_csrfToken":"test-a","follow_cookie":"test-b","cron":schedule}),
            Some("follow_csrfToken=test-a&follow_cookie=test-b"),
        ),
        (
            &["sg-125", "sg-126"][..],
            nextjson::json!({"CRONEXP":schedule, "account":"test-a", "password":"test-b"}),
            Some("[test-a,test-b]"),
        ),
        (
            &["sg-403", "sg-404"][..],
            nextjson::json!({"TimingParameters":schedule}),
            None,
        ),
        (
            &["sg-305"][..],
            nextjson::json!({"UPDATE_INTERVAL":"180"}),
            None,
        ),
    ] {
        for &id in ids {
            let text = &rows.iter().find(|r| r.1 == id).unwrap().2;
            let fields = call("profile_module_arguments", &nextjson::json!({"text":text}))
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            let fields = fields.as_array().unwrap();
            assert_eq!(fields.len(), arguments.as_object().unwrap().len(), "{id}");
            for field in fields {
                let name = field["name"].as_str().unwrap();
                assert!(arguments.get(name).is_some(), "{id}: {name}");
                assert_eq!(field["required"].as_bool(), Some(true));
                assert_eq!(field["has_default"].as_bool(), Some(false));
                let line = field["line"].as_u64().unwrap() as usize;
                assert!(text.lines().nth(line - 1).unwrap().contains(name));
                let kind = match name {
                    "CRONEXP" | "TimingParameters" => "cron",
                    "account" | "password" => "argument",
                    "UPDATE_INTERVAL" => "interval",
                    _ => "text",
                };
                assert_eq!(field["kind"].as_str(), Some(kind), "{id}: {name}");
            }
            assert!(
                call(
                    "profile_copy",
                    &nextjson::json!({"source":source,"text":text,"module":true})
                )
                .is_err(),
                "{id}"
            );
            let imported = call(
                "profile_copy",
                &nextjson::json!({"source":source,"text":text,"module":true,"arguments":arguments}),
            )
            .unwrap_or_else(|e| panic!("{id}: {e}"));
            let tasks = &imported["report"]["tasks"];
            let manifest =
                corduit::engine::module_tasks::TaskManifest::parse(tasks["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(manifest.scripts().len(), 1);
            let job = &manifest.scripts()[0];
            assert_eq!(job.argument.as_deref(), expected);
            if id == "sg-305" {
                assert_eq!(manifest.panels()[0].update_interval, 180);
                assert_eq!(job.kind, "generic");
            } else {
                assert_eq!(job.cronexp.as_deref(), Some(schedule));
            }
            if matches!(id, "sg-403" | "sg-404") {
                assert!(
                    imported["http"]["text"]
                        .as_str()
                        .unwrap()
                        .contains("TF_keys.js")
                );
                assert!(!manifest.text().contains("TF_keys.js"));
            }
        }
    }
}

#[test]
fn dns_panel_abi_refreshes_both_families_and_discards_results_after_restart() {
    use recurse_x::{Message, Name, RData, Record, RrType, qtype::RrClass};
    use std::{net::UdpSocket, time::Duration};

    let _process = EngineTest::lock();
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let open = || {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        corduit::api::start_proxy_from_yaml(format!(
            "mixed-port: {port}\ndns:\n  nameserver: ['{}']\nrules: ['MATCH,DIRECT']",
            upstream.local_addr().unwrap()
        ))
        .unwrap();
    };
    let measure = |flush: bool| {
        call(
            "profile_tasks",
            &nextjson::json!({
                "action":"measure", "kind":"dns", "host":"panel.test", "flush":flush, "timeout_ms":5000
            }),
        )
    };
    let receive = || {
        let mut seen = [false; 2];
        let mut replies = Vec::new();
        for _ in 0..2 {
            let mut buf = [0; 4096];
            let (n, peer) = upstream.recv_from(&mut buf).unwrap();
            let query = Message::parse(&buf[..n]).unwrap();
            let question = query.question().unwrap();
            assert_eq!(question.qname, Name::from_ascii("panel.test").unwrap());
            let mut reply = Message::new(query.id);
            reply.flags.qr = true;
            reply.flags.ra = true;
            reply.flags.rd = query.flags.rd;
            reply.questions.clone_from(&query.questions);
            let (index, rdata) = match question.qtype {
                RrType::A => (0, RData::A([192, 0, 2, 1].into())),
                RrType::AAAA => (1, RData::Aaaa("2001:db8::1".parse().unwrap())),
                other => panic!("unexpected DNS question {other:?}"),
            };
            assert!(!std::mem::replace(&mut seen[index], true));
            reply.answers.push(Record {
                name: question.qname.clone(),
                rr_type: question.qtype,
                class: RrClass::IN,
                ttl: 60,
                rdata,
            });
            replies.push((reply.to_bytes().unwrap(), peer));
        }
        replies
    };
    open();
    std::thread::scope(|scope| {
        for flush in [false, true] {
            let request = scope.spawn(move || measure(flush));
            for (reply, peer) in receive() {
                upstream.send_to(&reply, peer).unwrap();
            }
            let result = request.join().unwrap().unwrap();
            assert_eq!(result["flushed"].as_bool(), Some(flush));
            assert!(result["latency_ms"].as_u64().is_some());
            assert_eq!(measure(false).unwrap()["flushed"].as_bool(), Some(false));
        }
        let old = scope.spawn(|| measure(true));
        let pending = receive();
        assert!(measure(false).unwrap_err().contains("busy"));
        corduit::api::stop_proxy().unwrap();
        open();
        for (reply, peer) in pending {
            upstream.send_to(&reply, peer).unwrap();
        }
        assert!(
            old.join()
                .unwrap()
                .unwrap_err()
                .contains("instance changed")
        );
        let fresh = scope.spawn(|| measure(false));
        for (reply, peer) in receive() {
            upstream.send_to(&reply, peer).unwrap();
        }
        assert!(fresh.join().unwrap().is_ok());
    });
    corduit::api::stop_proxy().unwrap();
}

#[test]
fn clock_events_and_restart_are_local_to_the_engine() {
    let _process = EngineTest::lock();
    let path = "https://a.test/check.js";
    // Identity guest lets the test inspect exactly what crosses the WASM ABI.
    let code = courierust::courierust_crypto::base64::encode(b"\0asm\x01\0\0\0\x01\x0c\x02\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e\x03\x03\x02\0\x01\x05\x03\x01\0\x01\x07\x1e\x03\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01\x0a\x0c\x02\x04\x00\x41\x00\x0b\x05\x00\x20\x01\xad\x0b");
    let text = format!(
        "[Script]\ncheck=type=cron,cronexp='0 8 * * *',wake-system=true,script-path={path}\nnet=type=event,event-name=network-changed,script-path={path}"
    );
    let bind = nextjson::json!({"action":"bind","tag":"jobs","text":text,"wasm":{(path):code}});
    let next = |offset: i32| nextjson::json!({"action":"next","tag":"jobs","name":"check","unix_seconds":0,"offset_minutes":offset});
    let event = |name: &str| nextjson::json!({"action":"run","tag":"jobs","name":"net","trigger":name,"context":{"ipv6":true}});
    let timer = |seconds: u64| nextjson::json!({"action":"run","tag":"jobs","name":"check","trigger":"cron","unix_seconds":seconds,"offset_minutes":-300});
    let tasks = |args: &Value| call("profile_tasks", args);
    assert!(tasks(&bind).is_err());
    start();
    assert_eq!(tasks(&bind).unwrap(), Value::Bool(true));
    for input in [
        &bind,
        &next(0),
        &timer(0),
        &event("network-changed"),
        &nextjson::json!({"action":"measure","kind":"dns","flush":true,"host":"localhost","timeout_ms":3000}),
        &nextjson::json!({"action":"remove","tag":"jobs"}),
    ] {
        assert!(
            corduit::rpc::dispatch("profile_tasks", input)
                .unwrap_err()
                .contains("in-process")
        );
    }
    assert_eq!(tasks(&next(330)).unwrap().as_u64(), Some(9000));
    assert_eq!(tasks(&next(-300)).unwrap().as_u64(), Some(46800));
    assert!(tasks(&timer(46799)).unwrap().is_null());
    let tick = tasks(&timer(46859)).unwrap();
    assert_eq!(tick["output"]["script_path"].as_str(), Some(path));
    assert_eq!(tick["output"]["offset_minutes"].as_i64(), Some(-300));
    assert!(tasks(&timer(46800)).unwrap().is_null());
    assert_eq!(tasks(&next(-300)).unwrap().as_u64(), Some(46800 + 86400));
    let net = event("network-changed");
    let output = tasks(&net).unwrap();
    assert_eq!(output["output"]["event"].as_str(), Some("network-changed"));
    assert_eq!(output["output"]["context"]["ipv6"].as_bool(), Some(true));
    assert_eq!(
        tasks(&event("manual")).unwrap()["output"]["event"].as_str(),
        Some("manually")
    );
    for bad in [
        next(841),
        next(-65536),
        event("notification"),
        event("cron"),
        event("button"),
        nextjson::json!({"action":"measure","kind":"dns","host":"localhost","timeout_ms":5}),
        nextjson::json!({"action":"measure","kind":"speed","mib":5,"offset_minutes":0,"timeout_ms":5}),
        nextjson::json!({"action":"measure","kind":"connectivity","timeout_ms":0}),
        nextjson::json!({"action":"measure","kind":"warp","proxy":"192.0.2.1:80","timeout_ms":10}),
        nextjson::json!({"action":"measure","kind":"warp","proxy":"[::1]:0","timeout_ms":10}),
        nextjson::json!({"action":"measure","kind":"subscription","url":"http://127.0.0.1/","timeout_ms":50,"offset_minutes":0}),
        nextjson::json!({"action":"measure","kind":"subscription","url":"https://user:secret@localhost/","timeout_ms":50,"offset_minutes":0}),
        nextjson::json!({"action":"next","tag":"jobs","name":"check","unix_seconds":0}),
        nextjson::json!({"action":"run","tag":"jobs","name":"net","trigger":"manual","offset_minutes":1}),
    ] {
        assert!(tasks(&bad).is_err());
    }
    std::thread::scope(|scope| {
        let ready = std::sync::Arc::new(std::sync::Barrier::new(2));
        let worker = ready.clone();
        let handle = scope.spawn(move || {
            tasks(&net).unwrap();
            worker.wait();
            for _ in 0..128 {
                if tasks(&net).is_err() {
                    break;
                }
            }
        });
        ready.wait();
        corduit::api::stop_proxy().unwrap();
        handle.join().unwrap();
    });
    assert!(tasks(&next(0)).is_err());
    start();
    assert!(tasks(&next(0)).is_err());
    tasks(&bind).unwrap();
    assert!(!tasks(&timer(46800)).unwrap().is_null());
    corduit::api::stop_proxy().unwrap();
}

#[test]
#[ignore = "requires the compiled traffic-panel wasm32 library"]
fn traffic_panel_uses_real_guest_and_keeps_the_last_verified_snapshot() {
    use corduit::ffi::{corduit_binary_free, corduit_call_binary};
    let _process = EngineTest::lock();
    let encoded = guest();
    let rows = corpus();
    let module = if rows.is_empty() {
        "[Panel]\nTrafficStatistics = script-name=TrafficStatistics, update-interval=1\n[Script]\nTrafficStatistics = type=generic,timeout=10,script-path= https://raw.githubusercontent.com/fishingworld/something/main/PanelScripts/trafficstatistics.js, argument=icon=bonjour&color=#007aff"
    } else {
        rows.iter()
            .find(|row| row.1 == "sg-306")
            .unwrap()
            .2
            .as_str()
    };
    let source = "rules: ['MATCH,DIRECT']";
    let args = nextjson::json!({"source":source, "text":module, "module":true});
    let preview = call("profile_copy", &args).unwrap();
    assert!(preview.get("http").is_none());
    let tasks = &preview["report"]["tasks"];
    let path = tasks["scripts"][0]["path"].as_str().unwrap();
    assert_eq!(
        path,
        "https://raw.githubusercontent.com/fishingworld/something/main/PanelScripts/trafficstatistics.js"
    );
    assert_eq!(tasks["panels"][0]["update_interval"].as_u64(), Some(1));
    start();
    let bind = |code: &str| nextjson::json!({"action":"bind", "tag":"meter", "text":tasks["text"].as_str().unwrap(), "wasm":{(path):code}});
    let install = bind(&encoded);
    assert_eq!(call("profile_tasks", &install).unwrap(), Value::Bool(true));
    let mut run = nextjson::json!({"action":"run", "tag":"meter", "name":"TrafficStatistics", "trigger":"auto-interval", "context":{"interface":{
        "lo0":{},
        "en0":{"in":1536,"out":0,"outCurrentSpeed":1,"inCurrentSpeed":1024,"outMaxSpeed":2048,"inMaxSpeed":1048576},
        "pdp_ip0":{"in":0,"out":1073741824,"outCurrentSpeed":0,"inCurrentSpeed":0,"outMaxSpeed":4,"inMaxSpeed":10}
    }}});
    let wifi = call("profile_tasks", &run).unwrap();
    assert_eq!(wifi["output"]["title"].as_str(), Some("流量统计 | WiFi"));
    assert_eq!(
        wifi["output"]["content"].as_str(),
        Some("流量 ➟ 0B | 1.50 KB\n速度 ➟ 1.00 B/s | 1.00 KB/s\n峰值 ➟ 2.00 KB/s | 1.00 MB/s")
    );
    assert_eq!(wifi["output"]["icon"].as_str(), Some("bonjour"));
    assert_eq!(wifi["output"]["icon-color"].as_str(), Some("#007aff"));
    assert!(wifi["output"].get("state").is_none());
    assert!(wifi["usage"]["fuel"].as_u64().unwrap() > 0);
    eprintln!("TrafficStatistics guest usage {:?}", wifi["usage"]);
    assert!(call("profile_tasks", &run).unwrap()["usage"].is_null());
    *run.get_mut("trigger").unwrap() = "button".into();
    let method = CString::new("profile_tasks").unwrap();
    let input = rustbinary::serialize(&run).unwrap();
    let result = unsafe { corduit_call_binary(method.as_ptr(), input.as_ptr(), input.len()) };
    let data = unsafe { std::slice::from_raw_parts(result.data, result.len) }.to_vec();
    let code = result.code;
    unsafe { corduit_binary_free(result) };
    assert_eq!(code, 0);
    let cell: Value = rustbinary::deserialize(&data).unwrap();
    assert_eq!(
        cell["output"]["title"].as_str(),
        Some("流量统计 | Cellular")
    );
    assert!(
        cell["output"]["content"]
            .as_str()
            .unwrap()
            .starts_with("流量 ➟ 1.00 GB | 0B")
    );
    assert!(call("profile_tasks", &bind("AA==")).is_err());
    let mut broken = run.clone();
    *broken.get_mut("context").unwrap() = nextjson::json!({"interface":{"lo0":{}}});
    assert!(call("profile_tasks", &broken).is_err());
    *broken.get_mut("trigger").unwrap() = "cached".into();
    assert_eq!(
        call("profile_tasks", &broken).unwrap()["output"],
        cell["output"]
    );
    assert_eq!(
        call("profile_tasks", &run).unwrap()["output"],
        wifi["output"]
    );
    let sample = nextjson::json!({"action":"interfaces", "counters":{"lo":{"in":1,"out":1},"wlan0":{"in":1024,"out":1048576}}});
    assert!(corduit::rpc::dispatch("profile_tasks", &sample).is_err());
    let context = call("profile_tasks", &sample).unwrap();
    assert!(context["interface"].get("lo").is_none());
    assert_eq!(
        context["interface"]["wlan0"]["inCurrentSpeed"].as_u64(),
        Some(0)
    );
    *run.get_mut("context").unwrap() = context;
    assert_eq!(
        call("profile_tasks", &run).unwrap()["output"]["content"].as_str(),
        Some("流量 ➟ 1.00 MB | 1.00 KB\n速度 ➟ 0B/s | 0B/s\n峰值 ➟ 0B/s | 0B/s")
    );
    if std::env::var_os("CORDUIT_TEST_INTERFACES").is_some() {
        let os = call("profile_tasks", &nextjson::json!({"action":"interfaces"})).unwrap();
        let count = os["interface"].as_object().unwrap().len();
        assert!(count > 0);
        eprintln!("OS interface sample count {count}");
        *run.get_mut("context").unwrap() = os;
        assert!(
            call("profile_tasks", &run).unwrap()["output"]["title"]
                .as_str()
                .unwrap()
                .starts_with("流量统计 | ")
        );
    }
    let remove = nextjson::json!({"action":"remove","tag":"meter"});
    assert_eq!(call("profile_tasks", &remove).unwrap(), Value::Bool(true));
    assert!(call("profile_tasks", &run).is_err());
    corduit::api::stop_proxy().unwrap();
}

#[test]
#[ignore = "requires the compiled traffic-panel wasm32 library"]
fn network_panels_validate_measurements_and_preserve_cached_results() {
    let _process = EngineTest::lock();
    let code = guest();
    let rows = corpus();
    start();
    let install = |id: &str, name: &str, path: &str, args: &str, overrides: Value| {
        let text = if rows.is_empty() && id == "sg-2" {
            format!(
                "[Panel]\n{name}=title=Edge,icon=lock.icloud.fill,\"icon-color\": \"#f48220\",script-name={name}\n[Script]\n#!PROFILE-VERSION-REQUIRED 10 {name}=type=generic,script-path=https://raw.githubusercontent.com/{path}"
            )
        } else if rows.is_empty() {
            format!(
                "[Panel]\n{name}=script-name={name},update-interval=-1\n[Script]\n{name}=type=generic,script-path=https://raw.githubusercontent.com/{path},argument={args}"
            )
        } else {
            rows.iter().find(|row| row.1 == id).unwrap().2.clone()
        };
        let arguments = if rows.is_empty() {
            nextjson::json!({})
        } else {
            overrides
        };
        let copy = call("profile_copy", &nextjson::json!({"source":"rules: ['MATCH,DIRECT']","module":true,"text":text,"arguments":arguments})).unwrap();
        let jobs = &copy["report"]["tasks"];
        if id == "sg-2" {
            assert_eq!(
                jobs["scripts"][0]["profile_version_required"].as_u64(),
                Some(10)
            );
            if !rows.is_empty() {
                assert_eq!(copy["http"]["actions"].as_u64(), Some(4));
                assert_eq!(copy["http"]["scripts"].as_array().unwrap().len(), 2);
            }
        }
        let url = jobs["scripts"][0]["path"].as_str().unwrap();
        assert_eq!(url, format!("https://raw.githubusercontent.com/{path}"));
        assert_eq!(jobs["panels"][0]["name"].as_str(), Some(name));
        let bind = nextjson::json!({"action":"bind","tag":"network","text":jobs["text"].as_str().unwrap(),"wasm":{(url):code.as_str()}});
        call("profile_tasks", &bind).unwrap();
    };
    let check = |name: &str, context: Value, invalid: Value| {
        let run = |trigger: &str, context: &Value| {
            call(
                "profile_tasks",
                &nextjson::json!({"action":"run","tag":"network","name":name,"trigger":trigger,"context":context}),
            )
        };
        let result = run("button", &context).unwrap();
        eprintln!("{name} guest usage {:?}", result["usage"]);
        assert!(run("button", &invalid).is_err());
        let cached = run("cached", &Value::Null).unwrap();
        assert_eq!(cached["output"], result["output"]);
        assert!(cached["usage"].is_null());
        result["output"].clone()
    };
    install(
        "sg-2",
        "☁ WARP Panel",
        "VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js",
        "",
        nextjson::json!({"title":"Edge"}),
    );
    let warp = check(
        "☁ WARP Panel",
        nextjson::json!({"ipv4":{"ip":"192.0.2.12","loc":"JP","colo":"KIX","warp":"plus"},"ipv6":{"ip":"2001:db8::1","loc":"JP","colo":"KIX","warp":"plus"},"account":{"account_type":"limited","premium_data":2048,"quota":1024}}),
        nextjson::json!({"ipv4":{"ip":"2001:db8::1","loc":"JP","colo":"KIX","warp":"on"}}),
    );
    assert_eq!(warp["title"].as_str(), Some("Edge"));
    assert_eq!(warp["icon-color"].as_str(), Some("#f48220"));
    assert_eq!(
        warp["content"].as_str(),
        Some(
            "IPv4: 192.0.2.12\nIPv6: 2001:db8::1\n托管中心: JP | KIX\n隐私保护: PLUS | 增强\n账户类型: LIMITED | 有限版\n流量信息: 已用 | 剩余 | 总计\n1.000 KB | 1.000 KB | 2.000 KB"
        )
    );
    install(
        "sg-28",
        "FlushDNS",
        "Rabbit-Spec/Surge/Master/Module/Panel/Flush-DNS/Moore/Flush-DNS.js",
        "title=DNS Flush&icon=cube&color=#AFE59A&server=false",
        nextjson::json!({}),
    );
    let dns = check(
        "FlushDNS",
        nextjson::json!({"latency_ms":39,"flushed":true}),
        nextjson::json!({"latency_ms":70,"flushed":false}),
    );
    assert_eq!(dns["title"].as_str(), Some("DNS Flush"));
    assert_eq!(dns["content"].as_str(), Some("DNS延迟: 39ms"));
    install(
        "sg-295",
        "Plan",
        "Rabbit-Spec/Surge/Master/Module/Panel/Sub-info/Moore/Sub-info.js",
        "title=Plan&reset_day=1",
        nextjson::json!({"NAME":"Plan","RESET_Day":"1","URL":"https%3A%2F%2Fa.test%2Fprivate"}),
    );
    let sub = check(
        "Plan",
        nextjson::json!({"unix_seconds":1709136000,"offset_minutes":480,"subscription_userinfo":"upload=0; download=1.5e3; total=1073741824; expire=1709222400"}),
        nextjson::json!({"unix_seconds":0,"offset_minutes":0,"subscription_userinfo":"upload=1;download=0;total=1;total=2"}),
    );
    assert_eq!(sub["title"].as_str(), Some("Plan | 00:00"));
    assert_eq!(
        sub["content"].as_str(),
        Some("用量：1.46 KB | 1.00 GB\n重置：剩余1天\n到期：2024年3月1日")
    );
    install(
        "sg-382",
        "Connectivity_Test",
        "getsomecat/GetSomeCats/Surge/script/ConnectivityTest.js",
        "server=false",
        nextjson::json!({}),
    );
    let latency = check(
        "Connectivity_Test",
        nextjson::json!({"latency_ms":{"Youtube":50,"Google":40,"Baidu":10,"Github":30,"Bilibili":20}}),
        nextjson::json!({"latency_ms":{"Youtube":50}}),
    );
    assert_eq!(latency["icon-color"].as_str(), Some("#FF5A9AF9"));
    let content = latency["content"].as_str().unwrap();
    assert_eq!(content.lines().count(), 5);
    assert!(content.starts_with("Baidu") && content.ends_with("50 ms"));
    install(
        "sg-408",
        "NetSpeed",
        "getsomecat/GetSomeCats/Surge/modules/Panel/Net_Speed/Net_Speed.js",
        "iconmid=hare&colormid=#FFD166&mb=3",
        nextjson::json!({}),
    );
    let speed = check(
        "NetSpeed",
        nextjson::json!({"bytes":3145728,"elapsed_ms":200,"latency_ms":300,"unix_seconds":1,"offset_minutes":-30}),
        nextjson::json!({"bytes":3145727,"elapsed_ms":200,"latency_ms":0,"unix_seconds":1,"offset_minutes":0}),
    );
    assert_eq!(speed["icon"].as_str(), Some("hare"));
    assert_eq!(speed["icon-color"].as_str(), Some("#FFD166"));
    assert_eq!(
        speed["content"].as_str(),
        Some("下行速率: 120 Mbps [15 MB/s]\n测试耗时: 0.2s\n网络延迟: 300 ms\n执行时间: 23:30:01")
    );
    corduit::api::stop_proxy().unwrap();
}

#[test]
#[ignore = "requires the panel WASM and a live 3 MiB Cloudflare download"]
fn live_panel_download_renders_the_measured_bytes() {
    let _process = EngineTest::lock();
    let path = "https://raw.githubusercontent.com/getsomecat/GetSomeCats/Surge/modules/Panel/Net_Speed/Net_Speed.js";
    let text = format!(
        "[Panel]\nNetSpeed=script-name=NetSpeed\n[Script]\nNetSpeed=type=generic,script-path={path},argument=mb=3"
    );
    let code = guest();
    start();
    let tasks = |args: &Value| call("profile_tasks", args);
    tasks(&nextjson::json!({"action":"bind","tag":"speed","text":text,"wasm":{(path):code}}))
        .unwrap();
    let measured = tasks(&nextjson::json!({"action":"measure","kind":"speed","mib":3,"offset_minutes":0,"timeout_ms":30000})).unwrap();
    assert_eq!(measured["bytes"].as_u64(), Some(3145728));
    let result = tasks(&nextjson::json!({"action":"run","tag":"speed","name":"NetSpeed","trigger":"button","context":measured})).unwrap();
    assert!(
        result["output"]["content"]
            .as_str()
            .unwrap()
            .contains(" Mbps")
    );
    corduit::api::stop_proxy().unwrap();
}
