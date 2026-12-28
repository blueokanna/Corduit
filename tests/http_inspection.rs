#![cfg(feature = "tls-mitm")]

use corduit::ffi::{corduit_call, corduit_string_free};
use nextjson::{Value, json};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

static ENGINE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Stop;
impl Drop for Stop {
    fn drop(&mut self) {
        let _ = corduit::api::stop_proxy();
    }
}

fn call(method: &str, args: Value) -> Result<Value, String> {
    let method = CString::new(method).unwrap();
    let input = CString::new(nextjson::to_string(&args).unwrap()).unwrap();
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

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn response_guest_binding_requires_local_https_body_and_state_authorization() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let code = std::fs::read("scripts/response-filter/target/wasm32-unknown-unknown/release/corduit_response_filter.wasm").unwrap();
    let encoded = courierust::courierust_crypto::base64::encode(&code);
    let script =
        "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Amap/AmapPure.v7.js";
    let module = format!(
        r#"[General]
force-http-engine-hosts = %APPEND% ai.amap.com:443
[Script]
home = type=http-response,pattern=^https?://ai\.amap\.com/v1/ai_rec/home_qs,requires-body=true,script-path={script}
[MITM]
hostname = %APPEND% ai.amap.com"#
    );
    let copy = call(
        "profile_copy",
        json!({"source":"rules: ['MATCH,DIRECT']", "module":true, "text":module}),
    )
    .unwrap();
    let http = &copy["http"];
    assert_eq!(http["scripts"][0].as_str(), Some(script));
    assert!(http.get("allow_state").is_none());
    assert!(http.get("allow_rpc_method").is_none());
    assert!(http.get("rpc_conditions").is_none());
    assert!(http.get("query_conditions").is_none());
    assert!(http.get("apollo_ad_operations").is_none());
    assert!(http.get("response_redirect").is_none());
    assert!(http.get("qx_response_scripts").is_none());
    assert!(http.get("qx_binary_scripts").is_none());
    assert!(http.get("allow_h2").is_none());
    assert!(http.get("script_arguments").is_none());
    assert!(http.get("wasm_aliases").is_none());
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let profile = format!(
        "inbounds: [{{type: mitm, tag: review, listen: 127.0.0.1, port: {}, allowed-hosts: [ai.amap.com]}}]\noutbounds: [{{type: direct, tag: DIRECT}}]\nrules: [{{match: MATCH, action: direct}}]",
        proxy.port()
    );
    corduit::api::start_proxy_from_yaml(profile).unwrap();
    let _stop = Stop;
    let mut wasm = nextjson::Map::new();
    wasm.insert(script.into(), encoded.into());
    let args = |scheme: &str, body: bool, state: Value| json!({"action":"bind", "tag":"review","scheme":scheme,"hosts":["ai.amap.com"],"port":443,"text":http["text"],"wasm":&wasm,"allow_body":body,"allow_state":state});
    let full = args("https", true, true.into());
    let with_argument = |id: &str, value: Value| {
        let mut request = args("https", true, false.into());
        let mut values = nextjson::Map::new();
        values.insert(id.into(), value);
        request
            .as_object_mut()
            .unwrap()
            .insert("script_arguments".into(), Value::Object(values));
        request
    };
    assert_eq!(
        call(
            "profile_http_module",
            with_argument(script, "a=1&b=2".into())
        )
        .unwrap(),
        Value::Bool(true)
    );
    let h2 = |scheme, state, preference: &str, allow: Value| {
        let mut request = args(scheme, true, state);
        let fields = request.as_object_mut().unwrap();
        fields.insert("allow_h2".into(), allow);
        fields.insert("text".into(), format!("{module}\n{preference}").into());
        request
    };
    assert_eq!(
        call(
            "profile_http_module",
            h2("https", false.into(), "", true.into())
        )
        .unwrap(),
        Value::Bool(true)
    );
    let rpc = |scheme, body, access: Value| {
        let mut request = args(scheme, body, false.into());
        request
            .as_object_mut()
            .unwrap()
            .insert("allow_rpc_method".into(), access);
        request
    };
    assert_eq!(
        call("profile_http_module", rpc("https", true, true.into())).unwrap(),
        Value::Bool(true)
    );
    let conditions = |allow: bool, entries: Value| {
        let mut request = rpc("https", true, allow.into());
        request
            .as_object_mut()
            .unwrap()
            .insert("rpc_conditions".into(), entries);
        request
    };
    let valid = json!([{"script":script,"method":"S.Invite","user_agent_prefix":"XC;"},
        {"script":script,"method":"S.Days","empty_env":true}]);
    assert_eq!(
        call("profile_http_module", conditions(true, valid.clone())).unwrap(),
        Value::Bool(true)
    );
    let query = |scheme, body, entries: Value| {
        let mut request = args(scheme, body, false.into());
        request
            .as_object_mut()
            .unwrap()
            .insert("query_conditions".into(), entries);
        request
    };
    let presence = json!([{"script":script,"name":"adcmd"}]);
    let apollo = |scheme, body, entry: Value| {
        let mut request = args(scheme, body, false.into());
        request
            .as_object_mut()
            .unwrap()
            .insert("apollo_ad_operations".into(), entry);
        request
    };
    let operations = json!({"script":script,"names":["HomeAds","TreeAds"]});
    assert_eq!(
        call(
            "profile_http_module",
            apollo("https", true, operations.clone())
        )
        .unwrap(),
        Value::Bool(true)
    );
    for invalid in [
        apollo("http", true, operations.clone()),
        apollo("https", false, operations),
        apollo("https", true, json!({"script":script,"names":[]})),
        apollo(
            "https",
            true,
            json!({"script":"unknown","names":["HomeAds"]}),
        ),
        apollo(
            "https",
            true,
            json!({"script":script,"names":["HomeAds","HomeAds"]}),
        ),
        apollo(
            "https",
            true,
            json!({"script":script,"names":["HomeAds"],"raw":true}),
        ),
    ] {
        assert!(call("profile_http_module", invalid).is_err());
    }
    let redirect = |scheme, body, entry: Value| {
        let mut request = args(scheme, body, false.into());
        request
            .as_object_mut()
            .unwrap()
            .insert("response_redirect".into(), entry);
        request
    };
    let approved =
        json!({"script":script,"origins":["https://links.example","https://news.example:8443"]});
    assert_eq!(
        call(
            "profile_http_module",
            redirect("https", true, approved.clone())
        )
        .unwrap(),
        Value::Bool(true)
    );
    for invalid in [
        redirect("http", true, approved.clone()),
        redirect("https", false, approved),
        redirect(
            "https",
            true,
            json!({"script":"other","origins":["https://links.example"]}),
        ),
        redirect("https", true, json!({"script":script,"origins":[]})),
        redirect(
            "https",
            true,
            json!({"script":script,"origins":["http://links.example"]}),
        ),
        redirect(
            "https",
            true,
            json!({"script":script,"origins":["https://*.example"]}),
        ),
        redirect(
            "https",
            true,
            json!({"script":script,"origins":["https://links.example/path"]}),
        ),
        redirect(
            "https",
            true,
            json!({"script":script,"origins":["https://links.example","https://links.example"]}),
        ),
        redirect(
            "https",
            true,
            json!({"script":script,"origins":["https://links.example"],"raw":true}),
        ),
    ] {
        assert!(call("profile_http_module", invalid).is_err());
    }
    let commands = json!([{"script":script,"name":"cmd","values":["302001","309751"]}]);
    let selected = |scheme, body, entries: Value| {
        let mut request = query(scheme, body, commands.clone());
        let fields = request.as_object_mut().unwrap();
        fields.insert("text".into(), format!("hostname = ai.amap.com\n^https://ai[.]amap[.]com/b url script-response-body https://scripts.example/other.js\n^https://ai[.]amap[.]com/a url script-response-body {script}").into());
        fields.insert("qx_response_scripts".into(), entries);
        request
    };
    assert_eq!(
        call(
            "profile_http_module",
            selected("https", true, json!([script]))
        )
        .unwrap(),
        Value::Bool(true)
    );
    let mut all = selected("https", true, json!([script]));
    all.as_object_mut().unwrap().remove("qx_response_scripts");
    let alias = |id: &str, source: Value| {
        let mut request = all.clone();
        let mut map = nextjson::Map::new();
        map.insert(id.into(), source);
        request
            .as_object_mut()
            .unwrap()
            .insert("wasm_aliases".into(), Value::Object(map));
        request
    };
    let other = "https://scripts.example/other.js";
    assert_eq!(
        call("profile_http_module", alias(other, script.into())).unwrap(),
        Value::Bool(true)
    );
    for bad in [
        alias(other, other.into()),
        alias(other, true.into()),
        alias(other, "unknown".into()),
        alias("unknown", script.into()),
        alias(script, other.into()),
    ] {
        assert!(call("profile_http_module", bad).is_err());
    }
    for invalid in [
        all,
        selected("http", true, json!([script])),
        selected("https", false, json!([script])),
        selected("https", true, json!([script, script])),
        selected("https", true, json!([false])),
        selected("https", true, json!([])),
        selected("https", true, json!(["https://scripts.example/other.js"])),
    ] {
        assert!(call("profile_http_module", invalid).is_err());
    }
    let binary = |scheme, body, entries: Value| {
        let mut request = query(scheme, body, commands.clone());
        let fields = request.as_object_mut().unwrap();
        fields.insert("text".into(), format!("hostname = ai.amap.com\n^https://ai[.]amap[.]com/ url script-response-body {script}").into());
        fields.insert("qx_binary_scripts".into(), entries);
        request
    };
    assert_eq!(
        call(
            "profile_http_module",
            binary("https", true, json!([script]))
        )
        .unwrap(),
        Value::Bool(true)
    );
    for invalid in [
        binary("http", true, json!([script])),
        binary("https", false, json!([script])),
        binary("https", true, json!([script, script])),
        binary("https", true, json!(["unknown"])),
        binary("https", true, json!([false])),
        binary("https", true, json!([])),
    ] {
        assert!(call("profile_http_module", invalid).is_err());
    }
    for entries in [presence.clone(), commands.clone()] {
        assert_eq!(
            call("profile_http_module", query("https", true, entries)).unwrap(),
            Value::Bool(true)
        );
    }
    assert!(
        corduit::rpc::dispatch("profile_http_module", &full)
            .unwrap_err()
            .contains("in-process")
    );
    assert_eq!(
        call("profile_http_module", full).unwrap(),
        Value::Bool(true)
    );
    for invalid in [
        with_argument("https://other.test/script", "a=1".into()),
        with_argument(script, true.into()),
        with_argument(script, "x".repeat(4097).into()),
        with_argument(script, "a=1\nb=2".into()),
        args("http", true, true.into()),
        args("https", false, true.into()),
        args("https", true, "yes".into()),
        rpc("http", true, true.into()),
        rpc("https", false, true.into()),
        rpc("https", true, 1.into()),
        conditions(false, valid),
        query("http", true, presence),
        query("https", false, commands),
        query("https", true, json!([])),
        query(
            "https",
            true,
            json!([{"script":script,"name":"cmd","values":[]}]),
        ),
        query(
            "https",
            true,
            json!([{"script":script,"name":"cmd","values":[1]}]),
        ),
        query(
            "https",
            true,
            json!([{"script":script,"name":"cmd","raw":true}]),
        ),
        query(
            "https",
            true,
            json!([{"script":script,"name":"cmd"},{"script":script,"name":"other"}]),
        ),
        conditions(true, json!([])),
        conditions(
            true,
            json!([{"script":script,"method":"S.X","empty_env":false}]),
        ),
        conditions(
            true,
            json!([{"script":script,"method":"S.X","empty_env":true,"user_agent_prefix":"XC;"}]),
        ),
        conditions(
            true,
            json!([{"script":script,"method":"S.X","empty_env":true,"header":"Cookie"}]),
        ),
        conditions(
            true,
            json!([{"script":"https://other.test/core.js","method":"S.X","empty_env":true}]),
        ),
        conditions(
            true,
            json!([{"script":script,"method":"S.X","empty_env":true},{"script":script,"method":"S.X","empty_env":true}]),
        ),
        h2("http", false.into(), "", true.into()),
        h2("https", true.into(), "", true.into()),
        h2("https", false.into(), "", "true".into()),
        h2("https", false.into(), "h2 = false", true.into()),
        h2("https", false.into(), "h2 = true", false.into()),
    ] {
        assert!(call("profile_http_module", invalid).is_err());
    }
    assert_eq!(
        call(
            "profile_http_module",
            json!({"action":"remove","tag":"review","host":"ai.amap.com"})
        )
        .unwrap(),
        Value::Bool(true)
    );
}

#[test]
fn qx_legacy_name_requires_both_listener_and_https_binding_after_reload() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let name = "api_dq.example.test";
    let profile = |scope: &str| {
        format!(
            "inbounds: [{{type: mitm, tag: review, listen: 127.0.0.1, port: {}{scope}}}]\noutbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]\nrules: [{{match: MATCH, action: reject}}]",
            proxy.port()
        )
    };
    let bind = |scheme: &str, pattern: &str| {
        call(
            "profile_http_module",
            json!({
                "tag":"review", "hosts":[name], "action":"bind", "port":443, "scheme":scheme,
                "text":format!("hostname = {pattern}\n^https:// url reject")
            }),
        )
    };
    let denied = |port| {
        let mut wire = open(proxy);
        write!(
            wire,
            "CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n\r\n"
        )
        .unwrap();
        assert!(read_head(&mut wire).starts_with(b"HTTP/1.1 403"));
    };
    corduit::api::start_proxy_from_yaml(profile(", allowed-hosts: [API_DQ.example.test.]"))
        .unwrap();
    let _stop = Stop;
    denied(443);
    assert!(bind("http", name).is_err());
    assert!(bind("https", "*.example.test").is_err());
    assert!(bind("https", "api_dq.example.test, -*.example.test").is_err());
    assert_eq!(bind("https", name).unwrap(), Value::Bool(true));
    denied(444);
    let mut clear = open(proxy);
    write!(
        clear,
        "GET http://{name}:443/local HTTP/1.1\r\nHost: {name}:443\r\n\r\n"
    )
    .unwrap();
    assert!(read_head(&mut clear).starts_with(b"HTTP/1.1 400"));
    drop(clear);
    // Reload preserves installed bindings. Neither an unrelated list nor
    // removing the list entirely may authorize the surviving binding.
    for scope in [", allowed-hosts: [other.test]", ""] {
        corduit::api::reload_config_from_yaml(profile(scope)).unwrap();
        assert!(bind("https", name).is_err());
        denied(443);
    }
    assert_eq!(
        call(
            "profile_http_module",
            json!({"action":"remove","tag":"review","host":name,"port":443})
        )
        .unwrap(),
        Value::Bool(true)
    );
}

#[test]
fn cleartext_binding_cannot_authorize_app_searches_and_https_requires_review() {
    use corduit::protocol::cert::CertificateAuthority;
    use courierust::courierust_io::{Read as TlsRead, Write as TlsWrite};
    use courierust::courierust_tls::{ClientConfig, RootStore, TlsConnector, TlsVersion};
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let ca = CertificateAuthority::generate("Local review CA").unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let profile = format!(
        "inbounds: [{{type: mitm, tag: review, listen: 127.0.0.1, port: {}, allowed-hosts: [search.test], ca-cert: {}, ca-key: {}}}]\noutbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]\nrules: [{{match: MATCH, action: reject}}]",
        proxy.port(),
        nextjson::to_string(&ca.certificate_pem()).unwrap(),
        nextjson::to_string(&ca.key_pem()).unwrap()
    );
    corduit::api::start_proxy_from_yaml(profile).unwrap();
    let _stop = Stop;
    let text = r#"hostname = search.test
^https://search[.]test/\?q=tb\+([^&]+).+ url 302 taobao://s.taobao.com?q=$1
[General]
force-http-engine-hosts = %APPEND% search.test"#;
    let copy = call(
        "profile_copy",
        json!({"source":"rules: ['MATCH,DIRECT']", "module":true, "text":text}),
    )
    .unwrap();
    assert_eq!(copy["http"]["app_searches"], json!(["taobao"]));
    assert!(copy["http"].get("allow_app_searches").is_none());
    let args =
        json!({"action":"bind","tag":"review","hosts":["search.test"],"text":copy["http"]["text"]});
    let bind = |scheme: &str, values: Value| {
        let mut request = args.clone();
        let fields = request.as_object_mut().unwrap();
        fields.insert("scheme".into(), scheme.into());
        fields.insert("allow_app_searches".into(), values);
        call("profile_http_module", request)
    };
    let mut roots = RootStore::new();
    roots.add_der(ca.certificate_der().to_vec());
    let client = TlsConnector::new(ClientConfig {
        roots,
        verify: true,
        alpn: vec![b"http/1.1".to_vec()],
        now: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        identity: None,
        profile: None,
    });
    let request = |method: &str, query: &str| {
        let mut socket = open(proxy);
        std::io::Write::write_all(
            &mut socket,
            b"CONNECT search.test:443 HTTP/1.1\r\nHost: search.test:443\r\n\r\n",
        )
        .unwrap();
        assert!(read_head(&mut socket).starts_with(b"HTTP/1.1 200"));
        let mut tls = client.connect("search.test", &socket, &socket).unwrap();
        tls.write_all(format!("{method} /?q=tb+{query}&next=ignored HTTP/1.1\r\nHost: search.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut bytes = [0; 2048];
        let mut n = 0;
        while !bytes[..n].windows(4).any(|s| s == b"\r\n\r\n") {
            let len = tls.read(&mut bytes[n..]).unwrap();
            assert!(len > 0);
            n += len;
        }
        String::from_utf8_lossy(&bytes[..n]).to_ascii_lowercase()
    };
    call("profile_http_module", args.clone()).unwrap();
    assert!(request("GET", "rust").starts_with("http/1.1 502"));
    bind("https", json!(["taobao"])).unwrap();
    assert!(bind("http", json!(["taobao"])).is_err());
    for value in [
        json!([]),
        json!(["taobao", "taobao"]),
        json!(["openapp.jdmobile"]),
        json!(true),
    ] {
        assert!(bind("https", value).is_err());
    }
    let reply = request("GET", "tea%26id%3D42");
    assert!(reply.starts_with("http/1.1 302"), "{reply}");
    assert!(reply.contains("location: taobao://s.taobao.com?q=tea%26id%3d42\r\n"));
    assert!(request("HEAD", "rust").starts_with("http/1.1 502"));
    assert!(request("GET", "%0d%0a").starts_with("http/1.1 502"));
    call("profile_http_module", args).unwrap();
    assert!(request("GET", "rust").starts_with("http/1.1 502"));
}

#[test]
fn cleartext_redirects_require_exact_local_authorization_after_capture_expansion() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let profile = format!(
        "inbounds: [{{type: http, tag: review, listen: 127.0.0.1, port: {}, allowed-hosts: [source.test]}}]\noutbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]\nrules: [{{match: MATCH, action: reject}}]",
        addr.port()
    );
    corduit::api::start_proxy_from_yaml(profile).unwrap();
    let _stop = Stop;
    let text = "[General]\nforce-http-engine-hosts = %APPEND% source.test\n[Body Rewrite]\nhttp-request ^http://source[.]test/encoded/ old new\n[URL Rewrite]\n^http://source[.]test/(?:go|encoded)/(.*)$ https://$1 307\n^http://source[.]test/rewrite/(.*)$ https://$1 header";
    let args =
        json!({"action":"bind","tag":"review","scheme":"http","hosts":["source.test"],"text":text});
    let bind = |origins: Value| {
        let mut input = args.clone();
        input
            .as_object_mut()
            .unwrap()
            .insert("redirect_origins".into(), origins);
        call("profile_http_module", input)
    };
    let request = |method: &str, path: &str, body: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        write!(socket, "{method} http://source.test/{path} HTTP/1.1\r\nHost: source.test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut out = String::new();
        socket.read_to_string(&mut out).unwrap();
        out.to_ascii_lowercase()
    };
    let good = "go/other.test/search?q=rust%20lang";
    call("profile_http_module", args.clone()).unwrap();
    assert!(request("GET", good, "").starts_with("http/1.1 502"));
    bind(json!(["https://other.test"])).unwrap();
    for invalid in [
        json!(true),
        json!([]),
        json!([1]),
        json!(["https://*.test"]),
        json!(["https://other.test", "https://other.test"]),
        json!(["https://other.test:443"]),
        json!(["https://user@other.test"]),
        json!(["https://other.test/path"]),
        json!(["https://other.test?query"]),
        json!(["https://127.1"]),
        json!(["https://0x7f000001"]),
        json!(["https://other.test."]),
        json!(["ftp://other.test"]),
    ] {
        assert!(bind(invalid.clone()).is_err(), "{invalid:?}");
    }
    for method in ["GET", "HEAD"] {
        let reply = request(method, good, "");
        assert!(reply.starts_with("http/1.1 307"), "{reply}");
        assert!(reply.contains("location: https://other.test/search?q=rust%20lang\r\n"));
        assert!(reply.contains("referrer-policy: no-referrer\r\n"));
        assert!(reply.contains("cache-control: no-store\r\n"));
    }
    for (method, path, body) in [
        ("POST", good, ""),
        ("GET", good, "payload"),
        ("GET", "go/other.test.evil.test/x", ""),
        ("GET", "go/other.test:444/x", ""),
        ("GET", "go/other.test@evil.test/x", ""),
        ("GET", "go/other.test%2eevil.test/x", ""),
        ("GET", "rewrite/other.test/x", ""),
    ] {
        let reply = request(method, path, body);
        assert!(
            reply.starts_with("http/1.1 502") && !reply.contains("location:"),
            "{method} {path}: {reply}"
        );
    }
    let empty = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast())
        .finish()
        .unwrap();
    for (headers, wire) in [
        (
            format!("Content-Encoding: gzip\r\nContent-Length: {}", empty.len()),
            empty.as_slice(),
        ),
        (
            "Transfer-Encoding: chunked".into(),
            b"3\r\nold\r\n0\r\n\r\n".as_slice(),
        ),
    ] {
        let mut socket = open(addr);
        write!(socket, "GET http://source.test/encoded/other.test/x HTTP/1.1\r\nHost: source.test\r\nConnection: close\r\n{headers}\r\n\r\n").unwrap();
        socket.write_all(wire).unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        assert!(
            reply.starts_with("HTTP/1.1 502") && !reply.to_ascii_lowercase().contains("location:"),
            "{reply}"
        );
    }
    check_h2_redirect_uploads(addr);
    call("profile_http_module", args).unwrap();
    assert!(request("GET", good, "").starts_with("http/1.1 502"));
}

fn check_h2_redirect_uploads(proxy: std::net::SocketAddr) {
    use courierust::courierust_bytes::Bytes;
    use courierust::courierust_h2::connection::{Config, Connection, Event};
    use courierust::courierust_hpack::HeaderField;
    use courierust::courierust_http::{HeaderName, HeaderValue};
    let socket = open(proxy);
    let mut conn = Connection::new(&socket, &socket, Config::default());
    conn.flush().unwrap();
    let fields = [
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "source.test"),
        (":path", "/go/other.test/search?q=rust"),
    ]
    .map(|(key, value)| {
        HeaderField::new(
            HeaderName::from_lowercase(key),
            HeaderValue::from_static(value),
        )
    })
    .into_iter()
    .collect::<Vec<_>>();
    // Both streams omit Content-Length. Only the one ending at HEADERS may
    // redirect. A refused upload must not poison the next stream.
    for upload in [true, false] {
        let id = conn.open_request(Default::default()).unwrap();
        conn.send_headers(id, &fields, !upload).unwrap();
        if upload {
            conn.send_data(id, Bytes::from_static(b"payload"), true)
                .unwrap();
        }
        let mut seen = false;
        let mut done = false;
        while !done {
            conn.poll().unwrap();
            while let Some(event) = conn.next_event() {
                match event {
                    Event::Headers {
                        stream_id,
                        headers,
                        end_stream,
                        ..
                    } => {
                        assert_eq!(stream_id, id);
                        let get = |key| {
                            headers
                                .iter()
                                .find(|h| h.name.as_str() == key)
                                .map(|h| h.value.to_str().unwrap())
                        };
                        assert_eq!(get(":status"), Some(if upload { "502" } else { "307" }));
                        assert_eq!(
                            get("location"),
                            (!upload).then_some("https://other.test/search?q=rust")
                        );
                        seen = true;
                        done = end_stream;
                    }
                    Event::Data {
                        stream_id,
                        end_stream,
                        ..
                    } => {
                        assert_eq!(stream_id, id);
                        done = end_stream;
                    }
                    Event::Rst { .. } | Event::GoAway { .. } | Event::StreamError { .. } => {
                        panic!("{event:?}")
                    }
                    _ => (),
                }
            }
        }
        assert!(seen);
    }
}

#[test]
fn cleartext_proxy_requires_separate_review_and_reauthenticates_each_request() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = origin.local_addr().unwrap();
    let port = addr.port();
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let profile = format!(
        r#"general:
  authentication: [{{username: u, password: p}}]
inbounds: [{{type: mitm, tag: review, listen: 127.0.0.1, port: {}, allowed-hosts: ['127.0.0.1']}}]
outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]
rules:
  - {{match: 'URL-REGEX,^http://127[.]0[.]0[.]1:{port}/new[?]t=1$', action: direct}}
  - {{match: MATCH, action: reject}}"#,
        proxy.port()
    );
    let module = format!(
        r#"[General]
force-http-engine-hosts = %APPEND% 127.0.0.1:{port}, blocked.test
[MITM]
hostname = %APPEND%, 127.0.0.1:{port}
[URL Rewrite]
^http://127[.]0[.]0[.]1:{port}/old http://127.0.0.1:{port}/new header
[Body Rewrite]
http-request ^http://127[.]0[.]0[.]1:{port}/old old revised
http-response-jq ^http://127[.]0[.]0[.]1:{port}/new '.data = [{{item:1, nested:{{ok:true,}},}}]'"#
    );
    let copy = call(
        "profile_copy",
        json!({"source":"rules: ['MATCH,DIRECT']", "module":true, "text":module}),
    )
    .unwrap();
    let manifest = &copy["http"];
    assert_eq!(
        manifest["force_http_hosts"][0]["port"].as_u64(),
        Some(port.into())
    );
    assert_eq!(manifest["force_http_hosts"][1]["port"].as_u64(), Some(80));
    let text = manifest["text"].as_str().unwrap();
    corduit::api::start_proxy_from_yaml(profile).unwrap();
    let _stop = Stop;
    let bind = |scheme: &str, host: &str, port: u16| {
        call(
            "profile_http_module",
            json!({"action":"bind", "tag":"review", "scheme":scheme, "hosts":[host], "port":port, "text":text}),
        )
    };
    let remove = |scheme: &str| {
        call("profile_http_module", json!({"action":"remove", "tag":"review", "scheme":scheme, "host":"127.0.0.1", "port":port})).unwrap()
    };
    let send = |request: &str| {
        let mut client = TcpStream::connect(proxy).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(request.as_bytes()).unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        reply
    };
    let auth = "Proxy-Authorization: Basic dTpw\r\n";
    let head = format!("GET http://{addr}/old HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n");
    bind("https", "127.0.0.1", port).unwrap();
    assert!(send(&head).starts_with("HTTP/1.1 403"));
    assert!(bind("http", "blocked.test", 80).is_err());
    assert!(bind("http", "127.0.0.1", 80).is_err());
    assert!(bind("ftp", "127.0.0.1", port).is_err());
    bind("http", "127.0.0.1", port).unwrap();
    // Neither an unauthorized second host nor a bad replacement can change
    // the live policy for the first host, even when the replacement compiles.
    let replacement = text
        .replace("revised", "wrong")
        .replace("blocked.test", &format!("blocked.test:{port}"));
    for (hosts, source) in [
        (vec!["127.0.0.1", "blocked.test"], replacement),
        (
            vec!["127.0.0.1"],
            text.replace("%APPEND% 127.0.0.1", "%APPEND% -127.0.0.1"),
        ),
        (vec!["127.0.0.1"], format!("{text}\ninvalid")),
    ] {
        assert!(call("profile_http_module", json!({"action":"bind","tag":"review","scheme":"http","hosts":hosts,"port":port,"text":source})).is_err());
    }
    let challenge = send(&head.replace(auth, ""));
    assert!(challenge.starts_with("HTTP/1.1 407"));
    assert!(
        challenge
            .to_ascii_lowercase()
            .contains("proxy-authenticate: basic realm=\"corduit\"")
    );
    assert!(send(&head.replace("http://", "https://")).starts_with("HTTP/1.1 400"));
    assert!(
        send(&head.replace(
            auth,
            &format!("{auth}Connection: Upgrade\r\nUpgrade: h2c\r\n")
        ))
        .starts_with("HTTP/1.1 400")
    );
    assert!(send(&head.replace(&format!("http://{addr}"), "")).starts_with("HTTP/1.1 400"));
    assert!(send(&head.replace("Host: 127.0.0.1", "Host: other.test")).starts_with("HTTP/1.1 400"));
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = String::new();
        stream.read_to_string(&mut request).unwrap();
        assert!(
            request.starts_with("POST /new?t=1 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains(&format!("Host: {addr}\r\n")));
        assert!(!request.to_ascii_lowercase().contains("proxy-authorization"));
        assert!(
            request.ends_with("Content-Length: 7\r\n\r\nrevised"),
            "{request}"
        );
        stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: old\r\n\r\n2\r\n{}\r\n0\r\n\r\n").unwrap();
    });
    let next = head.replace(auth, "");
    let reply = send(&format!(
        "POST http://{addr}/old?t=1 HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: 3\r\n\r\nold{next}"
    ));
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(!reply.to_ascii_lowercase().contains("etag:"));
    assert!(
        reply
            .split_once("HTTP/1.1 407")
            .unwrap()
            .1
            .to_ascii_lowercase()
            .contains("proxy-authenticate: basic realm=\"corduit\"")
    );
    assert!(
        reply.contains("\r\n\r\n{\"data\":[{\"item\":1,\"nested\":{\"ok\":true}}]}HTTP/1.1 407"),
        "{reply}"
    );
    worker.join().unwrap();
    assert_eq!(remove("http"), Value::Bool(true));
    assert!(send(&head).starts_with("HTTP/1.1 403"));
    assert_eq!(remove("http"), Value::Bool(false));
    assert_eq!(remove("https"), Value::Bool(true));
    let excluded = format!("[MITM]\nhostname-disabled = %INSERT% {addr}, blocked.test:{port}");
    let install = |action: &str, hosts: &[&str], port: u16| {
        call(
            "profile_http_module",
            json!({"action":action,"tag":"review","hosts":hosts,"port":port,"text":excluded}),
        )
    };
    let host = ["127.0.0.1"];
    assert!(install("bind", &host, port).is_err());
    assert!(install("tunnel", &host, port - 1).is_err());
    assert!(install("tunnel", &["127.0.0.1", "blocked.test"], port).is_err());
    assert_eq!(remove("https"), Value::Bool(false));
    assert_eq!(install("tunnel", &host, port).unwrap(), Value::Bool(true));
    let connect = format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n");
    assert!(send(&connect.replace(auth, "")).starts_with("HTTP/1.1 407"));
    assert!(send(&connect.replace("127.0.0.1", "blocked.test")).starts_with("HTTP/1.1 403"));
    assert!(
        send(&connect.replace(auth, &format!("{auth}Content-Length: 1\r\n")))
            .starts_with("HTTP/1.1 400")
    );
    // No visible inner URL in the opaque tunnel. The fallback rejection must
    // still win, even though the exclusion and listener both allow this host.
    assert!(send(&connect).starts_with("HTTP/1.1 403"));
    assert_eq!(remove("https"), Value::Bool(true));
}

fn open(addr: std::net::SocketAddr) -> TcpStream {
    let socket = TcpStream::connect_timeout(&addr, Duration::from_secs(4)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    socket
}

fn read_head(client: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() < 1024);
    }
    head
}

fn tunnel_to(proxy: std::net::SocketAddr, addr: std::net::SocketAddr, socks: bool) -> TcpStream {
    let mut client = open(proxy);
    if socks {
        client
            .write_all(&[5, 1, 2, 1, 1, b'u', 1, b'p', 5, 1, 0, 1, 127, 0, 0, 1])
            .unwrap();
        client.write_all(&addr.port().to_be_bytes()).unwrap();
        let mut hello = [0; 14];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(&hello[..8], &[5, 2, 1, 0, 5, 0, 0, 1]);
    } else {
        write!(
            client,
            "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
        )
        .unwrap();
        assert!(read_head(&mut client).starts_with(b"HTTP/1.1 200"));
    }
    client
}

#[track_caller]
fn accept_origin(origin: &TcpListener, request: &str) -> TcpStream {
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let socket = loop {
        match origin.accept() {
            Ok((socket, _)) => break socket,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(e) => panic!("no {request} at origin: {e}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    socket
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn qx_amdc_binary_filter_runs_through_the_local_api_and_http_listener() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let text = &docs.iter().find(|r| r.1 == "qx-275").unwrap().2;
    let copy = call(
        "profile_copy",
        json!({"source":"rules: ['MATCH,DIRECT']", "module":true, "text":text}),
    )
    .unwrap();
    let http = &copy["http"];
    assert!(http.get("qx_http_response").is_none());
    let id = http["scripts"][0].as_str().unwrap();
    assert!(id.ends_with("/amdc.js"));
    let code = std::fs::read("scripts/response-filter/target/wasm32-unknown-unknown/release/corduit_response_filter.wasm").unwrap();
    let mut wasm = nextjson::Map::new();
    wasm.insert(
        id.into(),
        courierust::courierust_crypto::base64::encode(&code).into(),
    );
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let addr = origin.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = format!(
        "inbounds: [{{type: http, tag: web, listen: 127.0.0.1, port: {}, allowed-hosts: ['127.0.0.1']}}]\noutbounds: [{{type: direct, tag: DIRECT}}]\nrules: [{{match: MATCH, action: direct}}]",
        proxy.port()
    );
    corduit::api::start_proxy_from_yaml(config).unwrap();
    let _stop = Stop;
    let bind = |scheme: &str, hosts: Value, body: bool, agents: Value| {
        call(
            "profile_http_module",
            json!({"action":"bind","tag":"web","scheme":scheme,"hosts":hosts,"port":addr.port(),"text":http["text"],"wasm":&wasm,"allow_body":body,"qx_http_response":{"script":id,"user_agent_contains":agents}}),
        )
    };
    let host = json!(["127.0.0.1"]);
    let agents = json!(["AMap", "MovieApp"]);
    bind("http", host.clone(), true, agents.clone()).unwrap();
    for invalid in [
        bind("https", host.clone(), true, agents.clone()),
        bind("http", host.clone(), false, agents.clone()),
        bind(
            "http",
            json!(["127.0.0.1", "other.test"]),
            true,
            agents.clone(),
        ),
        bind("http", json!(["other.test"]), true, agents),
        bind("http", host.clone(), true, json!([])),
        bind("http", host, true, json!(["AMap", "AMap"])),
    ] {
        assert!(invalid.is_err());
    }
    for (agent, path, status, extra, matched) in [
        ("App/AMap/3", "amdc/mobileDispatch", 200, "", true),
        ("amap", "amdc/mobileDispatch", 200, "", false),
        ("MovieApp", "other", 200, "", false),
        (
            "MovieApp",
            "amdc/mobileDispatch",
            403,
            "Content-Encoding: custom\r\n",
            false,
        ),
        (
            "MovieApp",
            "amdc/mobileDispatch",
            206,
            "Content-Range: bytes 0-2/10\r\n",
            false,
        ),
    ] {
        let mut client = open(proxy);
        write!(client,"GET http://{addr}/{path}?x=1 HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: {agent}\r\nConnection: close\r\n\r\n").unwrap();
        let mut server = accept_origin(&origin, "binary filter request");
        let head = String::from_utf8(read_head(&mut server)).unwrap();
        assert!(head.starts_with(&format!("GET /{path}?x=1 ")));
        assert!(head.contains(agent));
        write!(server, "HTTP/1.1 {status} Test\r\nContent-Type: application/octet-stream\r\nETag: keep\r\n{extra}Content-Length: 3\r\nConnection: close\r\n\r\n").unwrap();
        server.write_all(b"\0\xff\x80").unwrap();
        drop(server);
        let head = String::from_utf8(read_head(&mut client))
            .unwrap()
            .to_ascii_lowercase();
        assert!(head.starts_with(&format!("http/1.1 {status} ")), "{head}");
        assert!(head.contains(&extra.to_ascii_lowercase()), "{head}");
        assert_eq!(head.contains("etag: keep"), !matched);
        let mut body = Vec::new();
        client.read_to_end(&mut body).unwrap();
        assert_eq!(
            body,
            if matched {
                &b"ddgksf2013"[..]
            } else {
                b"\0\xff\x80"
            }
        );
    }
}

#[test]
fn cleartext_origin_metadata_compressed_bodies_and_limits() {
    use flate2::{
        Compression,
        write::{GzEncoder, ZlibEncoder},
    };
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let addr = origin.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = format!(
        "inbounds: [{{type: http, tag: web, listen: 127.0.0.1, port: {}}}]\noutbounds: [{{type: direct, tag: DIRECT}}]\nrules: [{{match: MATCH, action: direct}}]",
        proxy.port()
    );
    corduit::api::start_proxy_from_yaml(config).unwrap();
    let _stop = Stop;
    let text = format!(
        "[General]\nforce-http-engine-hosts = %APPEND% {addr}\n[Body Rewrite]\nhttp-request /content$ small revised\nhttp-response /content$ source transformed"
    );
    call("profile_http_module", json!({"action":"bind","tag":"web","scheme":"http","hosts":["127.0.0.1"],"port":addr.port(),"text":text})).unwrap();
    let start = |method: &str, path: &str, coding: &str, body: &[u8]| {
        let mut client = open(proxy);
        write!(client, "{method} http://{addr}/{path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept-Encoding: br\r\n{coding}Content-Length: {}\r\n\r\n", body.len()).unwrap();
        client.write_all(body).unwrap();
        client
    };
    let finish = |mut client: TcpStream| {
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response.to_ascii_lowercase()
    };
    for path in ["content", "untouched"] {
        for length in ["Content-Length: 4000000000\r\n", ""] {
            let client = start("HEAD", path, "", &[]);
            let mut server = accept_origin(&origin, "HEAD request");
            assert!(read_head(&mut server).starts_with(b"HEAD "));
            write!(server, "HTTP/1.1 200 OK\r\n{length}ETag: keep\r\n\r\n").unwrap();
            let reply = finish(client);
            assert!(
                reply.ends_with("\r\n\r\n") && reply.contains("etag: keep\r\n"),
                "{reply}"
            );
            assert_eq!(
                reply.contains("content-length:"),
                !length.is_empty(),
                "{reply}"
            );
            assert!(reply.contains(&length.to_ascii_lowercase()), "{reply}");
        }
    }
    let gzip = |data: &[u8]| {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    };
    for status in [200, 401, 407] {
        let client = start(
            "POST",
            "content",
            "Content-Encoding: gzip\r\n",
            &gzip(b"small"),
        );
        let mut server = accept_origin(&origin, "compressed POST request");
        let mut request = String::new();
        server.read_to_string(&mut request).unwrap();
        let request = request.to_ascii_lowercase();
        assert!(
            request.ends_with("content-length: 7\r\n\r\nrevised"),
            "{request}"
        );
        assert!(
            request.contains("accept-encoding: identity\r\n")
                && !request.contains("content-encoding:")
        );
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(b"source").unwrap();
        let wire = encoder.finish().unwrap();
        write!(server, "HTTP/1.1 {status} Test\r\nContent-Encoding: deflate\r\nETag: stale\r\nWWW-Authenticate: Basic realm=origin\r\nProxy-Authenticate: Basic realm=upstream\r\nContent-Length: {}\r\n\r\n",wire.len()).unwrap();
        server.write_all(&wire).unwrap();
        let reply = finish(client);
        assert!(
            reply.starts_with(&format!("http/1.1 {status} "))
                && reply.ends_with("\r\n\r\ntransformed"),
            "{reply}"
        );
        assert!(
            reply.contains("content-length: 11\r\n")
                && reply.contains("www-authenticate: basic realm=origin\r\n")
        );
        for stale in ["proxy-authenticate:", "content-encoding:", "etag:"] {
            assert!(!reply.contains(stale), "{reply}");
        }
    }
    let excess = vec![b'x'; (1 << 20) + 1];
    assert!(finish(start("POST", "content", "", &excess)).starts_with("http/1.1 413"));
    let oversized = gzip(&excess);
    let coding = "Content-Encoding: gzip\r\n";
    assert!(finish(start("POST", "content", coding, &oversized)).starts_with("http/1.1 413"));
    assert!(finish(start("POST", "content", coding, b"invalid gzip")).starts_with("http/1.1 400"));
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for (headers, payload) in [
        ("Content-Length: 1048577\r\n".into(), &[][..]),
        (
            format!("{coding}Content-Length: {}\r\n", oversized.len()),
            oversized.as_slice(),
        ),
    ] {
        let client = start("GET", "content", "", &[]);
        let mut server = accept_origin(&origin, "response limit probe");
        read_head(&mut server);
        write!(server, "HTTP/1.1 200 OK\r\n{headers}\r\n").unwrap();
        server.write_all(payload).unwrap();
        // Leave the origin open. The declared excess must fail before a body read.
        assert!(finish(client).starts_with("http/1.1 502"));
    }
}

fn local_h2(proxy: std::net::SocketAddr, authority: &str, upgrade: bool) {
    use courierust::courierust_h2::connection::{Config, Connection, Event};
    use courierust::courierust_hpack::HeaderField;
    use courierust::courierust_http::{HeaderName, HeaderValue};
    let mut client = open(proxy);
    if upgrade {
        write!(client, "GET /local HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic dTpw\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n").unwrap();
        assert!(read_head(&mut client).starts_with(b"HTTP/1.1 101"));
    }
    let mut connection = Connection::new(&client, &client, Config::default());
    connection.flush().unwrap();
    for (index, authorized) in [true, false, true].into_iter().enumerate() {
        let mut headers = [
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", authority),
            (":path", "/local"),
            ("proxy-authorization", "Basic dTpw"),
        ]
        .map(|(name, value)| {
            HeaderField::new(
                HeaderName::from_lowercase(name),
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            )
        })
        .to_vec();
        if !authorized {
            headers.pop();
        }
        let id = if upgrade && index == 0 {
            connection.register_upgrade_stream().unwrap();
            1
        } else {
            let id = connection.open_request(Default::default()).unwrap();
            connection.send_headers(id, &headers, true).unwrap();
            id
        };
        let mut data = Vec::new();
        let mut seen = false;
        let mut done = false;
        while !done {
            connection.poll().unwrap();
            while let Some(event) = connection.next_event() {
                match event {
                    Event::Headers {
                        stream_id,
                        headers,
                        end_stream,
                        ..
                    } => {
                        assert_eq!(stream_id, id);
                        assert!(headers.iter().any(|h| h.name.as_str() == ":status"
                            && h.value.as_bytes() == if authorized { b"200" } else { b"407" }));
                        assert!(!headers.iter().any(|h| h.name.as_str() == "connection"));
                        seen = true;
                        done = end_stream;
                    }
                    Event::Data {
                        stream_id,
                        data: chunk,
                        end_stream,
                    } => {
                        assert_eq!(stream_id, id);
                        data.extend_from_slice(&chunk);
                        done = end_stream;
                    }
                    Event::Rst { .. } | Event::GoAway { .. } | Event::StreamError { .. } => {
                        panic!("{event:?}")
                    }
                    _ => (),
                }
            }
        }
        assert!(seen);
        if authorized {
            assert_eq!(data, b"local");
        }
    }
}

#[test]
fn cleartext_mixed_proxy_authenticates_each_protocol_and_pins_both_phases() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = origin.local_addr().unwrap();
    let port = addr.port();
    let proxy = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = format!(
        r#"general:
  authentication: [{{username: u, password: p}}]
inbounds: [{{type: mixed, tag: app, listen: 127.0.0.1, port: {}, allowed-hosts: ['127.0.0.1']}}]
outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]
rules:
  - {{match: 'URL-REGEX,^http://127[.]0[.]0[.]1:{port}/changed$', action: direct}}
  - {{match: MATCH, action: reject}}"#,
        proxy.port()
    );
    corduit::api::start_proxy_from_yaml(config).unwrap();
    let _stop = Stop;
    let module = format!(
        r#"[General]
force-http-engine-hosts = %APPEND% {addr}, other.test:{port}
[rewrite_local]
^http://127[.]0[.]0[.]1:{port}/local$ \r\nUser-Agent: example-agent url-and-header reject
^http://127[.]0[.]0[.]1:{port}/local$ ^POST url-and-header reject-dict
^http://127[.]0[.]0[.]1:{port}/local$ ^GET /other url-and-header reject-array
[URL Rewrite]
^http://127[.]0[.]0[.]1:{port}/before$ /changed header
[Body Rewrite]
http-request /before$ old revised
http-response /changed$ source transformed
[Map Local]
^http://127[.]0[.]0[.]1:{port}/local$ data-type=base64 data=bG9jYWw= status-code=200"#
    );
    let bind = |scheme: &str, host: &str, text: &str| {
        call(
            "profile_http_module",
            json!({"action":"bind","tag":"app","scheme":scheme,"hosts":[host],"port":port,"text":text}),
        )
    };
    let auth = "Proxy-Authorization: Basic dTpw\r\n";
    let send = |mut socket: TcpStream, request: &str| {
        socket.write_all(request.as_bytes()).unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply
    };
    let local = format!(
        "GET http://{addr}/local HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n"
    );
    assert!(send(open(proxy), &local).starts_with("HTTP/1.1 502"));
    assert!(bind("https", "127.0.0.1", &module).is_err());
    assert!(bind("http", "other.test", &module).is_err());
    bind("http", "127.0.0.1", &module).unwrap();
    assert!(send(open(proxy), &local.replace(auth, "")).starts_with("HTTP/1.1 407"));
    assert!(
        send(
            open(proxy),
            &local.replace("Host: 127.0.0.1", "Host: other.test")
        )
        .starts_with("HTTP/1.1 400")
    );
    assert!(send(open(proxy), &local).ends_with("\r\n\r\nlocal"));
    let agent = local.replace("Connection:", "User-Agent: example-agent/2\r\nConnection:");
    let denied = send(open(proxy), &agent);
    assert!(
        denied.starts_with("HTTP/1.1 404") && denied.ends_with("\r\n\r\n"),
        "{denied}"
    );
    assert!(
        send(
            open(proxy),
            &agent.replace("example-agent", "other-example-agent")
        )
        .ends_with("\r\n\r\nlocal")
    );
    assert!(send(open(proxy), &local.replace("GET ", "POST ")).ends_with("\r\n\r\n{}"));
    let head = send(open(proxy), &local.replace("GET ", "HEAD "));
    assert!(
        head.ends_with("\r\n\r\n") && head.to_ascii_lowercase().contains("content-length: 5\r\n"),
        "{head}"
    );
    for upgrade in [false, true] {
        local_h2(proxy, &addr.to_string(), upgrade);
    }
    let tunnel = |socks| tunnel_to(proxy, addr, socks);
    let inner = local
        .replace(&format!("http://{addr}"), "")
        .replace(auth, "");
    for socks in [false, true] {
        assert!(send(tunnel(socks), &inner).ends_with("\r\n\r\nlocal"));
        assert!(
            send(
                tunnel(socks),
                &inner.replace("Connection:", "user-agent: example-agent\r\nConnection:")
            )
            .starts_with("HTTP/1.1 404")
        );
        assert!(
            send(tunnel(socks), &inner.replace("127.0.0.1", "other.test"))
                .starts_with("HTTP/1.1 400")
        );
    }
    origin.set_nonblocking(true).unwrap();
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for (protocol, tunnel_socks) in [
        ("HTTP proxy", None),
        ("HTTP CONNECT", Some(false)),
        ("SOCKS5", Some(true)),
    ] {
        bind("http", "127.0.0.1", &module).unwrap();
        let (mut client, prefix, credentials) = if let Some(socks) = tunnel_socks {
            (tunnel(socks), String::new(), "")
        } else {
            (open(proxy), format!("http://{addr}"), auth)
        };
        // Send the full head together so TCP delayed ACKs between formatted
        // writes do not consume the tunnel's inspection window.
        let request = format!(
            "POST {prefix}/before HTTP/1.1\r\nHost: {addr}\r\n{credentials}Connection: close\r\nContent-Length: 3\r\n\r\nold"
        );
        client.write_all(request.as_bytes()).unwrap();
        let mut socket = accept_origin(&origin, protocol);
        let mut request = String::new();
        socket.read_to_string(&mut request).unwrap();
        assert!(
            request.starts_with("POST /changed HTTP/1.1\r\n"),
            "{protocol}: {request}"
        );
        assert!(
            request.ends_with("Content-Length: 7\r\n\r\nrevised"),
            "{protocol}: {request}"
        );
        assert!(!request.to_ascii_lowercase().contains("proxy-authorization"));
        bind(
            "http",
            "127.0.0.1",
            &module.replace("transformed", "different"),
        )
        .unwrap();
        socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: stale\r\n\r\n6\r\nsource\r\n0\r\n\r\n").unwrap();
        drop(socket);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(
            reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("\r\n\r\ntransformed"),
            "{protocol}: {reply}"
        );
        assert!(!reply.to_ascii_lowercase().contains("etag:"));
    }
    assert_eq!(
        call(
            "profile_http_module",
            json!({"action":"remove","tag":"app","scheme":"http","host":"127.0.0.1","port":port})
        )
        .unwrap(),
        Value::Bool(true)
    );
    assert!(send(open(proxy), &local).starts_with("HTTP/1.1 502"));
}

#[test]
fn cleartext_dedicated_listeners_recheck_scope_on_reload_and_pass_origin_tls() {
    use corduit::protocol::cert::CertificateAuthority;
    use courierust::courierust_io::{BufReader, Write as CourierWrite};
    use courierust::courierust_tls::{
        ClientConfig, RootStore, ServerConfig, TlsAcceptor, TlsConnector, TlsVersion,
    };
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let addr = origin.local_addr().unwrap();
    let port = addr.port();
    let probes = [(); 2].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [http, socks] = probes.map(|s| s.local_addr().unwrap());
    let config = format!(
        r#"general:
  authentication: [{{username: u, password: p}}]
inbounds:
  - {{type: http, tag: web, listen: 127.0.0.1, port: {}, allowed-hosts: ['127.0.0.1']}}
  - {{type: socks5, tag: tcp, listen: 127.0.0.1, port: {}, allowed-hosts: ['127.0.0.1']}}
outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]
rules:
  - {{match: 'HTTP-METHOD,GET', action: reject}}
  - {{match: MATCH, action: direct}}"#,
        http.port(),
        socks.port()
    );
    corduit::api::start_proxy_from_yaml(config.clone()).unwrap();
    let _stop = Stop;
    let module = format!(
        "[General]\nforce-http-engine-hosts = %APPEND% {addr}\n[Map Local]\n/local$ data-type=base64 data=bG9jYWw= status-code=200"
    );
    let bind = |tag: &str| {
        call(
            "profile_http_module",
            json!({"action":"bind","tag":tag,"scheme":"http","hosts":["127.0.0.1"],"port":port,"text":module}),
        )
    };
    let get = |tcp: bool| {
        let mut socket = if tcp {
            tunnel_to(socks, addr, true)
        } else {
            open(http)
        };
        let target = if tcp {
            "/local".into()
        } else {
            format!("http://{addr}/local")
        };
        let auth = if tcp {
            ""
        } else {
            "Proxy-Authorization: Basic dTpw\r\n"
        };
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
        socket.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    bind("tcp").unwrap();
    assert!(get(true).ends_with("\r\n\r\nlocal"));
    assert!(get(false).starts_with("HTTP/1.1 502"));
    bind("web").unwrap();
    assert!(get(false).ends_with("\r\n\r\nlocal"));
    let restricted = config.replace("['127.0.0.1']", "[other.test]");
    corduit::api::reload_config_from_yaml(restricted).unwrap();
    assert!(get(false).starts_with("HTTP/1.1 502"));
    for tag in ["tcp", "web"] {
        assert!(bind(tag).is_err());
    }
    corduit::api::reload_config_from_yaml(config).unwrap();
    for tcp in [true, false] {
        assert!(get(tcp).ends_with("\r\n\r\nlocal"));
    }
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let ca = CertificateAuthority::generate("Origin only").unwrap();
    let identity = ca
        .issue_server("localhost", &["localhost".into()], &[])
        .unwrap()
        .identity;
    let server = TlsAcceptor::new(ServerConfig {
        identity,
        alpn: vec![b"http/1.1".to_vec()],
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        session_ticket_key: None,
        client_auth: None,
    });
    let mut roots = RootStore::new();
    roots.add_der(ca.certificate_der().to_vec());
    let client = TlsConnector::new(ClientConfig {
        roots,
        verify: true,
        alpn: vec![b"http/1.1".to_vec()],
        now: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        identity: None,
        profile: None,
    });
    for (proxy, tcp) in [(http, false), (socks, true)] {
        let raw = tunnel_to(proxy, addr, tcp);
        let request = format!("GET /local HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\norigin";
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let protocol = if tcp {
                    "SOCKS5 TLS"
                } else {
                    "HTTP CONNECT TLS"
                };
                let socket = accept_origin(&origin, protocol);
                let mut tls = server.accept(&socket, &socket).unwrap();
                assert_eq!(
                    BufReader::new(&mut tls, 1024)
                        .read_exact(request.len())
                        .unwrap(),
                    request.as_bytes()
                );
                tls.write_all(response).unwrap();
                tls.flush().unwrap();
            });
            let mut tls = client.connect("localhost", &raw, &raw).unwrap();
            tls.write_all(request.as_bytes()).unwrap();
            tls.flush().unwrap();
            assert_eq!(
                BufReader::new(&mut tls, 1024)
                    .read_exact(response.len())
                    .unwrap(),
                response
            );
            peer.join().unwrap();
        });
    }
}
