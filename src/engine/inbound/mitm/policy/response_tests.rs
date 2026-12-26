use super::*;
use crate::engine::ProfileEdits;

mod host_supplied_clash_qx_catalog;

const AMAP: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Amap/AmapPure.v7.js";
const XHS: &str =
    "https://github.com/fmz200/wool_scripts/raw/main/Scripts/xiaohongshu/xiaohongshu.js";
const XIANYU: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v8.js";

fn guest() -> Vec<u8> {
    let path = std::env::var_os("CORDUIT_RESPONSE_WASM").unwrap_or_else(|| {
        "scripts/response-filter/target/wasm32-unknown-unknown/release/corduit_response_filter.wasm".into()
    });
    std::fs::read(path).unwrap()
}

#[test]
#[ignore = "set CORDUIT_RESPONSE_NO_HTML to the --no-default-features response filter WASM"]
fn response_filter_without_html_preserves_html_pages() {
    let path = std::env::var_os("CORDUIT_RESPONSE_NO_HTML").unwrap();
    let program = JsonTransform::compile(&std::fs::read(path).unwrap()).unwrap();
    host_supplied_clash_qx_catalog::check_disabled_html(&program);
}

#[test]
fn inspection_protocol_selection_is_scoped_and_preserves_source_preferences() {
    let scripts = MitmScripts::default();
    let source = "[URL Rewrite]\n^https:// - reject\n[MITM]\nhostname = -private.test:0, *.test:0";
    let bind = |plan| {
        scripts.install_module(
            "mobile",
            &["a.test".into()],
            8443,
            plan,
            &HashMap::new(),
            false,
        )
    };
    let enabled = HttpModule::parse(source).unwrap().with_http2().unwrap();
    assert_eq!(enabled.manifest().h2, None);
    let restored = HttpModule::parse(&enabled.manifest().text).unwrap();
    bind(enabled).unwrap();
    assert!(scripts.offers_h2("mobile", "a.test", 8443));
    assert!(!scripts.offers_h2("mobile", "a.test", 443));
    assert!(!scripts.offers_h2("other", "a.test", 8443));
    assert!(!scripts.offers_h2("mobile", "b.test", 8443));
    bind(restored).unwrap();
    assert!(!scripts.offers_h2("mobile", "a.test", 8443));
    for bad in [
        "h2 = auto",
        "h2 = 2",
        "h2=true\nh2=false",
        "h2=false\nH2=false",
        "tcp-connection=auto",
        "tcp-connection=true\nTCP-Connection=false",
    ] {
        assert!(HttpModule::parse(&format!("{source}\n{bad}")).is_err());
    }
    let off = HttpModule::parse(&format!("{source}\nh2=false")).unwrap();
    assert_eq!(off.manifest().h2, Some(false));
    assert!(off.with_http2().is_err());
    let on = HttpModule::parse(&format!("{source}\nh2=true")).unwrap();
    assert!(!on.permits("private.test", 8443));
    assert!(bind(on.with_response_state()).is_err());
    for scope in [
        "",
        "hostname = %INSERT% -a.test",
        "hostname-disabled = %INSERT% a.test",
    ] {
        assert!(HttpModule::parse(&format!("[MITM]\n{scope}\nh2 = true")).is_err());
        assert!(HttpModule::parse(&format!("[MITM]\n{scope}\ntcp-connection = true")).is_err());
    }
    let tcp = format!("{source}\ntcp-connection=true\nh2=true");
    assert!(!scripts.tcp_port("mobile", 8443));
    for _ in 0..2 {
        bind(HttpModule::parse(&tcp).unwrap()).unwrap();
        assert!(scripts.tcp_port("mobile", 8443));
        assert_eq!(scripts.tcp_protocols("mobile", "a.test", 8443), Some(true));
        assert_eq!(scripts.tcp_protocols("mobile", "b.test", 8443), None);
    }
    bind(HttpModule::parse(source).unwrap()).unwrap();
    assert!(!scripts.tcp_port("mobile", 8443));
    bind(HttpModule::parse(&tcp).unwrap()).unwrap();
    assert!(scripts.remove("mobile", "a.test", 8443));
    assert!(!scripts.tcp_port("mobile", 8443));
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_fenbi_returns_literal_text_and_filters_json_separately() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    for id in ["sg-365", "sg-366"] {
        let source = &rows.iter().find(|r| r.1 == id).unwrap().2;
        let raw = source
            .lines()
            .nth(39)
            .unwrap()
            .split_once(" data=\"")
            .unwrap()
            .1
            .split_once("\" status-code=")
            .unwrap()
            .0;
        assert!(nextjson::from_str::<nextjson::Value>(raw).is_err());
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        assert_eq!(plan.manifest().actions, 16);
        let scripts = MitmScripts::default();
        scripts
            .install_module(
                "mobile",
                &[
                    "keapi.fenbi.com".into(),
                    "hera-webapp.fenbi.com".into(),
                    "ke.fenbi.com".into(),
                ],
                443,
                plan,
                &HashMap::new(),
                false,
            )
            .unwrap();
        let mut session = ResponseSession::default();
        for (kind, expected) in [(1, raw), (2, "{}")] {
            let path = format!(
                "/app/iphone/position_resource/get_home_banners?position_resource_type={kind}"
            );
            let mut ex = exchange(&scripts, "keapi.fenbi.com", &path, &mut session);
            let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
            assert_eq!(reply.code, StatusCode::OK);
            assert_eq!(reply.body.as_ref(), expected.as_bytes());
            assert!(
                reply
                    .fields
                    .iter()
                    .any(|(n, v)| n.as_str() == "content-type"
                        && v.as_bytes() == b"application/json")
            );
        }
        assert_eq!(
            response(
                &scripts,
                "hera-webapp.fenbi.com",
                "/iphone/recommend/info?a=1",
                &mut session,
                r#"{"data":{"rollingBanner":[1],"id":9}}"#
            ),
            r#"{"data":{"id":9}}"#
        );
        assert_eq!(
            response(
                &scripts,
                "ke.fenbi.com",
                "/ipad/v3/apps/config?a=1",
                &mut session,
                r#"{"data":{"bottomIconInfos":{"position":{"iconDefaultUrl":1,"iconSelectedUrl":2,"nightModeIconDefaultUrl":3,"nightModeIconSelectedUrl":4,"id":5}}}}"#
            ),
            r#"{"data":{"bottomIconInfos":{"position":{"id":5}}}}"#
        );
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_dualsubs_restores_tcp_scope_and_dispatches_the_subtitle_script() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    for (id, host, path, script) in [
        (
            "sg-501",
            "a.oca.nflxvideo.net",
            "/?o=1&v=2&e=3&t=ok",
            "Translate.response.bundle.js",
        ),
        (
            "sg-503",
            "hls.itunes.apple.com",
            "/WebObjects/MZPlay.woa/hls/playlist.m3u8",
            "Manifest.response.bundle.js",
        ),
    ] {
        let source = &rows.iter().find(|r| r.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        assert!(plan.manifest().tcp_connection);
        // The Apple script pattern also covers play.itunes.apple.com, but
        // the source only authorizes hls.itunes.apple.com for this URL.
        assert!(!plan.permits("play.itunes.apple.com", 443));
        assert!(plan.permits(host, 443), "{id}");
        assert!(!plan.permits(host, 8443));
        let wasm = plan
            .manifest()
            .scripts
            .iter()
            .map(|url| {
                let output = if url.ends_with(script) {
                    r#"{"action":"forward","body":"reviewed"}"#
                } else {
                    "invalid"
                };
                (url.clone(), tests::fixture("invalid", output))
            })
            .collect();
        let scripts = MitmScripts::default();
        scripts
            .install_module("mobile", &[host.into()], 443, plan, &wasm, true)
            .unwrap();
        assert_eq!(scripts.tcp_protocols("mobile", host, 443), Some(false));
        let mut session = ResponseSession::default();
        assert_eq!(
            response(&scripts, host, path, &mut session, "input"),
            "reviewed"
        );
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_bilibili_h2_selects_the_binary_handler_and_local_rules() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let host = "grpc.biliapi.net";
    for id in ["sg-159", "sg-160", "sg-496"] {
        let source = &rows.iter().find(|r| r.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = plan.unwrap();
        let plan = HttpModule::parse(&plan.manifest().text).unwrap();
        let mut hosts = vec![host.to_owned()];
        let plan = if id == "sg-496" {
            assert_eq!(plan.manifest().h2, Some(true));
            assert_eq!(plan.manifest().actions, 22);
            assert_eq!(plan.manifest().scripts.len(), 2);
            hosts.push("api.bilibili.com".into());
            hosts.push("manga.bilibili.com".into());
            plan
        } else {
            assert_eq!(plan.manifest().h2, None);
            plan.with_http2().unwrap()
        };
        let wasm = plan
            .manifest()
            .scripts
            .iter()
            .map(|url| {
                (
                    url.clone(),
                    tests::fixture(
                        "invalid",
                        r#"{"action":"forward","body_base64":"AAAAAAH/"}"#,
                    ),
                )
            })
            .collect();
        let scripts = MitmScripts::default();
        scripts
            .install_module("mobile", &hosts, 443, plan, &wasm, true)
            .unwrap();
        let mut session = ResponseSession::default();
        let mut ex = exchange(
            &scripts,
            host,
            "/bilibili.community.service.dm.v1.DM/DmView",
            &mut session,
        );
        assert!(ex.accepts_h2() && ex.needs_body(true), "{id}");
        let mut data = vec![0, 0, 0, 0, 1, 0x80];
        assert!(ex.process(&mut HeaderMap::new(), None, None).is_none());
        assert!(
            ex.process(&mut HeaderMap::new(), Some(StatusCode::OK), Some(&mut data))
                .is_none()
        );
        assert_eq!(data, [0, 0, 0, 0, 1, 255]);
        if id == "sg-496" {
            let mut ex = exchange(
                &scripts,
                "manga.bilibili.com",
                "/twirp/comic.v1.Comic/Flash",
                &mut session,
            );
            let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
            assert_eq!(reply.body.as_ref(), b"{}");
            let result = response(
                &scripts,
                "api.bilibili.com",
                "/pgc/view/v2/app/season?id=3",
                &mut session,
                r#"{"data":{"payment":1,"id":3}}"#,
            );
            assert_eq!(result, r#"{"data":{"id":3}}"#);
        }
    }
}

#[test]
fn rpc_method_is_one_bounded_ascii_service_and_operation() {
    let mut headers = HeaderMap::new();
    assert!(rpc_method(&headers).is_none());
    let name = HeaderName::from_static("methodname");
    for invalid in [
        "",
        "A.",
        ".B",
        "Single",
        "A.B.C",
        "A, B.C",
        "0a.B",
        "A.b c",
        "A.b/q",
        &format!("S.{}", "b".repeat(127)),
    ] {
        headers.insert(
            name.clone(),
            HeaderValue::from_bytes(invalid.as_bytes()).unwrap(),
        );
        assert!(rpc_method(&headers).is_none(), "{invalid}");
    }
    headers.insert(name.clone(), HeaderValue::from_static("Service_2.Process"));
    assert_eq!(rpc_method(&headers), Some("Service_2.Process"));
    headers.append(name, HeaderValue::from_static("Service_2.Process"));
    assert!(rpc_method(&headers).is_none());
}

#[test]
fn query_conditions_are_binding_local_literal_and_scoped_to_a_response_script() {
    let parse = || {
        HttpModule::parse(r#"[Script]
plain = type=http-request,pattern=^https://a\.test/,script-path=https://a.test/request.js
text = type=http-response,pattern=^https://a\.test/,requires-body=true,script-path=https://a.test/text.js
bytes = type=http-response,pattern=^https://a\.test/,requires-body=true,binary-body-mode=true,script-path=https://a.test/bytes.js
[MITM]
hostname = a.test"#).unwrap()
    };
    const TEXT: &str = "https://a.test/text.js";
    const BINARY: &str = "https://a.test/bytes.js";
    for name in ["", "k=", "x&t", "\r", "汉", &"x".repeat(65)] {
        assert!(parse().with_query_condition(TEXT, name, &[]).is_err());
        assert!(parse().with_query_condition(TEXT, "k", &[name]).is_err());
    }
    assert!(
        parse()
            .with_query_condition(TEXT, "k", &["x", "x"])
            .is_err()
    );
    for id in ["https://a.test/request.js", "https://other.test/text.js"] {
        assert!(parse().with_query_condition(id, "k", &[]).is_err());
    }
    let plan = parse()
        .with_query_condition(TEXT, "adcmd", &[])
        .unwrap()
        .with_query_condition(BINARY, "cmd", &["302001", "309751"])
        .unwrap();
    assert!(
        !HttpModule::parse(&plan.manifest().text)
            .unwrap()
            .has_query_conditions()
    );
    let path = "/p?cmd=302001&adcmd=private&secret=abc";
    assert_eq!(plan.query_match(0, path), None);
    assert_eq!(plan.query_match(1, path), Some(("adcmd", None)));
    assert_eq!(plan.query_match(2, path), Some(("cmd", Some("302001"))));
    for path in [
        "/p",
        "/p?cmd=",
        "/p?cmd=302001&cmd",
        "/p?cmd=302001&cmd=302001",
        "/p?cmd=302001&cmd=309751",
        "/p?xcmd=302001",
        "/p?cmd=%3302001",
        "/p?cmd=302001x",
        "/p?cmd=302001=x",
    ] {
        assert_eq!(plan.query_match(2, path), None, "{path}");
    }
    assert!(plan.with_query_condition(BINARY, "other", &[]).is_err());
}

#[test]
fn wasm_aliases_must_point_to_explicit_declared_programs() {
    let ids = [
        "https://a.test/1.js",
        "https://a.test/2.js",
        "https://a.test/3.js",
    ];
    let mut source = String::from("hostname = a.test\n");
    for (i, id) in ids.iter().enumerate() {
        source.push_str(&format!(
            "^https://a[.]test/{i} url script-response-body {id}\n"
        ));
    }
    let parse = || HttpModule::parse(&source).unwrap();
    for (a, b) in [(ids[0], ids[0]), (ids[0], "missing"), ("missing", ids[0])] {
        assert!(parse().with_wasm_alias(a, b).is_err());
    }
    let alias = || parse().with_wasm_alias(ids[0], ids[1]).unwrap();
    for (a, b) in [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0)] {
        assert!(alias().with_wasm_alias(ids[a], ids[b]).is_err());
    }
    let shared = || alias().with_wasm_alias(ids[2], ids[1]).unwrap();
    assert_eq!(shared().wasm_inputs().collect::<Vec<_>>(), [(1, ids[1])]);
    let scripts = MitmScripts::default();
    let bind =
        |map| scripts.install_module("mobile", &["a.test".into()], 443, shared(), &map, true);
    let wasm = || tests::fixture("{}", r#"{"action":"forward"}"#);
    assert!(bind(HashMap::from([(ids[0].to_owned(), wasm())])).is_err());
    assert!(
        bind(HashMap::from([
            (ids[1].to_owned(), wasm()),
            (ids[2].to_owned(), wasm())
        ]))
        .is_err()
    );
    assert!(bind(HashMap::from([(ids[1].to_owned(), wasm())])).is_ok());
}

#[test]
fn wasm_aliases_keep_independent_arguments_state_and_binary_requirements() {
    const A: &str = "https://a.test/a.js";
    const B: &str = "https://a.test/b.js";
    let plan = || {
        HttpModule::parse(
            r#"hostname = a.test
^https://a[.]test/a url script-response-body https://a.test/a.js
^https://a[.]test/b url script-response-body https://a.test/b.js"#,
        )
        .unwrap()
        .with_wasm_alias(B, A)
        .unwrap()
    };
    let scripts = MitmScripts::default();
    let bind = |plan, bytes, allow_body| {
        scripts.install_module(
            "mobile",
            &["a.test".into()],
            443,
            plan,
            &HashMap::from([(A.to_owned(), bytes)]),
            allow_body,
        )
    };
    let tagged = || {
        tests::fixture_on(
            *b"argB",
            r#"{"action":"forward","body":"A"}"#,
            r#"{"action":"forward","body":"B"}"#,
        )
    };
    bind(
        plan()
            .with_script_argument(A, "argA")
            .unwrap()
            .with_script_argument(B, "argB")
            .unwrap(),
        tagged(),
        true,
    )
    .unwrap();
    assert!(bind(plan(), tagged(), false).is_err());
    assert!(bind(plan().with_qx_binary_response(B).unwrap(), tagged(), true).is_err());
    let mut session = ResponseSession::default();
    for (path, expected) in [("/a", "A"), ("/b", "B")] {
        assert_eq!(
            response(&scripts, "a.test", path, &mut session, "raw"),
            expected
        );
    }
    let stateful = || {
        tests::fixture_on(
            *b"memo",
            r#"{"action":"forward","body":"cold","state":"memo"}"#,
            r#"{"action":"forward","body":"warm"}"#,
        )
    };
    bind(plan().with_response_state(), stateful(), true).unwrap();
    for (path, expected) in [
        ("/a", "cold"),
        ("/b", "cold"),
        ("/b", "warm"),
        ("/a", "warm"),
    ] {
        assert_eq!(
            response(&scripts, "a.test", path, &mut session, "raw"),
            expected
        );
    }
    bind(plan().with_response_state(), stateful(), true).unwrap();
    assert_eq!(
        response(&scripts, "a.test", "/b", &mut session, "raw"),
        "cold"
    );
}

#[test]
fn response_redirect_requires_matching_script_origin_and_unmodified_get() {
    const ID: &str = "https://a.test/a.js";
    const DEST: &str = "https://destination.test";
    let source = r#"hostname = a.test
^https://a[.]test/go url script-response-body https://a.test/a.js
^https://a[.]test/other url script-response-body https://a.test/b.js
^https://a[.]test/edit url 302 https://destination.test/
^https://a[.]test/swap url 307 https://destination.test/"#;
    let parse = || HttpModule::parse(source).unwrap();
    let approved = || parse().with_response_redirect(ID, &[DEST]).unwrap();
    for bad in [
        "https://127.1",
        "https://0x7f000001",
        "https://*.test",
        "https://a.test#x",
        "https://a.test/path",
        "https://a.test@destination.test",
        "http://a.test",
    ] {
        assert!(parse().with_response_redirect(ID, &[bad]).is_err(), "{bad}");
    }
    assert!(parse().with_response_redirect(ID, &[DEST, DEST]).is_err());
    assert!(approved().with_response_redirect(ID, &[DEST]).is_err());
    assert!(approved().with_qx_binary_response(ID).is_err());
    assert!(
        parse()
            .with_qx_binary_response(ID)
            .unwrap()
            .with_response_redirect(ID, &[DEST])
            .is_err()
    );
    assert!(
        HttpModule::parse(&approved().manifest().text)
            .unwrap()
            .response_redirect_script()
            .is_none()
    );
    let run =
        |plan: HttpModule, path: &str, method: &Method, location: &str, upload: bool, status| {
            let scripts = MitmScripts::default();
            let decision =
                nextjson::to_string(&nextjson::json!({"action":"redirect","location":location}))
                    .unwrap();
            let programs = plan
                .manifest()
                .scripts
                .iter()
                .map(|id| (id.clone(), tests::fixture(&decision, &decision)))
                .collect();
            scripts
                .install_module("mobile", &["a.test".into()], 443, plan, &programs, true)
                .unwrap();
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, "a.test", path, &mut session);
            ex.method = method;
            ex.select();
            assert!(
                ex.process_message(&mut HeaderMap::new(), None, None, upload)
                    .is_none()
            );
            let mut bytes = b"original".to_vec();
            let reply = ex.process(&mut HeaderMap::new(), Some(status), Some(&mut bytes));
            assert_eq!(bytes, b"original");
            reply.map(|r| r.code)
        };
    let url = "https://destination.test/next";
    let ok = StatusCode::OK;
    let denied = Some(StatusCode::BAD_GATEWAY);
    assert_eq!(
        run(approved(), "/go", &Method::GET, url, false, ok),
        Some(StatusCode::FOUND)
    );
    for location in [
        "https://destination.test.attacker.test/",
        "https://destination.test:443/",
        "https://destination.test@evil.test/",
        "https://destination.test?x=/",
        "https://destination.test",
    ] {
        assert_eq!(
            run(approved(), "/go", &Method::GET, location, false, ok),
            None
        );
    }
    for location in [
        "https://destination.test/\r\nx: y",
        "http://destination.test/",
        "https://destination.test/\\x",
    ] {
        assert_eq!(
            run(approved(), "/go", &Method::GET, location, false, ok),
            denied
        );
    }
    assert_eq!(
        run(
            parse().with_redirect_origins(&[DEST]).unwrap(),
            "/go",
            &Method::GET,
            url,
            false,
            ok
        ),
        denied
    );
    assert_eq!(
        run(approved(), "/other", &Method::GET, url, false, ok),
        denied
    );
    assert_eq!(
        run(approved(), "/go", &Method::POST, url, false, ok),
        denied
    );
    assert_eq!(run(approved(), "/go", &Method::GET, url, true, ok), denied);
    assert_eq!(
        run(
            approved(),
            "/go",
            &Method::GET,
            url,
            false,
            StatusCode::FORBIDDEN
        ),
        denied
    );
}

#[test]
fn response_redirect_checks_original_framing_and_both_request_paths() {
    let source = r#"[URL Rewrite]
^https://a[.]test/before /go header
[Script]
test = type=http-response,pattern=^https://a[.]test/go,requires-body=1,script-path=https://a.test/filter.js
[MITM]
hostname = a.test"#;
    let id = "https://a.test/filter.js";
    let plan = HttpModule::parse(source)
        .unwrap()
        .with_response_redirect(id, &["https://destination.test"])
        .unwrap();
    let decision = r#"{"action":"redirect","location":"https://destination.test/next"}"#;
    let wasm = tests::fixture_on(*b"redi", r#"{"action":"forward"}"#, decision);
    let scripts = MitmScripts::default();
    scripts
        .install_module(
            "mobile",
            &["a.test".into()],
            443,
            plan,
            &HashMap::from([(id.into(), wasm)]),
            true,
        )
        .unwrap();
    for (path, name, value, upload, raw_range, approved) in [
        ("/go", "content-length", "0", "", false, true),
        ("/before", "content-length", "0", "", false, false),
        ("/go", "range", "bytes=0-2", "", false, false),
        ("/go", "content-length", "3", "", false, false),
        ("/go", "transfer-encoding", "chunked", "", false, false),
        ("/go", "accept", "text/html", "raw", false, false),
        ("/go", "accept", "text/html", "", true, false),
    ] {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, "a.test", path, &mut session);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
        let mut data = upload.as_bytes().to_vec();
        assert!(ex.process(&mut headers, None, Some(&mut data)).is_none());
        assert_eq!(ex.path, "/go");
        assert!(ex.needs_body(true));
        let mut response = HeaderMap::new();
        if raw_range {
            response.insert(
                HeaderName::from_static("content-range"),
                HeaderValue::from_static("bytes 0-2/3"),
            );
        }
        ex.select_response(StatusCode::OK, &response);
        response.remove("content-range");
        let mut original = b"raw".to_vec();
        let reply = ex.process(&mut response, Some(StatusCode::OK), Some(&mut original));
        assert_eq!(
            reply.map(|r| r.code),
            approved.then_some(StatusCode::FOUND),
            "{path} {name}={value} upload={upload} range={raw_range}"
        );
        assert_eq!(original, b"raw");
    }
    let text = Some(ScriptBody {
        binary: false,
        max_bytes: BODY_LIMIT,
    });
    assert!(script_output(decision, false, text, false, false).is_err());
    assert!(script_output(decision, true, None, false, false).is_err());
}

#[test]
fn apollo_ad_operations_are_exact_and_must_survive_header_edits() {
    const ID: &str = "https://a.test/feed.js";
    let text = r#"[Header Rewrite]
^https://a\.test/set header-replace X-Apollo-Operation-Name TreeAds
[Script]
post = type=http-request,pattern=^https://a\.test/,script-path=https://a.test/upload.js
feed = type=http-response,pattern=^https://a\.test/,requires-body=true,script-path=https://a.test/feed.js
[MITM]
hostname = a.test"#;
    // Neither imported rules nor a WASM output may rewrite this header.
    // Inject the edit only in the test plan to exercise the second check.
    assert!(HttpModule::parse(text).is_err());
    let source = text.replace("X-Apollo-Operation-Name", "User-Agent");
    let parse = || HttpModule::parse(&source).unwrap();
    for name in [
        "",
        "Home",
        "9Ads",
        "Ads.*",
        "Ads,Ads",
        "Tree Ads",
        "汉Ads",
        &format!("Ads{}", "x".repeat(126)),
    ] {
        assert!(parse().with_apollo_ad_operations(ID, &[name]).is_err());
    }
    assert!(
        parse()
            .with_apollo_ad_operations("https://a.test/upload.js", &["TreeAds"])
            .is_err()
    );
    let names = (0..33).map(|n| format!("Ads{n}")).collect::<Vec<_>>();
    let names = names.iter().map(String::as_str).collect::<Vec<_>>();
    assert!(parse().with_apollo_ad_operations(ID, &names).is_err());
    assert!(parse().with_apollo_ad_operations(ID, &names[..32]).is_ok());
    let mut plan = parse()
        .with_apollo_ad_operations(ID, &["TreeAds", "FeedAds"])
        .unwrap();
    assert!(
        !HttpModule::parse(&plan.manifest().text)
            .unwrap()
            .has_apollo_ads()
    );
    let Action::Header(name, _) = &mut plan.rules[0].action else {
        panic!("missing header rule");
    };
    *name = HeaderName::from_static("x-apollo-operation-name");
    let scripts = MitmScripts::default();
    let wasm = plan
        .manifest()
        .scripts
        .iter()
        .map(|s| {
            (
                s.clone(),
                tests::fixture(r#"{"action":"forward"}"#, "invalid"),
            )
        })
        .collect();
    scripts
        .install_module("mobile", &["a.test".into()], 443, plan, &wasm, true)
        .unwrap();
    for (path, names, expected) in [
        ("/feed", &["TreeAds"][..], Some(1)),
        ("/feed", &["treeads"][..], None),
        ("/feed", &["TreeAds", "TreeAds"][..], None),
        ("/feed", &["FeedAds,TreeAds"][..], None),
        ("/set", &["Threads"][..], None),
        ("/set", &["FeedAds"][..], None),
        ("/set", &["TreeAds"][..], Some(1)),
        ("/feed", &[][..], None),
    ] {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, "a.test", path, &mut session);
        let mut headers = HeaderMap::new();
        for value in names {
            headers.append(
                HeaderName::from_static("x-apollo-operation-name"),
                HeaderValue::from_static(value),
            );
        }
        assert!(ex.process(&mut headers, None, None).is_none());
        assert_eq!(ex.apollo_ads, expected, "{path} {names:?}");
    }
}

#[test]
fn rpc_conditions_are_binding_local_and_cannot_be_created_by_header_rewrites() {
    const SCRIPT: &str = "https://a.test/response.js";
    let parse = || {
        HttpModule::parse(r#"[Header Rewrite]
^https://a\.test/clear header-replace User-Agent Other
^https://a\.test/replace header-replace User-Agent XC;other
[Script]
plain = type=http-request,pattern=^https://a\.test/,script-path=https://a.test/request.js
core = type=http-response,pattern=^https://a\.test/,requires-body=true,script-path=https://a.test/response.js
[MITM]
hostname = a.test"#).unwrap()
    };
    let env = RpcCondition::EmptyEnv;
    assert!(
        parse()
            .with_rpc_condition(SCRIPT, "Service.Get", env.clone())
            .is_err()
    );
    let plan = || parse().with_rpc_method();
    for (script, method) in [
        ("https://a.test/request.js", "Service.Get"),
        (SCRIPT, "invalid"),
        (SCRIPT, "S.G.M"),
    ] {
        assert!(
            plan()
                .with_rpc_condition(script, method, env.clone())
                .is_err()
        );
    }
    for prefix in ["", "a b", "xc,", "\n", "汉", &"a".repeat(33)] {
        assert!(
            plan()
                .with_rpc_condition(
                    SCRIPT,
                    "Service.Get",
                    RpcCondition::UserAgentPrefix(prefix.into())
                )
                .is_err()
        );
    }
    let mut full = plan();
    for i in 0..32 {
        full = full
            .with_rpc_condition(SCRIPT, &format!("Service.Get{i}"), env.clone())
            .unwrap();
    }
    assert!(
        full.with_rpc_condition(SCRIPT, "Service.More", env.clone())
            .is_err()
    );
    let plan = plan()
        .with_rpc_condition(SCRIPT, "Service.Get", env)
        .unwrap()
        .with_rpc_condition(
            SCRIPT,
            "Service.Check",
            RpcCondition::UserAgentPrefix("XC;".into()),
        )
        .unwrap();
    assert!(
        HttpModule::parse(&plan.manifest().text)
            .unwrap()
            .rpc_conditions
            .is_empty()
    );
    let scripts = MitmScripts::default();
    let wasm = plan
        .manifest()
        .scripts
        .iter()
        .map(|s| {
            (
                s.clone(),
                tests::fixture(r#"{"action":"forward"}"#, "invalid"),
            )
        })
        .collect();
    scripts
        .install_module("mobile", &["a.test".into()], 443, plan, &wasm, true)
        .unwrap();
    for (path, method, header, values, expected) in [
        ("/rpc", "Service.Get", "env", &[][..], true),
        ("/rpc", "Service.Get", "env", &[""][..], true),
        ("/rpc", "Service.Get", "env", &["", ""][..], false),
        ("/rpc", "Service.Get", "env", &["production"][..], false),
        (
            "/clear",
            "Service.Check",
            "user-agent",
            &["xc;private"][..],
            false,
        ),
        (
            "/rpc",
            "Service.Check",
            "user-agent",
            &["xc;private"][..],
            true,
        ),
        (
            "/rpc",
            "Service.Check",
            "user-agent",
            &["XC;one", "XC;two"][..],
            false,
        ),
        (
            "/replace",
            "Service.Check",
            "user-agent",
            &["unrelated"][..],
            false,
        ),
    ] {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, "a.test", path, &mut session);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("methodname"),
            HeaderValue::from_static(method),
        );
        for value in values {
            headers.append(
                HeaderName::from_static(header),
                HeaderValue::from_static(value),
            );
        }
        assert!(ex.process(&mut headers, None, None).is_none());
        let matched = ex.rpc_method.unwrap().matched;
        assert_eq!(matched.is_some(), expected, "{path} {values:?}");
        if let Some((index, test)) = matched {
            assert_eq!(index, 1);
            if let RpcCondition::UserAgentPrefix(prefix) = test {
                assert_eq!(&*prefix, "XC;");
            }
        }
    }
}

#[test]
fn disabled_script_body_with_a_numeric_cap_stays_metadata_only() {
    let source = |opts: &str| {
        format!(
            "[Script]\nui = type=http-request,pattern=^https://a.test/,script-path=https://a.test/ui.js,{opts}"
        )
    };
    for flag in ["0", "false"] {
        let module =
            HttpModule::parse(&source(&format!("requires-body={flag},max-size=524288"))).unwrap();
        assert!(!module.manifest().script_body);
        let scripts = MitmScripts::default();
        let wasm = HashMap::from([(
            "https://a.test/ui.js".into(),
            tests::fixture(r#"{"action":"forward"}"#, "invalid"),
        )]);
        scripts
            .install_module("mobile", &["a.test".into()], 443, module, &wasm, false)
            .unwrap();
        let mut session = ResponseSession::default();
        let request = exchange(&scripts, "a.test", "/ui", &mut session);
        assert!(!request.needs_body(false));
        assert!(!request.upload_exceeds_limit(524289));
    }
    for opts in [
        "max-size=512",
        "requires-body=0,max-size=-1",
        "requires-body=0,max-size=x",
        "requires-body=false,binary-body-mode=true,max-size=32",
    ] {
        assert!(HttpModule::parse(&source(opts)).is_err(), "{opts}");
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_LOON_DIR to the pinned plugin directory"]
fn archived_loon_plugins_dispatch_static_actions_and_compiled_guests() {
    const XC: &str = "gw.xiaocantech.com";
    let dir = std::path::PathBuf::from(std::env::var_os("CORDUIT_LOON_DIR").unwrap());
    let scripts = MitmScripts::default();
    let mut session = ResponseSession::default();
    let code = guest();
    for (name, routes, actions, hosts, custom) in [
        (
            "loon-amap-v7.plugin",
            2,
            7,
            vec!["m5.amap.com", "ai.amap.com"],
            false,
        ),
        (
            "loon-xianyu-v8.plugin",
            26,
            3,
            vec!["acs.m.goofish.com", "h5.m.goofish.com"],
            false,
        ),
        (
            "loon-xianyu-v9.plugin",
            27,
            3,
            vec!["acs.m.goofish.com", "h5.m.goofish.com"],
            false,
        ),
        (
            "surge-xianyu-v9.sgmodule",
            33,
            3,
            vec!["acs.m.goofish.com", "h5.m.goofish.com"],
            false,
        ),
        (
            "loon-xiaocan-v13.plugin",
            94,
            4,
            vec![XC, "tm.sigmob.cn"],
            false,
        ),
        (
            "loon-xiaocan-v13.plugin",
            94,
            4,
            vec![XC, "tm.sigmob.cn"],
            true,
        ),
        (
            "loon-xiaocan-v14.plugin",
            94,
            4,
            vec![XC, "tm.sigmob.cn"],
            false,
        ),
        (
            "loon-xiaocan-v14.plugin",
            94,
            4,
            vec![XC, "tm.sigmob.cn"],
            true,
        ),
        (
            "surge-xiaocan-v14.sgmodule",
            94,
            7,
            vec![XC, "tm.sigmob.cn"],
            false,
        ),
        (
            "surge-xiaocan-v14.sgmodule",
            94,
            7,
            vec![XC, "tm.sigmob.cn"],
            true,
        ),
    ] {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        let surge = name.ends_with(".sgmodule");
        let v14 = name.contains("-v14.");
        let mut args = HashMap::new();
        if custom && surge {
            args.insert("去掉首页金刚区".into(), "0".into());
            args.insert("金刚区保留".into(), "美团红包".into());
            args.insert("跳过开屏等待".into(), "0".into());
        } else if custom {
            args.insert("kk".into(), "false".into());
            args.insert("jg".into(), "美团红包".into());
            if v14 {
                args.insert("ks".into(), "false".into());
            }
        }
        let (edits, plan) =
            ProfileEdits::parse_module(&text, &args).unwrap_or_else(|e| panic!("{name}: {e}"));
        let base = crate::engine::Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let (_, report) = edits.apply(base).unwrap();
        assert_eq!(report.rules, routes, "{name}");
        assert!(report.skipped_sections.is_empty() && report.skipped_rules.is_empty());
        let plan = plan.unwrap();
        let mut plan = HttpModule::parse(&plan.manifest().text).unwrap();
        assert_eq!(plan.manifest().actions, actions, "{name}");
        let wasm = plan
            .manifest()
            .scripts
            .iter()
            .map(|s| (s.clone(), code.clone()))
            .collect();
        if hosts[0] == XC {
            plan = plan.with_rpc_method();
            if custom {
                let script = plan
                    .manifest()
                    .scripts
                    .iter()
                    .find(|s| s.contains("/XiaocanPure.v"))
                    .unwrap()
                    .clone();
                plan = plan
                    .with_rpc_condition(
                        &script,
                        "SilkwormFreeOrderClient.UserBeenInvited",
                        RpcCondition::UserAgentPrefix("XC;".into()),
                    )
                    .unwrap()
                    .with_rpc_condition(
                        &script,
                        "VipRightsService.UserSignInDays",
                        RpcCondition::EmptyEnv,
                    )
                    .unwrap();
            }
        }
        let names: Vec<_> = hosts.iter().map(|s| s.to_string()).collect();
        scripts
            .install_module("mobile", &names, 443, plan, &wasm, true)
            .unwrap();
        let local = |host: &str, path: &str| {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, host, path, &mut session);
            assert!(!ex.needs_body(false));
            let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
            assert_eq!(reply.code, StatusCode::OK, "{host}{path}");
            nextjson::from_slice::<Value>(&reply.body).unwrap()
        };
        match hosts[0] {
            "m5.amap.com" => {
                let splash = local(hosts[0], "/ws/valueadded/alimama/splash_screen?launch=1");
                assert_eq!(splash["code"].as_str(), Some("7"));
                assert_eq!(splash["result"].as_str(), Some("false"));
                assert_eq!(local(hosts[1], "/v1/ai_rec/nav_start"), nextjson::json!({}));
                assert_eq!(
                    response(
                        &scripts,
                        hosts[0],
                        "/ws/promotion-web/resource",
                        &mut session,
                        r#"{"data":{"popup":{"popup_list":[1]}}}"#
                    ),
                    r#"{"data":{"popup":{"popup_list":[]}}}"#
                );
            }
            "acs.m.goofish.com" => {
                let mock = local(hosts[0], "/gw/mtop.idle.idleadv.scene.restore/1.0/");
                assert_eq!(mock["ret"][0].as_str(), Some("SUCCESS::调用成功"));
                assert_eq!(
                    local(hosts[1], "/hey-xianyu-settings?t=123")["read_only"].as_bool(),
                    Some(true)
                );
                let result = response(
                    &scripts,
                    hosts[0],
                    "/gw/mtop.taobao.idle.user.strategy.list/1.0/",
                    &mut session,
                    r#"{"data":{"strategies":[1]}}"#,
                );
                assert_eq!(result, r#"{"data":{"strategies":[]}}"#);
            }
            _ => {
                let binding = scripts.snapshot("mobile", XC, 443).unwrap();
                let Binding::Module(_, programs) = binding.as_ref() else {
                    panic!()
                };
                assert_eq!(programs.len(), 2);
                assert!(Arc::ptr_eq(&programs[0], &programs[1]));
                for (method, field, value, matched) in [
                    (
                        "SilkwormFreeOrderClient.UserBeenInvited",
                        "user-agent",
                        "xc;private",
                        true,
                    ),
                    (
                        "SilkwormFreeOrderClient.UserBeenInvited",
                        "user-agent",
                        "other",
                        false,
                    ),
                    ("VipRightsService.UserSignInDays", "env", "", true),
                    (
                        "VipRightsService.UserSignInDays",
                        "env",
                        "production",
                        false,
                    ),
                ] {
                    let mut ex = exchange(&scripts, XC, "/rpc", &mut session);
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        HeaderName::from_static("methodname"),
                        HeaderValue::from_static(method),
                    );
                    headers.insert(
                        HeaderName::from_static(field),
                        HeaderValue::from_static(value),
                    );
                    assert!(ex.process(&mut headers, None, None).is_none());
                    let mut bytes = br#"{"is_invited":true,"is_participate":true,"is_today_signed":false,"id":7}"#.to_vec();
                    assert!(
                        ex.process(
                            &mut HeaderMap::new(),
                            Some(StatusCode::OK),
                            Some(&mut bytes)
                        )
                        .is_none()
                    );
                    let result: Value = nextjson::from_slice(&bytes).unwrap();
                    let invite = custom && matched && field == "user-agent";
                    assert_eq!(result["is_invited"].as_bool(), Some(!invite), "{name}");
                    assert_eq!(result["is_participate"].as_bool(), Some(!invite));
                    assert_eq!(
                        result["is_today_signed"].as_bool(),
                        Some(custom && matched && field == "env")
                    );
                    assert_eq!(result["id"].as_i128(), Some(7));
                }
                assert_eq!(
                    local(hosts[1], "/strategy/v6")["reason"].as_i128(),
                    Some(162)
                );
                let stats = local(hosts[1], "/stats/");
                if surge {
                    assert_eq!(stats["reason"].as_i128(), Some(162));
                } else {
                    assert_eq!(stats, nextjson::json!({}));
                }
                let mut boot = exchange(&scripts, XC, "/rpc", &mut session);
                let mut headers = HeaderMap::new();
                headers.insert(
                    HeaderName::from_static("methodname"),
                    HeaderValue::from_static("ExperimentService.CheckUserInGroup"),
                );
                assert!(boot.process(&mut headers, None, None).is_none());
                let mut body = br#"{"group":{"id":480},"keep":1}"#.to_vec();
                assert!(
                    boot.process(&mut HeaderMap::new(), Some(StatusCode::OK), Some(&mut body))
                        .is_none()
                );
                let group: Value = nextjson::from_slice(&body).unwrap();
                assert_eq!(group.get("group").is_none(), v14 && !custom, "{name}");
                assert_eq!(group["keep"].as_i128(), Some(1));
                let mut ex = exchange(&scripts, XC, "/rpc", &mut session);
                let mut headers = HeaderMap::new();
                headers.insert(
                    HeaderName::from_static("methodname"),
                    HeaderValue::from_static("PlacementMatchService.BatchMatchPlacement"),
                );
                assert!(ex.process(&mut headers, None, None).is_none());
                let mut body = r#"{"resources":[{"resource_slug":"XC_JG","value":[{"content":{"title_a":"京东红包"}},{"content":{"title_a":"美团红包"}}]}]}"#.as_bytes().to_vec();
                assert!(
                    ex.process(&mut HeaderMap::new(), Some(StatusCode::OK), Some(&mut body))
                        .is_none()
                );
                let doc: Value = nextjson::from_slice(&body).unwrap();
                let icons = doc["resources"][0]["value"].as_array().unwrap();
                assert_eq!(icons.len(), usize::from(custom));
                if custom {
                    assert_eq!(icons[0]["content"]["title_a"].as_str(), Some("美团红包"));
                }
            }
        }
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_SURGE_SNAPSHOT to the archive"]
fn archived_xianyu_dispatches_both_phases_with_binding_local_preferences() {
    let docs: Vec<(String, u16, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_SURGE_SNAPSHOT").unwrap()).unwrap(),
    )
    .unwrap();
    let (_, _, text) = docs
        .iter()
        .find(|(p, s, _)| p == "/m/xianyupure.sgmodule" && *s == 200)
        .unwrap();
    let (_, plan) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
    let plan = plan.unwrap();
    assert_eq!(plan.manifest().scripts, [XIANYU]);
    let source = &plan.manifest().text;
    let scripts = MitmScripts::default();
    let wasm = HashMap::from([(XIANYU.into(), guest())]);
    let hosts = [
        "acs.m.goofish.com".into(),
        "g-acs.m.goofish.com".into(),
        "h5.m.goofish.com".into(),
    ];
    let mut session = ResponseSession::default();
    for custom in [false, true, false] {
        let mut plan = HttpModule::parse(source).unwrap();
        if custom {
            plan = plan
                .with_script_argument(XIANYU, "home_kk=0&home_tabs=手机&clean_search=false")
                .unwrap();
        }
        assert_eq!(&plan.manifest().text, source);
        scripts
            .install_module("mobile", &hosts, 443, plan, &wasm, true)
            .unwrap();
        for host in &hosts[..2] {
            let feed = "/gw/mtop.taobao.idlehome.home.nextfresh/1.0/?ignored=1";
            let body = r#"{"data":{"sections":[{"bizType":"AD"},{"id":5}],"homeTopList":[1]}}"#;
            let out = response(&scripts, host, feed, &mut session, body);
            let result = codec::json(&out).unwrap();
            assert_eq!(result["data"]["sections"], nextjson::json!([{"id":5}]));
            assert_eq!(
                result["data"]["homeTopList"].as_array().unwrap().len(),
                usize::from(custom)
            );
            let failed =
                r#"{"ret":["FAIL_SYS_SESSION_EXPIRED"], "data":{"sections":[{"bizType":"AD"}]}}"#;
            assert_eq!(response(&scripts, host, feed, &mut session, failed), failed);
            let ex = exchange(&scripts, host, feed, &mut session);
            assert_eq!(ex.response_script_limit(), Some(BODY_LIMIT));
            assert!(!ex.accepts_body(true, Some((BODY_LIMIT + 1) as u64)));
            let body = r#"{"data":{"cardList":[1]}}"#;
            let path = "/gw/mtop.taobao.idlemtopsearch.item.search.activate/1.0/";
            assert_eq!(
                response(&scripts, host, path, &mut session, body),
                if custom {
                    body
                } else {
                    r#"{"data":{"cardList":[]}}"#
                }
            );
            let near = "/gw/mtop.taobao.idlehome.home.nextfresh.extra/1.0/";
            assert!(!exchange(&scripts, host, near, &mut session).needs_body(true));
        }
        for (suffix, status) in [("", 200), ("/api/save?data=untrusted", 403)] {
            let path = format!("/hey-xianyu-settings{suffix}");
            let mut ex = exchange(&scripts, &hosts[2], &path, &mut session);
            assert_eq!(ex.upload_limit(), 524288);
            let mut input = br#"{"home_tabs":["injected"]}"#.to_vec();
            let reply = ex
                .process(&mut HeaderMap::new(), None, Some(&mut input))
                .unwrap();
            assert_eq!(reply.code.as_u16(), status);
            let output: Value = nextjson::from_slice(&reply.body).unwrap();
            if status == 200 {
                assert_eq!(output["read_only"].as_bool(), Some(true));
                assert_eq!(output["home_kk"].as_bool(), Some(!custom));
                assert_eq!(
                    output["home_tabs"][2].as_str(),
                    Some(if custom { "手机" } else { "新发" })
                );
            } else {
                assert_eq!(output["ok"].as_bool(), Some(false));
            }
        }
    }
    let invalid = HttpModule::parse(source)
        .unwrap()
        .with_script_argument(XIANYU, "clean_search=unknown")
        .unwrap();
    scripts
        .install_module("mobile", &hosts, 443, invalid, &wasm, true)
        .unwrap();
    let original = r#"{"data":{"cardList":[1]}}"#;
    assert_eq!(
        response(
            &scripts,
            &hosts[0],
            "/gw/mtop.taobao.idlemtopsearch.item.search.activate/1.0/",
            &mut session,
            original
        ),
        original
    );
    let mut ex = exchange(&scripts, &hosts[2], "/hey-xianyu-settings", &mut session);
    let reply = ex
        .process(&mut HeaderMap::new(), None, Some(&mut vec![]))
        .unwrap();
    assert_eq!(reply.code, StatusCode::BAD_REQUEST);
    assert_eq!(
        reply.body.as_ref(),
        br#"{"ok":false,"error":"invalid_preferences"}"#
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_SURGE_SNAPSHOT to the archive"]
fn archived_xiaocan_requires_reviewed_method_and_answers_only_matching_gate_requests() {
    const CORE: &str = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v13.js";
    const GATE: &str = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.Gate.v13.js";
    const HOST: &str = "gw.xiaocantech.com";
    const METHOD: &str = "PlacementMatchService.BatchMatchPlacement";
    let docs: Vec<(String, u16, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_SURGE_SNAPSHOT").unwrap()).unwrap(),
    )
    .unwrap();
    let (_, _, text) = docs
        .iter()
        .find(|(p, s, _)| p == "/m/xiaocanpure.sgmodule" && *s == 200)
        .unwrap();
    let scripts = MitmScripts::default();
    let code = guest();
    let wasm = HashMap::from([(GATE.into(), code.clone()), (CORE.into(), code)]);
    let pangolin = "api-access.pangolin-sdk-toutiao-b.com";
    let hosts = [
        HOST.into(),
        "tm.sigmob.cn".into(),
        pangolin.into(),
        "web.xinyifm.cn".into(),
    ];
    let original = r#"{"resources":[{"resource_slug":"XC_JG","value":[{"content":{"title_a":"京东红包"}},{"content":{"title_a":"美团红包"}}]}]}"#;
    for (authorized, custom) in [(false, false), (true, false), (true, true)] {
        let mut arguments = HashMap::new();
        if custom {
            arguments.insert("去掉首页金刚区".into(), "0".into());
            arguments.insert("金刚区保留".into(), "美团红包".into());
        }
        let (_, plan) = ProfileEdits::parse_module(text, &arguments).unwrap();
        let plan = plan.unwrap();
        assert_eq!(plan.manifest().scripts, [GATE, CORE]);
        let mut plan = HttpModule::parse(&plan.manifest().text).unwrap();
        assert!(!plan.rpc_method);
        if authorized {
            plan = plan.with_rpc_method();
        }
        scripts
            .install_module("mobile", &hosts, 443, plan, &wasm, true)
            .unwrap();
        for (name, status) in [
            (Some(METHOD), 200),
            (None, 200),
            (Some("UnrelatedService.Call"), 200),
            (Some(METHOD), 401),
            (Some(METHOD), 403),
        ] {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, HOST, "/rpc?secret=hidden", &mut session);
            let mut headers = HeaderMap::new();
            if let Some(name) = name {
                headers.insert(
                    HeaderName::from_static("methodname"),
                    HeaderValue::from_static(name),
                );
            }
            headers.insert(
                HeaderName::from_static("authorization"),
                HeaderValue::from_static("Bearer private"),
            );
            assert!(ex.process(&mut headers, None, None).is_none());
            assert_eq!(
                ex.rpc_method.as_ref().map(|m| m.name.as_ref()),
                name.filter(|_| authorized)
            );
            let mut bytes = original.as_bytes().to_vec();
            let mut response = HeaderMap::new();
            response.insert(
                HeaderName::from_static("methodname"),
                HeaderValue::from_static(METHOD),
            );
            assert!(
                ex.process(
                    &mut response,
                    Some(StatusCode::from_u16(status)),
                    Some(&mut bytes)
                )
                .is_none()
            );
            if authorized && name == Some(METHOD) && status == 200 {
                let doc: Value = nextjson::from_slice(&bytes).unwrap();
                let values = doc["resources"][0]["value"].as_array().unwrap();
                assert_eq!(values.len(), usize::from(custom));
                if custom {
                    assert_eq!(values[0]["content"]["title_a"].as_str(), Some("美团红包"));
                }
            } else {
                assert_eq!(bytes, original.as_bytes());
            }
        }
    }
    for (host, path, reason) in [
        ("tm.sigmob.cn", "/strategy/v1", 162),
        (pangolin, "/api/ad/union/mediation/exchange/v2", 233),
    ] {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        assert!(!ex.needs_body(false));
        let local = ex.process(&mut HeaderMap::new(), None, None).unwrap();
        assert_eq!(local.code, StatusCode::OK);
        let headers = Exchange::local_headers(&local).unwrap();
        assert_eq!(
            headers.get("content-type").unwrap().as_bytes(),
            b"application/json"
        );
        let reply: Value = nextjson::from_slice(&local.body).unwrap();
        assert_eq!(reply["reason"].as_i128(), Some(reason));
    }
    let mut session = ResponseSession::default();
    let mut ex = exchange(
        &scripts,
        "web.xinyifm.cn",
        "/oss/xc-app-assets/xc_pure_head.gif",
        &mut session,
    );
    let local = ex.process(&mut HeaderMap::new(), None, None).unwrap();
    assert!(local.body.starts_with(b"GIF87a"));
}

fn exchange<'a>(
    scripts: &'a MitmScripts,
    host: &'a str,
    path: &str,
    session: &'a mut ResponseSession,
) -> Exchange<'a> {
    let mut exchange = Exchange {
        scripts,
        host,
        tls: true,
        port: 443,
        method: &Method::GET,
        session: None,
        rpc_method: None,
        apollo_ads: None,
        redirect_ready: false,
        query_rewritten: false,
        program: scripts.snapshot("mobile", host, 443),
        matched: Vec::new(),
        path: path.into(),
    };
    exchange.attach_session(session, &HeaderMap::new());
    exchange.select();
    exchange
}

fn response(
    scripts: &MitmScripts,
    host: &str,
    path: &str,
    session: &mut ResponseSession,
    body: &str,
) -> String {
    let mut exchange = exchange(scripts, host, path, session);
    assert!(exchange.needs_body(true), "{host}{path}");
    let mut data = body.as_bytes().to_vec();
    let mut headers = HeaderMap::new();
    assert!(exchange.process(&mut headers, None, None).is_none());
    assert!(
        exchange
            .process(&mut headers, Some(StatusCode::OK), Some(&mut data))
            .is_none(),
        "{host}{path}"
    );
    exchange.response_sent();
    String::from_utf8(data).unwrap()
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_redirects_only_return_approved_locations() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let load = |id: &str| {
        let source = &rows.iter().find(|r| r.1 == id).unwrap().2;
        let (edits, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let (_, report) = edits
            .apply(crate::engine::Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap())
            .unwrap();
        assert!(report.skipped_rules.is_empty() && report.skipped_sections.is_empty());
        let plan = plan.unwrap();
        (
            report.rules,
            HttpModule::parse(&plan.manifest().text).unwrap(),
        )
    };
    let scripts = MitmScripts::default();
    let (routes, plan) = load("qx-183");
    assert_eq!((routes, plan.manifest().actions), (0, 12));
    let hosts = ["www.google.com".to_owned()];
    let plan = plan
        .with_redirect_origins(&["https://github.com", "https://translate.google.com"])
        .unwrap();
    scripts
        .install_module("mobile", &hosts, 443, plan, &HashMap::new(), false)
        .unwrap();
    for (query, expected) in [
        (
            "gh+rust%20lang",
            Some("https://github.com/search?q=rust%20lang"),
        ),
        (
            "trc%20rust",
            Some("https://translate.google.com/#view=home&op=translate&sl=auto&tl=zh-CN&text=rust"),
        ),
        (
            "gi+rust",
            Some("https://www.google.com/search?&tbm=isch&q=rust"),
        ),
        ("wk+rust", None),
        ("bi+rust", None),
    ] {
        let mut session = ResponseSession::default();
        let path = format!("/search?q={query}&source=web");
        let mut ex = exchange(&scripts, &hosts[0], &path, &mut session);
        let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
        let fields = Exchange::local_headers(&reply).unwrap();
        assert_eq!(
            reply.code.as_u16(),
            if expected.is_some() { 302 } else { 502 },
            "{query}"
        );
        assert_eq!(
            fields.get("location").map(|v| v.to_str().unwrap()),
            expected,
            "{query}"
        );
    }
    let (routes, plan) = load("qx-299");
    assert_eq!((routes, plan.manifest().actions), (0, 83));
    assert_eq!(plan.manifest().app_searches, ["openapp.jdmobile", "taobao"]);
    let host = "duckduckgo.com";
    let bind = |plan| {
        scripts
            .install_module("mobile", &[host.into()], 443, plan, &HashMap::new(), false)
            .unwrap()
    };
    let search = |query: &str, upload: bool| {
        let mut session = ResponseSession::default();
        let mut ex = exchange(
            &scripts,
            host,
            &format!("/?q={query}&source=web"),
            &mut session,
        );
        let reply = ex
            .process_message(&mut HeaderMap::new(), None, None, upload)
            .unwrap();
        let fields = Exchange::local_headers(&reply).unwrap();
        if reply.code == StatusCode::BAD_GATEWAY {
            assert!(!fields.contains_key("location"));
            return None;
        }
        assert_eq!(reply.code, StatusCode::FOUND);
        assert_eq!(
            fields.get("referrer-policy").unwrap().as_bytes(),
            b"no-referrer"
        );
        Some(fields.get("location").unwrap().to_str().unwrap().to_owned())
    };
    let text = plan.manifest().text.clone();
    bind(
        plan.with_redirect_origins(&["https://www.baidu.com"])
            .unwrap(),
    );
    assert_eq!(
        search("rust+lang+bd", false).as_deref(),
        Some("https://www.baidu.com/s?wd=rust+lang%20-adclear")
    );
    assert!(search("tb+tea", false).is_none());
    bind(
        HttpModule::parse(&text)
            .unwrap()
            .with_app_searches(&["taobao"])
            .unwrap(),
    );
    assert!(search("jd+tea", false).is_none());
    for value in ["tb+%E8%8C%B6+cup", "%E8%8C%B6%20cup+tb"] {
        assert_eq!(
            search(value, false).as_deref(),
            Some("taobao://s.taobao.com?q=%E8%8C%B6%20cup")
        );
        assert!(search(value, true).is_none());
    }
    bind(
        HttpModule::parse(&text)
            .unwrap()
            .with_app_searches(&["openapp.jdmobile", "taobao"])
            .unwrap(),
    );
    for query in ["jd+%22%2C%22des%22%3A%22pay", "%22%2C%22des%22%3A%22pay+jd"] {
        let location = search(query, false).unwrap();
        let value = location
            .strip_prefix("openapp.jdmobile://virtual?params=")
            .unwrap();
        let decoded = crate::engine::resources::unescape(value).unwrap();
        assert_eq!(
            nextjson::from_str::<Value>(&decoded).unwrap(),
            nextjson::json!({
                "des":"productList", "keyWord":"\",\"des\":\"pay", "from":"search", "category":"jump"
            })
        );
    }
    for value in [
        "jd+%00",
        "tb+%0d%0a",
        "jd+%2522",
        "tb+%ff",
        "value&secret=key+jd",
    ] {
        assert!(search(value, false).is_none(), "{value}");
    }
    bind(HttpModule::parse(&text).unwrap());
    assert!(search("jd+tea", false).is_none());
    for id in ["sg-277", "sg-278"] {
        let (routes, plan) = load(id);
        assert_eq!((routes, plan.manifest().actions), (4, 11));
        let wasm = HashMap::from([(
            plan.manifest().scripts[0].clone(),
            tests::fixture("invalid", "invalid"),
        )]);
        let hosts = ["192.0.2.10".to_owned()];
        // The source declares only HTTPS hosts. Supply the reviewed HTTP
        // selector separately. Capturing an IP never grants inspection rights.
        let reviewed = format!(
            "[General]\nforce-http-engine-hosts = %APPEND% 192.0.2.10\n{}",
            plan.manifest().text
        );
        assert!(
            scripts
                .install_cleartext_module("mobile", &hosts, 80, plan, &wasm, true)
                .is_err()
        );
        let plan = HttpModule::parse(&reviewed)
            .unwrap()
            .with_redirect_origins(&["http://hlsh5p1.douyucdn2.cn"])
            .unwrap();
        scripts
            .install_cleartext_module("mobile", &hosts, 80, plan, &wasm, true)
            .unwrap();
        for (suffix, upload, expected) in [
            ("/stream?id=1", false, 307),
            (".other.test/x", false, 502),
            ("@other.test/x", false, 502),
            ("/stream", true, 502),
        ] {
            let path = format!("/hlsh5p1.douyucdn2.cn{suffix}");
            let mut ex = Exchange::cleartext(
                &scripts,
                "mobile",
                &hosts[0],
                80,
                &Method::GET,
                &path,
                &HeaderMap::new(),
            )
            .unwrap();
            let reply = ex
                .process_message(&mut HeaderMap::new(), None, None, upload)
                .unwrap();
            assert_eq!(reply.code.as_u16(), expected, "{id}: {suffix}");
            let fields = Exchange::local_headers(&reply).unwrap();
            assert_eq!(
                fields.get("location").map(|v| v.to_str().unwrap()),
                (expected == 307).then_some("http://hlsh5p1.douyucdn2.cn/stream?id=1")
            );
        }
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_sub_store_requires_the_host_to_disable_the_optional_ability() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let text = &rows.iter().find(|row| row.1 == "sg-103").unwrap().2;
    assert!(ProfileEdits::parse_module(text, &Default::default()).is_err());
    let args = HashMap::from([("ability".into(), String::new())]);
    let (edits, plan) = ProfileEdits::parse_module(text, &args).unwrap();
    let (_, report) = edits
        .apply(crate::engine::Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap())
        .unwrap();
    assert!(report.skipped_sections.is_empty() && report.skipped_rules.is_empty());
    let tasks = report.tasks.unwrap();
    assert_eq!(tasks.scripts().len(), 1);
    assert_eq!(tasks.scripts()[0].cronexp.as_deref(), Some("55 23 * * *"));
    assert!(tasks.scripts()[0].wake_system);
    let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
    assert_eq!(plan.manifest().actions, 2);
    assert_eq!(plan.manifest().scripts.len(), 2);
    let host = "sub.store";
    assert!(plan.permits(host, 443));
    assert!(!plan.permits("other.sub.store", 443));
    let programs = plan
        .manifest()
        .scripts
        .iter()
        .map(|url| {
            let output = if url.ends_with("/sub-store-1.min.js") {
                r#"{"action":"forward","body":"core"}"#
            } else {
                assert!(url.ends_with("/sub-store-0.min.js"));
                r#"{"action":"forward","body":"simple"}"#
            };
            (url.clone(), tests::fixture(output, "invalid"))
        })
        .collect();
    let scripts = MitmScripts::default();
    scripts
        .install_module("mobile", &[host.into()], 443, plan, &programs, true)
        .unwrap();
    let mut session = ResponseSession::default();
    for (path, expected) in [
        ("/download/a", "core"),
        ("/api/utils/node-info", "core"),
        ("/api/list", "simple"),
    ] {
        let mut request = exchange(&scripts, host, path, &mut session);
        let mut data = b"input".to_vec();
        assert!(request.needs_body(false));
        assert!(
            request
                .process(&mut HeaderMap::new(), None, Some(&mut data))
                .is_none()
        );
        assert_eq!(data, expected.as_bytes());
    }
}

#[test]
fn repaired_query_redirect_keeps_the_original_authority_and_host_scope() {
    use crate::engine::ModuleRepair;
    let source = r"hostname = media.test
(^https?:\/\/media\.test\/watch\/.+)(&part=\d+)(.+)-302$1$3";
    let compile = |text: &str| {
        ProfileEdits::parse_module_with_repairs(
            text,
            &Default::default(),
            false,
            &[],
            &[(2, ModuleRepair::QxRedirect)].into(),
        )
    };
    let (_, plan) = compile(source).unwrap();
    let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
    assert!(!plan.permits("elsewhere.test", 443));
    let scripts = MitmScripts::default();
    scripts
        .install_module(
            "mobile",
            &["media.test".into()],
            443,
            plan,
            &HashMap::new(),
            false,
        )
        .unwrap();
    let mut session = ResponseSession::default();
    let mut ex = exchange(
        &scripts,
        "media.test",
        "/watch/v?x=1&part=12&lang=en",
        &mut session,
    );
    let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
    assert_eq!(reply.code, StatusCode::FOUND);
    assert_eq!(
        reply.fields[0].1.as_bytes(),
        b"https://media.test/watch/v?x=1&lang=en"
    );
    for bad in [
        source.replace("$1$3", "$1$2"),
        source.replace("-302", "-307"),
        source.replace("media\\.test", "(a|b)"),
        source.replace("part=\\d+", "part=.+"),
        source.replace("-302", " url 302 "),
        source.replace("-302", "-302https://evil.test/"),
    ] {
        assert!(compile(&bad).is_err());
    }
}

#[test]
fn qx_encoding_depends_on_final_url_method_and_response_passthrough() {
    let text = r"[rewrite_local]
^https://a[.]test/ url request-header (\r\n)Accept-Encoding:.+(\r\n) request-header $1Accept-Encoding: gzip, br$2
^https://a[.]test/(edited|leave)$ url response-body old response-body new
^https://a[.]test/enter$ url header /edited
^https://a[.]test/leave$ url header /unmatched
[Script]
change = type=http-request,pattern=^https://a[.]test/script$,script-path=https://a.test/move.js
limited = type=http-response,pattern=^https://a[.]test/optional$,requires-body=true,max-size=3,script-path=https://a.test/filter.js";
    let programs = HashMap::from([
        (
            "https://a.test/move.js".into(),
            tests::fixture(r#"{"action":"forward","path":"/edited"}"#, "invalid"),
        ),
        (
            "https://a.test/filter.js".into(),
            tests::fixture("invalid", r#"{"action":"forward","body":"ok"}"#),
        ),
    ]);
    let scripts = MitmScripts::default();
    let plan = HttpModule::parse(text).unwrap();
    let plan = HttpModule::parse(&plan.manifest().text).unwrap();
    scripts
        .install_module("mobile", &["a.test".into()], 443, plan, &programs, true)
        .unwrap();
    let mut session = ResponseSession::default();
    for (path, final_path, method, range, expected) in [
        ("/enter", "/edited", Method::GET, false, "gzip, br"),
        ("/script", "/edited", Method::GET, false, "gzip, br"),
        ("/leave", "/unmatched", Method::GET, false, "deflate"),
        ("/optional", "/optional", Method::GET, false, "identity"),
        ("/unmatched", "/unmatched", Method::GET, false, "deflate"),
        ("/edited", "/edited", Method::HEAD, false, "identity"),
        ("/enter", "/edited", Method::GET, true, "identity"),
    ] {
        let mut ex = exchange(&scripts, "a.test", path, &mut session);
        ex.method = &method;
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("accept-encoding"),
            HeaderValue::from_static("deflate"),
        );
        if range {
            headers.insert(
                HeaderName::from_static("range"),
                HeaderValue::from_static("bytes=1-4"),
            );
        }
        assert!(ex.process(&mut headers, None, None).is_none(), "{path}");
        assert_eq!(ex.path, final_path);
        assert_eq!(
            headers.get("accept-encoding").unwrap().as_bytes(),
            expected.as_bytes(),
            "{path}"
        );
        if path == "/optional" {
            assert_eq!(ex.response_script_limit(), Some(3));
            assert!(!ex.accepts_body(true, Some(4)));
        }
        if expected == "gzip, br" {
            let mut body = b"old".to_vec();
            assert!(
                ex.process(&mut HeaderMap::new(), Some(StatusCode::OK), Some(&mut body))
                    .is_none()
            );
            assert_eq!(body, b"new");
        }
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_encoding_repair_replays_only_on_inspected_responses() {
    use crate::engine::{Config, ModuleImportOptions};
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let text = &rows.iter().find(|row| row.1 == "qx-291").unwrap().2;
    let error = ProfileEdits::parse_module(text, &Default::default())
        .err()
        .unwrap();
    assert!(error.to_string().contains("line 29"));
    let (edits, plan) = ProfileEdits::parse_module_with_options(
        text,
        &Default::default(),
        ModuleImportOptions {
            repair_qx_encoding: true,
            ..Default::default()
        },
    )
    .unwrap();
    let (_, report) = edits
        .apply(Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap())
        .unwrap();
    assert_eq!(report.repaired_encoding_lines, [29]);
    assert!(report.skipped_rules.is_empty() && report.skipped_sections.is_empty());
    let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
    assert_eq!(plan.manifest().actions, 6);
    let host = "demo.emby.wtf";
    assert!(plan.permits(host, 443));
    assert!(!plan.permits("emby.wtf", 443));
    let wasm = plan
        .manifest()
        .scripts
        .iter()
        .map(|url| {
            let result = if url.ends_with("/surge/emby-plugin.js") {
                r#"{"action":"forward","body":"reviewed"}"#
            } else {
                "invalid"
            };
            (url.clone(), tests::fixture("invalid", result))
        })
        .collect();
    let scripts = MitmScripts::default();
    scripts
        .install_module("mobile", &[host.into()], 443, plan, &wasm, true)
        .unwrap();
    let mut session = ResponseSession::default();
    let path = "/Users/0123456789abcdef0123456789abcdef/Items/13?q=1";
    for (url, present, range, expected) in [
        (path, true, false, "gzip, deflate, br"),
        (path, false, false, "identity"),
        (path, true, true, "identity"),
        (&path.to_ascii_lowercase(), true, false, "identity"),
        ("/unmatched", true, false, "gzip"),
    ] {
        let mut exchange = exchange(&scripts, host, url, &mut session);
        let mut headers = HeaderMap::new();
        if present {
            headers.insert(
                HeaderName::from_static("accept-encoding"),
                HeaderValue::from_static("gzip"),
            );
        }
        if range {
            headers.insert(
                HeaderName::from_static("range"),
                HeaderValue::from_static("bytes=1-3"),
            );
        }
        assert!(exchange.process(&mut headers, None, None).is_none());
        assert_eq!(
            headers.get("accept-encoding").unwrap().as_bytes(),
            expected.as_bytes()
        );
    }
    assert_eq!(
        response(&scripts, host, path, &mut session, "input"),
        "reviewed"
    );
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_legacy_host_requires_exact_https_authority() {
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let text = &rows.iter().find(|row| row.1 == "qx-168").unwrap().2;
    let (_, plan) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
    let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
    assert_eq!(plan.manifest().actions, 3);
    assert_eq!(plan.manifest().scripts.len(), 2);
    let legacy = "apiios_dq.xiangha.com";
    let standard = "apiios.xiangha.com";
    assert!(plan.permits(legacy, 443));
    assert!(!plan.permits("appweb_dq.xiangha.com", 443));
    for declaration in [
        "*.xiangha.com",
        "*.xiangha.com, -apiios_dq.xiangha.com",
        "apiios_dq.xiangha.com:8443",
        "apiios_dq.xiangha.com, -*.xiangha.com",
    ] {
        let other =
            HttpModule::parse(&format!("hostname = {declaration}\n^https:// url reject")).unwrap();
        assert!(!other.permits(legacy, 443));
    }
    assert!(
        !HttpModule::parse("^https:// url reject")
            .unwrap()
            .permits(legacy, 443)
    );
    assert!(HttpModule::parse("hostname = api_*.xiangha.com\n^https:// url reject").is_err());
    let wasm = plan
        .manifest()
        .scripts
        .iter()
        .map(|id| {
            let body = if id.ends_with("/CaiPuDaQuan.js") {
                "legacy"
            } else {
                "standard"
            };
            (
                id.clone(),
                tests::fixture(
                    "invalid",
                    &format!(r#"{{"action":"forward","body":"{body}"}}"#),
                ),
            )
        })
        .collect();
    let scripts = MitmScripts::default();
    scripts
        .install_module(
            "mobile",
            &[legacy.to_ascii_uppercase(), standard.into()],
            443,
            plan,
            &wasm,
            true,
        )
        .unwrap();
    let mut session = ResponseSession::default();
    assert_eq!(
        response(&scripts, legacy, "/v3/list", &mut session, "{}"),
        "legacy"
    );
    assert_eq!(
        response(&scripts, standard, "/main1/list", &mut session, "{}"),
        "standard"
    );
    assert!(scripts.remove("mobile", "APIIOS_DQ.xiangha.com.", 443));
    assert!(!scripts.bound_https("mobile", legacy, 443));
    assert!(scripts.bound_https("mobile", standard, 443));
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_object_pruning_requires_explicit_review_and_retains_arrays() {
    use crate::engine::{Config, ModuleRepair};
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let compile = |text: &str| {
        ProfileEdits::parse_module_with_repairs(
            text,
            &Default::default(),
            false,
            &[],
            &[(24, ModuleRepair::JqPruneObjectValues)].into(),
        )
    };
    for id in ["sg-455", "sg-456"] {
        let text = &rows.iter().find(|row| row.1 == id).unwrap().2;
        assert!(ProfileEdits::parse_module(text, &Default::default()).is_err());
        for altered in [
            text.replace("else .end", "else . end"),
            text.replace(".name as", ".title as"),
            text.replace("http-response-jq", "http-request-jq"),
            text.replace("\"游戏\"", "42"),
            text.replace("\"游戏\"", r#""1","2","3","4","5""#),
            text.replace("\"游戏\"", r#""game"]|del(.data)|["x""#),
        ] {
            assert!(compile(&altered).is_err());
        }
        let (edits, plan) = compile(text).unwrap();
        let (_, report) = edits
            .apply(Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap())
            .unwrap();
        assert_eq!(report.repaired_syntax_lines, [24]);
        assert_eq!(report.rules, 9);
        assert!(report.skipped_rules.is_empty() && report.skipped_sections.is_empty());
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        assert_eq!(plan.manifest().actions, 16);
        assert!(plan.manifest().scripts.is_empty() && plan.manifest().files.is_empty());
        let scripts = MitmScripts::default();
        let hosts = [
            "gateway.kugou.com".to_owned(),
            "gatewayretry.kugou.com".to_owned(),
        ];
        scripts
            .install_module("mobile", &hosts, 443, plan, &HashMap::new(), false)
            .unwrap();
        let mut session = ResponseSession::default();
        for host in &hosts {
            let output = response(
                &scripts,
                host,
                "/ocean/v3/tab/list_v1",
                &mut session,
                r#"{"a":{"name":"游戏"},"b":{"name":"音乐","sub":{"name":"K歌"}},"c":false,"d":[{"name":"游戏"}],"e":{"name":"小说"},"f":{"name":"长相思2"},"g":{"name":"AI帮唱"}}"#,
            );
            assert_eq!(
                output,
                r#"{"b":{"name":"音乐"},"c":false,"d":[{"name":"游戏"}]}"#
            );
            let mut ad = exchange(&scripts, host, "/adp/ad/banner", &mut session);
            assert_eq!(
                ad.process(&mut HeaderMap::new(), None, None)
                    .unwrap()
                    .body
                    .as_ref(),
                b"{}"
            );
        }
    }
}

#[test]
#[ignore = "set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_iqiyi_executes_after_the_host_omits_the_empty_program() {
    use crate::engine::ModuleImportOptions;
    let rows: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let cards = "cards.iqiyi.com";
    let menus = "iface2.iqiyi.com";
    let comments = "comment-card.iqiyi.com";
    let scripts = MitmScripts::default();
    for id in ["sg-321", "sg-322", "sg-323", "sg-324"] {
        let text = &rows.iter().find(|r| r.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module_with_options(
            text,
            &Default::default(),
            ModuleImportOptions {
                skip_empty_jq: true,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        scripts
            .install_module(
                "mobile",
                &[cards.into(), menus.into(), comments.into()],
                443,
                plan,
                &HashMap::new(),
                false,
            )
            .unwrap();
        for (host, path, body, expected) in [
            (
                cards,
                "/waterfall-plt/3.0/feed?a=1",
                r#"{"base":{"statistics":{"ad_str":0}},"rows":[1,{"block_class":""},{"a":{"block_class":[]}},[{"block_class":false}]],"m":{"block_class":{"block_class":true}}}"#,
                r#"{"base":{},"rows":[1,{},[{"block_class":false}]]}"#,
            ),
            (
                cards,
                "/views_plt/3.0/player_tabs_v2?x",
                r#"{"kv_pair":{"activity_tab":1},"cards":[{"alias_name":"play_chat_entrance"},{"children":[{"block_class":1},{"id":4}]}]}"#,
                r#"{"kv_pair":{},"cards":[{"children":[{"id":4}]}]}"#,
            ),
            (
                cards,
                "/views_search/3.0/hot_query_search?x",
                r#"{"cards":[{"alias_name":"ad_trueview"},{"alias_name":"keep"}],"base":{"statistics":{"ad_str":true}}}"#,
                r#"{"cards":[{"alias_name":"keep"}],"base":{}}"#,
            ),
            (
                comments,
                "/views_comment/3.0/long_video_comments?x",
                r#"{"cards":[{}, {"alias_name":null}]}"#,
                r#"{"cards":[{"alias_name":null}]}"#,
            ),
            (
                menus,
                "/aggregate/3.0/getMyMenus?x",
                r#"{"data":[{"menuList":[{"statistic2":{"block":"wd_liebiao_3"}},4]},{"statistic":{"block":"wd_liebiao_2"},"menuList":[4]},{"menuList":[{},null]},{}]}"#,
                r#"{"data":[{"menuList":[{},null]},{}]}"#,
            ),
        ] {
            assert_eq!(
                response(&scripts, host, path, &mut ResponseSession::default(), body),
                expected,
                "{id} {host}{path}"
            );
        }
    }
}

#[test]
fn surge_selects_one_script_per_phase_before_buffering_or_checking_limits() {
    let scripts = MitmScripts::default();
    let source = r#"[Script]
first = type=http-request,pattern=^https://a[.]test/one$,script-path=https://a.test/one.js
later = type=http-request,pattern=^https://a[.]test/,requires-body=1,max-size=1,script-path=https://a.test/later.js
http-response ^https://a[.]test/one$ requires-body=1,max-size=3,script-path=https://a.test/one.js
fallback = type=http-response,pattern=^https://a[.]test/,script-path=https://a.test/later.js
[Header Rewrite]
http-response ^https://a[.]test/ header-add X-Robots-Tag noindex"#;
    let programs = HashMap::from([
        (
            "https://a.test/one.js".into(),
            tests::fixture(
                r#"{"action":"forward","headers":{"dnt":"1"}}"#,
                r#"{"action":"forward","body":"yes"}"#,
            ),
        ),
        (
            "https://a.test/later.js".into(),
            tests::fixture("invalid", "invalid"),
        ),
    ]);
    let plan = HttpModule::parse(source).unwrap();
    let rebuilt = HttpModule::parse(&plan.manifest().text).unwrap();
    scripts
        .install_module("mobile", &["a.test".into()], 443, rebuilt, &programs, true)
        .unwrap();
    let mut session = ResponseSession::default();
    let mut request = exchange(&scripts, "a.test", "/one", &mut session);
    assert!(!request.needs_body(false));
    assert!(!request.upload_exceeds_limit(4));
    let mut headers = HeaderMap::new();
    assert!(request.process(&mut headers, None, None).is_none());
    assert_eq!(headers.get("dnt").unwrap().as_bytes(), b"1");
    assert!(request.accepts_body(true, Some(3)));
    assert!(!request.accepts_body(true, Some(4)));
    for (input, expected) in [("abc", "yes"), ("abcd", "abcd")] {
        let mut data = input.as_bytes().to_vec();
        let mut headers = HeaderMap::new();
        assert!(
            request
                .process(&mut headers, Some(StatusCode::OK), Some(&mut data))
                .is_none()
        );
        assert_eq!(data, expected.as_bytes());
        assert_eq!(headers.get("x-robots-tag").unwrap().as_bytes(), b"noindex");
    }
    let other = exchange(&scripts, "a.test", "/two", &mut session);
    assert!(other.needs_body(false) && other.upload_exceeds_limit(2));
    assert!(!other.needs_body(true));
}

#[test]
fn session_updates_require_opt_in_and_all_response_rules_to_succeed() {
    let scripts = MitmScripts::default();
    // QX rewrites can run in sequence. A failure after staging the first
    // script's update must discard it even when both scripts were authorized.
    let source = "^https://a.test/ url script-response-body https://a.test/t.js\n^https://a.test/bad url script-response-body https://a.test/u.js";
    let programs = HashMap::from([
        (
            "https://a.test/t.js".into(),
            tests::fixture("invalid", r#"{"action":"forward","state":"value"}"#),
        ),
        (
            "https://a.test/u.js".into(),
            tests::fixture(
                "invalid",
                r#"{"action":"forward","headers":{"host":"forbidden"}}"#,
            ),
        ),
    ]);
    let install = |enabled| {
        let plan = HttpModule::parse(source).unwrap();
        scripts
            .install_module(
                "mobile",
                &["a.test".into()],
                443,
                if enabled {
                    plan.with_response_state()
                } else {
                    plan
                },
                &programs,
                true,
            )
            .unwrap();
    };
    let mut session = ResponseSession::default();
    let attempt = |session: &mut ResponseSession, path: &str, code| {
        let mut exchange = exchange(&scripts, "a.test", path, session);
        let reply = exchange
            .process(&mut HeaderMap::new(), Some(code), Some(&mut vec![]))
            .map(|reply| reply.code);
        if reply.is_none() {
            exchange.response_sent();
        }
        reply
    };
    install(false);
    assert_eq!(
        attempt(&mut session, "/", StatusCode::OK),
        Some(StatusCode::BAD_GATEWAY)
    );
    install(true);
    assert_eq!(
        attempt(&mut session, "/", StatusCode::FORBIDDEN),
        Some(StatusCode::BAD_GATEWAY)
    );
    assert!(session.input(0).is_null());
    {
        let mut not_sent = exchange(&scripts, "a.test", "/", &mut session);
        assert!(
            not_sent
                .process(
                    &mut HeaderMap::new(),
                    Some(StatusCode::OK),
                    Some(&mut vec![])
                )
                .is_none()
        );
    }
    assert!(session.input(0).is_null());
    assert_eq!(
        scripts
            .state_bytes
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert_eq!(
        attempt(&mut session, "/bad", StatusCode::OK),
        Some(StatusCode::BAD_GATEWAY)
    );
    assert!(session.input(0).is_null());
    assert_eq!(attempt(&mut session, "/", StatusCode::OK), None);
    assert_eq!(session.input(0).as_str(), Some("value"));
    assert!(session.input(1).is_null());
    for value in [
        Value::Null,
        Value::Bool(false),
        Value::String("x".repeat(state::MAX_STATE + 1)),
    ] {
        let mut invalid = nextjson::json!({"action":"forward","state":value});
        assert!(state::take_update(&mut invalid).is_err());
    }
    let plan = HttpModule::parse(&source.replace("script-response", "script-request"))
        .unwrap()
        .with_response_state();
    assert!(
        scripts
            .install_module("mobile", &["a.test".into()], 443, plan, &programs, true)
            .is_err()
    );
}

#[test]
fn separate_text_requires_a_forward_decision_and_an_authorized_utf8_response() {
    let spec = Some(ScriptBody {
        binary: false,
        max_bytes: 3,
    });
    for value in ["", "x\0y", "中"] {
        let output = format!("{{\"action\":\"forward\"}}\0{value}");
        let (
            Decision::Forward {
                body: Some(body), ..
            },
            None,
        ) = script_output(&output, true, spec, false, true).unwrap()
        else {
            panic!()
        };
        assert_eq!(body, value.as_bytes());
    }
    let text = "{\"action\":\"forward\"}\0abc";
    assert!(script_output(text, true, spec, false, false).is_err());
    assert!(script_output(text, false, spec, false, true).is_err());
    assert!(script_output(text, true, None, false, true).is_err());
    assert!(
        script_output(
            text,
            true,
            Some(ScriptBody {
                binary: true,
                max_bytes: 3
            }),
            false,
            true
        )
        .is_err()
    );
    for invalid in [
        "{\"action\":\"forward\"}\0abcd",
        "{\"action\":\"forward\",\"body\":\"dup\"}\0a",
        "{\"action\":\"respond\",\"status\":200,\"body\":\"ok\"}\0a",
        "{\"action\":\"forward\",\"state\":\"x\"}\0a",
        "{\"action\":\"forward\",\"action\":\"forward\"}\0a",
    ] {
        assert!(script_output(invalid, true, spec, false, true).is_err());
    }
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_runs_in_the_metered_engine() {
    let program = JsonTransform::compile(&guest()).unwrap();
    for (script, host, path, body, expected) in [
        (
            AMAP,
            "m5.amap.com",
            "/ws/faas/amap-navigation/main-page-assets",
            r#"{"data":{"pull3":{"msgs":[{"id":"x:LBA:1"},{"id":"traffic"}]}}}"#,
            r#"{"data":{"pull3":{"msgs":[{"id":"traffic"}]}}}"#,
        ),
        (
            XHS,
            "edith.xiaohongshu.com",
            "/api/sns/v6/homefeed",
            r#"{"data":[{"ads_info":null},{"id":"visible","related_ques":[1]}]}"#,
            r#"{"data":[{"id":"visible"}]}"#,
        ),
        (
            XIANYU,
            "g-acs.m.goofish.com",
            "/gw/mtop.taobao.idle.local.home/1.0/",
            r#"{"data":{"sections":[{"bizType":"AD"},{"id":"item"}]}}"#,
            r#"{"data":{"sections":[{"id":"item"}]}}"#,
        ),
    ] {
        let doc = nextjson::json!({"script_path":script,"host":host,"port":443,"phase":"response","status":200,"path":path,"has_query":true,"body":body,"state":null});
        let input = nextjson::to_string(&doc).unwrap();
        program
            .run(input, 16 << 20, 10_000_000, BODY_LIMIT, |s, usage| {
                let output = codec::json(s).unwrap();
                assert_eq!(output["action"].as_str(), Some("forward"));
                assert_eq!(output["body"].as_str(), Some(expected));
                eprintln!("{host} usage {usage:?}");
                Ok(())
            })
            .unwrap();
    }
    let description = "城市交通".repeat(32);
    let mut items = Vec::new();
    for id in 0..40 {
        items.push(nextjson::json!({"id":id,"model_type":"note","description":description}));
        items.push(nextjson::json!({"id":id,"ads_info":null}));
    }
    let body = nextjson::to_string(&nextjson::json!({"data":items})).unwrap();
    let input = nextjson::to_string(&nextjson::json!({"script_path":XHS,"host":"edith.xiaohongshu.com","port":443,"phase":"response","path":"/api/sns/v6/homefeed","has_query":true,"body":body})).unwrap();
    let legacy = program
        .run(input, 16 << 20, 10_000_000, BODY_LIMIT, |s, usage| {
            let decision = codec::json(s).unwrap();
            let result = codec::json(decision["body"].as_str().unwrap()).unwrap();
            assert_eq!(result["data"].as_array().unwrap().len(), 40);
            assert_eq!(
                result["data"][39]["description"].as_str(),
                Some(description.as_str())
            );
            eprintln!("80 mixed records, usage {usage:?}");
            Ok((decision["body"].as_str().unwrap().to_owned(), usage))
        })
        .unwrap();
    assert!(program.supports_http_text());
    let (result, usage) = text_feed(&program, &body).unwrap();
    assert_eq!(result.as_deref(), Some(legacy.0.as_str()));
    assert!(usage.fuel < legacy.1.fuel);
    assert!(usage.input_bytes < legacy.1.input_bytes);
    assert!(usage.output_bytes < legacy.1.output_bytes);
    assert!(text_feed(&program, &legacy.0).unwrap().0.is_none());
}

fn text_feed(
    program: &JsonTransform,
    body: &str,
) -> std::result::Result<(Option<String>, crate::engine::script::ScriptUsage), ScriptError> {
    text_feed_at(program, "/api/sns/v6/homefeed", body)
}

fn text_feed_at(
    program: &JsonTransform,
    path: &str,
    body: &str,
) -> std::result::Result<(Option<String>, crate::engine::script::ScriptUsage), ScriptError> {
    let header = nextjson::to_string(&nextjson::json!({"script_path":XHS,"host":"edith.xiaohongshu.com","port":443,"phase":"response","path":path,"has_query":true})).unwrap();
    let spec = Some(ScriptBody {
        binary: false,
        max_bytes: BODY_LIMIT,
    });
    let start = std::time::Instant::now();
    let result = program.run(
        TransformInput::http_text(header, body),
        16 << 20,
        10_000_000,
        BODY_LIMIT + MAX_HEAD,
        |s, usage| {
            let (Decision::Forward { body, .. }, None) = script_output(s, true, spec, false, true)?
            else {
                return Err(ScriptError::Output);
            };
            Ok((body.map(|b| String::from_utf8(b).unwrap()), usage))
        },
    );
    eprintln!(
        "HTTP text {} bytes in {:?}, {:?}",
        body.len(),
        start.elapsed(),
        result.as_ref().map(|(_, u)| u)
    );
    result
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_qx_applet_scans_large_strings_within_budget() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let run = |script: &str, host: &str, path: &str, body: &str, expected: Option<&str>| {
        let header = nextjson::to_string(&nextjson::json!({"script_path":script,"host":host,"port":443,"phase":"response","status":200,"path":path,"has_query":false})).unwrap();
        program
            .run(
                TransformInput::http_text(header, body),
                16 << 20,
                10_000_000,
                BODY_LIMIT + MAX_HEAD,
                |out, usage| {
                    assert!(out.split_once('\0').map(|s| s.1) == expected);
                    assert!(usage.linear_memory_bytes < 3 << 20, "{usage:?}");
                    eprintln!("{host} {} bytes {usage:?}", body.len());
                    Ok(())
                },
            )
            .unwrap();
    };
    let base = r#"{"ad":true,"showAd":1,"title":"adunit-1"}"#;
    let body = base.replace(
        "adunit-1",
        &format!("{}adunit-1", "a".repeat(BODY_LIMIT - base.len())),
    );
    assert_eq!(body.len(), BODY_LIMIT);
    run(
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/zhangshanggongjiao.js",
        "wx.mygolbs.com",
        "/WxBusServer/ApiData.do",
        &body,
        Some(&body.replace(":1,", ":0,")),
    );
    let applet = |input: &str, expected: Option<&str>| {
        run(
            "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/applet.js",
            "www.bbkj.work",
            "/wp-json/wp/v2/posts",
            input,
            expected,
        )
    };
    let clean = body.replace("true", "false").replace("adunit-1", "");
    applet(&body, Some(&clean));
    applet(&clean, None);
    applet(&body.replace("adunit-1", "keep-001"), None);
    let prefix = r#"中\u00adunit-\"\ud83d\ude04"#;
    let mixed = base.replace(
        "adunit-1",
        &format!(
            "{prefix}{}adunit-1",
            "u".repeat(BODY_LIMIT - base.len() - prefix.len())
        ),
    );
    assert_eq!(mixed.len(), BODY_LIMIT);
    let expected = mixed.replace("true", "false").replace("adunit-1", "");
    applet(&mixed, Some(&expected));
    applet(&mixed.replace("adunit-1", r"ad\ud800"), None);
    let cjk = base.replace(
        "adunit-1",
        &format!("{}adunit-1", "中文字".repeat((BODY_LIMIT - base.len()) / 9)),
    );
    let expected = cjk.replace("true", "false").replace("adunit-1", "");
    applet(&cjk, Some(&expected));
    let dense = base.replace(
        "adunit-1",
        &format!("{}adunit-1", "du".repeat((BODY_LIMIT - base.len()) / 2)),
    );
    applet(
        &dense,
        Some(&dense.replace("true", "false").replace("adunit-1", "")),
    );
    applet(base, Some(r#"{"ad":false,"showAd":1,"title":""}"#));
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_ad_codes_fit_the_body_budget_and_preserve_wire_numbers() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let header = nextjson::to_string(&nextjson::json!({
        "script_path":"https://raw.githubusercontent.com/app2smile/rules/master/js/adsense.js",
        "host":"mi.gdt.qq.com", "port":443, "method":"GET", "path":"/gdt_mview.fcg",
        "has_query":true, "phase":"response", "status":200
    }))
    .unwrap();
    let run = |body: &str, expected: Option<&str>| {
        program
            .run(
                TransformInput::http_text(header.clone(), body),
                16 << 20,
                10_000_000,
                BODY_LIMIT + MAX_HEAD,
                |s, usage| {
                    let mut parts = s.splitn(2, '\0');
                    assert_eq!(parts.next(), Some(r#"{"action":"forward"}"#));
                    assert!(
                        parts.next() == expected,
                        "unexpected output for {} bytes",
                        body.len()
                    );
                    assert!(usage.linear_memory_bytes < 3 << 20, "{usage:?}");
                    eprintln!("GDT {} bytes, {usage:?}", body.len());
                    Ok(())
                },
            )
            .unwrap();
    };
    let prefix = r#"{ "r\u0065t" : 0 , "price":-1.230e+3, "payload":""#;
    let mut body = format!("{prefix}{}\"}}", "z".repeat(BODY_LIMIT - prefix.len() - 7));
    let expected = body.replace(" : 0 ", " : 102006 ");
    assert_eq!(expected.len(), BODY_LIMIT);
    run(&body, Some(&expected));
    // Input still fits, but expansion would exceed the output limit.
    body.push(' ');
    run(&body, None);
    for bad in [
        r#"{"ret":0,"ret":1}"#,
        r#"{"ret":0}x"#,
        r#"{"ret":0,"nested":[}"#,
    ] {
        run(bad, None);
    }
    run(r#"{"ret":0}"#, Some(r#"{"ret":102006}"#));
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_nested_feeds_preserve_source_bytes_at_the_body_cap() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let cut = r#"{"recommend_reason":"recommend_user","model_type":"ad"},"#;
    let prefix = r#"{"data":{"items":["#;
    let row = r#"{"model_type":"note", "price":1.270e+01,"text":""}]},"next":-0}"#;
    let row = row.replace(
        "\"\"",
        &format!(
            "\"{}\"",
            "a".repeat(BODY_LIMIT - prefix.len() - cut.len() - row.len())
        ),
    );
    let body = format!("{prefix}{cut}{row}");
    let expected = format!("{prefix}{row}");
    assert_eq!(body.len(), BODY_LIMIT);
    for path in ["/api/sns/v3/search/notes", "/api/sns/v4/followfeed"] {
        let (result, usage) = text_feed_at(&program, path, &body).unwrap();
        assert_eq!(result.as_deref().map(str::len), Some(expected.len()));
        assert!(result.as_deref() == Some(&expected));
        assert!(
            usage.linear_memory_bytes <= (1536 << 10) + BODY_LIMIT,
            "{usage:?}"
        );
    }
    let dense = format!("{{\"ignored\":[{}0]}}", "0,".repeat(400_000));
    let (result, usage) = text_feed_at(&program, "/api/sns/v3/followfeed", &dense).unwrap();
    assert!(result.is_none());
    assert!(usage.fuel < 200_000, "{usage:?}");
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_skips_unrelated_dense_rpc_payloads_before_decoding() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let script = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v13.js";
    let header = nextjson::to_string(&nextjson::json!({
        "script_path":script, "host":"gw.xiaocantech.com", "port":443, "phase":"response",
        "path":"/rpc", "rpc_method":"OrderService.List", "status":200
    }))
    .unwrap();
    let dense = format!("{{\"orders\":[{}0]}}", "0,".repeat(250_000));
    assert!(dense.len() < 524288);
    program
        .run(
            TransformInput::http_text(header, &dense),
            16 << 20,
            10_000_000,
            MAX_HEAD,
            |output, usage| {
                assert_eq!(output, r#"{"action":"forward"}"#);
                assert!(usage.fuel < 200_000, "{usage:?}");
                eprintln!("Unrelated Xiaocan RPC {usage:?}");
                Ok(())
            },
        )
        .unwrap();
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_payload_limits_and_recovery() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let small = r#"{"data":[{"ads_info":{}},{"description":""}]}"#;
    for size in [64 << 10, 256 << 10, 512 << 10, BODY_LIMIT] {
        let body = small.replace("\"\"", &format!("\"{}\"", "a".repeat(size - small.len())));
        assert_eq!(body.len(), size);
        match text_feed(&program, &body) {
            Ok((Some(out), usage)) => {
                assert_eq!(out, body.replace("{\"ads_info\":{}},", ""));
                // The guest compacts in its input buffer. A second body-sized
                // allocation at 1 MiB would exceed this limit.
                assert!(
                    usage.linear_memory_bytes <= (1536 << 10) + size,
                    "{usage:?}"
                );
            }
            other => panic!("unexpected result for {size}: {:?}", other.map(|(_, u)| u)),
        }
    }
    let dense = format!("{{\"data\":[{}0]}}", r#"{"ads_info":{}},"#.repeat(60_000));
    assert!(dense.len() <= BODY_LIMIT);
    let (result, usage) = text_feed(&program, &dense).unwrap();
    assert_eq!(result.as_deref(), Some(r#"{"data":[0]}"#));
    assert!(
        usage.linear_memory_bytes <= (1536 << 10) + dense.len(),
        "{usage:?}"
    );
    // Repeated pairs can use a validated pattern for the deleted intervals.
    let varied = format!(
        "{{\"data\":[{}0]}}",
        r#"{"ads_info":0},{"id":1},"#.repeat(30_000)
    );
    let (result, usage) = text_feed(&program, &varied).unwrap();
    let expected = format!("{{\"data\":[{}0]}}", r#"{"id":1},"#.repeat(30_000));
    assert!(result.as_deref() == Some(&expected));
    assert!(usage.linear_memory_bytes < 3 << 20, "{usage:?}");
    // Distinct positive IDs of the same width can reuse the validated shape.
    // Check the entire output across every decimal width transition.
    let mut unique = String::from(r#"{"data":["#);
    let mut expected = unique.clone();
    let mut heterogeneous = unique.clone();
    for id in 0..30_000 {
        use std::fmt::Write;
        write!(unique, "{{\"ads_info\":{id}}},{{\"id\":{id}}},").unwrap();
        write!(expected, "{{\"id\":{id}}},").unwrap();
        write!(heterogeneous, r#"{{"id":"{id}","rank":{id}}},"#).unwrap();
    }
    unique.push_str("0]}");
    expected.push_str("0]}");
    assert!(unique.len() <= BODY_LIMIT);
    let (result, usage) = text_feed(&program, &unique).unwrap();
    assert!(result.as_deref() == Some(&expected));
    assert!(
        usage.fuel < 7_000_000 && usage.linear_memory_bytes < 3 << 20,
        "{usage:?}"
    );
    // Quoted decimal IDs and ranks change together. The final deletion
    // ensures the guest must produce and return the full compacted output.
    let mut quoted = heterogeneous.clone();
    quoted.push_str(r#"{"ads_info":true}]}"#);
    heterogeneous.pop();
    heterogeneous.push_str("]}");
    assert_eq!(quoted.len(), 817_808);
    let (result, usage) = text_feed(&program, &quoted).unwrap();
    assert!(result.as_deref() == Some(&heterogeneous));
    assert!(
        usage.fuel < 8_000_000 && usage.linear_memory_bytes < 3 << 20,
        "{usage:?}"
    );
    // The ID prefix stays fixed within each run. Compare every returned byte,
    // including the row on each side of a decimal width transition.
    let mut prefixed = String::from(r#"{"data":["#);
    let mut heterogeneous = prefixed.clone();
    for id in 0..30_000 {
        use std::fmt::Write;
        write!(prefixed, r#"{{"id":"r{id}","rank":{id}}},"#).unwrap();
        write!(heterogeneous, r#"{{"id":"{id}x","rank":{id}}},"#).unwrap();
    }
    let mut expected = prefixed.clone();
    expected.pop();
    expected.push_str("]}");
    prefixed.push_str(r#"{"ads_info":true}]}"#);
    assert_eq!(prefixed.len(), 847_808);
    let (result, usage) = text_feed(&program, &prefixed).unwrap();
    assert!(result.as_deref() == Some(&expected));
    assert!(
        usage.fuel < 8_000_000 && usage.linear_memory_bytes < 3 << 20,
        "{usage:?}"
    );
    // A constant suffix is part of the following field's validated prefix.
    let mut expected = heterogeneous.clone();
    expected.pop();
    expected.push_str("]}");
    heterogeneous.push_str(r#"{"ads_info":true}]}"#);
    assert_eq!(heterogeneous.len(), prefixed.len());
    let (result, usage) = text_feed(&program, &heterogeneous).unwrap();
    assert!(result.as_deref() == Some(&expected));
    assert!(
        usage.fuel < 8_000_000 && usage.linear_memory_bytes < 3 << 20,
        "{usage:?}"
    );
    // Vary the suffix on every record to force full decoding. A budget trap
    // must not leak edits or poison the next independent invocation.
    let mut heterogeneous = heterogeneous.into_bytes();
    for b in heterogeneous.iter_mut().filter(|b| **b == b'x').step_by(2) {
        *b = b'y';
    }
    let heterogeneous = String::from_utf8(heterogeneous).unwrap();
    assert_eq!(
        text_feed(&program, &heterogeneous).unwrap_err(),
        ScriptError::Execution
    );
    assert_eq!(
        text_feed(&program, small).unwrap().0.as_deref(),
        Some(r#"{"data":[{"description":""}]}"#)
    );
}

#[test]
fn qx_response_selection_keeps_static_actions_conditions_and_exclusions() {
    const ID: &str = "https://scripts.example/one.js";
    const OMIT: &str = "https://scripts.example/two.js";
    let text = format!(
        "\u{feff}/*\nnotes\n*/\n[rewrite_local]\n\
        hostname = *.test, -private.test\n\
        ^https://a[.]test/ignore url script-response-body {OMIT}\n\
        ^https://a[.]test/jq url jsonjq-response-body '.one=true'\n\
        ^https://a[.]test/jq url jsonjq-response-body '.two=true'\n\
        ^https://a[.]test/a ^POST url-and-header script-response-body {ID}\n\
        ^https://a[.]test/off url reject\n\
        ^https://a[.]test/b url script-response-body {ID}\n\
        ^https://a[.]test/ignore2 url script-response-body {OMIT}"
    )
    .replace('\n', "\r\n");
    let full = HttpModule::parse(&text).unwrap();
    assert_eq!(full.manifest().scripts, [OMIT, ID]);
    let plan = HttpModule::parse_qx_responses(&text, &[ID]).unwrap();
    assert_eq!(plan.manifest().scripts, [ID]);
    assert_eq!(plan.manifest().actions, 5);
    assert!(!plan.manifest().text.contains(OMIT));
    let restored = HttpModule::parse(&plan.manifest().text).unwrap();
    for module in [&plan, &restored] {
        assert!(module.permits("a.test", 443));
        assert!(!module.permits("private.test", 443));
        assert!(!module.permits_cleartext("a.test", 80));
        let matches = |path: &str, method| {
            module.matching(
                &format!("https://a.test{path}"),
                path,
                method,
                &HeaderMap::new(),
            )
        };
        assert!(matches("/a", "GET").is_empty());
        assert!(matches("/ignore2", "POST").is_empty());
        assert_eq!(matches("/jq", "GET"), [0]);
        assert_eq!(matches("/a", "POST"), [1]);
        assert_eq!(matches("/off", "GET"), [2]);
        assert_eq!(matches("/b", "GET"), [3]);
    }
    for ids in [&[][..], &[ID, ID], &["missing"]] {
        assert!(HttpModule::parse_qx_responses(&text, ids).is_err());
    }
    for invalid in [
        text.replace("/ignore2", "/["),
        text.replacen("script-response-body", "script-request-body", 1),
        text.replacen("script-response-body", "script-response-header", 1),
        format!("{text}\n[General]\nforce-http-engine-hosts = %APPEND% a.test"),
        format!("^https://a[.]test/a url script-response-body {ID}"),
    ] {
        assert!(
            HttpModule::parse_qx_responses(&invalid, &[ID]).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn qx_binary_opt_in_is_local_to_one_response_identifier() {
    const ID: &str = "https://scripts.example/body.js";
    let line = format!("^https://a[.]test/ url script-response-body {ID}");
    let parse = |text: &str| HttpModule::parse(&format!("hostname = a.test\n{text}")).unwrap();
    let text = format!("{line}\n{}", line.replace("test/", "test/second/"));
    let plan = parse(&text).with_qx_binary_response(ID).unwrap();
    assert!(plan.manifest().binary_body);
    assert!(
        !HttpModule::parse(&plan.manifest().text)
            .unwrap()
            .manifest()
            .binary_body
    );
    assert!(plan.with_qx_binary_response(ID).is_err());
    assert!(parse(&text).with_qx_binary_response("missing").is_err());
    for ty in [
        "script-response-header",
        "script-request-body",
        "script-request-header",
    ] {
        let mixed = format!("{line}\n{}", line.replace("script-response-body", ty));
        assert!(parse(&mixed).with_qx_binary_response(ID).is_err());
    }
    let legacy = HashMap::from([(
        ID.into(),
        tests::fixture("invalid", r#"{"action":"forward"}"#),
    )]);
    assert!(
        MitmScripts::default()
            .install_module(
                "mobile",
                &["a.test".into()],
                443,
                parse(&line).with_qx_binary_response(ID).unwrap(),
                &legacy,
                true
            )
            .is_err()
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_tieba_runs_binary_and_adjacent_json_rules() {
    const HOST: &str = "tiebac.baidu.com";
    const PROTO: &str =
        "https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let source = &docs.iter().find(|r| r.1 == "qx-284").unwrap().2;
    let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
    let source = plan.unwrap();
    let text = &source.manifest().text;
    let scripts = MitmScripts::default();
    let programs = HashMap::from([(PROTO.into(), guest())]);
    for authorized in [false, true] {
        let mut plan = HttpModule::parse(text).unwrap();
        assert_eq!(plan.manifest().scripts, [PROTO]);
        assert!(!plan.manifest().binary_body);
        assert!(!plan.permits_cleartext("c.tieba.baidu.com", 80));
        plan = plan.with_qx_binary_response(PROTO).unwrap();
        if authorized {
            plan = plan
                .with_query_condition(PROTO, "cmd", &["302001", "309751"])
                .unwrap();
        }
        scripts
            .install_module("mobile", &[HOST.into()], 443, plan, &programs, true)
            .unwrap();
        let process = |path, body: &[u8]| {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, HOST, path, &mut session);
            let mut data = body.to_vec();
            assert!(ex.needs_body(true));
            assert!(ex.process(&mut HeaderMap::new(), None, None).is_none());
            assert!(
                ex.process(&mut HeaderMap::new(), Some(StatusCode::OK), Some(&mut data))
                    .is_none()
            );
            data
        };
        let post = &[18, 8, 50, 6, 178, 3, 0, 154, 4, 0, 26, 1, 255];
        assert_eq!(
            process("/c/f/pb/page?cmd=302001", post),
            if authorized {
                &[18, 2, 50, 0, 26, 1, 255][..]
            } else {
                post
            }
        );
        assert_eq!(process("/c/f/pb/page?cmd=302001&cmd=309751", post), post);
        assert_eq!(
            process(
                "/c/f/excellent/personalized?cmd=1",
                &[18, 10, 18, 3, 138, 7, 0, 18, 3, 250, 4, 0]
            ),
            [18, 5, 18, 3, 250, 4, 0]
        );
        assert_eq!(
            process("/c/f/search/discover", br#"{"data":{"discover_list":[1]}}"#),
            br#"{"data":{"discover_list":[]}}"#
        );
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_bing_and_cainiao_execute_the_archived_https_declarations() {
    const BING: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bing.js";
    const CAINIAO: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/cainiao_json.js";
    const AMDC: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amdc.js";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let scripts = MitmScripts::default();
    let wasm = guest();
    let load = |id: &str, host: &str, ids: &[&str]| {
        let source = &docs.iter().find(|r| r.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        assert_eq!(plan.manifest().scripts, ids);
        assert!(!plan.permits_cleartext(host, 80));
        let programs = ids
            .iter()
            .map(|id| (id.to_string(), wasm.clone()))
            .collect();
        scripts
            .install_module("mobile", &[host.into()], 443, plan, &programs, true)
            .unwrap();
    };
    let bing = "sapphire.api.microsoftapp.net";
    let cn = "acs.m.cainiao.com";
    load("qx-269", bing, &[BING]);
    load("qx-271", cn, &[AMDC, CAINIAO]);
    let check = |host: &str, path: &str, raw: &str, expected: &str| {
        assert_eq!(
            response(&scripts, host, path, &mut ResponseSession::default(), raw),
            expected
        );
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        let mut data = raw.as_bytes().to_vec();
        assert!(
            ex.process(
                &mut HeaderMap::new(),
                Some(StatusCode::FORBIDDEN),
                Some(&mut data)
            )
            .is_none()
        );
        assert_eq!(data, raw.as_bytes());
    };
    check(
        bing,
        "/config/api/v1/get?client=mobile",
        r#"{"data":{"apps":[{"appCategory":"Operation"},{"appName":"Maps"},{"appName":"Weather"}]}}"#,
        r#"{"data":{"apps":[{"appName":"Maps"}]}}"#,
    );
    check(
        cn,
        "/gw/mtop.cainiao.app.e2e.engine.page.fetch/1.0/",
        r#"{"data":{"data":{"banner":[],"orders":1.2300,"wallet":1}}}"#,
        r#"{"data":{"data":{"orders":1.2300}}}"#,
    );
    check(
        cn,
        "/gw/mtop.cainiao.nbpresentation.protocol.homepage.get.cn/2.0/",
        r#"{"data":{"result":{"dataList":[{"type":"todo_list_v860"}]}}}"#,
        r#"{"data":{"result":{"dataList":[]}}}"#,
    );
    check(
        cn,
        "/gw/mtop.cainiao.nbpresentation.homepage.merge.get.cn/1.0",
        r#"{"data":{"mtop.cainiao.nbpresentation.protocol.homepage.get.cn@3":{"data":{"result":{"dataList":[{"type":"big_banner_area_v870"}]}}}}}"#,
        r#"{"data":{"mtop.cainiao.nbpresentation.protocol.homepage.get.cn@3":{"data":{"result":{"dataList":[]}}}}}"#,
    );
    check(
        cn,
        "/gw/mtop.cainiao.adkeyword/1.0/",
        r#"{"data":{"result":{"adHotKeywords":["ad"]}}}"#,
        r#"{"data":{"result":{"adHotKeywords":[]}}}"#,
    );
    assert!(
        scripts
            .snapshot("mobile", "amdc.m.taobao.com", 443)
            .is_none()
    );
    assert!(
        scripts
            .snapshot("mobile", "other.cainiao.com", 443)
            .is_none()
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_applet_runs_both_guests_and_adjacent_actions() {
    const BUS: &str = "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/zhangshanggongjiao.js";
    const APPLET: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/applet.js";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let source = &docs.iter().find(|r| r.1 == "qx-267").unwrap().2;
    let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
    let text = plan.unwrap().manifest().text.clone();
    let plan = HttpModule::parse(&text).unwrap();
    assert_eq!(plan.manifest().actions, 5);
    assert_eq!(plan.manifest().scripts, [BUS, APPLET]);
    let bus = "wx.mygolbs.com";
    let posts = "www.bbkj.work";
    let wildcard = "sample-1.tslt.xyz";
    let public = "mp.weixin.qq.com";
    let blibee = "api.blibee.com";
    let sf = "ucmp.sf-express.com";
    let hosts = [bus, posts, wildcard, public, blibee, sf].map(String::from);
    let scripts = MitmScripts::default();
    let wasm = guest();
    let mut programs = HashMap::from([(BUS.to_owned(), wasm.clone())]);
    assert!(
        scripts
            .install_module(
                "mobile",
                &hosts,
                443,
                HttpModule::parse(&text).unwrap(),
                &programs,
                true
            )
            .is_err()
    );
    assert!(scripts.snapshot("mobile", bus, 443).is_none());
    programs.insert(APPLET.to_owned(), wasm);
    assert!(
        scripts
            .install_module(
                "mobile",
                &hosts,
                443,
                HttpModule::parse(&text).unwrap(),
                &programs,
                false
            )
            .is_err()
    );
    scripts
        .install_module("mobile", &hosts, 443, plan, &programs, true)
        .unwrap();
    for (host, path, body, expected) in [
        (
            bus,
            "/WxBusServer/ApiData.do?city=1",
            r#"{"showAd":1,"rows":[{"Ad_ab":1,"ad":true}],"n":-0}"#,
            r#"{"showAd":0,"rows":[{"Ad_ab":0,"ad":true}],"n":-0}"#,
        ),
        (
            posts,
            "/wp-json/ab_cd/mp/v1/posts?search=sample",
            r#"[{"ad":true,"excitationAd":"2","showAd":1,"id":1.02e3}]"#,
            r#"[{"ad":false,"excitationAd":"0","showAd":1,"id":1.02e3}]"#,
        ),
        (
            wildcard,
            "/wp-json/wp/v2/posts/25",
            r#"{"videoAdId":"token","unit":"adunit-demo"}"#,
            r#"{"videoAdId":"","unit":""}"#,
        ),
        (
            public,
            "/mp/getappmsgad?client=app",
            r#"{"advertisement":1}"#,
            r#"{"ddgksf2013":1}"#,
        ),
    ] {
        let run =
            |body: &str| response(&scripts, host, path, &mut ResponseSession::default(), body);
        assert_eq!(run(body), expected, "{host}{path}");
        assert_eq!(run(expected), expected);
        if host != public {
            let invalid = format!("{body}x");
            assert_eq!(run(&invalid), invalid);
            for status in [StatusCode::PARTIAL_CONTENT, StatusCode::FORBIDDEN] {
                let mut data = body.as_bytes().to_vec();
                let mut session = ResponseSession::default();
                let mut ex = exchange(&scripts, host, path, &mut session);
                assert!(
                    ex.process(&mut HeaderMap::new(), Some(status), Some(&mut data))
                        .is_none()
                );
                assert_eq!(data, body.as_bytes());
            }
        }
    }
    for (host, path) in [
        (blibee, "/cvsnotify-api/cvs/notify/app/banner/v12"),
        (sf, "/proxy/operation-platform/info-flow-adver/query"),
    ] {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
        assert_eq!(reply.code, StatusCode::OK);
        assert!(reply.body.is_empty());
    }
    assert!(scripts.snapshot("mobile", "other.tslt.xyz", 443).is_none());
    assert!(
        !exchange(
            &scripts,
            posts,
            "/WxBusServer/ApiData.do",
            &mut ResponseSession::default()
        )
        .needs_body(true)
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_chelaile_and_reddit_filter_archived_responses() {
    const CITY: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/chelaile.js";
    const REDDIT: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/reddit.js";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let load = |key: &str, id: &str| {
        let source = &docs.iter().find(|r| r.1 == key).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        assert_eq!(plan.manifest().scripts, [id]);
        plan
    };
    let scripts = MitmScripts::default();
    let wasm = guest();
    let city = load("qx-272", CITY);
    assert_eq!(city.manifest().actions, 8);
    assert!(!city.permits("124.70.194.16", 443));
    let hosts = [
        "web.chelaile.net.cn",
        "api.chelaile.net.cn",
        "cdn.api.chelaile.net.cn",
        "cdn.web.chelaile.net.cn",
        "atrace.chelaile.net.cn",
    ];
    scripts
        .install_module(
            "mobile",
            &hosts.map(String::from),
            443,
            city,
            &HashMap::from([(CITY.into(), wasm.clone())]),
            true,
        )
        .unwrap();
    let input = r#"**YGKJ{"jsonr":{"data":{"cityList":[{"title":"路线规划","picUrl":"ad"},{"title":"商城"},{"title":"我的","clickIconUrl":1}]}}}YGKJ**"#;
    let expected =
        r#"**YGKJ{"jsonr":{"data":{"cityList":[{"title":"路线规划"},{"title":"我的"}]}}}YGKJ**"#;
    for host in hosts {
        let run = |s| {
            response(
                &scripts,
                host,
                "/goocity/city!list.action?city=1",
                &mut ResponseSession::default(),
                s,
            )
        };
        assert_eq!(run(input), expected);
        assert_eq!(run(expected), expected);
        let invalid = input.replace("YGKJ**", "xYGKJ**");
        assert_eq!(run(&invalid), invalid);
    }
    for (host, path, code) in [
        (
            hosts[1],
            "/goocity/flowPos/listByPos",
            StatusCode::NOT_FOUND,
        ),
        (hosts[3], "/info-flow/index.html", StatusCode::OK),
        (hosts[2], "/api/adpub", StatusCode::OK),
        (hosts[0], "/api/operative_position/infoflow", StatusCode::OK),
        (hosts[4], "/adAnalysis", StatusCode::OK),
    ] {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        let reply = ex.process(&mut HeaderMap::new(), None, None).unwrap();
        assert_eq!(reply.code, code);
        assert!(reply.body.is_empty());
    }
    let host = "gql-fed.reddit.com";
    let raw = r#"{"data":{"posts":{"elements":{"edges":[{"node":{"__typename":"AdPost"}},{"node":{"id":123}},{"node":{"adPayload":1}},{"node":{"cells":[{"__typename":"AdMetadataCell"}]}}]}}}}"#;
    let clean = r#"{"data":{"posts":{"elements":{"edges":[{"node":{"id":123}}]}}}}"#;
    let programs = HashMap::from([(REDDIT.into(), wasm)]);
    for approved in [false, true] {
        let mut plan = load("qx-281", REDDIT);
        assert!(!plan.has_apollo_ads());
        if approved {
            plan = plan
                .with_apollo_ad_operations(REDDIT, &["TreeAds"])
                .unwrap();
        }
        scripts
            .install_module("mobile", &[host.into()], 443, plan, &programs, true)
            .unwrap();
        let run = |ops: &[&'static str], status, input: &str| {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, host, "/", &mut session);
            let mut headers = HeaderMap::new();
            for name in ops {
                headers.append(
                    HeaderName::from_static("x-apollo-operation-name"),
                    HeaderValue::from_static(name),
                );
            }
            assert!(ex.process(&mut headers, None, None).is_none());
            let mut data = input.as_bytes().to_vec();
            assert!(
                ex.process(&mut HeaderMap::new(), Some(status), Some(&mut data))
                    .is_none()
            );
            String::from_utf8(data).unwrap()
        };
        assert_eq!(
            run(&["TreeAds"], StatusCode::OK, raw),
            if approved { "{}" } else { clean }
        );
        for names in [&[][..], &["Threads"], &["treeads"], &["TreeAds", "TreeAds"]] {
            assert_eq!(run(names, StatusCode::OK, raw), clean);
        }
        let err = raw.replace("\"data\":", r#""errors":[{}],"data":"#);
        assert_eq!(run(&["TreeAds"], StatusCode::OK, &err), err);
        assert_eq!(run(&["TreeAds"], StatusCode::FORBIDDEN, raw), raw);
        assert!(
            !exchange(&scripts, host, "/?q=x", &mut ResponseSession::default()).needs_body(true)
        );
        assert!(scripts.snapshot("other", host, 443).is_none());
    }
    let binary = || load("qx-281", REDDIT);
    assert!(
        binary()
            .with_qx_binary_response(REDDIT)
            .unwrap()
            .with_apollo_ad_operations(REDDIT, &["TreeAds"])
            .is_err()
    );
    assert!(
        binary()
            .with_apollo_ad_operations(REDDIT, &["TreeAds"])
            .unwrap()
            .with_qx_binary_response(REDDIT)
            .is_err()
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_douban_filters_html_and_scopes_the_search_link() {
    const ID: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js";
    const HOST: &str = "m.douban.com";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let source = &docs.iter().find(|r| r.1 == "qx-296").unwrap().2;
    let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
    let text = plan.unwrap().manifest().text.clone();
    let programs = HashMap::from([(ID.into(), guest())]);
    let scripts = MitmScripts::default();
    let page = r#"<!doctype html><html><head><title>豆瓣</title></head><body><h1 class="sub-title">雪 &amp; 火</h1><div class="sub-vendor"><div>original</div></div><img src="https://at3.doubanio.com/a"><p>ok</p></body></html>"#;
    for search in [false, true] {
        let mut plan = HttpModule::parse(&text).unwrap();
        assert_eq!(plan.manifest().scripts, [ID]);
        assert!(!plan.permits("www.douban.com", 443));
        if search {
            plan = plan.with_script_argument(ID, "search=1").unwrap();
        }
        scripts
            .install_module("mobile", &[HOST.into()], 443, plan, &programs, true)
            .unwrap();
        let run = |path: &str, mime: &'static str, code, body: &str| {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, HOST, path, &mut session);
            assert!(ex.process(&mut HeaderMap::new(), None, None).is_none());
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static(mime),
            );
            let mut data = body.as_bytes().to_vec();
            assert!(
                ex.process(&mut headers, Some(code), Some(&mut data))
                    .is_none()
            );
            String::from_utf8(data).unwrap()
        };
        for route in [
            "home_guide",
            "movie/subject/1/?from=x",
            "tv",
            "book",
            "music",
            "group/topic/1",
        ] {
            let path = format!("/{route}");
            let out = run(&path, "text/html; charset=utf-8", StatusCode::OK, page);
            assert!(out.contains("div.subject-banner") && out.ends_with("<p>ok</p></body></html>"));
            assert!(!out.contains("at3.doubanio.com"));
            assert_eq!(out.contains("original"), !search);
            assert_eq!(
                out.contains("https://soupian.icu/search?key=%E9%9B%AA%20%26%20%E7%81%AB"),
                search
            );
            assert_eq!(run(&path, "text/html", StatusCode::OK, &out), out);
        }
        for (path, mime, code) in [
            ("/movie-preview", "text/html", StatusCode::OK),
            ("/movie", "application/json", StatusCode::OK),
            ("/movie", "text/html", StatusCode::FORBIDDEN),
        ] {
            assert_eq!(run(path, mime, code, page), page);
        }
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_caiyun_scopes_activity_types_and_validates_large_feeds() {
    const ID: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/caiyun_json.js";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let source = &docs.iter().find(|r| r.1 == "qx-270").unwrap().2;
    let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
    let text = plan.unwrap().manifest().text.clone();
    let scripts = MitmScripts::default();
    let wasm = guest();
    let programs = HashMap::from([(ID.to_owned(), wasm.clone())]);
    let host = "wrapper.cyapi.cn";
    let feed = "starplucker.cyapi.cn";
    let raw = r#"{"status":"ok","activities":[1]}"#;
    for approved in [false, true] {
        let mut plan = HttpModule::parse(&text).unwrap();
        assert_eq!(plan.manifest().scripts, [ID]);
        assert!(!plan.permits("biz.cyapi.cn", 443));
        if approved {
            plan = plan
                .with_query_condition(ID, "type_id", &["A03", "A05"])
                .unwrap();
        }
        scripts
            .install_module(
                "mobile",
                &[host.into(), feed.into()],
                443,
                plan,
                &programs,
                true,
            )
            .unwrap();
        let activity = |path| response(&scripts, host, path, &mut ResponseSession::default(), raw);
        let default = r#"{"status":"ok","activities":[{"items":[{}]}]}"#;
        let chat =
            r#"{"status":"ok","activities":[{"type":"tabbar","name":"aichat","feature":false}]}"#;
        assert_eq!(activity("/v2/activity"), default);
        assert_eq!(
            activity("/v2/activity?type_id=A03&other=private"),
            if approved { chat } else { raw }
        );
        assert_eq!(
            activity("/v2/activity?type_id=A05"),
            if approved { default } else { raw }
        );
        for path in [
            "/v2/activity?type_id=A03&type_id=A05",
            "/v2/activity?type_id=A02",
            "/v2/activity?type_id=%4103",
        ] {
            assert_eq!(activity(path), raw);
        }
    }
    let path = "/v2/operation/feeds";
    let ad = r#"{"category_times_text":"广告"},"#;
    let raw = format!(
        r#"{{"data":[{ad}{{"category_times_text":"2人查看","id":1.200e3,"text":""}}],"status":"ok"}}"#
    );
    let input = raw.replace(
        "\"\"",
        &format!("\"{}\"", "a".repeat(BODY_LIMIT - raw.len())),
    );
    assert_eq!(input.len(), BODY_LIMIT);
    let expected = input.replace(ad, "");
    assert!(
        response(
            &scripts,
            feed,
            path,
            &mut ResponseSession::default(),
            &input
        ) == expected
    );
    let header = nextjson::to_string(&nextjson::json!({"script_path":ID,"host":feed,"port":443,"path":path,"phase":"response","status":200,"has_query":false})).unwrap();
    JsonTransform::compile(&wasm)
        .unwrap()
        .run(
            TransformInput::http_text(header, &input),
            16 << 20,
            10_000_000,
            BODY_LIMIT + MAX_HEAD,
            |out, usage| {
                assert!(out.split_once('\0').map(|s| s.1) == Some(expected.as_str()));
                assert!(
                    usage.linear_memory_bytes <= (1536 << 10) + BODY_LIMIT,
                    "{usage:?}"
                );
                eprintln!("Caiyun feed {BODY_LIMIT} bytes {usage:?}");
                Ok(())
            },
        )
        .unwrap();
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_qx_keep_smzdm_and_ximalaya_execute_on_selected_origins() {
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let scripts = MitmScripts::default();
    let wasm = guest();
    let keep = "api.gotokeep.com";
    let smzdm = "homepage-api.smzdm.com";
    let xima = "mobile.ximalaya.com";
    for (id, file, host) in [
        ("qx-276", "keepStyle", keep),
        ("qx-282", "smzdm_json", smzdm),
        ("qx-288", "ximalaya_json", xima),
    ] {
        let source = &docs.iter().find(|r| r.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        let script = format!(
            "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/{file}.js"
        );
        assert_eq!(plan.manifest().scripts, [script.as_str()]);
        assert!(!plan.permits_cleartext(host, 80));
        let programs = HashMap::from([(script, wasm.clone())]);
        assert!(
            scripts
                .install_module(
                    "mobile",
                    &[host.into()],
                    443,
                    HttpModule::parse(&plan.manifest().text).unwrap(),
                    &programs,
                    false
                )
                .is_err()
        );
        scripts
            .install_module("mobile", &[host.into()], 443, plan, &programs, true)
            .unwrap();
        assert!(scripts.snapshot("other", host, 443).is_none());
    }
    for (host, path, input, expected) in [
        (
            keep,
            "/athena/v1/people/my",
            r#"{"data":{"memberInfo":true,"n":-0}}"#,
            r#"{"data":{"floatingInfo":{},"n":-0}}"#,
        ),
        (
            keep,
            "/twins/v4/feed/course?source=home",
            r#"{"data":{"modules":[{"code":"homepageLive"},{"code":"course"}]}}"#,
            r#"{"data":{"modules":[{"code":"course"}]}}"#,
        ),
        (
            smzdm,
            "/v3/home",
            r#"{"data":{"component":[{"zz_type":"top_banner"},{"zz_type":"list","zz_content":[{"zz_content":{"model_type":"ads"}}]}]}}"#,
            r#"{"data":{"component":[{"zz_type":"list","zz_content":[]}]}}"#,
        ),
        (
            xima,
            "/discovery-feed/v3/mix",
            r#"{"header":[1,2],"body":[{"item":{"adInfo":{}}},{"n":1.02e+3}],"ret":200}"#,
            r#"{"header":[null,2],"body":[{"n":1.02e+3}],"ret":200}"#,
        ),
        (
            xima,
            "/mobile-user/v1/homePage",
            r#"{"data":{"serviceModule":{"entrances":[{"id":213},{"id":"213"}]}}}"#,
            r#"{"data":{"serviceModule":{"entrances":[{"id":213}]}}}"#,
        ),
    ] {
        let run = |raw: &str| response(&scripts, host, path, &mut ResponseSession::default(), raw);
        assert_eq!(run(input), expected, "{host}{path}");
        assert_eq!(run(expected), expected);
        let broken = format!("{input}x");
        assert_eq!(run(&broken), broken);
    }
    assert!(
        scripts
            .snapshot("mobile", "other.ximalaya.com", 443)
            .is_none()
    );
    assert!(
        !exchange(
            &scripts,
            keep,
            "/athena/v1/people/my?other=1",
            &mut ResponseSession::default()
        )
        .needs_body(true)
    );
}

#[test]
fn qx_http_response_requires_a_unique_reviewed_declaration_and_binary_export() {
    const ID: &str = "https://scripts.example/filter.js";
    let line = format!(r"^http://a\.test/ url script-response-body {ID}");
    let parse = |text: &str| {
        HttpModule::parse(&format!("hostname = secure.test, -excluded.test\n{text}")).unwrap()
    };
    let plan = parse(&line);
    let select = |plan: &HttpModule| plan.qx_http_response(ID, "a.test", 80, &["App.v1"]);
    assert!(select(&parse(&format!("{line}\n{line}"))).is_err());
    assert!(select(&parse(&line.replace("http:", "https:"))).is_err());
    assert!(select(&parse(&line.replace("response-body", "request-body"))).is_err());
    assert!(
        plan.qx_http_response(ID, "excluded.test", 80, &["App"])
            .is_err()
    );
    for agents in [&[][..], &[""], &["a", "a"], &["a b"], &["\n"]] {
        assert!(plan.qx_http_response(ID, "a.test", 80, agents).is_err());
    }
    let filtered = select(&plan).unwrap();
    let selected = |value| {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static(value),
        );
        filtered.matching("http://a.test/", "/", "GET", &headers)
    };
    assert_eq!(selected("myApp.v1/1"), [0]);
    assert!(selected("myApp-v1/1").is_empty());
    assert!(!filtered.permits("a.test", 80));
    assert!(!filtered.permits_cleartext("other.test", 80));
    assert!(!filtered.permits_cleartext("a.test", 8080));
    assert!(
        !HttpModule::parse(&filtered.manifest().text)
            .unwrap()
            .permits_cleartext("a.test", 80)
    );
    let legacy = HashMap::from([(
        ID.into(),
        tests::fixture("invalid", r#"{"action":"forward"}"#),
    )]);
    assert!(
        MitmScripts::default()
            .install_cleartext_module("mobile", &["a.test".into()], 80, filtered, &legacy, true)
            .is_err()
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_amdc_scopes_qx_to_one_http_origin_and_matching_agent() {
    const ID: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amdc.js";
    let agents = [
        "AMap",
        "Cainiao",
        "%E9%97%B2%E9%B1%BC",
        "%E9%A3%9E%E7%8C%AA%E6%97%85%E8%A1%8C",
        "%E5%96%B5%E8%A1%97",
        "%E5%A4%A9%E7%8C%AB",
        "Alibaba",
        "MovieApp",
        "Hema4iPhone",
        "Moon",
        "DMPortal",
    ];
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let programs = HashMap::from([(ID.into(), guest())]);
    for id in ["qx-266", "qx-271", "qx-275", "qx-283"] {
        eprintln!("AMDC declaration: {id}");
        let scripts = MitmScripts::default();
        let source = &docs.iter().find(|r| r.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        let host = if id == "qx-275" {
            "dispatch.example"
        } else {
            "amdc.m.taobao.com"
        };
        let path = "/amdc/mobileDispatch?private=1";
        assert!(!plan.permits_cleartext(host, 80));
        let selected = plan.qx_http_response(ID, host, 80, &agents).unwrap();
        assert_eq!(selected.manifest().scripts, [ID]);
        assert_eq!(selected.manifest().actions, 1);
        scripts
            .install_cleartext_module("mobile", &[host.into()], 80, selected, &programs, true)
            .unwrap();
        assert!(scripts.snapshot("mobile", host, 80).is_none());
        assert!(
            Exchange::cleartext(
                &scripts,
                "mobile",
                "other.test",
                80,
                &Method::GET,
                path,
                &HeaderMap::new()
            )
            .is_none()
        );
        let run = |path: &str, values: &[&str], status, matched| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(
                    HeaderName::from_static("user-agent"),
                    HeaderValue::from_bytes(value.as_bytes()).unwrap(),
                );
            }
            let mut ex =
                Exchange::cleartext(&scripts, "mobile", host, 80, &Method::GET, path, &headers)
                    .unwrap();
            assert_eq!(ex.needs_body(true), matched, "{id} {values:?}");
            assert!(ex.process(&mut headers, None, None).is_none());
            assert_eq!(ex.needs_body(true), matched, "{id} {values:?}");
            ex.select_response(status, &HeaderMap::new());
            assert_eq!(
                ex.response_script_limit(),
                (matched && status.is_success()).then_some(BODY_LIMIT)
            );
            let mut data = vec![0, 0xff, 1];
            assert!(
                ex.process(&mut HeaderMap::new(), Some(status), Some(&mut data))
                    .is_none()
            );
            data
        };
        for token in agents {
            assert_eq!(
                run(
                    path,
                    &[&format!("Client/{token}/1.0")],
                    StatusCode::OK,
                    true
                ),
                b"ddgksf2013"
            );
        }
        for values in [&[][..], &["amap"], &["Browser"], &["AMap", "AMap"]] {
            assert_eq!(run(path, values, StatusCode::OK, false), [0, 255, 1]);
        }
        assert_eq!(
            run(path, &["AMap"], StatusCode::FORBIDDEN, true),
            [0, 255, 1]
        );
        if id == "qx-275" {
            assert_eq!(run("/other", &["AMap"], StatusCode::OK, false), [0, 255, 1]);
        }
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_tieba_runs_scoped_json_and_binary_scripts() {
    const HOST: &str = "tiebac.baidu.com";
    const JSON: &str = "https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-json.js";
    const PROTO: &str =
        "https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js";
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let source = &docs.iter().find(|r| r.1 == "sg-437").unwrap().2;
    let scripts = MitmScripts::default();
    let wasm = guest();
    let programs = HashMap::from([(JSON.into(), wasm.clone()), (PROTO.into(), wasm)]);
    for (authorized, video) in [(false, false), (true, false), (true, true)] {
        let mut args = HashMap::new();
        if video {
            args.insert("per_filter_video".into(), "1".into());
        }
        let (_, plan) = ProfileEdits::parse_module(source, &args).unwrap();
        let text = format!(
            "{}\n[URL Rewrite]\n^https://tiebac[.]baidu[.]com/old[?]x=1$ /tiebaads/commonbatch?foo=bar&adcmd=private header",
            plan.unwrap().manifest().text
        );
        let mut plan = HttpModule::parse(&text).unwrap();
        assert_eq!(plan.manifest().scripts, [JSON, PROTO]);
        assert!(plan.manifest().binary_body);
        assert!(!plan.has_query_conditions());
        if authorized {
            plan = plan
                .with_query_condition(JSON, "adcmd", &[])
                .unwrap()
                .with_query_condition(PROTO, "cmd", &["302001", "309751"])
                .unwrap();
        }
        scripts
            .install_module("mobile", &[HOST.into()], 443, plan, &programs, true)
            .unwrap();
        let process = |path: &str, status, input: &[u8]| {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, HOST, path, &mut session);
            ex.method = &Method::POST;
            let mut headers = HeaderMap::new();
            assert!(ex.process(&mut headers, None, None).is_none());
            assert!(ex.needs_body(true), "{path}");
            let mut data = input.to_vec();
            assert!(
                ex.process(&mut headers, Some(status), Some(&mut data))
                    .is_none(),
                "{path}"
            );
            data
        };
        let batch = br#"{"error_code":0,"res":{"ad":[1]}}"#;
        let clean = br#"{"error_code":0,"res":{"ad":[]}}"#;
        let ok = StatusCode::OK;
        let path = "/tiebaads/commonbatch?foo=bar&adcmd=private";
        let mut session = ResponseSession::default();
        let mut rewritten = exchange(&scripts, HOST, "/old?x=1", &mut session);
        rewritten.method = &Method::POST;
        assert!(
            rewritten
                .process(&mut HeaderMap::new(), None, None)
                .is_none()
        );
        assert_eq!(rewritten.path, path);
        assert!(rewritten.needs_body(true));
        let mut data = batch.to_vec();
        assert!(
            rewritten
                .process(&mut HeaderMap::new(), Some(ok), Some(&mut data))
                .is_none()
        );
        assert_eq!(data, batch);
        assert_eq!(
            process(path, ok, batch),
            if authorized { &clean[..] } else { &batch[..] }
        );
        assert_eq!(process(path, StatusCode::FORBIDDEN, batch), batch);
        assert_eq!(
            process("/tiebaads/commonbatch?adcmd=a&adcmd=b", ok, batch),
            batch
        );
        let post = &[18, 8, 50, 6, 178, 3, 0, 154, 4, 0];
        for (cmd, result) in [
            ("302001", &[18, 2, 50, 0][..]),
            ("309751", &[18, 5, 50, 3, 178, 3, 0]),
            ("302001&cmd=309751", post),
            ("other&x=302001", post),
        ] {
            let path = format!("/c/f/pb/page?cmd={cmd}");
            assert_eq!(
                process(&path, ok, post),
                if authorized { result } else { post }
            );
            assert_eq!(process(&path, StatusCode::FORBIDDEN, post), post);
        }
        let path = "/c/f/excellent/personalized?cmd=1";
        let feed = &[18, 10, 18, 3, 138, 7, 0, 18, 3, 250, 4, 0];
        assert_eq!(
            process(path, ok, feed),
            if video {
                &[18, 0][..]
            } else {
                &[18, 5, 18, 3, 250, 4, 0]
            }
        );
        let broken = [&feed[..], &[18, 128]].concat();
        assert_eq!(process(path, ok, &broken), broken);
        assert!(
            !exchange(
                &scripts,
                HOST,
                "/c/f/pb/page?other=1",
                &mut ResponseSession::default()
            )
            .needs_body(true)
        );
    }
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_binary_preserves_opaque_bytes_and_recovers_at_the_limit() {
    let program = JsonTransform::compile(&guest()).unwrap();
    assert!(program.supports_http_binary());
    let json = nextjson::to_string(&nextjson::json!({"phase":"response", "port":443, "host":"tiebac.baidu.com", "path":"/c/f/ad/getFeedAd", "status":200, "has_query":true, "script_path":"https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js"})).unwrap();
    let run = |input: &[u8]| program.run_http_binary(json.clone(), input, BODY_LIMIT);
    // One app containing a goods entry, then an opaque field of 1 MiB - 11.
    let mut body = vec![18, 5, 10, 3, 242, 1, 0, 26, 245, 255, 63];
    body.resize(BODY_LIMIT, 255);
    let (reply, usage) = run(&body).unwrap();
    eprintln!("Tieba Protobuf {} bytes {usage:?}", body.len());
    assert_eq!(usage.input_bytes, json.len() + body.len());
    assert_eq!(usage.output_bytes, BODY_LIMIT - 2);
    assert!(usage.linear_memory_bytes < 3 << 20);
    let reply = reply.unwrap();
    assert_eq!(&reply[..4], &[18, 2, 10, 0]);
    assert_eq!(&reply[4..], &body[7..]);
    assert!(run(&reply).unwrap().0.is_none());
    body.push(0);
    assert_eq!(run(&body).unwrap_err(), ScriptError::Input);
    assert_eq!(
        run(&[8, 0].repeat(BODY_LIMIT / 2)).unwrap_err(),
        ScriptError::Execution
    );
    assert_eq!(run(&body[..7]).unwrap().0.unwrap(), [18, 2, 10, 0]);
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn host_supplied_clash_reader_news_and_ad_modules_run_compiled_responses() {
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let scripts = MitmScripts::default();
    let reader = "i.weread.qq.com";
    let qidian = "magev6.if.qidian.com";
    let news = "r.inews.qq.com";
    let gdt = "mi.gdt.qq.com";
    let ks = "open.e.kuaishou.com";
    let pangolin = "api-access.pangolin-sdk-toutiao.com";
    for (id, file, hosts) in [
        (
            "sg-212",
            "adsense.js",
            vec![pangolin, "is.snssdk.com", gdt, ks],
        ),
        ("sg-230", "weread.js", vec![reader]),
        ("sg-400", "qq-news.js", vec![news, "news.ssp.qq.com"]),
        ("sg-438", "qidian.js", vec![qidian]),
    ] {
        let source = &docs.iter().find(|row| row.1 == id).unwrap().2;
        let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
        let plan = HttpModule::parse(&plan.unwrap().manifest().text).unwrap();
        let [url] = plan.manifest().scripts.as_slice() else {
            panic!("{id}: expected one script");
        };
        assert!(url.ends_with(file));
        let programs = HashMap::from([(url.clone(), guest())]);
        let hosts: Vec<String> = hosts.into_iter().map(str::to_owned).collect();
        scripts
            .install_module("mobile", &hosts, 443, plan, &programs, true)
            .unwrap();
    }
    let process = |host: &str, path: &str, method: Method, status, input: &str| {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        ex.method = &method;
        assert!(ex.needs_body(true), "{host}{path}");
        let mut data = input.as_bytes().to_vec();
        let mut headers = HeaderMap::new();
        assert!(ex.process(&mut headers, None, None).is_none());
        assert!(
            ex.process(&mut headers, Some(status), Some(&mut data))
                .is_none(),
            "{host}{path}"
        );
        String::from_utf8(data).unwrap()
    };
    for (host, path, method, input, expected) in [
        (
            gdt,
            "/gdt_mview.fcg?x=1",
            Method::GET,
            r#"{"ret":0,"keep":99}"#,
            r#"{"ret":102006,"keep":99}"#,
        ),
        (
            ks,
            "/rest/e/v3/open/univ",
            Method::POST,
            r#"{"result":1}"#,
            r#"{"result":40003}"#,
        ),
        (
            reader,
            "/book/chapterReview?book=9",
            Method::GET,
            r#"{"shareCount":4}"#,
            r#"{"synckey":0,"shareCount":0}"#,
        ),
        (
            news,
            "/gw/page/channel_feed",
            Method::POST,
            r#"{"data":{"widget_list":[{"widget_type":"ad_list"},{"id":3}]}}"#,
            r#"{"data":{"widget_list":[{"id":3}]}}"#,
        ),
        (
            "news.ssp.qq.com",
            "/app",
            Method::POST,
            r#"{"adList":[1]}"#,
            r#"{"adList":null}"#,
        ),
        (
            qidian,
            "/argus/api/v1/adv/getadvlistbatch?positions=iOS_tab",
            Method::GET,
            r#"{"Data":{"iOS_tab":[1]}}"#,
            r#"{"Data":{"iOS_tab":[]}}"#,
        ),
        (
            qidian,
            "/argus/api/v1/client/getconf",
            Method::POST,
            r#"{"Data":{"WolfEye":1}}"#,
            r#"{"Data":{"WolfEye":0,"EnableSearchUser":"1"}}"#,
        ),
    ] {
        assert_eq!(
            process(host, path, method.clone(), StatusCode::OK, input),
            expected,
            "{host}{path}"
        );
        assert_eq!(
            process(host, path, method, StatusCode::FORBIDDEN, input),
            input
        );
    }
    for host in [pangolin, "is.snssdk.com"] {
        let reply = process(
            host,
            "/api/ad/union/sdk/get_ads",
            Method::POST,
            StatusCode::OK,
            r#"{"message":"ok"}"#,
        );
        assert_eq!(
            codec::json(&reply).unwrap()["status_code"].as_i128(),
            Some(20001)
        );
    }
    let now = || std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let start = now();
    let reply = process(
        reader,
        "/groups/readerEntrance",
        Method::GET,
        StatusCode::OK,
        "{}",
    );
    assert!((start..=now()).contains(&codec::json(&reply).unwrap()["synckey"].as_u64().unwrap()));
    for (host, path) in [
        (gdt, "/gdt_mview.fcg"),
        (reader, "/discoverfeed/get"),
        (qidian, "/argus/api/v1/adv/getadvlistbatch?positions=other"),
    ] {
        assert!(!exchange(&scripts, host, path, &mut ResponseSession::default()).needs_body(true));
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_SURGE_SNAPSHOT to the archive"]
fn archived_surge_modules_run_compiled_http_guests_in_scoped_exchanges() {
    let docs: Vec<(String, u16, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_SURGE_SNAPSHOT").unwrap()).unwrap(),
    )
    .unwrap();
    let scripts = MitmScripts::default();
    let ai = "ai.amap.com";
    let m5 = "m5.amap.com";
    let xhs = "edith.xiaohongshu.com";
    for (name, script, hosts) in [
        (
            "amappure",
            AMAP,
            vec![ai.into(), m5.into(), "m5-zb.amap.com".into()],
        ),
        (
            "xiaohongshu-adblock",
            XHS,
            vec![
                xhs.into(),
                "rec.xiaohongshu.com".into(),
                "www.xiaohongshu.com".into(),
            ],
        ),
    ] {
        let key = format!("/m/{name}.sgmodule");
        let (_, _, text) = docs
            .iter()
            .find(|(p, s, _)| p == &key && *s == 200)
            .unwrap();
        let (_, plan) = ProfileEdits::parse_module(text, &Default::default()).unwrap();
        let plan = plan.unwrap();
        assert_eq!(plan.manifest().scripts, [script]);
        let plan = HttpModule::parse(&plan.manifest().text)
            .unwrap()
            .with_response_state();
        scripts
            .install_module(
                "mobile",
                &hosts,
                443,
                plan,
                &HashMap::from([(script.into(), guest())]),
                true,
            )
            .unwrap();
    }
    let home = "/v1/ai_rec/home_qs?refresh=1";
    let good = "event: card\ndata: {\"card_id\":\"QSLocalCardContainer\"}\n\n";
    let bad = "data: {\"code\":\"60001\"}\n\n";
    let mut state = ResponseSession::default();
    let stream =
        format!("data: {{\"component\":{{\"data\":{{\"module_type\":\"qs_feeds\"}}}}}}\n\n{good}");
    assert_eq!(response(&scripts, ai, home, &mut state, &stream), good);
    assert_eq!(response(&scripts, ai, home, &mut state, bad), good);
    assert_eq!(
        response(&scripts, ai, home, &mut ResponseSession::default(), bad),
        bad
    );
    for (host, path, body, expected) in [
        (
            m5,
            "/ws/promotion-web/resource/home",
            r#"{"data":{"banner":{"data":{"banner":[{"banner_type":"ad"}]}}}}"#,
            r#"{"data":{"banner":{"data":{"banner":[]}}}}"#,
        ),
        (
            "m5-zb.amap.com",
            "/ws/promotion-web/resource",
            r#"{"data":{"popup":{"popup_list":[1]}}}"#,
            r#"{"data":{"popup":{"popup_list":[]}}}"#,
        ),
        (
            m5,
            "/ws/boss/car/order/content_info",
            r#"{"data":{"lubanData":{"skin":1}}}"#,
            r#"{"data":{"lubanData":{"skin":null}}}"#,
        ),
        (
            m5,
            "/ws/shield/dsp/profile/index/nodefaasv3",
            r#"{"data":{"cardList":[{"dataKey":"PopularActivitiesCardA"}]}}"#,
            r#"{"data":{"cardList":[]}}"#,
        ),
        (
            m5,
            "/ws/faas/amap-navigation/main-page-aiqs",
            r#"{"data":{"mapBizList":[{"dataKey":"PoiRecommendVirtualCard"}]}}"#,
            r#"{"data":{"mapBizList":[]}}"#,
        ),
        (
            m5,
            "/ws/faas/amap-navigation/main-page-assets",
            r#"{"data":{"pull3":{"msgs":[{"is_ad":1}]}}}"#,
            r#"{"data":{"pull3":{"msgs":[]}}}"#,
        ),
        (
            xhs,
            "/api/sns/v1/search/banner_list",
            r#"{"data":{"a":1}}"#,
            r#"{"data":{}}"#,
        ),
        (
            xhs,
            "/api/sns/v1/search/hint?q=a",
            r#"{"data":{"hint_words":[1]}}"#,
            r#"{"data":{"hint_words":[]}}"#,
        ),
        (
            xhs,
            "/api/sns/v1/search/notes?q=a",
            r#"{"data":{"items":[{"model_type":"ad"}]}}"#,
            r#"{"data":{"items":[]}}"#,
        ),
        (
            "rec.xiaohongshu.com",
            "/api/sns/v4/followfeed?cursor=1",
            r#"{"data":{"items":[{"recommend_reason":"recommend_user"},{"id":7}],"more":true}}"#,
            r#"{"data":{"items":[{"id":7}],"more":true}}"#,
        ),
        (
            xhs,
            "/api/sns/v2/system_service/config?a",
            r#"{"data":{"splash":1,"keep":1}}"#,
            r#"{"data":{"keep":1}}"#,
        ),
        (
            xhs,
            "/api/sns/v1/system_service/splash_config",
            r#"{"data":{"ads_groups":[{}]}}"#,
            r#"{"data":{"ads_groups":[{"start_time":3818332800,"end_time":3818419199}]}}"#,
        ),
        (
            xhs,
            "/api/sns/v1/note/widgets",
            r#"{"data":{"generic":1}}"#,
            r#"{"data":{}}"#,
        ),
        (
            "rec.xiaohongshu.com",
            "/api/sns/v2/note/imagefeed?a",
            r#"{"data":[{"note_list":[{"images_list":["imageView2/2/w/20/format"]}]}]}"#,
            r#"{"data":[{"note_list":[{"images_list":["imageView2/2/w/2160/format"]}]}]}"#,
        ),
        (
            xhs,
            "/api/sns/v6/homefeed?a",
            r#"{"data":[{"card_icon":false},1]}"#,
            r#"{"data":[1]}"#,
        ),
        (
            "www.xiaohongshu.com",
            "/api/sns/v3/note/videofeed?a",
            r#"{"data":[{"share_info":{"function_entries":[{"type":"more"}]}}]}"#,
            r#"{"data":[{"share_info":{"function_entries":[{"type":"video_download"},{"type":"more"}]}}]}"#,
        ),
        (
            xhs,
            "/api/sns/v5/note/comment/list?p=1",
            r#"{"data":{"comments":[{"comment_type":3}]}}"#,
            r#"{"data":{"comments":[{"comment_type":2}]}}"#,
        ),
        (
            xhs,
            "/api/sns/v1/interaction/comment/video/download?id=1",
            r#"{"data":{"video":{"video_id":"a"}}}"#,
            r#"{"data":{"video":{"video_id":"a"}}}"#,
        ),
    ] {
        let got = response(&scripts, host, path, &mut ResponseSession::default(), body);
        assert_eq!(
            codec::json(&got).unwrap(),
            codec::json(expected).unwrap(),
            "{path}"
        );
    }
    let mut state = ResponseSession::default();
    let video = r#"{"data":[{"id":"a","video_info_v2":{"media":{"stream":{"h264":[{"master_url":"https://cdn.test/a.mp4"}]}}}}]}"#;
    response(
        &scripts,
        xhs,
        "/api/sns/v4/note/videofeed?a",
        &mut state,
        video,
    );
    let got = response(
        &scripts,
        xhs,
        "/api/sns/v10/note/video/save?a",
        &mut state,
        r#"{"data":{"note_id":"a"}}"#,
    );
    assert_eq!(
        codec::json(&got).unwrap()["data"]["download_url"].as_str(),
        Some("https://cdn.test/a.mp4")
    );
}
