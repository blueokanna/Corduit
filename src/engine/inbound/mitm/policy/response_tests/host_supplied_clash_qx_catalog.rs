use super::*;

fn archived(id: &str) -> HttpModule {
    let docs: Vec<(String, String, String)> = nextjson::from_str(
        &std::fs::read_to_string(std::env::var_os("CORDUIT_CLASH_CORPUS").unwrap()).unwrap(),
    )
    .unwrap();
    let source = &docs.iter().find(|r| r.1 == id).unwrap().2;
    let (_, plan) = ProfileEdits::parse_module(source, &Default::default()).unwrap();
    HttpModule::parse(&plan.unwrap().manifest().text).unwrap()
}

fn install(plan: HttpModule, hosts: &[&str]) -> MitmScripts {
    let scripts = MitmScripts::default();
    let wasm = guest();
    let programs = plan
        .manifest()
        .scripts
        .iter()
        .map(|id| (id.clone(), wasm.clone()))
        .collect();
    let hosts = hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>();
    scripts
        .install_module("mobile", &hosts, 443, plan, &programs, true)
        .unwrap();
    scripts
}

fn check(scripts: &MitmScripts, host: &str, path: &str, raw: &str, clean: &str) {
    let run = |body| response(scripts, host, path, &mut ResponseSession::default(), body);
    assert_ne!(raw, clean);
    assert_eq!(run(raw), clean, "{host}{path}");
    assert_eq!(run(clean), clean, "{host}{path}");
    let invalid = format!("{raw}x");
    assert_eq!(run(&invalid), invalid);
    for status in [StatusCode::PARTIAL_CONTENT, StatusCode::FORBIDDEN] {
        let mut data = raw.as_bytes().to_vec();
        let mut session = ResponseSession::default();
        let mut ex = exchange(scripts, host, path, &mut session);
        assert!(
            ex.process(&mut HeaderMap::new(), Some(status), Some(&mut data))
                .is_none()
        );
        assert_eq!(data, raw.as_bytes());
    }
}

const WEIBO: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_json.js";
const INFO: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_info.json";
const TOPIC: &str = "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_topic.json";
const INTERNATIONAL: &str = "weibointl.api.weibo.cn";
const SUBTITLES: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bilibili_cc.js";
const WECHAT: &str =
    "https://raw.githubusercontent.com/zZPiglet/Task/master/asset/UnblockURLinWeChat.js";
const WEIXIN110: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weixin110.js";
const ZHIHU: &str = "https://raw.githubusercontent.com/id77/QuantumultX/master/Script/zhihu.js";
const ZHIHU_PAGE: &str = concat!(
    r#"<html><head><meta name="apple-itunes-app" content="app-id=42">"#,
    r#"<style nonce="style_123">a{color:red}</style><script nonce="s">let t='apple-itunes-app'</script>"#,
    r#"</head><body><main class="Question-main">回答</main></body></html>"#
);
const CONFIRM: &str = "/cgi-bin/mmspamsupport-bin/newredirectconfirmcgi";
const PAGE: &str = r#"<html><head><script>var cgiData = {"type":"gray","url":"https://links.example/p?a=1&amp;b=2"};</script></head><body>notice</body></html>"#;

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn subtitles() {
    const HOSTS: [&str; 2] = ["aisubtitle.hdslb.com", "i0.hdslb.com"];
    const PATH: &str = "/bfs/subtitle/a.json";
    let plan = archived("qx-290");
    assert_eq!(plan.manifest().scripts, [SUBTITLES]);
    let scripts = install(plan, &HOSTS);
    let raw =
        r#"{"body":[{"from":1.2400,"to":5.25,"content":"「繁體」\n\u8b80書"}],"content":"臺灣"}"#;
    let clean =
        r#"{"body":[{"from":1.2400,"to":5.25,"content":"\"繁体\"\n读书"}],"content":"臺灣"}"#;
    for host in HOSTS {
        check(
            &scripts,
            host,
            "/bfs/subtitle/zh/42.json?token=private",
            raw,
            clean,
        );
        for bad in [
            raw.replace("\"to\":5.25", r#""con\u0074ent":"x""#),
            raw.replace("]", ",{\"content\":null}]"),
        ] {
            assert_eq!(
                response(&scripts, host, PATH, &mut ResponseSession::default(), &bad),
                bad
            );
        }
        assert!(
            !exchange(
                &scripts,
                host,
                "/bfs/subtitle/a.vtt",
                &mut ResponseSession::default()
            )
            .needs_body(true)
        );
    }
    assert!(scripts.snapshot("mobile", "i1.hdslb.com", 443).is_none());
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_subtitle_timing_and_recovery() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let header = nextjson::to_string(&nextjson::json!({
        "script_path":SUBTITLES, "host":"i0.hdslb.com", "port":443, "phase":"response",
        "status":200, "path":"/bfs/subtitle/a.json", "has_query":false
    }))
    .unwrap();
    // Vary both timestamps and text, including changes in decimal width.
    // Exercise the same compiled module after a budget trap.
    for count in [2048, 8192, 32] {
        let cues = (0..count)
            .map(|i| {
                format!(
                    r#"{{"from":{i}.250,"to":{}.75,"location":2,"content":"繁體字幕轉換測試{i}"}}"#,
                    i + 1
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let data = format!(r#"{{"body":[{cues}]}}"#);
        let expected = data.replace("繁體字幕轉換測試", "繁体字幕转换测试");
        let result = program.run(
            TransformInput::http_text(header.clone(), &data),
            16 << 20,
            10_000_000,
            BODY_LIMIT + MAX_HEAD,
            |out, usage| {
                assert!(out.split_once('\0').unwrap().1 == expected);
                assert!(usage.fuel < 9_000_000, "{usage:?}");
                assert!(usage.linear_memory_bytes < 3 << 20, "{usage:?}");
                eprintln!("Bilibili CC {count} cues {} bytes {usage:?}", data.len());
                Ok(())
            },
        );
        if count == 8192 {
            assert_eq!(result.unwrap_err(), ScriptError::Execution);
        } else {
            result.unwrap();
        }
    }
}

#[test]
#[ignore = "build response-filter with html and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn shared_bundle_preserves_script_identity_and_grants() {
    let full = archived("qx-0");
    let ids = full.manifest().scripts.clone();
    let id = |suffix: &str| ids.iter().find(|s| s.ends_with(suffix)).unwrap().as_str();
    let source = id("/coolapk.js");
    let words = id("/jd_json.js");
    let startup = id("/startup.js");
    let redirect = id("/UnblockURLinWeChat.js");
    let mut plan = full
        .with_query_condition(words, "functionId", &["hotWords"])
        .unwrap()
        .with_response_redirect(redirect, &["https://links.example"])
        .unwrap();
    for script in &ids {
        if script != source {
            plan = plan.with_wasm_alias(script, source).unwrap();
        }
    }
    assert_eq!(
        plan.wasm_inputs().map(|(_, id)| id).collect::<Vec<_>>(),
        [source]
    );
    assert_eq!(plan.manifest().scripts, ids);
    let unbound = HttpModule::parse(&plan.manifest().text).unwrap();
    assert_eq!(unbound.wasm_inputs().count(), 10);
    assert!(unbound.response_redirect_script().is_none());
    let scripts = MitmScripts::default();
    let hosts = [
        "api.coolapk.com",
        "api.m.jd.com",
        "weixin110.qq.com",
        "edith.xiaohongshu.com",
    ]
    .map(str::to_owned);
    let programs = HashMap::from([(source.to_owned(), guest())]);
    scripts
        .install_module("mobile", &hosts, 443, plan, &programs, true)
        .unwrap();
    let snapshot = scripts.snapshot("mobile", &hosts[0], 443).unwrap();
    let Binding::Module(bound, compiled) = snapshot.as_ref() else {
        panic!("missing binding")
    };
    assert_eq!(compiled.len(), 10);
    assert!(
        compiled
            .iter()
            .all(|program| Arc::ptr_eq(program, &compiled[0]))
    );
    let index = |id: &str| ids.iter().position(|x| x == id).unwrap();
    assert_eq!(bound.response_redirect_script(), Some(index(redirect)));
    assert!(!bound.permits_response_redirect(index(source), "https://links.example/"));
    assert!(
        bound
            .query_match(index(startup), "/api?functionId=hotWords")
            .is_none()
    );
    check(
        &scripts,
        &hosts[0],
        "/v6/feed/replyList",
        r#"{"data":[{}, {"id":1}]}"#,
        r#"{"data":[{"id":1}]}"#,
    );
    check(
        &scripts,
        &hosts[1],
        "/client.action?functionId=hotWords",
        r#"{"hotwords":[1]}"#,
        r#"{"hotwords":{},"tabs":{}}"#,
    );
    check(
        &scripts,
        &hosts[3],
        "/api/sns/v6/homefeed?count=1",
        r#"{"data":[{"is_ads":true}]}"#,
        r#"{"data":[]}"#,
    );
    let mut session = ResponseSession::default();
    let mut ex = exchange(
        &scripts,
        &hosts[2],
        "/cgi-bin/mmspamsupport-bin/newredirectconfirmcgi?q=1",
        &mut session,
    );
    assert!(ex.process(&mut HeaderMap::new(), None, None).is_none());
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("text/html"),
    );
    let mut page = br#"<html><body><script>var cgiData = {"type":"gray","url":"https://links.example/next"};</script></body></html>"#.to_vec();
    let reply = ex
        .process(&mut headers, Some(StatusCode::OK), Some(&mut page))
        .unwrap();
    assert_eq!(reply.code, StatusCode::FOUND);
    assert_eq!(reply.fields[0].1.as_bytes(), b"https://links.example/next");
    assert!(
        scripts
            .install_module("mobile", &hosts, 443, unbound, &programs, true)
            .is_err()
    );
    assert!(Arc::ptr_eq(
        &snapshot,
        &scripts.snapshot("mobile", &hosts[0], 443).unwrap()
    ));
}

#[test]
#[ignore = "build response-filter with html and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn wechat() {
    wechat_pages("qx-0", WECHAT);
}

#[test]
#[ignore = "build response-filter with html and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn weixin110() {
    wechat_pages("qx-294", WEIXIN110);
}

#[test]
#[ignore = "build scripts/response-filter with html for wasm32-unknown-unknown"]
fn compiled_response_guest_wechat_confirmation_limits() {
    let program = JsonTransform::compile(&guest()).unwrap();
    for id in [WECHAT, WEIXIN110] {
        for length in [PAGE.len(), 8192, 65536, 65537, PAGE.len()] {
            let body = PAGE.replace("notice", &"x".repeat(length - PAGE.len() + 6));
            let decision = html_decision(&program, id, "weixin110.qq.com", CONFIRM, &body);
            if length > 65536 {
                assert!(matches!(decision, Decision::Forward { body: None, .. }));
            } else {
                assert!(
                    matches!(decision, Decision::Redirect(ref url) if url == "https://links.example/p?a=1&b=2")
                );
            }
        }
    }
}

fn html_decision(
    program: &JsonTransform,
    id: &str,
    host: &str,
    path: &str,
    body: &str,
) -> Decision {
    let header = nextjson::to_string(&nextjson::json!({
        "script_path":id, "host":host, "port":443, "phase":"response", "status":200,
        "method":"GET", "path":path, "has_query":true,
        "content_type":"text/html", "response_redirect":true
    }))
    .unwrap();
    let spec = ScriptBody {
        binary: false,
        max_bytes: BODY_LIMIT,
    };
    program
        .run(
            TransformInput::http_text(header, body),
            16 << 20,
            10_000_000,
            BODY_LIMIT + MAX_HEAD,
            |out, usage| {
                let (decision, None) = script_output(out, true, Some(spec), false, true)? else {
                    return Err(ScriptError::Output);
                };
                let memory_limit = if body.len() > 64 << 10 {
                    3 << 20
                } else {
                    2 << 20
                };
                assert!(usage.linear_memory_bytes < memory_limit, "{usage:?}");
                eprintln!("HTML {id} {} bytes {usage:?}", body.len());
                Ok(decision)
            },
        )
        .unwrap()
}

pub(super) fn check_disabled_html(program: &JsonTransform) {
    const DOUBAN: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js";
    let movie = "<html><head></head><body>movie</body></html>";
    for (id, host, path, page) in [
        (WECHAT, "weixin110.qq.com", CONFIRM, PAGE),
        (WEIXIN110, "security.wechat.com", CONFIRM, PAGE),
        (DOUBAN, "m.douban.com", "/movie/subject/42", movie),
        (ZHIHU, "www.zhihu.com", "/question/42", ZHIHU_PAGE),
    ] {
        let decision = html_decision(program, id, host, path, page);
        assert!(
            matches!(decision, Decision::Forward { body: None, path: None, changes } if changes.is_empty())
        );
    }
}

#[test]
#[ignore = "build scripts/response-filter with html for wasm32-unknown-unknown"]
fn compiled_response_guest_zhihu_large_article_and_recovery() {
    let program = JsonTransform::compile(&guest()).unwrap();
    let run = |body| html_decision(&program, ZHIHU, "www.zhihu.com", "/question/42", body);
    let Decision::Forward {
        body: Some(clean), ..
    } = run(ZHIHU_PAGE)
    else {
        panic!("missing style");
    };
    let clean = String::from_utf8(clean).unwrap();
    assert!(clean.contains("corduit-zhihu"));
    let padding = "x".repeat((256 << 10) - ZHIHU_PAGE.len() + "回答".len());
    let large = ZHIHU_PAGE.replace("回答", &padding);
    let Decision::Forward {
        body: Some(data), ..
    } = run(&large)
    else {
        panic!("large article left unmodified");
    };
    assert_eq!(data, clean.replace("回答", &padding).as_bytes());
    let full = ZHIHU_PAGE.replace(
        "回答",
        &"a".repeat(BODY_LIMIT - ZHIHU_PAGE.len() + "回答".len()),
    );
    assert_eq!(full.len(), BODY_LIMIT);
    assert!(matches!(run(&full), Decision::Forward { body: None, .. }));
    assert!(
        matches!(run(ZHIHU_PAGE), Decision::Forward { body: Some(v), .. } if v == clean.as_bytes())
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn zhihu() {
    const WWW: &str = "www.zhihu.com";
    const POST: &str = "zhuanlan.zhihu.com";
    let plan = archived("qx-313");
    assert_eq!(plan.manifest().scripts, [ZHIHU]);
    assert!(!plan.permits("www.zhihu.com.example", 443));
    let scripts = install(plan, &[WWW, POST]);
    let run = |host: &str, path: &str, mime: &'static str, status, page: &str| {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        let mut request = HeaderMap::new();
        request.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("Browser"),
        );
        assert!(ex.process(&mut request, None, None).is_none());
        let agent = request.get("user-agent").unwrap().as_bytes();
        if host == WWW {
            assert!(agent.starts_with(b"Mozilla/5.0 (") && agent.ends_with(b"(Baidu; P1 9.0.0)"));
        } else {
            assert_eq!(agent, b"Browser");
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static(mime),
        );
        let mut data = page.as_bytes().to_vec();
        assert!(
            ex.process(&mut headers, Some(status), Some(&mut data))
                .is_none()
        );
        String::from_utf8(data).unwrap()
    };
    for (host, path) in [
        (WWW, "/question/12"),
        (WWW, "/question/12/answer/34?source=a"),
        (POST, "/p/42"),
    ] {
        let out = run(
            host,
            path,
            "text/html; charset=utf-8",
            StatusCode::OK,
            ZHIHU_PAGE,
        );
        assert!(out.contains(r#"<style id="corduit-zhihu" nonce="style_123">"#));
        assert!(out.contains(".MobileModal-wrapper{display:none!important}"));
        assert!(!out.contains("<meta name="));
        assert!(out.contains(r#"<script nonce="s">let t='apple-itunes-app'</script>"#));
        assert_eq!(
            out.split_once("</head>").unwrap().1,
            ZHIHU_PAGE.split_once("</head>").unwrap().1
        );
        assert_eq!(run(host, path, "text/html", StatusCode::OK, &out), out);
        for (mime, status) in [
            ("application/json", StatusCode::OK),
            ("text/html", StatusCode::FORBIDDEN),
        ] {
            assert_eq!(run(host, path, mime, status, ZHIHU_PAGE), ZHIHU_PAGE);
        }
    }
    for (host, path) in [
        (WWW, "/question/12/edit"),
        (WWW, "/p/42"),
        (POST, "/question/12"),
    ] {
        assert_eq!(
            run(host, path, "text/html", StatusCode::OK, ZHIHU_PAGE),
            ZHIHU_PAGE
        );
    }
    for (host, path) in [
        (WWW, "/api/v4/questions/12/related-readings"),
        (POST, "/api/articles/42/recommendation"),
    ] {
        let reply = exchange(&scripts, host, path, &mut ResponseSession::default())
            .process(&mut HeaderMap::new(), None, None)
            .unwrap();
        assert_eq!(reply.code, StatusCode::OK);
    }
}

fn wechat_pages(module: &str, id: &str) {
    const PATH: &str = "/cgi-bin/mmspamsupport-bin/newredirectconfirmcgi?key=private";
    const HOSTS: [&str; 2] = ["weixin110.qq.com", "security.wechat.com"];
    let full = archived(module);
    let select = || HttpModule::parse_qx_responses(&full.manifest().text, &[id]).unwrap();
    assert_eq!(select().manifest().scripts, [id]);
    let page = PAGE;
    for approved in [false, true] {
        let mut plan = select();
        if approved {
            plan = plan
                .with_response_redirect(id, &["https://links.example"])
                .unwrap();
        }
        let scripts = install(plan, &HOSTS);
        let run = |host: &str, raw: &str, mime: &'static str, status, upload| {
            let mut session = ResponseSession::default();
            let mut ex = exchange(&scripts, host, PATH, &mut session);
            assert!(ex.needs_body(true));
            assert!(
                ex.process_message(&mut HeaderMap::new(), None, None, upload)
                    .is_none()
            );
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static(mime),
            );
            let mut data = raw.as_bytes().to_vec();
            let reply = ex.process(&mut headers, Some(status), Some(&mut data));
            assert_eq!(data, raw.as_bytes());
            reply.map(|r| {
                assert_eq!(r.code, StatusCode::FOUND);
                assert!(r.body.is_empty());
                let headers = Exchange::local_headers(&r).unwrap();
                assert_eq!(
                    headers.get("referrer-policy").unwrap().as_bytes(),
                    b"no-referrer"
                );
                assert_eq!(
                    headers.get("cache-control").unwrap().as_bytes(),
                    b"no-store"
                );
                headers
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
        };
        for host in HOSTS {
            for key in ["$full_url", "%24full_url"] {
                let url = format!(
                    "https://spotify.link/go?{key}=https%3A%2F%2Flinks.example%2Fmusic%3Fx%3D%252F%26y%3D1&amp;other=2"
                );
                let raw = page.replace("https://links.example/p?a=1&amp;b=2", &url);
                let location = run(host, &raw, "text/html", StatusCode::OK, false);
                assert_eq!(
                    location.as_deref(),
                    (approved && (module == "qx-0" || key == "$full_url"))
                        .then_some("https://links.example/music?x=%2F&y=1")
                );
            }
            for (kind, path) in [("gray", "p"), ("newgray", "q"), ("empty", "r")] {
                let raw = page
                    .replace("gray", kind)
                    .replace("/p?", &format!("/{path}?"));
                let location = run(
                    host,
                    &raw,
                    "text/html; charset=utf-8",
                    StatusCode::OK,
                    false,
                );
                assert_eq!(
                    location,
                    approved.then(|| format!("https://links.example/{path}?a=1&b=2"))
                );
            }
            for bad in [
                page.replace("gray", "block"),
                page.replace("links.example", "links.example.evil"),
                page.replace("links.example", "links.example@evil.example"),
                page.replace("</html>", ""),
            ] {
                assert!(run(host, &bad, "text/html", StatusCode::OK, false).is_none());
            }
            assert!(run(host, page, "text/html", StatusCode::OK, true).is_none());
            assert!(run(host, page, "text/html", StatusCode::FORBIDDEN, false).is_none());
            assert!(run(host, page, "text/plain", StatusCode::OK, false).is_none());
            assert!(
                !exchange(
                    &scripts,
                    host,
                    PATH.split_once('?').unwrap().0,
                    &mut ResponseSession::default()
                )
                .needs_body(true)
            );
        }
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn feeds() {
    let full = archived("qx-0");
    let ids = [
        "https://github.com/ddgksf2013/Scripts/raw/master/coolapk.js",
        "https://github.com/ddgksf2013/Scripts/raw/master/xiaohongshu.js",
    ];
    let plan = HttpModule::parse_qx_responses(&full.manifest().text, &ids).unwrap();
    assert_eq!(plan.manifest().scripts, ids);
    let cool = "api.coolapk.com";
    let red = "edith.xiaohongshu.com";
    let scripts = install(plan, &[cool, red]);
    for (host, path, raw, expected) in [
        (
            cool,
            "/v6/main/indexV8",
            r#"{"data":[{"entityId":"8639"},{"title":"测评","id":1.20},{"title":"每日红包"}]}"#,
            r#"{"data":[{"title":"测评","id":1.20}]}"#,
        ),
        (
            cool,
            "/v6/dataList?tab=all",
            r#"{"data":[{"entityTemplate":"sponsorCard"},{"title":"精选配件"},{"title":"其他"}]}"#,
            r#"{"data":[{"title":"其他"}]}"#,
        ),
        (
            cool,
            "/v6/feed/replyList",
            r#"{"data":[{"ad":true},{"id":123}]}"#,
            r#"{"data":[{"id":123}]}"#,
        ),
        (
            cool,
            "/v6/feed/detail?id=123",
            r#"{"data":{"include_goods_ids":[1],"detailSponsorCard":{},"hotReplyRows":[{"id":2},{}],"title":"保留"}}"#,
            r#"{"data":{"include_goods_ids":[],"detailSponsorCard":[],"hotReplyRows":[{"id":2}],"title":"保留"}}"#,
        ),
        (
            red,
            "/api/sns/v6/homefeed?count=12",
            r#"{"data":[{"is_ads":true},{"ads_info":{},"id":2}],"code":0}"#,
            r#"{"data":[{"ads_info":{},"id":2}],"code":0}"#,
        ),
        (
            red,
            "/api/sns/v2/system_service/config?device=ios",
            r#"{"data":{"loading_img":1,"store":1,"splash":2,"tabbar":{}}}"#,
            r#"{"data":{"tabbar":{}}}"#,
        ),
        (
            red,
            "/api/sns/v3/system_service/splash_config",
            r#"{"data":{"ads_groups":[{"ads":[{}]}]}}"#,
            r#"{"data":{"ads_groups":[{"ads":[{"start_time":"2208963661","end_time":"2209050061"}],"start_time":"2208963661","end_time":"2209050061"}]}}"#,
        ),
    ] {
        check(&scripts, host, path, raw, expected);
    }
    for (host, path) in [
        (red, "/api/sns/v6/homefeed"),
        (red, "/api/sns/v1/system_service/config"),
        (cool, "/v6/main/init"),
    ] {
        assert!(!exchange(&scripts, host, path, &mut ResponseSession::default()).needs_body(true));
    }
    let failed = r#"{"data":[{"is_ads":true}],"success":false}"#;
    assert_eq!(
        response(
            &scripts,
            red,
            "/api/sns/v6/homefeed?q=1",
            &mut ResponseSession::default(),
            failed
        ),
        failed
    );
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn rail_requires_explicit_request_declaration() {
    let id = "https://github.com/ddgksf2013/Scripts/raw/master/12306.js";
    let host = "ad.12306.cn";
    let path = "/ad/ser/getAdList";
    let full = archived("qx-0");
    let plan = HttpModule::parse_qx_responses(&full.manifest().text, &[id]).unwrap();
    let archived = install(plan, &[host]);
    let raw = r#"{"placementNo":"0007"}"#;
    assert!(!exchange(&archived, host, path, &mut ResponseSession::default()).needs_body(false));
    assert_eq!(
        response(&archived, host, path, &mut ResponseSession::default(), raw),
        raw
    );
}

#[test]
#[ignore = "build scripts/response-filter for wasm32-unknown-unknown"]
fn compiled_response_guest_rail_analyzes_only_the_reviewed_post() {
    let id = "https://github.com/ddgksf2013/Scripts/raw/master/12306.js";
    let host = "ad.12306.cn";
    let path = "/ad/ser/getAdList";
    let raw = r#"{"placementNo":"0007"}"#;
    // The reference declares a different phase. Only an explicitly reviewed
    // request rule may provide the upload and terminate the exchange locally.
    let text = format!(
        r#"hostname = ad.12306.cn
^https://ad\.12306\.cn/ad/ser/getAdList(\?|$) ^POST /ad/ser/getAdList url-and-header script-analyze-echo-response {id}"#
    );
    assert!(HttpModule::parse_qx_responses(&text, &[id]).is_err());
    let plan = HttpModule::parse(&text).unwrap();
    for (method, target, matched) in [
        ("GET", path, false),
        ("POSTX", path, false),
        ("POST", "/ad/ser/getAdListExtra", false),
        ("POST", "/ad/ser/getAdList?lang=zh", true),
    ] {
        let rules = plan.matching(
            &format!("https://{host}{target}"),
            target,
            method,
            &HeaderMap::new(),
        );
        assert_eq!(!rules.is_empty(), matched);
    }
    assert!(
        MitmScripts::default()
            .install_module(
                "mobile",
                &[host.into()],
                443,
                plan,
                &HashMap::from([(id.to_owned(), guest())]),
                false
            )
            .is_err()
    );
    let scripts = install(HttpModule::parse(&text).unwrap(), &[host]);
    let run = |body: &str| {
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, path, &mut session);
        assert!(!ex.needs_body(false));
        ex.method = &Method::POST;
        ex.select();
        assert!(ex.needs_body(false));
        assert!(!ex.needs_body(true));
        let mut bytes = body.as_bytes().to_vec();
        let local = ex
            .process(&mut HeaderMap::new(), None, Some(&mut bytes))
            .unwrap();
        assert_eq!(bytes, body.as_bytes());
        local
    };
    for (body, expected) in [
        (
            raw,
            r#"{"materialsList":[{"billMaterialsId":"6491","filePath":"ddgksf2013","creativeType":1}],"advertParam":{"skipTime":1},"code":"00"}"#,
        ),
        (
            r#"{"placementNo":"G0054"}"#,
            r#"{"code":"00","materialsList":[{}]}"#,
        ),
        (
            r#"{"placementNo":"unrecognized"}"#,
            r#"{"code":"00","message":"无广告返回"}"#,
        ),
    ] {
        let local = run(body);
        assert_eq!(local.code, StatusCode::OK);
        assert_eq!(&*local.body, expected.as_bytes());
        assert_eq!(local.fields[0].1.as_bytes(), b"application/json");
    }
    for bad in [
        r#"{"placementNo":"0007","placementNo":"G0054"}"#,
        "{}{}",
        "{",
    ] {
        assert_eq!(run(bad).code, StatusCode::BAD_GATEWAY);
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn articles() {
    for (module, id, host, path, raw, clean, error) in [
        (
            "qx-97",
            "https://raw.githubusercontent.com/NobyDa/Script/master/QuantumultX/File/Wechat.js",
            "mp.weixin.qq.com",
            "/mp/getappmsgad?__biz=private",
            r#"{"appid":"top","advertisement_info":[{"id":1}],"base_resp":{"ret":0,"appid":"nested"}}"#,
            r#"{"advertisement_info":[],"base_resp":{"ret":0,"appid":"nested"},"advertisement_num":0}"#,
            r#"{"advertisement_num":2,"base_resp":{"ret":-1}}"#,
        ),
        (
            "qx-151",
            "https://raw.githubusercontent.com/irenemsIrenes/profiles/master/Quantumult/X/js/people-news.js",
            "app.peopleapp.com",
            "/Api/805/HomeApi/getContentList?page=1",
            r#"{"data":[{"view_type":"advert_banner"},{"view_type":"article","id":1.200},{"view_type":"adv\u0065rt"}]}"#,
            r#"{"data":[{"view_type":"article","id":1.200}]}"#,
            r#"{"data":[{"view_type":"advert"}],"success":false}"#,
        ),
    ] {
        let plan = archived(module);
        assert_eq!(plan.manifest().scripts, [id]);
        let scripts = install(plan, &[host]);
        check(&scripts, host, path, raw, clean);
        let other = format!("{}Extra", path.split_once('?').unwrap().0);
        for (target, body) in [(path, error), (other.as_str(), raw)] {
            assert_eq!(
                response(
                    &scripts,
                    host,
                    target,
                    &mut ResponseSession::default(),
                    body
                ),
                body
            );
        }
        assert!(scripts.snapshot("mobile", host, 80).is_none());
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn cherish() {
    const MAIN: &str =
        "https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_main.js";
    const LAUNCH: &str =
        "https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_launch.js";
    let plan = archived("qx-98");
    assert_eq!(plan.manifest().scripts, [MAIN, LAUNCH]);
    let plan = plan.with_wasm_alias(LAUNCH, MAIN).unwrap();
    let hosts = [
        "api.weibo.cn",
        "mapi.weibo.com",
        "sdkapp.uve.weibo.com",
        "wbapp.uve.weibo.com",
        "new.vip.weibo.cn",
    ]
    .map(str::to_owned);
    let scripts = MitmScripts::default();
    scripts
        .install_module(
            "mobile",
            &hosts,
            443,
            plan,
            &HashMap::from([(MAIN.to_owned(), guest())]),
            true,
        )
        .unwrap();
    for (host, path, raw, clean) in [
        (
            0,
            "/2/statuses/friends/timeline?count=10",
            r#"{"ad":1,"headers":[1],"statuses":[{"promotion":{"type":"ad"}},{"category":"group","id":9.20}]}"#,
            r#"{"headers":[1],"statuses":[{"category":"group","id":9.20}]}"#,
        ),
        (
            1,
            "/2/messageflow",
            r#"{"messages":[{"msg_card":{"ad_tag":1}},{"id":2}]}"#,
            r#"{"messages":[{"id":2}]}"#,
        ),
        (
            0,
            "/2/comments/build_comments",
            r#"{"datas":[{"adType":"热推"},{"adType":"相关内容"}]}"#,
            r#"{"datas":[{"adType":"相关内容"}]}"#,
        ),
        (
            0,
            "/2/page?containerid=foo",
            r#"{"cards":[{"card_group":[{"itemid":"t:51"},{"card_type":118},{"id":1}]}]}"#,
            r#"{"cards":[{"card_group":[{"id":1}]}]}"#,
        ),
        (
            1,
            "/2/searchall",
            r#"{"items":[{"category":"feed","data":{"mblogtypename":"广告"}},{"category":"card"}]}"#,
            r#"{"items":[{"category":"card"}]}"#,
        ),
        (
            0,
            "/2/statuses/extend",
            r#"{"reward_info":{},"head_cards":[2]}"#,
            r#"{"reward_info":{},"head_cards":null}"#,
        ),
        (
            0,
            "/2/profile/me",
            r#"{"items":[{"itemId":"100505_-_adphoto"},{"itemId":"unknown"}]}"#,
            r#"{"items":[{"itemId":"unknown"}]}"#,
        ),
        (
            2,
            "/interface/sdk/sdkad.php",
            r#"{"ads":[{}],"background_delay_display_time":1,"show_push_splash_ad":true}OK"#,
            r#"{"ads":[],"background_delay_display_time":86400000,"show_push_splash_ad":false}OK"#,
        ),
        (
            3,
            "/wbapplua/wbpullad.lua",
            r#"{"cached_ad":{"ads":[1],"other":1},"ads":[1]}"#,
            r#"{"cached_ad":{"ads":[],"other":1},"ads":[1]}"#,
        ),
    ] {
        check(&scripts, &hosts[host], path, raw, clean);
    }
    for (host, path, raw) in [
        (0, "/2/!/client/light_skin", r#"{"data":{"canUse":0}}"#),
        (
            4,
            "/littleskin/preview",
            r#"{"data":{"skin_info":{"status":0}}}"#,
        ),
        (
            0,
            "/2/page",
            r#"{"cards":[{"card_group":[{"itemid":"t:51"}]}]}"#,
        ),
        (2, "/interface/sdk/sdkad.php", r#"{"ads":[{}]}OKOK"#),
    ] {
        assert_eq!(
            response(
                &scripts,
                &hosts[host],
                path,
                &mut ResponseSession::default(),
                raw
            ),
            raw
        );
    }
    assert!(
        scripts
            .snapshot("mobile", "other.uve.weibo.com", 443)
            .is_none()
    );
}

fn weibo_plan() -> HttpModule {
    let plan = archived("qx-286");
    assert_eq!(plan.manifest().scripts, [WEIBO, INFO, TOPIC]);
    plan.with_query_condition(
        WEIBO,
        "a",
        &[
            "open_app",
            "user_center",
            "search_topic",
            "trends",
            "get_coopen_ads",
        ],
    )
    .unwrap()
    .with_query_condition(INFO, "a", &["get_searching_info"])
    .unwrap()
    .with_query_condition(TOPIC, "a", &["search_topic"])
    .unwrap()
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn weibo() {
    let api = "api.weibo.cn";
    let sdk = "sdkapp.uve.weibo.com";
    let boot = "boot.biz.weibo.com";
    let scripts = install(
        weibo_plan(),
        &[api, "mapi.weibo.com", sdk, boot, INTERNATIONAL],
    );
    for (host, path, raw, clean) in [
        (
            api,
            "/2/statuses/friends/timeline?count=25",
            r#"{"statuses":[{"id":1.000,"common_struct":[{}]},{"promotion":{"type":"ad"}},{"category":"group"}],"ad":{},"ok":1}"#,
            r#"{"statuses":[{"id":1.000}],"ok":1}"#,
        ),
        (
            "mapi.weibo.com",
            "/2/groups/timeline",
            r#"{"headers":[1],"statuses":[{"mblogtypename":"广告"},{"id":12}]}"#,
            r#"{"statuses":[{"id":12}]}"#,
        ),
        (
            api,
            "/2/video/tiny_stream_mid_detail",
            r#"{"statuses":[{"video_info":{"shopping":{},"id":12}},{"page_info":{"actionlog":{"source":"ad"}}}]}"#,
            r#"{"statuses":[{"video_info":{"id":12}}]}"#,
        ),
        (
            api,
            "/2/statuses/container_detail",
            r#"{"tip_msg":"ad","items":[{"data":{"adType":"相关内容"}},{"data":{"card_type":236}},{"data":{"card_type":7}}]}"#,
            r#"{"items":[{"data":{"card_type":7}}]}"#,
        ),
        (
            api,
            "/2/checkin/show",
            r#"{"show":1,"status":"normal"}"#,
            r#"{"show":0,"status":"normal"}"#,
        ),
        (
            api,
            "/2/page?containerid=example",
            r#"{"cards":[{"card_type":1007},{"card_group":[{"itemid":"t:51"},{"id":1.20}]},{"card_group":[{"itemid":"t:51"}]}]}"#,
            r#"{"cards":[{"card_group":[{"id":1.20}]},{"card_group":[{"itemid":"t:51"}]}]}"#,
        ),
        (
            api,
            "/2/abcde/cardlist",
            r#"{"cards":[{"card_type":17,"title":"x"},{"card_type":9,"mblog":{"promotion":{"type":"ad"}}}],"cardlistInfo":{"containerid":"232082type=1"}}"#,
            r#"{"cards":[{"card_type":18}],"cardlistInfo":{"containerid":"232082type=1"}}"#,
        ),
        (
            api,
            "/2/search/finder",
            r#"{"channelInfo":{"channels":[{"title":"x","payload":{"items":[1]}},{}],"moreChannels":[]}}"#,
            r#"{"channelInfo":{"channels":[{"payload":{"items":[]}}]}}"#,
        ),
        (
            api,
            "/2/search/container_discover",
            r#"{"items":[{"category":"card","data":{"itemid":"finder_window"}},{"category":"group","items":[{"data":{"card_type":17}}]}],"loadedInfo":{}}"#,
            r#"{"items":[{"category":"group","items":[{"data":{"card_type":17,"col":1}}]}],"loadedInfo":{"searchBarContent":[]}}"#,
        ),
        (
            api,
            "/2/profile/me",
            r#"{"items":[{"itemId":"profileme_mine","header":{"vipIcon":"x","id":1}},{"itemId":"extra"}]}"#,
            r#"{"items":[{"itemId":"profileme_mine","header":{"id":1}}]}"#,
        ),
        (
            api,
            "/2/statuses/extend",
            r#"{"trend":{"titles":{"title":"相关推荐"}},"follow_data":{},"custom_action_list":[{"type":"creator_task"},{}]}"#,
            r#"{"follow_data":null,"custom_action_list":[{}]}"#,
        ),
        (
            api,
            "/2/statuses/container_timeline_topic",
            r#"{"items":[{"category":"group","items":[{"data":{"itemid":"search_input"}},{}]},{"data":{"card_type":202}}]}"#,
            r#"{"items":[{"category":"group","items":[{"data":{"itemid":"search_input","hotwords":[{"word":"搜索超话","tip":""}]}}]}]}"#,
        ),
        (
            api,
            "/2/profile/container_timeline",
            r#"{"items":[{"data":{"common_struct":[1],"id":5}},{"category":"group","items":[{}]}],"loadedInfo":{"headers":[]}}"#,
            r#"{"items":[{"data":{"id":5}}],"loadedInfo":{}}"#,
        ),
        (
            "mapi.weibo.com",
            "/2/!/live/media_homelist",
            r#"{"data":{"channels":[1]}}"#,
            r#"{"data":{}}"#,
        ),
        (
            boot,
            "/v3/ad/preload",
            r#"{"ads":[{}]}"#,
            r#"{"ads":[{"start_time":2681574400,"end_time":2681660799,"display_duration":0,"daily_display_cnt":0,"total_display_cnt":0}],"last_ad_show_interval":86400}"#,
        ),
        (
            sdk,
            "/wbapplua/wbpullad.lua",
            r#"{"cached_ad":{"ads":[{}]}}"#,
            r#"{"cached_ad":{"ads":[{"start_date":1893254400,"show_count":0,"duration":0,"end_date":1893340799}]}}"#,
        ),
        (
            sdk,
            "/interface/sdk/sdkad.php",
            r#"{"ads":[{}]}OK"#,
            r#"{"ads":[{"displaytime":1,"displayintervel":86400,"allowdaydisplaynum":0,"displaynum":0,"begintime":"2029-12-30 00:00:00","endtime":"2029-12-30 23:59:59"}],"show_push_splash_ad":false,"background_delay_display_time":0,"lastAdShow_delay_display_time":0,"realtime_ad_video_stall_time":0,"realtime_ad_timeout_duration":0}OK"#,
        ),
        (
            INTERNATIONAL,
            "/portal.php?a=open_app",
            r#"{"data":{"close_ad_setting":1,"detail_banner_ad":[1]},"retcode":0}"#,
            r#"{"data":{"detail_banner_ad":[]},"retcode":0}"#,
        ),
        (
            INTERNATIONAL,
            "/portal.php?a=search_topic",
            r#"{"retcode":0,"data":{"trending_topic":[],"search_topic":{"cards":[{"type":"searchtop"},{"id":1}]}}}"#,
            r#"{"retcode":0,"data":{"search_topic":{"cards":[{"id":1}]}}}"#,
        ),
        (
            INTERNATIONAL,
            "/portal.php?a=trends",
            r#"{"retcode":0,"data":{"order":["hot"]}}"#,
            r#"{"retcode":0,"data":{"order":["search_topic"]}}"#,
        ),
        (
            INTERNATIONAL,
            "/portal.php?a=get_coopen_ads",
            r#"{"retcode":0,"data":{"ad":1}}"#,
            r#"{"retcode":0,"data":{"display_ad":1}}"#,
        ),
        (
            INTERNATIONAL,
            "/portal.php?a=user_center",
            r#"{"retcode":0,"data":{"cards":[{"items":[{"type":"personal_vip"}]},{"items":[{"id":1}]}]}}"#,
            r#"{"retcode":0,"data":{"cards":[{"items":[{"id":1}]}]}}"#,
        ),
    ] {
        check(&scripts, host, path, raw, clean);
    }
    let original = r#"{"retcode":0,"data":{"order":["hot"]}}"#;
    let unapproved = install(archived("qx-286"), &[INTERNATIONAL]);
    for (binding, path) in [
        (&unapproved, "/portal.php?a=trends"),
        (&scripts, "/portal.php?a=trends&a=trends"),
        (&scripts, "/portal.php?a=trends2"),
    ] {
        assert_eq!(
            response(
                binding,
                INTERNATIONAL,
                path,
                &mut ResponseSession::default(),
                original
            ),
            original
        );
    }
    let raw = r#"{"statuses":[{"mblogtypename":"广告"}],"error_code":401}"#;
    assert_eq!(
        response(
            &scripts,
            api,
            "/2/groups/timeline",
            &mut ResponseSession::default(),
            raw
        ),
        raw
    );
    let mut session = ResponseSession::default();
    for path in ["/2/ad/preload", "/2/!/live/media_homelist"] {
        let mut ex = exchange(&scripts, api, path, &mut session);
        assert_eq!(
            ex.process(&mut HeaderMap::new(), None, None).unwrap().code,
            StatusCode::OK
        );
        assert!(!ex.needs_body(true));
    }
    assert!(!exchange(&scripts, api, "/2/page", &mut session).needs_body(true));
}

// The two search references return constants. Exercise dispatch separately
// so that neither URL contributes to the dynamic replay count.
#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn weibo_search_templates() {
    let scripts = install(weibo_plan(), &[INTERNATIONAL, "weibointl.api.weibo.com"]);
    for host in [INTERNATIONAL, "weibointl.api.weibo.com"] {
        for (path, expected) in [
            (
                "/portal.php?a=get_searching_info",
                r#"{"data":{"expiration_time":"86400","cards":[{"tip":"搜索微博","word":""}]},"info":"","retcode":0}"#,
            ),
            (
                "/portal.php?c=feed&a=search_topic",
                r#"{"data":[],"info":"","retcode":0,"ext":{"search_hot_simple":{"title":"热门搜索","desc":"","more":"更多热搜"},"search_hot":{"title":"微博热搜榜","desc":"实时热点，每分钟更新一次","more":""},"search_city":{"title":"同城热点","desc":"","more":""}}}"#,
            ),
        ] {
            check(
                &scripts,
                host,
                path,
                r#"{"data":{"cards":[1]},"retcode":0}"#,
                expected,
            );
            for original in [
                r#"{"retcode":403,"data":{}}"#,
                r#"{"data":{}}"#,
                r#"{"data":{},"retcode":0,"error":"login"}"#,
            ] {
                assert_eq!(
                    response(
                        &scripts,
                        host,
                        path,
                        &mut ResponseSession::default(),
                        original
                    ),
                    original
                );
            }
        }
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn amap() {
    const MODERN: &str =
        "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amap.js";
    const LEGACY: &str = "https://github.com/ddgksf2013/Scripts/raw/master/amap.js";
    let host = "m5.amap.com";
    for (id, script) in [("qx-236", LEGACY), ("qx-266", MODERN)] {
        let full = archived(id);
        let plan = HttpModule::parse_qx_responses(&full.manifest().text, &[script]).unwrap();
        assert_eq!(plan.manifest().scripts, [script]);
        let scripts = install(plan, &[host]);
        assert!(scripts.snapshot("mobile", "ai.amap.com", 443).is_none());
        for (path, raw, expected) in [
            (
                "/ws/valueadded/alimama/splash_screen",
                r#"{"data":{"ad":[{"set":{"setting":{"display_time":8}},"creative":[{"start_time":1,"end_time":2},{"id":3}]}]}}"#,
                r#"{"data":{"ad":[{"set":{"setting":{"display_time":0}},"creative":[{"start_time":2240150400,"end_time":2240150400},{"id":3}]}]}}"#,
            ),
            (
                "/ws/faas/amap-navigation/main-page?tab=1",
                r#"{"data":{"cardList":[{"dataType":"Ad"},{"dataType":"LoginCard"}],"pull3":{"msgs":[1]},"business_position":[2],"mapBizList":[3]}}"#,
                r#"{"data":{"cardList":[{"dataType":"LoginCard"}],"pull3":{"msgs":[]},"business_position":[],"mapBizList":[]}}"#,
            ),
            (
                "/ws/shield/dsp/profile/index/nodefaasv3",
                r#"{"data":{"tipData":1,"cardList":{"2":{"dataType":"MyOrderCard"},"1":{"dataType":"Ad"}}}}"#,
                r#"{"data":{"cardList":[{"dataType":"MyOrderCard"}]}}"#,
            ),
            (
                "/ws/shield/search/new_hotword",
                r#"{"data":{"header_hotword":[1],"other":1.320e3}}"#,
                r#"{"data":{"header_hotword":[],"other":1.320e3}}"#,
            ),
            (
                "/ws/msgbox/pull",
                r#"{"msgs":[1],"pull3":{"msgs":[2]},"data":{"msgs":[3]}}"#,
                r#"{"msgs":[],"pull3":{"msgs":[]},"data":{"msgs":[3]}}"#,
            ),
        ] {
            check(&scripts, host, path, raw, expected);
        }
        let mut session = ResponseSession::default();
        let mut ex = exchange(&scripts, host, "/ws/asa/ads_attribution", &mut session);
        assert_eq!(
            ex.process(&mut HeaderMap::new(), None, None).unwrap().code,
            StatusCode::NOT_FOUND
        );
        for (path, raw, expected) in [
            (
                "/ws/message/notice/list",
                r#"{"data":{"noticeList":[1]}}"#,
                r#"{"data":{"noticeList":[]}}"#,
            ),
            (
                "/ws/promotion-web/resource",
                r#"{"data":{"icon":[1],"popup":{"id":2},"tip":3}}"#,
                r#"{"data":{"icon":[],"popup":[],"tip":3}}"#,
            ),
            (
                "/ws/shield/frogserver/aocs/updatable",
                r#"{"data":{"his_input_tip":{},"safety":true}}"#,
                r#"{"data":{"his_input_tip":{"status":1,"version":"","value":""},"safety":true}}"#,
            ),
            (
                "/ws/shield/search/nearbyrec_smart",
                r#"{"data":{"scene":[],"modules":["coupon","other","scene"],"coupon":1}}"#,
                r#"{"data":{"modules":["other"]}}"#,
            ),
        ] {
            if script == MODERN {
                check(&scripts, host, path, raw, expected);
            } else {
                assert!(
                    !exchange(&scripts, host, path, &mut ResponseSession::default())
                        .needs_body(true)
                );
            }
        }
    }
}

#[test]
#[ignore = "build response-filter and set CORDUIT_CLASH_CORPUS to the pinned catalog"]
fn bundle() {
    const IDS: [&str; 6] = [
        "https://github.com/ddgksf2013/Scripts/raw/master/caixinads.js",
        "https://github.com/ddgksf2013/Scripts/raw/master/fly.js",
        "https://github.com/ddgksf2013/Scripts/raw/master/startup.js",
        "https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js",
        "https://github.com/ddgksf2013/Scripts/raw/master/shunfeng_json.js",
        "https://github.com/ddgksf2013/Scripts/raw/master/stay.js",
    ];
    let full = archived("qx-0");
    assert_eq!(full.manifest().scripts.len(), 10);
    let selected = || HttpModule::parse_qx_responses(&full.manifest().text, &IDS).unwrap();
    let mut plan = selected();
    assert_eq!(plan.manifest().scripts, IDS);
    assert_eq!(plan.manifest().hosts, full.manifest().hosts);
    for (script, key, values) in [
        (IDS[0], "c", &["3362"][..]),
        (IDS[1], "page", &["1"]),
        (IDS[2], "functionId", &["delivery_show"]),
        (IDS[3], "functionId", &["hotWords", "hotSearchTerms"]),
    ] {
        plan = plan.with_query_condition(script, key, values).unwrap();
    }
    let jd = "api.m.jd.com";
    let scripts = install(
        plan,
        &[
            jd,
            "47.100.65.202",
            "gg.caixin.com",
            "ccsp-egmas.sf-express.com",
            "api.shenyin.name",
            "api.coolapk.com",
        ],
    );
    for (host, path, raw, expected) in [
        (
            "gg.caixin.com",
            "/s?z=caixin&op=1&c=3362",
            r#"{"ads":[{"sday":"now","eday":"then","intval":5}],"intval":20}"#,
            r#"{"ads":[{"sday":"2029-12-01 00:00:00","eday":"2029-12-30 00:00:00","intval":0}],"intval":20}"#,
        ),
        (
            "47.100.65.202",
            "/source/plugin/mobile/mobile.php?module=threadpost&tid=42&page=1",
            r#"{"Variables":{"data":{"threaddetail":{"post":1,"tagadv":"a"}}}}"#,
            r#"{"Variables":{"data":{"threaddetail":{"post":1,"tagadv":"","threadapp_ad_video":[],"pingyouadv":"","middleadv":"","bottomadv":"","appdetailadv":[]}}}}"#,
        ),
        (
            jd,
            "/api?functionId=delivery_show",
            r#"{"data":{"materialList":{"startTime":1}}}"#,
            r#"{"data":{"materialList":{"startTime":3667476800000,"endTime":3667908800000}}}"#,
        ),
        (
            jd,
            "/client.action?functionId=hotWords&client=app",
            r#"{"hotwords":[1],"tabs":[2],"abver":3}"#,
            r#"{"hotwords":{},"tabs":{}}"#,
        ),
        (
            jd,
            "/client.action?functionId=hotSearchTerms",
            r#"{"topData":{"data":[1]},"data":[2]}"#,
            r#"{"topData":{"data":{}},"data":{}}"#,
        ),
        (
            "ccsp-egmas.sf-express.com",
            "/cx-app-base/base/app/ad/queryInfoFlow",
            r#"{"obj":[{"adverId":4},{"adverId":"2833"}]}"#,
            r#"{"obj":[{"adverId":"2833"}]}"#,
        ),
        (
            "api.shenyin.name",
            "/stay-fork/browse/featured",
            r#"{"biz":[{"type":"promoted"},{"id":1.20}]}"#,
            r#"{"biz":[{"id":1.20}]}"#,
        ),
    ] {
        check(&scripts, host, path, raw, expected);
    }
    let words = r#"{"hotwords":[1]}"#;
    let path = "/client.action?functionId=hotWords";
    for suffix in ["&functionId=hotWords", "Extra", "&functionId="] {
        assert_eq!(
            response(
                &scripts,
                jd,
                &format!("{path}{suffix}"),
                &mut ResponseSession::default(),
                words
            ),
            words
        );
    }
    let no_query = install(selected(), &[jd]);
    assert_eq!(
        response(&no_query, jd, path, &mut ResponseSession::default(), words),
        words
    );
    let mut session = ResponseSession::default();
    assert!(
        !exchange(
            &scripts,
            "api.coolapk.com",
            "/v6/main/indexV8",
            &mut session
        )
        .needs_body(true)
    );
    let mut ex = exchange(
        &scripts,
        jd,
        "/client.action?functionId=start",
        &mut session,
    );
    assert_eq!(
        ex.process(&mut HeaderMap::new(), None, None).unwrap().code,
        StatusCode::NOT_FOUND
    );
}
