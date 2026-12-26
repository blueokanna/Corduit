use super::*;
use nextjson::json;

pub(super) fn run_text(header: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = [header, body].concat();
    write_text(&mut bytes, header.len())?;
    Some(bytes)
}

fn rpc(method: &str, argument: &str, body: &Value) -> Value {
    versioned_rpc(xiaocan::CORE, method, argument, body)
}

fn versioned_rpc(script: &str, method: &str, argument: &str, body: &Value) -> Value {
    let doc = json!({"script_path":script,"host":"gw.xiaocantech.com","port":443,"phase":"response","status":200,"path":"/rpc","argument":argument,"rpc_method":method});
    rpc_both_abis(doc, body)
}

pub(super) fn rpc_both_abis(mut doc: Value, body: &Value) -> Value {
    let raw = nextjson::to_vec(body).unwrap();
    let result = run_text(&nextjson::to_vec(&doc).unwrap(), &raw).unwrap();
    doc.as_object_mut()
        .unwrap()
        .insert("body".into(), String::from_utf8(raw).unwrap().into());
    let reply = invoke(doc);
    let mut parts = result.splitn(2, |&b| b == 0);
    let (meta, replacement) = (parts.next().unwrap(), parts.next());
    assert_eq!(meta, br#"{"action":"forward"}"#);
    assert_eq!(replacement, reply.field("body").as_str().map(str::as_bytes));
    replacement.map_or_else(|| body.clone(), |b| decode(b).unwrap())
}

#[test]
fn amdc_requires_approved_agent_origin_and_success_before_replacing_binary_data() {
    let run = |host, path, status, approved| {
        let mut bytes = nextjson::to_vec(&json!({"script_path":AMDC,"phase":"response","port":80,"host":host,"path":path,"status":status,"qx_user_agent_match":approved})).unwrap();
        let len = bytes.len();
        bytes.extend([0, 255, 128]);
        write_binary(&mut bytes, len).unwrap();
        bytes
    };
    let host = "amdc.m.taobao.com";
    let path = "/amdc/mobileDispatch";
    assert_eq!(run(host, "/", 200, true), b"\x01ddgksf2013");
    assert_eq!(run("dispatch.example", path, 200, true), b"\x01ddgksf2013");
    assert_eq!(
        run("dispatch.example", "/amdc/mobileDispatchExtra", 200, true),
        [0]
    );
    assert_eq!(run(host, path, 200, false), [0]);
    assert_eq!(run(host, path, 403, true), [0]);
}

#[test]
fn qx_bing_and_cainiao_keep_unrelated_entries_and_reject_ambiguous_responses() {
    let check = |script, host, path: &str, status, input: &str, expected: Option<&str>| {
        let mut doc = json!({"script_path":script,"host":host,"port":443,"phase":"response","status":status,"path":path});
        let meta = nextjson::to_vec(&doc).unwrap();
        let reply = run_text(&meta, input.as_bytes()).unwrap();
        let mut split = reply.splitn(2, |b| *b == 0);
        assert_eq!(split.next().unwrap(), br#"{"action":"forward"}"#);
        assert_eq!(split.next(), expected.map(str::as_bytes), "{path}");
        doc.as_object_mut()
            .unwrap()
            .insert("body".into(), input.into());
        assert_eq!(invoke(doc).field("body").as_str(), expected);
        if let Some(text) = expected {
            assert!(decode(text.as_bytes()).is_some());
            assert_eq!(
                run_text(&meta, text.as_bytes()).unwrap(),
                br#"{"action":"forward"}"#
            );
        }
    };
    let host = "sapphire.api.microsoftapp.net";
    let path = "/config/api/v1/get";
    let input = r#"{"data":{"apps":[{"appCategory":"News"},{"appName":"Weather: Maps"},{"appName":"0News-L2SDK-Interests"},{"appName":"weather","id":1.200e+02},null,{"appCategory":"Entertainment"},{"appName":"Weather"},{"appCategory":"Operation"}]}}"#;
    check(
        qx::BING,
        host,
        path,
        200,
        input,
        Some(r#"{"data":{"apps":[{"appName":"weather","id":1.200e+02},null]}}"#),
    );
    check(qx::BING, host, path, 206, input, None);
    check(qx::BING, host, path, 403, input, None);
    check(qx::BING, host, "/config/api/v1/getExtra", 200, input, None);
    check(
        qx::BING,
        "sapphire.api.microsoftapp.net.example",
        path,
        200,
        input,
        None,
    );
    check(qx::BING, host, path, 200, &format!("{input}x"), None);
    check(
        qx::BING,
        host,
        path,
        200,
        r#"{"data":{"apps":[{"appName":"Weather","app\u004eame":"Maps"}]}}"#,
        None,
    );
    let host = "a.b.cainiao.com";
    let profile = "/gw/mtop.cainiao.app.e2e.engine.page.fetch/1.0/";
    let raw = r#"{"data":{"data":{"banner":{},"wallet":0,"activity":true,"asset":1,"vip":"yes","keep":12345678901234567890123}},"ret":["SUCCESS::ok"]}"#;
    check(
        qx::CAINIAO,
        host,
        profile,
        200,
        raw,
        Some(
            r#"{"data":{"data":{"wallet":0,"keep":12345678901234567890123}},"ret":["SUCCESS::ok"]}"#,
        ),
    );
    check(
        qx::CAINIAO,
        "a.cainiao.com.example",
        profile,
        200,
        raw,
        None,
    );
    check(
        qx::CAINIAO,
        host,
        &format!("{profile}other"),
        200,
        raw,
        None,
    );
    for code in [
        r#""FAIL_SYS_SESSION_EXPIRED""#,
        "",
        "false",
        r#""SUCCESS","FAIL""#,
    ] {
        check(
            qx::CAINIAO,
            host,
            profile,
            200,
            &raw.replace(r#""SUCCESS::ok""#, code),
            None,
        );
    }
    let keywords = "/gw/mtop.cainiao.adkeyword";
    check(
        qx::CAINIAO,
        host,
        keywords,
        200,
        r#"{"data":{"result":{"adHotKeywords":  [ "word", {"x":1} ] , "hot":true}}}"#,
        Some(r#"{"data":{"result":{"adHotKeywords":  [] , "hot":true}}}"#),
    );
    check(
        qx::CAINIAO,
        host,
        keywords,
        200,
        r#"{"data":{"result":{"adHotKeywords":[1],"adHotKeywords":[2]}}}"#,
        None,
    );
}

#[test]
fn qx_cainiao_merge_handles_each_slot_and_rolls_back_a_failed_subquery() {
    let doc = json!({"script_path":qx::CAINIAO,"host":"acs.m.cainiao.com","port":443,"phase":"response","status":200,"path":"/gw/mtop.cainiao.nbpresentation.homepage.merge.get.cn/2.0"});
    let payload = |items: Value, code| json!({"data":{"result":{"dataList":items}},"ret":[code]});
    let old =
        json!([{"type":"todo_list_v860"},{"type":"tracking"},{"type":"big_banner_area_v870"}]);
    let mut root = Map::new();
    let mut clean = Map::new();
    for i in 0..=4 {
        let key = format!("mtop.cainiao.nbpresentation.protocol.homepage.get.cn@{i}");
        let code = if i == 1 { "FAIL" } else { "SUCCESS" };
        let after = if i == 1 || i == 4 {
            old.clone()
        } else {
            json!([{"type":"tracking"}])
        };
        root.insert(key.clone(), payload(old.clone(), code));
        clean.insert(key, payload(after, code));
    }
    assert_eq!(
        rpc_both_abis(doc.clone(), &json!({"data":&root})),
        json!({"data":clean})
    );
    let failed = json!({"data":root,"ret":["FAIL"]});
    assert_eq!(rpc_both_abis(doc, &failed), failed);
}

#[test]
fn ad_networks_require_matching_method_host_query_and_numeric_code() {
    let run = |host, path, method, query, status, body: &Value| {
        let doc = json!({"script_path":app2smile::ADS,"host":host,"port":443,"phase":"response","status":status,"path":path,"method":method,"has_query":query});
        rpc_both_abis(doc, body)
    };
    let gdt = "mi.gdt.qq.com";
    let path = "/gdt_mview.fcg";
    let original = json!({"ret":0,"keep":3});
    assert_eq!(
        run(gdt, path, "GET", true, 200, &original),
        json!({"ret":102006,"keep":3})
    );
    for (host, route, method, query, status) in [
        (gdt, path, "GET", false, 200),
        (gdt, path, "POST", true, 200),
        (gdt, path, "GET", true, 403),
        (gdt, "/gdt_mview.fcg.bak", "GET", true, 200),
        ("mi.gdt.qq.com.example", path, "GET", true, 200),
    ] {
        assert_eq!(run(host, route, method, query, status, &original), original);
    }
    for body in [
        json!({"ret":"0"}),
        json!({"ret":false}),
        json!({"ret":0.1}),
        json!({"ret":1}),
        json!({}),
    ] {
        assert_eq!(run(gdt, path, "GET", true, 200, &body), body);
    }
    for host in ["is.snssdk.com", "api-access.pangolin-sdk-toutiao.com"] {
        let path = "/api/ad/union/sdk/get_ads";
        let result = run(
            host,
            path,
            "POST",
            true,
            200,
            &json!({"message":"yes","ads":[1]}),
        );
        assert_eq!(result["status_code"].as_i128(), Some(20001));
        assert_eq!(result["reason"].as_i128(), Some(112));
        assert!(result.get("ads").is_none());
        let empty = json!({"message":"", "status_code":10});
        assert_eq!(run(host, path, "POST", false, 200, &empty), empty);
    }
    assert_eq!(
        run(
            "open.e.kuaishou.com",
            "/rest/e/v3/open/univ",
            "POST",
            false,
            200,
            &json!({"result":1})
        ),
        json!({"result":40003})
    );
}

#[test]
fn single_field_edits_validate_the_suffix_and_preserve_untouched_bytes_in_both_abis() {
    let check = |script, host, path, body: &str, expected: Option<&str>| {
        let mut doc = json!({"script_path":script,"host":host,"port":443,"phase":"response","status":200,"path":path,"method":"GET","has_query":true});
        let meta = nextjson::to_vec(&doc).unwrap();
        let result = run_text(&meta, body.as_bytes()).unwrap();
        let mut parts = result.splitn(2, |&b| b == 0);
        assert_eq!(parts.next().unwrap(), br#"{"action":"forward"}"#);
        assert_eq!(parts.next(), expected.map(str::as_bytes));
        doc.as_object_mut()
            .unwrap()
            .insert("body".into(), body.into());
        assert_eq!(invoke(doc).field("body").as_str(), expected);
    };
    let gdt = |raw, output| {
        check(
            app2smile::ADS,
            "mi.gdt.qq.com",
            "/gdt_mview.fcg",
            raw,
            output,
        )
    };
    let raw = r#" { "r\u0065t" : -0.0e+3 , "k" : [1.000e-01, -0, {"ret":0}] } "#;
    let expected = raw.replace("-0.0e+3", "102006");
    gdt(raw, Some(&expected));
    for bad in [
        "",
        "[]",
        r#"{"ret":0}junk"#,
        r#"{"ret":0, "r\u0065t":1}"#,
        r#"{"ret":0,"k":[1,]}"#,
        r#"{"ret":0,}"#,
        r#"{"ret":0,"k":"\q"}"#,
    ] {
        gdt(bad, None);
    }
    let path = "/argus/api/v2/dailyrecommend/getdailyrecommend";
    let list = |raw, output| check(app2smile::QIDIAN, "magev6.if.qidian.com", path, raw, output);
    let input = r#"{"Data":{"Items": [1,{"test":true}] , "n":-0}, "p":1.0e3}"#;
    let output = input.replace(r#"[1,{"test":true}]"#, "[]");
    list(input, Some(&output));
    for bad in [
        r#"{"Data":{"Items":[1]},"Data":{}}"#,
        r#"{"Data":{"Items":[1],"Items":[1]}}"#,
        r#"{"Data":{"Items": [ ]}}"#,
        r#"{"Data":{"Items":"[1]"}}"#,
    ] {
        list(bad, None);
    }
}

#[test]
fn news_widgets_and_top_level_ad_lists_are_independent() {
    let run = |host, path, body: &Value| {
        let doc = json!({"script_path":app2smile::NEWS,"host":host,"port":443,"phase":"response","status":200,"path":path,"method":"POST","has_query":true});
        rpc_both_abis(doc, body)
    };
    let body = json!({"adList":[15], "data":{"widget_list":[{"widget_type":"ad_list"},{"widget_type":"ad_list_extra"},null,{"id":77}]}});
    for path in ["/gw/page/event_detail", "/gw/page/channel_feed"] {
        assert_eq!(
            run("r.inews.qq.com", path, &body),
            json!({"adList":[15], "data":{"widget_list":[{"widget_type":"ad_list_extra"},null,{"id":77}]}})
        );
    }
    for (host, path) in [
        ("news.ssp.qq.com", "/app"),
        ("r.inews.qq.com", "/getQQNewsUnreadList"),
        ("r.inews.qq.com", "/getTagFeedList"),
        ("r.inews.qq.com", "/news_feed/hot_module_list"),
    ] {
        let reply = run(host, path, &body);
        assert!(reply["adList"].is_null());
        assert_eq!(reply["data"], body["data"]);
    }
    assert_eq!(run("r.inews.qq.com", "/getTwentyFourHourNews", &body), body);
}

#[test]
fn qidian_splash_reader_and_list_edits_keep_unrelated_fields() {
    let run = |method, suffix, query, body: &Value| {
        let path = format!("/argus/api/{suffix}");
        let doc = json!({"script_path":app2smile::QIDIAN,"host":"magev6.if.qidian.com","port":443,"phase":"response","status":200,"path":path,"method":method,"has_query":query});
        rpc_both_abis(doc, body)
    };
    for (path, before, after) in [
        (
            "v4/client/getsplashscreen",
            json!({"List":[1],"EnableGDT":1}),
            json!({"List":null,"EnableGDT":0}),
        ),
        (
            "v2/deeplink/geturl",
            json!({"ActionUrl":"QDReader://Bookstore"}),
            json!({"ActionUrl":""}),
        ),
        (
            "v2/dailyrecommend/getdailyrecommend",
            json!({"Items":[1]}),
            json!({"Items":[]}),
        ),
        (
            "v1/bookshelf/getHoverAdv",
            json!({"ItemList":[1]}),
            json!({"ItemList":[]}),
        ),
        (
            "v1/adv/getadvlistbatch",
            json!({"iOS_tab":[1]}),
            json!({"iOS_tab":[]}),
        ),
    ] {
        let body = json!({"Data":before,"keep":1});
        assert_eq!(
            run("GET", path, true, &body),
            json!({"Data":after,"keep":1})
        );
        assert_eq!(run("POST", path, true, &body), body);
    }
    let body = json!({"Data":{"ActivityPopup":{"Data":{}},"ActivityIcon":{"Type":0,"EndTime":9,"Actionurl":"url","Icon":"icon"},"WolfEye":1,"CloudSetting":{"TeenShowFreq":"1"}}});
    let after = json!({"Data":{"ActivityPopup":null,"ActivityIcon":{"Type":0,"EndTime":0,"StartTime":0},"WolfEye":0,"CloudSetting":{"TeenShowFreq":"1"},"EnableSearchUser":"1"}});
    assert_eq!(run("POST", "v1/client/getconf", false, &body), after);
    assert_eq!(run("POST", "v1/client/getconf", false, &after), after);
    assert_eq!(run("POST", "v1/client/getconf", true, &body), body);
}

#[test]
fn weread_case_sensitive_counts_and_host_supplied_sync_time() {
    let run = |path, status| {
        let doc = json!({"script_path":weread::SCRIPT,"host":"i.weread.qq.com","port":443,"phase":"response","status":status,"path":path,"unix_seconds":1781123456});
        rpc_both_abis(doc, &json!({"keep":42}))
    };
    let lower = run("/book/readingstat", 200);
    assert_eq!(lower["markedStatus"].as_i128(), Some(1));
    assert_eq!(lower["readingUsers"], json!([]));
    assert!(lower.get("mixReadingUsers").is_none());
    let mixed = run("/book/readingStat", 200);
    assert!(mixed.get("markedStatus").is_none());
    assert_eq!(mixed["mixReadingUsers"], json!([]));
    assert_eq!(
        run("/book/chapterReview", 200),
        json!({"synckey":0,"shareCount":0})
    );
    assert_eq!(
        run("/groups/readerEntrance", 200),
        json!({"synckey":1781123456,"hasGroup":0})
    );
    assert_eq!(run("/review/list", 200)["reviews"], json!([]));
    assert_eq!(
        run("/user/profile", 200),
        json!({"keep":42,"exchangeMsg":"","showMedal":0,"showReview":0,"canExchangeDay":0})
    );
    let sync = run("/mobileSync", 200);
    assert_eq!(sync["keep"].as_i128(), Some(42));
    assert_eq!(sync["discover"].as_bool(), Some(false));
    assert_eq!(sync["notifCount"].as_i128(), Some(0));
    assert_eq!(run("/review/list", 401), json!({"keep":42}));
    assert_eq!(run("/discoverfeed/get", 200), json!({"keep":42}));
}

#[test]
fn xiaocan_requires_matching_header_tests_and_boolean_fields() {
    for script in [xiaocan::CORE, xiaocan::CORE_V14] {
        let run = |method, prefix, empty, body: &Value| {
            let doc = json!({"script_path":script,"host":"gw.xiaocantech.com","port":443,"phase":"response","status":200,"path":"/rpc","rpc_method":method,"rpc_user_agent_prefix":prefix,"rpc_env_empty":empty});
            rpc_both_abis(doc, body)
        };
        let invite = "SilkwormFreeOrderClient.UserBeenInvited";
        let days = "VipRightsService.UserSignInDays";
        let body =
            json!({"is_invited":true,"is_participate":true,"is_today_signed":false,"keep":1});
        for method in [invite, days] {
            assert_eq!(versioned_rpc(script, method, "", &body), body);
            let error = json!({"status":{"code":401},"is_invited":true,"is_today_signed":false});
            assert_eq!(run(method, "XC;", true, &error), error);
            let other = json!({"is_invited":1,"is_participate":"true","is_today_signed":0});
            assert_eq!(run(method, "XC;", true, &other), other);
        }
        assert_eq!(run(invite, "XC", true, &body), body);
        assert_eq!(
            run(invite, "xc;", false, &body),
            json!({"is_invited":false,"is_participate":false,"is_today_signed":false,"keep":1})
        );
        assert_eq!(run(days, "XC;", false, &body), body);
        assert_eq!(
            run(days, "", true, &body),
            json!({"is_invited":true,"is_participate":true,"is_today_signed":true,"keep":1})
        );
    }
}

#[test]
fn xiaocan_launch_experiment_is_versioned_and_independent_of_icon_choices() {
    let group = json!({"group":{"id":480},"keep":27});
    let items = json!({"items":[{"experiment":{"experiment_id":"182","group":{}}},
        {"experiment":{"experiment_id":182,"group":{}}},
        {"experiment":{"experiment_id":182.5,"group":{}}},
        {"experiment":{"experiment_id":181,"group":{}}}]});
    for (script, argument, remove) in [
        (xiaocan::CORE, "ks=1", false),
        (xiaocan::CORE_V14, "", true),
        (xiaocan::CORE_V14, "kk=0&jg=美团&ks=0", false),
        (xiaocan::CORE_V14, "跳过开屏等待=false", false),
        (xiaocan::CORE_V14, "[false,美团,京东,true]", true),
        (xiaocan::CORE_V14, "[true,全部,false]", false),
        (xiaocan::CORE_V14, "[true,0]", true),
    ] {
        let out = versioned_rpc(
            script,
            "ExperimentService.CheckUserInGroup",
            argument,
            &group,
        );
        assert_eq!(out.get("group").is_none(), remove, "{argument}");
        assert_eq!(out["keep"].as_i128(), Some(27));
        let out = versioned_rpc(script, "ExperimentService.IndexTracking", argument, &items);
        for (i, removed) in [remove, remove, false, true].into_iter().enumerate() {
            assert_eq!(
                out["items"][i]["experiment"].get("group").is_none(),
                removed,
                "{argument} {i}"
            );
        }
    }
    let icons = json!({"resources":[{"resource_slug":"XC_JG","value":[
        {"content":{"title_a":"false"}}, {"content":{"title_a":"京东红包"}}, {"content":{"title_a":"美团红包"}}]}]});
    let out = versioned_rpc(
        xiaocan::CORE_V14,
        "PlacementMatchService.BatchMatchPlacement",
        "[false,美团,京东,false]",
        &icons,
    );
    let values = &out["resources"][0]["value"];
    assert_eq!(values.as_array().unwrap().len(), 2);
    assert_eq!(values[0]["content"]["title_a"].as_str(), Some("美团红包"));
}

#[test]
fn xiaocan_uses_exact_methods_and_preserves_business_errors() {
    let doc = json!({"widgets":[1],"show":true,"activity":{"show":true},"unchanged":17});
    for name in ["", "other.GetHomeWidgets", "FusionService.GetHomeWidgetsX"] {
        assert_eq!(rpc(name, "", &doc), doc);
    }
    assert_eq!(
        rpc("FusionService.GetHomeWidgets", "", &doc)["widgets"],
        json!([])
    );
    let popup = rpc("NewUserMobileService.IsNewUserAndShowPopup", "", &doc);
    assert_eq!(popup["show"].as_bool(), Some(false));
    assert_eq!(popup["activity"]["show"].as_bool(), Some(false));
    assert_eq!(popup["widgets"], json!([1]));
    for code in [401, 403, 10401, 40001] {
        let error = json!({"status":{"code":code},"widgets":[1]});
        assert_eq!(rpc("FusionService.GetHomeWidgets", "", &error), error);
    }
    let ad = rpc(
        "AdMobileService.MatchPlacement",
        "",
        &json!({"data":{"ad_source":[2],"harmony_slot_id":"a","ios_ad_id":"b","android_ad_id":"c","extra":27}}),
    );
    assert_eq!(
        ad["data"],
        json!({"ad_source":[],"harmony_slot_id":"","ios_ad_id":"","android_ad_id":"","extra":27,"ad_open":0})
    );
    let tracking = rpc(
        "ExperimentService.IndexTracking",
        "",
        &json!({"items":[null,{}, {"experiment":{"experiment_id":181,"group":{}}},{"experiment":{"experiment_id":181.5,"group":{"name":"keep"}}},{"experiment":{"group":{"name":"PAnGLE"}}}]}),
    );
    assert_eq!(
        tracking["items"][2]["experiment"],
        json!({"experiment_id":181})
    );
    assert_eq!(
        tracking["items"][3]["experiment"]["group"]["name"].as_str(),
        Some("keep")
    );
    assert_eq!(tracking["items"][4]["experiment"], json!({}));
}

#[test]
fn xiaocan_orders_nested_icons_once_and_preserves_unrelated_resources() {
    let method = "PlacementMatchService.BatchMatchPlacement";
    let input = json!({"resources":[
        {"resource_slug":"XC_JG","value":[
            {"content":{"title_a":"美团红包","web_url":"https://a.xinyifm.cn/x"},"rank_id":4},
            {"content":"{\"title_a\":\"闪购红包\"}","rank_id":5},
            {"content":{"title_a":"京东红包","web_url":"https://notxinyifm.cn/x"}},
            {"content":{"web_url":"https://xinyifm.cn/GroupQR/"}}]},
        {"resource_slug":"HOME_TAB","value":[{"content":"{\"tab_type\":1}"},{"content":{"tab_type":2}}]},
        {"resource_slug":"HOME_TAB","value":[{"content":{"tab_type":2}}]},
        {"resource_slug":"HOME_BOTTOM","value":[1]},
        {"resource_slug":"SIGNUP_AD_A","value":[{"content":"{}"},null]},
        {"resource_slug":"INTEGRATEHOME_THEMESKIN","resource_id":19,"value":[{"content":{"web_url":"promoted","extra":11}}]},
        {"resource_slug":"ORDERS","value":[1]}]});
    let output = rpc(method, "kk=0&jg=淘宝红包%2F美团红包、闪购红包", &input);
    let list = &output["resources"];
    let icons = &list[0]["value"];
    assert_eq!(icons.as_array().unwrap().len(), 2);
    assert_eq!(
        icons[0]["content"],
        input["resources"][0]["value"][1]["content"]
    );
    assert_eq!(icons[0]["rank_id"].as_i128(), Some(0));
    assert_eq!(icons[1]["rank_id"].as_i128(), Some(1));
    assert_eq!(list[1]["value"].as_array().unwrap().len(), 1);
    assert_eq!(list[2], input["resources"][2]);
    assert_eq!(list[3]["value"], json!([]));
    assert_eq!(
        list[4]["value"][0]["content"].as_str(),
        Some(r#"{"native_ad_open":2}"#)
    );
    let theme = decode(list[5]["value"][0]["content"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(theme["web_url"].as_str(), Some(""));
    assert_eq!(theme["extra"].as_i128(), Some(11));
    assert_eq!(
        theme["mini_head_image_size"],
        json!({"width":750,"height":150})
    );
    assert_eq!(list[6], input["resources"][6]);
    for (arg, expected) in [
        ("", 0),
        ("kk=0", 3),
        ("kk=0&jg=全部", 4),
        ("kk=0&jg=", 1),
        ("kk=0&jg=自家", 1),
        ("[true,全部]", 0),
        ("[false,全部]", 4),
        ("[false,美团红包/闪购红包]", 2),
    ] {
        assert_eq!(
            rpc(method, arg, &input)["resources"][0]["value"]
                .as_array()
                .unwrap()
                .len(),
            expected,
            "{arg}"
        );
    }
}

#[test]
fn amap_splash_is_an_exact_request_only_reply() {
    let path = "/ws/valueadded/alimama/splash_screen";
    for (host, port, suffix, action) in [
        ("m5.amap.com", 443, "", Some("respond")),
        ("m5.amap.com", 443, "_rt", Some("forward")),
        ("m5.amap.com", 80, "", None),
        ("m5.amap.com.example", 443, "", None),
    ] {
        let doc = json!({"script_path":AMAP, "phase":"request", "host":host, "port":port, "path":format!("{path}{suffix}")});
        let reply = run(&nextjson::to_vec(&doc).unwrap()).map(|bytes| decode(&bytes).unwrap());
        assert_eq!(reply.as_ref().and_then(|v| v["action"].as_str()), action);
        if action == Some("respond") {
            let reply = reply.unwrap();
            assert_eq!(reply["status"].as_u128(), Some(200));
            assert_eq!(reply["content_type"].as_str(), Some("application/json"));
            assert_eq!(
                reply["body"].as_str(),
                Some(
                    r#"{"result":"false","code":"7","message":"Not found.","version":"1.0","data":{}}"#
                )
            );
        }
    }
}

#[test]
fn xiaocan_gate_restricts_request_hosts_paths_and_ports() {
    for (host, path, port, reason) in [
        (
            "api-access.pangolin-sdk-toutiao1.com",
            "/api/ad/union/sdk/get_ads/v2",
            443,
            Some(233),
        ),
        ("tm.sigmob.cn", "/strategy/x", 443, Some(162)),
        ("tm.sigmob.cn", "/strategy/x", 80, None),
        ("tm.sigmob.cn.example", "/strategy/x", 443, None),
        ("c.tobidad.cn", "/api/ad/union/sdk/get_ads/v2", 443, None),
    ] {
        let doc = json!({"script_path":xiaocan::GATE,"phase":"request","host":host,"port":port,"path":path});
        let result = run(&nextjson::to_vec(&doc).unwrap());
        assert_eq!(result.is_some(), reason.is_some());
        if let Some(bytes) = result {
            let out = decode(&bytes).unwrap();
            assert_eq!(out["content_type"].as_str(), Some("application/json"));
            let body = decode(out["body"].as_str().unwrap().as_bytes()).unwrap();
            assert_eq!(body["reason"].as_i128(), reason);
        }
    }
}

fn input(script: &str, host: &str, path: &str, body: &str, state: Option<&Value>) -> Value {
    let mut doc = json!({"script_path":script,"host":host,"port":443,"phase":"response","path":path,"has_query":true,"body":body});
    if let Some(v) = state {
        doc.as_object_mut()
            .unwrap()
            .insert("state".into(), v.clone());
    }
    doc
}

fn invoke(doc: Value) -> Value {
    let result = run(&nextjson::to_vec(&doc).unwrap()).unwrap();
    let value = decode(&result).unwrap();
    assert_eq!(value["action"].as_str(), Some("forward"));
    value
}

fn xhs(path: &str, body: Value, state: &mut Value) -> Value {
    let reply = invoke(input(
        XHS,
        "edith.xiaohongshu.com",
        &format!("/api/sns/{path}"),
        &nextjson::to_string(&body).unwrap(),
        Some(state),
    ));
    if let Some(v) = reply.get("state") {
        *state = v.clone();
    }
    reply
        .field("body")
        .as_str()
        .map_or(body, |s| decode(s.as_bytes()).unwrap())
}

fn amap(path: &str, data: Value) -> Value {
    let body = json!({"data":data});
    let reply = invoke(input(
        AMAP,
        "m5-zb.amap.com",
        path,
        &nextjson::to_string(&body).unwrap(),
        None,
    ));
    decode(reply["body"].as_str().unwrap().as_bytes())
        .unwrap()
        .into_object()
        .unwrap()
        .remove("data")
        .unwrap()
}

#[test]
fn scope_and_invalid_documents() {
    for (script, host) in [
        (AMAP, "edith.xiaohongshu.com"),
        (XHS, "m5.amap.com"),
        ("other", "m5.amap.com"),
    ] {
        assert!(run(&nextjson::to_vec(&input(script, host, "/", "{}", None)).unwrap()).is_none());
    }
    for body in ["", "{} trailing", "{", "null", "[1]", &"[".repeat(200)] {
        let doc = input(
            XHS,
            "edith.xiaohongshu.com",
            "/api/sns/v6/homefeed",
            body,
            None,
        );
        assert_eq!(invoke(doc), json!({"action":"forward"}));
    }
    let mut untrusted = input(AMAP, "ai.amap.com", "/v1/ai_rec/home_qs", "{}", None);
    untrusted
        .as_object_mut()
        .unwrap()
        .insert("phase".into(), "request".into());
    assert!(run(&nextjson::to_vec(&untrusted).unwrap()).is_none());
}

#[test]
fn text_envelope_preserves_unchanged_input_and_distinguishes_empty_replacements() {
    let mut doc = input(
        XHS,
        "edith.xiaohongshu.com",
        "/api/sns/v6/homefeed",
        "",
        None,
    );
    let raw = br#"{"data":[{"ads_info":1},{"id":"ok"}]}"#;
    assert!(run_text(&nextjson::to_vec(&doc).unwrap(), raw).is_none());
    doc.as_object_mut().unwrap().remove("body");
    let metadata = nextjson::to_vec(&doc).unwrap();
    let clean = br#"{ "data" : [ {"description":"unchanged", "related_ques":false} ] }"#;
    assert_eq!(
        run_text(&metadata, clean).unwrap(),
        br#"{"action":"forward"}"#
    );
    assert_eq!(
        run_text(&metadata, raw).unwrap(),
        b"{\"action\":\"forward\"}\0{\"data\":[{\"id\":\"ok\"}]}"
    );
    assert!(run_text(&metadata, &vec![b'x'; MAX_BODY + 1]).is_none());
    assert_eq!(
        encode(
            Changes {
                body: Some(Vec::new()),
                state: Some("\0".into())
            },
            true
        )
        .unwrap(),
        b"{\"action\":\"forward\",\"state\":\"\\u0000\"}\0"
    );
    assert_eq!(transform_http_text_v1(0, u32::MAX, 1), 0);
    assert_eq!(transform_http_text_v1(alloc(10), 8, 3), 0);
}

#[test]
fn stream_preserves_unknown_events_deduplicates_spots_and_replays_only_saved_cards() {
    let home = |text, state| {
        invoke(input(
            AMAP,
            "ai.amap.com",
            "/v1/ai_rec/home_qs",
            text,
            state,
        ))
    };
    let empty = "data: {\"code\" : \"60001\"}\n\n";
    let marker = "event: opaque\ndata: invalid\ndata: {\"next_page_num\":2}";
    let spot = r#"data: {"component":{"data":{"data":{"modules":{"item":{"card_id":"NestCard","freqSpot":{}}}}}}}"#;
    let other = spot.replace("freqSpot", "other");
    let waterfall = spot.replace("NestCard", "WaterfallContainer");
    let raw = format!(
        "{marker}\n\n{waterfall}\n\n{other}\n\n{spot}\n\n{spot}\n\nevent: next\ndata: {{\"next_page_num\":2,\"remaining\":true}}\nid: 8\n\n"
    );
    let expected =
        format!("{marker}\n\n{spot}\n\nevent: next\ndata: {{\"remaining\":true}}\nid: 8\n\n");
    let out = home(&raw, Some(&Value::Null));
    assert_eq!(out["body"].as_str(), Some(expected.as_str()));
    assert_eq!(out["state"], out["body"]);
    assert_eq!(home(empty, Some(&out["state"]))["body"], out["body"]);
    assert_eq!(home(empty, None), json!({"action":"forward"}));
    assert!(home(&raw, None).get("state").is_none());
    let large = format!("{spot}\n\n{}", "x".repeat(MAX_STATE));
    assert_eq!(
        home(&large, Some(&out["state"]))["state"].as_str(),
        Some("")
    );
}

#[test]
fn taxi_keeps_membership_and_profile_cutoff_uses_the_highest_task_weight() {
    let data = amap(
        "/ws/promotion-web/resource/home",
        json!({"banner":{"data":{"banner":[null,{"banner_type":"ad"},{"banner_type":"vip"}],"config":{"first":["vip","other"],"second":["ad"],"third":null}}}}),
    );
    assert_eq!(
        data["banner"]["data"]["banner"],
        json!([{"banner_type":"vip"}])
    );
    assert_eq!(
        data["banner"]["data"]["config"],
        json!({"first":["vip"],"second":[],"third":null})
    );
    let data = amap(
        "/ws/boss/car/order/content_info",
        json!({"lubanData":{"skin":0,"benefitsCard":{},"banner":{"dataList":[1]}},"matrixData":{"c3DiversionCard":{"dataList":[2]}}}),
    );
    assert_eq!(
        data,
        json!({"lubanData":{"skin":null,"benefitsCard":null,"banner":{"dataList":[]}},"matrixData":{"c3DiversionCard":{"dataList":[]}}})
    );
    let data = amap(
        "/ws/shield/dsp/profile/index/nodefaasv3",
        json!({"cardList":[{"weight":5},{"weight":6},{"weight":7},{"weight":"6"},{"weight":2,"dataKey":"MineMemberRecommendTaskCard"},{"weight":6,"dataType":"MineMemberRecommendTaskCard1"},{"weight":30,"dataType":"UserCircleCard1"},null]}),
    );
    assert_eq!(data["cardList"], json!([{"weight":7},{"weight":"6"}]));
}

#[test]
fn homefeed_compacts_all_row_positions_in_place_and_preserves_retained_bytes() {
    let mut doc = input(
        XHS,
        "edith.xiaohongshu.com",
        "/api/sns/v6/homefeed",
        "",
        None,
    );
    doc.as_object_mut().unwrap().remove("body");
    let header = nextjson::to_vec(&doc).unwrap();
    let retained = [
        (r#"{"related_ques":{}, "a":1e+30}"#, r#"{"a":1e+30}"#),
        (r#"{"a":1, "related_ques": [1], "b":2}"#, r#"{"a":1,"b":2}"#),
        (r#"{"a":"城市", "related_ques":true}"#, r#"{"a":"城市"}"#),
        (r#"{"related_ques":"x"}"#, "{}"),
        (
            r#"{"note_attributes":[null,["goods"],"goods2"]}"#,
            r#"{"note_attributes":[null,["goods"],"goods2"]}"#,
        ),
        (
            r#"{"model_type":{}, "related_ques":0}"#,
            r#"{"model_type":{},"related_ques":0}"#,
        ),
    ];
    let removed = [
        r#"{"related_ques":[0],"ads_info":null}"#,
        r#"{"card_icon":false,"related_ques":[]}"#,
        r#"{"note_attributes":[1,"g\u006fods",{}]}"#,
        r#"{"note_attributes":"xxxgoods"}"#,
        r#"{"model_type":"live_v2"}"#,
        r#"{"ads_info":false}"#,
    ];
    for mask in 0..(1 << retained.len()) {
        let mut rows = Vec::new();
        let mut expected = Vec::new();
        for (i, (source, result)) in retained.iter().enumerate() {
            if mask & (1 << i) == 0 {
                rows.push(*source);
                expected.push(*result);
            } else {
                rows.push(removed[i]);
            }
        }
        let body = format!(
            "{{\"data\":[ \n{} \t],\"meta\":true}}",
            rows.join(" \n, \t")
        );
        let mut bytes = [&header[..], body.as_bytes()].concat();
        let address = bytes.as_ptr();
        write_text(&mut bytes, header.len()).unwrap();
        assert_eq!(address, bytes.as_ptr());
        let text = std::str::from_utf8(&bytes)
            .unwrap()
            .strip_prefix("{\"action\":\"forward\"}\0")
            .unwrap();
        assert_eq!(
            decode(text.as_bytes()).unwrap(),
            decode(format!("{{\"data\":[{}],\"meta\":true}}", expected.join(",")).as_bytes())
                .unwrap(),
            "mask={mask}"
        );
        if mask & 1 == 0 {
            assert!(text.contains("1e+30"));
        }
    }
}

#[test]
fn homefeed_coalesces_identical_rows_only_at_validated_boundaries() {
    let keep = r#"{"s":"},]","n":1e+01}"#;
    for drop in [
        r#"{"card_icon":1}"#,
        r#"{"related_ques":[1],"a\u0064s_info":null}"#,
    ] {
        for sep in [",", " \n, \t"] {
            for n in [1, 2, 3, 7, 17, 128] {
                let cut = format!("{drop}{sep}").repeat(n);
                let identical = format!("{keep}{sep}").repeat(n);
                let body = format!(
                    r#"{{"data":[{cut}{identical}{cut}{{"related_ques":[1],"id":9}},{cut}{drop}],"end":true}}"#
                );
                let mut bytes = body.into_bytes();
                xhs::homefeed(&bytes).unwrap().compact(&mut bytes, 0, 0);
                let expected = format!(r#"{{"data":[{identical}{{"id":9}}],"end":true}}"#);
                assert_eq!(
                    decode(&bytes).unwrap(),
                    decode(expected.as_bytes()).unwrap()
                );
                assert_eq!(
                    std::str::from_utf8(&bytes)
                        .unwrap()
                        .matches("1e+01")
                        .count(),
                    n
                );
                for tail in [
                    "]}",
                    "0]}trailing",
                    "{\"id\":1,}]}",
                    "{\"id\":",
                    "{\"id\":9}0]}",
                ] {
                    let malformed = format!("{{\"data\":[{cut}{tail}");
                    assert!(xhs::homefeed(malformed.as_bytes()).is_none(), "{malformed}");
                }
            }
        }
    }
}

#[test]
fn periodic_feed_preserves_separators_and_validates_the_suffix() {
    let ad = r#"{"related_ques":1,"a\u0064s_info":null}"#;
    let note = r#"{"id":1.20e+03,"child":["},]",{}]}"#;
    for n in [1, 2, 3, 6, 33, 512] {
        for leading in ["", "false,"] {
            let pair = format!("{ad}, {note}\n ,\t");
            let repeated = pair.repeat(n);
            let prefix = format!("{{\"data\":[{leading}{repeated}");
            let source = format!("{prefix}{ad},{{\"related_ques\":true,\"end\":-0}}]}}");
            let mut bytes = source.into_bytes();
            let ptr = bytes.as_ptr();
            xhs::homefeed(&bytes).unwrap().compact(&mut bytes, 0, 0);
            assert_eq!(ptr, bytes.as_ptr());
            let expected = format!(
                "{{\"data\":[{leading}{}{{\"end\":-0}}]}}",
                format!("{note},").repeat(n)
            );
            assert_eq!(decode(&bytes), decode(expected.as_bytes()));
            let text = std::str::from_utf8(&bytes).unwrap();
            assert_eq!(text.matches(note).count(), n);
            assert!(text.ends_with(r#"{"end":-0}]}"#));
            for tail in ["]}", "0]}x", "{\"id\":1,}]}", "{\"id\":", "{\"id\":1}0]}"] {
                assert!(xhs::homefeed(format!("{prefix}{tail}").as_bytes()).is_none());
            }
        }
    }
}

#[test]
fn integer_runs_preserve_ids_across_width_changes_and_stop_at_other_tokens() {
    use std::fmt::Write;
    let mut input = String::from(r#"{"data":["#);
    let mut expected = input.clone();
    for id in 0..1024 {
        write!(input, r#"{{"card_icon":{id}}},{{"id":{id}}},"#).unwrap();
        write!(expected, r#"{{"id":{id}}},"#).unwrap();
    }
    for id in 1200..1220 {
        write!(input, r#"{{"ads_info":{id}}},"#).unwrap();
    }
    for id in 4200..4220 {
        write!(input, r#"{{"n":{id}}},"#).unwrap();
        write!(expected, r#"{{"n":{id}}},"#).unwrap();
    }
    for tail in [
        r#"{"n":0001},0]}"#,
        r#"{"n":4e0x},0]}"#,
        r#"{"n":4210},]}"#,
        r#"{"n":4210},0]}trailing"#,
    ] {
        assert!(xhs::homefeed(format!("{input}{tail}").as_bytes()).is_none());
    }
    let tail = r#"{"n":-123},{"n":5e+5},{"related_ques":0},{"related_ques":2},{"n":"text"}]}"#;
    let mut bytes = format!("{input}{tail}").into_bytes();
    let expected = format!("{expected}{}", tail.replace(r#"{"related_ques":2}"#, "{}"));
    xhs::homefeed(&bytes).unwrap().compact(&mut bytes, 0, 0);
    assert_eq!(bytes, expected.as_bytes());
}

#[test]
fn homefeed_retains_raw_numbers_and_handles_escaped_keys_and_nested_data() {
    let body = br#"{"meta":{"data":[{"ads_info":true}]},"data":[{"a\u0064s_info":null}, { "related_ques": [], "id":1.23e+04, "child":{"ads_info":true}},false, {"id":1,"related_ques":"x"},{"related_ques":true},{"note_attributes":["goods"]}],"end":1}"#;
    let mut result = body.to_vec();
    xhs::homefeed(body).unwrap().compact(&mut result, 0, 0);
    assert!(std::str::from_utf8(&result).unwrap().contains("1.23e+04"));
    assert_eq!(decode(&result).unwrap(), decode(br#"{"meta":{"data":[{"ads_info":true}]},"data":[{"id":1.23e+04,"child":{"ads_info":true}},false,{"id":1},{}],"end":1}"#).unwrap());
    for invalid in [
        r#"{"data":[{"ads_info":null}],"data":[]}"#,
        r#"{"data":[{"ads_info":null}]} trailing"#,
        r#"{"data":[{"related_ques":1}, {"other":"\uD800"}]}"#,
        r#"{"data":[{"model_type":"live_v2"},]}"#,
        r#"{"data":[{"related_ques":false},{"related_ques":null},[],"a"]}"#,
    ] {
        assert!(xhs::homefeed(invalid.as_bytes()).is_none(), "{invalid}");
    }
}

#[test]
fn nested_feeds_keep_original_bytes_in_both_abis_and_reject_ambiguous_data() {
    let keep = r#"{"model_\u0074ype":"n\u006fte", "n":1.21e+07,"child":{"recommend_reason":"recommend_user"}}"#;
    let cut = r#"{"recommend_\u0072eason":"recommend_\u0075ser","child":{"model_type":"note"}}"#;
    let prefix = r#"{"items":[1],"d\u0061ta":{"before":-0,"i\u0074ems":["#;
    let suffix = r#"],"next":true},"end":true}"#;
    for path in ["/api/sns/v4/followfeed", "/api/sns/v1/search/notes"] {
        let metadata = |query: bool, host: &str| json!({"script_path":XHS,"host":host,"port":443,"phase":"response","path":path,"has_query":query,"status":200});
        let source = format!("{prefix}{cut},{keep},{cut},{keep},{cut}{suffix}");
        let expected = format!("{prefix}{keep},{keep}{suffix}");
        let mut doc = metadata(true, "edith.xiaohongshu.com");
        let header = nextjson::to_vec(&doc).unwrap();
        let mut buffer = [header.as_slice(), source.as_bytes()].concat();
        let ptr = buffer.as_ptr();
        write_text(&mut buffer, header.len()).unwrap();
        assert_eq!(buffer.as_ptr(), ptr);
        assert_eq!(
            buffer.strip_prefix(b"{\"action\":\"forward\"}\0"),
            Some(expected.as_bytes())
        );
        doc.as_object_mut()
            .unwrap()
            .insert("body".into(), source.clone().into());
        assert_eq!(invoke(doc)["body"].as_str(), Some(expected.as_str()));
        for invalid in [
            format!("{source} trailing"),
            format!(r#"{prefix}{cut}],"items":[]}}}}"#),
            format!(r#"{prefix}{cut}]}},"data":{{}}}}"#),
            format!(
                r#"{prefix}{cut},{{"model_type":"ad","model_type":"note","recommend_reason":1,"recommend_reason":2}}{suffix}"#
            ),
            format!("{prefix}{cut},{suffix}"),
            format!(r#"{prefix}{cut},{{"deep":["\uD800"]}}{suffix}"#),
        ] {
            assert_eq!(
                run_text(&header, invalid.as_bytes()).unwrap(),
                br#"{"action":"forward"}"#,
                "{invalid}"
            );
        }
        let missing_query = nextjson::to_vec(&metadata(false, "edith.xiaohongshu.com")).unwrap();
        assert_eq!(
            run_text(&missing_query, source.as_bytes()).unwrap(),
            br#"{"action":"forward"}"#
        );
        let rec = nextjson::to_vec(&metadata(true, "rec.xiaohongshu.com")).unwrap();
        assert_eq!(
            run_text(&rec, source.as_bytes()).unwrap().contains(&0),
            path.ends_with("followfeed")
        );
    }
}

#[test]
fn xhs_search_splash_and_feed_filter_only_selected_items() {
    let mut state = Value::Null;
    let mut edit = |route, body| xhs(route, body, &mut state);
    assert_eq!(
        edit(
            "v3/search/trending",
            json!({"data":{"queries":[1],"hint_word":{"a":true},"extra":1}})
        ),
        json!({"data":{"queries":[],"hint_word":{},"extra":1}})
    );
    assert_eq!(
        edit("v1/search/hot_list", json!({"data":{"items":[1]}})),
        json!({"data":{"items":[]}})
    );
    let splash = edit(
        "v1/system_service/splash_config",
        json!({"data":{"ads_groups":[{"ads":[{"id":"a"}]}]}}),
    );
    assert_eq!(
        splash["data"]["ads_groups"][0]["ads"][0],
        json!({"id":"a","start_time":3818332800u64,"end_time":3818419199u64})
    );
    let src = json!({"data":[{"note_attributes":["goods"]},{"ads_info":null},{"card_icon":false},{"model_type":"live_v2"},{"related_ques":[2],"n":1},{"related_ques":false}]});
    assert_eq!(edit("v5/homefeed", src.clone()), src);
    assert_eq!(
        edit("v6/homefeed", src),
        json!({"data":[{"n":1},{"related_ques":false}]})
    );
    assert_eq!(
        edit(
            "v4/followfeed",
            json!({"data":{"items":[{"recommend_reason":"recommend_user"},{"id":1}]}})
        ),
        json!({"data":{"items":[{"id":1}]}})
    );
}

#[test]
fn xhs_selects_a_stable_best_stream_and_replaces_the_previous_feed() {
    let mut state = Value::Null;
    let video = json!({"data":[{"id":"n","share_info":{"function_entries":[{"type":"share"},{"type":"video_download"}]},"function_switch":[{"type":"video_download","reason":"a","enable":false}],"video_info_v2":{"media":{"stream":{"h265":[{"width":2,"height":2,"avg_bitrate":2,"master_url":"https://img.test/1"},{"width":2,"height":2,"avg_bitrate":3,"master_url":"https://img.test/2"},{"width":2,"height":2,"avg_bitrate":3,"master_url":"https://img.test/3"}],"h264":[{"width":8,"height":9,"master_url":"https://img.test/4"}]}}}}]});
    let reply = xhs("v4/note/videofeed", video, &mut state);
    assert_eq!(
        reply["data"][0]["function_switch"][0],
        json!({"type":"video_download","enable":true})
    );
    assert_eq!(
        reply["data"][0]["share_info"]["function_entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let body = json!({"data":{"note_id":"n","disable":true,"msg":"x"}});
    assert_eq!(
        xhs("v10/note/video/save", body.clone(), &mut state),
        json!({"data":{"note_id":"n","download_url":"https://img.test/2","status":2}})
    );
    xhs(
        "v4/note/videofeed",
        json!({"data":[{"id":"other"}]}),
        &mut state,
    );
    assert_eq!(
        xhs("v10/note/video/save", body, &mut state),
        json!({"data":{"note_id":"n","status":2}})
    );
}

#[test]
fn image_size_and_live_photo_state_are_limited_to_the_first_note() {
    let mut state = Value::Null;
    let reply = xhs(
        "v2/note/feed",
        json!({"data":[{"note_list":[{"images_list":[{"image":"imageView2/2/h/1080/format?x=imageView2/2/w/720/format","live_photo_file_id":"f","live_photo":{"media":{"video_id":"v","stream":{"h265":[{"master_url":"https://a.test/live.MOV?a=2"}]}}}}],"hash_tag":[{"type":"interact_vote"}],"note_text_press_options":[]},{"images_list":["imageView2/2/w/300/format"]}]}]}),
        &mut state,
    );
    let notes = &reply["data"][0]["note_list"];
    assert_eq!(
        notes[0]["images_list"][0]["image"].as_str(),
        Some("imageView2/2/h/2160/format?x=imageView2/2/w/2160/format")
    );
    assert_eq!(
        notes[1]["images_list"][0].as_str(),
        Some("imageView2/2/w/300/format")
    );
    assert_eq!(notes[0]["hash_tag"], json!([]));
    let reply = xhs(
        "v1/note/live_photo/save",
        json!({"data":{"datas":[{"file_id":"f","url":"old"},{"file_id":"missing"}]}}),
        &mut state,
    );
    assert_eq!(
        reply["data"]["datas"][0]["url"].as_str(),
        Some("https://a.test/live.MOV")
    );
    let reply = xhs("v1/note/live_photo/save", json!({"data":{}}), &mut state);
    assert_eq!(
        reply["data"]["datas"][0]["url"].as_str(),
        Some("https://a.test/live.MOV?a=2")
    );
}

#[test]
fn comment_pages_merge_media_for_one_note_and_drop_previous_note_urls() {
    let mut state = Value::Null;
    let page = |note: &str, id: &str| json!({"data":{"comments":[{"note_id":note,"red_id":"r","sub_comments":[{"comment_type":3,"media_source_type":1,"pictures":[{"video_id":id,"video_info":"{\"stream\":{\"h264\":[{\"master_url\":\"https://cdn.test/p\"}]}}"}]}]}]}});
    let reply = xhs("v5/note/comment/list", page("1", "id"), &mut state);
    assert_eq!(reply["data"]["comments"][0]["fmz200"].as_str(), Some("r"));
    assert_eq!(
        reply["data"]["comments"][0]["sub_comments"][0]["media_source_type"].as_u64(),
        Some(0)
    );
    xhs("v5/note/comment/list", page("1", "next"), &mut state);
    let body = json!({"data":{"video":{"video_id":"id"}}});
    let route = "v1/interaction/comment/video/download";
    assert_eq!(
        xhs(route, body.clone(), &mut state)["data"]["video"]["video_url"].as_str(),
        Some("https://cdn.test/p")
    );
    xhs("v5/note/comment/list", page("2", "other"), &mut state);
    assert_eq!(xhs(route, body.clone(), &mut state), body);
}
