use super::*;
use crate::{run, write_text};

fn edit(api: &str, argument: &str, data: Value) -> Value {
    let path = format!("/gw/mtop.{api}/1.0/");
    let mut meta = json!({"phase":"response", "script_path":SCRIPT, "status":200, "port":443,
        "host":"acs.m.goofish.com", "path":path, "argument":argument});
    let doc = json!({"ret":["SUCCESS::调用成功"], "data":data, "trace":"123"});
    let body = nextjson::to_string(&doc).unwrap();
    let mut bytes = nextjson::to_vec(&meta).unwrap();
    let len = bytes.len();
    bytes.extend_from_slice(body.as_bytes());
    write_text(&mut bytes, len).unwrap();
    let mut parts = bytes.splitn(2, |b| *b == 0);
    assert_eq!(parts.next().unwrap(), br#"{"action":"forward"}"#);
    let replacement = parts.next();
    meta.as_object_mut()
        .unwrap()
        .insert("body".into(), body.into());
    let legacy = decode(&run(&nextjson::to_vec(&meta).unwrap()).unwrap()).unwrap();
    assert_eq!(
        replacement,
        legacy.field("body").as_str().map(str::as_bytes),
        "{api}"
    );
    let result = replacement.map_or_else(|| doc.clone(), |b| decode(b).unwrap());
    assert_eq!(result["ret"], doc["ret"]);
    assert_eq!(result["trace"], doc["trace"]);
    result["data"].clone()
}

#[test]
fn home_and_navigation_preserve_content_and_select_a_remaining_tab() {
    let tabs = json!({"headList":[{"bizCode":"market"},{"circleId":"100","showInfo":{"rightTagImage":{"url":"a"}}},{"bizCode":"recycle"}],
        "circleList":[{"showInfo":{"text":" 关注 "}},{"bizCode":"home","circleId":5},{"showInfo":{"name":"新发"}},{"showInfo":{"title":"手机"},"tabSelected":true,"circleId":"8"}],
        "next":{"circleList":[{"bizCode":"unknown"},{"bizCode":"手机"}],"headList":[{"bizCode":"main"},{"bizCode":"IDLE_CIRCLE"}]}});
    let op = "taobao.idlehome.home.circle.list";
    let result = edit(op, "", tabs.clone());
    assert_eq!(result["selectedCircleId"].as_str(), Some("5"));
    assert_eq!(result["circleList"].as_array().unwrap().len(), 3);
    assert_eq!(
        result["next"]["circleList"][0]["bizCode"].as_str(),
        Some("unknown")
    );
    assert_eq!(
        result["headList"],
        json!([{"circleId":"100","showInfo":{"rightTagImage":{"lightUrl":"","selectUrl":"","url":""},"showDot":"false"},"tabSelected":"true"}])
    );
    for arg in [
        "show_recycle=0&clean_top_bar=off&home_tabs=手机、户外",
        "去顶部多余栏目=NO&show_recycle=no&首页保留标签=ALL",
    ] {
        let result = edit(op, arg, tabs.clone());
        assert_eq!(result["selectedCircleId"].as_str(), Some("8"));
        assert_eq!(
            result["next"]["circleList"][0]["bizCode"].as_str(),
            Some("手机")
        );
        assert_eq!(result["next"]["headList"].as_array().unwrap().len(), 2);
        assert_eq!(result["headList"].as_array().unwrap().len(), 2);
    }
    let doc = json!({"sections":[{"template":{"name":"A_AD_b"}},{"data":{"cardType":"AD"}},{"bizType":"listing","data":{"cardType":"ad"}},null], "homeTopList":[1],"widgetReturnDO":{}});
    let expected =
        json!({"sections":[{"bizType":"listing","data":{"cardType":"ad"}},null],"homeTopList":[]});
    assert_eq!(
        edit("taobao.idlehome.home.nextfresh", "", doc.clone()),
        expected
    );
    let local = edit("taobao.idle.local.home", "", doc.clone());
    assert_eq!(local["sections"], expected["sections"]);
    assert_eq!(local["homeTopList"], json!([1]));
    assert_eq!(
        edit("taobao.idlehome.home.nextfresh", "home_kk=0", doc),
        local
    );
}

#[test]
fn profile_and_detail_keep_trades_support_and_optional_recommendations() {
    let data = json!({"ability":["orders","feeds"],"container":{"sections":[
        {"template":{"name":"my_fy26_trade"},"item":{"coin":2}},
        {"template":{"name":"my_fy26_recycle"}},{"item":{"card":{}}},
        {"template":{"name":"my_fy26_tools"},"item":{"tool":{"exContent":{"tools":[[{"exContent":{"title":"安全中心"}},{"exContent":{"title":"营销"}}],{"exContent":{"title":"客服中心"}}]}}}}]}});
    let api = "idle.user.page.my.adapter";
    assert_eq!(edit(api, "clean_my=false", data.clone()), data);
    let profile = edit(api, "", data.clone());
    assert_eq!(profile["ability"], json!(["orders"]));
    let sections = &profile["container"]["sections"];
    assert_eq!(sections[0], data["container"]["sections"][0]);
    assert_eq!(
        sections[1]["item"]["tool"]["exContent"]["tools"],
        json!([[{"exContent":{"title":"安全中心"}},{"exContent":{"title":"客服中心"}}]])
    );
    let api = "taobao.idle.item.buy.feeds";
    let buys = json!({"sections":[{"data":{"bizType":"resell"}},{"bizType":"AD"},{"id":1}]});
    assert_eq!(
        edit(api, "", buys.clone()),
        json!({"sections":[],"nextPage":false,"feedsCount":0})
    );
    assert_eq!(
        edit(api, "clean_my=0", buys),
        json!({"sections":[{"id":1}]})
    );
    let api = "taobao.idle.awesome.detail.unit";
    let detail = json!({"flowData":{"floating":{"components":[{"data":{"bizItems":[{"biz":"Agent"}]}},{"data":{"bizItems":[{"biz":"AI"},{"biz":"contact"}]}}]},"body":{"sections":[{"components":[{"render":"recommend"}]},{"components":[]},{"components":[{"render":"details"},{"render":"Recommended"}]}]}}});
    let default = edit(api, "", detail.clone());
    assert_eq!(default["flowData"]["body"], detail["flowData"]["body"]);
    assert_eq!(
        default["flowData"]["floating"]["components"],
        json!([{"data":{"bizItems":[{"biz":"contact"}]}}])
    );
    assert_eq!(
        edit(api, "clean_detail_rec=1", detail)["flowData"]["body"]["sections"],
        json!([{"components":[]},{"components":[{"render":"details"}]}])
    );
}

#[test]
fn splash_search_notifications_and_publish_apply_only_known_fields() {
    for api in [
        "taobao.idlecommerce.splash.ads",
        "taobao.idlecommerce.splash.async.ads",
    ] {
        let data = json!({"adMap":{"a":1},"config":{"shake":[2],"swipe":true,"keep":1},"dspList":[null],"realTimeAd":true,"spaceIdMap":{"a":1},"hotStartInterval":1});
        assert_eq!(
            edit(api, "", data),
            json!({"adMap":{},"config":{"shake":{},"swipe":{},"keep":1},"dspList":[],"spaceIdMap":{},"hotStartInterval":86400})
        );
    }
    for (op, data, result) in [
        (
            "taobao.idle.user.strategy.get",
            json!({"strategy":{"flag":1}}),
            json!({"strategy":{}}),
        ),
        (
            "taobao.idle.user.strategy.list",
            json!({"strategies":[1]}),
            json!({"strategies":[]}),
        ),
        (
            "taobao.idlemtopsearch.search",
            json!({"tabList":[null,{"extra":{"aiSeekVersion":1}},{"searchTabType":"HOT_AI"},{"searchTabType":"MAIN"}],"resultList":[{"data":{"template":{"name":"AI_card"}}},{"id":1}]}),
            json!({"tabList":[{"searchTabType":"MAIN"}],"resultList":[{"id":1}]}),
        ),
        (
            "taobao.idlemtopsearch.search.shade",
            json!({"singleShadeWords":[1],"aiSeekSearchBoxVersion":"x"}),
            json!({"singleShadeWords":[],"aiSeekSearchBoxVersion":"","multiWordsForMarquee":"false","addActivatePage":"false"}),
        ),
        (
            "taobao.idlemtopsearch.item.search.activate",
            json!({"cardList":[1]}),
            json!({"cardList":[]}),
        ),
        (
            "taobao.idlemtopsearch.search.activate.tablist",
            json!({"tabList":[1]}),
            json!({"tabList":[]}),
        ),
        (
            "taobao.idlemtopsearch.search.activate.trendlist",
            json!({"resultList":[1]}),
            json!({"resultList":[]}),
        ),
        (
            "taobao.idlemtopsearch.search.discover",
            json!({"resultList":[1]}),
            json!({"resultList":[],"hasNext":false}),
        ),
        (
            "taobao.idle.ai.apps.buyer.agent.gray",
            json!({"enabled":true}),
            json!({"enabled":"false"}),
        ),
        (
            "taobao.idle.ai.apps.abtest.buyer.assistant.hit.check",
            json!({"entryVisibility":{"a":true}}),
            json!({"entryVisibility":{"a":"false"},"enableBuyerProfile":"false","enablePop":"false","enableSellerProfile":"false"}),
        ),
        (
            "taobao.idlemessage.super.top.session.query",
            json!({"sessionIds":[1]}),
            json!({"sessionIds":[],"aggregation":"false"}),
        ),
        (
            "taobao.idlemessage.session.sync",
            json!({"sessions":[null,{"session":{"sessionType":25}},{"session":{"sessionType":"25"}},{"session":{"userInfo":{"nick":"闲鱼精选"}}},{"session":{"sessionType":25.5}}]}),
            json!({"sessions":[null,{"session":{"sessionType":25.5}}]}),
        ),
        (
            "taobao.idlemessage.profile.notice.list",
            json!({"result":[null,{"type":"HELPER"},{"type":"REPLY"},{"noticeList":[null,{"key":"SMART"},{"key":"ORDER"}]}]}),
            json!({"result":[{"noticeList":[{"key":"ORDER"}]}]}),
        ),
        (
            "taobao.idle.publish.button.list",
            json!({"publishButtonList":[null,{"title":"闲置"},{"subTitle":"扫码卖书"}]}),
            json!({"publishButtonList":[{"title":"闲置"}]}),
        ),
    ] {
        assert_eq!(edit(op, "", data.clone()), result, "{op}");
        if op.contains("idlemtopsearch") || op.contains("publish") {
            assert_eq!(edit(op, "clean_pub=0&clean_search=no", data.clone()), data);
        }
    }
}

#[test]
fn errors_invalid_settings_and_nearby_methods_preserve_exact_input() {
    let path = "/gw/mtop.taobao.idlecommerce.splash.ads/1.0/";
    let input = json!({"status":200});
    for body in [
        "{",
        "{}",
        r#"{"data":null}"#,
        r#"{"data":{},"ret":[]}"#,
        r#"{"data":{},"ret":["SUCCESS","FAIL_SYS_SESSION_EXPIRED"]}"#,
        r#"{"data":{},"ret":["SUCCESSFUL"]}"#,
        r#"{"data":{}} trailing"#,
    ] {
        assert!(response(&input, path, body.as_bytes()).is_none());
    }
    let body = br#"{"data":{}}"#;
    for status in [199, 300, 401, 403, 500] {
        assert!(response(&json!({"status":status}), path, body).is_none());
    }
    for bad in [
        "home_kk=0&去首页金刚区=1",
        "unknown=true",
        "clean_search=maybe",
        "home_tabs",
        &"x".repeat(2049),
    ] {
        assert!(response(&json!({"status":200,"argument":bad}), path, body).is_none());
        let settings = json!({"script_path":SCRIPT,"port":443,"host":"h5.m.goofish.com","phase":"request",
            "path":"/hey-xianyu-settings","argument":bad});
        let reply = decode(&run(&nextjson::to_vec(&settings).unwrap()).unwrap()).unwrap();
        assert_eq!(reply["status"].as_u128(), Some(400));
        assert_eq!(
            reply["body"].as_str(),
            Some(r#"{"ok":false,"error":"invalid_preferences"}"#)
        );
    }
    let other = path.replace("ads/", "ads.extra/");
    assert!(response(&input, &other, body).is_none());
    for (host, port) in [
        ("acs.m.goofish.com.example", 443),
        ("h5.m.goofish.com", 443),
        ("acs.m.goofish.com", 80),
    ] {
        let doc = json!({"script_path":SCRIPT,"host":host,"port":port,"phase":"response","status":200,"path":path,"body":"{}"});
        assert!(run(&nextjson::to_vec(&doc).unwrap()).is_none());
    }
}
