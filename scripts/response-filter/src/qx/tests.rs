use super::*;
use crate::tests::run_text;
use nextjson::json;

mod archived_feeds;

const FITNESS: &str = "api.gotokeep.com";
const AUDIO: &str = "mobile.ximalaya.com";

#[test]
fn redbook_legacy_feed_preserves_non_ad_fields_and_checks_placement_shapes() {
    let host = "edith.xiaohongshu.com";
    let feed = "/api/sns/v6/homefeed";
    let raw = r#"{"data":{"b":{"id":1.10,"ads_info":{}},"2":{"is_ads":false},"3":{"is_ads":"0"},"1":{"is_ads":0},"4":{"is_ads":[]}},"success":true}"#;
    let query = Some(("page", "2"));
    check_query(
        REDBOOK,
        host,
        feed,
        query,
        raw,
        Some(
            r#"{"data":[{"is_ads":0},{"is_ads":false},{"id":1.10,"ads_info":{}}],"success":true}"#,
        ),
    );
    check(REDBOOK, host, feed, raw, None);
    check_query(REDBOOK, "rec.xiaohongshu.com", feed, query, raw, None);
    check_query(REDBOOK, host, "/api/sns/v10/homefeed", query, raw, None);
    check_query(
        REDBOOK,
        host,
        feed,
        query,
        r#"{"data":[{"is_ads":true,"is_\u0061ds":false}]}"#,
        None,
    );
    check_query(
        REDBOOK,
        host,
        "/api/sns/v1/system_service/config",
        query,
        r#"{"data":{"store":null,"splash":1,"loading_img":{},"tabbar":{"tabs":[{"title":"购买"}]}}}"#,
        Some(r#"{"data":{"tabbar":{"tabs":[{"title":"购买"}]}}}"#),
    );
    let splash = "/api/sns/v4/system_service/splash_config";
    let raw = r#"{"data":{"ads_groups":[{"start_time":0,"ads":[{}, {"end_time":123}]},{"ads":null}]},"code":0}"#;
    check(
        REDBOOK,
        host,
        splash,
        raw,
        Some(
            r#"{"data":{"ads_groups":[{"start_time":"2208963661","ads":[{"start_time":"2208963661","end_time":"2209050061"}, {"end_time":"2209050061","start_time":"2208963661"}],"end_time":"2209050061"},{"ads":null,"start_time":"2208963661","end_time":"2209050061"}]},"code":0}"#,
        ),
    );
    for bad in [
        raw.replace("\"ads\":null", "\"ads\":{}"),
        raw.replace("\"code\":0", "\"code\":500"),
        raw.replace("\"end_time\":123", "\"end_time\":0,\"end_time\":1"),
    ] {
        check(REDBOOK, host, splash, &bad, None);
    }
}

#[test]
fn coolapk_filters_only_archived_routes_and_uses_truthy_reply_ids() {
    let host = "api.coolapk.com";
    for (path, raw, clean) in [
        (
            "/v6/feed/replyList",
            r#"{"data":[{"id":0},{"id":"0"},{"id":1.0210},{"id":null},{"x":1}],"status":1}"#,
            r#"{"data":[{"id":"0"},{"id":1.0210}],"status":1}"#,
        ),
        (
            "/v6/feed/detail",
            r#"{"data":{"include_goods":{},"include_goods_ids":[1],"detailSponsorCard":[1],"hotReplyRows":[{}, {"id":1}],"topReplyRows":[{"id":""}],"user":{"id":0}}}"#,
            r#"{"data":{"include_goods":[],"include_goods_ids":[],"detailSponsorCard":[],"hotReplyRows":[{"id":1}],"topReplyRows":[],"user":{"id":0}}}"#,
        ),
        (
            "/v6/main/indexV8",
            r#"{"data":[{"entityId":"8639"},{"entityId":29349},{"entityId":32557},{"entityId":33006},{"entityId":8639.1},{"entityTemplate":"sponsorCard"},{"title":"测评红包"},{"title":"什么值得买"},{"title":"流量"}]}"#,
            r#"{"data":[{"entityId":8639.1},{"title":"流量"}]}"#,
        ),
        (
            "/v6/dataList",
            r#"{"data":[{"entityTemplate":"iconButtonGridCard"},{"entityTemplate":"iconLargeScrollCard"},{"entityTemplate":"sponsorCard"},{"title":"流量"},{"title":"精选配件"},{"title":"红包"}]}"#,
            r#"{"data":[{"title":"红包"}]}"#,
        ),
    ] {
        check(COOLAPK, host, path, raw, Some(clean));
        check(COOLAPK, "api.coolapk.com.test", path, raw, None);
        check(COOLAPK, host, &format!("{path}Extra"), raw, None);
        let failed = format!("{},\"error\":\"session\"}}", &raw[..raw.len() - 1]);
        check(COOLAPK, host, path, &failed, None);
    }
    for bad in [
        r#"{"data":[{}],"status":-1}"#,
        r#"{"data":[{"id":0,"\u0069d":1}]}"#,
        r#"{"data":[{},null]}"#,
    ] {
        check(COOLAPK, host, "/v6/feed/replyList", bad, None);
    }
    check(
        COOLAPK,
        host,
        "/v6/main/init",
        r#"{"data":[{"entityId":945}]}"#,
        None,
    );
}

#[test]
fn rail_uses_the_upload_only_for_an_explicit_echo_request() {
    let host = "ad.12306.cn";
    let path = "/ad/ser/getAdList";
    let run = |method: &str, host: &str, path: &str, body: &str| {
        let meta = json!({"phase":"request","method":method,"host":host,"port":443,"path":path,"body":body,"script_path":RAIL});
        crate::decode(&crate::run(&nextjson::to_vec(&meta).unwrap())?)
    };
    let raw = r#"{"placementNo":"00\u00307","private":"secret"}"#;
    check(RAIL, host, path, raw, None);
    for (body, expected) in [
        (
            raw,
            r#"{"materialsList":[{"billMaterialsId":"6491","filePath":"ddgksf2013","creativeType":1}],"advertParam":{"skipTime":1},"code":"00"}"#,
        ),
        (
            r#"{"placementNo":"G0054"}"#,
            r#"{"code":"00","materialsList":[{}]}"#,
        ),
        ("{}", r#"{"code":"00","message":"无广告返回"}"#),
    ] {
        let reply = run("POST", host, path, body).unwrap();
        assert_eq!(reply.field("action").as_str(), Some("respond"));
        assert_eq!(reply.field("body").as_str(), Some(expected));
    }
    assert!(run("GET", host, path, raw).is_none());
    assert!(run("POST", "12306.cn", path, raw).is_none());
    assert!(run("POST", host, "/ad/ser/getAdListX", raw).is_none());
    for bad in [
        "{}x",
        "[]",
        r#"{"placementNo":"0007","placementN\u006f":3}"#,
    ] {
        assert!(run("POST", host, path, bad).is_none());
    }
}

#[test]
#[cfg(not(feature = "html"))]
fn disabled_html_preserves_known_pages_without_accepting_unknown_script_ids() {
    for (id, host, path, page) in [
        (
            WECHAT,
            "weixin110.qq.com",
            "/cgi-bin/mmspamsupport-bin/newredirectconfirmcgi",
            r#"<html><script>var cgiData = {"type":"gray","url":"https://links.example/"};</script></html>"#,
        ),
        (
            WEIXIN110,
            "security.wechat.com",
            "/cgi-bin/mmspamsupport-bin/newredirectconfirmcgi",
            r#"<html><script>var cgiData = {"type":"gray","url":"https://links.example/"};</script></html>"#,
        ),
        (
            DOUBAN,
            "m.douban.com",
            "/movie/subject/123",
            "<html><head></head><body>abc</body></html>",
        ),
        (
            ZHIHU,
            "www.zhihu.com",
            "/question/42",
            r#"<html><head><meta name="apple-itunes-app"></head><body>abc</body></html>"#,
        ),
    ] {
        let mut doc = json!({"script_path":id,"host":host,"path":path,"phase":"response","method":"GET","port":443,"status":200,"has_query":true,"content_type":"text/html","response_redirect":true});
        let run = |meta: &Value| run_text(&nextjson::to_vec(meta).unwrap(), page.as_bytes());
        let plain = run(&doc).unwrap();
        assert_eq!(plain, br#"{"action":"forward"}"#);
        *doc.get_mut("script_path").unwrap() = format!("{id}.other").into();
        assert!(run(&doc).is_none());
        *doc.get_mut("script_path").unwrap() = id.into();
        doc.as_object_mut()
            .unwrap()
            .insert("body".into(), page.into());
        assert_eq!(crate::run(&nextjson::to_vec(&doc).unwrap()).unwrap(), plain);
    }
}

#[test]
fn bilibili_cc_only_maps_caption_text_and_preserves_timing_escapes_and_metadata() {
    let path = "/bfs/subtitle/zh-Hant/ab12.json";
    let raw = r#"{"body":[{"from":1.2000,"content": "「臺灣」\n『網路』\u8b80書 🌊","to":3e+1},{"content":"\u0041\uD83D\uDE00"},{"content":"簡體字幕\\\"測試\""}],"meta":{"content":"臺灣"},"code":0}"#;
    let clean = r#"{"body":[{"from":1.2000,"content": "\"台湾\"\n‘网路’读书 🌊","to":3e+1},{"content":"\u0041\uD83D\uDE00"},{"content":"简体字幕\\\"测试\""}],"meta":{"content":"臺灣"},"code":0}"#;
    for host in ["aisubtitle.hdslb.com", "i0.hdslb.com"] {
        check(BILIBILI_CC, host, path, raw, Some(clean));
        for bad in [
            raw.replace("\"code\":0", "\"code\":-400"),
            raw.replace("\"code\":0", "\"success\":false"),
            raw.replace("\"body\":[", "\"body\":[],\"body\":["),
            raw.replace(r#""content":"\u0041\uD83D\uDE00""#, r#""content":null"#),
            raw.replace("\"to\":3e+1", r#""con\u0074ent":"x""#),
            raw.replace(r#"\uDE00"#, ""),
            raw.replace("],\"meta\"", ",{}],\"meta\""),
        ] {
            check(BILIBILI_CC, host, path, &bad, None);
        }
        for bad in [
            "/bfs/subtitle/.json",
            "/bfs/subtitle/../v.json",
            "/bfs/subtitle/a.json.txt",
            "/file/x.json",
        ] {
            check(BILIBILI_CC, host, bad, raw, None);
        }
    }
    check(BILIBILI_CC, "i1.hdslb.com", path, raw, None);
    check(BILIBILI_CC, "i0.hdslb.com.evil.test", path, raw, None);
}

#[test]
fn weibo_timelines_distinguish_promotion_metadata_from_ordinary_text() {
    let raw = r#"{"ad":true,"advertises":[],"trends":null,"headers":{},"statuses":[{"id":1.320e3,"common_struct":[1],"text":"广告"},{"common_struct":[],"mblogtypename":"\u5e7f告"},{"mblogtypename":"热推"},{"category":"group"},{"promotion":{"type":"ad"}},{"page_info":{"actionlog":{"source":"ad"}}},{"content_auth_info":{"content_auth_title":"广告"}},{"common_struct":false,"page_info":null}],"ok":1}"#;
    let clean = r#"{"trends":null,"statuses":[{"id":1.320e3,"text":"广告"},{"common_struct":false,"page_info":null}],"ok":1}"#;
    let api = "api.weibo.cn";
    for host in [api, "api.weibo.com", "mapi.weibo.cn", "mapi.weibo.com"] {
        for route in [
            "statuses/friends/timeline",
            "statuses/friends_timeline",
            "statuses/unread_friends_timeline",
            "statuses/unread_hot_timeline",
            "groups/timeline",
        ] {
            check(WEIBO, host, &format!("/2/{route}"), raw, Some(clean));
        }
    }
    check(
        WEIBO,
        api,
        "/3/abc_1/statuses_unread_hot_timeline",
        raw,
        Some(clean),
    );
    for path in [
        "/22/groups/timeline",
        "/2/groups/timeline/extra",
        "/2/abcd/statuses_unread_hot_timeline",
        "/2/!/client/light_skin",
    ] {
        check(WEIBO, api, path, raw, None);
    }
    for host in ["api.weibo.cn.test", "weibo.cn", "weibointl.api.weibo.cn"] {
        check(WEIBO, host, "/2/groups/timeline", raw, None);
    }
    for bad in [
        raw.replace("\"ok\":1", "\"ok\":0"),
        raw.replace("\"ok\":1", "\"error_code\":401"),
        raw.replace("\"ok\":1", "\"error\":\"login\""),
        raw.replace("\"source\":", r#""sourc\u0065":"safe","source":"#),
        raw.replace("\"statuses\":", r#""statuses":[],"statuses":"#),
    ] {
        check(WEIBO, api, "/2/groups/timeline", &bad, None);
    }
}

#[test]
fn weibo_card_layouts_distinguish_string_types_and_first_surviving_group() {
    let host = "api.weibo.cn";
    let raw = r#"{"hotwords":[1],"cards":[{"card_type":1007},{"card_type":9,"mblog":{"mblogtypename":"广告"}},{"card_group":[{"card_type":"118"},{"ext":"res_from\u003aads"},{"mblog":{"promotion":{"type":"ad"}}},{"itemid":"t:51"},{"id":9.7300}]},{"card_type":"180"},{"card_type":180},{"card_type":11,"text":"x"},{"card_type":"17"}],"loadedInfo":{},"cardlistInfo":{"containerid":"232082type=1"}}"#;
    let clean = r#"{"hotwords":[],"cards":[{"card_group":[{"itemid":"t:51"},{"id":9.7300}]},{"card_type":"180"},{"card_type":12},{"card_type":"171"}],"loadedInfo":{},"cardlistInfo":{"containerid":"232082type=1"}}"#;
    for route in [
        "/2/cardlist",
        "/2/ab_cd/cardlist",
        "/2/searchall",
        "/2/video/community_tab",
    ] {
        check(WEIBO, host, route, raw, Some(clean));
    }
    for route in [
        "/2/abcd/cardlist",
        "/2/abcde/cardlist/extra",
        "/2/page",
        "/2/flowpage",
        "/2/0flowpage",
    ] {
        check(WEIBO, host, route, raw, None);
    }
    let query = Some(("x", "1"));
    check_query(
        WEIBO,
        host,
        "/2/page",
        query,
        raw,
        Some(&clean.replace(r#"{"itemid":"t:51"},"#, "")),
    );
    check_query(WEIBO, host, "/3/page", query, raw, None);
    check_query(
        WEIBO,
        host,
        "/2/page",
        query,
        r#"{"cards":[{"card_group":[{"actionlog":{"ext":"ads_word"}},{"itemid":"ads_word"}]},{"card_group":[{"itemid":"t:51"}]}]}"#,
        Some(r#"{"cards":[{"card_group":[]},{"card_group":[{"itemid":"t:51"}]}]}"#),
    );
    for bad in [
        raw.replace("\"cardlistInfo\":", "\"cardlistInfo\":{},\"cardlistInfo\":"),
        raw.replace("\"cards\":", "\"cards\":[],\"cards\":"),
        raw.replace("\"card_type\":11", r#""card_type":11,"card_\u0074ype":17"#),
    ] {
        check(WEIBO, host, "/2/cardlist", &bad, None);
    }
}

#[test]
fn weibo_search_keeps_organic_feeds_and_validates_nested_edits() {
    let api = "mapi.weibo.cn";
    let raw = r#"{"loadedInfo":{"headerBack":{"channelStyleMap":{"a":1},"id":2}},"items":[{"category":"feed","data":{"page_info":{"video_limit":true,"id":1.30},"common_struct":[1]}},{"data":{"page_info":{"video_limit":[],"actionlog":{"source":"ad"}}},"category":"feed"},{"category":"card","data":{"itemid":"finder_window"}},{"category":"card","data":{"card_type":"217"}},{"category":"card","data":{"pic":"cdn/ads/1"}},{"category":"card","data":{"mblog":{"page_info":{"actionlog":{"source":"ad_8"}}}}},{"header":{"type":"guess"},"category":"group","items":[{}]},{"items":[{"data":{"col":3,"card_type":17}},{"data":{"card_type":10}},{"data":{"card_type":"17"}},{"data":{"card_type":17,"content_auth_info":{"content_auth_title":"广告"}}},{}],"header":{"type":"guess"},"category":"group","itemExt":{"filterType":"search"}},{"category":"group","items":[{"data":{"card_type":99}}]}]}"#;
    let clean = r#"{"loadedInfo":{"headerBack":{"channelStyleMap":{},"id":2},"searchBarContent":[]},"items":[{"category":"feed","data":{"page_info":{"id":1.30},"common_struct":[1]}},{"items":[{"data":{"col":1,"card_type":17}},{"data":{"card_type":10}},{}],"header":{"type":"guess"},"category":"group","itemExt":{"filterType":"search"}}]}"#;
    for path in [
        "/2/search/container_discover",
        "/2/search/container_timeline",
        "/2/searchall",
    ] {
        check(WEIBO, api, path, raw, Some(clean));
        for invalid in [
            raw.replace("\"col\":3", r#""col":1,"c\u006fl":3"#),
            raw.replace("\"items\":[{}]", "\"items\":[{}],\"category\":\"card\""),
            raw.replace("\"loadedInfo\":", "\"error_code\":401,\"loadedInfo\":"),
        ] {
            check(WEIBO, api, path, &invalid, None);
        }
    }
    check(
        WEIBO,
        api,
        "/2/search/finder",
        r#"{"header":{"data":{"items":[{"category":"feed"},{"category":"group","items":[{"data":{"card_type":17}},{"data":{"card_type":101}},{"data":{"card_type":10}}]}]}},"channelInfo":{"channelConfig":{},"channels":[{"title":"omit"},{"title":"hidden","payload":{"items":[1],"loadedInfo":{"searchBarContent":[1],"headerBack":{}}},"titleInfo":{}}],"moreChannels":[]}}"#,
        Some(
            r#"{"header":{"data":{"items":[{"category":"group","items":[{"data":{"card_type":17,"col":1}},{"data":{"card_type":101}}]}]}},"channelInfo":{"channels":[{"payload":{"items":[],"loadedInfo":{"searchBarContent":[{}],"headerBack":{"channelStyleMap":{}}}}}]}}"#,
        ),
    );
    check(
        WEIBO,
        api,
        "/2/search/finder",
        r#"{"header":{"data":{"items":[{}]}},"channelInfo":{"moreChannels":[1]}}"#,
        None,
    );
}

#[test]
fn weibo_super_topic_nested_groups_and_profile_tabs_use_separate_rules() {
    let host = "api.weibo.com";
    let raw = r#"{"loadedInfo":{"headers":[],"offset":123},"items":[{"data":{"page_info":{"video_limit":true},"common_struct":[{}],"id":1.5}},{"category":"feed","data":{"promotion":{"type":"ad"}}},{"category":"group","items":[{"data":{"desc":"可能感兴趣的人","id":"profile_top"}}]},{"items":[{"data":{"id":"profile\u005ftop"}}],"category":"group"},{"category":"group","items":[{}]}]}"#;
    let profile = r#"{"loadedInfo":{"offset":123},"items":[{"data":{"page_info":{},"id":1.5}},{"items":[{"data":{"id":"profile\u005ftop"}}],"category":"group"}]}"#;
    check(
        WEIBO,
        host,
        "/2/profile/container_timeline",
        raw,
        Some(profile),
    );
    check(WEIBO,host,"/2/statuses/container_timeline",raw,Some(&profile.replace(r#"},{"items""#,r#"},{"category":"group","items":[{"data":{"desc":"可能感兴趣的人","id":"profile_top"}}]},{"items""#)));
    let path = "/2/statuses/container_timeline_topic";
    let raw = r#"{"items":[{"items":[{"data":{"itemid":"search_input_1"}},{"data":{"itemid":"my_mine_topics"}},{"data":{"card_type":"202"}},{"data":{"itemid":"extra"}}],"category":"group"},{"category":"group","items":[{"data":{"itemid":"top_title"}}]},{"category":"group","items":[{"category":"card"},{"category":"feed"},{"category":"other"}]},{"data":{"card_type":200}},{"category":"feed","data":{"mblogtypename":"热推"}},{"category":"feed","data":{"id":2}}],"loadedInfo":{"headers":[1]}}"#;
    let clean = r#"{"items":[{"items":[{"data":{"itemid":"search_input_1","hotwords":[{"word":"搜索超话","tip":""}]}},{"data":{"itemid":"my_mine_topics"}},{"data":{"card_type":"202"}}],"category":"group"},{"category":"group","items":[{"category":"card"},{"category":"feed"}]},{"category":"feed","data":{"id":2}}],"loadedInfo":{}}"#;
    check(WEIBO, host, path, raw, Some(clean));
    check(
        WEIBO,
        host,
        path,
        &raw.replace(
            "\"items\":[{\"data\":{\"itemid\":\"top_title\"}}]",
            "\"items\":null",
        ),
        None,
    );
    check(
        WEIBO,
        host,
        "/2/statuses/container_timeline_topic_more",
        raw,
        None,
    );
}

#[test]
fn weibo_home_and_post_menus_keep_account_properties_and_numeric_spelling() {
    let host = "api.weibo.cn";
    let path = "/2/profile/me";
    let raw = r#"{"items":[{"itemId":"ad"},{"header":{"vipIcon":"icon","vipView":{},"is_vip":true},"items":[{"click":{"modules":[{"scheme":"x/231093_-_selfrecomm"}]},"itemId":"mainnums_friends"}],"itemId":"profileme_mine"},{"itemId":"100505_-_newcreator"},{"type":"grid","itemId":"100505_-_newcreator"},{"itemId":"100505_-_manage","images":[{}, {"itemId":"100505_-_chaohua"}]}]}"#;
    let clean = r#"{"items":[{"header":{"vipView":null,"is_vip":true},"items":[{"click":{"modules":[{"scheme":"x/231093_-_selffollowed"}]},"itemId":"mainnums_friends"}],"itemId":"profileme_mine"},{"type":"grid","itemId":"100505_-_newcreator"},{"itemId":"100505_-_manage","images":[{"itemId":"100505_-_chaohua"}]}]}"#;
    check(WEIBO, host, path, raw, Some(clean));
    check(
        WEIBO,
        host,
        path,
        r#"{"items":[{"itemId":"unknown"}]}"#,
        None,
    );
    let path = "/2/statuses/extend";
    let raw = r#"{"custom_action_list":[{"type":"other","id":1.30e4},{"type":"creator_task"},{"type":"mblog_menus_copy_url"},{"type":"mblog_menus_custom"}],"follow_data":[],"reward_info":false,"head_cards":{},"page_alerts":1,"trend":{"titles":{"title":"相关推荐"}}}"#;
    let clean = r#"{"custom_action_list":[{"type":"mblog_menus_copy_url"},{"type":"other","id":1.30e4}],"follow_data":null,"reward_info":false,"page_alerts":null}"#;
    check(WEIBO, host, path, raw, Some(clean));
    check(
        WEIBO,
        host,
        path,
        &raw.replace(
            r#""titles":{"title":"相关推荐"}"#,
            r#""extra_struct":{"extBtnInfo":{"btn_picurl":"cdn/timeline_icon_ad_delete"}}"#,
        ),
        Some(clean),
    );
    check(
        WEIBO,
        host,
        path,
        &raw.replace("\"type\":\"other\"", "\"type\":1,\"type\":2"),
        None,
    );
    check(
        WEIBO,
        "mapi.weibo.com",
        "/2/!/live/media_homelist",
        r#"{"data":[1],"ok":1}"#,
        Some(r#"{"data":{},"ok":1}"#),
    );
}

#[test]
fn weibo_video_and_comment_filters_rollback_with_nested_edits() {
    let api = "api.weibo.cn";
    let raw = r#"{"statuses":[{"video_info":{"shopping":{},"tags":[],"float_info":2,"forward_redpacket_info":1,"duration":1.0},"category":"group"},{"video_info":{"tags":[1]},"promotion":{"type":"ad"}}]}"#;
    let clean = r#"{"statuses":[{"video_info":{"duration":1.0},"category":"group"}]}"#;
    for path in [
        "/2/statuses/video_mixtimeline",
        "/2/video/tiny_stream_mid_detail",
        "/1/video/tiny_stream_video_list",
    ] {
        check(WEIBO, api, path, raw, Some(clean));
    }
    check(WEIBO, api, "/3/statuses/video_mixtimeline", raw, None);
    check(
        WEIBO,
        api,
        "/2/video/remind_info",
        r#"{"exist_remind":true,"keep":2}"#,
        Some(
            r#"{"exist_remind":false,"keep":2,"bubble_dismiss_time":0,"image_dismiss_time":0,"image":"","tag_image_english":"","tag_image_english_dark":"","tag_image_normal":"","tag_image_normal_dark":""}"#,
        ),
    );
    let path = "/2/statuses/container_detail";
    let raw = r#"{"pageHeader":{"data":{"items":[{"category":"detail"},{"category":"ad"}]}},"items":[{"data":{"card_type":"6"}},{"data":{"adType":"廣告"}},{"data":{"card_type":236.1}}],"tip_msg":"push"}"#;
    check(
        WEIBO,
        api,
        path,
        raw,
        Some(
            r#"{"pageHeader":{"data":{"items":[{"category":"detail"}]}},"items":[{"data":{"card_type":236.1}}]}"#,
        ),
    );
    check(
        WEIBO,
        api,
        path,
        &raw.replace(r#""card_type":"6""#, r#""card_type":"6","card_type":7"#),
        None,
    );
    check(
        WEIBO,
        api,
        path,
        &raw.replace(r#""data":{"card_type":236.1}"#, r#""malformed":false"#),
        None,
    );
    check(
        WEIBO,
        api,
        "/2/checkin/show",
        r#"{"show":true,"code":401}"#,
        None,
    );
}

#[test]
fn weibo_ad_frames_require_one_complete_document_and_at_most_one_terminator() {
    let php = "/interface/sdk/sdkad.php";
    let raw = r#"{"ads":[{"displaytime":10}],"background_delay_display_time":42}"#;
    let clean = r#"{"ads":[{"displaytime":1,"displayintervel":86400,"allowdaydisplaynum":0,"displaynum":0,"begintime":"2029-12-30 00:00:00","endtime":"2029-12-30 23:59:59"}],"background_delay_display_time":0,"show_push_splash_ad":false,"lastAdShow_delay_display_time":0,"realtime_ad_video_stall_time":0,"realtime_ad_timeout_duration":0}OK"#;
    for host in ["sdkapp.uve.weibo.com", "wbapp.uve.weibo.com"] {
        for suffix in ["", "OK", "OKOK", "O", "ok", "OK{}", "{}OK"] {
            check(
                WEIBO,
                host,
                php,
                &format!("{raw}{suffix}"),
                matches!(suffix, "" | "OK").then_some(clean),
            );
        }
        check(WEIBO, host, php, r#"{"ads":[{},null]}OK"#, None);
        check(WEIBO, host, php, r#"{"ads":[{}],"error":"denied"}OK"#, None);
        check(
            WEIBO,
            host,
            php,
            r#"{"background_delay_display_time":99}OK"#,
            None,
        );
        check(
            WEIBO,
            host,
            "/wbapplua/wbpullad.lua",
            r#"{"cached_ad":{"ads":[{"duration":6}]}}"#,
            Some(
                r#"{"cached_ad":{"ads":[{"duration":0,"start_date":1893254400,"show_count":0,"end_date":1893340799}]}}"#,
            ),
        );
    }
    check(
        WEIBO,
        "boot.biz.weibo.com",
        "/v1/ad/preload",
        r#"{"last_ad_show_interval":1,"ads":[{}]}"#,
        Some(
            r#"{"last_ad_show_interval":86400,"ads":[{"start_time":2681574400,"end_time":2681660799,"display_duration":0,"daily_display_cnt":0,"total_display_cnt":0}]}"#,
        ),
    );
    for suffix in ["", "OK"] {
        let n = crate::MAX_BODY - clean.len();
        for pad in [n, n + 1] {
            let bytes = format!("{}{raw}{suffix}", " ".repeat(pad));
            let doc = json!({"status":200});
            assert_eq!(
                response(WEIBO, "sdkapp.uve.weibo.com", php, &doc, bytes.as_bytes()).is_some(),
                pad == n
            );
        }
    }
}

#[test]
fn weibo_international_requires_matching_constant_script_and_success() {
    let host = "weibointl.api.weibo.cn";
    let path = "/portal.php";
    for (script, action, raw, expected) in [
        (
            WEIBO,
            "open_app",
            r#"{"retcode":0,"data":{"close_ad_setting":true,"detail_banner_ad":[1]}}"#,
            r#"{"retcode":0,"data":{"detail_banner_ad":[]}}"#,
        ),
        (
            WEIBO,
            "trends",
            r#"{"retcode":0,"data":{}}"#,
            r#"{"retcode":0,"data":{"order":["search_topic"]}}"#,
        ),
        (
            WEIBO,
            "get_coopen_ads",
            r#"{"retcode":0,"data":{"first":1}}"#,
            r#"{"retcode":0,"data":{"display_ad":1}}"#,
        ),
        (
            WEIBO,
            "user_center",
            r#"{"retcode":0,"data":{"cards":{"k":{"items":[{"type":"personal_vip"}]},"1":{"items":[{}, {"type":"personal_vip"}]}}}}"#,
            r#"{"retcode":0,"data":{"cards":[{"items":[{}, {"type":"personal_vip"}]}]}}"#,
        ),
        (
            WEIBO,
            "search_topic",
            r#"{"retcode":0,"data":{"trending_topic":{},"search_topic":{"cards":[{"type":"searchtop"},{}]}}}"#,
            r#"{"retcode":0,"data":{"search_topic":{"cards":[{}]}}}"#,
        ),
        (
            WEIBO_INFO,
            "get_searching_info",
            r#"{"retcode":0,"data":{}}"#,
            r#"{"data":{"expiration_time":"86400","cards":[{"tip":"搜索微博","word":""}]},"info":"","retcode":0}"#,
        ),
        (
            WEIBO_TOPIC,
            "search_topic",
            r#"{"retcode":0,"data":[]}"#,
            r#"{"data":[],"info":"","retcode":0,"ext":{"search_hot_simple":{"title":"热门搜索","desc":"","more":"更多热搜"},"search_hot":{"title":"微博热搜榜","desc":"实时热点，每分钟更新一次","more":""},"search_city":{"title":"同城热点","desc":"","more":""}}}"#,
        ),
    ] {
        let query = Some(("a", action));
        check_query(script, host, path, query, raw, Some(expected));
        check(script, host, path, raw, None);
        check_query(script, host, path, Some(("x", action)), raw, None);
        check_query(script, host, path, Some(("a", "unknown")), raw, None);
        check_query(script, "api.weibo.cn", path, query, raw, None);
        for invalid in [
            raw.replace("\"retcode\":0,", ""),
            raw.replace("\"retcode\":0", "\"retcode\":401"),
            raw.replace("\"retcode\":0", "\"retcode\":0,\"retcode\":0"),
        ] {
            check_query(script, host, path, query, &invalid, None);
        }
    }
    check_query(
        WEIBO,
        host,
        path,
        Some(("a", "search_topic")),
        r#"{"retcode":0,"data":{"trending_topic":{},"search_topic":{"cards":[]}}}"#,
        None,
    );
}

#[test]
fn amap_scopes_both_catalog_urls_and_rolls_back_incomplete_creatives() {
    let host = "m5.amap.com";
    let splash = "/ws/valueadded/alimama/splash_screen";
    let raw = r#"{"data":{"ad":[{"set":{"setting":{}},"creative":[{}, {"start_time":10}]}]},"code":"1","result":"true"}"#;
    let clean = r#"{"data":{"ad":[{"set":{"setting":{"display_time":0}},"creative":[{"start_time":2240150400,"end_time":2240150400}, {"start_time":10}]}]},"code":"1","result":"true"}"#;
    for id in [AMAP, AMAP_LEGACY] {
        check(id, host, splash, raw, Some(clean));
        for invalid in [
            raw.replace(r#"}]},"code""#, r#"},{"creative":[]}]},"code""#),
            raw.replace("\"true\"", "false"),
            raw.replace("\"1\"", "\"7\""),
            raw.replace("\"setting\":", r#""setting":{},"s\u0065tting":"#),
            raw.replace("[{}, {\"start_time\":10}]", "[]"),
        ] {
            check(id, host, splash, &invalid, None);
        }
        check(id, host, &format!("{splash}_extra"), raw, None);
        for bad in [
            ".amap.com",
            "amap.com",
            "m5.amap.com.test",
            "a..amap.com",
            "-a.amap.com",
        ] {
            check(id, bad, splash, raw, None);
        }
        check(
            id,
            host,
            "/ws/faas/amap-navigation/main-page-assets",
            r#"{"data":{"cardList":{"3":{"dataType":"LoginCard"},"1":{"dataType":"FrequentLocation"},"a":{"dataType":"ad"}},"pull3":{"msgs":[1]},"mapBizList":[true]}}"#,
            Some(
                r#"{"data":{"cardList":[{"dataType":"FrequentLocation"},{"dataType":"LoginCard"}],"pull3":{"msgs":[]},"mapBizList":[]}}"#,
            ),
        );
        check(
            id,
            host,
            "/ws/shield/dsp/profile/index/nodefaas",
            r#"{"data":{"cardList":[{"dataType":"LoginCard"},{"dataType":"GdRecommendCard"}],"tipData":1}}"#,
            Some(r#"{"data":{"cardList":[{"dataType":"GdRecommendCard"}]}}"#),
        );
        check(
            id,
            host,
            "/ws/msgbox/pull",
            r#"{"msgs":[1],"pull3":{"msgs":[2]}}"#,
            Some(r#"{"msgs":[],"pull3":{"msgs":[]}}"#),
        );
        check(
            id,
            host,
            "/ws/shield/search/new_hotword",
            r#"{"data":{"header_hotword":[1]}}"#,
            Some(r#"{"data":{"header_hotword":[]}}"#),
        );
    }
    check(AMAP, "maps.amap.com", splash, raw, None);
    check(AMAP_LEGACY, "maps.amap.com", splash, raw, Some(clean));
}

#[test]
fn amap_modern_paths_handle_deletions_and_updates_without_reserializing_the_document() {
    for (path, raw, clean) in [
        (
            "/ws/message/notice/list",
            r#"{"data":{"noticeList":[1],"id":1.000e3}}"#,
            r#"{"data":{"noticeList":[],"id":1.000e3}}"#,
        ),
        (
            "/ws/promotion-web/resource/home",
            r#"{"data":{"icon":{},"banner":[1],"tips":[2],"popup":[3],"bubble":[4],"other":[5]}}"#,
            r#"{"data":{"icon":[],"banner":[],"tips":[],"popup":[],"bubble":[],"other":[]}}"#,
        ),
        (
            "/ws/shield/frogserver/aocs/updatable",
            r#"{"data":{"ai_topic":1,"aiNative":{},"not_ai_":true}}"#,
            r#"{"data":{"ai_topic":{"status":1,"version":"","value":""},"aiNative":{"status":1,"version":"","value":""},"not_ai_":true}}"#,
        ),
        (
            "/ws/shield/search/nearbyrec_smart",
            r#"{"data":{"coupon":{},"scene":0,"modules":["scene","other","coupon",null],"activity":3,"commodity_rec":1,"operation_activity":2}}"#,
            r#"{"data":{"modules":["other",null]}}"#,
        ),
        (
            "/ws/shield/search/nearbyrec_smart",
            r#"{"data":{"coupon":1,"scene":true}}"#,
            r#"{"data":{}}"#,
        ),
    ] {
        for host in [
            "m5.amap.com",
            "m5-zb.amap.com",
            "center.amap.com",
            "amap-aos-info-nogw.amap.com",
            "ai.amap.com",
        ] {
            check(AMAP, host, path, raw, Some(clean));
            check(AMAP_LEGACY, host, path, raw, None);
        }
    }
    check(
        AMAP,
        "m5.amap.com",
        "/ws/shield/search/nearbyrec_smart",
        r#"{"data":{"scene":true,"sc\u0065ne":false}}"#,
        None,
    );
}

#[test]
fn qx_bundle_query_constants_and_business_status_are_mandatory_when_applicable() {
    for (id, host, path, key, value, raw, clean) in [
        (
            JD,
            "api.m.jd.com",
            "/client.action",
            "functionId",
            "hotWords",
            r#"{"abver":1,"hotwords":[],"amount":0.1000}"#,
            r#"{"hotwords":{},"amount":0.1000,"tabs":{}}"#,
        ),
        (
            JD,
            "api.m.jd.com",
            "/client.action",
            "functionId",
            "hotSearchTerms",
            r#"{"topData":{"note":"a"},"data":[3]}"#,
            r#"{"topData":{"note":"a","data":{}},"data":{}}"#,
        ),
        (
            STARTUP,
            "api.m.jd.com",
            "/api",
            "functionId",
            "delivery_show",
            r#"{"data":{"materialList":{}}}"#,
            r#"{"data":{"materialList":{"startTime":3667476800000,"endTime":3667908800000}}}"#,
        ),
        (
            CAIXIN,
            "gg.caixin.com",
            "/s",
            "c",
            "3362",
            r#"{"a":[{"sday":"now","eday":"then","intval":9}, {"intval":12}],"other":"sday\":\"keep\""}"#,
            r#"{"a":[{"sday":"2029-12-01 00:00:00","eday":"2029-12-30 00:00:00","intval":0}, {"intval":12}],"other":"sday\":\"keep\""}"#,
        ),
        (
            FLY,
            "47.100.65.202",
            "/source/plugin/mobile/mobile.php",
            "page",
            "1",
            r#"{"Variables":{"data":{"threaddetail":{"post":"original"}}}}"#,
            r#"{"Variables":{"data":{"threaddetail":{"post":"original","tagadv":"","threadapp_ad_video":[],"pingyouadv":"","middleadv":"","bottomadv":"","appdetailadv":[]}}}}"#,
        ),
    ] {
        let run = |host, key, value, input: &str, expected| {
            check_query(id, host, path, Some((key, value)), input, expected)
        };
        run(host, key, value, raw, Some(clean));
        run("wrong.test", key, value, raw, None);
        run(host, "unknown", value, raw, None);
        run(host, key, "unknown", raw, None);
        check(id, host, path, raw, None);
        for status in [r#""code":403"#, r#""success":false"#, r#""error":"login""#] {
            let bad = format!("{},{status}}}", &raw[..raw.len() - 1]);
            run(host, key, value, &bad, None);
        }
    }
}

#[test]
fn qx_bundle_preserves_sf_and_stay_row_bytes_and_rejects_ambiguous_ids() {
    let sf = "ccsp-egmas.sf-express.com";
    let path = "/cx-app-base/base/app/ad/queryInfoFlow";
    check(
        SF,
        sf,
        path,
        r#"{"obj":{"b":{"adverId":"2833"},"1":{"adverId":2833,"n":-0},"2":{"adverId":2833.1}},"success":true}"#,
        Some(r#"{"obj":[{"adverId":2833,"n":-0},{"adverId":"2833"}],"success":true}"#),
    );
    check(
        SF,
        sf,
        path,
        r#"{"obj":[{"adverId":0,"adverId":2833}]}"#,
        None,
    );
    check(SF, sf, path, r#"{"obj":[{}],"success":false}"#, None);
    let stay = "api.shenyin.name";
    let path = "/stay-fork/browse/featured";
    let raw = r#"{"biz":[{"type":"prom\u006fted"},{"id":1.200}]}"#;
    check(STAY, stay, path, raw, Some(r#"{"biz":[{"id":1.200}]}"#));
    check_query(STAY, stay, path, Some(("q", "1")), raw, None);
    check(
        STAY,
        stay,
        path,
        r#"{"biz":{"a":{},"\u0061":{"type":"promoted"}}}"#,
        None,
    );
}

#[test]
fn chelaile_filters_one_complete_city_frame_and_preserves_other_bytes() {
    let path = "/goocity/city!list.action";
    let host = "api.chelaile.net.cn";
    let body = r#"**YGKJ{"jsonr":{"data":{"cityList":[{"picUrl":1,"title":"购物"},{"picUrl":"x","clickIconUrl":null,"title":"首页","nested":{"picUrl":true}},{"title":"我的","picUrl":0,"clickIconUrl":{}},{"title":"路线\u89c4划","picUrl":2,"id":1.320e3},{"title":"我的广告"}]},"code":0},"picUrl":"outer"}YGKJ**"#;
    let clean = r#"**YGKJ{"jsonr":{"data":{"cityList":[{"title":"首页","nested":{"picUrl":true}},{"title":"我的"},{"title":"路线\u89c4划","id":1.320e3}]},"code":0},"picUrl":"outer"}YGKJ**"#;
    for host in [
        host,
        "web.chelaile.net.cn",
        "atrace.chelaile.net.cn",
        "cdn.web.chelaile.net.cn",
        "cdn.api.chelaile.net.cn",
    ] {
        check(CHELAILE, host, path, body, Some(clean));
    }
    check(CHELAILE, host, path, body.trim_matches('*'), Some(clean));
    check(CHELAILE, host, path, &format!("*{body}**"), Some(clean));
    check(
        CHELAILE,
        host,
        path,
        r#"**YGKJ{"jsonr":{"data":{"cityList":[{"title":"广告"},{}]}}}YGKJ**"#,
        Some(r#"**YGKJ{"jsonr":{"data":{"cityList":[]}}}YGKJ**"#),
    );
    for bad in [
        body.replace("首页", "首页\",\"t\\u0069tle\":\"我的"),
        body.replace("\"picUrl\":1", r#""picUrl":0,"picUrl":1"#),
        body.replace("\"code\":0", "\"code\":401"),
        body.replace("\"jsonr\":", "\"success\":false,\"jsonr\":"),
        body.replace("YGKJ**", "xYGKJ**"),
        body.repeat(2),
        body[6..body.len() - 6].into(),
        body.replace("\"cityList\":", "\"cityList\":[],\"cityList\":"),
        body.replace("购物", "\\uDC00"),
    ] {
        check(CHELAILE, host, path, &bad, None);
    }
    check(CHELAILE, "other.chelaile.net.cn", path, body, None);
    check(CHELAILE, host, "/goocity/city", body, None);
}

#[test]
fn reddit_filters_aliased_edges_and_leaves_account_and_content_fields_alone() {
    let host = "gql-fed.reddit.com";
    let body = r#"{"data":{"one":{"elements":{"edges":[{"node":{"__typename":"AdPost"}},{"node":{"id":1.210e+5,"adPayload":false,"cells":[null,{"__typename":"Post"}]}},{"node":{"cells":[{"__typename":"AdMetadataCell"}]}},{"node":null},{}]}},"two":{"elements":{"edges":[{"node":{"adPayload":{}}},{"node":{"adPayload":[]}}]}},"me":{"isAdPersonalizationAllowed":true,"nested":[{"isThirdPartyInfoAdPersonalizationAllowed":true}],"isPremiumMember":false,"isEmployee":false,"isNsfw":true,"isObfuscated":true,"edges":[{"node":{"__typename":"AdPost"}}]}},"errors":[]}"#;
    let clean = r#"{"data":{"one":{"elements":{"edges":[{"node":{"id":1.210e+5,"adPayload":false,"cells":[null,{"__typename":"Post"}]}},{"node":null},{}]}},"two":{"elements":{"edges":[]}},"me":{"isAdPersonalizationAllowed":false,"nested":[{"isThirdPartyInfoAdPersonalizationAllowed":false}],"isPremiumMember":false,"isEmployee":false,"isNsfw":true,"isObfuscated":true,"edges":[{"node":{"__typename":"AdPost"}}]}},"errors":[]}"#;
    check(REDDIT, host, "/", body, Some(clean));
    check(REDDIT, host, "/graphql", body, None);
    check(REDDIT, "reddit.com", "/", body, None);
    for bad in [
        body.replace("\"one\":", r#""one":{},"\u006fne":"#),
        body.replace("\"errors\":[]", r#""errors":[{"message":"login"}]"#),
        body.replace("\"edges\":[", r#""edges":[],"edg\u0065s":["#),
        body.replace(
            "\"adPayload\":false",
            r#""adPayload":true,"adPayload":false"#,
        ),
        body.replace("\"two\":", "\"two\":null,\"two\":"),
    ] {
        check(REDDIT, host, "/", &bad, None);
    }
    let mut meta = json!({"phase":"response","script_path":REDDIT,"host":host,"port":443,"status":200,"path":"/","has_query":false,"apollo_ad_operation":true});
    let data = json!({"data":{"ads":[]}});
    assert_eq!(crate::tests::rpc_both_abis(meta.clone(), &data), json!({}));
    for error in [
        json!({"errors":[{}],"data":{}}),
        json!({"data":null}),
        json!({"error":"login"}),
        json!({"data":{},"success":false}),
    ] {
        assert_eq!(crate::tests::rpc_both_abis(meta.clone(), &error), error);
    }
    *meta.get_mut("has_query").unwrap() = true.into();
    assert_eq!(crate::tests::rpc_both_abis(meta, &data), data);
}

#[test]
fn bus_scopes_numeric_flags_to_the_declared_json_endpoint() {
    let host = "wx.mygolbs.com";
    let path = "/WxBusServer/ApiData.do";
    let body = r#"{"showAd":1,"data":[{"Ad_ab":1,"Ad":1,"photoAd":10,"xAd":1.2e3,"yAd": 1,"oldAd":"1"}],"n":-0,"msg":"showAd\":1","code":0}"#;
    let clean = r#"{"showAd":0,"data":[{"Ad_ab":0,"Ad":0,"photoAd":10,"xAd":1.2e3,"yAd": 1,"oldAd":"1"}],"n":-0,"msg":"showAd\":1","code":0}"#;
    check(BUS, host, path, body, Some(clean));
    check(BUS, host, path, &body.replace("0}", "403}"), None);
    check(BUS, host, path, r#"{"showAd":1,"show\u0041d":0}"#, None);
    check(BUS, host, path, r#"{"showAd":1,"success":false}"#, None);
    check(BUS, host, path, r#"{"showAd":1,"x":[1,]}"#, None);
    check(BUS, host, "/WxBusServer/ApiData.do.other", body, None);
    check(BUS, "wx.mygolbs.com.test", path, body, None);
    check(APPLET, host, path, body, None);
    let nested = format!("{}{}{}", "[".repeat(48), body, "]".repeat(48));
    check(BUS, host, path, &nested, None);
}

#[test]
fn applet_applies_the_js_string_and_regexp_escapes_in_order() {
    let body = r#"[{"excitationAd":"7","otherAd":"1","oldAd":"d","ad":true,"load_ad":true,"download":true,"videoAdId":"abc","adid":"x","fr_videp_if":"1x","note":"好adunit-01","n":1.200e-03},["adunit-123","keep"],{"fr_videp_if":"1adunit-03"}]"#;
    let clean = r#"[{"excitationAd":"0","otherAd":"1","oldAd":"0","ad":false,"load_ad":false,"download":true,"videoAdId":"","adid":"","fr_videp_if":"0x","note":"好","n":1.200e-03},["","keep"],{"fr_videp_if":"0"}]"#;
    for (host, path) in [
        ("www.bbkj.work", "/wp-json/abc-12/mp/v1/posts"),
        ("a-b.tslt.xyz", "/wp-json/_app/v0/posts/"),
        ("test.site.smkj33.top", "/wp-json/abc/v9/posts/123"),
        ("a.ddly666.top", "/wp-json/wp/v2/posts/8/"),
    ] {
        check(APPLET, host, path, body, Some(clean));
    }
    let path = "/wp-json/wp/v2/posts";
    let host = "www.bbkj.work";
    check(
        APPLET,
        host,
        path,
        r#"["\u00adunit","\u000adunit","\\u00adunit","\u00adunit-adunit-123","\u4e2dadunit"]"#,
        Some(r#"["\u00adunit","\u000adunit","\\u00","\u00adunit-","\u4e2d"]"#),
    );
    check(
        APPLET,
        host,
        path,
        r#"{"title":"0123456789012345678901234567890123456789\u00adunit"}"#,
        None,
    );
    check(APPLET, host, path, r#"{"ad":true,"ad":false}"#, None);
    check(APPLET, host, path, r#"{"ad":true,"error":"login"}"#, None);
    check(APPLET, host, path, r#"{"ad":true,"errcode":401}"#, None);
    check(
        APPLET,
        host,
        path,
        r#"{"ad" :true,"AdId": "token","excitationAd":"33","title":"\"ad\":true","adunit-id":"key"}"#,
        None,
    );
    check(
        APPLET,
        host,
        path,
        r#"{"data":[{"AdId":"a\"b"},{"x":"prefix\\adunit-\"id"}]}"#,
        Some(r#"{"data":[{"AdId":""},{"x":"prefix\\"}]}"#),
    );
    for bad in [
        "example.org",
        "www.bbkj.work.evil",
        "tslt.xyz",
        "a..tslt.xyz",
        "-a.tslt.xyz",
        "a--b.tslt.xyz",
        "test.smkj33.top.other",
    ] {
        check(APPLET, bad, path, body, None);
    }
    for bad in [
        "/wp-json/wp/v10/posts",
        "/wp-json//v2/posts",
        "/wp-json/../v1/posts",
        "/wp-json/wp/v0/postsX",
        "/wp-json/wp/v2/posts/34/edit",
        "/wp-json/x/mp/mp/v2/posts",
    ] {
        check(APPLET, host, bad, body, None);
    }
}

#[test]
fn caiyun_activities_need_an_authorized_type_and_never_select_account_paths() {
    let raw = r#"{"status":"ok","activities":[{"type":"promotion"}]}"#;
    let default = r#"{"status":"ok","activities":[{"items":[{}]}]}"#;
    for host in ["wrapper.cyapi.cn", "api.caiyunapp.com"] {
        let path = "/v2/activity";
        check(CAIYUN, host, path, raw, Some(default));
        let mut meta = json!({"phase":"response","script_path":CAIYUN,"host":host,"path":path,"port":443,"status":200,"has_query":true});
        let body = crate::decode(raw.as_bytes()).unwrap();
        assert_eq!(crate::tests::rpc_both_abis(meta.clone(), &body), body);
        meta.as_object_mut()
            .unwrap()
            .insert("query_key".into(), "type_id".into());
        meta.as_object_mut()
            .unwrap()
            .insert("query_value".into(), "A03".into());
        assert_eq!(
            crate::tests::rpc_both_abis(meta, &body),
            json!({"status":"ok","activities":[{"type":"tabbar","name":"aichat","feature":false}]})
        );
    }
    for path in ["/v2/user", "/api/v1/user_detail", "/v2/activity"] {
        check(CAIYUN, "biz.cyapi.cn", path, raw, None);
    }
}

#[test]
fn caiyun_lists_preserve_original_rows_and_skip_failed_replies() {
    let host = "starplucker.cyapi.cn";
    for (path, raw, output) in [
        (
            "/v1/operation/feeds",
            r#"{"data":[{"category_times_text":"14人查看","id":1.220e3},{"category_times_text":"广告"}]}"#,
            r#"{"data":[{"category_times_text":"14人查看","id":1.220e3}]}"#,
        ),
        (
            "/v3/operation/features",
            r#"{"data":[{"url":"https://test.invalid"},{"url":"cy://page"}]}"#,
            r#"{"data":[{"url":"cy://page"}]}"#,
        ),
        (
            "/v2/notification/message_center",
            r#"{"messages":[1]}"#,
            r#"{"messages":[]}"#,
        ),
        (
            "/v2/config/cypage",
            r#"{"actions":[1]}"#,
            r#"{"popups":[],"actions":[]}"#,
        ),
        (
            "/v5/operation/homefeatures",
            r#"{"data":[1]}"#,
            r#"{"data":[]}"#,
        ),
        ("/v5/operation/banners", r#"{"data":[1]}"#, caiyun::BANNERS),
        ("/v1/campaigns", r#"{"campaigns":[1]}"#, caiyun::CAMPAIGNS),
    ] {
        check(CAIYUN, host, path, raw, Some(output));
        check(
            CAIYUN,
            host,
            path,
            &format!(r#"{},"status":"error"}}"#, &raw[..raw.len() - 1]),
            None,
        );
        check(
            CAIYUN,
            host,
            path,
            &format!(r#"{},"code":401}}"#, &raw[..raw.len() - 1]),
            None,
        );
    }
}

#[test]
fn edits_allow_exactly_one_mib_and_discard_expansions_past_the_cap() {
    let expected = r#"{"data":{"floatingInfo":{}},"untouched":""}"#;
    let mut raw = format!(
        r#"{{"data":{{}},"untouched":"{}"}}"#,
        "a".repeat(crate::MAX_BODY - expected.len())
    );
    let meta = nextjson::to_vec(&json!({"script_path":KEEP,"host":FITNESS,"path":"/athena/v5/people/my","has_query":false,"phase":"response","port":443,"status":200})).unwrap();
    let out = run_text(&meta, raw.as_bytes()).unwrap();
    let (_, body) = out.split_at(out.iter().position(|b| *b == 0).unwrap() + 1);
    assert_eq!(body.len(), crate::MAX_BODY);
    assert!(body == raw.replacen("{}", r#"{"floatingInfo":{}}"#, 1).as_bytes());
    raw.push(' ');
    assert_eq!(
        run_text(&meta, raw.as_bytes()).unwrap(),
        br#"{"action":"forward"}"#
    );
}

#[test]
fn keep_removes_only_populated_members_and_preserves_object_values_order() {
    let path = "/athena/v5/people/my";
    for (raw, expected) in [
        (r#"{}"#, r#"{"floatingInfo":{}}"#),
        (r#"{"memberInfo":true}"#, r#"{"floatingInfo":{}}"#),
        (
            r#"{"memberInfo":[],"floatingInfo":null,"n":-0}"#,
            r#"{"floatingInfo":{},"n":-0}"#,
        ),
        (
            r#"{"floatingInfo":1,"memberInfo":{},"n":1e4}"#,
            r#"{"floatingInfo":{},"n":1e4}"#,
        ),
        (
            r#"{"floatingInfo":true,"memberInfo":1}"#,
            r#"{"floatingInfo":{}}"#,
        ),
        (
            r#"{"memberInfo":false}"#,
            r#"{"memberInfo":false,"floatingInfo":{}}"#,
        ),
    ] {
        check(
            KEEP,
            FITNESS,
            path,
            &format!(r#"{{"data":{raw}}}"#),
            Some(&format!(r#"{{"data":{expected}}}"#)),
        );
    }
    let raw = r#"{"data":{"memberInfo":1}}"#;
    check(KEEP, "api.gotokeep.com.example", path, raw, None);
    check(KEEP, FITNESS, "/athena/v12/people/my", raw, None);
    check(
        KEEP,
        FITNESS,
        "/twins/v4/feed/course",
        r#"{"data":{"modules":{"other":{"id":3},"11":{"id":2},"2":{"id":1},"01":{"id":4},"a":{"code":"homepageLive"},"b":{"code":"homepageCommonContainer"}}}}"#,
        Some(r#"{"data":{"modules":[{"id":1},{"id":2},{"id":3},{"id":4}]}}"#),
    );
    check(
        KEEP,
        FITNESS,
        path,
        r#"{"data":{"memberInfo":1,"member\u0049nfo":0}}"#,
        None,
    );
    check(
        KEEP,
        FITNESS,
        path,
        r#"{"data":{"memberInfo":1},"ok":false}"#,
        None,
    );
}

#[test]
fn keep_config_requires_tabs_and_respects_the_declared_version() {
    let input = r#"{"data":{"bottomBarControl":{"tabs":[{"tabType":"home"},{"tabType":"shop"},{"tabType":"dynamic_sports"},{"tabType":"personal"}]}}}"#;
    let path = "/config/v3/basic";
    let doc = json!({"script_path":KEEP,"host":FITNESS,"port":443,"phase":"response","status":200,"path":path});
    let output = crate::tests::rpc_both_abis(doc, &crate::decode(input.as_bytes()).unwrap());
    let data = &output["data"];
    assert_eq!(
        data["bottomBarControl"]["defaultTab"].as_str(),
        Some("home")
    );
    assert_eq!(
        data["bottomBarControl"]["tabs"].as_array().unwrap().len(),
        3
    );
    assert_eq!(data["homeTabs"][0]["type"].as_str(), Some("homeRecommend"));
    assert_eq!(
        data["homeTabs"][1]["schema"].as_str(),
        Some("keep://coursepage/homePrime")
    );
    check(
        KEEP,
        FITNESS,
        path,
        input,
        Some(&nextjson::to_string(&output).unwrap()),
    );
    check(KEEP, FITNESS, "/config/v4/basic", input, None);
    check(
        KEEP,
        FITNESS,
        path,
        r#"{"data":{"bottomBarControl":{"defaultTab":"shop"}}}"#,
        None,
    );
}

#[test]
fn smzdm_checks_each_list_and_keeps_numeric_precision() {
    for (host, path, original, changed) in [
        (
            "haojia-api.smzdm.com",
            "/home/list",
            r#"{"banner_v2":[{"cell_type":"21028"},{"cell_type":21028}],"rows":[{"ad_banner_id":""},{"n":12345678901234567890123},{"ad_banner_id":null}]}"#,
            r#"{"banner_v2":[{"cell_type":"21028"}],"rows":[{"n":12345678901234567890123}]}"#,
        ),
        (
            "haojia.m.smzdm.com",
            "/detail_modul/article_releated_modul",
            r#"{"x":true}"#,
            r#"{"x":true,"lanmu_qikan":{}}"#,
        ),
        (
            "baike-api.smzdm.com",
            "/home_v3/list",
            r#"{"rows":[{"ad_banner_id":null},{"ad_banner_id":""},{"a":-0}]}"#,
            r#"{"rows":[{"ad_banner_id":""},{"a":-0}]}"#,
        ),
        (
            "s-api.smzdm.com",
            "/sou/filter/tags/hot_tags",
            r#"{"hongbao":[1]}"#,
            r#"{"hongbao":{}}"#,
        ),
        (
            "s-api.smzdm.com",
            "/sou/list_v10",
            r#"{"rows":[{"article_tag":"广告"},{"article_tag":"广告词"}]}"#,
            r#"{"rows":[{"article_tag":"广告词"}]}"#,
        ),
        (
            "s-api.smzdm.com",
            "/sou/search_default_keyword",
            r#"{"home":[{}]}"#,
            r#"{"home":[{"keyword":"","show_search_word":"","source":"发现"}]}"#,
        ),
        (
            "zhiyou.m.smzdm.com",
            "/user/vip/ajax_get_banner",
            r#"{"big_banner":[{}, {"logo_title":"广告"}]}"#,
            r#"{"big_banner":[{}]}"#,
        ),
    ] {
        let raw = format!(r#"{{"data":{original}}}"#);
        check(
            SMZDM,
            host,
            path,
            &raw,
            Some(&format!(r#"{{"data":{changed}}}"#)),
        );
        check(SMZDM, host, &format!("{path}x"), &raw, None);
        check(SMZDM, &format!("{host}.test"), path, &raw, None);
    }
}

#[test]
fn smzdm_components_accept_either_key_order_and_abort_on_late_errors() {
    let host = "homepage-api.smzdm.com";
    let path = "/v3/home";
    let raw = r#"{"data":{"component":[{"zz_type":"top_banner"},{"zz_content":[{"tag":"广告"},{"n":1.230e4}],"zz_type":"banner"},{"zz_type":"list","zz_content":[{"zz_content":{"model_type":"ads"}}]},{"zz_type":"circular_banner","zz_content":{"circular_banner_option":{"img":"ad"}}},{"zz_type":"hongbao"}]}}"#;
    check(
        SMZDM,
        host,
        path,
        raw,
        Some(
            r##"{"data":{"component":[{"zz_content":[{"n":1.230e4}],"zz_type":"banner"},{"zz_type":"list","zz_content":[]},{"zz_type":"circular_banner","zz_content":{"circular_banner_option":{"img":"","background":"1","color_card":"#ffffff"}}}]}}"##,
        ),
    );
    check(
        SMZDM,
        host,
        path,
        &raw.replace(r#""hongbao""#, r#""hongbao","zz_type":"other""#),
        None,
    );
    check(
        SMZDM,
        host,
        path,
        &format!(r#"{},"error_code":401}}"#, &raw[..raw.len() - 1]),
        None,
    );
    let scheduled = r#"{"start_date":"2030-12-24 00:00:00","end_date":"2030-12-24 23:59:59","unix_start_date":"1924272000","unix_end_date":"1924358399","is_show_ad":"0"}"#;
    check(
        SMZDM,
        "app-api.smzdm.com",
        "/util/loading",
        r#"{"data":[{},{}]}"#,
        Some(&format!(r#"{{"data":[{scheduled},{scheduled}]}}"#)),
    );
    check(
        SMZDM,
        "api.zdmimg.com",
        "/cpm/api/v3/advert_distribution/get_all_advertise",
        r#"{"data":{"start_date":0}}"#,
        Some(&format!(r#"{{"data":{scheduled}}}"#)),
    );
}

#[test]
fn ximalaya_checks_categories_carousels_and_numeric_entrance_ids() {
    check(
        XIMALAYA,
        AUDIO,
        "/discovery-category/customCategories",
        r#"{"customCategoryList":[{"itemType":"recommend","categoryId":1005},{"itemType":"recommend","categoryId":"1005"}],"defaultTabList":[{"itemType":"live"},{"itemType":"single_category"}]}"#,
        Some(
            r#"{"customCategoryList":[{"itemType":"recommend","categoryId":"1005"}],"defaultTabList":[{"itemType":"single_category"}]}"#,
        ),
    );
    check(
        XIMALAYA,
        AUDIO,
        "/mobile-user/v1/homePage",
        r#"{"data":{"serviceModule":{"entrances":[{"id":210},{"id":213},{"id":215},{"id":"210"},{"id":213.5}]}}}"#,
        Some(r#"{"data":{"serviceModule":{"entrances":[{"id":210},{"id":213},{"id":215}]}}}"#),
    );
    let images = r#"{"data":[{"realLink":"open","isAd":1},{"realLink":"other"},{"realLink":"open://book","isAd":false}]}"#;
    let clean = r#"{"data":[{"realLink":"open://book","isAd":false}]}"#;
    for (path, template) in [
        ("/discovery-category/v4/category", r#"{"focusImages":X}"#),
        (
            "/focus-mobile/focusPic",
            r#"{"header":[{"item":{"list":[X,{}]}}]}"#,
        ),
    ] {
        check(
            XIMALAYA,
            AUDIO,
            path,
            &template.replace('X', images),
            Some(&template.replace('X', clean)),
        );
    }
    check(
        XIMALAYA,
        AUDIO,
        "/focus-mobile/focusPic",
        &format!(r#"{{"header":[{{"item":{{"list":[{images}]}}}},{{}}]}}"#),
        None,
    );
}

#[test]
fn ximalaya_mix_preserves_array_positions_and_validates_return_code() {
    let path = "/discovery-feed/v3/mix";
    let raw = r#"{"header":[1,2],"body":[{"item":{"adInfo":{}}},{"item":{"moduleType":"mix_ad"}},{"displayClass":"bigCard"},{"item":null,"n":1.20e+04}],"ret":200}"#;
    check(
        XIMALAYA,
        AUDIO,
        path,
        raw,
        Some(r#"{"header":[null,2],"body":[{"item":null,"n":1.20e+04}],"ret":200}"#),
    );
    check(XIMALAYA, AUDIO, path, &raw.replace("200}", "403}"), None);
    check(
        XIMALAYA,
        AUDIO,
        path,
        r#"{"header":[1,2],"body":[],"b\u006fdy":[]}"#,
        None,
    );
    check(XIMALAYA, AUDIO, path, r#"{"header":[1,2]}"#, None);
    check(XIMALAYA, "mobile.ximalaya.com.test", path, raw, None);
}

fn check(id: &str, host: &str, path: &str, input: &str, expected: Option<&str>) {
    check_query(id, host, path, None, input, expected)
}

fn check_query(
    id: &str,
    host: &str,
    path: &str,
    query: Option<(&str, &str)>,
    input: &str,
    expected: Option<&str>,
) {
    let mut doc = json!({"script_path":id,"host":host,"port":443,"phase":"response","status":200,"path":path,"has_query":query.is_some()});
    if let Some((key, value)) = query {
        let fields = doc.as_object_mut().unwrap();
        fields.insert("query_key".into(), key.into());
        fields.insert("query_value".into(), value.into());
    }
    let meta = nextjson::to_vec(&doc).unwrap();
    let reply = run_text(&meta, input.as_bytes()).unwrap();
    let mut parts = reply.splitn(2, |b| *b == 0);
    assert_eq!(parts.next(), Some(br#"{"action":"forward"}"#.as_slice()));
    let replacement = parts.next().map(|b| std::str::from_utf8(b).unwrap());
    assert_eq!(replacement, expected, "{host}{path}");
    doc.as_object_mut()
        .unwrap()
        .insert("body".into(), input.into());
    let output = crate::run(&nextjson::to_vec(&doc).unwrap()).unwrap();
    assert_eq!(
        crate::decode(&output).unwrap().field("body").as_str(),
        expected
    );
    if let Some(text) = expected {
        let json = if id == CHELAILE {
            text.strip_prefix("**YGKJ")
                .unwrap()
                .strip_suffix("YGKJ**")
                .unwrap()
        } else if matches!(id, WEIBO | WEIBO_LAUNCH) && path == "/interface/sdk/sdkad.php" {
            text.strip_suffix("OK").unwrap()
        } else {
            text
        };
        assert!(crate::decode(json.as_bytes()).is_some());
        assert_eq!(
            run_text(&meta, text.as_bytes()).unwrap(),
            br#"{"action":"forward"}"#
        );
        assert_eq!(
            run_text(&meta, format!("{input}x").as_bytes()).unwrap(),
            br#"{"action":"forward"}"#
        );
        for status in [206, 403, 500] {
            *doc.get_mut("status").unwrap() = status.into();
            assert!(response(id, host, path, &doc, input.as_bytes()).is_none());
        }
    }
}
