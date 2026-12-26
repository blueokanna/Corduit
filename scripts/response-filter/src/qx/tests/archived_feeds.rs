use super::*;

#[test]
fn wechat_article_fills_missing_placements_but_preserves_errors_and_nested_appids() {
    let host = "mp.weixin.qq.com";
    let path = "/mp/getappmsgad";
    for (raw, expected) in [
        (
            r#"{"appid":"a","advertisement_num":2,"advertisement_info":[1,2],"base_resp":{"ret":0,"appid":4.50}}"#,
            r#"{"advertisement_num":0,"advertisement_info":[],"base_resp":{"ret":0,"appid":4.50}}"#,
        ),
        (
            r#"{"advertisement_info":null,"app\u0069d":1}"#,
            r#"{"advertisement_info":[],"advertisement_num":0}"#,
        ),
        (
            r#"{"advertisement_num":0,"appid":1,"id":9007199254740993}"#,
            r#"{"advertisement_num":0,"id":9007199254740993,"advertisement_info":[]}"#,
        ),
    ] {
        check(WECHAT_ARTICLE, host, path, raw, Some(expected));
        check(WECHAT_ARTICLE, host, "/mp/getappmsgadExtra", raw, None);
        check(WECHAT_ARTICLE, "mp.weixin.qq.com.example", path, raw, None);
    }
    for raw in [
        r#"{"appid":"keep"}"#,
        r#"{"advertisement_num":1,"advertisement_\u006eum":2}"#,
        r#"{"advertisement_num":1,"appid":"a","appid":"b"}"#,
        r#"{"advertisement_info":[{}],"base_resp":{"ret":-1}}"#,
        r#"{"advertisement_info":[{}],"ret":1}"#,
        r#"{"advertisement_info":[{}],"errcode":401}"#,
    ] {
        check(WECHAT_ARTICLE, host, path, raw, None);
    }
}

#[test]
fn people_news_filters_only_case_sensitive_prefixes_on_numeric_versions() {
    let host = "app.peopleapp.com";
    let path = "/Api/0012/HomeApi/getContentList";
    let raw = r#"{"data":[{"view_type":"advert"},{"view_type":"advert_banner"},{"view_type":"Advert"},{"view_type":"abcadvert"},{"view_type":null},{"id":1.00e+2},{"view_type":"adv\u0065rt4"}],"ad":true}"#;
    let expected = r#"{"data":[{"view_type":"Advert"},{"view_type":"abcadvert"},{"view_type":null},{"id":1.00e+2}],"ad":true}"#;
    check(PEOPLE_NEWS, host, path, raw, Some(expected));
    for v in ["", "x", "2/3", "１", "12.0"] {
        check(PEOPLE_NEWS, host, &path.replace("0012", v), raw, None);
    }
    check(PEOPLE_NEWS, host, &format!("{path}V2"), raw, None);
    check(PEOPLE_NEWS, "peopleapp.com", path, raw, None);
    for bad in [
        r#"{"data":[{"view_type":"advert"},{"view_type":true}]}"#,
        r#"{"data":[{"view_type":"advert","view_\u0074ype":"article"}]}"#,
        r#"{"data":[{"view_type":"advert"}],"success":false}"#,
        r#"{"data":[{"view_type":"advert"}],"error_code":1}"#,
        r#"{"data":[{"view_type":"advert"}],"data":[]}"#,
    ] {
        check(PEOPLE_NEWS, host, path, bad, None);
    }
}

const API: &str = "api.weibo.cn";

#[test]
fn cherish_timelines_comments_and_messages_follow_their_own_default_predicates() {
    let timeline = r#"{"ad":{},"advertises":[],"trends":1,"headers":1,"statuses":[{"promotion":{"type":"ad"}},{"mblogtypename":"热推"},{"category":"group","common_struct":[1],"id":1.200},{"page_info":{"actionlog":{"source":"ad"}}}]}"#;
    let clean = r#"{"headers":1,"statuses":[{"category":"group","common_struct":[1],"id":1.200},{"page_info":{"actionlog":{"source":"ad"}}}]}"#;
    for path in [
        "/2/statuses/friends/timeline",
        "/2/statuses/unread_friends_timeline",
        "/2/statuses/unread_hot_timeline",
        "/2/groups/timeline",
    ] {
        check(WEIBO_MAIN, API, path, timeline, Some(clean));
        check(WEIBO_MAIN, "mapi.weibo.com", path, timeline, Some(clean));
        check(WEIBO_MAIN, "api.weibo.com", path, timeline, None);
        check(WEIBO_LAUNCH, API, path, timeline, None);
    }
    for path in [
        "/2/statuses/friends_timeline",
        "/2/statuses/unread_friends/timeline",
        "/1/groups/timeline",
        "/2/groups/timeline2",
        "/2/statuses/video_mixtimeline",
        "/2/video/tiny_stream_video_list",
    ] {
        check(WEIBO_MAIN, API, path, timeline, None);
    }
    check(
        WEIBO_MAIN,
        API,
        "/2/comments/build_comments",
        r#"{"datas":[{"adType":"广告"},{"adType":"相关内容"},{"adType":"推荐"},{"adType":"热推"},{"adType":"廣告"},{}]}"#,
        Some(r#"{"datas":[{"adType":"相关内容"},{"adType":"廣告"},{}]}"#),
    );
    check(
        WEIBO_MAIN,
        API,
        "/2/messageflow",
        r#"{"messages":[{"msg_card":{"ad_tag":"0"}},{"msg_card":{"ad_tag":0}},{"msg_card":{"ad_tag":[]}},{"ad_tag":true}]}"#,
        Some(r#"{"messages":[{"msg_card":{"ad_tag":0}},{"ad_tag":true}]}"#),
    );
    for bad in [
        r#"{"ad":1,"statuses":[{"promotion":{"type":"ad","type":null}}]}"#,
        r#"{"ad":1,"statuses":[],"error_code":20001}"#,
        r#"{"ad":1,"statuses":[],"ok":0}"#,
        r#"{"ad":1,"statuses":[],"statuses":[]}"#,
    ] {
        check(WEIBO_MAIN, API, "/2/groups/timeline", bad, None);
    }
}

#[test]
fn cherish_card_groups_and_search_preserve_organic_layouts() {
    let raw = r#"{"cards":[{"mblog":{"mblogtypename":"广告"},"card_type":9},{"card_group":[{"card_type":118},{"itemid":"x-t:51"},{"card_type":"118"}]},{"card_group":[{"itemid":"t:51"}]},{"card_type":1007}],"hotwords":[1]}"#;
    let clean = r#"{"cards":[{"card_group":[{"itemid":"x-t:51"}]},{"card_group":[{"itemid":"t:51"}]},{"card_type":1007}],"hotwords":[1]}"#;
    for path in ["/2/cardlist", "/2/video/community_tab"] {
        check(WEIBO_MAIN, API, path, raw, Some(clean));
    }
    check_query(
        WEIBO_MAIN,
        API,
        "/2/page",
        Some(("v", "1")),
        raw,
        Some(&clean.replace(r#"{"itemid":"x-t:51"}"#, "")),
    );
    check(WEIBO_MAIN, API, "/2/page", raw, None);
    let raw = r#"{"items":[{"data":{"promotion":{"type":"ad"}},"category":"feed"},{"category":"card","data":{"itemid":"finder_window"}},{"category":"group"}]}"#;
    let clean =
        r#"{"items":[{"category":"card","data":{"itemid":"finder_window"}},{"category":"group"}]}"#;
    for path in [
        "/2/searchall",
        "/2/search/container_timeline",
        "/2/search/container_discover",
    ] {
        check(WEIBO_MAIN, API, path, raw, Some(clean));
    }
    let channels = |s: &str| {
        format!(r#"{{"channelInfo":{{"channels":[{{"payload":{s},"title":"频道"}},{{}}]}}}}"#)
    };
    check(
        WEIBO_MAIN,
        API,
        "/2/search/finder",
        &channels(raw),
        Some(&channels(clean)),
    );
}

#[test]
fn cherish_profile_details_and_reminders_keep_unknown_entries_and_entitlements() {
    check(
        WEIBO_MAIN,
        API,
        "/2/profile/me",
        r#"{"items":[{"header":{"vipView":{},"vipIcon":1},"itemId":"profileme_mine"},{"itemId":"100505_-_newcreator","type":"grid"},{"itemId":"100505_-_newcreator"},{"itemId":"100505_-_meattent_-_42"},{"itemId":"future"}],"vip":false}"#,
        Some(
            r#"{"items":[{"header":{"vipView":null,"vipIcon":1},"itemId":"profileme_mine"},{"itemId":"100505_-_newcreator","type":"grid"},{"itemId":"future"}],"vip":false}"#,
        ),
    );
    check(
        WEIBO_MAIN,
        API,
        "/2/statuses/extend",
        r#"{"trend":{"titles":{"title":"相关推荐"}},"head_cards":[1],"reward_info":{},"follow_data":1,"page_alerts":true,"custom_action_list":[{"type":"future"},{"type":"creator_task"},{"type":"mblog_menus_copy_url"}]}"#,
        Some(
            r#"{"head_cards":null,"reward_info":{},"follow_data":null,"page_alerts":null,"custom_action_list":[{"type":"mblog_menus_copy_url"},{"type":"future"}]}"#,
        ),
    );
    check(
        WEIBO_MAIN,
        API,
        "/2/checkin/show",
        r#"{"show":1}"#,
        Some(r#"{"show":0}"#),
    );
    check(
        WEIBO_MAIN,
        API,
        "/2/!/live/media_homelist",
        r#"{"data":[1]}"#,
        Some(r#"{"data":{}}"#),
    );
    check(
        WEIBO_MAIN,
        API,
        "/2/video/remind_info",
        r#"{"exist_remind":true}"#,
        Some(
            r#"{"exist_remind":false,"bubble_dismiss_time":0,"image_dismiss_time":0,"image":"","tag_image_english":"","tag_image_english_dark":"","tag_image_normal":"","tag_image_normal_dark":""}"#,
        ),
    );
    check(
        WEIBO_MAIN,
        API,
        "/2/!/client/light_skin",
        r#"{"data":{"canUse":0}}"#,
        None,
    );
    check(
        WEIBO_MAIN,
        "new.vip.weibo.cn",
        "/littleskin/preview",
        r#"{"data":{"skin_info":{"status":0}}}"#,
        None,
    );
}

#[test]
fn cherish_launch_frames_do_not_inherit_ddgksf_ad_timing() {
    let path = "/interface/sdk/sdkad.php";
    let raw =
        r#"{"ads":[1],"background_delay_display_time":10,"show_push_splash_ad":true,"id":1.20}"#;
    let clean = r#"{"ads":[],"background_delay_display_time":86400000,"show_push_splash_ad":false,"id":1.20}OK"#;
    for host in ["sdkapp.uve.weibo.com", "wbapp.uve.weibo.com"] {
        for suffix in ["", "OK", "OKOK", "xOK", "{}", "ok"] {
            check(
                WEIBO_LAUNCH,
                host,
                path,
                &format!("{raw}{suffix}"),
                matches!(suffix, "" | "OK").then_some(clean),
            );
        }
        check(
            WEIBO_LAUNCH,
            host,
            path,
            r#"{"ads":null,"background_delay_display_time":0}OK"#,
            None,
        );
        check(
            WEIBO_LAUNCH,
            host,
            path,
            r#"{"ads":[1],"error":"denied"}OK"#,
            None,
        );
        check(
            WEIBO_LAUNCH,
            host,
            "/wbapplua/wbpullad.lua",
            r#"{"cached_ad":{"ads":[{}],"x":1},"ads":[1]}"#,
            Some(r#"{"cached_ad":{"ads":[],"x":1},"ads":[1]}"#),
        );
        check(WEIBO_MAIN, host, path, raw, None);
    }
    check(WEIBO_LAUNCH, "other.uve.weibo.com", path, raw, None);
}
