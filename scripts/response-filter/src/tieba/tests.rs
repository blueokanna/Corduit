use super::*;
use crate::tests::rpc_both_abis;
use nextjson::json;

fn metadata(path: &str, binary: bool) -> Value {
    let script = if binary { PROTO } else { JSON };
    json!({"phase":"response", "port":443, "host":"tiebac.baidu.com", "method":"POST", "path":path,
        "has_query":binary, "script_path":script, "status":200})
}

#[test]
fn json_pages_and_sync_filter_only_matching_entries() {
    for (path, input, output) in [
        (
            "/c/f/ad/getSplashAd",
            json!({"error_code":0,"data":[1]}),
            json!({"error_code":2230209,"data":null}),
        ),
        (
            "/c/f/pb/picpage",
            json!({"recom_live_list":[1]}),
            json!({"recom_live_list":[]}),
        ),
        (
            "/c/f/frs/page",
            json!({"live_fuse_forum":[1],"activityhead":{"is_ad":1},"thread_list":[{"ala_info":{}},{"id":7}],"forum":{"banner_list":{"app":[{"goods_info":[1]}]}}}),
            json!({"live_fuse_forum":[],"activityhead":{},"thread_list":[{"id":7}],"forum":{"banner_list":{"app":[{"goods_info":[]}]}}}),
        ),
        (
            "/c/f/frs/threadlist",
            json!({"banner_list":{"app":[{}, {"goods_info":[1]}]}}),
            json!({"banner_list":{"app":[{}, {"goods_info":[]}]}}),
        ),
        (
            "/c/f/frs/generalTabList",
            json!({"app_list":[{"goods_info":[1]}]}),
            json!({"app_list":[{"goods_info":[]}]}),
        ),
        (
            "/c/f/pb/page",
            json!({"banner_list":{"pb_banner_ad":{"goods_info":[1]}},"recom_ala_info":{"live_id":2},"post_list":[{"outer_item":{}},{"id":7}]}),
            json!({"banner_list":{"pb_banner_ad":{"goods_info":[]}},"recom_ala_info":null,"post_list":[{"outer_item":null},{"id":7}]}),
        ),
        (
            "/c/f/excellent/personalized",
            json!({"thread_list":[{"ala_info":{}},{"video_info":{}}],"live_answer":{}}),
            json!({"thread_list":[{"video_info":{}}],"live_answer":null}),
        ),
        (
            "/c/s/sync",
            json!({"floating_icon":{},"advertisement_config":{"advertisement_str":"x"},"cloud_control_data_info":{"common_config":{"external_abtest_switch":true}},"config":{"switch":[{"name":"platform_jy_init","type":"1"},{"name":"ad_baichuan_open"},{"name":"other","type":"1"}]},"screen_fill_data_result":{"screen_fill_advertisement_bear_switch":"1"},"ad_stlog_switch":"1","lcs_strategy":{"conn_conf":"0"}}),
            json!({"floating_icon":null,"advertisement_config":null,"cloud_control_data_info":{"common_config":{"external_abtest_switch":null}},"config":{"switch":[{"name":"platform_jy_init","type":"0"},{"name":"ad_baichuan_open","type":"0"},{"name":"other","type":"1"}]},"screen_fill_data_result":{"screen_fill_advertisement_bear_switch":"0"},"ad_stlog_switch":"0","lcs_strategy":{"conn_conf":"1"}}),
        ),
    ] {
        let mut doc = metadata(path, false);
        assert_eq!(rpc_both_abis(doc.clone(), &input), output, "{path}");
        assert_eq!(rpc_both_abis(doc.clone(), &output), output);
        *doc.get_mut("status").unwrap() = 403.into();
        assert_eq!(rpc_both_abis(doc, &input), input);
    }
}

#[test]
fn batch_requires_the_post_predicate_and_successful_numeric_code() {
    let mut doc = metadata("/tiebaads/commonbatch", false);
    *doc.get_mut("has_query").unwrap() = true.into();
    let input = json!({"error_code":0,"res":{"ad":[1]}});
    assert_eq!(rpc_both_abis(doc.clone(), &input), input);
    doc.as_object_mut()
        .unwrap()
        .insert("query_key".into(), "adcmd".into());
    assert_eq!(
        rpc_both_abis(doc.clone(), &input),
        json!({"error_code":0,"res":{"ad":[]}})
    );
    for code in [json!(1), json!(false), json!(0.2), json!("0")] {
        let mut invalid = input.clone();
        *invalid.get_mut("error_code").unwrap() = code;
        assert_eq!(rpc_both_abis(doc.clone(), &invalid), invalid);
    }
    *doc.get_mut("method").unwrap() = "GET".into();
    assert_eq!(rpc_both_abis(doc, &input), input);
}

fn var(mut n: usize) -> Vec<u8> {
    let mut out = vec![];
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

fn msg(field: usize, data: &[u8]) -> Vec<u8> {
    [var(field * 8 + 2), var(data.len()), data.to_vec()].concat()
}

fn call(doc: &Value, body: &[u8]) -> Vec<u8> {
    let mut bytes = nextjson::to_vec(doc).unwrap();
    let len = bytes.len();
    bytes.extend_from_slice(body);
    crate::write_binary(&mut bytes, len).unwrap();
    bytes
}

fn check(doc: Value, before: &[u8], after: &[u8]) {
    let mut body = msg(2, before);
    // Unknown fields cover non-minimal varints, both fixed-width encodings,
    // embedded NULs, and bytes which are not valid UTF-8.
    let suffix = [
        8, 129, 0, 25, 1, 2, 3, 4, 5, 6, 7, 8, 37, 0, 1, 2, 3, 42, 2, 255, 0,
    ];
    body.extend(suffix);
    let expected = [msg(2, after), suffix.to_vec()].concat();
    assert_eq!(call(&doc, &body), [vec![1], expected.clone()].concat());
    assert_eq!(call(&doc, &expected), [0]);
    let mut denied = doc.clone();
    *denied.get_mut("status").unwrap() = 206.into();
    assert_eq!(call(&denied, &body), [0]);
    *denied.get_mut("status").unwrap() = 200.into();
    *denied.get_mut("has_query").unwrap() = false.into();
    assert_eq!(call(&denied, &body), [0]);
}

#[test]
fn forum_live_cards_match_both_fields_in_one_pair_in_any_order() {
    let feed = |pairs: &[u8]| msg(2, &msg(2, pairs));
    let key = msg(1, b"is_live_card");
    let yes = msg(2, b"1");
    let live = feed(&msg(5, &[yes.clone(), key.clone()].concat()));
    let kept = feed(&[msg(5, &key), msg(5, &yes)].concat());
    let video = msg(7, &msg(79, &[]));
    let header = msg(23, &[104, 0]);
    let banner = |app: &[u8]| msg(2, &msg(33, &msg(1, app)));
    let before = [
        msg(116, &[]),
        msg(7, &msg(113, &[])),
        video.clone(),
        msg(23, &[104, 1]),
        header.clone(),
        msg(126, &[live, kept.clone()].concat()),
        banner(&msg(30, &[8, 1])),
    ]
    .concat();
    let after = [video, header, msg(126, &kept), banner(&[])].concat();
    check(metadata("/c/f/frs/page", true), &before, &after);
}

#[test]
fn posts_require_the_exact_command_and_keep_zero_live_ids() {
    let mut doc = metadata("/c/f/pb/page", true);
    let item = msg(54, &[8, 7]);
    let novel = msg(67, &msg(1, b"icon"));
    let post = msg(6, &[item.clone(), novel].concat());
    let empty = msg(55, &[8, 0]);
    let banner = msg(12, &msg(5, &[msg(30, &[]), msg(38, &[])].concat()));
    let before = [
        post.clone(),
        msg(55, &[8, 1]),
        empty.clone(),
        banner.clone(),
    ]
    .concat();
    assert_eq!(call(&doc, &msg(2, &before)), [0]);
    let fields = doc.as_object_mut().unwrap();
    fields.insert("query_key".into(), "cmd".into());
    fields.insert("query_value".into(), "302001".into());
    check(
        doc.clone(),
        &before,
        &[msg(6, &[]), empty, msg(12, &msg(5, &[]))].concat(),
    );
    *doc.get_mut("query_value").unwrap() = "309751".into();
    check(doc.clone(), &post, &msg(6, &item));
    *doc.get_mut("query_value").unwrap() = "1309751".into();
    assert_eq!(call(&doc, &msg(2, &before)), [0]);
}

#[test]
fn ads_and_listing_preserve_all_unedited_fields_across_length_boundaries() {
    for size in [0, 98, 119, 124, 127, 128, 16371, 16380, 16384] {
        let kept = msg(10, &vec![0xff; size]);
        let ad = [msg(30, &[8, 1]), kept.clone(), msg(30, &[])].concat();
        let feed = |app: &[u8]| (1..=4).flat_map(|n| msg(n, app)).collect::<Vec<_>>();
        check(
            metadata("/c/f/ad/getFeedAd", true),
            &feed(&ad),
            &feed(&kept),
        );
        check(
            metadata("/c/b/ad/adBid", true),
            &msg(1, &[msg(1, &ad), msg(5, &ad)].concat()),
            &msg(1, &msg(1, &kept)),
        );
        check(
            metadata("/c/f/frs/threadlist", true),
            &msg(3, &msg(1, &ad)),
            &msg(3, &msg(1, &kept)),
        );
        check(
            metadata("/c/f/frs/generalTabList", true),
            &msg(10, &ad),
            &msg(10, &kept),
        );
    }
}

#[test]
fn personalized_respects_video_argument_and_rejects_malformed_suffixes() {
    let mut doc = metadata("/c/f/excellent/personalized", true);
    let video = msg(2, &msg(79, &[]));
    let before = [msg(17, &[]), video.clone(), msg(2, &msg(113, &[]))].concat();
    check(doc.clone(), &before, &video);
    doc.as_object_mut()
        .unwrap()
        .insert("argument".into(), "per_filter_video_thread=1".into());
    check(doc.clone(), &before, &[]);
    for invalid in [
        &[0][..],
        &[8, 128],
        &[0x12, 5, 0],
        &[9, 1],
        &[13, 2],
        &[11],
        &[15],
        &[0xff; 11],
        &[8, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
    ] {
        let broken = [msg(2, &before), invalid.to_vec()].concat();
        assert_eq!(call(&doc, &broken), [0]);
        let nested = [before.clone(), msg(2, invalid)].concat();
        assert_eq!(call(&doc, &msg(2, &nested)), [0]);
    }
    let frame = msg(2, &before);
    for n in 0..frame.len() {
        assert_eq!(call(&doc, &frame[..n]), [0]);
    }
    assert_eq!(call(&doc, &frame), [1, 18, 0]);
}
