//! Tieba sg-437. JSON and Protobuf declarations select different wire formats.
mod proto;
#[cfg(test)]
mod tests;
use super::{Field, Value, at, decode, rows, truthy};

pub(super) const JSON: &str =
    "https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-json.js";
const PROTO: &str = "https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js";

pub(super) fn binary(input: &Value, body: &mut [u8]) -> Option<usize> {
    use proto::Node;
    if input.field("phase").as_str()? != "response"
        || input.field("status").as_i128()? != 200
        || input.field("port").as_i128()? != 443
        || input.field("host").as_str()? != "tiebac.baidu.com"
        || input.field("script_path").as_str()? != PROTO
        || !input.field("has_query").as_bool()?
    {
        return None;
    }
    let node = match input.field("path").as_str()? {
        "/c/f/frs/page" => Node::ForumPage,
        "/c/f/ad/getFeedAd" => Node::FeedAd,
        "/c/b/ad/adBid" => Node::Bid,
        "/c/f/pb/page" if input.field("query_key").as_str()? == "cmd" => {
            match input.field("query_value").as_str()? {
                "302001" => Node::PostPage,
                "309751" => Node::PostList,
                _ => return None,
            }
        }
        "/c/f/excellent/personalized" => {
            let video = match input.get("argument").map(Value::as_str) {
                None | Some(Some("per_filter_video_thread=0")) => false,
                Some(Some("per_filter_video_thread=1")) => true,
                _ => return None,
            };
            Node::Personalized(video)
        }
        "/c/f/frs/threadlist" => Node::ThreadList,
        "/c/f/frs/generalTabList" => Node::TabList,
        _ => return None,
    };
    proto::filter(body, node)
}

fn clear(data: &mut Value, path: &[&str]) -> bool {
    let Some(items) = rows(data, path).filter(|items| !items.is_empty()) else {
        return false;
    };
    items.clear();
    true
}

fn null(data: &mut Value, path: &[&str]) -> bool {
    let Some(value) = at(data, path).filter(|v| truthy(v)) else {
        return false;
    };
    *value = Value::Null;
    true
}

fn flag(data: &mut Value, path: &[&str], from: &str, to: &str) -> bool {
    let Some(value) = at(data, path).filter(|v| v.as_str() == Some(from)) else {
        return false;
    };
    *value = to.into();
    true
}

fn goods(data: &mut Value, path: &[&str]) -> bool {
    let mut changed = false;
    if let Some(apps) = rows(data, path) {
        for app in apps {
            changed |= clear(app, &["goods_info"]);
        }
    }
    changed
}

fn threads(data: &mut Value) -> bool {
    let Some(items) = rows(data, &["thread_list"]) else {
        return false;
    };
    let old = items.len();
    items.retain(|row| !truthy(row.field("ala_info")));
    old != items.len()
}

fn sync(data: &mut Value) -> bool {
    let mut changed = null(data, &["floating_icon"]);
    if truthy(
        data.field("advertisement_config")
            .field("advertisement_str"),
    ) {
        changed |= null(data, &["advertisement_config"]);
    }
    changed |= null(
        data,
        &[
            "cloud_control_data_info",
            "common_config",
            "external_abtest_switch",
        ],
    );
    if let Some(items) = rows(data, &["config", "switch"]) {
        for item in items {
            if matches!(
                item.field("name").as_str(),
                Some(
                    "platform_csj_init"
                        | "platform_ks_init"
                        | "platform_gdt_init"
                        | "platform_baidu_bqt_init"
                        | "platform_jy_init"
                        | "platform_ubix_init"
                        | "platform_hw_init"
                        | "ad_baichuan_open"
                )
            ) && item.field("type").as_str() != Some("0")
                && let Some(fields) = item.as_object_mut()
            {
                fields.insert("type".into(), "0".into());
                changed = true;
            }
        }
    }
    for key in [
        "screen_fill_advertisement_bear_switch",
        "screen_fill_advertisement_plj_cpc_switch",
        "screen_fill_advertisement_plj_switch",
    ] {
        changed |= flag(data, &["screen_fill_data_result", key], "1", "0");
    }
    changed |= flag(data, &["ad_stlog_switch"], "1", "0");
    changed |= flag(data, &["lcs_strategy", "conn_conf"], "0", "1");
    changed
}

pub(super) fn text(path: &str, input: &Value, body: &[u8]) -> Option<Vec<u8>> {
    if !(200..300).contains(&input.field("status").as_i128()?) {
        return None;
    }
    let batch = path == "/tiebaads/commonbatch";
    if batch != input.field("has_query").as_bool()?
        || batch
            && (input.field("method").as_str()? != "POST"
                || input.field("query_key").as_str()? != "adcmd")
    {
        return None;
    }
    let mut data = decode(body)?;
    let success = data.field("error_code").as_i128() == Some(0);
    if data.get("error_code").is_some()
        && !success
        && data.field("error_code").as_str() != Some("0")
    {
        return None;
    }
    let changed = match path {
        "/c/f/ad/getSplashAd" if success => {
            let fields = data.as_object_mut()?;
            fields.insert("error_code".into(), 2230209.into());
            fields.insert("data".into(), Value::Null);
            true
        }
        "/tiebaads/commonbatch" if success => clear(&mut data, &["res", "ad"]),
        "/c/f/pb/picpage" => clear(&mut data, &["recom_live_list"]),
        "/c/s/sync" => sync(&mut data),
        "/c/f/frs/page" => {
            let mut changed = clear(&mut data, &["live_fuse_forum"]);
            if truthy(data.field("activityhead").field("is_ad")) {
                *data.get_mut("activityhead")? = nextjson::json!({});
                changed = true;
            }
            changed |= threads(&mut data);
            changed |= goods(&mut data, &["forum", "banner_list", "app"]);
            changed
        }
        "/c/f/frs/threadlist" => goods(&mut data, &["banner_list", "app"]),
        "/c/f/pb/page" => {
            let mut changed = goods(&mut data, &["banner_list", "app"]);
            if truthy(data.field("recom_ala_info").field("live_id")) {
                changed |= null(&mut data, &["recom_ala_info"]);
            }
            if let Some(posts) = rows(&mut data, &["post_list"]) {
                for post in posts {
                    changed |= null(post, &["outer_item"]);
                }
            }
            changed |= clear(&mut data, &["banner_list", "pb_banner_ad", "goods_info"]);
            changed
        }
        "/c/f/excellent/personalized" => {
            let mut changed = goods(&mut data, &["banner_list", "app"]);
            changed |= threads(&mut data);
            changed |= null(&mut data, &["live_answer"]);
            changed
        }
        "/c/f/frs/generalTabList" => goods(&mut data, &["app_list"]),
        _ => return None,
    };
    if !changed {
        return None;
    }
    nextjson::to_vec(&data)
        .ok()
        .filter(|bytes| bytes.len() <= super::MAX_BODY)
}
