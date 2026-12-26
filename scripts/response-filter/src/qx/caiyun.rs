//! caiyun_json V1.0.8. The archived hostname list excludes the account API.
use super::{Editor, Field, Response, Value};
use crate::document::Patch;

const ACTIVITY: &str = r#"{"status":"ok","activities":[{"items":[{}]}]}"#;
const CHAT: &str =
    r#"{"status":"ok","activities":[{"type":"tabbar","name":"aichat","feature":false}]}"#;
pub(super) const BANNERS: &str = r#"{"data":[{"avatar":"https://cdn-w.caiyunapp.com/p/app/operation/prod/banner/668502d5c3a2362582a2a5da/d9f198473e7f387d13ea892719959ddb.jpg","url":"https://cdn-w.caiyunapp.com/p/app/operation/prod/article/66850143c3a2362582a2a5d9/index.html","title":"暴雨来袭，这些避险“秘籍”你学会了吗？","banner_type":"article"}]}"#;
pub(super) const CAMPAIGNS: &str = r#"{"campaigns":[{"name":"driveweather","title":"驾驶天气新功能","url":"cy://page_driving_weather","cover":"https://cdn-w.caiyunapp.com/p/banner/test/668d442c4fe75aca7251c161.png"}]}"#;

fn filter(doc: &mut Editor<'_>, key: &str, needle: &str) -> Option<()> {
    doc.array(|doc, _| {
        let mut keep = false;
        doc.member(key, |doc| {
            keep = doc.string()?.contains(needle);
            Some(())
        })?;
        Some(keep)
    })?;
    Some(())
}

pub(super) fn response(host: &str, path: &str, input: &Value, body: &[u8]) -> Option<Response> {
    let (version, route) = path.strip_prefix("/v")?.split_once('/')?;
    if version.len() != 1 || !version.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let (field, replacement) = match (host, route) {
        ("wrapper.cyapi.cn" | "api.caiyunapp.com", "activity") => {
            // A query whose type is unknown might be the chat tab. Leave it
            // intact unless the binding passed a reviewed type_id constant.
            let text = if input.field("has_query").as_bool()? {
                if input.field("query_key").as_str()? != "type_id" {
                    return None;
                }
                match input.field("query_value").as_str()? {
                    "A03" => CHAT,
                    _ => ACTIVITY,
                }
            } else {
                ACTIVITY
            };
            ("activities", Some(text))
        }
        ("starplucker.cyapi.cn", "operation/homefeatures") => ("data", Some(r#"{"data":[]}"#)),
        ("starplucker.cyapi.cn", "notification/message_center") => {
            ("messages", Some(r#"{"messages":[]}"#))
        }
        ("starplucker.cyapi.cn", "config/cypage") => {
            ("popups", Some(r#"{"popups":[],"actions":[]}"#))
        }
        ("starplucker.cyapi.cn", "operation/banners") => ("data", Some(BANNERS)),
        ("starplucker.cyapi.cn", "campaigns") => ("campaigns", Some(CAMPAIGNS)),
        ("starplucker.cyapi.cn", "operation/feeds" | "operation/features") => ("data", None),
        _ => return None,
    };
    let mut doc = Editor::new(body);
    let seen = doc.object(
        &[field, "status", "success", "error", "code", "actions"],
        |doc, key| match key {
            "status" => (doc.string()? == "ok").then_some(()),
            "success" => (doc.raw()? == b"true").then_some(()),
            "error" => (!doc.truthy()?).then_some(()),
            "code" => matches!(doc.raw()?, b"0" | b"200" | b"\"0\"" | b"\"200\"").then_some(()),
            "data" if route == "operation/feeds" => filter(doc, "category_times_text", "人查看"),
            "data" if route == "operation/features" => filter(doc, "url", "cy://"),
            "actions" if route != "config/cypage" => doc.skip(),
            _ if doc.token()? == b'[' => doc.skip(),
            _ => None,
        },
    )?;
    if seen & 1 == 0 && !(route == "config/cypage" && seen & (1 << 5) != 0) {
        return None;
    }
    if let Some(text) = replacement {
        doc.json.end().ok()?;
        return (text.as_bytes() != body).then_some(Response::Patch(Patch {
            range: 0..body.len(),
            value: text.as_bytes(),
        }));
    }
    doc.finish()
}
