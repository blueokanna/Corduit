//! JSON response operations from app2smile/rules. The host matches the
//! declaration's URL before dispatch. Query values stay outside the guest.
use super::document::{Patch, field};
use super::{Changes, Field, Response, Value, decode, rows, truthy};

pub(super) const ADS: &str =
    "https://raw.githubusercontent.com/app2smile/rules/master/js/adsense.js";
pub(super) const NEWS: &str =
    "https://raw.githubusercontent.com/app2smile/rules/master/js/qq-news.js";
pub(super) const QIDIAN: &str =
    "https://raw.githubusercontent.com/app2smile/rules/master/js/qidian.js";

enum Edit {
    Pangolin,
    Code(&'static str, i128, &'static [u8]),
    NewsWidgets,
    NewsAds,
    Splash,
    DeepLink,
    List(&'static str),
    ReaderConfig,
}

impl Edit {
    fn select(script: &str, host: &str, path: &str, method: &str, query: bool) -> Option<Self> {
        Some(match (script, host, method, path) {
            (
                ADS,
                "api-access.pangolin-sdk-toutiao.com" | "is.snssdk.com",
                "POST",
                "/api/ad/union/sdk/get_ads",
            ) => Self::Pangolin,
            (ADS, "mi.gdt.qq.com", "GET", "/gdt_mview.fcg") if query => {
                Self::Code("ret", 0, b"102006")
            }
            (ADS, "open.e.kuaishou.com", "POST", "/rest/e/v3/open/univ") if !query => {
                Self::Code("result", 1, b"40003")
            }
            (
                NEWS,
                "r.inews.qq.com",
                "GET" | "POST",
                "/gw/page/event_detail" | "/gw/page/channel_feed",
            ) => Self::NewsWidgets,
            (
                NEWS,
                "r.inews.qq.com",
                "GET" | "POST",
                "/getQQNewsUnreadList" | "/getTagFeedList" | "/news_feed/hot_module_list",
            )
            | (NEWS, "news.ssp.qq.com", "GET" | "POST", "/app") => Self::NewsAds,
            (QIDIAN, "magev6.if.qidian.com", method, path) => {
                match (method, path.strip_prefix("/argus/api/")?) {
                    ("GET", "v4/client/getsplashscreen") => Self::Splash,
                    ("GET", "v2/deeplink/geturl") => Self::DeepLink,
                    ("GET", "v2/dailyrecommend/getdailyrecommend") => Self::List("Items"),
                    ("GET", "v1/bookshelf/getHoverAdv") => Self::List("ItemList"),
                    // The imported rule requires the literal ?positions=iOS_tab prefix.
                    ("GET", "v1/adv/getadvlistbatch") if query => Self::List("iOS_tab"),
                    ("POST", "v1/client/getconf") if !query => Self::ReaderConfig,
                    _ => return None,
                }
            }
            _ => return None,
        })
    }
}

fn change_number(data: &mut Value, key: &str, from: i128, to: i32) -> bool {
    let Some(value) = data.get_mut(key).filter(|v| v.as_i128() == Some(from)) else {
        return false;
    };
    *value = to.into();
    true
}

fn replace_truthy(data: &mut Value, key: &str, replacement: Value) -> bool {
    let Some(value) = data.get_mut(key).filter(|v| truthy(v)) else {
        return false;
    };
    *value = replacement;
    true
}

// The decoder already validated this complete value. Containers are truthy
// even when empty. Only numbers need decoding to distinguish zero from nonzero.
fn raw_truthy(value: &[u8]) -> bool {
    match value {
        b"false" | b"null" | b"\"\"" => false,
        [b'{' | b'[' | b'"' | b't', ..] => true,
        _ => decode(value).is_some_and(|v| truthy(&v)),
    }
}

fn reader_config(data: &mut Value) -> bool {
    let mut changed = change_number(data, "WolfEye", 1, 0);
    if truthy(data.field("ActivityPopup").field("Data")) {
        changed |= replace_truthy(data, "ActivityPopup", Value::Null);
    }
    if let Some(icon) = data.get_mut("ActivityIcon").and_then(Value::as_object_mut)
        && icon.get("Type").and_then(Value::as_i128) == Some(0)
        && icon.get("EndTime").and_then(Value::as_i128) != Some(0)
    {
        icon.insert("StartTime".into(), 0.into());
        icon.insert("EndTime".into(), 0.into());
        icon.remove("Actionurl");
        icon.remove("Icon");
        changed = true;
    }
    if let Some(fields) = data.as_object_mut()
        && fields.get("EnableSearchUser").and_then(Value::as_str) != Some("1")
    {
        fields.insert("EnableSearchUser".into(), "1".into());
        changed = true;
    }
    changed
}

pub(super) fn response(
    script: &str,
    host: &str,
    path: &str,
    input: &Value,
    body: &[u8],
) -> Option<Response> {
    if !(200..300).contains(&input.get("status")?.as_u128()?) {
        return None;
    }
    let op = Edit::select(
        script,
        host,
        path,
        input.get("method")?.as_str()?,
        input.get("has_query")?.as_bool()?,
    )?;
    let patch = |range, value| {
        let change = Patch { range, value };
        change.fits(body.len()).then_some(Response::Patch(change))
    };
    match op {
        Edit::Pangolin => {
            if !raw_truthy(&body[field(body, &["message"])?]) {
                return None;
            }
            return patch(0..body.len(), r#"{"request_id":"F5617E54-3FF4-4052-9B09-4227D09B5105","status_code":20001,"reason":112,"desc":"该代码位请求量过大且消耗过低，因此填充率控制在10%以内，该策略每日生效，如果当天该代码位的消耗上涨或请求量小于5000，则次日不会命中该策略"}"#.as_bytes());
        }
        Edit::Code(key, from, to) => {
            let range = field(body, &[key])?;
            let raw = &body[range.clone()];
            if !matches!(raw.first(), Some(b'-' | b'0'..=b'9')) || decode(raw)?.as_i128()? != from {
                return None;
            }
            return patch(range, to);
        }
        Edit::NewsAds | Edit::DeepLink => {
            let (range, value) = match op {
                Edit::NewsAds => (field(body, &["adList"])?, &b"null"[..]),
                _ => (field(body, &["Data", "ActionUrl"])?, &b"\"\""[..]),
            };
            if !raw_truthy(&body[range.clone()]) {
                return None;
            }
            return patch(range, value);
        }
        Edit::List(key) => {
            let range = field(body, &["Data", key])?;
            let list = body[range.clone()].strip_prefix(b"[")?.strip_suffix(b"]")?;
            if list.trim_ascii().is_empty() {
                return None;
            }
            return patch(range, b"[]");
        }
        _ => {}
    }
    let mut json = decode(body)?;
    let changed = match op {
        Edit::NewsWidgets => {
            let widgets = rows(&mut json, &["data", "widget_list"])?;
            let count = widgets.len();
            widgets.retain(|item| item.field("widget_type").as_str() != Some("ad_list"));
            widgets.len() != count
        }
        Edit::Splash => {
            let data = json.get_mut("Data")?;
            let mut changed = replace_truthy(data, "List", Value::Null);
            changed |= change_number(data, "EnableGDT", 1, 0);
            changed
        }
        Edit::ReaderConfig => reader_config(json.get_mut("Data")?),
        _ => return None,
    };
    if !changed {
        return None;
    }
    Some(Response::Replace(Changes {
        body: Some(nextjson::to_vec(&json).ok()?),
        state: None,
    }))
}
