//! qx-98 and qx-286 have overlapping paths with different payloads and defaults.
//! Dispatch by the archived script first. No account or skin entitlement edits.
mod cards;
mod cherish;
mod profile;
use super::{Editor, Field, Response, Value, WEIBO, WEIBO_INFO, WEIBO_TOPIC, versioned};
use crate::document::Patch;

const INFO: &str = r#"{"data":{"expiration_time":"86400","cards":[{"tip":"搜索微博","word":""}]},"info":"","retcode":0}"#;
const TOPIC: &str = r#"{"data":[],"info":"","retcode":0,"ext":{"search_hot_simple":{"title":"热门搜索","desc":"","more":"更多热搜"},"search_hot":{"title":"微博热搜榜","desc":"实时热点，每分钟更新一次","more":""},"search_city":{"title":"同城热点","desc":"","more":""}}}"#;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Cherish(cherish::Route),
    Timeline,
    Video,
    Comments,
    Cards,
    Trending,
    Discover,
    Finder,
    Home,
    Extend,
    Container,
    SuperTopic,
    Profile,
    Live,
    Preload,
    Lua,
    Php,
    Remind,
    Checkin,
    Open,
    Splash,
    Trends,
    Search,
    User,
    Info,
    Topic,
}

fn select(script: &str, host: &str, path: &str, input: &Value) -> Option<Page> {
    if matches!(script, super::WEIBO_MAIN | super::WEIBO_LAUNCH) {
        return cherish::select(script, host, path, input);
    }
    if path == "/portal.php" && matches!(host, "weibointl.api.weibo.cn" | "weibointl.api.weibo.com")
    {
        if !input.field("has_query").as_bool()? || input.field("query_key").as_str()? != "a" {
            return None;
        }
        return Some(match (script, input.field("query_value").as_str()?) {
            (WEIBO_INFO, "get_searching_info") => Page::Info,
            (WEIBO_TOPIC, "search_topic") => Page::Topic,
            (WEIBO, "get_coopen_ads") => Page::Splash,
            (WEIBO, "trends") => Page::Trends,
            (WEIBO, name) if host == "weibointl.api.weibo.cn" => match name {
                "open_app" => Page::Open,
                "user_center" => Page::User,
                "search_topic" => Page::Search,
                _ => return None,
            },
            _ => return None,
        });
    }
    if script != WEIBO {
        return None;
    }
    match host {
        "boot.biz.weibo.com" if versioned(path, "/v", "/ad/preload") => return Some(Page::Preload),
        "sdkapp.uve.weibo.com" | "wbapp.uve.weibo.com" => {
            return match path {
                "/wbapplua/wbpullad.lua" => Some(Page::Lua),
                "/interface/sdk/sdkad.php" => Some(Page::Php),
                _ => None,
            };
        }
        "api.weibo.cn" | "mapi.weibo.cn" | "api.weibo.com" | "mapi.weibo.com" => (),
        _ => return None,
    }
    let (version, route) = path.strip_prefix('/')?.split_once('/')?;
    if version.len() != 1 || !version.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let section = |suffix: &str| {
        route.strip_suffix(suffix).is_some_and(|s| {
            s.len() == 5 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    };
    Some(match route {
        "cardlist" | "searchall" | "video/community_tab" => Page::Cards,
        _ if section("/cardlist") => Page::Cards,
        "page" if version == "2" && input.field("has_query").as_bool()? => Page::Trending,
        "search/container_timeline" | "search/container_discover" => Page::Discover,
        "search/finder" => Page::Finder,
        "profile/me" => Page::Home,
        "statuses/extend" => Page::Extend,
        "statuses/container_timeline" => Page::Container,
        "statuses/container_timeline_topic" => Page::SuperTopic,
        "profile/container_timeline" => Page::Profile,
        "!/live/media_homelist" => Page::Live,
        "statuses/friends/timeline"
        | "statuses/friends_timeline"
        | "statuses/unread_friends_timeline"
        | "statuses/unread_hot_timeline"
        | "groups/timeline" => Page::Timeline,
        "statuses/container_detail" if host == "api.weibo.cn" => Page::Comments,
        "video/tiny_stream_mid_detail" if host == "api.weibo.cn" => Page::Video,
        "video/tiny_stream_video_list" => Page::Video,
        "video/remind_info" => Page::Remind,
        "checkin/show" => Page::Checkin,
        "statuses/video_mixtimeline" if version == "2" => Page::Video,
        _ if host == "api.weibo.cn" && section("/statuses_unread_hot_timeline") => Page::Timeline,
        _ => return None,
    })
}

fn equals(doc: &mut Editor<'_>, values: &[&str]) -> Option<bool> {
    if doc.token()? == b'"' {
        Some(values.contains(&doc.string()?.as_ref()))
    } else {
        doc.skip().map(|_| false)
    }
}

fn replace_if_set(doc: &mut Editor<'_>, value: &'static [u8]) -> Option<()> {
    let start = doc.pos();
    if doc.truthy()? {
        doc.write(start..doc.pos(), std::borrow::Cow::Borrowed(value))?;
    }
    Some(())
}

fn nested(doc: &mut Editor<'_>, path: &[&str], value: &str) -> Option<bool> {
    let Some((key, rest)) = path.split_first() else {
        return equals(doc, &[value]);
    };
    if doc.token()? != b'{' {
        return doc.skip().map(|_| false);
    }
    let mut matched = false;
    doc.object(&[key], |doc, _| {
        matched = nested(doc, rest, value)?;
        Some(())
    })?;
    Some(matched)
}

// The reference searches JSON.stringify(row), which decodes escaped keys
// and values. These two ASCII markers never span a JSON string boundary.
fn serialized_has(raw: &[u8], marker: &str) -> Option<bool> {
    let text = std::str::from_utf8(raw).ok()?;
    if text.contains(marker) {
        return Some(true);
    }
    if !text.contains("\\u") {
        return Some(false);
    }
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let mut json = nextjson::Decoder::new(&rest.as_bytes()[start..]);
        if json.string().ok()?.contains(marker) {
            return Some(true);
        }
        rest = &rest[start + json.save().pos()..];
    }
    Some(false)
}

fn status(doc: &mut Editor<'_>, page: Page) -> Option<bool> {
    let mut omit = false;
    doc.retain_fields(|doc, key| {
        omit |= match key {
            "mblogtypename" => equals(doc, &["广告", "热推"])?,
            "promotion" => nested(doc, &["type"], "ad")?,
            "page_info"
                if matches!(page, Page::Profile | Page::Container | Page::Discover)
                    && doc.token()? == b'{' =>
            {
                let mut promoted = false;
                doc.retain_fields(|doc, key| match key {
                    "video_limit" => Some(!doc.truthy()?),
                    "actionlog" => {
                        promoted = nested(doc, &["source"], "ad")?;
                        Some(true)
                    }
                    _ => doc.skip().map(|_| true),
                })?;
                promoted
            }
            "page_info" => nested(doc, &["actionlog", "source"], "ad")?,
            "content_auth_info" => nested(doc, &["content_auth_title"], "广告")?,
            "category" if page == Page::Timeline => equals(doc, &["group"])?,
            "common_struct" if matches!(page, Page::Timeline | Page::Profile | Page::Container) => {
                return Some(!doc.truthy()?);
            }
            "video_info" if page == Page::Video && doc.token()? == b'{' => {
                return doc
                    .retain_fields(|doc, name| match name {
                        "forward_redpacket_info" | "shopping" | "float_info" | "tags" => {
                            Some(!doc.truthy()?)
                        }
                        _ => doc.skip().map(|_| true),
                    })
                    .map(|_| true);
            }
            _ => return doc.skip().map(|_| true),
        };
        Some(true)
    })?;
    Some(!omit)
}

fn comment(doc: &mut Editor<'_>) -> Option<bool> {
    let mut omit = false;
    doc.member("data", |doc| {
        doc.object(&["adType", "card_type"], |doc, key| {
            omit |= match key {
                "adType" => equals(
                    doc,
                    &["广告", "廣告", "相关内容", "推荐", "热推", "推薦", "荐读"],
                )?,
                _ if doc.token()? == b'"' => equals(doc, &["6", "236"])?,
                _ => matches!(doc.json_number()?, Some(6 | 236)),
            };
            Some(())
        })?;
        Some(())
    })?;
    Some(!omit)
}

fn international(doc: &mut Editor<'_>, page: Page) -> Option<()> {
    match page {
        Page::Open => doc.retain_fields(|doc, key| match key {
            "close_ad_setting" => Some(!doc.truthy()?),
            "detail_banner_ad" if doc.token()? == b'[' => doc.replace("[]").map(|_| true),
            _ => doc.skip().map(|_| true),
        }),
        Page::Splash if doc.token()? == b'{' => doc.replace(r#"{"display_ad":1}"#),
        Page::Trends => doc.assign(["order"], [r#"["search_topic"]"#]),
        Page::Search => {
            let mut found = false;
            doc.retain_fields(|doc, key| match key {
                "trending_topic" => Some(!doc.truthy()?),
                "search_topic" => {
                    doc.member("cards", |doc| {
                        let mut nonempty = doc.token()? == b'{';
                        doc.values(|doc| {
                            nonempty = true;
                            Some(!nested(doc, &["type"], "searchtop")?)
                        })?;
                        nonempty.then_some(())
                    })?;
                    found = true;
                    Some(true)
                }
                _ => doc.skip().map(|_| true),
            })?;
            found.then_some(())
        }
        Page::User => doc.member("cards", |doc| {
            doc.values(|doc| {
                let mut keep = true;
                doc.member("items", |doc| {
                    let count = doc.array(|doc, i| {
                        if i == 0 {
                            keep = !nested(doc, &["type"], "personal_vip")?;
                        } else {
                            doc.skip()?;
                        }
                        Some(true)
                    })?;
                    (count != 0).then_some(())
                })?;
                Some(keep)
            })
        }),
        Page::Info | Page::Topic if matches!(doc.token()?, b'{' | b'[') => doc.skip(),
        _ => None,
    }
}

fn ads(doc: &mut Editor<'_>, page: Page) -> Option<()> {
    doc.array(|doc, _| {
        match page {
            Page::Preload => doc.assign(
                [
                    "start_time",
                    "end_time",
                    "display_duration",
                    "daily_display_cnt",
                    "total_display_cnt",
                ],
                ["2681574400", "2681660799", "0", "0", "0"],
            ),
            Page::Lua => doc.assign(
                ["start_date", "show_count", "duration", "end_date"],
                ["1893254400", "0", "0", "1893340799"],
            ),
            Page::Php => doc.assign(
                [
                    "displaytime",
                    "displayintervel",
                    "allowdaydisplaynum",
                    "displaynum",
                    "begintime",
                    "endtime",
                ],
                [
                    "1",
                    "86400",
                    "0",
                    "0",
                    r#""2029-12-30 00:00:00""#,
                    r#""2029-12-30 23:59:59""#,
                ],
            ),
            _ => None,
        }?;
        Some(true)
    })?;
    Some(())
}

fn defaults(page: Page) -> (&'static [&'static str], &'static [&'static str]) {
    match page {
        Page::Preload => (&["last_ad_show_interval"], &["86400"]),
        Page::Php => (
            &[
                "show_push_splash_ad",
                "background_delay_display_time",
                "lastAdShow_delay_display_time",
                "realtime_ad_video_stall_time",
                "realtime_ad_timeout_duration",
            ],
            &["false", "0", "0", "0", "0"],
        ),
        Page::Remind => (
            &[
                "bubble_dismiss_time",
                "exist_remind",
                "image_dismiss_time",
                "image",
                "tag_image_english",
                "tag_image_english_dark",
                "tag_image_normal",
                "tag_image_normal_dark",
            ],
            &["0", "false", "0", "\"\"", "\"\"", "\"\"", "\"\"", "\"\""],
        ),
        Page::Checkin => (&["show"], &["0"]),
        _ => (&[], &[]),
    }
}

pub(super) fn response(
    script: &str,
    host: &str,
    path: &str,
    input: &Value,
    body: &[u8],
) -> Option<Response> {
    let page = select(script, host, path, input)?;
    let mut doc = if matches!(page, Page::Php | Page::Cherish(cherish::Route::Php)) {
        Editor::terminated(body, b"OK")?
    } else {
        Editor::new(body)
    };
    let mut payload = false;
    let mut retcode = false;
    let (keys, values) = defaults(page);
    let mut seen = 0;
    let mut comments = false;
    let layout = cards::Layout::read(body, page)?;
    doc.retain_fields(|doc, key| {
        if let Some(i) = keys.iter().position(|&k| k == key) {
            seen |= 1 << i;
            payload |= matches!(page, Page::Remind | Page::Checkin);
            return doc.replace(values[i]).map(|_| true);
        }
        match (page, key) {
            (_, "success" | "ok") => return matches!(doc.raw()?, b"true" | b"1").then_some(true),
            (_, "error") => return (!doc.truthy()?).then_some(true),
            (_, "error_code" | "retcode") => {
                retcode |= key == "retcode";
                return matches!(doc.raw()?, b"0" | b"\"0\"").then_some(true);
            }
            (_, "code") => {
                return matches!(doc.raw()?, b"0" | b"200" | b"\"0\"" | b"\"200\"").then_some(true);
            }
            (Page::Cherish(route), _) => return route.edit(doc, key, &mut payload),
            (Page::Timeline, "ad" | "advertises" | "trends" | "headers") => {
                return Some(!doc.truthy()?);
            }
            (Page::Timeline | Page::Video, "statuses") => {
                doc.array(|doc, _| status(doc, page))?;
            }
            (Page::Cards | Page::Trending | Page::Discover | Page::Finder, _) => {
                payload |= layout.edit(doc, key)?;
                return Some(true);
            }
            (Page::Home, "items") => profile::home(doc)?,
            (Page::Container | Page::Profile, "items") => profile::timeline(doc, page)?,
            (Page::SuperTopic, "items") => profile::topics(doc)?,
            (Page::Container | Page::Profile | Page::SuperTopic, "loadedInfo")
                if doc.token()? == b'{' =>
            {
                doc.retain_fields(|doc, key| {
                    if key == "headers" {
                        Some(!doc.truthy()?)
                    } else {
                        doc.skip().map(|_| true)
                    }
                })?;
                return Some(true);
            }
            (Page::Extend, _) => return profile::extend(doc, key, &mut payload),
            (Page::Live, "data") if matches!(doc.token()?, b'[' | b'{') => doc.replace("{}")?,
            (Page::Comments, "pageHeader") => doc.member("data", |doc| {
                doc.member("items", |doc| {
                    doc.array(|doc, _| nested(doc, &["category"], "detail"))?;
                    Some(())
                })
            })?,
            (Page::Comments, "items") => {
                comments = doc.array(|doc, _| comment(doc))? > 0;
            }
            (Page::Comments, "tip_msg") => return Some(!doc.truthy()?),
            (Page::Lua, "cached_ad") => doc.member("ads", |doc| ads(doc, page))?,
            (Page::Preload | Page::Php, "ads") => ads(doc, page)?,
            (
                Page::Open
                | Page::Splash
                | Page::Trends
                | Page::Search
                | Page::User
                | Page::Info
                | Page::Topic,
                "data",
            ) => international(doc, page)?,
            _ => return doc.skip().map(|_| true),
        }
        payload = true;
        Some(true)
    })?;
    if !payload || (page == Page::Comments && !comments) || (path == "/portal.php" && !retcode) {
        return None;
    }
    if !keys.is_empty() {
        doc.append_missing(keys, values, seen)?;
    }
    if matches!(page, Page::Info | Page::Topic) {
        doc.json.end().ok()?;
        let value = if page == Page::Info { INFO } else { TOPIC }.as_bytes();
        return (body != value).then_some(Response::Patch(Patch {
            range: 0..body.len(),
            value,
        }));
    }
    doc.finish()
}
