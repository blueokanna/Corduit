//! Response logic for the paths selected by xiaohongshu-adblock.sgmodule.
mod feed;
mod media;
use super::{Changes, Field, Map, Response, Value, at, decode, rows, truthy};

#[cfg(test)]
pub(super) fn homefeed(input: &[u8]) -> Option<crate::document::Deletions> {
    feed::scan(input, feed::Kind::Home)
}

fn remove(data: &mut Value, keys: &[&str]) -> bool {
    let Some(map) = data.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for key in keys {
        changed |= map.remove(key).is_some();
    }
    changed
}

fn splash(item: &mut Value) {
    if let Some(map) = item.as_object_mut() {
        map.insert("start_time".into(), 3818332800u64.into());
        map.insert("end_time".into(), 3818419199u64.into());
    }
}

fn presentation(item: &mut Value, kind: &str) {
    if let Some(config) = item
        .get_mut("media_save_config")
        .and_then(Value::as_object_mut)
    {
        config.insert("disable_save".into(), false.into());
        config.insert("disable_watermark".into(), true.into());
        config.insert("disable_weibo_cover".into(), true.into());
    }
    if let Some(entries) = rows(item, &["share_info", "function_entries"]).filter(|v| !v.is_empty())
    {
        let download = |v: &Value| v.field("type").as_str() == Some("video_download");
        if kind == "video" {
            if !entries.iter().any(download) {
                entries.push(nextjson::json!({"type":"video_download"}));
            }
        } else if !download(&entries[0]) {
            entries.insert(0, nextjson::json!({"type":"video_download"}));
        }
    }
    if kind == "legacy" {
        return;
    }
    if let Some(options) = rows(item, &["function_switch"]) {
        let key = if kind == "video" {
            "video_download"
        } else {
            "image_download"
        };
        for option in options {
            if option.field("type").as_str() == Some(key)
                && let Some(fields) = option.as_object_mut()
            {
                fields.insert("enable".into(), true.into());
                if kind == "video" && fields.get("reason").is_some_and(truthy) {
                    fields.remove("reason");
                }
            }
        }
    }
    if kind == "image" {
        if let Some(list) = rows(item, &["note_text_press_options"])
            && !list.iter().any(|v| v.field("key").as_str() == Some("copy"))
        {
            list.push(nextjson::json!({"key":"copy", "extra":""}));
        }
        if let Some(tags) = rows(item, &["hash_tag"]) {
            tags.retain(|v| v.field("type").as_str() != Some("interact_vote"));
        }
    }
}

enum Operation {
    Feed(feed::Kind),
    Banner,
    HotList,
    Hint,
    Trending,
    Config,
    Splash,
    Widgets,
    Images,
    Videos { legacy: bool },
    SaveVideo,
    LivePhoto,
    Comments,
    Download,
}

impl Operation {
    // Select the operation before decoding the response. A host can use the
    // same guest for several declarations with broader URL patterns.
    fn select(host: &str, path: &str, query: bool) -> Option<Self> {
        let (version, route) = path.strip_prefix("/api/sns/v")?.split_once('/')?;
        let edith = host == "edith.xiaohongshu.com";
        let single_digit = version.len() == 1 && version.as_bytes()[0].is_ascii_digit();
        Some(match (version, route) {
            ("6", "homefeed") if query => Self::Feed(feed::Kind::Home),
            ("4", "followfeed") if query => Self::Feed(feed::Kind::Follow),
            ("2", "note/feed") if query => Self::Images,
            ("3" | "4", "note/videofeed") if query => Self::Videos {
                legacy: version == "3",
            },
            ("10", "note/video/save") if query => Self::SaveVideo,
            _ if !single_digit => return None,
            (_, "note/imagefeed") if query => Self::Images,
            _ if route.starts_with("note/live_photo/save") => Self::LivePhoto,
            _ if !edith => return None,
            (_, "search/notes") if query => Self::Feed(feed::Kind::Search),
            (_, "search/hint") if query => Self::Hint,
            (_, "search/trending") if query => Self::Trending,
            (_, "system_service/config") if query => Self::Config,
            ("5", "note/comment/list") if query => Self::Comments,
            ("1", "interaction/comment/video/download") if query => Self::Download,
            _ if route.starts_with("search/banner_list") => Self::Banner,
            _ if route.starts_with("search/hot_list") => Self::HotList,
            _ if route.starts_with("system_service/splash_config") => Self::Splash,
            _ if route.starts_with("note/widgets") => Self::Widgets,
            _ => return None,
        })
    }
}

pub(super) fn response(
    host: &str,
    path: &str,
    query: bool,
    body: &[u8],
    state: Option<&Value>,
) -> Option<Response> {
    let mut out = Changes::default();
    match Operation::select(host, path, query) {
        Some(Operation::Feed(kind)) => {
            if let Some(feed) = feed::scan(body, kind) {
                return Some(Response::Compact(feed));
            }
        }
        Some(op) => {
            if let Some(mut json) = decode(body)
                && edit(op, &mut json, state, &mut out)
            {
                out.body = Some(nextjson::to_vec(&json).ok()?);
            }
        }
        None => (),
    }
    Some(Response::Replace(out))
}

fn edit(op: Operation, json: &mut Value, state: Option<&Value>, out: &mut Changes) -> bool {
    use Operation::*;
    if matches!(op, Banner) {
        let Some(fields) = json.as_object_mut() else {
            return false;
        };
        fields.insert("data".into(), Value::Object(Map::new()));
        return true;
    }
    let Some(data) = json.get_mut("data") else {
        return false;
    };
    match op {
        HotList | Hint | Trending => {
            let Some(map) = data.as_object_mut() else {
                return false;
            };
            let key = match op {
                Hint => "hint_words",
                Trending => {
                    map.insert("hint_word".into(), Value::Object(Map::new()));
                    "queries"
                }
                _ => "items",
            };
            map.insert(key.into(), Value::Array(Vec::new()));
        }
        Config => {
            return remove(data, &["app_theme", "loading_img", "splash", "store"]);
        }
        Splash => {
            let Some(groups) = rows(data, &["ads_groups"]).filter(|v| !v.is_empty()) else {
                return false;
            };
            for group in groups {
                splash(group);
                if let Some(ads) = rows(group, &["ads"]) {
                    for ad in ads {
                        splash(ad);
                    }
                }
            }
        }
        Widgets => {
            return remove(
                data,
                &[
                    "cooperate_binds",
                    "generic",
                    "note_next_step",
                    "widget_list",
                ],
            );
        }
        Images => {
            let Some(notes) = data
                .as_array_mut()
                .and_then(|a| a.first_mut())
                .and_then(|v| rows(v, &["note_list"]))
                .filter(|a| !a.is_empty())
            else {
                return false;
            };
            for note in &mut *notes {
                presentation(note, "image");
            }
            media::images(&mut notes[0], state, out);
        }
        Videos { legacy } => {
            let Some(items) = data.as_array_mut().filter(|a| !a.is_empty()) else {
                return false;
            };
            for item in &mut *items {
                presentation(item, if legacy { "legacy" } else { "video" });
            }
            if !legacy && let Some(state) = state {
                media::videos(items, state, out);
            }
        }
        SaveVideo => return media::video_save(data, state),
        LivePhoto => return media::live_photo(json, state),
        Comments => media::comments(data, state, out),
        Download => return media::comment_download(data, state),
        Banner | Feed(_) => return false,
    }
    true
}
