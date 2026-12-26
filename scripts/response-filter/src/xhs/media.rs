//! Keep only the identifiers and media locations required by subsequent
//! responses. A new feed replaces the corresponding list, including on empty hits.
use super::{Changes, Field, Map, Value, at, decode, rows, truthy};

fn cache(state: &Value) -> Map {
    state
        .as_str()
        .and_then(|s| decode(s.as_bytes()))
        .and_then(Value::into_object)
        .unwrap_or_default()
}

fn save(cache: Map, out: &mut Changes) {
    if let Ok(encoded) = nextjson::to_string(&Value::Object(cache)) {
        out.save(&encoded);
    }
}

fn location(value: &Value) -> Option<&str> {
    value.as_str().filter(|url| {
        url.starts_with("https://") && url.len() <= 8192 && !url.contains(char::is_control)
    })
}

fn best(streams: &Value) -> Option<&str> {
    for codec in ["h265", "h264"] {
        let Some(list) = streams.field(codec).as_array() else {
            continue;
        };
        let mut best = None;
        let mut score = (0., 0.);
        for stream in list {
            let Some(url) = location(stream.field("master_url")) else {
                continue;
            };
            let n = |key: &str| stream.field(key).as_f64().unwrap_or_default();
            let rank = (n("width") * n("height"), n("avg_bitrate"));
            if best.is_none() || rank > score {
                score = rank;
                best = Some(url);
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

pub(super) fn videos(items: &[Value], state: &Value, out: &mut Changes) {
    let mut urls = Map::new();
    for item in items {
        if let Some(id) = item.field("id").as_str().filter(|s| !s.is_empty())
            && let Some(url) = best(item.field("video_info_v2").field("media").field("stream"))
        {
            urls.insert(id.into(), url.into());
        }
    }
    let mut saved = cache(state);
    saved.insert("videos".into(), urls.into());
    save(saved, out);
}

pub(super) fn video_save(data: &mut Value, state: Option<&Value>) -> bool {
    let Some(fields) = data.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    if let Some(id) = fields.get("note_id").and_then(Value::as_str)
        && let Some(state) = state
        && let Some(url) = cache(state)
            .get("videos")
            .and_then(|v| v.get(id))
            .and_then(location)
    {
        fields.insert("download_url".into(), url.into());
        changed = true;
    }
    if fields.get("disable").is_some_and(truthy) {
        fields.remove("disable");
        fields.remove("msg");
        fields.insert("status".into(), 2.into());
        changed = true;
    }
    changed
}

fn resolution(text: &mut String) {
    const PREFIX: &str = "imageView2/2/";
    let mut result = String::new();
    let mut copied = 0;
    for (i, _) in text.match_indices(PREFIX) {
        let start = i + PREFIX.len();
        let Some(rest) = text[start..]
            .strip_prefix("w/")
            .or_else(|| text[start..].strip_prefix("h/"))
        else {
            continue;
        };
        let count = rest.bytes().take_while(u8::is_ascii_digit).count();
        if count == 0 || !rest[count..].starts_with("/format") {
            continue;
        }
        result.push_str(&text[copied..start + 2]);
        result.push_str("2160");
        copied = start + 2 + count;
    }
    if copied != 0 {
        result.push_str(&text[copied..]);
        *text = result;
    }
}

fn enhance(v: &mut Value) {
    match v {
        Value::String(s) => resolution(s),
        Value::Array(a) => a.iter_mut().for_each(enhance),
        Value::Object(m) => m.iter_mut().for_each(|(_, value)| enhance(value)),
        _ => (),
    }
}

pub(super) fn images(note: &mut Value, state: Option<&Value>, out: &mut Changes) {
    let Some(fields) = note.as_object_mut() else {
        return;
    };
    if !fields.contains_key("images_list") {
        fields.insert("images_list".into(), Value::Array(Vec::new()));
    }
    let Some(list) = fields.get_mut("images_list") else {
        return;
    };
    if let Some(state) = state {
        let mut live = Vec::new();
        for image in list.as_array().into_iter().flatten() {
            let media = image.field("live_photo").field("media");
            if let Some(file_id) = image
                .field("live_photo_file_id")
                .as_str()
                .filter(|id| !id.is_empty())
                && let Some(url) = media
                    .field("stream")
                    .field("h265")
                    .as_array()
                    .and_then(|v| v.first())
                    .and_then(|v| location(v.field("master_url")))
            {
                let mut entry = Map::new();
                entry.insert("file_id".into(), file_id.into());
                entry.insert("video_id".into(), media.field("video_id").clone());
                entry.insert("url".into(), url.into());
                live.push(Value::Object(entry));
            }
        }
        let mut saved = cache(state);
        saved.insert("live".into(), live.into());
        save(saved, out);
    }
    enhance(list);
}

fn video_path(url: &str) -> &str {
    for (i, _) in url.rmatch_indices('.') {
        let suffix = &url[i + 1..];
        for ext in ["mp4", "mov", "webm", "m3u8", "ts", "avi", "mkv", "flv"] {
            if suffix
                .get(..ext.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(ext))
            {
                return &url[..i + 1 + ext.len()];
            }
        }
    }
    url
}

pub(super) fn live_photo(json: &mut Value, state: Option<&Value>) -> bool {
    let Some(mut saved) = state.map(cache) else {
        return false;
    };
    let Some(Value::Array(live)) = saved.remove("live") else {
        return false;
    };
    if !truthy(json.field("data").field("datas")) {
        *json = nextjson::json!({"code":0,"success":true,"msg":"fmz200创建响应体成功","data":{"datas":live}});
        return true;
    }
    let Some(items) = rows(json, &["data", "datas"]) else {
        return false;
    };
    let mut urls = std::collections::BTreeMap::new();
    for v in &live {
        if let (Some(id), Some(url)) = (v.field("file_id").as_str(), location(v.field("url"))) {
            urls.entry(id).or_insert(url);
        }
    }
    let mut changed = false;
    for item in items {
        if let Some(&url) = item.field("file_id").as_str().and_then(|key| urls.get(key)) {
            let url = if item.field("url").as_str() == Some("") {
                url
            } else {
                video_path(url)
            };
            if let Some(fields) = item.as_object_mut() {
                fields.insert("url".into(), url.into());
                fields.insert("author".into(), "@fmz200".into());
                changed = true;
            }
        }
    }
    changed
}

fn rename_ids(data: &mut Value) {
    match data {
        Value::Object(m) => {
            if let Some(id) = m.remove("red_id") {
                m.insert("fmz200".into(), id);
            }
            m.iter_mut().for_each(|(_, v)| rename_ids(v));
        }
        Value::Array(a) => a.iter_mut().for_each(rename_ids),
        _ => (),
    }
}

fn collect(items: &Value, urls: &mut Map) {
    for media in items.as_array().into_iter().flatten() {
        if let Some(id) = media.field("video_id").as_str().filter(|s| !s.is_empty())
            && !urls.contains_key(id)
            && let Some(info) = media
                .field("video_info")
                .as_str()
                .and_then(|s| decode(s.as_bytes()))
            && let Some(url) = best(info.field("stream"))
        {
            urls.insert(id.into(), url.into());
        }
    }
}

fn comment(entry: &mut Value, photos: &mut Map, caching: bool) {
    for (key, from, to) in [("comment_type", 3, 2), ("media_source_type", 1, 0)] {
        if let Some(field) = entry.get_mut(key).filter(|v| v.as_i128() == Some(from)) {
            *field = to.into();
        }
    }
    if caching {
        collect(entry.field("pictures"), photos);
    }
}

pub(super) fn comments(data: &mut Value, state: Option<&Value>, out: &mut Changes) {
    rename_ids(data);
    let Some(list) = rows(data, &["comments"]).filter(|a| !a.is_empty()) else {
        return;
    };
    let mut photos = Map::new();
    let mut videos = Map::new();
    for entry in &mut *list {
        comment(entry, &mut photos, state.is_some());
        if let Some(sub) = rows(entry, &["sub_comments"]) {
            for child in sub {
                comment(child, &mut photos, state.is_some());
            }
        }
        if state.is_some() {
            collect(entry.field("videos"), &mut videos);
        }
    }
    let Some(state) = state else { return };
    if photos.is_empty() && videos.is_empty() {
        return;
    }
    let note = list[0].field("note_id");
    let mut saved = cache(state);
    for (key, mut urls) in [("photos", photos), ("comments", videos)] {
        if urls.is_empty() {
            continue;
        }
        if let Some(old) = saved.get(key)
            && old.field("note") == note
            && let Some(existing) = old.field("urls").as_object()
        {
            for (id, url) in existing.iter() {
                urls.insert(id.into(), url.clone());
            }
        }
        saved.insert(key.into(), nextjson::json!({"note":note,"urls":urls}));
    }
    save(saved, out);
}

pub(super) fn comment_download(data: &mut Value, state: Option<&Value>) -> bool {
    let Some(saved) = state.map(cache) else {
        return false;
    };
    let Some(video) = at(data, &["video"]).and_then(Value::as_object_mut) else {
        return false;
    };
    let Some(id) = video.get("video_id").and_then(Value::as_str) else {
        return false;
    };
    if let Some(selected) = saved.get("photos").or_else(|| saved.get("comments"))
        && let Some(url) = selected.field("urls").get(id).and_then(location)
    {
        video.insert("video_url".into(), url.into());
        return true;
    }
    false
}
