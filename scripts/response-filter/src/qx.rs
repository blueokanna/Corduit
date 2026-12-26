//! QX text filters. Select the route before decoding the payload. Validate
//! the full document, including trailing business codes, before committing.
mod amap;
mod applet;
mod articles;
mod bundle;
mod caiyun;
mod chelaile;
#[cfg(feature = "html")]
mod douban;
mod keep;
mod reddit;
mod smzdm;
mod subtitle;
#[cfg(test)]
mod tests;
#[cfg(feature = "html")]
mod wechat;
mod weibo;
mod ximalaya;
#[cfg(feature = "html")]
mod zhihu;
use super::document::editor::Editor;
use super::document::{Deletions, Entries, first, member};
use super::{DecodeConfig, Decoder, Field, NsonDeserialize, Response, Value, truthy};

pub(super) const AMAP: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amap.js";
pub(super) const AMAP_LEGACY: &str = "https://github.com/ddgksf2013/Scripts/raw/master/amap.js";
pub(super) const CAIXIN: &str = "https://github.com/ddgksf2013/Scripts/raw/master/caixinads.js";
pub(super) const FLY: &str = "https://github.com/ddgksf2013/Scripts/raw/master/fly.js";
pub(super) const JD: &str = "https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js";
pub(super) const STARTUP: &str = "https://github.com/ddgksf2013/Scripts/raw/master/startup.js";
pub(super) const SF: &str = "https://github.com/ddgksf2013/Scripts/raw/master/shunfeng_json.js";
pub(super) const STAY: &str = "https://github.com/ddgksf2013/Scripts/raw/master/stay.js";
pub(super) const COOLAPK: &str = "https://github.com/ddgksf2013/Scripts/raw/master/coolapk.js";
pub(super) const REDBOOK: &str = "https://github.com/ddgksf2013/Scripts/raw/master/xiaohongshu.js";
pub(super) const RAIL: &str = "https://github.com/ddgksf2013/Scripts/raw/master/12306.js";
pub(super) const WECHAT: &str =
    "https://raw.githubusercontent.com/zZPiglet/Task/master/asset/UnblockURLinWeChat.js";
pub(super) const WEIXIN110: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weixin110.js";
pub(super) const WECHAT_ARTICLE: &str =
    "https://raw.githubusercontent.com/NobyDa/Script/master/QuantumultX/File/Wechat.js";
pub(super) const PEOPLE_NEWS: &str = "https://raw.githubusercontent.com/irenemsIrenes/profiles/master/Quantumult/X/js/people-news.js";
pub(super) use bundle::rail_request;

pub(super) const BUS: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/zhangshanggongjiao.js";
pub(super) const APPLET: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/applet.js";
pub(super) const CAIYUN: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/caiyun_json.js";
pub(super) const CHELAILE: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/chelaile.js";
pub(super) const DOUBAN: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js";
pub(super) const ZHIHU: &str =
    "https://raw.githubusercontent.com/id77/QuantumultX/master/Script/zhihu.js";
pub(super) const KEEP: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/keepStyle.js";
pub(super) const REDDIT: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/reddit.js";
pub(super) const SMZDM: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/smzdm_json.js";
pub(super) const XIMALAYA: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/ximalaya_json.js";
pub(super) const WEIBO: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_json.js";
pub(super) const WEIBO_MAIN: &str =
    "https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_main.js";
pub(super) const WEIBO_LAUNCH: &str =
    "https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_launch.js";
pub(super) const WEIBO_INFO: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_info.json";
pub(super) const WEIBO_TOPIC: &str = "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_topic.json";

pub(super) const CAINIAO: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/cainiao_json.js";
pub(super) const BING: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bing.js";
pub(super) const BILIBILI_CC: &str =
    "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bilibili_cc.js";

#[derive(Clone, Copy)]
enum Page {
    Apps,
    Home,
    Merged,
    Profile,
    Keywords,
}

impl Page {
    fn select(script: &str, host: &str, path: &str) -> Option<Self> {
        if script == BING {
            return (host == "sapphire.api.microsoftapp.net" && path == "/config/api/v1/get")
                .then_some(Self::Apps);
        }
        if script != CAINIAO
            || host
                .strip_suffix(".cainiao.com")?
                .split('.')
                .any(str::is_empty)
        {
            return None;
        }
        // MTOP accepts the bare method or a dotted decimal version segment.
        let route = path.strip_prefix("/gw/mtop.cainiao.")?;
        let method = if let Some((method, version)) = route.split_once('/') {
            if !version.is_empty()
                && version
                    .strip_suffix('/')
                    .unwrap_or(version)
                    .split('.')
                    .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            method
        } else {
            route
        };
        Some(match method {
            "app.e2e.engine.page.fetch" => Self::Profile,
            "nbpresentation.protocol.homepage.get.cn" => Self::Home,
            "nbpresentation.homepage.merge.get.cn" => Self::Merged,
            "adkeyword" => Self::Keywords,
            _ => return None,
        })
    }
}

fn successful(json: &mut Decoder<'_>) -> Option<bool> {
    json.begin_array().ok()?;
    let mut success = json.array_has_more().ok()?;
    while json.array_has_more().ok()? {
        let code = json.string().ok()?;
        success &= code == "SUCCESS" || code.starts_with("SUCCESS::");
        if !json.array_entry_sep().ok()? {
            break;
        }
    }
    json.end_array().ok()?;
    Some(success)
}

fn rows(json: &mut Decoder<'_>, input: &[u8], cuts: &mut Deletions, apps: bool) -> Option<()> {
    json.begin_array().ok()?;
    let mut entries = Entries::new(json);
    while json.array_has_more().ok()? {
        let mut keep = true;
        if first(json, input)? == b'{' {
            json.begin_object().ok()?;
            let mut seen = 0;
            while let Some(key) = json.object_key().ok()? {
                let (bit, excluded): (u8, &[&str]) = match (apps, key.as_ref()) {
                    (true, "appCategory") => (1, &["News", "Operation", "Entertainment"]),
                    (true, "appName") => {
                        (2, &["Weather", "Weather: Maps", "0News-L2SDK-Interests"])
                    }
                    (false, "type") => (1, &["big_banner_area_v870", "todo_list_v860"]),
                    _ => (0, &[]),
                };
                if seen & bit != 0 {
                    return None;
                }
                seen |= bit;
                if bit != 0 && first(json, input)? == b'"' {
                    keep &= !excluded.contains(&json.string().ok()?.as_ref());
                } else {
                    json.skip_value().ok()?;
                }
                if !json.object_entry_sep().ok()? {
                    break;
                }
            }
            json.end_object().ok()?;
        } else {
            json.skip_value().ok()?;
        }
        let end = json.save().pos();
        let more = json.array_entry_sep().ok()?;
        entries.entry(cuts, keep, end, json.save().pos());
        if !more {
            break;
        }
    }
    json.end_array().ok()
}

fn profile(json: &mut Decoder<'_>, input: &[u8], cuts: &mut Deletions) -> Option<()> {
    const KEYS: [&str; 5] = ["banner", "activity", "asset", "vip", "wallet"];
    json.begin_object().ok()?;
    let mut entries = Entries::new(json);
    let mut seen = 0;
    while let Some(key) = json.object_key().ok()? {
        let omit = if let Some(i) = KEYS.iter().position(|&name| name == key) {
            if seen & (1 << i) != 0 {
                return None;
            }
            seen |= 1 << i;
            match first(json, input)? {
                b'[' | b'{' => {
                    json.skip_value().ok()?;
                    true
                }
                _ => truthy(&Value::nextdecode(json).ok()?),
            }
        } else {
            json.skip_value().ok()?;
            false
        };
        let end = json.save().pos();
        let more = json.object_entry_sep().ok()?;
        entries.entry(cuts, !omit, end, json.save().pos());
        if !more {
            break;
        }
    }
    json.end_object().ok()
}

fn merged(json: &mut Decoder<'_>, input: &[u8], cuts: &mut Deletions) -> Option<()> {
    json.begin_object().ok()?;
    let mut seen = 0;
    while let Some(key) = json.object_key().ok()? {
        match key.strip_prefix("mtop.cainiao.nbpresentation.protocol.homepage.get.cn@") {
            Some(slot @ ("0" | "1" | "2" | "3")) => {
                let bit = 1 << (slot.as_bytes()[0] - b'0');
                if seen & bit != 0 {
                    return None;
                }
                seen |= bit;
                if first(json, input)? == b'{' {
                    envelope(json, input, cuts, Page::Home)?;
                } else {
                    json.skip_value().ok()?;
                }
            }
            _ => json.skip_value().ok()?,
        }
        if !json.object_entry_sep().ok()? {
            break;
        }
    }
    json.end_object().ok()
}

fn envelope(json: &mut Decoder<'_>, input: &[u8], cuts: &mut Deletions, page: Page) -> Option<()> {
    let before = cuts.0.len();
    let (mut data, mut success) = (false, None);
    json.begin_object().ok()?;
    while let Some(key) = json.object_key().ok()? {
        match key.as_ref() {
            "ret" if !matches!(page, Page::Apps) => {
                if success.is_some() {
                    return None;
                }
                success = Some(successful(json)?);
            }
            "data" => {
                if data {
                    return None;
                }
                data = true;
                match page {
                    _ if success == Some(false) || first(json, input)? != b'{' => {
                        json.skip_value().ok()?
                    }
                    Page::Apps => member(json, "apps", |j| rows(j, input, cuts, true))?,
                    Page::Profile => member(json, "data", |j| profile(j, input, cuts))?,
                    Page::Merged => merged(json, input, cuts)?,
                    Page::Home => member(json, "result", |j| {
                        member(j, "dataList", |j| rows(j, input, cuts, false))
                    })?,
                    Page::Keywords => member(json, "result", |j| {
                        member(j, "adHotKeywords", |j| {
                            if first(j, input)? != b'[' {
                                return None;
                            }
                            let start = j.save().pos();
                            j.skip_value().ok()?;
                            let raw = &input[start..j.save().pos()];
                            let inside = start + raw.len() - raw.trim_ascii_start().len() + 1
                                ..start + raw.trim_ascii_end().len() - 1;
                            if !input[inside.clone()].trim_ascii().is_empty() {
                                cuts.0.push(inside);
                            }
                            Some(())
                        })
                    })?,
                }
            }
            _ => json.skip_value().ok()?,
        }
        if !json.object_entry_sep().ok()? {
            break;
        }
    }
    json.end_object().ok()?;
    if success == Some(false) {
        cuts.0.truncate(before);
    }
    Some(())
}

#[cfg(feature = "html")]
fn html(content_type: &str) -> bool {
    let mut parts = content_type.split(';');
    let mut charset = false;
    parts
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("text/html"))
        && parts.all(|p| {
            let Some((name, value)) = p.trim().split_once('=') else {
                return false;
            };
            let value = value.trim();
            if !name.trim().eq_ignore_ascii_case("charset") || charset {
                return false;
            }
            charset = true;
            value.eq_ignore_ascii_case("UTF-8") || value.eq_ignore_ascii_case("\"UTF-8\"")
        })
}

fn versioned(path: &str, prefix: &str, suffix: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|p| p.strip_suffix(suffix))
        .is_some_and(|v| v.len() == 1 && v.as_bytes()[0].is_ascii_digit())
}

fn data(doc: &mut Editor<'_>, mut visit: impl FnMut(&mut Editor<'_>) -> Option<()>) -> Option<()> {
    let seen = doc.object(
        &["data", "ok", "success", "error_code", "errorCode"],
        |doc, key| match key {
            "data" => visit(doc),
            "ok" | "success" => (doc.raw()? == b"true").then_some(()),
            _ => matches!(doc.raw()?, b"0" | b"\"0\"").then_some(()),
        },
    )?;
    (seen & 1 != 0).then_some(())
}

pub(super) fn response(
    script: &str,
    host: &str,
    path: &str,
    input: &Value,
    body: &[u8],
) -> Option<Response> {
    if !matches!(input.field("status").as_i128()?, 200..=205 | 207..=299) {
        return None;
    }
    match script {
        BILIBILI_CC if matches!(host, "aisubtitle.hdslb.com" | "i0.hdslb.com") => {
            return subtitle::response(path, body);
        }
        AMAP | AMAP_LEGACY => return amap::response(script, host, path, body),
        CAIXIN | FLY | JD | STARTUP | SF | STAY | COOLAPK | REDBOOK => {
            return bundle::response(script, host, path, input, body);
        }
        #[cfg(feature = "html")]
        DOUBAN if host == "m.douban.com" => return douban::response(path, input, body),
        #[cfg(feature = "html")]
        ZHIHU => return zhihu::response(host, path, input, body),
        #[cfg(feature = "html")]
        WECHAT | WEIXIN110 if matches!(host, "weixin110.qq.com" | "security.wechat.com") => {
            return wechat::response(script, path, input, body);
        }
        BUS | APPLET => return applet::response(script, host, path, body),
        WECHAT_ARTICLE if host == "mp.weixin.qq.com" && path == "/mp/getappmsgad" => {
            return articles::wechat(body);
        }
        PEOPLE_NEWS if host == "app.peopleapp.com" => return articles::people(path, body),
        CAIYUN => return caiyun::response(host, path, input, body),
        CHELAILE => return chelaile::response(host, path, body),
        REDDIT if host == "gql-fed.reddit.com" && path == "/" => {
            return reddit::response(input, body);
        }
        KEEP if host == "api.gotokeep.com" => return keep::response(path, input, body),
        SMZDM => return smzdm::response(host, path, body),
        XIMALAYA => return ximalaya::response(host, path, body),
        WEIBO | WEIBO_INFO | WEIBO_TOPIC | WEIBO_MAIN | WEIBO_LAUNCH => {
            return weibo::response(script, host, path, input, body);
        }
        _ => (),
    }
    let page = Page::select(script, host, path)?;
    let mut cuts = Deletions::default();
    let mut json = Decoder::with_config(body, DecodeConfig::new().max_depth(48));
    envelope(&mut json, body, &mut cuts, page)?;
    json.end().ok()?;
    (!cuts.0.is_empty()).then_some(Response::Compact(cuts))
}
