//! XianyuPure v8 and v9. Only the binding supplies preferences. The local settings
//! endpoint never consumes query parameters, account data or storage imports.
mod home;
#[cfg(test)]
mod tests;
use super::{Field, Map, Value, at, decode, rows, truthy};
use nextjson::json;
use std::borrow::Cow;

pub(super) const SCRIPT: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v8.js";
pub(super) const SCRIPT_V9: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v9.js";

const ALL_TABS: &[&str] = &[
    "关注",
    "推荐",
    "新发",
    "找服务",
    "价格指数",
    "数码",
    "玩车",
    "手机",
    "户外",
    "穿搭",
    "母婴",
    "宠植",
    "技能服务",
    "企业用品",
    "家电",
    "包表配饰",
    "图书影音",
    "美妆个护",
    "家具",
    "家居日用",
    "时尚首饰",
    "文玩",
    "租房",
    "家装",
    "工艺礼品",
    "农用物品",
    "食品",
];

struct Preferences<'a> {
    market: bool,
    circle: bool,
    recycle: bool,
    tabs: Cow<'a, [&'a str]>,
    shortcuts: bool,
    search: bool,
    recommendations: bool,
    profile: bool,
    publish: bool,
}

impl<'a> Preferences<'a> {
    fn parse(input: &'a Value) -> Option<Self> {
        let mut prefs = Self {
            market: false,
            circle: false,
            recycle: false,
            tabs: Cow::Borrowed(&ALL_TABS[..3]),
            shortcuts: true,
            search: true,
            recommendations: false,
            profile: true,
            publish: true,
        };
        let Some(arg) = input.get("argument") else {
            return Some(prefs);
        };
        let arg = arg.as_str()?;
        if arg.len() > 2048 {
            return None;
        }
        let mut seen = Vec::new();
        for pair in arg.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = pair.split_once('=')?;
            let key = match key {
                "去顶部多余栏目" => "clean_top_bar",
                "首页保留标签" => "home_tabs",
                "去首页金刚区" => "home_kk",
                "精简搜索页" => "clean_search",
                "去详情页同类推荐" => "clean_detail_rec",
                "精简我的页面" => "clean_my",
                "精简发布面板" => "clean_pub",
                _ => key,
            };
            if seen.contains(&key) {
                return None;
            }
            seen.push(key);
            let value = value.trim();
            if key == "home_tabs" {
                if matches!(value, "" | "全部" | "*") || value.eq_ignore_ascii_case("all") {
                    prefs.tabs = Cow::Borrowed(ALL_TABS);
                } else {
                    let mut tabs = vec!["关注", "推荐"];
                    for name in
                        value.split(|c: char| c.is_whitespace() || ",，、;；|/+".contains(c))
                    {
                        if name.is_empty() || tabs.contains(&name) {
                            continue;
                        }
                        if tabs.len() >= 32 || name.contains(char::is_control) {
                            return None;
                        }
                        tabs.push(name);
                    }
                    prefs.tabs = Cow::Owned(tabs);
                }
                continue;
            }
            let enabled = match value.to_ascii_lowercase().as_str() {
                "0" | "off" | "no" | "false" => false,
                "1" | "on" | "yes" | "true" => true,
                _ => return None,
            };
            match key {
                "clean_top_bar" => {
                    if !seen.contains(&"show_market") {
                        prefs.market = !enabled;
                    }
                    if !seen.contains(&"show_circle") {
                        prefs.circle = !enabled;
                    }
                    if !seen.contains(&"show_recycle") {
                        prefs.recycle = !enabled;
                    }
                }
                "show_market" => prefs.market = enabled,
                "show_circle" => prefs.circle = enabled,
                "show_recycle" => prefs.recycle = enabled,
                "home_kk" => prefs.shortcuts = enabled,
                "clean_search" => prefs.search = enabled,
                "clean_detail_rec" => prefs.recommendations = enabled,
                "clean_my" => prefs.profile = enabled,
                "clean_pub" => prefs.publish = enabled,
                _ => return None,
            }
        }
        Some(prefs)
    }
}

pub(super) fn settings(input: &Value) -> Option<Vec<u8>> {
    if input.field("host").as_str()? != "h5.m.goofish.com" {
        return None;
    }
    let (status, body) = match input.field("path").as_str()? {
        "/hey-xianyu-settings" | "/hey-xianyu-settings/" => {
            let Some(p) = Preferences::parse(input) else {
                return super::json_reply(400, r#"{"ok":false,"error":"invalid_preferences"}"#);
            };
            let tabs: &[&str] = &p.tabs;
            (
                200,
                json!({"read_only":true, "home_tabs":tabs, "show_market":p.market,
                "show_circle":p.circle, "show_recycle":p.recycle, "home_kk":p.shortcuts,
                "clean_search":p.search, "clean_detail_rec":p.recommendations,
                "clean_my":p.profile, "clean_pub":p.publish}),
            )
        }
        "/hey-xianyu-settings/api/save" => (403, json!({"ok":false,"error":"read_only"})),
        _ => return Some(br#"{"action":"forward"}"#.to_vec()),
    };
    let body = nextjson::to_string(&body).ok()?;
    super::json_reply(status, &body)
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.field(key).as_str().unwrap_or_default()
}

fn contains_any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| s.contains(w))
}

fn retain(data: &mut Value, path: &[&str], predicate: impl FnMut(&Value) -> bool) -> bool {
    let Some(list) = rows(data, path) else {
        return false;
    };
    let before = list.len();
    list.retain(predicate);
    list.len() != before
}

fn set(data: &mut Value, key: &str, value: Value) -> bool {
    let Some(fields) = data.as_object_mut() else {
        return false;
    };
    if fields.get(key) == Some(&value) {
        return false;
    }
    fields.insert(key.into(), value);
    true
}

fn clear_list(data: &mut Value, key: &str) -> bool {
    let Some(list) = rows(data, &[key]).filter(|a| !a.is_empty()) else {
        return false;
    };
    list.clear();
    true
}

fn splash(data: &mut Value, _: &Preferences<'_>) -> bool {
    let mut changed = set(data, "adMap", Value::Object(Map::new()));
    changed |= clear_list(data, "dspList");
    for path in [
        &["spaceIdMap"][..],
        &["config", "shake"],
        &["config", "swipe"],
    ] {
        if let Some(v) = at(data, path).filter(|v| truthy(v)) {
            *v = Value::Object(Map::new());
            changed = true;
        }
    }
    if truthy(data.field("realTimeAd"))
        && let Some(fields) = data.as_object_mut()
    {
        fields.remove("realTimeAd");
        changed = true;
    }
    if data.get("hotStartInterval").is_some() {
        changed |= set(data, "hotStartInterval", 86400.into());
    }
    changed
}

fn search(data: &mut Value, _: &Preferences<'_>) -> bool {
    let mut changed = retain(data, &["tabList"], |tab| {
        let extra = tab.field("extra");
        let kind = text(tab, "searchTabType").to_ascii_lowercase();
        !tab.is_null()
            && !truthy(extra.field("aiSeekQuerySessionKey"))
            && !truthy(extra.field("aiSeekVersion"))
            && !kind.split('_').any(|s| s == "ai")
            && !kind.contains("ai_seek")
            && !text(tab, "showName").to_ascii_lowercase().contains("ai")
    });
    changed |= retain(data, &["resultList"], |v| {
        let kind = text(v.field("data").field("template"), "name").to_ascii_lowercase();
        !contains_any(&kind, &["advertise", "_ad_", "ai_seek", "ai_card"])
    });
    changed
}

fn notices(data: &mut Value, _: &Preferences<'_>) -> bool {
    let mut changed = retain(data, &["result"], |entry| {
        !entry.is_null() && !matches!(text(entry, "type"), "HELPER" | "REPLY")
    });
    if let Some(entries) = rows(data, &["result"]) {
        for entry in entries {
            changed |= retain(entry, &["noticeList"], |v| {
                !v.is_null() && !matches!(text(v, "key"), "ACT" | "BUY" | "SMART")
            });
        }
    }
    changed
}

type Edit = fn(&mut Value, &Preferences<'_>) -> bool;

fn select(api: &str, p: &Preferences<'_>) -> Option<Edit> {
    Some(match api {
        "taobao.idlecommerce.splash.ads" | "taobao.idlecommerce.splash.async.ads" => splash,
        "taobao.idlehome.home.circle.list" => home::tabs,
        "taobao.idlehome.home.nextfresh" => home::fresh,
        "taobao.idle.local.home" => home::local,
        "idle.user.page.my.adapter" => home::profile,
        "taobao.idle.item.buy.feeds" => home::purchases,
        "taobao.idle.awesome.detail.unit" => home::detail,
        "taobao.idle.user.strategy.list" => |v, _| clear_list(v, "strategies"),
        "taobao.idle.user.strategy.get" => |v, _| {
            v.field("strategy")
                .as_object()
                .is_some_and(|m| !m.is_empty())
                && set(v, "strategy", json!({}))
        },
        "taobao.idlemtopsearch.search" if p.search => search,
        "taobao.idlemtopsearch.search.shade" if p.search => |v, _| {
            let mut changed = clear_list(v, "singleShadeWords");
            for key in ["multiWordsForMarquee", "addActivatePage"] {
                changed |= set(v, key, "false".into());
            }
            if v.get("aiSeekSearchBoxVersion").is_some() {
                changed |= set(v, "aiSeekSearchBoxVersion", "".into());
            }
            changed
        },
        "taobao.idlemtopsearch.item.search.activate" if p.search => {
            |v, _| set(v, "cardList", json!([]))
        }
        "taobao.idlemtopsearch.search.activate.tablist" if p.search => {
            |v, _| set(v, "tabList", json!([]))
        }
        "taobao.idlemtopsearch.search.activate.trendlist" if p.search => {
            |v, _| set(v, "resultList", json!([]))
        }
        "taobao.idlemtopsearch.search.discover" if p.search => |v, _| {
            let mut changed = set(v, "resultList", json!([]));
            changed |= set(v, "hasNext", false.into());
            changed
        },
        "taobao.idle.ai.apps.buyer.agent.gray" => |v, _| set(v, "enabled", "false".into()),
        "taobao.idle.ai.apps.abtest.buyer.assistant.hit.check" => |v, _| {
            let mut changed = false;
            for key in ["enableBuyerProfile", "enablePop", "enableSellerProfile"] {
                changed |= set(v, key, "false".into());
            }
            if let Some(entries) = v.get_mut("entryVisibility").and_then(Value::as_object_mut) {
                for (_, value) in entries.iter_mut() {
                    if value.as_str() != Some("false") {
                        *value = "false".into();
                        changed = true;
                    }
                }
            }
            changed
        },
        "taobao.idlemessage.super.top.session.query" => |v, _| {
            let mut changed = set(v, "sessionIds", json!([]));
            changed |= set(v, "aggregation", "false".into());
            changed
        },
        "taobao.idlemessage.session.sync" => |v, _| {
            retain(v, &["sessions"], |v| {
                let session = v.field("session");
                let kind = session.field("sessionType");
                kind.as_i128() != Some(25)
                    && kind.as_str() != Some("25")
                    && !contains_any(
                        text(session.field("userInfo"), "nick"),
                        &["闲鱼精选", "帮买小助手", "小闲鱼", "AI助手", "AI帮买"],
                    )
            })
        },
        "taobao.idlemessage.profile.notice.list" => notices,
        "taobao.idle.publish.button.list" if p.publish => |v, _| {
            retain(v, &["publishButtonList"], |v| {
                !v.is_null()
                    && !contains_any(
                        &format!("{}{}", text(v, "title"), text(v, "subTitle")),
                        &["回收", "废品", "免费送", "租房", "扫码卖书", "质检"],
                    )
            })
        },
        _ => return None,
    })
}

pub(super) fn response(input: &Value, path: &str, body: &[u8]) -> Option<Vec<u8>> {
    if !(200..300).contains(&input.field("status").as_u128()?) {
        return None;
    }
    let (api, _) = path.strip_prefix("/gw/mtop.")?.split_once('/')?;
    let prefs = Preferences::parse(input)?;
    let edit = select(api, &prefs)?;
    let mut doc = decode(body)?;
    if let Some(ret) = doc.get("ret") {
        let codes = ret.as_array()?;
        if codes.is_empty()
            || !codes.iter().all(|code| {
                code.as_str()
                    .is_some_and(|s| s == "SUCCESS" || s.starts_with("SUCCESS::"))
            })
        {
            return None;
        }
    }
    let data = doc.get_mut("data").filter(|v| v.is_object())?;
    if !edit(data, &prefs) {
        return None;
    }
    nextjson::to_vec(&doc)
        .ok()
        .filter(|out| out.len() <= super::MAX_BODY)
}
