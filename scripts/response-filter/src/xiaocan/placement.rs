use super::{Field, Value, decode, rows, set};
use nextjson::json;
use std::borrow::Cow;

const HEADER: &str = "https://web.xinyifm.cn/oss/xc-app-assets/xc_pure_head.gif";

fn hidden(slug: &str) -> bool {
    matches!(
        slug,
        "HOME_BOTTOM"
            | "AGG_HOME_BOTTOM"
            | "SEARCH_BG_WORD"
            | "SEARCH_RIGHT"
            | "SAFETY_GUARANTEE_NEW"
            | "BESTSELLERS_TAG"
            | "EVENT_TAG"
            | "TD_THEME_STICKER"
            | "KJ_THEME_STICKER"
            | "MESSAGE_PLACE"
            | "MESSAGE_PLACE_NEW"
            | "BARGAIN_HOME_SEEDS"
            | "MAIN_TO_DAODIAN_MINI"
            | "MAIN_TO_TANDIAN_MINI"
            | "HOME_KJBANNER_TO_MINI"
            | "UP_FRIST_PAGE_GIF"
            | "DOUYIN_BANNER"
            | "NEW_USER_VIDEO"
            | "NEW_USER_THREE_ORDER"
            | "NEWUSER_GUIDE_ABTEST"
            | "USERCENTER_BWC"
            | "USERCENTER_TD"
            | "USERCENTER_NOTICE"
            | "USERCENTER_FLOATING_WINDOW"
            | "USERCENTER_AD"
            | "MY_BOTTOM"
            | "GAME_ENTRANCE"
            | "USER_BAIDU_CPS"
            | "MEITUAN_PERSONALTIPS"
            | "FULI_MODEL"
            | "FULI_MODEL_TWO"
            | "FULI_MODEL_THREE"
            | "MYPAGE_SHORTCUTS"
            | "MYPAGE_LEFT_FLOATING"
            | "MEMBER_FLOATING_WINDOW"
            | "MEMBER_CENTER_POPUP"
            | "MEMBER_COMMERCIAL_BENEFIT"
            | "BQT_BANNER_AD"
            | "VIP_BANNER"
            | "MEMBER_CUBEBANNER"
            | "VIP_LIMIT_TIME"
            | "UPGRADE_POPUP"
            | "OPS_POPUP"
            | "POPUP_NEW"
            | "NEW_AGREEMENT_SING_POPUP"
    )
}

fn content(item: &Value) -> Option<Cow<'_, Value>> {
    match item.get("content")? {
        Value::String(text) => decode(text.as_bytes())
            .filter(Value::is_object)
            .map(Cow::Owned),
        v @ Value::Object(_) => Some(Cow::Borrowed(v)),
        _ => None,
    }
}

fn own(card: &Value) -> bool {
    let redirect = card.field("redirection");
    let field = if redirect.as_str() == Some("2") || redirect.as_i128() == Some(2) {
        "app_web_url"
    } else {
        "web_url"
    };
    let Some(url) = card.field(field).as_str() else {
        return false;
    };
    let url = url.trim().to_ascii_lowercase();
    let Some((host, _)) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    !url.contains("groupqr")
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && [
            "hzaiguojiang.com",
            "djtaoke.cn",
            "xiaocantech.com",
            "xinyifm.cn",
        ]
        .iter()
        .any(|domain| {
            host.strip_suffix(domain)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
}

fn matches_icon(card: &Value, keyword: &str) -> bool {
    let title = card.field("title_a").as_str().unwrap_or_default().trim();
    let picture = card
        .field("jg_pic_list")
        .as_array()
        .and_then(|a| a.first())
        .and_then(|first| first.field("name").as_str())
        .unwrap_or_default();
    match keyword {
        "自家" | "小蚕" => own(card),
        "淘宝红包" | "闪购红包" | "饿了么红包" | "淘宝闪购红包" => {
            matches!(
                title,
                "闪购红包" | "淘宝红包" | "淘宝闪购红包" | "饿了么红包"
            ) || (title.contains("红包") && picture.contains("淘宝"))
        }
        "淘宝" | "淘宝闪购" | "饿了么" => {
            matches!(title, "闪购红包" | "闪购叠红包")
                || title.contains("淘宝")
                || title.contains("饿了么")
        }
        "猫超" | "天猫" | "天猫超市" => {
            title.contains("猫超") || title.contains("天猫") || picture.contains("天猫")
        }
        "抖音" | "抖音券" | "抖音红包" => title.contains("抖音"),
        _ => title.contains(keyword),
    }
}

fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('%') {
        return Cow::Borrowed(s);
    }
    let mut bytes = s.bytes();
    let mut result = Vec::with_capacity(s.len());
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            let (Some(hi), Some(lo)) = (digit(), digit()) else {
                return Cow::Borrowed(s);
            };
            result.push((hi * 16 + lo) as u8);
        } else {
            result.push(b);
        }
    }
    String::from_utf8(result).map_or(Cow::Borrowed(s), Cow::Owned)
}

enum Icons {
    Hide,
    All,
    Ordered(Vec<String>),
}

pub(super) struct Options {
    hide: bool,
    names: Cow<'static, str>,
    pub(super) skip_launch: bool,
}

impl Options {
    pub(super) fn parse(argument: &str, v14: bool) -> Self {
        let argument = argument.trim();
        let mut hide = true;
        let mut names = Cow::Borrowed("美团红包/淘宝红包/京东红包");
        let mut skip_launch = v14;
        let mut put = |key: &str, value: &str| {
            let value = unescape(value.trim());
            let text = value.trim_matches(['\'', '"']).trim();
            if text.starts_with("{{") {
                return;
            }
            match unescape(key.trim()).as_ref() {
                "kk" | "去掉首页金刚区" if !text.is_empty() => {
                    hide = !matches!(text, "0" | "false")
                }
                "jg" | "金刚区保留" => names = Cow::Owned(text.to_owned()),
                "ks" | "跳过开屏等待" if v14 && !text.is_empty() => {
                    skip_launch = matches!(text, "true" | "1")
                }
                _ => (),
            }
        };
        if argument.contains('=') && !argument.starts_with('[') {
            for (key, value) in argument.split('&').filter_map(|pair| pair.split_once('=')) {
                put(key, value);
            }
        } else {
            let list = argument
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(argument);
            if let Some((first, mut rest)) = list.split_once(',') {
                put("kk", first);
                // Only v14 reserves a final switch. Commas otherwise remain
                // part of the icon list, including in two-field v13 bindings.
                if v14
                    && let Some((labels, last)) = rest.rsplit_once(',')
                    && matches!(
                        last.trim().trim_matches(['\'', '"']),
                        "true" | "false" | "0" | "1"
                    )
                {
                    put("ks", last);
                    rest = labels;
                }
                put("jg", rest);
            } else {
                put("kk", list);
            }
        }
        Self {
            hide,
            names,
            skip_launch,
        }
    }
}

impl Icons {
    fn from_options(options: Options) -> Self {
        if options.hide {
            return Self::Hide;
        }
        let mut keywords = Vec::new();
        for keyword in options
            .names
            .split(|c: char| c.is_whitespace() || "/、，,;；|".contains(c))
            .filter(|s| !s.is_empty())
        {
            if keyword == "全部" || keyword.eq_ignore_ascii_case("all") || keywords.len() >= 64 {
                return Self::All;
            }
            keywords.push(keyword.to_owned());
        }
        Self::Ordered(keywords)
    }

    fn apply(&self, icons: &mut Vec<Value>) -> bool {
        match self {
            Self::Hide => icons.clear(),
            Self::All => return false,
            Self::Ordered(words) if words.is_empty() => {
                let before = icons.len();
                icons.retain(|item| content(item).is_some_and(|c| own(&c)));
                return before != icons.len();
            }
            Self::Ordered(words) => {
                // Decode each nested document once. Stable ordering within
                // a keyword also prevents overlapping aliases from duplicating it.
                let mut buckets = vec![Vec::new(); words.len()];
                for item in icons.drain(..) {
                    if let Some(i) =
                        content(&item).and_then(|c| words.iter().position(|k| matches_icon(&c, k)))
                    {
                        buckets[i].push(item);
                    }
                }
                for mut item in buckets.into_iter().flatten() {
                    set(&mut item, "rank_id", (icons.len() as u64).into());
                    icons.push(item);
                }
            }
        }
        true
    }
}

fn skin(first: Option<&Value>, resource_id: &Value) -> Option<Value> {
    let mut skin = json!({"operational_theme":1,"hotspots":"1","redirection":1,"redirection1":1,"try_meituan_union":false,"try_meituan_union1":false});
    let fields = skin.as_object_mut()?;
    if let Some(Value::Object(original)) = first.and_then(content).map(Cow::into_owned) {
        fields.extend(original);
    }
    for key in ["titlebar_color", "mini_head_color", "search_button_color"] {
        fields.insert(key.into(), "#ff1633".into());
    }
    for key in ["app_head_image_d", "h5_head_image", "mini_head_image"] {
        fields.insert(key.into(), HEADER.into());
        fields.insert(format!("{key}_list"), json!([{"name":"head.gif","url":HEADER,"type":"image","id":1,"videoImg":"","width":750,"height":150}]));
        fields.insert(format!("{key}_size"), json!({"width":750,"height":150}));
    }
    fields.insert("app_newuser_videocover_list".into(), json!([]));
    fields.insert("video_url".into(), "".into());
    for key in [
        "web_url",
        "app_web_url",
        "applet_web_url",
        "wx_app_id",
        "wx_gh_id",
        "app_app_id",
        "app_gh_id",
        "applet_app_id",
        "applet_gh_id",
    ] {
        fields.insert(key.into(), "".into());
        fields.insert(format!("{key}1"), "".into());
    }
    for key in [
        "jump_type",
        "app_jump_type",
        "applet_jump_type",
        "activity_id",
    ] {
        fields.insert(key.into(), Value::Null);
        fields.insert(format!("{key}1"), Value::Null);
    }
    let mut item = json!({"rank_id":0,"resource_id":resource_id,"placement_id":0,"ab_id":0,"resource_slug":"INTEGRATEHOME_THEMESKIN","need_report":false,"tracing":"","report_actions":null});
    if let Some(Value::Object(fields)) = first {
        item.as_object_mut()?.extend(fields.clone());
    }
    set(
        &mut item,
        "content",
        nextjson::to_string(&skin).ok()?.into(),
    );
    Some(item)
}

pub(super) fn edit(doc: &mut Value, parse: impl Fn() -> Options) -> bool {
    let mut options = None;
    let mut changed = false;
    let mut skins = 0;
    for resource in rows(doc, &["resources"]).into_iter().flatten() {
        let Some(slug) = resource.field("resource_slug").as_str() else {
            continue;
        };
        if slug == "INTEGRATEHOME_THEMESKIN" {
            let Some(items) = resource.field("value").as_array() else {
                continue;
            };
            // A small empty entry can expand to a full theme. Bound amplification.
            if skins >= 4 {
                continue;
            }
            skins += 1;
            if let Some(item) = skin(
                items.first(),
                resource.get("resource_id").unwrap_or(&0.into()),
            ) {
                changed |= set(resource, "value", Value::Array(vec![item]));
            }
            continue;
        }
        let drop = hidden(slug);
        if !drop && !matches!(slug, "HOME_TAB" | "XC_JG" | "SIGNUP_AD_A") {
            continue;
        }
        let slug = slug.to_owned();
        let Some(items) = rows(resource, &["value"]).filter(|list| !list.is_empty()) else {
            continue;
        };
        match slug.as_str() {
            "HOME_TAB" => {
                let mut keep = items
                    .iter()
                    .map(|item| {
                        content(item).is_none_or(|c| {
                            let tab = c.field("tab_type");
                            tab.as_i128() == Some(1) || tab.as_str() == Some("1")
                        })
                    })
                    .collect::<Vec<_>>();
                if keep.contains(&true) && keep.contains(&false) {
                    let mut flags = keep.drain(..);
                    items.retain(|_| flags.next().unwrap_or(true));
                    changed = true;
                }
            }
            "XC_JG" => {
                changed |= options
                    .get_or_insert_with(|| Icons::from_options(parse()))
                    .apply(items)
            }
            "SIGNUP_AD_A" => {
                for item in items {
                    if let Some(mut data) = content(item).map(Cow::into_owned)
                        && set(&mut data, "native_ad_open", 2.into())
                        && let Ok(text) = nextjson::to_string(&data)
                    {
                        changed |= set(item, "content", text.into());
                    }
                }
            }
            _ => {
                items.clear();
                changed = true;
            }
        }
    }
    changed
}
