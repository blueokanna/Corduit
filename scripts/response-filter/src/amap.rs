use super::{Changes, Field, Value, at, decode, rows};

// Loon declares a request script for the same reply as Surge's Map Local.
pub(super) fn splash(path: &str) -> Option<Vec<u8>> {
    if path != "/ws/valueadded/alimama/splash_screen" {
        return Some(br#"{"action":"forward"}"#.to_vec());
    }
    super::json_reply(
        200,
        r#"{"result":"false","code":"7","message":"Not found.","version":"1.0","data":{}}"#,
    )
}

fn prune(list: &mut Vec<Value>, keep: impl FnMut(&Value) -> bool) -> bool {
    let count = list.len();
    list.retain(keep);
    list.len() != count
}

fn clear(value: &mut Value, path: &[&str]) -> bool {
    let Some(list) = rows(value, path) else {
        return false;
    };
    let changed = !list.is_empty();
    list.clear();
    changed
}

fn taxi_home(data: &mut Value) -> bool {
    let Some(banners) = at(data, &["banner", "data"]) else {
        return false;
    };
    let Some(list) = rows(banners, &["banner"]) else {
        return false;
    };
    let mut changed = prune(list, |v| v.field("banner_type").as_str() == Some("vip"));
    for slot in ["first", "second", "third"] {
        if let Some(entries) = rows(banners, &["config", slot]) {
            changed |= prune(entries, |v| v.as_str() == Some("vip"));
        }
    }
    changed
}

fn taxi_content(data: &mut Value) -> bool {
    let Some(cards) = data.get_mut("lubanData").filter(|v| v.is_object()) else {
        return false;
    };
    let mut changed = false;
    for key in ["skin", "beforeOrderPopup", "benefitsCard"] {
        if let Some(value) = cards.get_mut(key).filter(|v| !v.is_null()) {
            *value = Value::Null;
            changed = true;
        }
    }
    for key in ["popup", "banner"] {
        changed |= clear(cards, &[key, "dataList"]);
    }
    changed |= clear(data, &["matrixData", "c3DiversionCard", "dataList"]);
    changed
}

fn profile(list: &mut Vec<Value>) -> bool {
    const TASK: &str = "MineMemberRecommendTaskCard";
    let cut = list
        .iter()
        .filter_map(|card| {
            let name = card
                .field("dataType")
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| card.field("dataKey").as_str())?;
            name.starts_with(TASK)
                .then(|| card.field("weight").as_f64())
                .flatten()
        })
        .reduce(f64::max);
    prune(list, |card| {
        if card.is_null()
            || card.as_bool() == Some(false)
            || card.as_f64() == Some(0.)
            || card.as_str() == Some("")
        {
            return false;
        }
        if let (Some(limit), Some(weight)) = (cut, card.field("weight").as_f64())
            && weight <= limit
        {
            return false;
        }
        !["dataType", "dataKey"].iter().any(|&key| {
            card.field(key).as_str().is_some_and(|s| {
                [
                    TASK,
                    "UserCircleCard",
                    "PopularActivitiesCard",
                    "ContentCenterFeedCard",
                ]
                .iter()
                .any(|prefix| s.starts_with(prefix))
            })
        })
    })
}

pub(super) fn edit(path: &str, json: &mut Value) -> bool {
    let Some(data) = json.get_mut("data") else {
        return false;
    };
    match path {
        "/ws/promotion-web/resource/home" => taxi_home(data),
        "/ws/promotion-web/resource" => {
            let mut changed = clear(data, &["popup", "popup_list"]);
            if let Some(list) = rows(data, &["popup", "dataList"]) {
                for item in list {
                    changed |= clear(item, &["protocol", "popup_list"]);
                }
            }
            changed
        }
        "/ws/boss/car/order/content_info" => taxi_content(data),
        "/ws/shield/dsp/profile/index/nodefaasv3" => rows(data, &["cardList"]).is_some_and(profile),
        "/ws/faas/amap-navigation/main-page-aiqs" => {
            rows(data, &["mapBizList"]).is_some_and(|list| {
                prune(list, |v| {
                    !matches!(
                        v.field("dataKey").as_str(),
                        Some(
                            "FootPrintNewCityDialog"
                                | "PoiRecommendVirtualCard"
                                | "PersonalRecommendVirtualCard"
                                | "UserAssetsVirtualCard"
                        )
                    )
                })
            })
        }
        "/ws/faas/amap-navigation/main-page-assets" => {
            rows(data, &["pull3", "msgs"]).is_some_and(|list| {
                prune(list, |v| {
                    !v.field("id").as_str().is_some_and(|s| s.contains(":LBA:"))
                        && v.field("is_ad").as_str() != Some("1")
                        && v.field("is_ad").as_f64() != Some(1.0)
                })
            })
        }
        _ => false,
    }
}

fn is_spot(value: &Value) -> bool {
    fn marker(s: &str) -> bool {
        matches!(s, "freqSpot" | "scrollButton")
    }
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| marker(key) || is_spot(value)),
        Value::Array(list) => list.iter().any(is_spot),
        Value::String(s) => marker(s),
        _ => false,
    }
}

fn drop_card(event: &Value, seen_spot: &mut bool) -> bool {
    let data = event.field("component").field("data");
    if data.field("module_type").as_str() == Some("qs_feeds")
        || ["sub_type", "module_type"].iter().any(|&k| {
            matches!(
                data.field(k).as_str(),
                Some("c2_default" | "double_feed" | "content_center_feed")
            )
        })
    {
        return true;
    }
    let mut nest = false;
    let mut spot = false;
    let mut inspect = |m: &Value| match m.field("card_id").as_str() {
        Some("WaterfallContainer" | "C2TaxiBizContainer") => true,
        Some("NestCard") => {
            nest = true;
            spot |= is_spot(m);
            false
        }
        _ => false,
    };
    let ad = match data.field("data").field("modules") {
        Value::Object(map) => map.values().any(&mut inspect),
        Value::Array(list) => list.iter().any(&mut inspect),
        _ => false,
    };
    if ad || (nest && (!spot || *seen_spot)) {
        return true;
    }
    *seen_spot |= spot;
    false
}

fn field(text: &str, key: &str, value: &str) -> bool {
    text.match_indices(key).any(|(i, _)| {
        text[i + key.len()..]
            .trim_start()
            .strip_prefix(':')
            .is_some_and(|s| s.trim_start().starts_with(value))
    })
}

fn has_cards(text: &str) -> bool {
    text.contains("\"NestCard\"") || field(text, "\"card_id\"", "\"QSLocalCardContainer\"")
}

/// Keep non-data lines, malformed events and untouched blocks byte-for-byte.
/// The source stream uses LF pairs and only the first data line in each block.
pub(super) fn stream(body: &str, state: Option<&Value>, out: &mut Changes) {
    if field(body, "\"code\"", "\"60001\"")
        && !has_cards(body)
        && body.encode_utf16().take(20_000).count() < 20_000
    {
        out.body = state
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());
        return;
    }
    let mut seen_spot = false;
    let mut changed = false;
    let mut kept = 0;
    let mut result = String::with_capacity(body.len());
    for block in body.split("\n\n") {
        let mut data = block
            .split('\n')
            .find_map(|line| line.strip_prefix("data: "))
            .and_then(|s| Some((s, decode(s.as_bytes())?)));
        if let Some((_, event)) = &data
            && drop_card(event, &mut seen_spot)
        {
            changed = true;
            continue;
        }
        if kept != 0 {
            result.push_str("\n\n");
        }
        kept += 1;
        if let Some((raw, event)) = &mut data
            && event
                .as_object_mut()
                .and_then(|map| map.remove("next_page_num"))
                .is_some()
            && let Ok(encoded) = nextjson::to_string(event)
        {
            let start = raw.as_ptr().addr() - block.as_ptr().addr();
            result.push_str(&block[..start]);
            result.push_str(&encoded);
            result.push_str(&block[start + raw.len()..]);
            changed = true;
        } else {
            result.push_str(block);
        }
    }
    if state.is_some() && has_cards(&result) {
        out.save(&result);
    }
    if changed {
        out.body = Some(result.into_bytes());
    }
}
