use super::{
    Field, Preferences, Value, at, clear_list, contains_any, json, retain, rows, set, text, truthy,
};

fn title(tab: &Value) -> &str {
    let info = tab.field("showInfo");
    ["title", "text", "name"]
        .into_iter()
        .map(|key| text(info, key).trim())
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

fn selected(v: &Value) -> bool {
    let field = v.field("tabSelected");
    field.as_str() == Some("true") || field.as_bool() == Some(true)
}

fn home(tab: &Value) -> bool {
    text(tab, "bizCode") == "home" || title(tab) == "推荐"
}

fn filter_tabs(list: &mut Vec<Value>, head: bool, prefs: &Preferences<'_>) {
    if list.is_empty() {
        return;
    }
    let allowed = |tab: &Value| {
        let code = text(tab, "bizCode");
        let label = title(tab);
        if head {
            let id = tab.field("circleId");
            if code == "main"
                || id.as_i128() == Some(100)
                || id.as_str() == Some("100")
                || label == "首页"
            {
                true
            } else if code == "market" || label == "集市" {
                prefs.market
            } else if code == "IDLE_CIRCLE" || label == "圈子" {
                prefs.circle
            } else {
                prefs.recycle && (code == "recycle" || label == "回收")
            }
        } else {
            code == "home" || prefs.tabs.contains(&code) || prefs.tabs.contains(&label)
        }
    };
    // Never leave an initially populated navigation bar empty.
    if list.iter().any(allowed) {
        list.retain(allowed);
    } else {
        list.truncate(1);
    }
    if head {
        for tab in list.iter_mut() {
            if let Some(info) = tab.get_mut("showInfo") {
                set(info, "showDot", "false".into());
                if info.field("rightTagImage").is_object() {
                    set(
                        info,
                        "rightTagImage",
                        json!({"lightUrl":"","selectUrl":"","url":""}),
                    );
                }
            }
        }
    }
    if !list.iter().any(selected) {
        if head {
            set(&mut list[0], "tabSelected", "true".into());
        } else {
            let index = list.iter().position(home).unwrap_or(0);
            for (i, tab) in list.iter_mut().enumerate() {
                set(
                    tab,
                    "tabSelected",
                    if i == index { "true" } else { "false" }.into(),
                );
            }
        }
    }
}

pub(super) fn tabs(data: &mut Value, prefs: &Preferences<'_>) -> bool {
    let mut changed = false;
    for nested in [false, true] {
        let Some(page) = (if nested {
            data.get_mut("next")
        } else {
            Some(&mut *data)
        }) else {
            continue;
        };
        if let Some(head) = rows(page, &["headList"]).filter(|list| !list.is_empty()) {
            filter_tabs(head, true, prefs);
            changed = true;
        }
        if let Some(circles) = rows(page, &["circleList"]).filter(|list| !list.is_empty()) {
            filter_tabs(circles, false, prefs);
            changed = true;
            if !nested {
                let tab = circles.iter().find(|v| selected(v)).unwrap_or(&circles[0]);
                let id = tab.field("circleId");
                if let Some(id) = id
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| id.as_i128().map(|i| i.to_string()))
                {
                    set(page, "selectedCircleId", id.into());
                }
            }
        }
    }
    changed
}

fn ad(section: &Value) -> bool {
    let kind = text(section.field("template"), "name").to_ascii_lowercase();
    if contains_any(&kind, &["advertise", "_ad_", "ad_card"]) {
        return true;
    }
    let data = section.field("data");
    [
        text(section, "bizType"),
        text(section, "cardType"),
        text(data, "bizType"),
        text(data, "cardType"),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .is_some_and(|s| matches!(s, "AD" | "ad"))
}

pub(super) fn local(data: &mut Value, _: &Preferences<'_>) -> bool {
    retain(data, &["sections"], |v| !ad(v))
}

pub(super) fn fresh(data: &mut Value, prefs: &Preferences<'_>) -> bool {
    let mut changed = local(data, prefs);
    if prefs.shortcuts {
        changed |= clear_list(data, "homeTopList");
        if truthy(data.field("widgetReturnDO"))
            && let Some(fields) = data.as_object_mut()
        {
            fields.remove("widgetReturnDO");
            changed = true;
        }
    }
    changed
}

pub(super) fn purchases(data: &mut Value, prefs: &Preferences<'_>) -> bool {
    if prefs.profile {
        let mut changed = set(data, "sections", json!([]));
        changed |= set(data, "nextPage", false.into());
        changed |= set(data, "feedsCount", 0.into());
        return changed;
    }
    retain(data, &["sections"], |s| {
        let nested = text(s.field("data"), "bizType");
        let kind = if nested.is_empty() {
            text(s, "bizType")
        } else {
            nested
        };
        !ad(s) && kind != "resell"
    })
}

pub(super) fn profile(data: &mut Value, prefs: &Preferences<'_>) -> bool {
    if !prefs.profile {
        return false;
    }
    let mut changed = retain(data, &["ability"], |v| v.as_str() != Some("feeds"));
    let Some(sections) = rows(data, &["container", "sections"]) else {
        return changed;
    };
    sections.retain_mut(|s| {
        let name = text(s.field("template"), "name");
        let item = s.field("item");
        if name == "my_fy26_recycle"
            || name.is_empty() && (truthy(item.field("card")) || truthy(item.field("coin")))
        {
            changed = true;
            return false;
        }
        if name == "my_fy26_tools"
            && let Some(tools) = rows(s, &["item", "tool", "exContent", "tools"])
        {
            let mut keep = Vec::new();
            let mut add = |tool: Value| {
                if matches!(
                    text(tool.field("exContent"), "title"),
                    "闲鱼小法庭" | "安全中心" | "闲鱼公约" | "客服中心" | "帮助与客服"
                ) {
                    keep.push(tool);
                }
            };
            for entry in tools.drain(..) {
                match entry {
                    Value::Array(group) => group.into_iter().for_each(&mut add),
                    v => add(v),
                }
            }
            tools.push(Value::Array(keep));
            changed = true;
        }
        true
    });
    changed
}

pub(super) fn detail(data: &mut Value, prefs: &Preferences<'_>) -> bool {
    let mut changed = false;
    if let Some(list) = rows(data, &["flowData", "floating", "components"]) {
        list.retain_mut(|component| {
            let Some(items) = rows(component, &["data", "bizItems"]) else {
                return true;
            };
            let before = items.len();
            items.retain(|v| {
                !contains_any(
                    &text(v, "biz").to_ascii_lowercase(),
                    &["ai", "agent", "assistant"],
                )
            });
            changed |= items.len() != before || items.is_empty();
            !items.is_empty()
        });
    }
    if prefs.recommendations
        && let Some(sections) = rows(data, &["flowData", "body", "sections"])
    {
        sections.retain_mut(|section| {
            let Some(items) = at(section, &["components"])
                .and_then(Value::as_array_mut)
                .filter(|a| !a.is_empty())
            else {
                return true;
            };
            let before = items.len();
            items.retain(|v| !text(v, "render").to_ascii_lowercase().contains("recommend"));
            changed |= items.len() != before;
            !items.is_empty()
        });
    }
    changed
}
