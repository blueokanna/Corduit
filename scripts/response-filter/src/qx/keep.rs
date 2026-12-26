//! keepStyle V1.0.33, restricted to the three declarations in qx-276.
use super::{Editor, Field, Response, Value, data, versioned};
use std::borrow::Cow;

const HOME: &str = r#"[{"type":"homeRecommend","order":1,"name":"推荐","schema":"keep://homepage/homeRecommend","showInFewDays":7,"reverseSwitch":false,"default":true},{"type":"homePrime","order":2,"name":"会员","schema":"keep://coursepage/homePrime","showInFewDays":7,"reverseSwitch":false,"default":false}]"#;

fn profile(doc: &mut Editor<'_>) -> Option<()> {
    let (mut floating, mut member) = (false, false);
    let mut remove = None;
    doc.json.begin_object().ok()?;
    let mut previous = None;
    let mut start = doc.pos();
    while let Some(key) = doc.json.object_key().ok()? {
        let omit = match key.as_ref() {
            "floatingInfo" if !floating => {
                floating = true;
                doc.replace("{}")?;
                false
            }
            "memberInfo" if !member => {
                member = true;
                doc.truthy()?
            }
            "floatingInfo" | "memberInfo" => return None,
            _ => {
                doc.skip()?;
                false
            }
        };
        let end = doc.pos();
        let more = doc.json.object_entry_sep().ok()?;
        if omit {
            let with_comma = previous.map_or(start..doc.pos(), |p| p..end);
            remove = Some((start..end, with_comma));
        }
        previous = Some(end);
        start = doc.pos();
        if !more {
            break;
        }
    }
    doc.json.end_object().ok()?;
    match (floating, remove) {
        (true, Some((_, range))) => doc.write(range, Cow::Borrowed(b"")),
        (false, Some((range, _))) => doc.write(range, Cow::Borrowed(br#""floatingInfo":{}"#)),
        (false, None) => doc.append("floatingInfo", "{}"),
        _ => Some(()),
    }
}

fn selected(doc: &mut Editor<'_>, tabs: bool) -> Option<bool> {
    let mut retain = !tabs;
    doc.object(&[if tabs { "tabType" } else { "code" }], |doc, _| {
        if doc.token()? != b'"' {
            return doc.skip();
        }
        let value = doc.string()?;
        retain = if tabs {
            matches!(value.as_ref(), "home" | "dynamic_sports" | "personal")
        } else {
            !matches!(value.as_ref(), "homepageCommonContainer" | "homepageLive")
        };
        Some(())
    })?;
    Some(retain)
}

fn config(doc: &mut Editor<'_>) -> Option<()> {
    let seen = doc.object(&["bottomBarControl", "homeTabs"], |doc, key| {
        if key == "homeTabs" {
            return doc.replace(HOME);
        }
        let fields = doc.object(&["tabs", "defaultTab"], |doc, key| match key {
            "tabs" => doc.values(|doc| selected(doc, true)),
            _ => doc.replace(r#""home""#),
        })?;
        if fields & 1 == 0 {
            return None;
        }
        if fields & 2 == 0 {
            doc.append("defaultTab", r#""home""#)?;
        }
        Some(())
    })?;
    if seen & 1 == 0 {
        return None;
    }
    if seen & 2 == 0 {
        doc.append("homeTabs", HOME)?;
    }
    Some(())
}

pub(super) fn response(path: &str, input: &Value, body: &[u8]) -> Option<Response> {
    let mut doc = Editor::new(body);
    match path {
        "/twins/v4/feed/course" => data(&mut doc, |doc| {
            doc.member("modules", |doc| doc.values(|doc| selected(doc, false)))
        })?,
        "/config/v3/basic" => data(&mut doc, config)?,
        _ if versioned(path, "/athena/v", "/people/my")
            && !input.field("has_query").as_bool()? =>
        {
            data(&mut doc, profile)?
        }
        _ => return None,
    }
    doc.finish()
}
