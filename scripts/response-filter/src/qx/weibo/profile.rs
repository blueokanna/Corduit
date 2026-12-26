//! Personal feeds, profile navigation and post-detail recommendations.
use super::{Editor, Page, equals, nested, serialized_has, status};
use std::borrow::Cow;

pub(super) fn timeline(doc: &mut Editor<'_>, page: Page) -> Option<()> {
    doc.array(|doc, _| {
        let (mut keep, mut group, mut top, mut suggested) = (true, false, false, false);
        doc.object(&["category", "data", "items"], |doc, key| {
            match key {
                "category" => group = equals(doc, &["group"])?,
                "data" if doc.token()? == b'{' => keep = status(doc, page)?,
                "items" if doc.token()? == b'[' => {
                    let start = doc.pos();
                    doc.array(|doc, i| {
                        if i == 0 && page == Page::Profile {
                            suggested = nested(doc, &["data", "desc"], "可能感兴趣的人")?;
                        } else {
                            doc.skip()?;
                        }
                        Some(true)
                    })?;
                    top = serialized_has(&doc.input[start..doc.pos()], "profile_top")?;
                }
                _ => doc.skip()?,
            }
            Some(())
        })?;
        Some(keep && (!group || top && !suggested))
    })?;
    Some(())
}

fn topic_group(doc: &mut Editor<'_>) -> Option<bool> {
    let mut search = false;
    let mut title = false;
    doc.array(|row, index| {
        let mut keep = false;
        row.object(&["category", "data"], |doc, key| {
            if key == "category" {
                if !search {
                    keep = equals(doc, &["feed", "card"])?;
                } else {
                    doc.skip()?;
                }
            } else if (index == 0 || search) && doc.token()? == b'{' {
                let mut hotwords = None;
                let mut selected = false;
                doc.object(&["itemid", "card_type", "hotwords"], |doc, key| {
                    match key {
                        "itemid" if doc.token()? == b'"' => {
                            let id = doc.string()?;
                            if index == 0 {
                                search = id.contains("search_input");
                                title = !search && id.contains("top_title");
                            }
                            selected |= id.contains("mine_topics") || id.contains("search_input");
                        }
                        "card_type" if doc.token()? == b'"' => selected |= equals(doc, &["202"])?,
                        "card_type" => selected |= doc.json_number()? == Some(202),
                        "hotwords" if index == 0 => hotwords = Some(doc.span()?),
                        _ => doc.skip()?,
                    }
                    Some(())
                })?;
                if search {
                    keep = selected;
                    if index == 0 {
                        const HOTWORDS: &str = r#"[{"word":"搜索超话","tip":""}]"#;
                        match hotwords {
                            Some(span) => doc.write(span, Cow::Borrowed(HOTWORDS.as_bytes()))?,
                            None => doc.append("hotwords", HOTWORDS)?,
                        }
                    }
                }
            } else {
                doc.skip()?;
            }
            Some(())
        })?;
        Some(keep)
    })?;
    Some(!title)
}

pub(super) fn topics(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        // The category can appear after the nested items it selects.
        let start = doc.json.save();
        let mut kind = None;
        doc.object(&["category"], |doc, _| {
            if doc.token()? == b'"' {
                kind = Some(doc.string()?);
            } else {
                doc.skip()?;
            }
            Some(())
        })?;
        doc.json.restore(start);
        let mut keep = true;
        match kind.as_deref() {
            Some("group") => doc.member("items", |doc| {
                keep = topic_group(doc)?;
                Some(())
            })?,
            kind => {
                doc.object(&["data"], |doc, _| {
                    if doc.token()? != b'{' {
                        return doc.skip();
                    }
                    if kind == Some("feed") {
                        keep = status(doc, Page::SuperTopic)?;
                    } else {
                        doc.object(&["card_type"], |doc, _| {
                            keep = !matches!(doc.json_number()?, Some(200 | 202));
                            Some(())
                        })?;
                    }
                    Some(())
                })?;
            }
        }
        Some(keep)
    })?;
    Some(())
}

fn follow_order(doc: &mut Editor<'_>) -> Option<()> {
    let mut found = false;
    doc.array(|doc, _| {
        if found {
            return doc.skip().map(|_| true);
        }
        let mark = doc.json.save();
        found = nested(doc, &["itemId"], "mainnums_friends")?;
        if !found {
            return Some(true);
        }
        doc.json.restore(mark);
        doc.object(&["click"], |doc, _| {
            doc.object(&["modules"], |doc, _| {
                doc.array(|doc, i| {
                    if i != 0 {
                        return doc.skip().map(|_| true);
                    }
                    doc.object(&["scheme"], |doc, _| {
                        let start = doc.pos();
                        let scheme = doc.string()?;
                        if scheme.contains("231093_-_selfrecomm") {
                            let updated =
                                scheme.replacen("231093_-_selfrecomm", "231093_-_selffollowed", 1);
                            doc.write(
                                start..doc.pos(),
                                Cow::Owned(nextjson::to_vec(&updated).ok()?),
                            )?;
                        }
                        Some(())
                    })?;
                    Some(true)
                })?;
                Some(())
            })?;
            Some(())
        })?;
        Some(true)
    })?;
    Some(())
}

fn null_if_set(doc: &mut Editor<'_>) -> Option<()> {
    let start = doc.pos();
    if doc.truthy()? {
        doc.write(start..doc.pos(), Cow::Borrowed(b"null"))?;
    }
    Some(())
}

pub(super) fn home(doc: &mut Editor<'_>) -> Option<()> {
    let mut known = false;
    doc.array(|doc, _| {
        let mark = doc.json.save();
        let mut id = None;
        let mut grid = false;
        doc.object(&["itemId", "type"], |doc, key| {
            if key == "itemId" {
                id = Some(doc.string()?);
            } else {
                grid = equals(doc, &["grid"])?;
            }
            Some(())
        })?;
        match id.as_deref() {
            Some("profileme_mine") => {
                doc.json.restore(mark);
                doc.object(&["header", "items"], |doc, key| match key {
                    "header" if doc.token()? == b'{' => doc.retain_fields(|doc, key| match key {
                        "vipIcon" => Some(!doc.truthy()?),
                        "vipView" => null_if_set(doc).map(|_| true),
                        _ => doc.skip().map(|_| true),
                    }),
                    "items" if doc.token()? == b'[' => follow_order(doc),
                    _ => doc.skip(),
                })?;
            }
            Some("100505_-_top8") => (),
            Some("100505_-_newcreator") if grid => (),
            Some("100505_-_chaohua" | "100505_-_manage" | "100505_-_recentlyuser") => {
                doc.json.restore(mark);
                doc.object(&["images"], |doc, _| {
                    if doc.token()? != b'[' {
                        return doc.skip();
                    }
                    doc.array(|doc, _| {
                        let mut keep = false;
                        doc.object(&["itemId"], |doc, _| {
                            keep = equals(doc, &["100505_-_chaohua", "100505_-_recentlyuser"])?;
                            Some(())
                        })?;
                        Some(keep)
                    })?;
                    Some(())
                })?;
            }
            _ => return Some(false),
        }
        known = true;
        Some(true)
    })?;
    // A new, unknown layout must not turn into an empty profile.
    known.then_some(())
}

fn trend(doc: &mut Editor<'_>) -> Option<bool> {
    let mut remove = false;
    doc.object(&["titles", "extra_struct"], |doc, key| {
        if doc.token()? != b'{' {
            return doc.skip();
        }
        if key == "titles" {
            doc.object(&["title"], |doc, _| {
                remove |= equals(doc, &["相关推荐", "博主好物种草"])?;
                Some(())
            })?;
        } else {
            doc.object(&["extBtnInfo"], |doc, _| {
                if doc.token()? != b'{' {
                    return doc.skip();
                }
                doc.object(&["btn_picurl"], |doc, _| {
                    if doc.token()? != b'"' {
                        return doc.skip();
                    }
                    remove |= doc.string()?.contains("timeline_icon_ad_delete");
                    Some(())
                })?;
                Some(())
            })?;
        }
        Some(())
    })?;
    Some(!remove)
}

fn menus(doc: &mut Editor<'_>) -> Option<()> {
    // Preserve unrecognized actions and all wire numbers when moving Copy URL
    // to the front. The reference prepends each copy action in turn.
    let start = doc.pos();
    let mut first = Vec::new();
    let mut rest = Vec::new();
    let mut changed = false;
    doc.array(|doc, i| {
        let begin = doc.pos();
        let mut kind = None;
        doc.object(&["type"], |doc, _| {
            if doc.token()? == b'"' {
                kind = Some(doc.string()?);
            } else {
                doc.skip()?;
            }
            Some(())
        })?;
        let entry = doc.input[begin..doc.pos()].trim_ascii();
        match kind.as_deref() {
            Some(
                "creator_task"
                | "mblog_menus_custom"
                | "mblog_menus_avatar_widget"
                | "mblog_menus_card_bg"
                | "mblog_menus_novelty",
            ) => changed = true,
            Some("mblog_menus_copy_url") => {
                first.push(entry);
                changed |= i != 0;
            }
            _ => rest.push(entry),
        }
        Some(true)
    })?;
    if changed {
        let mut bytes = Vec::with_capacity(doc.pos() - start);
        bytes.push(b'[');
        for entry in first.into_iter().rev().chain(rest) {
            if bytes.len() > 1 {
                bytes.push(b',');
            }
            bytes.extend_from_slice(entry);
        }
        bytes.push(b']');
        doc.write(start..doc.pos(), Cow::Owned(bytes))?;
    }
    Some(())
}

pub(super) fn extend(doc: &mut Editor<'_>, key: &str, payload: &mut bool) -> Option<bool> {
    let keep = match key {
        "trend" if doc.token()? == b'{' => trend(doc)?,
        "follow_data" | "reward_info" | "page_alerts" => null_if_set(doc).map(|_| true)?,
        "head_cards" => !doc.truthy()?,
        "custom_action_list" if doc.token()? == b'[' => menus(doc).map(|_| true)?,
        _ => return doc.skip().map(|_| true),
    };
    *payload = true;
    Some(keep)
}
