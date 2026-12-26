//! Search, channel and card layouts in the archived Weibo API.
use super::{Editor, Page, equals, nested, serialized_has, status};
use std::borrow::Cow;

pub(super) struct Layout {
    page: Page,
    compact: bool,
    search_items: bool,
}

impl Layout {
    pub(super) fn read(body: &[u8], page: Page) -> Option<Self> {
        let mut compact = false;
        let mut search_items = page == Page::Discover;
        if matches!(page, Page::Cards | Page::Trending) {
            // Both discriminators can follow the fields they control.
            let seen = Editor::new(body).object(&["cardlistInfo", "items"], |doc, key| {
                if key == "items" {
                    return doc.skip();
                }
                compact = nested(doc, &["containerid"], "232082type=1")?;
                Some(())
            })?;
            search_items = seen & 2 != 0;
        }
        Some(Self {
            page,
            compact,
            search_items,
        })
    }

    pub(super) fn edit(&self, doc: &mut Editor<'_>, key: &str) -> Option<bool> {
        match (self.page, key) {
            (Page::Cards | Page::Trending, "hotwords") if doc.token()? == b'[' => {
                doc.replace("[]")?
            }
            (Page::Cards | Page::Trending, "cards") => {
                let mut pinned = self.page == Page::Trending;
                doc.array(|row, _| {
                    let keep = card(row, self.compact, pinned)?;
                    if keep {
                        pinned = false;
                    }
                    Some(keep)
                })?;
            }
            (Page::Finder, "channelInfo") => channels(doc)?,
            (Page::Finder, "header") if doc.token()? == b'{' => {
                doc.object(&["data"], |doc, _| {
                    if doc.token()? == b'{' {
                        doc.object(&["items"], |doc, _| results(doc, true))?;
                    } else {
                        doc.skip()?;
                    }
                    Some(())
                })?;
                return Some(false);
            }
            (Page::Finder, _) => return doc.skip().map(|_| false),
            (_, "items") => results(doc, false)?,
            (_, "loadedInfo") if self.search_items && doc.token()? == b'{' => {
                loaded(doc, false)?;
                return Some(false);
            }
            _ => return doc.skip().map(|_| false),
        }
        Some(true)
    }
}

fn contains(doc: &mut Editor<'_>, path: &[&str], words: &[&str]) -> Option<bool> {
    let Some((key, rest)) = path.split_first() else {
        if doc.token()? != b'"' {
            return doc.skip().map(|_| false);
        }
        let text = doc.string()?;
        return Some(words.iter().any(|word| text.contains(word)));
    };
    if doc.token()? != b'{' {
        return doc.skip().map(|_| false);
    }
    let mut matched = false;
    doc.object(&[key], |doc, _| {
        matched = contains(doc, rest, words)?;
        Some(())
    })?;
    Some(matched)
}

fn ad(doc: &mut Editor<'_>) -> Option<bool> {
    if doc.token()? != b'{' {
        return doc.skip().map(|_| false);
    }
    Some(!status(doc, Page::Cards)?)
}

fn group_card(doc: &mut Editor<'_>, pinned: bool) -> Option<bool> {
    let start = doc.pos();
    let mut omit = false;
    doc.object(
        &["card_type", "mblog", "actionlog", "itemid"],
        |doc, key| {
            omit |= match key {
                "card_type" if doc.token()? == b'"' => equals(doc, &["118"])?,
                "card_type" => doc.json_number()? == Some(118),
                "mblog" => ad(doc)?,
                "actionlog" if pinned => contains(doc, &["ext"], &["ads_word"])?,
                "itemid" if pinned => contains(doc, &[], &["t:51", "ads_word"])?,
                _ => return doc.skip(),
            };
            Some(())
        },
    )?;
    Some(!omit && !serialized_has(&doc.input[start..doc.pos()], "res_from:ads")?)
}

fn card(doc: &mut Editor<'_>, compact: bool, pinned: bool) -> Option<bool> {
    if compact {
        let mark = doc.json.save();
        let mut replacement = None;
        doc.object(&["card_type"], |doc, _| {
            replacement = match doc.raw()? {
                b"17" => Some(r#"{"card_type":18}"#),
                b"58" => Some(r#"{"card_type":59}"#),
                b"11" => Some(r#"{"card_type":12}"#),
                b"\"17\"" => Some(r#"{"card_type":"171"}"#),
                b"\"58\"" => Some(r#"{"card_type":"581"}"#),
                b"\"11\"" => Some(r#"{"card_type":"111"}"#),
                _ => None,
            };
            Some(())
        })?;
        doc.json.restore(mark);
        if let Some(value) = replacement {
            return doc.replace(value).map(|_| true);
        }
    }
    let mut kind = None;
    let mut promoted = false;
    let mut grouped = false;
    doc.object(&["mblog", "card_type", "card_group"], |doc, key| {
        match key {
            "card_type" => kind = doc.json_number()?,
            "mblog" => promoted = ad(doc)?,
            _ if doc.token()? == b'[' => {
                grouped = doc.array(|doc, _| group_card(doc, pinned))? != 0
            }
            _ => doc.skip()?,
        }
        Some(())
    })?;
    Some(
        grouped
            || match kind {
                Some(9 | 165) => !promoted,
                Some(1007 | 180) => false,
                _ => true,
            },
    )
}

fn window(doc: &mut Editor<'_>) -> Option<bool> {
    if doc.token()? != b'{' {
        return doc.skip().map(|_| false);
    }
    let mut remove = false;
    doc.object(&["itemid", "card_type", "mblog", "pic"], |doc, key| {
        remove |= match key {
            "itemid" => equals(doc, &["finder_window", "discover_gallery", "more_frame"])?,
            "card_type" if doc.token()? == b'"' => {
                equals(doc, &["208", "236", "247", "217", "101", "19"])?
            }
            "card_type" => matches!(doc.json_number()?, Some(208 | 236 | 247 | 217 | 101 | 19)),
            "mblog" => contains(doc, &["page_info", "actionlog", "source"], &["ad"])?,
            _ => contains(doc, &[], &["ads"])?,
        };
        Some(())
    })?;
    Some(remove)
}

fn group_item(doc: &mut Editor<'_>, header: bool) -> Option<bool> {
    let mut keep = true;
    doc.object(&["data"], |doc, _| {
        if doc.token()? != b'{' {
            return doc.skip();
        }
        let mut single = false;
        let mut col = None;
        doc.object(&["card_type", "content_auth_info", "col"], |doc, key| {
            match key {
                "card_type" => {
                    let kind = doc.json_number()?;
                    single = kind == Some(17);
                    keep &= single || kind == Some(if header { 101 } else { 10 });
                }
                "content_auth_info" if !header => {
                    keep &= !nested(doc, &["content_auth_title"], "广告")?
                }
                "col" => col = Some(doc.span()?),
                _ => doc.skip()?,
            }
            Some(())
        })?;
        if single && keep {
            match col {
                Some(range) => doc.write(range, Cow::Borrowed(b"1"))?,
                None => doc.append("col", "1")?,
            }
        }
        Some(())
    })?;
    Some(keep)
}

fn results(doc: &mut Editor<'_>, header: bool) -> Option<()> {
    doc.array(|doc, _| {
        let mark = doc.json.save();
        let (mut category, mut guess, mut search) = (None, false, false);
        doc.object(&["category", "header", "itemExt"], |doc, key| {
            match key {
                "category" if doc.token()? == b'"' => category = Some(doc.string()?),
                "header" => guess = nested(doc, &["type"], "guess")?,
                "itemExt" => search = nested(doc, &["filterType"], "search")?,
                _ => doc.skip()?,
            }
            Some(())
        })?;
        match category.as_deref() {
            Some("group") if header || !guess || search => {
                doc.json.restore(mark);
                let mut any = false;
                doc.member("items", |doc| {
                    doc.array(|row, _| {
                        let keep = group_item(row, header)?;
                        any |= keep;
                        Some(keep)
                    })?;
                    Some(())
                })?;
                Some(any)
            }
            Some("group") => Some(false),
            _ if header => Some(false),
            Some(kind @ ("card" | "feed")) => {
                doc.json.restore(mark);
                let mut omit = false;
                doc.object(&["data"], |doc, _| {
                    omit = if kind == "card" {
                        window(doc)?
                    } else if doc.token()? == b'{' {
                        !status(doc, Page::Discover)?
                    } else {
                        doc.skip()?;
                        false
                    };
                    Some(())
                })?;
                Some(!omit)
            }
            _ => Some(true),
        }
    })?;
    Some(())
}

fn loaded(doc: &mut Editor<'_>, finder: bool) -> Option<()> {
    let seen = doc.object(&["searchBarContent", "headerBack"], |doc, key| match key {
        "searchBarContent" if !finder => doc.replace("[]"),
        "searchBarContent" if doc.token()? == b'[' => doc.replace("[{}]"),
        "headerBack" if doc.token()? == b'{' => doc.assign(["channelStyleMap"], ["{}"]),
        _ => doc.skip(),
    })?;
    if !finder && seen & 1 == 0 {
        doc.append("searchBarContent", "[]")?;
    }
    Some(())
}

fn channels(doc: &mut Editor<'_>) -> Option<()> {
    let mark = doc.json.save();
    let mut extra = false;
    doc.object(&["moreChannels"], |doc, _| {
        extra = doc.truthy()?;
        Some(())
    })?;
    doc.json.restore(mark);
    let mut channels = false;
    doc.retain_fields(|doc, key| match key {
        "moreChannels" | "channelConfig" if extra => doc.skip().map(|_| false),
        "channels" => {
            channels = true;
            doc.array(|doc, _| {
                let mut keep = false;
                doc.retain_fields(|doc, key| match key {
                    "titleInfoAbsorb" | "titleInfo" | "title" => doc.skip().map(|_| false),
                    "payload" if doc.token()? == b'{' => {
                        keep = true;
                        doc.object(&["items", "loadedInfo"], |doc, key| match key {
                            "items" if doc.token()? == b'[' => doc.replace("[]"),
                            "loadedInfo" if doc.token()? == b'{' => loaded(doc, true),
                            _ => doc.skip(),
                        })?;
                        Some(true)
                    }
                    _ => doc.skip().map(|_| true),
                })?;
                Some(keep)
            })?;
            Some(true)
        }
        _ => doc.skip().map(|_| true),
    })?;
    channels.then_some(())
}
