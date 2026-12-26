//! The old QX Xiaohongshu script and the Surge/Loon script use different
//! ad flags, splash timestamp types and configuration fields.
use super::{Editor, payload, status};
use std::borrow::Cow;

fn group(doc: &mut Editor<'_>) -> Option<()> {
    const KEYS: [&str; 2] = ["start_time", "end_time"];
    const TIMES: [&str; 2] = [r#""2208963661""#, r#""2209050061""#];
    let seen = doc.object(&[KEYS[0], KEYS[1], "ads"], |doc, key| match key {
        "ads" if doc.token()? == b'[' => {
            doc.array(|doc, _| doc.assign(KEYS, TIMES).map(|_| true))?;
            Some(())
        }
        "ads" => (!doc.truthy()?).then_some(()),
        _ => doc.replace(TIMES[usize::from(key == KEYS[1])]),
    })?;
    doc.append_missing(&KEYS, &TIMES, seen)
}

pub(super) fn redbook(doc: &mut Editor<'_>, path: &str, query: bool) -> Option<()> {
    let (version, route) = path.strip_prefix("/api/sns/v")?.split_once('/')?;
    if version.len() != 1 || !version.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    match route {
        "homefeed" if query => payload(doc, "data", |doc| {
            doc.values(|doc| {
                let mut keep = true;
                doc.object(&["is_ads"], |doc, _| {
                    keep = !doc.truthy()?;
                    Some(())
                })?;
                Some(keep)
            })
        }),
        "system_service/config" if query => payload(doc, "data", |doc| {
            doc.retain_fields(|doc, key| {
                doc.skip()?;
                Some(!matches!(key, "store" | "splash" | "loading_img"))
            })
        }),
        "system_service/splash_config" => payload(doc, "data", |doc| {
            doc.member("ads_groups", |doc| {
                doc.array(|doc, _| group(doc).map(|_| true))?;
                Some(())
            })
        }),
        _ => None,
    }
}

fn replies(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let mut keep = false;
        doc.object(&["id"], |doc, _| {
            keep = doc.truthy()?;
            Some(())
        })?;
        Some(keep)
    })?;
    Some(())
}

fn detail(doc: &mut Editor<'_>) -> Option<()> {
    doc.object(
        &[
            "hotReplyRows",
            "topReplyRows",
            "include_goods_ids",
            "include_goods",
            "detailSponsorCard",
        ],
        |doc, key| {
            if matches!(key, "hotReplyRows" | "topReplyRows") {
                return if doc.token()? == b'[' {
                    replies(doc)
                } else {
                    doc.skip()
                };
            }
            let start = doc.pos();
            if doc.truthy()? {
                doc.write(start..doc.pos(), Cow::Borrowed(b"[]"))?;
            }
            Some(())
        },
    )?;
    Some(())
}

fn list(doc: &mut Editor<'_>, home: bool) -> Option<()> {
    doc.array(|doc, _| {
        let mut keep = true;
        doc.object(&["entityTemplate", "entityId", "title"], |doc, key| {
            let omit = match key {
                "entityTemplate" if doc.token()? == b'"' => match doc.string()?.as_ref() {
                    "sponsorCard" => true,
                    "iconButtonGridCard" | "iconLargeScrollCard" => !home,
                    _ => false,
                },
                "entityId" if home => {
                    let id = if doc.token()? == b'"' {
                        doc.string()?.trim().parse().ok()
                    } else {
                        doc.json_number()?
                    };
                    matches!(id, Some(8639 | 29349 | 33006 | 32557))
                }
                "title" if doc.token()? == b'"' => {
                    let title = doc.string()?;
                    if home {
                        title.contains("值得买") || title.contains("红包")
                    } else {
                        title.contains("流量") || title.contains("精选配件")
                    }
                }
                _ => return doc.skip(),
            };
            keep &= !omit;
            Some(())
        })?;
        Some(keep)
    })?;
    Some(())
}

pub(super) fn coolapk(doc: &mut Editor<'_>, path: &str) -> Option<()> {
    let edit: fn(&mut Editor<'_>) -> Option<()> = match path {
        "/v6/feed/replyList" => replies,
        "/v6/feed/detail" => detail,
        "/v6/main/indexV8" => |doc| list(doc, true),
        "/v6/dataList" => |doc| list(doc, false),
        _ => return None,
    };
    doc.object(
        &[
            "data",
            "status",
            "success",
            "ok",
            "error",
            "code",
            "errorCode",
            "error_code",
        ],
        |doc, key| match key {
            "data" => edit(doc),
            "status" => matches!(
                doc.raw()?,
                b"0" | b"1" | b"200" | b"\"0\"" | b"\"1\"" | b"\"200\""
            )
            .then_some(()),
            _ => status(doc, key),
        },
    )?;
    Some(())
}
