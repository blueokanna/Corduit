//! Selected qx-0 response scripts. The host checks the full archived URL
//! expression and passes only the approved query discriminator to the guest.
mod feeds;
use super::{CAIXIN, COOLAPK, Editor, FLY, Field, JD, REDBOOK, Response, SF, STARTUP, STAY, Value};
use std::borrow::Cow;

/// The 12306 reference analyzes a request and returns a local response.
/// Never infer a placement from the qx-0 response-body declaration.
pub(crate) fn rail_request(input: &Value) -> Option<Vec<u8>> {
    if input.field("host").as_str()? != "ad.12306.cn"
        || input.field("path").as_str()? != "/ad/ser/getAdList"
        || input.field("method").as_str()? != "POST"
    {
        return None;
    }
    let body = input.field("body").as_str()?.as_bytes();
    if body.len() > crate::MAX_BODY {
        return None;
    }
    let mut doc = Editor::new(body);
    let mut reply = r#"{"code":"00","message":"无广告返回"}"#;
    doc.object(&["placementNo"], |doc, _| {
        if doc.token()? != b'"' { return doc.skip(); }
        reply = match doc.string()?.as_ref() {
            "0007" => r#"{"materialsList":[{"billMaterialsId":"6491","filePath":"ddgksf2013","creativeType":1}],"advertParam":{"skipTime":1},"code":"00"}"#,
            "G0054" => r#"{"code":"00","materialsList":[{}]}"#,
            _ => reply,
        };
        Some(())
    })?;
    doc.json.end().ok()?;
    crate::json_reply(200, reply)
}

fn status(doc: &mut Editor<'_>, key: &str) -> Option<()> {
    match key {
        "success" | "ok" => (doc.raw()? == b"true").then_some(()),
        "error" => (!doc.truthy()?).then_some(()),
        "code" | "errorCode" | "error_code" => matches!(
            doc.raw()?,
            b"0" | b"200" | b"\"0\"" | b"\"200\"" | b"\"0000\"" | b"\"000000\""
        )
        .then_some(()),
        _ => doc.skip(),
    }
}

fn payload(
    doc: &mut Editor<'_>,
    field: &str,
    mut edit: impl FnMut(&mut Editor<'_>) -> Option<()>,
) -> Option<()> {
    doc.object(
        &[
            field,
            "success",
            "ok",
            "error",
            "code",
            "errorCode",
            "error_code",
        ],
        |doc, key| {
            if key == field {
                edit(doc)
            } else {
                status(doc, key)
            }
        },
    )?;
    Some(())
}

fn caixin(doc: &mut Editor<'_>, root: bool) -> Option<()> {
    match doc.token()? {
        b'[' => {
            doc.array(|doc, _| {
                caixin(doc, false)?;
                Some(true)
            })?;
            Some(())
        }
        b'{' => doc.retain_fields(|doc, key| {
            let compact = doc.input[..doc.pos()].ends_with(b"\":");
            match key {
                "sday" | "eday" if compact && doc.token()? == b'"' => {
                    doc.replace(if key == "sday" {
                        r#""2029-12-01 00:00:00""#
                    } else {
                        r#""2029-12-30 00:00:00""#
                    })?;
                }
                "intval" if compact => {
                    let range = doc.span()?;
                    // Replacing the first digit of a longer number can yield
                    // an invalid JSON numeral such as 02. Only edit one digit.
                    if matches!(doc.input[range.clone()], [b'1'..=b'9']) {
                        doc.write(range, Cow::Borrowed(b"0"))?;
                    }
                }
                "code" | "ok" | "success" | "error" | "errorCode" | "error_code" if root => {
                    status(doc, key)?
                }
                _ => caixin(doc, false)?,
            }
            Some(true)
        }),
        _ => doc.skip(),
    }
}

fn jd(doc: &mut Editor<'_>, function: &str) -> Option<()> {
    match function {
        "hotWords" => {
            let mut found = [false; 2];
            doc.retain_fields(|doc, key| {
                match key {
                    "hotwords" | "tabs" => {
                        found[usize::from(key == "tabs")] = true;
                        doc.replace("{}")?;
                    }
                    _ => status(doc, key)?,
                }
                Some(key != "abver")
            })?;
            match found {
                [false, false] => None,
                [true, false] => doc.append("tabs", "{}"),
                [false, true] => doc.append("hotwords", "{}"),
                [true, true] => Some(()),
            }
        }
        "hotSearchTerms" => {
            let seen = doc.object(
                &[
                    "topData",
                    "data",
                    "code",
                    "ok",
                    "success",
                    "error",
                    "errorCode",
                    "error_code",
                ],
                |doc, key| match key {
                    "topData" => doc.assign(["data"], ["{}"]),
                    "data" => doc.replace("{}"),
                    _ => status(doc, key),
                },
            )?;
            if seen & 1 == 0 {
                return None;
            }
            if seen & 2 == 0 {
                doc.append("data", "{}")?;
            }
            Some(())
        }
        _ => None,
    }
}

fn row(doc: &mut Editor<'_>, sf: bool) -> Option<bool> {
    let mut keep = !sf;
    doc.object(&[if sf { "adverId" } else { "type" }], |doc, _| {
        if sf {
            keep = if doc.token()? == b'"' {
                doc.string()?.trim().parse::<u64>().ok() == Some(2833)
            } else {
                doc.json_number()? == Some(2833)
            };
            Some(())
        } else if doc.token()? == b'"' {
            keep = doc.string()? != "promoted";
            Some(())
        } else {
            doc.skip()
        }
    })?;
    Some(keep)
}

pub(super) fn response(
    script: &str,
    host: &str,
    path: &str,
    input: &Value,
    body: &[u8],
) -> Option<Response> {
    let query = |name| {
        if input.field("has_query").as_bool()? && input.field("query_key").as_str()? == name {
            input.field("query_value").as_str()
        } else {
            None
        }
    };
    let mut doc = Editor::new(body);
    match (script, host, path) {
        (CAIXIN, "gg.caixin.com", "/s") if query("c")? == "3362" => caixin(&mut doc, true)?,
        (FLY, "47.100.65.202", "/source/plugin/mobile/mobile.php") if query("page")? == "1" => {
            payload(&mut doc, "Variables", |doc| {
                doc.member("data", |doc| {
                    doc.member("threaddetail", |doc| {
                        doc.assign(
                            [
                                "tagadv",
                                "threadapp_ad_video",
                                "pingyouadv",
                                "middleadv",
                                "bottomadv",
                                "appdetailadv",
                            ],
                            [r#""""#, "[]", r#""""#, r#""""#, r#""""#, "[]"],
                        )
                    })
                })
            })?;
        }
        (STARTUP, "api.m.jd.com", "/api") if query("functionId")? == "delivery_show" => {
            payload(&mut doc, "data", |doc| {
                doc.member("materialList", |doc| {
                    doc.assign(["startTime", "endTime"], ["3667476800000", "3667908800000"])
                })
            })?;
        }
        (JD, "api.m.jd.com", "/client.action") => jd(&mut doc, query("functionId")?)?,
        (COOLAPK, "api.coolapk.com", _) => feeds::coolapk(&mut doc, path)?,
        (REDBOOK, "edith.xiaohongshu.com", _) => {
            feeds::redbook(&mut doc, path, input.field("has_query").as_bool()?)?
        }
        (SF, "ccsp-egmas.sf-express.com", "/cx-app-base/base/app/ad/queryInfoFlow") => {
            payload(&mut doc, "obj", |doc| doc.values(|doc| row(doc, true)))?;
        }
        (STAY, "api.shenyin.name", "/stay-fork/browse/featured")
            if !input.field("has_query").as_bool()? =>
        {
            payload(&mut doc, "biz", |doc| doc.values(|doc| row(doc, false)))?;
        }
        _ => return None,
    }
    doc.finish()
}
