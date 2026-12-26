//! JSON article placements from qx-97 and qx-151. These scripts need no HTML parser.
use super::{Editor, Response};

pub(super) fn wechat(body: &[u8]) -> Option<Response> {
    const FIELDS: [&str; 2] = ["advertisement_num", "advertisement_info"];
    const VALUES: [&str; 2] = ["0", "[]"];
    let mut doc = Editor::new(body);
    let mut seen = 0;
    doc.retain_fields(|doc, key| {
        if let Some(index) = FIELDS.iter().position(|&name| name == key) {
            seen |= 1 << index;
            doc.replace(VALUES[index])?;
        } else {
            match key {
                "appid" => return doc.skip().map(|_| false),
                "base_resp" => doc.member("ret", zero)?,
                "ret" | "errcode" => zero(doc)?,
                "error" => return (!doc.truthy()?).then_some(true),
                _ => doc.skip()?,
            }
        }
        Some(true)
    })?;
    // Only complete an ad envelope. A response containing just an appid
    // may be a login challenge or an unrelated error.
    (seen != 0).then_some(())?;
    doc.append_missing(&FIELDS, &VALUES, seen)?;
    doc.finish()
}

fn zero(doc: &mut Editor<'_>) -> Option<()> {
    matches!(doc.raw()?, b"0" | b"\"0\"").then_some(())
}

pub(super) fn people(path: &str, body: &[u8]) -> Option<Response> {
    let version = path
        .strip_prefix("/Api/")?
        .strip_suffix("/HomeApi/getContentList")?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut doc = Editor::new(body);
    doc.object(&["data", "success", "error", "error_code"], |doc, key| {
        match key {
            "success" => return matches!(doc.raw()?, b"true" | b"1").then_some(()),
            "error" => return (!doc.truthy()?).then_some(()),
            "error_code" => return zero(doc),
            _ => (),
        }
        doc.array(|row, _| {
            let mut keep = true;
            row.object(&["view_type"], |doc, _| {
                if doc.token()? == b'"' {
                    keep = !doc.string()?.starts_with("advert");
                    Some(())
                } else {
                    // startsWith on a truthy non-string would abort the script.
                    (!doc.truthy()?).then_some(())
                }
            })?;
            Some(keep)
        })?;
        Some(())
    })?;
    doc.finish()
}
