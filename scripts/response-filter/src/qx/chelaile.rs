//! Chelaile 1.0.2. The city list is JSON inside a YGKJ envelope. Validate
//! the whole frame before removing tabs or their two top-level image keys.
use super::{Decoder, Deletions, Editor, Entries, Response};
use crate::{Changes, MAX_BODY};

const PREFIX: &[u8] = b"**YGKJ";
const SUFFIX: &[u8] = b"YGKJ**";

fn tab(json: &mut Decoder<'_>, cuts: &mut Deletions) -> Option<bool> {
    json.begin_object().ok()?;
    let mut fields = Entries::new(json);
    let mut seen = 0;
    let mut keep = false;
    while let Some(key) = json.object_key().ok()? {
        let bit = match key.as_ref() {
            "title" => 1,
            "picUrl" => 2,
            "clickIconUrl" => 4,
            _ => 0,
        };
        if seen & bit != 0 {
            return None;
        }
        seen |= bit;
        if bit == 1 {
            keep = matches!(json.string().ok()?.as_ref(), "首页" | "我的" | "路线规划");
        } else {
            json.skip_value().ok()?;
        }
        let end = json.save().pos();
        let more = json.object_entry_sep().ok()?;
        fields.entry(cuts, bit < 2, end, json.save().pos());
        if !more {
            break;
        }
    }
    json.end_object().ok()?;
    Some(keep)
}

fn tabs(doc: &mut Editor<'_>, cuts: &mut Deletions) -> Option<()> {
    doc.json.begin_array().ok()?;
    let mut rows = Entries::new(&doc.json);
    while doc.json.array_has_more().ok()? {
        let before = cuts.0.len();
        let keep = tab(&mut doc.json, cuts)?;
        if !keep {
            cuts.0.truncate(before);
        }
        let end = doc.pos();
        let more = doc.json.array_entry_sep().ok()?;
        rows.entry(cuts, keep, end, doc.pos());
        if !more {
            break;
        }
    }
    doc.json.end_array().ok()
}

fn envelope(
    doc: &mut Editor<'_>,
    name: &str,
    mut visit: impl FnMut(&mut Editor<'_>) -> Option<()>,
) -> Option<()> {
    let seen = doc.object(&[name, "success", "error", "code"], |doc, key| match key {
        "success" => (doc.raw()? == b"true").then_some(()),
        "error" => (!doc.truthy()?).then_some(()),
        "code" => matches!(doc.raw()?, b"0" | b"200" | b"\"0\"" | b"\"200\"").then_some(()),
        _ => visit(doc),
    })?;
    (seen & 1 != 0).then_some(())
}

pub(super) fn response(host: &str, path: &str, body: &[u8]) -> Option<Response> {
    if !path.starts_with("/goocity/city!")
        || !matches!(
            host,
            "web.chelaile.net.cn"
                | "api.chelaile.net.cn"
                | "cdn.api.chelaile.net.cn"
                | "cdn.web.chelaile.net.cn"
                | "atrace.chelaile.net.cn"
        )
    {
        return None;
    }
    let start = body.iter().position(|&b| b != b'*')?;
    let end = body.iter().rposition(|&b| b != b'*')?;
    let frame = &body[start..=end];
    let payload = frame.strip_prefix(b"YGKJ")?.strip_suffix(b"YGKJ")?;
    let mut doc = Editor::new(payload);
    let mut cuts = Deletions::default();
    envelope(&mut doc, "jsonr", |doc| {
        envelope(doc, "data", |doc| {
            doc.member("cityList", |doc| tabs(doc, &mut cuts))
        })
    })?;
    doc.json.end().ok()?;
    if body.starts_with(PREFIX) && body.ends_with(SUFFIX) {
        for range in &mut cuts.0 {
            range.start += PREFIX.len();
            range.end += PREFIX.len();
        }
        return (!cuts.0.is_empty()).then_some(Response::Compact(cuts));
    }
    // The reference normalizes the number of surrounding stars to two.
    let mut out = Vec::with_capacity(payload.len() + PREFIX.len() + SUFFIX.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(payload);
    cuts.compact(&mut out, PREFIX.len(), PREFIX.len());
    out.extend_from_slice(SUFFIX);
    (out.len() <= MAX_BODY).then_some(Response::Replace(Changes {
        body: Some(out),
        state: None,
    }))
}
