//! QX 281, reddit.js V1.0.9. Only the advertising operations and data
//! fields are in scope. Preserve account roles and content warnings.
use super::{Editor, Field, Response, Value};
use crate::document::Patch;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq)]
enum Level {
    Data,
    Feed,
    Elements,
    Edge,
    Node,
    Cell,
    Other,
}

// The boolean bubbles up from a cell or a node to its containing edge.
// Other arrays, even arrays named `edges` deeper in a post, keep their rows.
fn visit(doc: &mut Editor<'_>, level: Level) -> Option<bool> {
    use Level::*;
    match doc.token()? {
        b'[' => {
            doc.array(|doc, _| visit(doc, Other))?;
            return Some(true);
        }
        b'{' => (),
        _ => {
            doc.skip()?;
            return Some(true);
        }
    }
    let mut keep = true;
    let mut aliases = BTreeSet::new();
    let mut seen = 0u8;
    doc.json.begin_object().ok()?;
    while let Some(key) = doc.json.object_key().ok()? {
        let bit = match (level, key.as_ref()) {
            (_, "isAdPersonalizationAllowed") => 1,
            (_, "isThirdPartyInfoAdPersonalizationAllowed") => 2,
            (Feed, "elements") | (Elements, "edges") | (Edge, "node") => 4,
            (Node | Cell, "__typename") => 8,
            (Node, "adPayload") => 16,
            (Node, "cells") => 32,
            _ => 0,
        };
        if seen & bit != 0 {
            return None;
        }
        seen |= bit;
        match (level, bit) {
            (_, 1 | 2) if doc.token()? == b't' => doc.replace("false")?,
            (Data, _) => {
                if !aliases.insert(key) {
                    return None;
                }
                visit(doc, Feed)?;
            }
            (Feed, 4) => {
                visit(doc, Elements)?;
            }
            (Elements, 4) if doc.token()? == b'[' => {
                doc.array(|doc, _| visit(doc, Edge))?;
            }
            (Edge, 4) => keep &= visit(doc, Node)?,
            (Node | Cell, 8) if doc.token()? == b'"' => {
                let ad = if level == Node {
                    "AdPost"
                } else {
                    "AdMetadataCell"
                };
                keep &= doc.string()? != ad;
            }
            (Node, 16) => keep &= !doc.truthy()?,
            (Node, 32) if doc.token()? == b'[' => {
                doc.array(|doc, _| {
                    keep &= visit(doc, Cell)?;
                    Some(true)
                })?;
            }
            _ => {
                visit(doc, Other)?;
            }
        }
        if !doc.json.object_entry_sep().ok()? {
            break;
        }
    }
    doc.json.end_object().ok()?;
    Some(keep)
}

pub(super) fn response(input: &Value, body: &[u8]) -> Option<Response> {
    if input.field("has_query").as_bool()? {
        return None;
    }
    let ads = input.field("apollo_ad_operation").as_bool() == Some(true);
    let mut doc = Editor::new(body);
    let seen = doc.object(
        &["data", "errors", "error", "success"],
        |doc, name| match name {
            "errors" if doc.token()? == b'[' => doc.array(|_, _| None).map(|_| ()),
            "errors" => (doc.raw()? == b"null").then_some(()),
            "error" => (!doc.truthy()?).then_some(()),
            "success" => (doc.raw()? == b"true").then_some(()),
            "data" if doc.token()? == b'{' => {
                if ads {
                    doc.skip()
                } else {
                    visit(doc, Level::Data).map(|_| ())
                }
            }
            _ => None,
        },
    )?;
    if seen & 1 == 0 {
        return None;
    }
    if ads {
        doc.json.end().ok()?;
        return Some(Response::Patch(Patch {
            range: 0..body.len(),
            value: b"{}",
        }));
    }
    doc.finish()
}
