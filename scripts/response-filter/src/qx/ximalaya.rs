//! ximalaya_json V1.0.38. Only the five declared HTTPS response paths.
use super::{Editor, Response, versioned};
use std::borrow::Cow;

fn categories(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let (mut allowed, mut live) = (false, false);
        doc.object(&["itemType", "categoryId"], |doc, key| {
            if key == "itemType" {
                allowed = matches!(
                    doc.string()?.as_ref(),
                    "recommend" | "template_category" | "single_category"
                );
            } else {
                live = doc.json_number()? == Some(1005);
            }
            Some(())
        })?;
        Some(allowed && !live)
    })?;
    Some(())
}

fn images(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let (mut open, mut ad) = (false, false);
        let seen = doc.object(&["realLink", "isAd"], |doc, key| {
            if key == "realLink" {
                open = doc.string()?.contains("open");
            } else {
                ad = doc.truthy()?;
            }
            Some(())
        })?;
        (seen & 1 != 0).then_some(open && !ad)
    })?;
    Some(())
}

fn focus(doc: &mut Editor<'_>) -> Option<()> {
    let count = doc.array(|doc, index| {
        if index != 0 {
            return None;
        }
        doc.member("item", |doc| {
            doc.member("list", |doc| {
                doc.array(|doc, i| {
                    if i == 0 {
                        doc.member("data", images)?;
                    } else {
                        doc.skip()?;
                    }
                    Some(true)
                })?;
                Some(())
            })
        })?;
        Some(true)
    })?;
    (count == 1).then_some(())
}

fn feed(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let mut keep = true;
        doc.object(&["item", "displayClass"], |doc, key| {
            if key == "displayClass" {
                keep &= doc.string()? != "bigCard";
            } else if doc.token()? == b'{' {
                doc.object(&["adInfo", "moduleType"], |doc, key| {
                    keep &= if key == "adInfo" {
                        !doc.truthy()?
                    } else {
                        doc.string()? != "mix_ad"
                    };
                    Some(())
                })?;
            } else {
                doc.skip()?;
            }
            Some(())
        })?;
        Some(keep)
    })?;
    Some(())
}

// Deleting an array property in JavaScript leaves a hole, serialized as
// null. Removing the element would shift the second header into its place.
fn header(doc: &mut Editor<'_>) -> Option<()> {
    let mut first = None;
    let count = doc.array(|doc, i| {
        if i == 0 {
            first = Some(doc.span()?);
        } else {
            doc.skip()?;
        }
        Some(true)
    })?;
    if count == 2 {
        doc.write(first?, Cow::Borrowed(b"null"))?;
    }
    Some(())
}

fn entrances(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let mut keep = false;
        doc.object(&["id"], |doc, _| {
            keep = matches!(doc.json_number()?, Some(210 | 213 | 215));
            Some(())
        })?;
        Some(keep)
    })?;
    Some(())
}

pub(super) fn response(host: &str, path: &str, body: &[u8]) -> Option<Response> {
    if host
        .strip_suffix(".ximalaya.com")?
        .split('.')
        .any(str::is_empty)
    {
        return None;
    }
    let keys: &[&str] = match path {
        "/discovery-category/customCategories" => {
            &["customCategoryList", "defaultTabList", "ret", "success"]
        }
        "/focus-mobile/focusPic" => &["header", "ret", "success"],
        _ if versioned(path, "/discovery-feed/v", "/mix") => &["body", "header", "ret", "success"],
        _ if versioned(path, "/discovery-category/v", "/category") => {
            &["focusImages", "ret", "success"]
        }
        _ if versioned(path, "/mobile-user/v", "/homePage") => &["data", "ret", "success"],
        _ => return None,
    };
    let mut doc = Editor::new(body);
    let seen = doc.object(keys, |doc, key| match key {
        "ret" => matches!(doc.raw()?, b"0" | b"200" | b"\"0\"" | b"\"200\"").then_some(()),
        "success" => (doc.raw()? == b"true").then_some(()),
        "customCategoryList" | "defaultTabList" => categories(doc),
        "focusImages" => doc.member("data", images),
        "body" => feed(doc),
        "header" if keys[0] == "body" => header(doc),
        "header" => focus(doc),
        "data" => doc.member("serviceModule", |doc| doc.member("entrances", entrances)),
        _ => None,
    })?;
    if keys[0] == "body" && seen & 1 == 0 {
        return None;
    }
    doc.finish()
}
