//! Douban mobile, QX 296. Use the tokenizer's source positions so entities,
//! comments, embedded scripts and unedited markup round-trip byte for byte.
use super::{Field, Response, Value, html};
use crate::document::editor::Splices;
use html5gum::{DefaultEmitter, StartTag, Token, Tokenizer};
use std::borrow::Cow;
use std::ops::Range;

const STYLE: &[u8] = br#"<style id="corduit-douban">div.TalionNav-static{height:auto}a.icon-wrap,a.info,a.btn,div.subject-banner,div.center{display:none!important}</style>"#;

#[derive(Clone, Copy, PartialEq)]
enum Section {
    BeforeHtml,
    BeforeHead,
    Head,
    BeforeBody,
    Body,
    AfterBody,
    Done,
}

fn link(title: &[u8]) -> Option<Vec<u8>> {
    let title = std::str::from_utf8(title).ok()?.trim();
    if title.is_empty() || title.len() > 512 || title.contains(char::is_control) {
        return None;
    }
    let mut out = br#"<div class="sub-ddgksf2013"><a rel="noreferrer noopener" href="https://soupian.icu/search?key="#.to_vec();
    const HEX: &[u8] = b"0123456789ABCDEF";
    for b in title.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else {
            out.extend([b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
        }
    }
    out.extend_from_slice(r#""><span class="vendor-text">搜片</span></a></div>"#.as_bytes());
    Some(out)
}

// Retargeting executable resources to another site would trust a new origin.
// Neutralize only literal, quoted ad resource URLs, never inline JS or prose.
fn ad_source(tag: &StartTag<usize>, body: &[u8]) -> Option<Range<usize>> {
    if !matches!(tag.name.as_slice(), b"img" | b"script" | b"iframe") {
        return None;
    }
    let src = tag.attributes.get(b"src".as_slice())?;
    let value = src.as_slice();
    let url = value
        .strip_prefix(b"https:")
        .or_else(|| value.strip_prefix(b"http:"))
        .unwrap_or(value);
    if !url.starts_with(b"//at3.doubanio.com/") {
        return None;
    }
    let attr = body.get(src.span.start..tag.span.end)?;
    let rest = attr
        .get(..3)?
        .eq_ignore_ascii_case(b"src")
        .then_some(&attr[3..])?;
    let rest = rest
        .trim_ascii_start()
        .strip_prefix(b"=")?
        .trim_ascii_start();
    let (&quote, raw) = rest.split_first()?;
    if !matches!(quote, b'\'' | b'"') || raw.strip_prefix(value)?.first() != Some(&quote) {
        return None;
    }
    let start = tag.span.end - raw.len();
    Some(start..start + value.len())
}

pub(super) fn response(path: &str, input: &Value, body: &[u8]) -> Option<Response> {
    if !matches!(
        path.strip_prefix('/')?.split('/').next()?,
        "home_guide" | "movie" | "tv" | "book" | "group" | "music"
    ) || input.field("status").as_i128()? != 200
        || !html(input.field("content_type").as_str()?)
    {
        return None;
    }
    let search = match input.get("argument").map(Value::as_str) {
        None | Some(Some("" | "search=0")) => false,
        Some(Some("search=1")) => true,
        _ => return None,
    };
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    let mut writes = Vec::new();
    use Section::*;
    let mut section = BeforeHtml;
    let mut vendor = None;
    let mut vendor_start = None;
    let mut depth = 0usize;
    let mut get_title = false;
    let mut shortcut = None;
    let mut inert = 0usize;
    for token in Tokenizer::new_with_emitter(body, emitter) {
        let title = std::mem::take(&mut get_title);
        match token.ok()? {
            Token::Error(_) => return None,
            Token::StartTag(tag) => {
                let name = tag.name.as_slice();
                if matches!(name, b"template" | b"svg" | b"math") {
                    if !tag.self_closing {
                        inert += 1;
                    }
                    continue;
                }
                if inert != 0 {
                    continue;
                }
                let class = tag
                    .attributes
                    .get(b"class".as_slice())
                    .map(|v| v.as_slice());
                match name {
                    b"html" if section == BeforeHtml => section = BeforeHead,
                    b"head" if section == BeforeHead => {
                        section = Head;
                        let end = tag.span.end;
                        if body.get(end..)?.starts_with(STYLE) {
                            return None;
                        }
                        writes.push((end..end, Cow::Borrowed(STYLE)));
                    }
                    b"body" if section == BeforeBody => section = Body,
                    b"html" | b"head" | b"body" => return None,
                    _ if !matches!(section, Head | Body) => return None,
                    _ => (),
                }
                if section == Body && search {
                    get_title = shortcut.is_none()
                        && class == Some(b"sub-title")
                        && matches!(name, b"h1" | b"h2" | b"h3" | b"span" | b"p" | b"div");
                    if name == b"div" {
                        if tag.self_closing {
                            return None;
                        }
                        if class == Some(b"sub-vendor") {
                            if vendor.is_some() || vendor_start.is_some() {
                                return None;
                            }
                            vendor_start = Some((depth, tag.span.start));
                        }
                        depth += 1;
                    }
                }
                if let Some(range) = ad_source(&tag, body) {
                    if writes.len() > 64 {
                        return None;
                    }
                    writes.push((range, Cow::Borrowed(b"data:,".as_slice())));
                }
            }
            Token::EndTag(tag) => match tag.name.as_slice() {
                b"template" | b"svg" | b"math" => inert = inert.checked_sub(1)?,
                _ if inert != 0 => (),
                b"head" if section == Head => section = BeforeBody,
                b"body" if section == Body && depth == 0 => section = AfterBody,
                b"html" if section == AfterBody => section = Done,
                b"html" | b"body" | b"head" => return None,
                b"div" if section == Body && search => {
                    depth = depth.checked_sub(1)?;
                    if let Some((level, start)) = vendor_start
                        && level == depth
                    {
                        vendor = Some(start..tag.span.end);
                        vendor_start = None;
                    }
                }
                _ => (),
            },
            Token::String(s) if title => shortcut = link(&s),
            Token::String(s) if !matches!(section, Head | Body) && !s.trim_ascii().is_empty() => {
                return None;
            }
            _ => (),
        }
    }
    if section != Done || inert != 0 {
        return None;
    }
    if let (Some(range), Some(link)) = (vendor, shortcut) {
        writes.retain(|(r, _)| !range.contains(&r.start));
        writes.push((range, Cow::Owned(link)));
    }
    Splices::checked(body.len(), writes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{qx::DOUBAN, tests::run_text};
    use nextjson::json;

    const PAGE: &str = concat!(
        "<!DOCTYPE html>\r\n<html lang=\"zh\"><head>\r\n<title>豆瓣</title>",
        r#"<script>let raw='<div class="sub-vendor">ignore</div>'</script></head>"#,
        r#"<body><!-- <img src="//at3.doubanio.com/test"> -->"#,
        r#"<h1 class="sub-title">雪 &amp; 火&quot;#a?b=c</h1>"#,
        r#"<div class="sub-vendor" data-x=">">now<div>inner</div></div>"#,
        r#"<img src="https://at3.doubanio.com/a"><script SRC = '//at3.doubanio.com/b'></script>"#,
        r#"<img src="https://at3.doubanio.com.example/c"><p>at3.doubanio.com</p></body></html>"#,
    );

    fn meta() -> Value {
        json!({"script_path":DOUBAN,"host":"m.douban.com","port":443,"phase":"response","status":200,
               "path":"/movie/subject/42/","content_type":"Text/HTML; charset=\"UTF-8\"","argument":"search=1"})
    }

    fn both(mut meta: Value, body: &str) -> Option<String> {
        let raw = run_text(&nextjson::to_vec(&meta).unwrap(), body.as_bytes()).unwrap();
        let mut parts = raw.splitn(2, |b| *b == 0);
        assert_eq!(parts.next().unwrap(), br#"{"action":"forward"}"#);
        let result = parts.next().map(|v| String::from_utf8(v.to_vec()).unwrap());
        meta.as_object_mut()
            .unwrap()
            .insert("body".into(), body.into());
        let encoded = crate::run(&nextjson::to_vec(&meta).unwrap()).unwrap();
        assert_eq!(
            crate::decode(&encoded).unwrap().field("body").as_str(),
            result.as_deref()
        );
        result
    }

    #[test]
    fn filters_only_live_tags_and_encodes_one_search_parameter() {
        let styled = PAGE
            .replace(
                "<head>",
                &format!("<head>{}", std::str::from_utf8(STYLE).unwrap()),
            )
            .replace("https://at3.doubanio.com/a", "data:,")
            .replace("//at3.doubanio.com/b", "data:,");
        let mut off = meta();
        off.as_object_mut().unwrap().remove("argument");
        assert_eq!(both(off, PAGE).unwrap(), styled);
        let expected = styled.replace(r#"<div class="sub-vendor" data-x=">">now<div>inner</div></div>"#,
            r#"<div class="sub-ddgksf2013"><a rel="noreferrer noopener" href="https://soupian.icu/search?key=%E9%9B%AA%20%26%20%E7%81%AB%22%23a%3Fb%3Dc"><span class="vendor-text">搜片</span></a></div>"#);
        assert_eq!(both(meta(), PAGE).unwrap(), expected);
        assert!(both(meta(), &expected).is_none());
        let nested = PAGE.replace("inner", r#"<img src="//at3.doubanio.com/1">"#);
        assert_eq!(both(meta(), &nested).unwrap(), expected);
        for title in ["", "a\nb", &"a".repeat(513)] {
            let body = PAGE.replace("雪 &amp; 火&quot;#a?b=c", title);
            let clean = both(meta(), &body).unwrap();
            assert!(clean.contains("inner") && !clean.contains("soupian.icu"));
        }
    }

    #[test]
    fn rejects_ambiguous_markup_and_unrelated_responses() {
        for bad in [
            PAGE.replace("</html>", ""),
            PAGE.repeat(2),
            PAGE.replace("inner</div>", "inner"),
            PAGE.replace("<head>", "<head><head>"),
            PAGE.replace("inner", "<div class=sub-vendor></div>"),
            PAGE.replace("data-x=", "class=x data-x="),
            PAGE.replace("</body>", "<!--</body>"),
            PAGE.replace("</script>", ""),
            PAGE.replace("</body>", "<template></body>"),
        ] {
            assert!(both(meta(), &bad).is_none(), "{bad}");
        }
        for (key, value) in [
            ("path", json!("/moviex")),
            ("host", json!("www.douban.com")),
            ("status", json!(206)),
            ("status", json!(403)),
            ("content_type", json!("text/plain")),
            ("content_type", json!("text/html; charset=gbk")),
            (
                "content_type",
                json!("text/html; charset=utf-8; charset=utf-8"),
            ),
            ("argument", json!("search=1&url=x")),
        ] {
            let mut doc = meta();
            *doc.get_mut(key).unwrap() = value;
            assert!(both(doc, PAGE).is_none());
        }
    }

    #[test]
    fn checks_final_size_before_copying_any_html() {
        let base = "<html><head></head><body>x</body></html>";
        for extra in 0..=1 {
            let body = base.replace(
                'x',
                &"a".repeat(crate::MAX_BODY - STYLE.len() - base.len() + 1 + extra),
            );
            let raw = run_text(&nextjson::to_vec(&meta()).unwrap(), body.as_bytes()).unwrap();
            assert_eq!(
                raw.splitn(2, |&b| b == 0).nth(1).map(<[u8]>::len),
                (extra == 0).then_some(crate::MAX_BODY)
            );
        }
    }
}
