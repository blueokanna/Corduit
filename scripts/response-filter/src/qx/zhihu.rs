//! QX 313. Limit changes to the document head. Local CSS also applies to
//! app prompts rendered later by the page, without injecting a script.
use super::{Field, Response, Value, html};
use crate::document::editor::Splices;
use html5gum::{DefaultEmitter, Token, Tokenizer};
use std::borrow::Cow;

const CSS: &[u8] = concat!(
    ">div{-webkit-line-clamp:999!important;-webkit-line-clamp:none!important}",
    ".OpenInAppButton.is-shown{-webkit-transform:translate(-50%,50px)!important;",
    "transform:translate(-50%,50px)!important}",
    ".CommentsForOia button,.MobileModal-wrapper{display:none!important}",
    "body{overflow:auto!important}.Question-main{max-height:none!important;overflow:visible!important}",
    "</style>"
).as_bytes();

fn article(host: &str, path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    let mut parts = path.split('/');
    let id = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if parts.next() != Some("") {
        return false;
    }
    match (host, parts.next(), parts.next()) {
        ("zhuanlan.zhihu.com", Some("p"), Some(post)) => id(post) && parts.next().is_none(),
        ("www.zhihu.com", Some("question"), Some(q)) if id(q) => match parts.next() {
            None => true,
            Some("answer") => parts.next().is_some_and(id) && parts.next().is_none(),
            _ => false,
        },
        _ => false,
    }
}

fn strip_end<'a>(body: &'a [u8], tag: &[u8]) -> Option<&'a [u8]> {
    let body = body.trim_ascii_end();
    let (rest, end) = body.split_at_checked(body.len().checked_sub(tag.len())?)?;
    end.eq_ignore_ascii_case(tag).then_some(rest)
}

#[derive(PartialEq)]
enum Section {
    Start,
    Html,
    Head,
    AfterHead,
}

pub(super) fn response(host: &str, path: &str, input: &Value, body: &[u8]) -> Option<Response> {
    if !article(host, path)
        || input.field("status").as_i128()? != 200
        || input.field("method").as_str()? != "GET"
        || !html(input.field("content_type").as_str()?)
    {
        return None;
    }
    let before_close = strip_end(strip_end(body, b"</html>")?, b"</body>")?;
    // Large articles often contain a complete copy of the feed in a script.
    // Bound tokenizer input and stop as soon as the opening body tag is known.
    let prefix = &before_close[..before_close.len().min(64 << 10)];
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    use Section::*;
    let mut section = Start;
    let mut end = None;
    let mut banner = None;
    let mut nonce: Option<Vec<u8>> = None;
    let mut site = false;
    let mut raw = None;
    for token in Tokenizer::new_with_emitter(prefix, emitter) {
        match token.ok()? {
            Token::Comment(_) => (),
            Token::Doctype(_) if section == Start => (),
            Token::String(s) if raw.is_some() || s.trim_ascii().is_empty() => (),
            Token::StartTag(tag) if raw.is_none() => {
                let name = tag.name.as_slice();
                let attr = |key: &[u8]| tag.attributes.get(key).map(|v| v.as_slice());
                if attr(b"id") == Some(b"corduit-zhihu") {
                    return None;
                }
                match name {
                    b"html" if section == Start && !tag.self_closing => section = Html,
                    b"head" if section == Html && !tag.self_closing => section = Head,
                    b"body" if section == AfterHead && !tag.self_closing => {
                        if !site && banner.is_none() {
                            return None;
                        }
                        let mut style = br#"<style id="corduit-zhihu""#.to_vec();
                        if let Some(value) = nonce {
                            style.extend_from_slice(b" nonce=\"");
                            style.extend_from_slice(&value);
                            style.push(b'"');
                        }
                        style.extend_from_slice(CSS);
                        let at = end?;
                        let mut edits = vec![(at..at, Cow::Owned(style))];
                        if let Some(range) = banner {
                            edits.push((range, Cow::Borrowed(b"".as_slice())));
                        }
                        return Splices::checked(body.len(), edits);
                    }
                    _ if section != Head => return None,
                    b"meta" => {
                        if attr(b"name")
                            .is_some_and(|s| s.eq_ignore_ascii_case(b"apple-itunes-app"))
                        {
                            if banner.is_some()
                                || attr(b"http-equiv").is_some()
                                || attr(b"charset").is_some()
                            {
                                return None;
                            }
                            banner = Some(tag.span.start..tag.span.end);
                        }
                        site |= attr(b"property") == Some(b"og:site_name")
                            && attr(b"content") == Some("知乎".as_bytes());
                    }
                    b"base" | b"link" => (),
                    b"title" | b"script" | b"style" | b"noscript" if !tag.self_closing => {
                        // Only an existing style may supply a style nonce. Do not
                        // copy script attributes or change the page's CSP.
                        if name == b"style"
                            && let Some(n) = attr(b"nonce")
                        {
                            if n.is_empty()
                                || n.len() > 128
                                || !n
                                    .iter()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
                                || nonce.as_deref().is_some_and(|prev| prev != n)
                            {
                                return None;
                            }
                            nonce = Some(n.to_vec());
                        }
                        raw = Some(tag.name);
                    }
                    _ => return None,
                }
            }
            Token::EndTag(tag) if raw.is_some() => {
                if raw.take()? != tag.name {
                    return None;
                }
            }
            Token::EndTag(tag) if section == Head && tag.name.as_slice() == b"head" => {
                end = Some(tag.span.start);
                section = AfterHead;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{qx::ZHIHU, tests::run_text};
    use nextjson::json;

    const BANNER: &str = r#"<meta Content="app-id=42" NAME='apple-itunes-app'>"#;
    const RAW: &str = concat!(
        "<!doctype html>\r\n<HTML><head><title>知乎 &amp; 问答</title>",
        r#"<!-- <meta name="apple-itunes-app"> -->"#,
        r#"<script nonce="script-only">var s='<meta name="apple-itunes-app"></head>'</script>"#,
        r#"<style nonce="css-42_a">a{color:red}</style>"#,
        r#"<meta Content="app-id=42" NAME='apple-itunes-app'>"#,
        "</head>\r\n<body><main class='Question-main'>🗺️ apple-itunes-app</main></body> </HTML>\n"
    );

    fn meta(host: &str, path: &str) -> Value {
        json!({"script_path":ZHIHU,"host":host,"port":443,"phase":"response","status":200,
               "method":"GET","path":path,"content_type":"text/html; charset=utf-8"})
    }

    fn both(mut doc: Value, body: &str, expected: Option<&str>) {
        let text = run_text(&nextjson::to_vec(&doc).unwrap(), body.as_bytes()).unwrap();
        let mut parts = text.splitn(2, |b| *b == 0);
        assert_eq!(parts.next().unwrap(), br#"{"action":"forward"}"#);
        assert_eq!(parts.next(), expected.map(str::as_bytes));
        doc.as_object_mut()
            .unwrap()
            .insert("body".into(), body.into());
        let encoded = crate::run(&nextjson::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(
            crate::decode(&encoded).unwrap().field("body").as_str(),
            expected
        );
    }

    #[test]
    fn removes_the_live_banner_only_and_leaves_body_and_scripts_intact() {
        let style = format!(
            r#"<style id="corduit-zhihu" nonce="css-42_a"{}"#,
            std::str::from_utf8(CSS).unwrap()
        );
        let clean = RAW.replace(BANNER, &style);
        for (host, path) in [
            ("www.zhihu.com", "/question/12"),
            ("www.zhihu.com", "/question/12/answer/34/"),
            ("zhuanlan.zhihu.com", "/p/56"),
        ] {
            both(meta(host, path), RAW, Some(&clean));
            both(meta(host, path), &clean, None);
        }
        let site = r#"<meta property="og:site_name" content="知乎">"#;
        let page = RAW.replace(BANNER, site).replace(" nonce=\"css-42_a\"", "");
        let expected = clean
            .replace(&style, &format!("{site}{style}"))
            .replace(" nonce=\"css-42_a\"", "");
        both(
            meta("www.zhihu.com", "/question/12"),
            &page,
            Some(&expected),
        );
    }

    #[test]
    fn skips_other_origins_bad_metadata_and_ambiguous_markup() {
        for (host, path) in [
            ("www.zhihu.com.example", "/question/12"),
            ("www.zhihu.com", "/p/12"),
            ("zhuanlan.zhihu.com", "/question/1"),
            ("www.zhihu.com", "/question/12//"),
            ("www.zhihu.com", "/question/12/answer/"),
            ("www.zhihu.com", "/question/x"),
            ("zhuanlan.zhihu.com", "/p/1/edit"),
        ] {
            both(meta(host, path), RAW, None);
        }
        let valid = meta("www.zhihu.com", "/question/12");
        for (key, value) in [
            ("method", "POST".into()),
            ("status", 206.into()),
            ("status", 403.into()),
            ("content_type", "text/plain".into()),
            ("content_type", "text/html; charset=gbk".into()),
        ] {
            let mut doc = valid.clone();
            *doc.get_mut(key).unwrap() = value;
            both(doc, RAW, None);
        }
        for page in [
            RAW.replace(BANNER, ""),
            RAW.replace(BANNER, &BANNER.repeat(2)),
            RAW.replace(BANNER, &format!("<template>{BANNER}</template>")),
            RAW.replace("css-42_a", "x&quot;"),
            RAW.replace(BANNER, &format!("<style nonce='b'></style>{BANNER}")),
            RAW.replace("</HTML>", ""),
            RAW.replace("</body>", ""),
            RAW.replace("<body>", ""),
            RAW.replace("<head>", "<head><div>"),
            RAW.replace(BANNER, &format!("{}{}", " ".repeat(65536), BANNER)),
        ] {
            both(valid.clone(), &page, None);
        }
    }
}
