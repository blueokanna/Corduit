//! QX WeChat confirmation pages. Only the host can enable a local redirect
//! and authorize its destination. No notifications, key storage or subrequests.
use super::{Editor, Field, Response, Value, WEIXIN110, html};
use html5gum::{DefaultEmitter, Token, Tokenizer};
use std::borrow::Cow;

const PATH: &str = "/cgi-bin/mmspamsupport-bin/newredirectconfirmcgi";
const MAX_URL: usize = 8192;

pub(super) fn response(id: &str, path: &str, input: &Value, body: &[u8]) -> Option<Response> {
    if path != PATH
        || !input.field("response_redirect").as_bool()?
        || input.field("status").as_i128()? != 200
        || input.field("method").as_str()? != "GET"
        || !input.field("has_query").as_bool()?
        || !html(input.field("content_type").as_str()?)
        || body.len() > 64 << 10
    {
        return None;
    }
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    let mut tokens = Tokenizer::new_with_emitter(body, emitter);
    let mut target = None;
    let mut root = false;
    let mut done = false;
    while let Some(token) = tokens.next() {
        match token.ok()? {
            Token::Error(_) => return None,
            Token::String(s) if !root && !s.trim_ascii().is_empty() => return None,
            Token::StartTag(tag) => match tag.name.as_slice() {
                b"html" if !root && !done => root = true,
                b"html" | b"template" | b"svg" | b"math" | b"noscript" => return None,
                _ if !root => return None,
                b"script" => {
                    let text = match tokens.next()?.ok()? {
                        Token::String(text) => text,
                        Token::EndTag(t) if t.name.as_slice() == b"script" => continue,
                        _ => return None,
                    };
                    if !matches!(tokens.next()?.ok()?, Token::EndTag(t) if t.name.as_slice() == b"script")
                    {
                        return None;
                    }
                    let script = std::str::from_utf8(&text).ok()?.trim_ascii();
                    if !script.contains("var cgiData") {
                        continue;
                    }
                    if target.is_some()
                        || tag.self_closing
                        || tag.attributes.contains_key(b"src".as_slice())
                        || tag.attributes.get(b"type".as_slice()).is_some_and(|t| {
                            !matches!(t.as_slice(), b"text/javascript" | b"application/javascript")
                        })
                    {
                        return None;
                    }
                    let raw = script
                        .strip_prefix("var cgiData")?
                        .trim_ascii_start()
                        .strip_prefix('=')?
                        .trim_ascii_start()
                        .strip_suffix(';')?
                        .trim_ascii_end();
                    target = Some(placement(id, raw)?);
                }
                _ => (),
            },
            Token::EndTag(tag) => {
                if !root {
                    return None;
                }
                if tag.name.as_slice() == b"html" {
                    done = true;
                    root = false;
                }
            }
            _ => (),
        }
    }
    done.then_some(Response::Redirect(target?))
}

fn placement(id: &str, raw: &str) -> Option<String> {
    // Some pages escape the whole object once. Decode just one JSON string
    // layer instead of stripping backslashes from the URL or its authority.
    let decoded;
    let raw = if raw
        .strip_prefix('{')?
        .trim_ascii_start()
        .starts_with("\\\"")
    {
        decoded = crate::decode(format!("\"{raw}\"").as_bytes())?;
        decoded.as_str()?
    } else {
        raw
    };
    let mut doc = Editor::new(raw.as_bytes());
    let mut url = None;
    let mut desc = None;
    let seen = doc.object(&["type", "url", "desc"], |doc, key| {
        match key {
            "type" => {
                matches!(doc.string()?.as_ref(), "gray" | "newgray" | "empty").then_some(())?
            }
            "url" => url = Some(doc.string()?),
            _ if doc.token()? == b'"' => desc = Some(doc.string()?),
            _ => doc.skip()?,
        }
        Some(())
    })?;
    doc.json.end().ok()?;
    if seen & 1 == 0 {
        return None;
    }
    let raw = match url.as_deref() {
        Some(url) => url,
        None => {
            let line = desc.as_deref()?;
            line[line.find("http")?..].lines().next()?
        }
    };
    let url = entities(raw)?;
    let url = if let Some(rest) = url.strip_prefix("https://spotify.link/") {
        let (_, query) = rest.split_once('?')?;
        let mut value = None;
        for pair in query.split('#').next()?.split('&') {
            let (name, field) = pair.split_once('=').unwrap_or((pair, ""));
            if component(name)? == "$full_url" {
                // The qx-294 fork matches the literal key before decoding
                // its value. Reject duplicate spellings in either edition.
                if value.is_some() || (id == WEIXIN110 && name != "$full_url") {
                    return None;
                }
                value = Some(component(field)?);
            }
        }
        Cow::Owned(value?)
    } else {
        url
    };
    destination(&url)
}

fn entities(text: &str) -> Option<Cow<'_, str>> {
    if text.len() > MAX_URL || text.contains(['<', '>', '\0', '\r', '\n']) {
        return None;
    }
    if !text.contains('&') {
        return Some(Cow::Borrowed(text));
    }
    let mut result = Vec::with_capacity(text.len());
    // Use the same span type as the page tokenizer. A second specialization
    // duplicates the HTML state machine in the release WASM binary.
    for token in
        Tokenizer::new_with_emitter(text.as_bytes(), DefaultEmitter::<usize>::new_with_span())
    {
        match token.ok()? {
            Token::String(value) => result.extend_from_slice(&value),
            _ => return None,
        }
    }
    Some(Cow::Owned(String::from_utf8(result).ok()?))
}

fn component(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    let hex = |b: u8| char::from(b).to_digit(16).map(|n| n as u8);
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            hex(bytes.next()?)? << 4 | hex(bytes.next()?)?
        } else {
            b
        });
    }
    String::from_utf8(out).ok()
}

fn destination(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    if host.is_empty()
        || host.len() > 253
        || host.ends_with('.')
        || url.contains("qr.alipay")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || url.contains(['\\', '"', '<', '>', '`'])
        || url.contains(char::is_control)
    {
        return None;
    }
    let host = host.to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "weixin110.qq.com" | "security.wechat.com" | "spotify.link"
    ) {
        return None;
    }
    let mut result = format!("https://{host}");
    let path = &rest[host.len()..];
    if !path.starts_with('/') {
        result.push('/');
    }
    const HEX: &[u8] = b"0123456789ABCDEF";
    for b in path.bytes() {
        if b.is_ascii_graphic() {
            result.push(char::from(b));
        } else {
            result.push('%');
            result.push(char::from(HEX[(b >> 4) as usize]));
            result.push(char::from(HEX[(b & 15) as usize]));
        }
    }
    (result.len() <= MAX_URL).then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{qx::WECHAT, tests::run_text};
    use nextjson::json;

    fn meta() -> Value {
        json!({"phase":"response","method":"GET","host":"weixin110.qq.com","port":443,
            "path":PATH,"status":200,"has_query":true,"content_type":"Text/HTML; charset=UTF-8",
            "script_path":WECHAT,"response_redirect":true})
    }

    fn page(data: &str) -> String {
        format!(
            r#"<!doctype html><html><head><script src="/lib.js"></script></head><body>notice<script type="text/javascript">var cgiData = {data};</script></body></html>"#
        )
    }

    fn both(mut input: Value, body: &str, location: Option<&str>) {
        let plain = run_text(&nextjson::to_vec(&input).unwrap(), body.as_bytes()).unwrap();
        input
            .as_object_mut()
            .unwrap()
            .insert("body".into(), body.into());
        let encoded = crate::run(&nextjson::to_vec(&input).unwrap()).unwrap();
        assert_eq!(encoded, plain);
        let expected = match location {
            Some(url) => json!({"action":"redirect","location":url}),
            None => json!({"action":"forward"}),
        };
        assert_eq!(
            crate::decode(&encoded),
            Some(expected),
            "{}",
            body.chars().take(300).collect::<String>()
        );
    }

    #[test]
    fn reads_one_inline_assignment_and_decodes_entities_and_nested_links_once() {
        for (data, expected) in [
            (
                r#"{"type":"gray","url":"https:\/\/News.example\/a?a=1&amp;b=2&#35;x"}"#,
                "https://news.example/a?a=1&b=2#x",
            ),
            (
                r#"{"type":"newgray","desc":"链接 https://news.example/文章\n说明"}"#,
                "https://news.example/%E6%96%87%E7%AB%A0",
            ),
            (
                r#"{\"type\":\"empty\",\"url\":\"https://news.example?x=1\"}"#,
                "https://news.example/?x=1",
            ),
            (
                r#"{"url":"https://spotify.link/go?a=1&amp;%24full_url=https%3A%2F%2Fnews.example%2Fa%3Fx%3D1%26b%3D%252F&amp;y=3","type":"gray"}"#,
                "https://news.example/a?x=1&b=%2F",
            ),
            (
                r#"{"desc":"https://other.example/","url":"https://news.example","type":"gray"}"#,
                "https://news.example/",
            ),
        ] {
            both(meta(), &page(data), Some(expected));
        }
    }

    #[test]
    fn weixin110_decodes_the_literal_spotify_parameter_once_and_ignores_block_actions() {
        let mut input = meta();
        *input.get_mut("script_path").unwrap() = WEIXIN110.into();
        let raw = page(
            r#"{"type":"gray","url":"https://spotify.link/p?$full_url=https%3A%2F%2Fnews.example%2Fx%3Fa%3D%252F%26b%3D1&amp;other=2"}"#,
        );
        both(
            input.clone(),
            &raw,
            Some("https://news.example/x?a=%2F&b=1"),
        );
        for bad in [
            raw.replace("$full_url", "%24full_url"),
            raw.replace("other=2", "%24full_url"),
            raw.replace("https%3A", "http%3A"),
            page(
                r#"{"type":"block","links":[{"url":"https://example.org/?url=aHR0cHM6Ly9uZXdzLmV4YW1wbGUv"}]}"#,
            ),
        ] {
            both(input.clone(), &bad, None);
        }
        *input.get_mut("response_redirect").unwrap() = false.into();
        both(input, &raw, None);
    }

    #[test]
    fn requires_explicit_authorization_and_preserves_blocked_or_ambiguous_pages() {
        let valid = r#"{"type":"gray","url":"https://news.example/post"}"#;
        let raw = page(valid);
        for (key, value) in [
            ("host", json!("weixin110.qq.com.example")),
            ("method", json!("POST")),
            ("status", json!(206)),
            ("status", json!(403)),
            ("has_query", json!(false)),
            ("path", json!(format!("{PATH}/"))),
            ("content_type", json!("text/plain")),
            ("content_type", json!("text/html; charset=gbk")),
            ("response_redirect", json!(false)),
        ] {
            let mut input = meta();
            *input.get_mut(key).unwrap() = value;
            both(input, &raw, None);
        }
        let mut input = meta();
        input.as_object_mut().unwrap().remove("response_redirect");
        input
            .as_object_mut()
            .unwrap()
            .insert("argument".into(), "forceRedirect=true".into());
        both(input, &raw, None);
        for bad in [
            raw.replace("gray", "block"),
            raw.replace("gray", "unknown"),
            raw.replace("</html>", ""),
            raw.replace(
                "</body>",
                &format!("<script>var cgiData = {valid};</script></body>"),
            ),
            raw.replace("</body>", &" ".repeat(64 << 10)),
            raw.replace("type=", "src=\"data.js\" type="),
            raw.replace("<body>", "<body><template>")
                .replace("</body>", "</template></body>"),
            raw.replace("notice", "<!--")
                .replace("</body>", "--></body>"),
            raw.repeat(2),
            raw.replace(valid, &format!("{valid}; location.href = 'x'")),
            raw.replace("\"url\":", r#""u\u0072l":"https://evil.test/","url":"#),
            raw.replace("\"type\":", r#""type":"block","type":"#),
        ] {
            both(meta(), &bad, None);
        }
        for url in [
            "http://news.example/",
            "javascript:alert(1)",
            "//news.example/",
            "https://news.example@evil.test/",
            "https://news.example&#92;@evil.test/",
            "https://qr.alipay.com/test",
            "https://security.wechat.com/loop",
            "https://WEIXIN110.QQ.COM/loop",
            "https://news.example/&#10;x",
            "https://spotify.link/a?$full_url=%xy",
            "https://spotify.link/a?$full_url=https://a.example/&amp;$full_url=https://b.example/",
        ] {
            both(meta(), &raw.replace("https://news.example/post", url), None);
        }
    }
}
