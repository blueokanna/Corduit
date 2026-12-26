//! QX `url-and-header` tests run after the URL matches, before any body is
//! requested. Only the named field is inspected. Never flatten a request
//! containing cookies or credentials into a string for a module regex.
use super::{HeaderMap, Regex, RegexBuilder, syntax::header_allowed};

pub(super) enum RequestTest {
    MethodPrefix(Box<str>),
    Path { method: Box<str>, pattern: Regex },
    Field { name: Box<str>, pattern: Regex },
}

impl RequestTest {
    pub(super) fn parse(input: &str) -> Option<Self> {
        if input.len() > 1024 || input.contains(char::is_control) {
            return None;
        }
        if let Some(line) = input.strip_prefix('^') {
            let (method, path) = line
                .split_once(' ')
                .map_or((line, None), |(m, p)| (m, Some(p)));
            if method.is_empty()
                || method.len() > 32
                || !method.bytes().all(|b| b.is_ascii_uppercase())
            {
                return None;
            }
            let Some(path) = path else {
                return Some(Self::MethodPrefix(method.into()));
            };
            if !path.starts_with('/') || path.contains(char::is_whitespace) {
                return None;
            }
            return Some(Self::Path {
                method: method.into(),
                pattern: prefix(path, false)?,
            });
        }
        let (name, value) = input.strip_prefix(r"\r\n")?.split_once(": ")?;
        let name = name.to_ascii_lowercase();
        if !header_allowed(&name, false) {
            return None;
        }
        let exact = value.strip_suffix(r"\r\n");
        Some(Self::Field {
            name: name.into(),
            pattern: prefix(exact.unwrap_or(value), exact.is_some())?,
        })
    }

    pub(super) fn matches(&self, method: &str, path: &str, headers: &HeaderMap) -> bool {
        match self {
            Self::MethodPrefix(prefix) => method.starts_with(prefix.as_ref()),
            Self::Path {
                method: expected,
                pattern,
            } => method == expected.as_ref() && pattern.is_match(path),
            Self::Field { name, pattern } => {
                let mut values = headers.get_all(name.as_ref());
                values.next().is_some_and(|v| {
                    values.next().is_none() && v.to_str().is_ok_and(|s| pattern.is_match(s))
                })
            }
        }
    }
}

fn prefix(expr: &str, exact: bool) -> Option<Regex> {
    if expr.is_empty() || expr.contains(r"\r") || expr.contains(r"\n") {
        return None;
    }
    // Parse the fragment independently before wrapping it. A top-level `|`
    // could match outside the named field in a complete QX request head.
    if matches!(
        regex_syntax::ast::parse::Parser::new().parse(expr).ok()?,
        regex_syntax::ast::Ast::Alternation(_)
    ) {
        return None;
    }
    let end = if exact { r"\z" } else { "" };
    RegexBuilder::new(&format!(r"\A(?:{expr}){end}"))
        .size_limit(64 << 10)
        .dfa_size_limit(64 << 10)
        .build()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::super::{HeaderMap, HeaderName, HeaderValue, HttpModule};

    #[test]
    fn qx_header_conditions_keep_adjacent_json_operations_separate() {
        let text = r#"[rewrite_local]
^https://a[.]test/ ^POST url-and-header jsonjq-response-body '.post=true'
^https://a[.]test/ \r\nUser-Agent: (?:mobile|example)/[0-9]+\r\n url-and-header jsonjq-response-body '.client=true'
^https://a[.]test/ url jsonjq-response-body '.common=true'
^https://a[.]test/ ^GET /item\?x=1$ url-and-header reject"#;
        let module = HttpModule::parse(text).unwrap();
        assert_eq!(module.rules.len(), 4);
        let reviewed = HttpModule::parse(&module.manifest().text).unwrap();
        let select = |method, path: &str, headers: &HeaderMap| {
            reviewed.matching(&format!("https://a.test{path}"), path, method, headers)
        };
        let mut headers = HeaderMap::new();
        assert_eq!(select("POST", "/", &headers), [0, 2]);
        headers.append(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("mobile/20"),
        );
        assert_eq!(select("GET", "/item?x=1", &headers), [1, 2, 3]);
        assert_eq!(select("POST", "/item?x=1", &headers), [0, 1, 2]);
        assert_eq!(select("GET", "/item?x=11", &headers), [1, 2]);
        assert!(
            reviewed
                .matching("https://b.test/item?x=1", "/item?x=1", "GET", &headers)
                .is_empty()
        );
        headers.append(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("mobile/20"),
        );
        assert_eq!(select("GET", "/", &headers), [2]);
    }

    #[test]
    fn qx_header_conditions_reject_unsafe_or_ambiguous_input() {
        for test in [
            ".*",
            "^",
            "^GET|POST",
            "^GET /a HTTP/1.1",
            "^POST /x|y",
            r"\r\nCookie: .*",
            r"\r\nAuthorization: Bearer",
            r"\r\nProxy-Authorization: Basic",
            r"\r\nUser-Agent: a\r\nCookie: secret",
            r"\r\nAccept: x)|.*(?:",
            r"\r\nDNT: x|.*",
            r"\r\nUser-Agent: [",
            &format!(r"\r\nUser-Agent: {}", "a".repeat(1024)),
        ] {
            assert!(
                HttpModule::parse(&format!(
                    "^https://example.test/ {test} url-and-header reject"
                ))
                .is_err(),
                "{test}"
            );
        }
        for n in [32, 33] {
            let text = "^https://example.test/ ^POST url-and-header reject\n".repeat(n);
            assert_eq!(HttpModule::parse(&text).is_ok(), n == 32);
        }
    }
}
