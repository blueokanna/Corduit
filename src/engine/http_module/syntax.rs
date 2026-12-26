use super::*;
use crate::crypto::codec::base64_decode;
use crate::engine::resources::resource_url;

fn word(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    Some(
        text.split_once(char::is_whitespace)
            .map_or((text, ""), |(a, b)| (a, b.trim_start())),
    )
}

fn phase(s: &str) -> Option<bool> {
    match s {
        "http-request" => Some(false),
        "http-response" => Some(true),
        _ => None,
    }
}

pub(in crate::engine) fn flag(value: &str) -> Option<bool> {
    match value {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn script_body(opts: &mut HashMap<&str, &str>) -> Option<Option<ScriptBody>> {
    let declared = opts.remove("requires-body");
    let required = flag(declared.unwrap_or("false"))?;
    let binary = flag(opts.remove("binary-body-mode").unwrap_or("false"))?;
    let limit = match opts.remove("max-size") {
        Some("-1") if required => 0,
        value => value.unwrap_or("0").parse::<u32>().ok()?,
    };
    // Some request declarations retain a numeric cap after disabling body
    // access. Validate the cap, but never treat it as a request for a body.
    if !required && (binary || (declared.is_none() && limit != 0)) {
        return None;
    }
    let max_bytes = if limit == 0 {
        BODY_LIMIT
    } else {
        BODY_LIMIT.min(limit as usize)
    };
    Some(required.then_some(ScriptBody { binary, max_bytes }))
}

// Preserve regex escapes. A quoted field ends only at an unescaped matching quote.
pub(in crate::engine) fn token(text: &str, comma: bool) -> Option<(&str, &str)> {
    if let Some(quote) = text.chars().next().filter(|&c| matches!(c, '\'' | '"')) {
        let mut escaped = false;
        for (i, c) in text.char_indices().skip(1) {
            if !escaped && c == quote {
                return Some((&text[1..i], &text[i + 1..]));
            }
            escaped = !escaped && c == '\\';
        }
        return None;
    }
    let end = if comma {
        // Quantifiers such as {1,3} are part of an unquoted URL pattern.
        text.match_indices(',')
            .find(|(i, _)| {
                let tail = text[i + 1..].trim_start();
                tail.get(..tail.floor_char_boundary(64.min(tail.len())))
                    .unwrap_or_default()
                    .split_once('=')
                    .is_some_and(|(k, _)| {
                        !k.is_empty()
                            && k.trim_end()
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            })
            .map(|(i, _)| i)
    } else {
        text.find(char::is_whitespace)
    }
    .unwrap_or(text.len());
    Some((text[..end].trim_end(), &text[end..]))
}

/// Surge allows a quoted argument default to include a comma. Do not split
/// quoted defaults, or turn fragments after a comma into undeclared options.
pub(super) fn argument_entry(input: &str) -> Option<(&str, Option<&str>, &str)> {
    let (key, rest) = input.split_at(input.find([':', ',']).unwrap_or(input.len()));
    let (value, rest) = if let Some(value) = rest.strip_prefix(':') {
        let value = value.trim_start();
        let (value, rest) = if value.starts_with(['"', '\'']) {
            token(value, false)?
        } else {
            let (value, rest) = value.split_at(value.find(',').unwrap_or(value.len()));
            (value.trim_end(), rest)
        };
        (Some(value), rest.trim_start())
    } else {
        (None, rest)
    };
    let rest = if rest.is_empty() {
        rest
    } else {
        let rest = rest.strip_prefix(',')?.trim_start();
        if rest.is_empty() {
            return None;
        }
        rest
    };
    Some((key.trim(), value, rest))
}

pub(in crate::engine) fn fields(text: &str, comma: bool) -> Option<HashMap<&str, &str>> {
    parse_fields(text, comma, false)
}

pub(in crate::engine) fn panel_fields(text: &str) -> Option<HashMap<&str, &str>> {
    parse_fields(text, true, true)
}

// Some Map Local generators wrap a compact text payload in double quotes
// without escaping its internal quotes. The body can be incomplete JSON.
// Never search across a field boundary or absorb another assignment.
fn compact_map_text(input: &str) -> Option<(&str, &str)> {
    let (field, rest) = input.split_at(input.find(char::is_whitespace).unwrap_or(input.len()));
    let body = field.strip_prefix('"')?.strip_suffix('"')?;
    if !(body.starts_with("{\"") && body.ends_with('}')
        || body.starts_with("[\"") && body.ends_with(']'))
        || body.contains(['=', '\\'])
        || body.contains(char::is_control)
        || !body.matches('"').count().is_multiple_of(2)
    {
        return None;
    }
    Some((body, rest))
}

fn parse_fields(mut text: &str, comma: bool, panel: bool) -> Option<HashMap<&str, &str>> {
    let mut result = HashMap::new();
    let mut raw_text = false;
    while !text.is_empty() {
        // Some panel producers emit a quoted JSON display key in an INI list.
        // Only accept this variant at a field boundary and for display properties.
        let (key, data) = if panel && text.starts_with('"') {
            let (key, rest) = token(text, false)?;
            if !matches!(key, "title" | "content" | "icon" | "icon-color" | "style") {
                return None;
            }
            let data = rest.trim_start().strip_prefix(':')?.trim_start();
            if !data.starts_with('"') {
                return None;
            }
            (key, data)
        } else {
            text.split_once('=')?
        };
        let data = data.trim_start();
        let (value, rest) = if !comma && key.trim() == "data" {
            json_filter::quoted_json(data)
                .or_else(|| {
                    let field = compact_map_text(data)?;
                    raw_text = true;
                    Some(field)
                })
                .or_else(|| token(data, false))?
        } else if comma && key.trim() == "argument" {
            json_filter::quoted_json(data).or_else(|| token(data, comma))?
        } else if panel && !data.starts_with(['"', '\'']) {
            // An unquoted display value may contain commas. A quoted key
            // following one is a new field even when there is no later '='.
            let (value, rest) = token(data, true)?;
            if let Some((i, _)) = value
                .match_indices(',')
                .find(|(i, _)| value[i + 1..].trim_start().starts_with('"'))
            {
                (data[..i].trim_end(), &data[i..])
            } else {
                (value, rest)
            }
        } else {
            token(data, comma)?
        };
        if result.len() >= 32 || result.insert(key.trim(), value).is_some() {
            return None;
        }
        text = if rest.is_empty() {
            rest
        } else if comma {
            rest.trim_start().strip_prefix(',')?.trim_start()
        } else {
            rest.strip_prefix(char::is_whitespace)?.trim_start()
        };
    }
    if raw_text && result.get("data-type") != Some(&"text") {
        return None;
    }
    Some(result)
}

fn literal(s: &str) -> String {
    s.replace(r#"\""#, "\"").replace("\\'", "'")
}

pub(in crate::engine) fn payload(s: &str) -> String {
    if s.starts_with(['{', '[']) && json_filter::is_container(s) {
        s.to_owned()
    } else {
        literal(s)
    }
}

fn quoted(s: &str) -> Option<String> {
    if s.starts_with(['"', '\'']) {
        let (v, rest) = token(s, false)?;
        if !rest.is_empty() {
            return None;
        }
        Some(literal(v))
    } else {
        Some(s.into())
    }
}

pub(crate) fn header_allowed(name: &str, response: bool) -> bool {
    if response {
        matches!(
            name,
            "cache-control" | "referrer-policy" | "x-robots-tag" | "server"
        )
    } else {
        matches!(
            name,
            "user-agent" | "accept" | "accept-language" | "dnt" | "sec-gpc"
        )
    }
}

fn header(text: &str, response: bool) -> Option<Action> {
    let (op, text) = word(text)?;
    let (name, value) = word(text)?;
    let name = quoted(name)?.to_ascii_lowercase();
    let clear_alt_svc = name == "alt-svc"
        && (op == "header-del"
            || (matches!(op, "header-add" | "header-replace") && value == "clear"));
    let remove_validator = !response
        && op == "header-del"
        && matches!(name.as_str(), "if-none-match" | "if-modified-since");
    let named_operation = !response
        && matches!(
            (name.as_str(), op),
            ("methodname", "header-replace-regex")
                | (
                    "x-tf-isp" | "x-reddit-translations",
                    "header-add" | "header-del"
                )
                | ("x-bili-network-bin", "header-replace")
        );
    if !(header_allowed(&name, response) || clear_alt_svc || remove_validator || named_operation)
        || value.len() > 4096
    {
        return None;
    }
    let field = || HeaderValue::from_bytes(quoted(value)?.as_bytes()).ok();
    let edit = match op {
        "header-add" => HeaderEdit::Add(field()?),
        "header-replace" => HeaderEdit::Replace(field()?),
        "header-del" if value.is_empty() => HeaderEdit::Delete,
        "header-replace-regex" => {
            let (re, template) = token(value, false)?;
            if re.is_empty() || template.is_empty() {
                return None;
            }
            HeaderEdit::Substitute(Substitution::new(
                re,
                &quoted(template.trim_start())?,
                false,
            )?)
        }
        _ => return None,
    };
    Some(Action::Header(
        HeaderName::from_bytes(name.as_bytes()).ok()?,
        edit,
    ))
}

// A compressed replacement only takes effect for mandatory body inspection.
// Do not accept wildcards, quality parameters, duplicates or stacked codings.
fn supported_encodings(value: &str) -> bool {
    let mut seen = 0u8;
    for item in value.split(',') {
        let bit = match item.trim() {
            "gzip" => 1,
            "deflate" => 2,
            "br" => 4,
            _ => return false,
        };
        if seen & bit != 0 {
            return false;
        }
        seen |= bit;
    }
    true
}

// Lower a complete Quantumult X field replacement to a structured edit. Never
// construct a raw header block or allow a capture to insert a second field.
fn qx_header(op: &str, data: &str, response: bool) -> Option<Action> {
    let (pattern, replacement) = data.split_once(&format!(" {op} "))?;
    let name = pattern
        .strip_prefix(r"(\r\n)")?
        .strip_suffix(r":.+(\r\n)")?;
    let value = replacement
        .strip_prefix("$1")?
        .strip_prefix(name)?
        .strip_prefix(':')?
        .strip_suffix("$2")?
        .trim();
    let key = name.to_ascii_lowercase();
    if !(header_allowed(&key, response)
        || (!response
            && key == "accept-encoding"
            && (value == "identity" || supported_encodings(value))))
        || value.len() > 4096
        || value.contains(['$', '\\'])
        || value.contains(char::is_control)
    {
        return None;
    }
    Some(Action::Header(
        HeaderName::from_bytes(key.as_bytes()).ok()?,
        HeaderEdit::Replace(HeaderValue::from_bytes(value.as_bytes()).ok()?),
    ))
}

fn inert_mime(mime: &str) -> bool {
    matches!(
        mime,
        "application/json"
            | "text/plain"
            | "text/plain; charset=utf-8"
            | "application/json; charset=utf-8"
            | "application/octet-stream"
            | "image/gif"
            | "image/png"
            | "image/jpeg"
            | "image/webp"
    )
}

fn local(status: u16, body: Vec<u8>, mime: &str, headers: Option<&str>) -> Option<Action> {
    if !(200..=599).contains(&status)
        || body.len() > BODY_LIMIT
        || (matches!(status, 204 | 205 | 304) && !body.is_empty())
    {
        return None;
    }
    let mut fields = Vec::new();
    let mut content_type = HeaderValue::from_bytes(mime.as_bytes()).ok()?;
    let mut explicit_type = false;
    if let Some(headers) = headers {
        if headers.len() > 8192 {
            return None;
        }
        let decoded;
        let (headers, delimiter) = if headers.eq_ignore_ascii_case("application/json") {
            ("Content-Type:application/json", '|')
        } else if headers.contains(':') {
            (headers, '|')
        } else {
            decoded = String::from_utf8(base64_decode(headers)?).ok()?;
            (decoded.trim_end(), '\n')
        };
        for field in headers.split(delimiter) {
            let (name, value) = field.split_once(':')?;
            let name = name.trim().to_ascii_lowercase();
            let value = HeaderValue::from_bytes(value.trim().as_bytes()).ok()?;
            if name == "content-type" {
                if explicit_type {
                    return None;
                }
                explicit_type = true;
                let mime = value.to_str().ok()?.to_ascii_lowercase();
                if mime == "text/html" {
                    // Some APIs label an inline JSON document as HTML. Keep
                    // the declared type only for inert, fully checked bytes.
                    // File bindings have no body at compile time and fail here.
                    if body.contains(&b'<')
                        || !json_filter::is_container(std::str::from_utf8(&body).ok()?)
                    {
                        return None;
                    }
                    fields.push((
                        HeaderName::from_static("content-security-policy"),
                        HeaderValue::from_static("default-src 'none'; sandbox"),
                    ));
                } else if !inert_mime(&mime) {
                    return None;
                }
                content_type = value;
            } else if header_allowed(&name, true)
                || (name == "bili-status-code" && value.to_str().ok()?.parse::<i32>().is_ok())
            {
                fields.push((HeaderName::from_bytes(name.as_bytes()).ok()?, value));
            } else {
                return None;
            }
        }
    }
    fields.push((HeaderName::from_static("content-type"), content_type));
    Some(Action::Local(Local {
        code: StatusCode::from_u16(status),
        body: body.into(),
        fields,
    }))
}

// A QX Data file is a host-selected byte snapshot, never a path on this
// machine. Keep its namespace disjoint from downloadable Map Local URLs.
fn qx_echo(data: &str) -> Option<Action> {
    let (head, name) = data.split_once(" echo-response ")?;
    if head.len() > 8192
        || name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.ends_with('.')
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return None;
    }
    let mut fields = head.split(r"\r\n");
    let mime = fields.next()?.trim().to_ascii_lowercase();
    let html = matches!(mime.as_str(), "text/html" | "text/html; charset=utf-8");
    if !html && !inert_mime(&mime) {
        return None;
    }
    let Action::Local(mut reply) = local(200, Vec::new(), &mime, None)? else {
        return None;
    };
    if html {
        reply.fields.push((
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(
                "default-src 'none'; sandbox; base-uri 'none'; form-action 'none'",
            ),
        ));
        reply.fields.push((
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ));
    }
    for line in fields {
        let (key, value) = line.split_once(':')?;
        let key = key.to_ascii_lowercase();
        if !header_allowed(&key, true)
            || reply.fields.iter().any(|(k, _)| k.as_str() == key)
            || value.contains(['\\', '|'])
            || value.contains(char::is_control)
        {
            return None;
        }
        reply.fields.push((
            HeaderName::from_bytes(key.as_bytes()).ok()?,
            HeaderValue::from_bytes(value.trim().as_bytes()).ok()?,
        ));
    }
    Some(Action::File(
        MapFile {
            url: format!("qx-data:{name}"),
            update_interval: -1,
        },
        reply,
    ))
}

fn map_local(text: &str) -> Option<Action> {
    let mut fields = fields(text, false)?;
    let status = fields.remove("status-code").unwrap_or("200").parse().ok()?;
    let headers = fields.remove("header");
    let (data, mime) = match fields.remove("data-type").unwrap_or("file") {
        "file" => {
            let data = fields.remove("data")?;
            let update_interval = fields
                .remove("update-interval")
                .unwrap_or("86400")
                .parse()
                .ok()?;
            if !data.starts_with("https://") || data.trim() != data || !fields.is_empty() {
                return None;
            }
            let url = resource_url(data).ok()?;
            let path = crate::common::http::parse_url(&url).ok()?.path_and_query;
            let path = path.as_str().split('?').next()?;
            let extension = path
                .rsplit('/')
                .next()?
                .rsplit_once('.')
                .map_or("", |(_, ext)| ext);
            let mime = match extension.to_ascii_lowercase().as_str() {
                "json" => "application/json",
                "txt" => "text/plain; charset=utf-8",
                "gif" => "image/gif",
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "webp" => "image/webp",
                _ => "application/octet-stream",
            };
            let Action::Local(reply) = local(status, vec![], mime, headers)? else {
                return None;
            };
            return Some(Action::File(
                MapFile {
                    url,
                    update_interval,
                },
                reply,
            ));
        }
        "tiny-gif" => (super::TINY_GIF.to_vec(), "image/gif"),
        "text" => (
            payload(fields.remove("data")?).into_bytes(),
            "text/plain; charset=utf-8",
        ),
        "base64" => (
            base64_decode(fields.remove("data")?)?,
            "application/octet-stream",
        ),
        _ => return None,
    };
    if !fields.is_empty() {
        return None;
    }
    local(status, data, mime, headers)
}

/// `$1$3` retains the complete origin and the rest of the URL, omitting
/// only one `&key=digits` capture. No alternations or extra captures.
pub(in crate::engine) fn numeric_query_redirect(pattern: &str) -> bool {
    let Some((prefix, key)) = pattern
        .strip_prefix(r"(^https?:\/\/")
        .and_then(|s| s.strip_suffix(r"=\d+)(.+)"))
        .and_then(|s| s.split_once(")(&"))
    else {
        return false;
    };
    let Some((host, path)) = prefix.strip_suffix(".+").and_then(|s| s.split_once(r"\/")) else {
        return false;
    };
    let label = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    };
    host.replace(r"\.", ".").split('.').all(label)
        && path.split(r"\/").all(|s| s.is_empty() || label(s))
        && label(key)
}

fn rewrite(pattern: &str, op: &str, target: &str) -> Option<Action> {
    match op {
        "reject" | "reject-200" | "reject-403" | "reject-img" | "reject-dict"
        | "reject-dictionary" | "reject-array" | "reject-tinygif" | "reject-204"
            if matches!(target, "" | "_" | "-") =>
        {
            match op {
                "reject-dict" | "reject-dictionary" => {
                    local(200, b"{}".to_vec(), "application/json", None)
                }
                "reject-array" => local(200, b"[]".to_vec(), "application/json", None),
                "reject-img" | "reject-tinygif" => {
                    local(200, super::TINY_GIF.to_vec(), "image/gif", None)
                }
                _ => local(
                    op.strip_prefix("reject-").unwrap_or("403").parse().ok()?,
                    vec![],
                    "text/plain",
                    None,
                ),
            }
        }
        "header" | "302" | "307" => {
            let lowered = pattern::path_exclusion(pattern, true);
            let captured_origin = op != "header"
                && target.starts_with("$1$")
                && ((pattern.starts_with("(^") && lowered.is_some())
                    || (op == "302" && target == "$1$3" && numeric_query_redirect(pattern))
                    || pattern.starts_with(r"^(http:\/\/)")
                    || pattern.starts_with(r"^(https:\/\/)"));
            if !(target.starts_with("https://")
                || target.starts_with("http://")
                || target.starts_with('/')
                || captured_origin)
            {
                return None;
            }
            let query = pattern::query_suffix(pattern);
            let pattern = lowered
                .as_ref()
                .map_or_else(|| query.as_deref().unwrap_or(pattern), |(s, _)| s.as_str());
            let code = if op == "header" {
                None
            } else {
                Some(StatusCode::from_u16(op.parse().ok()?))
            };
            Some(Action::Rewrite(
                Substitution::new(pattern, target, false)?,
                code,
            ))
        }
        _ => None,
    }
}

impl Builder {
    fn qx_script(&mut self, data: &str, body: Option<ScriptBody>, echo: bool) -> Option<Action> {
        let (path, options) = word(data)?;
        let path = if options.is_empty() {
            path
        } else {
            path.strip_suffix(',').unwrap_or(path)
        };
        if !options.is_empty() {
            let mut metadata = fields(options, true)?;
            if let Some(interval) = metadata.remove("script-update-interval") {
                interval.parse::<i32>().ok()?;
            }
            if let Some(icon) = metadata.remove("img-url") {
                resource_url(icon).ok()?;
            }
            metadata.remove("tag");
            if !metadata.is_empty() {
                return None;
            }
        }
        self.script(
            path,
            body,
            None,
            if echo {
                ScriptKind::Echo
            } else {
                ScriptKind::Qx
            },
        )
    }

    fn script(
        &mut self,
        path: &str,
        body: Option<ScriptBody>,
        argument: Option<String>,
        kind: ScriptKind,
    ) -> Option<Action> {
        if !path.starts_with("https://") || argument.as_ref().is_some_and(|s| s.len() > 4096) {
            return None;
        }
        let path = resource_url(path).ok()?;
        let index = if let Some(index) = self.scripts.iter().position(|s| *s == path) {
            index
        } else {
            if self.scripts.len() >= 64 {
                return None;
            }
            self.scripts.push(path);
            self.scripts.len() - 1
        };
        Some(Action::Script {
            index,
            body,
            argument: argument.map(Into::into),
            kind,
        })
    }

    fn script_line<'a>(&mut self, line: &'a str) -> Option<(&'a str, Rule)> {
        let (first, rest) = word(line)?;
        let (response, pattern, mut opts) = if let Some(response) = phase(first) {
            let (pattern, data) = word(rest)?;
            (response, pattern, fields(data, true)?)
        } else {
            let mut opts = fields(line.split_once('=')?.1.trim(), true)?;
            (phase(opts.remove("type")?)?, opts.remove("pattern")?, opts)
        };
        let body = script_body(&mut opts)?;
        // Source runtime and refresh settings describe the replaced JS. The
        // host supplies a local, metered WASM instance with no network imports.
        if let Some(engine) = opts.remove("engine")
            && !matches!(engine, "jsc" | "webview" | "auto")
        {
            return None;
        }
        if let Some(interval) = opts.remove("script-update-interval") {
            interval.parse::<i32>().ok()?;
        }
        if let Some(seconds) = opts.remove("timeout")
            && seconds.parse::<u32>().ok()? == 0
        {
            return None;
        }
        // Debug logging is always disabled for replacements. Reject a source
        // that requires it instead of exposing request or response contents.
        if flag(opts.remove("debug").unwrap_or("false"))? {
            return None;
        }
        // A host can expand an optional ability to an empty string. A nonempty
        // declaration still requires a capability that the WASM host lacks.
        if opts
            .remove("ability")
            .is_some_and(|value| !value.is_empty())
        {
            return None;
        }
        let arg = opts.remove("argument").map(payload);
        let path = opts.remove("script-path")?;
        opts.remove("tag");
        if !opts.is_empty() {
            return None;
        }
        Some((
            pattern,
            Rule::new(response, self.script(path, body, arg, ScriptKind::Surge)?),
        ))
    }

    /// Normalize a narrowly defined broken capture pair into a whole-field
    /// edit. The caller records the original line and recompiles the result.
    pub(in crate::engine) fn repair_qx_encoding(section: &str, line: &str) -> Option<String> {
        if !matches!(section, "" | "rewrite_local") || line.len() > 65536 {
            return None;
        }
        let (pattern, action) = word(line)?;
        let value = action.strip_prefix(
            r"url request-header (\r\n)Accept-Encoding:.+ request-header $Accept-Encoding: ",
        )?;
        if value.len() > 64 || !supported_encodings(value) || value.contains(char::is_control) {
            return None;
        }
        Some(format!(
            r"{pattern} url request-header (\r\n)Accept-Encoding:.+(\r\n) request-header $1Accept-Encoding: {value}$2"
        ))
    }

    // An empty program is invalid in jq. A host may explicitly discard a
    // literal '' only when the directive, URL and remaining syntax are valid.
    pub(in crate::engine) fn empty_jq(section: &str, line: &str) -> bool {
        let Some(prefix) = line
            .strip_suffix("''")
            .filter(|s| s.ends_with(char::is_whitespace))
        else {
            return false;
        };
        let mut parts = prefix.split_whitespace();
        let pattern = match (
            section,
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            (
                "body rewrite",
                Some("http-request-jq" | "http-response-jq"),
                Some(pattern),
                None,
                None,
            )
            | (
                "" | "rewrite_local",
                Some(pattern),
                Some("url"),
                Some("jsonjq-request-body" | "jsonjq-response-body"),
                None,
            ) => pattern,
            _ => return false,
        };
        pattern.len() <= 4096
            && !pattern.contains("{{{")
            && pattern::compile(pattern, true).is_some()
    }

    pub(super) fn action<'a>(&mut self, section: &str, line: &'a str) -> Option<(&'a str, Rule)> {
        if section == "script" {
            return self.script_line(line);
        }
        let (first, rest) = word(line)?;
        if section == "body rewrite" && matches!(first, "http-request-jq" | "http-response-jq") {
            let (mut pattern, mut source) = word(rest)?;
            if phase(pattern).is_some() && pattern == first.strip_suffix("-jq")? {
                (pattern, source) = word(source)?;
            }
            let source = source.strip_prefix('\'')?.strip_suffix('\'')?;
            return Some((
                pattern,
                Rule::new(
                    first == "http-response-jq",
                    Action::Json(json_filter::Filter::compile(source)?),
                ),
            ));
        }
        let mut response = false;
        let (pattern, rest) = if matches!(section, "header rewrite" | "body rewrite" | "rewrite")
            && let Some(dir) = phase(first)
        {
            response = dir;
            word(rest)?
        } else {
            (first, rest)
        };
        let mut request = None;
        let action = match section {
            "map local" => map_local(rest)?,
            "header rewrite" => header(rest, response)?,
            "body rewrite" if phase(first).is_some() => {
                let mut rest = rest;
                let mut pairs = Vec::new();
                while !rest.is_empty() {
                    let (re, tail) = token(rest, false)?;
                    if tail.trim_start().is_empty() || pairs.len() >= 16 {
                        return None;
                    }
                    let (replacement, tail) = token(tail.trim_start(), false)?;
                    pairs.push(Substitution::new(re, &literal(replacement), true)?);
                    rest = tail.trim_start();
                }
                if pairs.is_empty() {
                    return None;
                }
                Action::Body(pairs)
            }
            "url rewrite" | "rewrite" => {
                let (target, op) = word(rest)?;
                if target.starts_with("header-") {
                    header(rest, response)?
                } else if response {
                    return None;
                } else if section == "rewrite"
                    && target == "mock-response-body"
                    && phase(first).is_none()
                {
                    map_local(op)?
                } else if target == "url" && op.starts_with("reject") {
                    rewrite(pattern, op, "")?
                } else if target.starts_with("reject") && op.is_empty() {
                    rewrite(pattern, target, "")?
                } else if matches!(target, "302" | "307" | "header") {
                    rewrite(pattern, target, op)?
                } else {
                    rewrite(pattern, if op.is_empty() { "header" } else { op }, target)?
                }
            }
            "" | "rewrite_local" => {
                let (url, tail) = word(rest)?;
                if matches!(url, "_" | "-") && tail.starts_with("reject") {
                    return Some((pattern, Rule::new(response, rewrite(pattern, tail, url)?)));
                }
                let rest = if url == "url" {
                    tail
                } else {
                    let (test, action) = rest.split_once(" url-and-header ")?;
                    request = Some(Box::new(RequestTest::parse(test)?));
                    action
                };
                let (op, data) = word(rest)?;
                match op {
                    "echo-response" => qx_echo(data)?,
                    // QX documents an empty 404 for the unqualified URL reject.
                    "reject" if data.is_empty() => local(404, Vec::new(), "text/plain", None)?,
                    "script-request-body"
                    | "script-response-body"
                    | "script-request-header"
                    | "script-response-header"
                    | "script-echo-response"
                    | "script-analyze-echo-response" => {
                        response = op.starts_with("script-response");
                        let echo = op.ends_with("-echo-response");
                        let body = (op.ends_with("-body") || op == "script-analyze-echo-response")
                            .then_some(ScriptBody {
                                binary: false,
                                max_bytes: BODY_LIMIT,
                            });
                        self.qx_script(data, body, echo)?
                    }
                    "jsonjq-request-body" | "jsonjq-response-body" => {
                        response = op == "jsonjq-response-body";
                        let source = data.strip_prefix('\'')?.strip_suffix('\'')?;
                        Action::Json(json_filter::Filter::compile(source)?)
                    }
                    "request-body" | "response-body" => {
                        response = op == "response-body";
                        let (re, template) = data.split_once(&format!(" {op} "))?;
                        Action::Body(vec![Substitution::new(re, template, true)?])
                    }
                    "request-header" | "response-header" => {
                        response = op == "response-header";
                        qx_header(op, data, response)?
                    }
                    "302" => match AppSearch::parse(data) {
                        Some(app) => {
                            Action::AppSearch(Substitution::new(pattern, "$1", false)?, app)
                        }
                        None => rewrite(pattern, op, data)?,
                    },
                    _ => rewrite(pattern, op, data)?,
                }
            }
            _ => return None,
        };
        let mut rule = Rule::new(response, action);
        rule.request = request;
        Some((pattern, rule))
    }
}
