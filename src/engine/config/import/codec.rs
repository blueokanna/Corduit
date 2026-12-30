//! Document boundaries shared by profiles and subscriptions.
use super::{CheckedValue, Config, Result, Value, invalid, yaml};
use nextjson::formats::{Toml, decode_with};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

const MAX_ITEMS: usize = 524_288;
const MAX_DEPTH: usize = 48;

pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    read_limited(path, Config::MAX_PROFILE_BYTES)
}

pub(crate) fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut data))
        .map_err(|e| invalid("$", &format!("cannot read profile or provider: {e}")))?;
    if data.len() > limit {
        return Err(invalid("$", &format!("document exceeds {limit} bytes")));
    }
    Ok(data)
}

fn check_size(len: usize) -> Result<()> {
    if len > Config::MAX_PROFILE_BYTES {
        return Err(invalid("$", "document exceeds 16 MiB"));
    }
    Ok(())
}

pub(crate) fn json(input: &str) -> Result<Value> {
    check_size(input.len())?;
    nextjson::from_str::<CheckedValue>(input.trim_start_matches('\u{feff}'))
        .map(|v| v.0)
        .map_err(|_| invalid("$", "invalid JSON or duplicate key"))
}

pub(crate) fn is_json(input: &str) -> bool {
    input
        .trim_start()
        .strip_prefix('{')
        .is_some_and(|rest| rest.trim_start().starts_with(['"', '}']))
}

pub(crate) fn profile_text(input: &str) -> Result<Value> {
    check_size(input.len())?;
    text(input.trim_start_matches('\u{feff}'), true)
}

fn text(input: &str, profile: bool) -> Result<Value> {
    if is_json(input) {
        json(input)
    } else if super::openvpn::matches(input) {
        super::openvpn::document(input, profile)
    } else if input.trim_start().starts_with('<') {
        Err(invalid(
            "$",
            "expected subscription content, received markup",
        ))
    } else if let Some(list) = super::links::list(input) {
        super::links::document(&list, profile)
    } else {
        yaml::decode(input)
    }
}

pub(crate) fn subscription(input: &str) -> Result<Value> {
    check_size(input.len())?;
    let input = input.trim_start_matches('\u{feff}');
    let first = input
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty() && !s.starts_with('#'))
        .unwrap_or("");
    if first.starts_with("[[")
        || first
            .strip_prefix("proxies")
            .is_some_and(|s| s.trim_start().starts_with('='))
    {
        return toml(input);
    }
    if let Some(rest) = input.trim_start().strip_prefix('[') {
        let rest = rest.trim_start();
        if rest.starts_with(']') || is_json(rest) {
            return json(input);
        }
    }
    text(input, false)
}

pub(crate) fn rule_yaml(input: &str) -> Result<Value> {
    yaml::decode_with_limit(input, 32 * 1024 * 1024)
}

pub(crate) fn toml(input: &str) -> Result<Value> {
    check_size(input.len())?;
    let input = input.trim_start_matches('\u{feff}');
    let input = check_toml(input)?;
    decode_with::<CheckedValue, _>(input.as_bytes(), Toml)
        .map(|v| v.0)
        .map_err(|_| invalid("$", "invalid TOML or duplicate key"))
}

// NextJson 0.1.6 inserts inline-table keys before exposing its token stream.
// Check uniqueness before that insertion, and bound dotted paths independently
// of array depth. Quoted strings and comments never contribute structural tokens.
fn check_toml(input: &str) -> Result<std::borrow::Cow<'_, str>> {
    let bytes = input.as_bytes();
    let mut normalized = String::new();
    let mut copied = 0;
    let mut inline = Vec::<(usize, usize, HashSet<String>)>::new();
    let (mut depth, mut dots, mut items) = (0usize, 0, 0);
    let mut in_key = true;
    let mut header_start = None;
    let mut table_depth = 0;
    let mut table_bytes = 0;
    let mut path_budget = Config::MAX_PROFILE_BYTES * 4;
    let mut value_depth = 0;
    let mut i = 0;
    while i < bytes.len() {
        // The NextJson document parser only skips one run of separators
        // between statements. Omit complete blank and comment-only lines.
        if depth == 0 && (i == 0 || bytes[i - 1] == b'\n') {
            let mut first = i;
            while matches!(bytes.get(first), Some(b' ' | b'\t' | b'\r')) {
                first += 1;
            }
            if matches!(bytes.get(first), Some(b'#' | b'\n') | None) {
                normalized.push_str(&input[copied..i]);
                i = bytes[first..]
                    .iter()
                    .position(|&v| v == b'\n')
                    .map_or(bytes.len(), |n| first + n + 1);
                copied = i;
                continue;
            }
        }
        let b = bytes[i];
        match b {
            b'#' => {
                i += bytes[i..]
                    .iter()
                    .position(|&v| v == b'\n')
                    .unwrap_or(bytes.len() - i);
                continue;
            }
            b'\'' | b'"' => {
                let string_start = i;
                let width = if bytes[i..].starts_with(&[b; 3]) {
                    3
                } else {
                    1
                };
                i += width;
                while i < bytes.len() && !bytes[i..].starts_with(&[b; 3][..width]) {
                    i += if b == b'"' && bytes[i] == b'\\' { 2 } else { 1 };
                }
                if i >= bytes.len() {
                    return Err(invalid("$", "unterminated TOML string"));
                }
                i += width;
                if width == 3 {
                    if in_key {
                        return Err(invalid("$", "multiline TOML key"));
                    }
                    let end = i;
                    while bytes.get(i) == Some(&b) {
                        i += 1;
                    }
                    if i - end > 2 {
                        return Err(invalid("$", "invalid TOML closing quotes"));
                    }
                    normalized.push_str(&input[copied..string_start]);
                    normalize_multiline(
                        &mut normalized,
                        &input[string_start..end],
                        &input[end..i],
                    )?;
                    check_size(normalized.len())?;
                    copied = i;
                }
                continue;
            }
            b'[' | b'{' => {
                if depth == 0 && in_key && b == b'[' {
                    header_start = Some(i);
                }
                depth += 1;
                items += 1;
                if value_depth + depth > MAX_DEPTH {
                    return Err(invalid("$", "TOML nesting exceeds 48 levels"));
                }
                if b == b'{' {
                    inline.push((depth, i + 1, HashSet::new()));
                }
            }
            b']' | b'}' => {
                if depth == 0 || (b == b'}') != inline.last().is_some_and(|t| t.0 == depth) {
                    return Err(invalid("$", "unbalanced TOML delimiters"));
                }
                if b == b'}' {
                    inline.pop();
                }
                depth -= 1;
                if depth == 0
                    && let Some(start) = header_start.take()
                {
                    table_depth = dots + 1 + usize::from(bytes[start..].starts_with(b"[["));
                    table_bytes = i + 1 - start;
                    if table_depth > MAX_DEPTH {
                        return Err(invalid("$", "TOML table is too deep"));
                    }
                }
            }
            b',' => {
                items += 1;
                if let Some((d, start, _)) = inline.last_mut()
                    && *d == depth
                {
                    *start = i + 1;
                }
            }
            b'=' => {
                items += 1;
                if depth == 0 {
                    value_depth = table_depth + dots + 1;
                    if value_depth > MAX_DEPTH {
                        return Err(invalid("$", "TOML path is too deep"));
                    }
                    // NextJson clones the active table path on every assignment.
                    path_budget = path_budget
                        .checked_sub(table_bytes)
                        .ok_or_else(|| invalid("$", "TOML table path budget exceeded"))?;
                }
                in_key = false;
                if let Some((d, start, seen)) = inline.last_mut() {
                    if *d != depth {
                        return Err(invalid("$", "unexpected inline assignment"));
                    }
                    let key = input[*start..i].trim();
                    *start = i + 1;
                    let key = if key.starts_with(['\'', '"']) {
                        let doc: Value = decode_with(format!("k = {key}").as_bytes(), Toml)
                            .map_err(|_| invalid("$", "invalid TOML inline key"))?;
                        doc.get("k")
                            .and_then(Value::as_str)
                            .ok_or_else(|| invalid("$", "invalid TOML inline key"))?
                            .to_owned()
                    } else if key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        key.to_owned()
                    } else {
                        return Err(invalid("$", "use a table header for dotted inline keys"));
                    };
                    if !seen.insert(key) {
                        return Err(invalid("$", "duplicate TOML inline key"));
                    }
                }
            }
            b'\n' if depth == 0 => {
                dots = 0;
                value_depth = 0;
                in_key = true;
            }
            b'.' if in_key => {
                dots += 1;
                items += 1;
                if dots >= MAX_DEPTH {
                    return Err(invalid("$", "TOML path exceeds 48 segments"));
                }
            }
            _ => {}
        }
        if items > MAX_ITEMS {
            return Err(invalid("$", "too many TOML entries"));
        }
        i += 1;
    }
    if depth != 0 {
        return Err(invalid("$", "unbalanced TOML delimiters"));
    }
    if copied == 0 {
        return Ok(std::borrow::Cow::Borrowed(input));
    }
    normalized.push_str(&input[copied..]);
    check_size(normalized.len())?;
    Ok(std::borrow::Cow::Owned(normalized))
}

// NextJson 0.1.6 trims trailing whitespace in multiline strings. A sentinel
// keeps even escaped trailing whitespace intact when decoding credentials.
fn normalize_multiline(out: &mut String, token: &str, quotes: &str) -> Result<()> {
    let (prefix, delimiter) = token.split_at(token.len() - 3);
    let doc: Value = decode_with(format!("k = {prefix}!{delimiter}").as_bytes(), Toml)
        .map_err(|_| invalid("$", "invalid TOML multiline value"))?;
    let value = doc
        .get("k")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_suffix('!'))
        .ok_or_else(|| invalid("$", "invalid TOML multiline value"))?;
    let quoted = nextjson::to_string(&format!("{value}{quotes}"))
        .map_err(|_| invalid("$", "cannot encode TOML string"))?;
    out.push_str(&quoted);
    Ok(())
}

pub(super) fn binary_options() -> rustbinary::Config {
    rustbinary::options()
        .with_limit(Config::MAX_PROFILE_BYTES as u64)
        .with_collection_limit(MAX_ITEMS as u64)
        .with_value_limit(MAX_ITEMS as u64)
        .with_depth_limit(MAX_DEPTH)
        .reject_trailing_bytes()
}
