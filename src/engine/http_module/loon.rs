//! Resolve Loon argument lists before compiling the HTTP manifest. Only a
//! complete script argument slot can reference a declaration. Preserve line
//! numbers and never interpolate into a pattern, URL, rule or header.
use super::{Error, HashMap, ModuleArgument, Result, syntax};
use crate::engine::Config;
use std::collections::HashSet;

fn name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
}

fn safe(s: &str) -> bool {
    s.len() <= 4096
        && s.trim() == s
        && !s.contains(char::is_control)
        && !s.contains([',', '[', ']', '{', '}', '\'', '"', '\\', '='])
}

fn declaration<'a>(
    line: &'a str,
    overrides: &'a HashMap<String, String>,
    number: usize,
    fields: Option<&mut Vec<ModuleArgument>>,
) -> Option<(&'a str, &'a str)> {
    let (key, rest) = line.split_once('=')?;
    let key = key.trim();
    if !name(key) {
        return None;
    }
    let (kind, mut tail) = rest.split_once(',')?;
    let mut choices = Vec::new();
    loop {
        tail = tail.trim_start();
        if tail
            .split_once('=')
            .is_some_and(|(k, _)| matches!(k.trim_end(), "tag" | "desc"))
        {
            let labels = syntax::fields(tail, true)?;
            if labels.keys().any(|k| !matches!(*k, "tag" | "desc")) {
                return None;
            }
            break;
        }
        let (entry, rest) = if tail.starts_with(['\'', '"']) {
            syntax::token(tail, true)?
        } else {
            tail.split_at(tail.find(',').unwrap_or(tail.len()))
        };
        if choices.len() >= 64 || !safe(entry) || choices.contains(&entry) {
            return None;
        }
        choices.push(entry);
        if rest.trim().is_empty() {
            break;
        }
        tail = rest.trim_start().strip_prefix(',')?;
    }
    let value = overrides.get(key).map_or(*choices.first()?, String::as_str);
    let kind = kind.trim();
    let resolved = match kind {
        "switch" if choices.len() == 1 => {
            syntax::flag(choices[0])?;
            if syntax::flag(value)? {
                "true"
            } else {
                "false"
            }
        }
        "input" if choices.len() == 1 && safe(value) => value,
        "select" if choices.len() > 1 && !choices.contains(&"") && choices.contains(&value) => {
            value
        }
        _ => return None,
    };
    if let Some(fields) = fields {
        fields.push(ModuleArgument {
            name: key.to_owned(),
            line: number,
            kind: match kind {
                "switch" => "switch",
                "select" => "select",
                _ => "input",
            },
            required: false,
            has_default: true,
            choices: if kind == "select" {
                choices.into_iter().map(str::to_owned).collect()
            } else {
                Vec::new()
            },
        });
    }
    Some((key, resolved))
}

/// The resolved argument has the same positional form as the source. An
/// unquoted comma inside a value could otherwise introduce a new option.
fn script<'a>(
    line: &str,
    values: &HashMap<&'a str, &'a str>,
    used: &mut HashSet<&'a str>,
) -> Option<String> {
    let (kind, rest) = line.split_once(char::is_whitespace)?;
    if !matches!(kind, "http-request" | "http-response") {
        return None;
    }
    let (_, fields) = rest.trim_start().split_once(char::is_whitespace)?;
    let fields = syntax::fields(fields.trim_start(), true)?;
    let Some(&slot) = fields.get("argument").filter(|s| s.contains('{')) else {
        return Some(line.to_owned());
    };
    let list = slot.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    let start = slot.as_ptr().addr().checked_sub(line.as_ptr().addr())?;
    let mut out = line.get(..start)?.to_owned();
    if list.is_some() {
        out.push('[');
    }
    for (i, item) in list.unwrap_or(slot).split(',').enumerate() {
        if i > 0 {
            if list.is_none() || i >= 128 {
                return None;
            }
            out.push(',');
        }
        let key = item.trim().strip_prefix('{')?.strip_suffix('}')?;
        let (&key, &value) = values.get_key_value(key)?;
        used.insert(key);
        out.push_str(value);
        if out.len() - start > 4096 {
            return None;
        }
    }
    if list.is_some() {
        out.push(']');
    }
    if out.len() - start > 4096 {
        return None;
    }
    out.push_str(line.get(start + slot.len()..)?);
    Some(out)
}

pub(super) fn expand(
    text: &str,
    overrides: &HashMap<String, String>,
    mut fields: Option<&mut Vec<ModuleArgument>>,
) -> Result<String> {
    let text = text.trim_start_matches('\u{feff}');
    let invalid =
        |line: usize| Error::config(format!("Invalid Loon argument at module line {line}"));
    let mut values = HashMap::new();
    let mut declared = false;
    let mut inside = false;
    let comment = |s: &str| s.is_empty() || s.starts_with(['#', ';']) || s.starts_with("//");
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(tag) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            inside = tag.trim().eq_ignore_ascii_case("argument");
            if inside && std::mem::replace(&mut declared, true) {
                return Err(invalid(i + 1));
            }
        } else if inside && !comment(line) {
            let (key, value) = declaration(line, overrides, i + 1, fields.as_deref_mut())
                .ok_or_else(|| invalid(i + 1))?;
            if values.len() >= 128 || values.insert(key, value).is_some() {
                return Err(invalid(i + 1));
            }
        }
    }
    if values.is_empty() || overrides.keys().any(|k| !values.contains_key(k.as_str())) {
        return Err(Error::config("Empty or unknown Loon argument"));
    }
    // A form query validates the same slots and byte limits as an import, but
    // does not need a second copy of the complete expanded document.
    let mut out = fields.is_none().then(|| String::with_capacity(text.len()));
    let mut expanded_len = 0;
    let mut used = HashSet::new();
    let mut section = "";
    for (i, raw) in text.split_inclusive('\n').enumerate() {
        let line = raw.trim();
        if let Some(tag) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = tag.trim();
        }
        let replacement;
        let content = if section.eq_ignore_ascii_case("argument") {
            ""
        } else if section.eq_ignore_ascii_case("script")
            && !comment(line)
            && !line.starts_with('[')
            && line.contains('{')
        {
            replacement = script(line, &values, &mut used).ok_or_else(|| invalid(i + 1))?;
            &replacement
        } else {
            raw.trim_end_matches('\n')
        };
        let newline = raw.ends_with('\n');
        expanded_len += content.len() + usize::from(newline);
        if expanded_len > Config::MAX_PROFILE_BYTES {
            return Err(invalid(i + 1));
        }
        if let Some(out) = &mut out {
            out.push_str(content);
            if newline {
                out.push('\n');
            }
        }
    }
    if used.len() != values.len() {
        return Err(Error::config("Unused Loon argument"));
    }
    Ok(out.unwrap_or_default())
}
