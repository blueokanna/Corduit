//! Inspect the same declarations used for expansion, before a host has values.
use super::{Error, HashMap, Result, argument_name, loon, strip_preamble_notes, syntax};
use crate::engine::{Config, module_tasks};
use std::borrow::Cow;

/// A host form field. Free-text defaults can contain credentials and are never
/// copied into this description. Omit the override to keep a source default.
#[derive(nextjson::NsonSerialize)]
pub struct ModuleArgument {
    pub name: String,
    /// One-based declaration line, or first use for undeclared task slots.
    pub line: usize,
    /// `text` for Surge, `input`, `switch` or `select` for Loon, and
    /// `cron`, `interval` or `argument` for typed task placeholders.
    pub kind: &'static str,
    pub required: bool,
    pub has_default: bool,
    /// Loon select options in source order, including the first (default) option.
    pub choices: Vec<String>,
}

fn invalid() -> Error {
    Error::config("Invalid, unknown or unset module argument")
}

pub(super) fn source(text: &str) -> Result<Cow<'_, str>> {
    if text.len() > Config::MAX_PROFILE_BYTES || text.contains('\0') {
        return Err(invalid());
    }
    strip_preamble_notes(text)
}

pub(super) fn valid_value(value: &str) -> bool {
    value.len() <= 4096 && !value.contains(char::is_control) && !value.contains("{{{")
}

/// Byte offsets in the original document, including any BOM and CRLF. Never
/// prompt for credentials or interpolate them into a commented-out example.
pub(in crate::engine) fn argument_references(text: &str) -> impl Iterator<Item = usize> + '_ {
    let mut offset = 0;
    text.split_inclusive('\n').flat_map(move |raw| {
        let start = offset;
        offset += raw.len();
        let line = if start == 0 {
            raw.trim_start_matches('\u{feff}')
        } else {
            raw
        }
        .trim_start();
        let comment =
            line.starts_with(['#', ';']) && !line.starts_with("#!") || line.starts_with("//");
        let active = if comment { "" } else { raw };
        active.match_indices("{{{").map(move |(i, _)| start + i)
    })
}

/// Limit each search to a 128-byte name and its closing delimiter.
pub(super) fn references(
    text: &str,
    mut visit: impl FnMut(usize, &str) -> Result<()>,
) -> Result<()> {
    if text.contains("{{{") {
        for start in argument_references(text) {
            let tail = &text[start + 3..];
            let prefix = &tail[..tail.floor_char_boundary((128 + 3).min(tail.len()))];
            let (key, _) = prefix.split_once("}}}").ok_or_else(invalid)?;
            visit(start, key)?;
        }
    }
    Ok(())
}

/// Returns true for Loon. Mixing the two declaration syntaxes is ambiguous.
pub(super) fn declarations<'a>(
    text: &'a str,
    mut add: impl FnMut(usize, &'a str, Option<&'a str>) -> bool,
) -> Result<bool> {
    let mut loon = false;
    let mut count = 0;
    for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        if line
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|section| section.trim().eq_ignore_ascii_case("argument"))
        {
            loon = true;
            continue;
        }
        let Some((key, list)) = line.trim().split_once('=') else {
            continue;
        };
        if !key.trim_end().eq_ignore_ascii_case("#!arguments") {
            continue;
        }
        let mut list = list.trim();
        if list.is_empty() {
            return Err(invalid());
        }
        while !list.is_empty() {
            let (key, default, rest) = syntax::argument_entry(list).ok_or_else(invalid)?;
            count += 1;
            if count > 128
                || !argument_name(key)
                || default.is_some_and(|v| !valid_value(v))
                || !add(i + 1, key, default)
            {
                return Err(invalid());
            }
            list = rest;
        }
    }
    if loon && (count != 0 || argument_references(text).next().is_some()) {
        return Err(invalid());
    }
    Ok(loon)
}

/// Describe inputs in document order. This does not compile rules, install a
/// module, or assert that a script or a required capability is available.
pub fn module_arguments(text: &str) -> Result<Vec<ModuleArgument>> {
    let text = source(text)?;
    let mut fields = Vec::new();
    let mut index = HashMap::new();
    let loon = declarations(&text, |line, key, default| {
        if index.insert(key, fields.len()).is_some() {
            return false;
        }
        fields.push(ModuleArgument {
            name: key.to_owned(),
            line,
            kind: "text",
            required: false,
            has_default: default.is_some(),
            choices: Vec::new(),
        });
        true
    })?;
    if loon {
        loon::expand(&text, &HashMap::new(), Some(&mut fields))?;
    } else if fields.is_empty() && text.contains('{') {
        return module_tasks::task_arguments(&text).ok_or_else(invalid);
    } else {
        references(&text, |_, key| {
            let field = &mut fields[*index.get(key).ok_or_else(invalid)?];
            field.required = !field.has_default;
            Ok(())
        })?;
    }
    Ok(fields)
}
