//! A few exported Loon tasks omit their parameter declarations. Recognize
//! placeholders by their position in the parsed task, never by a global
//! search. A regular expression, URL or unrelated rule can contain braces.
use super::{Cron, HashMap};
use crate::engine::{
    Config,
    http_module::{ModuleArgument, module_fields, panel_fields},
};

fn key(value: &str, triple: bool) -> Option<&str> {
    let name = if triple {
        value.strip_prefix("{{{")?.strip_suffix("}}}")?
    } else {
        value.strip_prefix('{')?.strip_suffix('}')?
    };
    let mut chars = name.bytes();
    (name.len() <= 128
        && chars.next()?.is_ascii_alphabetic()
        && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then_some(name)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Cron,
    Interval,
    Argument,
}

impl Kind {
    fn accepts(self, value: &str) -> bool {
        if value.is_empty() || value.len() > 4096 || value.contains(char::is_control) {
            return false;
        }
        match self {
            Self::Cron => Cron::parse(value).is_some(),
            Self::Interval => value.parse::<i32>().is_ok_and(|n| n >= -1),
            Self::Argument => {
                value.trim() == value && !value.contains([',', '[', ']', '{', '}', '\'', '"', '\\'])
            }
        }
    }
}

// Both the form and the importer must recognize exactly the same slots.
fn visit<'a>(
    text: &'a str,
    mut field: impl FnMut(usize, Kind, &'a str, &'a str, bool) -> Option<()>,
) -> Option<usize> {
    let mut count = 0;
    let mut seen = HashMap::new();
    let mut intervals = 0;
    let mut emit = |line, kind, slot: &'a str, name: &'a str| {
        count += 1;
        if count > 1024 {
            return None;
        }
        let previous = seen.insert(name, kind);
        if seen.len() > 128 || previous.is_some_and(|old| old != kind) {
            return None;
        }
        intervals += usize::from(kind == Kind::Interval);
        field(line, kind, slot, name, previous.is_none())
    };
    let mut section = "";
    for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = raw.trim();
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = header.trim();
            continue;
        }
        if !line.contains('{') || line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        let Some((_, fields)) = line.split_once('=') else {
            continue;
        };
        if section.eq_ignore_ascii_case("panel") {
            let fields = panel_fields(fields.trim())?;
            if let Some(slot) = fields.get("update-interval")
                && let Some(name) = key(slot, true)
            {
                emit(i + 1, Kind::Interval, slot, name)?;
            }
        } else if section.eq_ignore_ascii_case("script") {
            let Some(fields) = module_fields(fields.trim(), true) else {
                continue;
            };
            if fields.get("type") != Some(&"cron") {
                continue;
            }
            let schedule = fields.get("cronexp")?;
            let Some(name) = key(schedule, false) else {
                continue;
            };
            emit(i + 1, Kind::Cron, schedule, name)?;
            if let Some(arg) = fields.get("argument").filter(|arg| arg.contains('{')) {
                let list = arg.strip_prefix('[')?.strip_suffix(']')?;
                for item in list.split(',').map(str::trim) {
                    emit(i + 1, Kind::Argument, item, key(item, false)?)?;
                }
            }
        }
    }
    // A task can only resolve a triple-braced token in update-interval.
    (crate::engine::http_module::argument_references(text).count() == intervals)
        .then_some(seen.len())
}

pub(in crate::engine) fn task_arguments(text: &str) -> Option<Vec<ModuleArgument>> {
    let mut fields = Vec::new();
    visit(text, |line, kind, _, name, first| {
        if !first {
            return Some(());
        }
        fields.push(ModuleArgument {
            name: name.to_owned(),
            line,
            kind: match kind {
                Kind::Cron => "cron",
                Kind::Interval => "interval",
                Kind::Argument => "argument",
            },
            required: true,
            has_default: false,
            choices: Vec::new(),
        });
        Some(())
    })?;
    Some(fields)
}

pub(in crate::engine) fn expand_task_arguments(
    text: &str,
    values: &HashMap<String, String>,
) -> Option<String> {
    let mut edits = Vec::new();
    let used = visit(text, |_, kind, slot, name, first| {
        let value = values.get(name)?;
        if first && !kind.accepts(value) {
            return None;
        }
        // Use the exact subslice even if another field contains identical text.
        let start = slot.as_ptr().addr().checked_sub(text.as_ptr().addr())?;
        edits.push((start, slot.len(), value.as_str()));
        Some(())
    })?;
    if used != values.len() {
        return None;
    }
    edits.sort_unstable_by_key(|e| e.0);
    let mut result = String::with_capacity(text.len());
    let mut consumed = 0;
    for (start, len, value) in edits {
        let prefix = text.get(consumed..start)?;
        if result.len() + prefix.len() + value.len() > Config::MAX_PROFILE_BYTES {
            return None;
        }
        result.push_str(prefix);
        result.push_str(value);
        consumed = start + len;
    }
    let tail = text.get(consumed..)?;
    if result.len() + tail.len() > Config::MAX_PROFILE_BYTES {
        return None;
    }
    result.push_str(tail);
    Some(result)
}
