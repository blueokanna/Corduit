//! Path-aware diagnostics shared by profile decoding and protocol field validation.
use crate::engine::error::{Error, Result};
use nextjson::Value;

pub(super) fn invalid(path: &str, message: &str) -> Error {
    Error::config(format!("{path}: {message}"))
}

pub(super) fn unknown(path: &str, key: &str) -> Error {
    let field = if key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        key
    } else {
        "<field>"
    };
    invalid(&format!("{path}.{field}"), "unsupported field")
}

pub(super) fn text<'a>(value: &'a Value, path: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty() && !s.contains(['\r', '\n', '\0']))
        .ok_or_else(|| invalid(path, "expected a non-empty string"))
}
