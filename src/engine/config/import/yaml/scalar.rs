//! Scalar boundaries and compatibility with the profile's integer-only schema.
use super::{Result, error, malformed};
use std::fmt::Write;

pub(super) fn plain_end(text: &str, flow: bool) -> usize {
    text.bytes()
        .enumerate()
        .find_map(|(i, b)| {
            let comment = b == b'#' && (i == 0 || matches!(text.as_bytes()[i - 1], b' ' | b'\t'));
            (comment || (flow && b",[]{}".contains(&b))).then_some(i)
        })
        .unwrap_or(text.len())
}

pub(super) fn colon(text: &str, flow: bool) -> Option<usize> {
    text.match_indices(':').find_map(|(i, _)| {
        let tail = &text[i + 1..];
        (tail.is_empty()
            || tail.starts_with([' ', '\t'])
            || (flow && tail.starts_with([',', '}', ']'])))
        .then_some(i)
    })
}

pub(super) fn check_plain(text: &str) -> Result<()> {
    if text.is_empty()
        || text.starts_with([
            '!', '&', '*', '@', '`', '%', '|', '>', '[', ']', '{', '}', ',', '#',
        ])
        || (text.starts_with(['-', '?', ':'])
            && (text.len() == 1 || text[1..].starts_with([' ', '\t'])))
    {
        return Err(malformed());
    }
    Ok(())
}

pub(super) fn plain(out: &mut String, text: &str) -> Result<()> {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        if text.parse::<i64>().is_err() && text.parse::<u64>().is_err() {
            return Err(error("integer out of range, quote string values"));
        }
    } else if text.contains(['\'', '"'])
        || text.starts_with("---")
        || text.trim() != text
        || text.parse::<f64>().is_ok()
        || digits.eq_ignore_ascii_case(".inf")
        || digits.eq_ignore_ascii_case(".nan")
    {
        // Keep float-like credentials as text. Quotes in a plain scalar must
        // not toggle NextJson's flow delimiter or comment scanners either.
        out.push('\'');
        out.push_str(&text.replace('\'', "''"));
        out.push('\'');
        return Ok(());
    }
    out.push_str(text);
    Ok(())
}

pub(super) fn quote_end(text: &str) -> Result<usize> {
    let bytes = text.as_bytes();
    let quote = bytes[0];
    let mut i = 1;
    while i < bytes.len() {
        if (quote == b'"' && bytes[i] == b'\\') || (quote == b'\'' && bytes[i..].starts_with(b"''"))
        {
            i += 2;
        } else if bytes[i] == quote {
            return Ok(i + 1);
        } else {
            i += 1;
        }
    }
    Err(malformed())
}

fn hex(text: &mut &str, len: usize) -> Result<u32> {
    let digits = text.get(..len).ok_or_else(malformed)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(malformed());
    }
    *text = &text[len..];
    u32::from_str_radix(digits, 16).map_err(|_| malformed())
}

// Emit the inside of a quoted scalar. NextJson accepts unknown escapes as
// literal characters and loses quote state at \". Use its native \u decoding
// for those YAML escapes it cannot otherwise represent safely.
pub(super) fn quoted(out: &mut String, raw: &str) -> Result<()> {
    let mut body = &raw[1..raw.len() - 1];
    if raw.starts_with('"') {
        while let Some((head, tail)) = body.split_once('\\') {
            out.push_str(head);
            let escape = tail.as_bytes().first().copied().ok_or_else(malformed)?;
            body = tail.get(1..).ok_or_else(malformed)?;
            let code = match escape {
                b'\\' | b'n' | b'r' | b't' | b'0' => {
                    out.push('\\');
                    out.push(escape as char);
                    continue;
                }
                b'"' | b'/' | b' ' | b'\t' => escape as u32,
                b'a' => 7,
                b'b' => 8,
                b'v' => 11,
                b'f' => 12,
                b'e' => 27,
                b'N' => 0x85,
                b'_' => 0xa0,
                b'L' => 0x2028,
                b'P' => 0x2029,
                b'x' => hex(&mut body, 2)?,
                b'U' => hex(&mut body, 8)?,
                b'u' => {
                    let hi = hex(&mut body, 4)?;
                    if (0xd800..=0xdbff).contains(&hi) {
                        body = body.strip_prefix("\\u").ok_or_else(malformed)?;
                        let lo = hex(&mut body, 4)?;
                        if !(0xdc00..=0xdfff).contains(&lo) {
                            return Err(malformed());
                        }
                        0x10000 + ((hi - 0xd800) << 10) + lo - 0xdc00
                    } else {
                        hi
                    }
                }
                _ => return Err(malformed()),
            };
            let c = char::from_u32(code).ok_or_else(malformed)?;
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(out, "\\u{unit:04x}").unwrap();
            }
        }
    }
    out.push_str(body);
    Ok(())
}
