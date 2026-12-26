//! Validate the complete feed before compacting the original UTF-8 buffer.
//! Store only deleted spans. Untouched records retain their exact encoding.
use crate::document::{Deletions as Feed, Entries, first, member};
use nextjson::de::Mark;
use nextjson::{DecodeConfig, Decoder, NsonDeserialize, Value};

// A validated object plus its comma and whitespace is a complete repeatable
// unit at this depth. Compare adjacent runs in machine words, then round down
// to whole units. Leave the final separator to the decoder so a trailing comma
// or malformed next value still rejects the entire edit.
fn repeated_bytes(input: &[u8], start: usize, after: usize) -> usize {
    let stride = after - start;
    let (left, _) = input[start..].as_chunks::<8>();
    let (right, _) = input[after..].as_chunks::<8>();
    let mut same = 0;
    for (&a, &b) in left.iter().zip(right) {
        if u64::from_le_bytes(a) != u64::from_le_bytes(b) {
            break;
        }
        same += 8;
    }
    same - same % stride
}

// A common feed shape varies only in a final numeric ID. The template is
// derived from a fully decoded row. Require identical keys, earlier fields,
// delimiters and width. Positive integers have identical truthiness and no
// feed predicate distinguishes their values. Re-enter the decoder at the
// first sign, zero, width change, whitespace change or different field.
struct IntegerRow {
    first: u64,
    mask: u64,
    last: u64,
    offset: usize,
    digits: u64,
}

impl IntegerRow {
    fn parsed(row: &[u8]) -> Option<Self> {
        let object = row.strip_suffix(b"},")?;
        let start = object.iter().rposition(|b| !b.is_ascii_digit())? + 1;
        if object.get(start.checked_sub(1)?) != Some(&b':') {
            return None;
        }
        Self::field(object, start)
    }

    fn field(object: &[u8], start: usize) -> Option<Self> {
        let width = object.len() - start;
        if !(1..=16).contains(&start) || !(1..=8).contains(&width) || object[start] == b'0' {
            return None;
        }
        let mask = u64::MAX >> (8 * 8usize.saturating_sub(start));
        let first = u64::from_le_bytes(*object.first_chunk()?) & mask;
        let last = object[..start]
            .last_chunk()
            .map_or(first, |v| u64::from_le_bytes(*v));
        Some(Self {
            first,
            mask,
            last,
            offset: start,
            digits: u64::MAX << ((8 - width) * 8),
        })
    }

    #[inline(always)]
    fn matches(&self, row: &[u8]) -> bool {
        row.ends_with(b"},") && self.matches_field(&row[..row.len() - 2])
    }

    #[inline(always)]
    fn matches_field(&self, field: &[u8]) -> bool {
        // All candidates have the template's length. Two overlapping words
        // cover the entire prefix without a variable-length memcmp in WASM.
        if field[self.offset] == b'0'
            || u64::from_le_bytes(*field.first_chunk().unwrap()) & self.mask != self.first
            || (self.offset > 8
                && u64::from_le_bytes(*field[..self.offset].last_chunk().unwrap()) != self.last)
        {
            return false;
        }
        let bytes = field.last_chunk::<8>().unwrap();
        // XOR maps ASCII digits to 0..9. Check all eight lanes at once.
        // The first invalid lane either already has its high bit set or
        // reaches 0x80 on adding 0x76. Valid lanes cannot carry.
        let digits = (u64::from_le_bytes(*bytes) ^ 0x3030_3030_3030_3030) & self.digits;
        (digits | digits.wrapping_add(0x7676_7676_7676_7676)) & 0x8080_8080_8080_8080 == 0
    }
}

// A quoted decimal identifier followed by a numeric field is also common.
// Keep literal ID affixes in the validated template. Only `id` can use this
// extension: a change from `live_v2` to `live_v3` in `model_type`, for
// example, changes the filter decision. The only variable bytes in either
// field are the two fixed-width decimal spans.
fn quoted_run(input: &[u8], start: usize, after: usize) -> Option<usize> {
    let row = &input[start..after];
    if row.len() > 50 || input.len() - after < 2 * row.len() {
        return None;
    }
    let rest = row.strip_prefix(b"{\"")?;
    let key = rest.iter().position(|&b| b == b'"' || b == b'\\')?;
    let value = rest[key..].strip_prefix(b"\":\"")?;
    let id = &rest[..key] == b"id";
    let affix = |b: &u8| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-');
    let digits = if id {
        let prefix = value.iter().take_while(|b| affix(b)).count();
        &value[prefix..]
    } else {
        value
    };
    let width = digits.iter().position(|b| !b.is_ascii_digit())?;
    let suffix = if id {
        digits[width..].iter().take_while(|b| affix(b)).count()
    } else {
        0
    };
    if !digits[width + suffix..].starts_with(b"\",") {
        return None;
    }
    let offset = row.len() - digits.len();
    let split = offset + width;
    let first = IntegerRow::field(&row[..split], offset)?;
    // The next field's literal prefix includes the entire suffix and both
    // delimiters. Its 16-byte bound also limits the suffix length.
    let second = IntegerRow::parsed(&row[split..])?;
    let mut bytes = 0;
    for candidate in input[after..].chunks_exact(row.len()) {
        let (a, b) = candidate.split_at(split);
        if !first.matches_field(a) || !second.matches(b) {
            break;
        }
        bytes += row.len();
    }
    Some(bytes)
}

fn integer_run(input: &[u8], start: usize, split: usize, after: usize) -> Option<usize> {
    let stride = after - start;
    if stride > 52 || input.len() - after < 2 * stride {
        return None;
    }
    let first = IntegerRow::parsed(&input[start..split])?;
    let second = if split < after {
        Some(IntegerRow::parsed(&input[split..after])?)
    } else {
        None
    };
    let mut bytes = 0;
    for unit in input[after..].chunks_exact(stride) {
        let (a, b) = unit.split_at(split - start);
        if !first.matches(a) || second.as_ref().is_some_and(|row| !row.matches(b)) {
            break;
        }
        bytes += stride;
    }
    Some(bytes)
}

fn array(json: &mut Decoder<'_>, input: &[u8], edits: &mut Feed, kind: Kind) -> Option<()> {
    json.begin_array().ok()?;
    let mut rows = Entries::new(json);
    let mut removed = None;
    while json.array_has_more().ok()? {
        let start = json.save().pos();
        let before = edits.0.len();
        let keep = match kind {
            Kind::Home => item(json, input, edits)?,
            Kind::Search => matches_field(json, input, "model_type", "note")?,
            Kind::Follow => !matches_field(json, input, "recommend_reason", "recommend_user")?,
        };
        if !keep {
            // Dropping a row supersedes any earlier field edits in it.
            edits.0.truncate(before);
        }
        let mut end = json.save().pos();
        let mut more = json.array_entry_sep().ok()?;
        // Field edits have individual offsets. Only merge complete removals
        // or unchanged records. Avoid rescanning long strings.
        let plain = before == edits.0.len() && end - start <= 256 && input[start] == b'{';
        if more && plain {
            let next = json.save();
            let mut repeated = repeated_bytes(input, start, next.pos());
            if repeated == 0 && input.get(end) == Some(&b',') {
                repeated = integer_run(input, start, next.pos(), next.pos()).unwrap_or(0);
                if repeated == 0 {
                    repeated = quoted_run(input, start, next.pos()).unwrap_or(0);
                }
            }
            if repeated != 0 {
                end += repeated;
                json.restore(Mark::new(end, next.depth()));
                more = json.array_entry_sep().ok()?;
            }
        }
        // A run of removed objects followed by unchanged objects can repeat
        // as a unit. After the first retained object, each subsequent cut
        // begins at the preceding object's end and leaves the separator after
        // the removed objects intact. Both boundaries were decoded above.
        if keep
            && more
            && plain
            && let Some((first, last)) = removed
        {
            let next = json.save();
            let stride = next.pos() - first;
            if stride <= 512 {
                let mut repeated = repeated_bytes(input, first, next.pos());
                if repeated == 0 && input.get(last..start) == Some(b",") {
                    repeated = integer_run(input, first, start, next.pos()).unwrap_or(0);
                }
                if repeated != 0 {
                    let length = stride - (end - last);
                    edits.0.extend(
                        (end..end + repeated)
                            .step_by(stride)
                            .map(|at| at..at + length),
                    );
                    end += repeated;
                    json.restore(Mark::new(end, next.depth()));
                    more = json.array_entry_sep().ok()?;
                }
            }
        }
        removed = (!keep && plain).then_some((start, end));
        rows.entry(edits, keep, end, json.save().pos());
        if !more {
            break;
        }
    }
    json.end_array().ok()
}

fn matches_field(json: &mut Decoder<'_>, input: &[u8], name: &str, expected: &str) -> Option<bool> {
    if first(json, input)? != b'{' {
        json.skip_value().ok()?;
        return Some(false);
    }
    let mut matched = false;
    member(json, name, |json| {
        if first(json, input)? == b'"' {
            matched = json.string().ok()? == expected;
        } else {
            json.skip_value().ok()?;
        }
        Some(())
    })?;
    Some(matched)
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Home,
    Search,
    Follow,
}

pub(super) fn scan(input: &[u8], kind: Kind) -> Option<Feed> {
    let mut json = Decoder::with_config(input, DecodeConfig::new().max_depth(48));
    let mut edits = Feed::default();
    member(&mut json, "data", |json| match kind {
        Kind::Home => array(json, input, &mut edits, kind),
        _ => member(json, "items", |json| array(json, input, &mut edits, kind)),
    })?;
    json.end().ok()?;
    (!edits.0.is_empty()).then_some(edits)
}

fn has_goods(json: &mut Decoder<'_>, input: &[u8]) -> Option<bool> {
    match first(json, input)? {
        b'"' => return Some(json.string().ok()?.contains("goods")),
        b'[' => json.begin_array().ok()?,
        _ => {
            json.skip_value().ok()?;
            return Some(false);
        }
    }
    let mut found = false;
    while json.array_has_more().ok()? {
        if !found && first(json, input)? == b'"' {
            found = json.string().ok()? == "goods";
        } else {
            json.skip_value().ok()?;
        }
        if !json.array_entry_sep().ok()? {
            break;
        }
    }
    json.end_array().ok()?;
    Some(found)
}

fn item(json: &mut Decoder<'_>, input: &[u8], edits: &mut Feed) -> Option<bool> {
    if first(json, input)? != b'{' {
        json.skip_value().ok()?;
        return Some(true);
    }
    json.begin_object().ok()?;
    let mut fields = Entries::new(json);
    let mut keep = true;
    while let Some(key) = json.object_key().ok()? {
        let mut omit = false;
        match key.as_ref() {
            _ if !keep => json.skip_value().ok()?,
            "model_type" if first(json, input)? == b'"' => keep = json.string().ok()? != "live_v2",
            "note_attributes" => keep = !has_goods(json, input)?,
            "related_ques" => {
                omit = match first(json, input)? {
                    b'[' | b'{' => {
                        json.skip_value().ok()?;
                        true
                    }
                    b'"' => !json.string().ok()?.is_empty(),
                    _ => super::truthy(&Value::nextdecode(json).ok()?),
                };
            }
            _ => {
                keep = !matches!(key.as_ref(), "ads_info" | "card_icon");
                json.skip_value().ok()?;
            }
        }
        let end = json.save().pos();
        let more = json.object_entry_sep().ok()?;
        fields.entry(edits, !omit, end, json.save().pos());
        if !more {
            break;
        }
    }
    json.end_object().ok()?;
    Some(keep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_literal_id_prefixes_can_precede_the_quoted_digits() {
        for prefix in ["r", "note-", "Ab_CD-xyz"] {
            let row = format!(r#"{{"id":"{prefix}27","rank":33}},"#);
            let mut input = row.repeat(3).into_bytes();
            let offset = row.len() + 7;
            input[offset + prefix.len()] = b'4';
            assert_eq!(quoted_run(&input, 0, row.len()), Some(2 * row.len()));
            for (i, original) in prefix.bytes().enumerate() {
                for b in 0..=255 {
                    input[offset + i] = b;
                    let bytes = if original == b { 2 * row.len() } else { 0 };
                    assert_eq!(quoted_run(&input, 0, row.len()), Some(bytes));
                }
                input[offset + i] = original;
            }
        }
        for row in [
            r#"{"model_type":"live_v2","rank":1},"#,
            r#"{"id":"r\u0031","rank":1},"#,
            r#"{"id":"r01","rank":1},"#,
            r#"{"id":"r1x2","rank":1},"#,
            r#"{"id":"r1\u0078","rank":1},"#,
            r#"{"model_type":"1x","rank":1},"#,
            r#"{"id":"abcdefghij1","rank":1},"#,
        ] {
            assert!(
                quoted_run(row.repeat(3).as_bytes(), 0, row.len()).is_none(),
                "{row}"
            );
        }
        let input=br#"{"data":[{"model_type":"live_v2","rank":1},{"model_type":"live_v3","rank":2},{"model_type":"live_v2","rank":3},0]}"#;
        let mut out = input.to_vec();
        scan(input, Kind::Home).unwrap().compact(&mut out, 0, 0);
        assert_eq!(out, br#"{"data":[{"model_type":"live_v3","rank":2},0]}"#);
    }

    #[test]
    fn quoted_id_suffix_is_part_of_the_checked_literal() {
        for suffix in ["x", "_id", "-ab_CD"] {
            let row = format!(r#"{{"id":"r27{suffix}","rank":11}},"#);
            let mut input = row.repeat(3).into_bytes();
            let at = row.len() + 8;
            input[at] = b'9';
            assert_eq!(quoted_run(&input, 0, row.len()), Some(2 * row.len()));
            for (i, original) in suffix.bytes().enumerate() {
                for b in 0..=255 {
                    input[at + 2 + i] = b;
                    let bytes = if original == b { 2 * row.len() } else { 0 };
                    assert_eq!(quoted_run(&input, 0, row.len()), Some(bytes));
                }
                input[at + 2 + i] = original;
            }
        }
    }

    #[test]
    fn quoted_run_checks_both_delimiters_and_every_digit_before_advancing() {
        for width in 1..=8 {
            let digits = "7".repeat(width);
            let row = format!(r#"{{"id":"{digits}","rank":{digits}}},"#);
            let mut bytes = row.repeat(3).into_bytes();
            let first = 7..7 + width;
            let second = row.len() - width - 2..row.len() - 2;
            for (pos, original) in row.bytes().enumerate() {
                for byte in 0..=255 {
                    bytes[row.len() + pos] = byte;
                    let valid = if first.contains(&pos) || second.contains(&pos) {
                        byte.is_ascii_digit()
                            && (byte != b'0' || (pos != first.start && pos != second.start))
                    } else {
                        byte == original
                    };
                    assert_eq!(
                        quoted_run(&bytes, 0, row.len()),
                        Some(if valid { 2 * row.len() } else { 0 }),
                        "{width} {pos} {byte}"
                    );
                }
                bytes[row.len() + pos] = original;
            }
        }
    }

    #[test]
    fn only_positive_fixed_width_digits_can_vary_in_a_validated_row() {
        for prefix_len in 5..=16 {
            let prefix = format!("{{\"{}\":", "x".repeat(prefix_len - 4));
            for width in 1..=8 {
                let mut input = format!("{prefix}{}}},", "7".repeat(width)).into_bytes();
                let Some(row) = IntegerRow::parsed(&input) else {
                    assert!(prefix_len + width < 8);
                    continue;
                };
                for pos in 0..input.len() {
                    let original = input[pos];
                    for byte in 0..=255 {
                        input[pos] = byte;
                        let allowed = if (prefix_len..prefix_len + width).contains(&pos) {
                            byte.is_ascii_digit() && (pos != prefix_len || byte != b'0')
                        } else {
                            byte == original
                        };
                        assert_eq!(
                            row.matches(&input),
                            allowed,
                            "{prefix} {width} {pos} {byte}"
                        );
                    }
                    input[pos] = original;
                }
            }
        }
    }
}
