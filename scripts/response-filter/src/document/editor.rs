//! Selective JSON edits for pages that mix list filtering with assignments.
//! The decoder validates opaque values too. No edit reaches the caller until
//! the entire document and the resulting body size have been checked.
use super::{DecodeConfig, Decoder, Deletions, Entries, MAX_BODY, first};
use crate::{Response, decode, truthy};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

pub(crate) struct Editor<'a> {
    pub input: &'a [u8],
    pub json: Decoder<'a>,
    cuts: Deletions,
    writes: Vec<(Range<usize>, Cow<'static, [u8]>)>,
    inserted: usize,
}

impl<'a> Editor<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            json: Decoder::with_config(input, DecodeConfig::new().max_depth(48)),
            cuts: Deletions::default(),
            writes: Vec::new(),
            inserted: 0,
        }
    }

    /// Decode the JSON portion only. Include an existing or newly inserted
    /// frame terminator in the splice offsets and final size check.
    pub fn terminated(input: &'a [u8], suffix: &'static [u8]) -> Option<Self> {
        if let Some(payload) = input.strip_suffix(suffix) {
            let mut doc = Self::new(payload);
            doc.input = input;
            Some(doc)
        } else {
            let mut doc = Self::new(input);
            doc.write(input.len()..input.len(), Cow::Borrowed(suffix))?;
            Some(doc)
        }
    }

    pub fn pos(&self) -> usize {
        self.json.save().pos()
    }

    pub fn token(&self) -> Option<u8> {
        first(&self.json, self.input)
    }

    pub fn skip(&mut self) -> Option<()> {
        self.json.skip_value().ok()
    }

    pub fn span(&mut self) -> Option<Range<usize>> {
        let start = self.pos();
        self.skip()?;
        let raw = &self.input[start..self.pos()];
        let start = start + raw.len() - raw.trim_ascii_start().len();
        Some(start..start + raw.trim_ascii().len())
    }

    pub fn raw(&mut self) -> Option<&'a [u8]> {
        let range = self.span()?;
        Some(&self.input[range])
    }

    pub fn string(&mut self) -> Option<Cow<'a, str>> {
        self.json.string().ok()
    }

    pub fn json_number(&mut self) -> Option<Option<i128>> {
        let raw = self.raw()?;
        if matches!(raw.first(), Some(b'-' | b'0'..=b'9')) {
            return Some(decode(raw)?.as_i128());
        }
        Some(None)
    }

    pub fn truthy(&mut self) -> Option<bool> {
        let raw = self.raw()?;
        Some(match raw {
            b"false" | b"null" | b"\"\"" => false,
            [b'{' | b'[' | b'\"' | b't', ..] => true,
            _ => truthy(&decode(raw)?),
        })
    }

    /// Each named key must be unique after JSON unescaping. Return a bit
    /// for each present key so callers can distinguish missing and null.
    pub fn object(
        &mut self,
        names: &[&str],
        mut visit: impl FnMut(&mut Self, &str) -> Option<()>,
    ) -> Option<u32> {
        self.json.begin_object().ok()?;
        let mut seen = 0;
        while let Some(key) = self.json.object_key().ok()? {
            if let Some(i) = names.iter().position(|&name| name == key) {
                let bit = 1u32.checked_shl(i as u32)?;
                if seen & bit != 0 {
                    return None;
                }
                seen |= bit;
                visit(self, &key)?;
            } else {
                self.skip()?;
            }
            if !self.json.object_entry_sep().ok()? {
                break;
            }
        }
        self.json.end_object().ok()?;
        Some(seen)
    }

    pub fn member(
        &mut self,
        key: &str,
        mut visit: impl FnMut(&mut Self) -> Option<()>,
    ) -> Option<()> {
        (self.object(&[key], |doc, _| visit(doc))? != 0).then_some(())
    }

    /// Visit dynamic keys once in wire order. Deletions consume the right
    /// separator even when several adjacent fields are dropped together.
    pub fn retain_fields(
        &mut self,
        mut visit: impl FnMut(&mut Self, &str) -> Option<bool>,
    ) -> Option<()> {
        self.json.begin_object().ok()?;
        let mut entries = Entries::new(&self.json);
        let mut seen = BTreeSet::new();
        while let Some(key) = self.json.object_key().ok()? {
            let before = (self.cuts.0.len(), self.writes.len(), self.inserted);
            let keep = visit(self, &key)?;
            if !seen.insert(key) {
                return None;
            }
            if !keep {
                self.cuts.0.truncate(before.0);
                self.writes.truncate(before.1);
                self.inserted = before.2;
            }
            let end = self.pos();
            let more = self.json.object_entry_sep().ok()?;
            let next = self.pos();
            entries.entry(&mut self.cuts, keep, end, next);
            if !more {
                break;
            }
        }
        self.json.end_object().ok()
    }

    /// Object.values(...).filter(...), with a read-only predicate. Array
    /// indices sort numerically before all other keys in insertion order.
    pub fn values(&mut self, mut selected: impl FnMut(&mut Self) -> Option<bool>) -> Option<()> {
        if self.token()? == b'[' {
            self.array(|doc, _| selected(doc))?;
            return Some(());
        }
        let start = self.pos();
        self.json.begin_object().ok()?;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = self.json.object_key().ok()? {
            let index = key
                .parse::<u32>()
                .ok()
                .filter(|i| i.to_string() == key)
                .unwrap_or(u32::MAX);
            if !seen.insert(key) {
                return None;
            }
            let from = self.pos();
            if selected(self)? {
                entries.push((index, from..self.pos()));
            }
            if !self.json.object_entry_sep().ok()? {
                break;
            }
        }
        self.json.end_object().ok()?;
        entries.sort_by_key(|entry| entry.0);
        let mut out = vec![b'['];
        for (_, range) in entries {
            if out.len() > 1 {
                out.push(b',');
            }
            out.extend_from_slice(self.input[range].trim_ascii());
        }
        out.push(b']');
        self.write(start..self.pos(), Cow::Owned(out))
    }

    pub fn array(
        &mut self,
        mut visit: impl FnMut(&mut Self, usize) -> Option<bool>,
    ) -> Option<usize> {
        self.json.begin_array().ok()?;
        let mut entries = Entries::new(&self.json);
        let mut count = 0;
        while self.json.array_has_more().ok()? {
            let checkpoint = (self.cuts.0.len(), self.writes.len(), self.inserted);
            let keep = visit(self, count)?;
            if !keep {
                self.cuts.0.truncate(checkpoint.0);
                self.writes.truncate(checkpoint.1);
                self.inserted = checkpoint.2;
            }
            let end = self.pos();
            let more = self.json.array_entry_sep().ok()?;
            let next = self.pos();
            entries.entry(&mut self.cuts, keep, end, next);
            count += 1;
            if !more {
                break;
            }
        }
        self.json.end_array().ok()?;
        Some(count)
    }

    pub fn write(&mut self, range: Range<usize>, bytes: Cow<'static, [u8]>) -> Option<()> {
        if self.input.get(range.clone())? != bytes.as_ref() {
            self.inserted = self.inserted.checked_add(bytes.len())?;
            if self.inserted > MAX_BODY {
                return None;
            }
            self.writes.push((range, bytes));
        }
        Some(())
    }

    pub fn replace(&mut self, value: &'static str) -> Option<()> {
        let range = self.span()?;
        self.write(range, Cow::Borrowed(value.as_bytes()))
    }

    /// Called immediately after object(). Keys and values are fixed JSON
    /// literals supplied by the filter, never interpolated from the wire.
    pub fn append(&mut self, key: &'static str, value: &'static str) -> Option<()> {
        self.append_missing(&[key], &[value], 0)
    }

    pub fn assign<const N: usize>(
        &mut self,
        keys: [&'static str; N],
        values: [&'static str; N],
    ) -> Option<()> {
        let seen = self.object(&keys, |doc, key| {
            doc.replace(values[keys.iter().position(|&k| k == key)?])
        })?;
        self.append_missing(&keys, &values, seen)
    }

    pub(crate) fn append_missing(
        &mut self,
        keys: &[&str],
        values: &[&str],
        seen: u32,
    ) -> Option<()> {
        let end = self.pos().checked_sub(1)?;
        if self.input[end] != b'}' || keys.len() > 32 || keys.len() != values.len() {
            return None;
        }
        let mut extra = String::new();
        for (i, (key, value)) in keys.iter().zip(values).enumerate() {
            if seen & (1 << i) == 0 {
                use std::fmt::Write;
                if !extra.is_empty() || !self.input[..end].trim_ascii_end().ends_with(b"{") {
                    extra.push(',');
                }
                write!(extra, "\"{key}\":{value}").ok()?;
            }
        }
        self.write(end..end, Cow::Owned(extra.into_bytes()))
    }

    pub fn finish(mut self) -> Option<Response> {
        self.json.end().ok()?;
        if self.writes.is_empty() {
            return (!self.cuts.0.is_empty()).then_some(Response::Compact(self.cuts));
        }
        self.writes
            .extend(self.cuts.0.into_iter().map(|r| (r, Cow::Borrowed(&[][..]))));
        Splices::checked(self.input.len(), self.writes)
    }
}

/// Maximum growth at any intermediate edit determines whether the unused
/// metadata prefix can absorb every write without overwriting unread bytes.
pub(crate) struct Splices {
    writes: Vec<(Range<usize>, Cow<'static, [u8]>)>,
    size: usize,
    headroom: usize,
}

impl Splices {
    pub fn checked(
        input_len: usize,
        mut writes: Vec<(Range<usize>, Cow<'static, [u8]>)>,
    ) -> Option<Response> {
        if writes.is_empty() {
            return None;
        }
        writes.sort_unstable_by_key(|(r, _)| (r.start, r.end));
        let (mut from, mut to, mut headroom) = (0, 0, 0);
        for (range, value) in &writes {
            if range.start > range.end || range.end > input_len {
                return None;
            }
            to += range.start.checked_sub(from)? + value.len();
            if to > MAX_BODY {
                return None;
            }
            from = range.end;
            headroom = headroom.max(to.saturating_sub(from));
        }
        let size = to + input_len.checked_sub(from)?;
        (size <= MAX_BODY).then_some(Response::Splices(Splices {
            writes,
            size,
            headroom,
        }))
    }

    pub fn render(self, body: &[u8], prefix: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(prefix.len() + self.size);
        out.extend_from_slice(prefix);
        let mut from = 0;
        for (range, value) in self.writes {
            out.extend_from_slice(&body[from..range.start]);
            out.extend_from_slice(&value);
            from = range.end;
        }
        out.extend_from_slice(&body[from..]);
        out
    }

    pub fn write(self, bytes: &mut Vec<u8>, start: usize, prefix: &[u8]) {
        if self.headroom + prefix.len() > start {
            *bytes = self.render(&bytes[start..], prefix);
            return;
        }
        bytes[..prefix.len()].copy_from_slice(prefix);
        let (mut from, mut to) = (start, prefix.len());
        for (range, value) in self.writes {
            let end = start + range.start;
            bytes.copy_within(from..end, to);
            to += end - from;
            bytes[to..to + value.len()].copy_from_slice(&value);
            to += value.len();
            from = start + range.end;
        }
        bytes.copy_within(from.., to);
        bytes.truncate(prefix.len() + self.size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intermediate_growth_controls_reuse_even_when_the_final_body_shrinks() {
        let input = br#"{"a":1,"b":"untouched","c":"longer string"}"#;
        let expected = br#"head{"a":123456,"b":"untouched","c":0}"#;
        for start in 0..20 {
            let mut doc = Editor::new(input);
            doc.assign(["a", "c"], ["123456", "0"]).unwrap();
            let Some(Response::Splices(edits)) = doc.finish() else {
                panic!()
            };
            let mut buffer = vec![0; start];
            buffer.extend_from_slice(input);
            let ptr = buffer.as_ptr();
            edits.write(&mut buffer, start, b"head");
            assert_eq!(buffer, expected);
            if start >= 9 {
                assert_eq!(ptr, buffer.as_ptr());
            }
        }
    }
}
