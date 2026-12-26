//! Streaming JSON operations shared by the response filters. Validate the
//! document and identify the edit before touching any of the source bytes.
pub(super) mod editor;
use super::{DecodeConfig, Decoder, MAX_BODY};
use std::ops::Range;

pub(crate) fn first(json: &Decoder<'_>, input: &[u8]) -> Option<u8> {
    input[json.save().pos()..]
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
}

/// Ordered, non-overlapping ranges collected during a successful parse.
#[derive(Default)]
pub(crate) struct Deletions(pub(crate) Vec<Range<usize>>);

impl Deletions {
    /// Both ABIs write at or before the start of the input. The text ABI can
    /// therefore reuse the metadata and body allocation even at the size cap.
    pub(crate) fn compact(self, bytes: &mut Vec<u8>, start: usize, mut to: usize) {
        debug_assert!(to <= start);
        let mut from = start;
        for cut in self.0 {
            let end = start + cut.start;
            bytes.copy_within(from..end, to);
            to += end - from;
            from = start + cut.end;
        }
        bytes.copy_within(from.., to);
        bytes.truncate(to + bytes.len() - from);
    }
}

/// For a leading deletion consume the following comma. Once an entry has
/// been retained consume the preceding comma instead, including at the end.
pub(crate) struct Entries {
    previous: usize,
    kept: bool,
}

impl Entries {
    pub(crate) fn new(json: &Decoder<'_>) -> Self {
        Self {
            previous: json.save().pos(),
            kept: false,
        }
    }

    pub(crate) fn entry(
        &mut self,
        edits: &mut Deletions,
        keep: bool,
        end: usize,
        after_separator: usize,
    ) {
        self.kept |= keep;
        let next = if self.kept { end } else { after_separator };
        if !keep {
            if let Some(last) = edits.0.last_mut().filter(|r| r.end == self.previous) {
                last.end = next;
            } else {
                edits.0.push(self.previous..next);
            }
        }
        self.previous = next;
    }
}

// Reject duplicate members on the path being edited, including escaped
// spellings. A malformed suffix must discard all pending edits.
pub(super) fn member<'a>(
    json: &mut Decoder<'a>,
    name: &str,
    mut visit: impl FnMut(&mut Decoder<'a>) -> Option<()>,
) -> Option<()> {
    json.begin_object().ok()?;
    let mut seen = false;
    while let Some(key) = json.object_key().ok()? {
        if key == name {
            if std::mem::replace(&mut seen, true) {
                return None;
            }
            visit(json)?;
        } else {
            json.skip_value().ok()?;
        }
        if !json.object_entry_sep().ok()? {
            break;
        }
    }
    json.end_object().ok()
}

pub(super) fn field(input: &[u8], path: &[&str]) -> Option<Range<usize>> {
    fn locate(json: &mut Decoder<'_>, path: &[&str]) -> Option<Range<usize>> {
        let Some((name, rest)) = path.split_first() else {
            let start = json.save().pos();
            json.skip_value().ok()?;
            return Some(start..json.save().pos());
        };
        let mut found = None;
        member(json, name, |json| {
            found = Some(locate(json, rest)?);
            Some(())
        })?;
        found
    }
    let mut json = Decoder::with_config(input, DecodeConfig::new().max_depth(48));
    let mut range = locate(&mut json, path)?;
    json.end().ok()?;
    let raw = &input[range.clone()];
    range.start += raw.len() - raw.trim_ascii_start().len();
    range.end = range.start + raw.trim_ascii().len();
    Some(range)
}

pub(super) struct Patch {
    pub range: Range<usize>,
    pub value: &'static [u8],
}

impl Patch {
    pub fn fits(&self, len: usize) -> bool {
        len - self.range.len() + self.value.len() <= MAX_BODY
    }

    pub fn render(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() - self.range.len() + self.value.len());
        out.extend_from_slice(&input[..self.range.start]);
        out.extend_from_slice(self.value);
        out.extend_from_slice(&input[self.range.end..]);
        out
    }

    // The text ABI releases the metadata space. Small expansions, including
    // numeric status codes, fit without allocating another body-sized buffer.
    pub fn write(self, bytes: &mut Vec<u8>, start: usize, prefix: &[u8]) {
        let at = prefix.len() + self.range.start;
        let tail = at + self.value.len();
        let from = start + self.range.end;
        if prefix.len() > start || tail > from {
            let body = self.render(&bytes[start..]);
            bytes.clear();
            bytes.extend_from_slice(prefix);
            bytes.extend_from_slice(&body);
            return;
        }
        bytes[..prefix.len()].copy_from_slice(prefix);
        bytes.copy_within(start..start + self.range.start, prefix.len());
        bytes[at..tail].copy_from_slice(self.value);
        bytes.copy_within(from.., tail);
        bytes.truncate(tail + bytes.len() - from);
    }
}
