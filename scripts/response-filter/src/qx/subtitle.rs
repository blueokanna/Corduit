//! qx-290, Bilibili CC. Each input character is mapped once, including
//! repeated keys for which the reference uses the first occurrence.
use super::{Editor, Response};
use nextjson::de::Mark;
use std::borrow::Cow;

const BASE: usize = 0x4e00;
const BLOCKS: usize = (0xa000 - BASE) / 64;
const PAIRS: &str = include_str!("subtitle-pairs.txt");

// One membership bit per ideograph and one u16 per non-identity mapping.
// The rank of a set bit within its word selects its packed replacement.
struct Table {
    bits: [u64; BLOCKS],
    offsets: [u16; BLOCKS],
    values: [u16; 2591],
}

const fn ideograph(bytes: &[u8], i: usize) -> u16 {
    let a = bytes[i];
    let b = bytes[i + 1];
    let c = bytes[i + 2];
    assert!(a >= 0xe4 && a <= 0xe9 && b >> 6 == 2 && c >> 6 == 2);
    let cp = ((a as u16 & 15) << 12) | ((b as u16 & 63) << 6) | (c as u16 & 63);
    assert!(cp as usize >= BASE);
    cp
}

static TABLE: Table = {
    let mut table = Table {
        bits: [0; BLOCKS],
        offsets: [0; BLOCKS],
        values: [0; 2591],
    };
    let input = PAIRS.as_bytes();
    let (mut pos, mut count, mut previous) = (0, 0, 0);
    while pos < input.len() {
        if input[pos] == b'\r' || input[pos] == b'\n' {
            pos += 1;
            continue;
        }
        let source = ideograph(input, pos);
        let target = ideograph(input, pos + 3);
        assert!(source > previous && target != source);
        previous = source;
        let index = source as usize - BASE;
        let block = index / 64;
        if table.bits[block] == 0 {
            table.offsets[block] = count as u16;
        }
        table.bits[block] |= 1 << (index % 64);
        table.values[count] = target;
        pos += 6;
        count += 1;
    }
    assert!(count == table.values.len());
    table
};

fn mapped(c: char) -> Option<char> {
    let index = (c as usize).wrapping_sub(BASE);
    if index >= 64 * BLOCKS {
        return match c {
            '「' | '」' => Some('"'),
            '『' => Some('‘'),
            '』' => Some('’'),
            _ => None,
        };
    }
    let bits = TABLE.bits[index / 64];
    let mask = 1u64 << (index % 64);
    if bits & mask == 0 {
        return None;
    }
    let rank = (bits & (mask - 1)).count_ones() as usize;
    char::from_u32(TABLE.values[TABLE.offsets[index / 64] as usize + rank] as u32)
}

// Accumulate one edit in wire order. Timing fields and unchanged strings are
// copied verbatim between substitutions. A failed parse discards the edit.
#[derive(Default)]
struct Captions {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
}

impl Captions {
    fn replace(&mut self, body: &[u8], start: usize, end: usize, value: &[u8]) {
        if self.bytes.is_empty() {
            self.bytes.reserve_exact(body.len() - start);
            self.start = start;
        } else {
            self.bytes.extend_from_slice(&body[self.end..start]);
        }
        self.bytes.extend_from_slice(value);
        self.end = end;
    }

    fn content(
        &mut self,
        body: &[u8],
        start: usize,
        after: usize,
        text: Cow<'_, str>,
    ) -> Option<()> {
        let raw = body[start..after].trim_ascii_end();
        let end = start + raw.len();
        match text {
            // Borrowed strings have no escapes. Only the two corner quotes
            // produce a character that needs escaping in the JSON string.
            Cow::Borrowed(text) => {
                let base = end - 1 - text.len();
                for (offset, c) in text.char_indices() {
                    if let Some(to) = mapped(c) {
                        let mut buf = [0; 4];
                        let value = if to == '"' {
                            &b"\\\""[..]
                        } else {
                            to.encode_utf8(&mut buf).as_bytes()
                        };
                        let pos = base + offset;
                        self.replace(body, pos, pos + c.len_utf8(), value);
                    }
                }
            }
            Cow::Owned(text) => {
                let converted: String = text.chars().map(|c| mapped(c).unwrap_or(c)).collect();
                if converted != text {
                    self.replace(
                        body,
                        end - raw.trim_ascii_start().len(),
                        end,
                        &nextjson::to_vec(&converted).ok()?,
                    );
                }
            }
        }
        Some(())
    }

    fn cue(&mut self, doc: &mut Editor<'_>) -> Option<()> {
        // Compact cues have three small numeric fields and a final string.
        // Leave the decoder in charge of escapes, UTF-8 and separators. If
        // there are more fields, replay the row through the duplicate check.
        let mark = doc.json.save();
        if let Some(rest) = compact_content(&doc.input[mark.pos()..]) {
            let start = doc.input.len() - rest.len();
            doc.json.restore(Mark::new(start, mark.depth()));
            let text = doc.string()?;
            let end = doc.pos();
            if doc.input.get(end) == Some(&b'}') {
                doc.json.restore(Mark::new(end + 1, mark.depth()));
                return self.content(doc.input, start, end, text);
            }
            doc.json.restore(mark);
        }
        doc.member("content", |doc| {
            let start = doc.pos();
            let text = doc.string()?;
            self.content(doc.input, start, doc.pos(), text)
        })
    }
}

// Strict subset of JSON numbers used for nonnegative subtitle times. Other
// encodings (including exponents) go through the general object parser.
fn compact_content(input: &[u8]) -> Option<&[u8]> {
    fn seconds(mut bytes: &[u8]) -> Option<&[u8]> {
        let digits = |s: &[u8]| s.iter().take(10).take_while(|b| b.is_ascii_digit()).count();
        let n = digits(bytes);
        if n == 0 || n == 10 || (n > 1 && bytes[0] == b'0') {
            return None;
        }
        bytes = &bytes[n..];
        if let Some(fraction) = bytes.strip_prefix(b".") {
            let n = digits(fraction);
            if n == 0 || n == 10 {
                return None;
            }
            bytes = &fraction[n..];
        }
        Some(bytes)
    }
    let rest = seconds(input.strip_prefix(b"{\"from\":")?)?;
    let rest = seconds(rest.strip_prefix(b",\"to\":")?)?;
    let [b'0'..=b'9', rest @ ..] = rest.strip_prefix(b",\"location\":")? else {
        return None;
    };
    rest.strip_prefix(b",\"content\":")
}

pub(super) fn response(path: &str, body: &[u8]) -> Option<Response> {
    let key = path.strip_prefix("/bfs/subtitle/")?.strip_suffix(".json")?;
    if key.contains(['?', '#', '\\']) || key.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return None;
    }
    let mut doc = Editor::new(body);
    let mut edits = Captions::default();
    doc.object(
        &["body", "code", "error", "success"],
        |doc, key| match key {
            "body" => {
                doc.array(|row, _| {
                    edits.cue(row)?;
                    Some(true)
                })?;
                Some(())
            }
            "code" => matches!(doc.raw()?, b"0" | b"200" | b"\"0\"" | b"\"200\"").then_some(()),
            "success" => matches!(doc.raw()?, b"true" | b"1").then_some(()),
            _ => (!doc.truthy()?).then_some(()),
        },
    )?;
    if !edits.bytes.is_empty() {
        doc.write(edits.start..edits.end, Cow::Owned(edits.bytes))?;
    }
    doc.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_cues_require_complete_numbers_and_a_valid_unique_string() {
        let cue = r#"{"from":0.015,"to":123.250,"location":2,"content":"「書」🌊"}"#;
        assert_eq!(
            compact_content(cue.as_bytes()),
            Some(r#""「書」🌊"}"#.as_bytes())
        );
        let run = |row: &str| {
            let data = format!(r#"{{"body":[{cue},{row}]}}"#);
            let out = response("/bfs/subtitle/a.json", data.as_bytes())?;
            let Response::Splices(edits) = out else {
                panic!()
            };
            Some(String::from_utf8(edits.render(data.as_bytes(), &[])).unwrap())
        };
        for n in [
            "", "00", "0.", ".0", "1.2.3", "01.23", "1e", "+1", "-", "0x1",
        ] {
            for ts in ["0.015", "123.250"] {
                let row = cue.replace(ts, n);
                assert!(compact_content(row.as_bytes()).is_none());
                assert_eq!(run(&row), None, "{row}");
            }
        }
        for bad in [
            cue.replace('}', r#", "con\u0074ent":"x"}"#),
            cue.replace('}', ",}"),
            cue.replace("書", r#"\ud800"#),
            cue.replace("書", "\0"),
            cue.replace("2,", "02,"),
        ] {
            assert_eq!(run(&bad), None, "{bad}");
        }
        for row in [
            cue.to_owned(),
            cue.replace("0.015", "1.50e-2"),
            cue.replace('}', r#", "other":"書"}"#),
            cue.replace("「書」🌊", r#"「\u66f8」🌊"#),
        ] {
            let want = format!(r#"{{"body":[{cue},{row}]}}"#)
                .replace(r#"\u66f8"#, "書")
                .replace("「書」", r#"\"书\""#);
            assert_eq!(run(&row), Some(want));
        }
    }

    #[test]
    fn compiled_ranks_equal_every_pair_and_leave_all_other_ideographs_alone() {
        let mut expected = PAIRS
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .peekable();
        for ch in '\u{4e00}'..='\u{9fff}' {
            let target = if expected.next_if_eq(&ch).is_some() {
                Some(expected.next().unwrap())
            } else {
                None
            };
            assert_eq!(mapped(ch), target, "{ch}");
        }
        assert!(expected.next().is_none());
        for (source, target) in "乾著鍾疊叠倣仿「」『』"
            .chars()
            .zip("干着钟叠迭仿彷\"\"‘’".chars())
        {
            assert_eq!(mapped(source), Some(target));
        }
        for ch in ['\0', 'é', 'カ', '𠀀', '🌊', char::MAX] {
            assert_eq!(mapped(ch), None);
        }
    }
}
