//! Guard the parts of the source that NextJson 0.1.6 cannot expose through
//! its tree decoder. Keep block/flow collections and scalars in YAML. Only the
//! native decoder builds values, including the decoded spelling of each key.
use super::scalar::{check_plain, colon, plain, plain_end, quote_end, quoted};
use super::{HashMap, MAX_DEPTH, MAX_EVENTS, Reference, Result, depth_limit, error, malformed};
use std::fmt::Write;
use std::iter::Peekable;
use std::str::Lines;

pub(super) struct Prepared<'a> {
    pub yaml: String,
    pub references: HashMap<usize, Reference<'a>>,
    pub nodes: usize,
}

struct Guard<'a> {
    lines: Peekable<Lines<'a>>,
    final_newline: bool,
    out: Prepared<'a>,
    events: usize,
    block_lines: usize,
}

pub(super) fn prepare(input: &str) -> Result<Prepared<'_>> {
    if input.chars().any(|c| {
        matches!(c, '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f'..='\u{84}' | '\u{86}'..='\u{9f}' | '\u{fffe}' | '\u{ffff}')
    }) || input.lines().any(|l| l.contains('\r')) {
        return Err(malformed());
    }
    let mut guard = Guard {
        lines: input.lines().peekable(),
        final_newline: input.ends_with('\n'),
        out: Prepared {
            yaml: String::new(),
            references: HashMap::new(),
            nodes: 1,
        },
        // Stream and document boundaries, plus the root value. Each
        // collection costs one extra event for its closing delimiter.
        events: 5,
        block_lines: 0,
    };
    guard.document()?;
    Ok(guard.out)
}

const SPACE: [char; 2] = [' ', '\t'];

fn separated(s: &str) -> bool {
    s.is_empty() || s.starts_with(SPACE)
}

fn indicator(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(separated)
}

fn comment(s: &str) -> bool {
    let tail = s.trim_start_matches(SPACE);
    tail.is_empty() || (tail.len() < s.len() && tail.starts_with('#'))
}

fn key_end(text: &str, flow: bool) -> Result<Option<usize>> {
    if text.starts_with(['\'', '"']) {
        let rest = text[quote_end(text)?..].trim_start_matches(SPACE);
        if let Some(tail) = rest.strip_prefix(':')
            && (flow || separated(tail))
        {
            return Ok(Some(text.len() - rest.len()));
        }
        return Ok(None);
    }
    if text.starts_with(['[', '{', '|', '>', '&', '*']) {
        return Ok(None);
    }
    let end = plain_end(text, flow);
    let key = colon(&text[..end], flow);
    if key.is_some_and(|i| text[i + 1..].starts_with(['[', '{'])) {
        return Err(malformed());
    }
    Ok(key)
}

// REALITY short IDs are hexadecimal strings. A numeric YAML scalar would
// discard significant leading zeroes before the protocol parser sees it.
fn short_id_key(text: &str, end: usize) -> bool {
    matches!(
        text[..end]
            .trim_end_matches(SPACE)
            .trim_matches(['\'', '"']),
        "short-id" | "shortId" | "short_id"
    )
}

impl<'a> Guard<'a> {
    fn charge(&mut self, n: usize) -> Result<()> {
        self.events += n;
        if self.events > MAX_EVENTS {
            return Err(error("too many YAML events"));
        }
        Ok(())
    }

    fn document(&mut self) -> Result<()> {
        let mut levels = Vec::<(usize, bool)>::new();
        let (mut started, mut content, mut ended) = (false, false, false);
        let mut pending = true;
        while let Some(line) = self.lines.next() {
            let mut text = line.trim_start_matches(' ');
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            if ended || text.starts_with('\t') {
                return Err(malformed());
            }
            if indicator(line, "...") {
                if !content || !comment(&line[3..]) {
                    return Err(malformed());
                }
                ended = true;
                continue;
            }
            if indicator(line, "---") {
                if started || content {
                    return Err(error("expected a single YAML document"));
                }
                started = true;
                text = line[3..].trim_start_matches(SPACE);
                if text.is_empty() || text.starts_with('#') {
                    continue;
                }
                if indicator(text, "-") || key_end(text, false)?.is_some() {
                    return Err(malformed());
                }
            }
            content = true;
            // Split compact sequence mappings at their actual key column.
            // NextJson otherwise accepts arbitrary indentation on later keys.
            loop {
                let indent = line.len() - text.len();
                let seq = indicator(text, "-");
                let key = if seq { None } else { key_end(text, false)? };
                let nested = levels.last().is_none_or(|&(parent, sequence)| {
                    indent > parent || (indent == parent && pending && seq && !sequence)
                });
                if nested {
                    if !pending {
                        return Err(malformed());
                    }
                    if seq || key.is_some() {
                        levels.push((indent, seq));
                        self.charge(1)?;
                    }
                } else {
                    while levels.last().is_some_and(|&(col, is_seq)| {
                        col > indent || (col == indent && is_seq && !seq)
                    }) {
                        levels.pop();
                    }
                    if levels.last() != Some(&(indent, seq)) || (!seq && key.is_none()) {
                        return Err(malformed());
                    }
                }
                let depth = levels.len();
                if depth > MAX_DEPTH {
                    return Err(depth_limit());
                }
                let column = if seq || key.is_some() {
                    depth - 1
                } else {
                    depth
                };
                self.out.yaml.extend(std::iter::repeat_n(' ', column));
                let short_id = key.is_some_and(|end| short_id_key(text, end));
                if seq || key.is_some() {
                    text = self.entry(text, key)?.trim_start_matches(SPACE);
                    if seq && (indicator(text, "-") || key_end(text, false)?.is_some()) {
                        self.out.yaml.push('\n');
                        pending = true;
                        continue;
                    }
                    self.out.yaml.push(' ');
                }
                text = self.anchor(text)?;
                pending = text.is_empty() || text.starts_with('#');
                if text.starts_with(['|', '>']) {
                    self.block_scalar(text, indent, column)?;
                } else if !pending && !comment(self.inline(text, depth, false, short_id)?) {
                    return Err(malformed());
                } else {
                    self.out.yaml.push('\n');
                }
                break;
            }
        }
        if !content {
            return Err(error("expected a YAML document"));
        }
        if pending {
            // A final bare dash would make NextJson try to read past EOF.
            self.out.yaml.pop();
            self.out.yaml.push_str("~\n");
        }
        Ok(())
    }

    fn entry(&mut self, text: &'a str, key: Option<usize>) -> Result<&'a str> {
        self.charge(1 + usize::from(key.is_some()))?;
        let index = self.out.nodes;
        self.out.nodes += 1;
        if let Some(end) = key {
            let raw = text[..end].trim_end_matches(SPACE);
            // Prefix *inside* the quotes. This prevents native key coercion,
            // overwrites and eager << merges, even for escaped spellings.
            let quote = if raw.starts_with('"') { '"' } else { '\'' };
            write!(self.out.yaml, "{quote}{index} ").unwrap();
            if raw.starts_with(['\'', '"']) {
                quoted(&mut self.out.yaml, raw)?;
            } else {
                check_plain(raw)?;
                self.out.yaml.push_str(&raw.replace('\'', "''"));
            }
            self.out.yaml.push(quote);
            self.out.yaml.push(':');
            Ok(&text[end + 1..])
        } else {
            self.out.yaml.push('-');
            Ok(&text[1..])
        }
    }

    // Bind references to source positions, never to user-forgeable strings.
    // No alias reaches the native parser, which clones before charging and
    // only understands aliases in block context.
    fn reference(&mut self, text: &'a str) -> Result<&'a str> {
        let rest = &text[1..];
        let end = rest.find([' ', '\t', ',', ']', '}']).unwrap_or(rest.len());
        let name = &rest[..end];
        if name.is_empty() || name.contains(['[', '{', ':', '#', '&', '*', '!']) {
            return Err(malformed());
        }
        let reference = if text.starts_with('&') {
            Reference::Anchor(name)
        } else {
            Reference::Alias(name)
        };
        if self
            .out
            .references
            .insert(self.out.nodes - 1, reference)
            .is_some()
        {
            return Err(error("ambiguous YAML reference"));
        }
        Ok(&rest[end..])
    }

    fn anchor(&mut self, text: &'a str) -> Result<&'a str> {
        if text.starts_with('&') {
            return Ok(self.reference(text)?.trim_start_matches(SPACE));
        }
        Ok(text)
    }

    fn inline(
        &mut self,
        text: &'a str,
        depth: usize,
        flow: bool,
        short_id: bool,
    ) -> Result<&'a str> {
        if depth > MAX_DEPTH {
            return Err(depth_limit());
        }
        match text.as_bytes().first() {
            Some(b'[' | b'{') => self.flow(text, depth),
            Some(b'*') => {
                self.out.yaml.push('~');
                self.reference(text)
            }
            Some(b'\'' | b'"') => {
                let end = quote_end(text)?;
                self.out.yaml.push_str(&text[..1]);
                quoted(&mut self.out.yaml, &text[..end])?;
                self.out.yaml.push_str(&text[..1]);
                Ok(&text[end..])
            }
            _ => {
                let end = plain_end(text, flow);
                let raw = text[..end].trim_end_matches(SPACE);
                check_plain(raw)?;
                if colon(raw, flow).is_some() {
                    return Err(malformed());
                }
                if short_id && raw.bytes().all(|c| c.is_ascii_hexdigit()) {
                    write!(self.out.yaml, "'{raw}'").unwrap();
                } else {
                    plain(&mut self.out.yaml, raw)?;
                }
                Ok(&text[raw.len()..])
            }
        }
    }

    // Leave literal and folded text opaque to structural checks. 0.1.6
    // silently slices under-indented lines and simplifies complex folding.
    // Reject cases where that would change the scalar's contents.
    fn block_scalar(&mut self, text: &str, parent: usize, column: usize) -> Result<()> {
        let header = text[..plain_end(text, false)].trim_end_matches(SPACE);
        let mut indent = None;
        let mut chomp = None;
        for b in header[1..].bytes() {
            match b {
                b'1'..=b'9' if indent.is_none() => indent = Some(parent + (b - b'0') as usize),
                b'-' | b'+' if chomp.is_none() => chomp = Some(b as char),
                _ => return Err(malformed()),
            }
        }
        let folded = header.starts_with('>');
        let start = self.out.yaml.len();
        self.out.yaml.push(if folded { '>' } else { '|' });
        self.out.yaml.push_str("1\n");
        let mut blanks = 0;
        let mut content = false;
        let mut leading_spaces = 0;
        while let Some(&line) = self.lines.peek() {
            let rest = line.trim_start_matches(' ');
            let spaces = line.len() - rest.len();
            if !rest.is_empty() && spaces <= parent {
                break;
            }
            self.lines.next();
            // Native YAML allocates a String per line, including empty ones.
            self.block_lines += 1;
            if self.block_lines > MAX_EVENTS {
                return Err(error("too many YAML block scalar lines"));
            }
            if rest.is_empty() {
                if indent.is_some_and(|n| spaces > n) {
                    return Err(malformed());
                }
                leading_spaces = leading_spaces.max(spaces);
                blanks += 1;
            } else {
                let width = *indent.get_or_insert(spaces);
                if leading_spaces > width {
                    return Err(malformed());
                }
                let body = line
                    .get(width..)
                    .filter(|_| spaces >= width)
                    .ok_or_else(malformed)?;
                if body.trim().is_empty()
                    || (folded
                        && (spaces != width
                            || body.starts_with('\t')
                            || blanks > usize::from(content)))
                {
                    return Err(malformed());
                }
                self.out.yaml.extend(std::iter::repeat_n(' ', column + 1));
                self.out.yaml.push_str(body);
                blanks = 0;
                content = true;
            }
            self.out.yaml.push('\n');
        }
        // Native clip/keep invents a terminator at EOF and keep adds one
        // extra break for a completely empty block.
        if self.lines.peek().is_none() && !self.final_newline {
            if blanks == 0 {
                chomp = Some('-');
            } else {
                self.out.yaml.pop();
                blanks -= 1;
            }
        }
        if !content {
            if chomp == Some('+') && blanks > 0 {
                self.out.yaml.pop();
            } else {
                chomp = Some('-');
            }
        }
        if let Some(c) = chomp {
            self.out.yaml.insert(start + 2, c);
        }
        Ok(())
    }

    fn flow_space(&mut self, mut text: &'a str) -> Result<&'a str> {
        while comment(text) {
            text = self.lines.next().ok_or_else(malformed)?;
            if indicator(text, "---") || indicator(text, "...") {
                return Err(malformed());
            }
            if text.starts_with('#') {
                text = "";
            }
        }
        Ok(text.trim_start_matches(SPACE))
    }

    // NextJson splits a single line on commas, including a spurious last
    // element for a trailing comma. Join only at token boundaries.
    fn flow(&mut self, text: &'a str, depth: usize) -> Result<&'a str> {
        self.charge(1)?;
        let map = text.starts_with('{');
        let close = if map { '}' } else { ']' };
        self.out.yaml.push_str(&text[..1]);
        let mut rest = self.flow_space(&text[1..])?;
        let mut first = true;
        while !rest.starts_with(close) {
            if !first {
                self.out.yaml.push(',');
            }
            first = false;
            let mut short_id = false;
            if map {
                let end = key_end(rest, true)?.ok_or_else(malformed)?;
                short_id = short_id_key(rest, end);
                rest = self.entry(rest, Some(end))?;
                rest = self.flow_space(rest)?;
            } else {
                self.charge(1)?;
                self.out.nodes += 1;
            }
            if map && rest.starts_with([',', '}']) {
                self.out.yaml.push('~');
            } else {
                rest = self.anchor(rest)?;
                rest = self.inline(rest, depth + 1, true, short_id)?;
                rest = self.flow_space(rest)?;
            }
            if rest.starts_with(close) {
                break;
            }
            rest = self.flow_space(rest.strip_prefix(',').ok_or_else(malformed)?)?;
        }
        self.out.yaml.push(close);
        Ok(&rest[1..])
    }
}
