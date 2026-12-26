//! Fixed-width URL components. Expanding `\w{32}` into 32 copies of the
//! Unicode word class exceeds the regular expression program size limit.
use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug)]
enum Part {
    Literal(String),
    Word(usize),
    NumericHost,
}

#[derive(Debug)]
pub(in crate::engine) struct FixedUrl {
    parts: Vec<Part>,
    exact: bool,
}

impl FixedUrl {
    /// Only accept anchored, unambiguous sequences. Flags, groups, ranges,
    /// alternation and variable-width paths stay with the normal compiler.
    pub(super) fn parse(pattern: &str) -> Option<Self> {
        if pattern.len() > 4096 || !pattern.contains(r"\w{") {
            return None;
        }
        let mut tail = pattern.strip_prefix('^')?;
        let mut literal = String::new();
        let mut parts = Vec::new();
        while !tail.is_empty() && tail != "$" {
            if parts.len() >= 32 {
                return None;
            }
            let part = if let Some(rest) = tail.strip_prefix(r"\w{") {
                let (digits, rest) = rest.split_once('}')?;
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let count = digits.parse().ok()?;
                if !(1..=256).contains(&count) {
                    return None;
                }
                tail = rest;
                Part::Word(count)
            } else if let Some(rest) = tail.strip_prefix(r"[\d\.]+:") {
                // The colon cannot belong to the preceding character class.
                tail = rest;
                Part::NumericHost
            } else {
                let mut chars = tail.chars();
                let ch = match chars.next()? {
                    '\\' => chars.next().filter(|c| "/.?-".contains(*c))?,
                    c if c.is_ascii_alphanumeric() || "/:_-=&%".contains(c) => c,
                    _ => return None,
                };
                literal.push(ch);
                tail = chars.as_str();
                continue;
            };
            if !literal.is_empty() {
                parts.push(Part::Literal(std::mem::take(&mut literal)));
            }
            parts.push(part);
        }
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Some(Self {
            parts,
            exact: tail == "$",
        })
    }

    pub(in crate::engine) fn is_match(&self, mut text: &str) -> bool {
        static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A\w+\z").unwrap());
        static NUMERIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[\d.]+:").unwrap());
        for part in &self.parts {
            let rest = match part {
                Part::Literal(s) => text.strip_prefix(s),
                Part::NumericHost => NUMERIC.find(text).map(|m| &text[m.end()..]),
                Part::Word(n) => {
                    let Some((last, ch)) = text.char_indices().nth(n - 1) else {
                        return false;
                    };
                    let (word, rest) = text.split_at(last + ch.len_utf8());
                    let valid = if word.is_ascii() {
                        word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    } else {
                        WORD.is_match(word)
                    };
                    valid.then_some(rest)
                }
            };
            let Some(rest) = rest else { return false };
            text = rest;
        }
        !self.exact || text.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_url_keeps_unicode_width_anchors_and_case() {
        for pattern in [
            r"^http:\/\/\w{32}\.example\/A\?",
            r"^https://\w{2}/\w{32}-X$",
            r"^http:\/\/[\d\.]+:8000\/v1\/\w{32}-X",
        ] {
            let compact = FixedUrl::parse(pattern).unwrap();
            let reference = Regex::new(pattern).unwrap();
            for word in [
                "a".repeat(31),
                "A_".repeat(16),
                "界".repeat(32),
                "_".repeat(33),
                "a-".repeat(16),
            ] {
                for url in [
                    format!("http://{word}.example/A?q"),
                    format!("http://{word}.example/a?"),
                    format!("https://é1/{word}-X"),
                    format!("https://é1/{word}-Xy"),
                    format!("http://127.0.0.1:8000/v1/{word}-Xy"),
                ] {
                    assert_eq!(
                        compact.is_match(&url),
                        reference.is_match(&url),
                        "{pattern} {url}"
                    );
                }
            }
        }
        for other in [
            r"^\w{32}|abc",
            r"^\w{32}.*",
            r"\w{32}",
            r"^\w{9999999}",
            r"^\w{32,}",
            r"^(?i)\w{32}",
        ] {
            assert!(FixedUrl::parse(other).is_none());
        }
    }
}
