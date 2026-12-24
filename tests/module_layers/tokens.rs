//! Only the lexical structure needed to follow Rust paths. Groups keep their
//! children, while comments and literal contents never become path segments.

#[derive(Debug)]
pub(super) struct Token<'a> {
    pub text: &'a str,
    pub line: usize,
    pub inner: Vec<Self>,
}

impl<'a> Token<'a> {
    pub fn name(&self) -> &'a str {
        self.text.strip_prefix("r#").unwrap_or(self.text)
    }

    pub fn ident(&self) -> bool {
        self.name()
            .starts_with(|c: char| c == '_' || c.is_alphabetic())
    }
}

fn block_comment(s: &str) -> usize {
    let mut depth = 1;
    let mut pos = 2;
    while pos < s.len() {
        match s.as_bytes().get(pos..pos + 2) {
            Some(b"/*") => depth += 1,
            Some(b"*/") => depth -= 1,
            _ => {
                pos += 1;
                continue;
            }
        }
        pos += 2;
        if depth == 0 {
            return pos;
        }
    }
    panic!("unterminated block comment");
}

fn quoted(s: &str) -> Option<usize> {
    let rest = s.strip_prefix(['b', 'c']).unwrap_or(s);
    if let Some(hashes) = rest.strip_prefix('r') {
        let tail = hashes.trim_start_matches('#');
        let body = tail.strip_prefix('"')?;
        let n = hashes.len() - tail.len();
        for (i, _) in body.match_indices('"') {
            if body[i + 1..].starts_with(&hashes[..n]) {
                return Some(s.len() - body.len() + i + 1 + n);
            }
        }
        panic!("unterminated raw string");
    }
    let delimiter = rest.chars().next()?;
    if !matches!(delimiter, '\'' | '"') {
        return None;
    }
    if delimiter == '\'' && !rest.starts_with("'\\") {
        // A lifetime or label has no closing quote after its first character.
        let end = 1 + rest[1..].chars().next()?.len_utf8();
        return rest[end..]
            .starts_with('\'')
            .then_some(s.len() - rest.len() + end + 1);
    }
    let mut escaped = false;
    for (i, c) in rest.char_indices().skip(1) {
        if std::mem::take(&mut escaped) {
            continue;
        }
        if c == delimiter {
            return Some(s.len() - rest.len() + i + 1);
        }
        escaped = c == '\\';
    }
    panic!("unterminated literal");
}

struct Lexer<'a> {
    rest: &'a str,
    line: usize,
}

impl<'a> Lexer<'a> {
    fn take(&mut self, len: usize) -> &'a str {
        let (part, tail) = self.rest.split_at(len);
        self.rest = tail;
        self.line += part.bytes().filter(|b| *b == b'\n').count();
        part
    }

    fn group(&mut self, end: Option<char>, depth: usize) -> Vec<Token<'a>> {
        assert!(depth <= 256, "excess nesting on line {}", self.line);
        let mut tokens = Vec::new();
        while let Some(c) = self.rest.chars().next() {
            let s = self.rest;
            if c.is_whitespace() {
                self.take(s.len() - s.trim_start().len());
                continue;
            }
            if s.starts_with("//") {
                self.take(s.find('\n').unwrap_or(s.len()));
                continue;
            }
            if s.starts_with("/*") {
                self.take(block_comment(s));
                continue;
            }
            let line = self.line;
            let close = match c {
                '(' => Some(')'),
                '[' => Some(']'),
                '{' => Some('}'),
                ')' | ']' | '}' => {
                    assert_eq!(Some(c), end, "mismatched delimiter on line {line}");
                    self.take(1);
                    return tokens;
                }
                _ => None,
            };
            let len = if let Some(len) = quoted(s) {
                len
            } else if c == '_' || c.is_alphabetic() {
                let word = s.strip_prefix("r#").unwrap_or(s);
                s.len()
                    - word
                        .trim_start_matches(|ch: char| ch == '_' || ch.is_alphanumeric())
                        .len()
            } else if s.starts_with("::") {
                2
            } else {
                c.len_utf8()
            };
            let text = self.take(len);
            let inner = if close.is_some() {
                self.group(close, depth + 1)
            } else {
                Vec::new()
            };
            tokens.push(Token { text, line, inner });
        }
        assert!(end.is_none(), "missing {end:?} on line {}", self.line);
        tokens
    }
}

pub(super) fn lex(text: &str) -> Vec<Token<'_>> {
    Lexer {
        rest: text,
        line: 1,
    }
    .group(None, 0)
}
