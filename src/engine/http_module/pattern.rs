//! Compile URL predicates with bounded automata. Assertions are evaluated
//! separately only where their position can be established without backtracking.
use regex::{Regex, RegexBuilder};
use regex_automata::{Input, MatchKind, meta, nfa::thompson::WhichCaptures};
use regex_syntax::{
    ast::Ast,
    hir::{Dot, Hir, HirKind, Look},
};
use std::borrow::Cow;

/// The request target is ASCII on the wire, including percent escapes. Avoid
/// expanding Unicode word classes once per character of a fixed-width ID.
/// Only touch standalone atoms. Escaped backslashes, set operations, flags
/// and the original manifest must survive unchanged.
pub(super) fn url_classes(input: &str) -> Cow<'_, str> {
    if !input.contains(r"\w") && !input.contains(r"\d") {
        return Cow::Borrowed(input);
    }
    let Ok(ast) = regex_syntax::ast::parse::ParserBuilder::new()
        .nest_limit(48)
        .build()
        .parse(input)
    else {
        return Cow::Borrowed(input);
    };
    let mut output = String::new();
    let mut cursor = 0;
    let mut stack = vec![&ast];
    while let Some(node) = stack.pop() {
        match node {
            Ast::Concat(parts) => stack.extend(parts.asts.iter().rev()),
            Ast::Alternation(parts) => stack.extend(parts.asts.iter().rev()),
            Ast::Group(group) => stack.push(&group.ast),
            Ast::Repetition(rep) => stack.push(&rep.ast),
            Ast::ClassPerl(class) => {
                let start = class.span.start.offset;
                let end = class.span.end.offset;
                let replacement = match &input[start..end] {
                    r"\w" => "[A-Za-z0-9_]",
                    r"\d" => "[0-9]",
                    _ => continue,
                };
                output.push_str(&input[cursor..start]);
                output.push_str(replacement);
                cursor = end;
            }
            _ => (),
        }
    }
    if cursor == 0 {
        return Cow::Borrowed(input);
    }
    output.push_str(&input[cursor..]);
    Cow::Owned(output)
}

/// Additional checks for URL predicates only. Removing a capturing group
/// would be unsound for a rewrite that references the match.
pub(super) enum Terminal {
    Behind(meta::Regex),
    Absent {
        prefix: meta::Regex,
        tail: meta::Regex,
    },
}

impl Terminal {
    pub(super) fn permits(&self, url: &str) -> bool {
        // The fixed widths and character classes below assume the ASCII
        // representation of a request target, including percent escapes.
        if !url.bytes().all(|b| b.is_ascii_graphic()) {
            return false;
        }
        match self {
            Self::Behind(suffix) => suffix.is_match(url),
            Self::Absent { prefix, tail } => {
                // Every forbidden branch begins with `.*`. If it matches
                // after the last possible prefix end, it also matches after
                // every earlier one. A leftmost-first match would incorrectly
                // reject overlapping alternatives or a later unanchored match.
                prefix
                    .search_half(&Input::new(url))
                    .is_some_and(|m| !tail.is_match(&url[m.offset()..]))
            }
        }
    }

    pub(super) fn cost(&self) -> usize {
        let bytes = |re: &meta::Regex| re.memory_usage() + re.create_cache().memory_usage();
        match self {
            Self::Behind(re) => bytes(re),
            Self::Absent { prefix, tail } => bytes(prefix) + bytes(tail),
        }
    }
}

fn scanner(source: &str, kind: MatchKind) -> Option<meta::Regex> {
    // search_half needs the implicit match span even though no user
    // captures are exposed. Boolean tail checks need no capture slots.
    let captures = if kind == MatchKind::All {
        WhichCaptures::Implicit
    } else {
        WhichCaptures::None
    };
    meta::Regex::builder()
        .configure(
            meta::Regex::config()
                .match_kind(kind)
                .which_captures(captures)
                .nfa_size_limit(Some(128 << 10))
                .dfa(false)
                .hybrid(false)
                .onepass(false)
                .backtrack(false),
        )
        .syntax(regex_automata::util::syntax::Config::new().nest_limit(32))
        .build(source)
        .ok()
}

fn searches_suffix(expr: &Hir) -> bool {
    match expr.kind() {
        HirKind::Capture(c) => searches_suffix(&c.sub),
        HirKind::Alternation(branches) => branches.iter().all(searches_suffix),
        HirKind::Concat(parts) => searches_suffix(&parts[0]),
        HirKind::Repetition(rep) => {
            rep.min == 0 && rep.max.is_none() && *rep.sub == Hir::dot(Dot::AnyCharExcept('\n'))
        }
        _ => false,
    }
}

pub(super) fn terminal_assertion(input: &str) -> Option<(String, Terminal)> {
    let (prefix, assertion) = input
        .split_once("(?<=")
        .or_else(|| input.split_once("(?!"))?;
    // The assertion must apply to the entire preceding expression. In
    // particular, `a|b(?!...)` must never restrict the independent `a` arm.
    if prefix.is_empty()
        || prefix.split("(?").skip(1).any(|s| !s.starts_with(':'))
        || matches!(
            regex_syntax::ast::parse::ParserBuilder::new()
                .nest_limit(32)
                .build()
                .parse(prefix)
                .ok()?,
            Ast::Alternation(_)
        )
    {
        return None;
    }
    if input[prefix.len()..].starts_with("(?<=") {
        // At the end of the input both expressions must end at the same
        // byte. Verify a fixed nonzero width on the ASCII request target.
        let suffix = assertion.strip_suffix(")$")?;
        if !suffix.is_ascii() || suffix.len() > 256 || suffix.contains("(?") {
            return None;
        }
        let hir = regex_syntax::ParserBuilder::new()
            .nest_limit(16)
            .unicode(false)
            .utf8(false)
            .build()
            .parse(suffix)
            .ok()?;
        let props = hir.properties();
        let width = props.maximum_len()?;
        if !(1..=64).contains(&width)
            || props.minimum_len()? != width
            || !props.look_set().is_empty()
        {
            return None;
        }
        let re = scanner(&format!(r"(?:{suffix})\z"), MatchKind::LeftmostFirst)?;
        return Some((format!(r"(?:{prefix})\z"), Terminal::Behind(re)));
    }
    let body = assertion
        .strip_suffix(").*")
        .or_else(|| assertion.strip_suffix(')'))?;
    if body.len() > 512 {
        return None;
    }
    let hir = regex_syntax::ParserBuilder::new()
        .nest_limit(16)
        .build()
        .parse(body)
        .ok()?;
    if !searches_suffix(&hir)
        || hir
            .properties()
            .look_set()
            .iter()
            .any(|look| look != Look::End)
    {
        return None;
    }
    let prefix = url_classes(prefix).into_owned();
    let check = Terminal::Absent {
        prefix: scanner(&prefix, MatchKind::All)?,
        tail: scanner(&format!(r"\A(?:{body})"), MatchKind::LeftmostFirst)?,
    };
    Some((prefix, check))
}

/// An assertion at a fixed offset into the origin-form path. Matching the
/// host first keeps the offset independent of subdomains and port lengths.
#[derive(Debug, PartialEq)]
pub(super) struct Exclusion {
    offset: usize,
    anywhere: bool,
    literals: Vec<String>,
}

impl Exclusion {
    pub(super) fn permits(&self, path: &str) -> bool {
        path.get(self.offset..).is_some_and(|tail| {
            !self.literals.iter().any(|literal| {
                if self.anywhere {
                    tail.contains(literal)
                } else {
                    tail.starts_with(literal)
                }
            })
        })
    }
}

fn literal(source: &str) -> Option<String> {
    let mut chars = source.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        out.push(match ch {
            '\\' => chars.next().filter(|c| "/.?-".contains(*c))?,
            c if c.is_ascii_alphanumeric() || "-_/&=%:".contains(c) => c,
            _ => return None,
        });
    }
    Some(out)
}

/// Lower a path-only negative lookahead without consuming bytes or changing
/// capture numbers. The authority grammar cannot consume a slash. Reject
/// branches and optional prefixes that could bypass the assertion.
pub(super) fn path_exclusion(input: &str, rewrite: bool) -> Option<(String, Exclusion)> {
    let (prefix, rest) = input.split_once("(?!")?;
    let capture = prefix.starts_with("(^");
    let start = prefix.strip_prefix('(').unwrap_or(prefix);
    let authority = start
        .strip_prefix(r"^https?:\/\/")
        .or_else(|| start.strip_prefix(r"^https:\/\/"))?;
    let (host, path) = authority.split_once(r"\/")?;
    if host.is_empty() {
        return None;
    }
    let mut depth = 0usize;
    let mut authority = host;
    while !authority.is_empty() {
        if let Some(next) = [r"\.", r"\w", r"\d", r"[\w-]", r"[a-zA-Z0-9_.-]"]
            .iter()
            .find_map(|s| authority.strip_prefix(s))
        {
            authority = next;
        } else {
            let b = authority.as_bytes()[0];
            if !b.is_ascii_alphanumeric() && !b"-_:()+*{},".contains(&b) {
                return None;
            }
            if b == b'(' {
                depth += 1;
            }
            if b == b')' {
                depth = depth.checked_sub(1)?;
            }
            authority = &authority[1..];
        }
    }
    // Balance host groups independently so no suffix quantifier can make
    // the scheme, slash or fixed path optional.
    if depth != 0 {
        return None;
    }
    let offset = 1 + literal(path)?.len();
    let search = rest.strip_prefix(".*?").or_else(|| rest.strip_prefix(".*"));
    let anywhere = search.is_some();
    let rest = search.unwrap_or(rest);
    let (terms, suffix) = if let Some(group) = rest.strip_prefix('(') {
        if rewrite {
            return None;
        }
        group.split_once("))")?
    } else {
        rest.split_once(')')?
    };
    if suffix.contains('|')
        || suffix.starts_with(['?', '*', '+', '{', ')'])
        || suffix.contains("(?!")
    {
        return None;
    }
    if capture {
        let (end, remaining) = suffix.split_once(')')?;
        if !matches!(end, ".+" | ".+?" | ".*" | ".*?")
            || remaining.starts_with(['?', '*', '+', '{'])
        {
            return None;
        }
    }
    let mut literals = Vec::new();
    for term in terms.split('|') {
        let term = literal(term)?;
        if !(1..=64).contains(&term.len()) || literals.len() == 8 {
            return None;
        }
        literals.push(term);
    }
    // Hostnames on the inspection listener are canonical ASCII. Avoid
    // expanding Unicode classes for repeated labels in the authority.
    let prefix = prefix
        .replace(r"[\w-]", "[A-Za-z0-9_-]")
        .replace(r"\w", "[A-Za-z0-9_]")
        .replace(r"\d", "[0-9]");
    Some((
        format!("{prefix}{suffix}"),
        Exclusion {
            offset,
            anywhere,
            literals,
        },
    ))
}

/// `((.(?!xy))+)\+xy.+` tests after each character. The first character is
/// free, then runs of x must end before a non-y or the delimiter. Group 1 is
/// preserved. References to the discarded inner group fail compilation.
pub(super) fn query_suffix(input: &str) -> Option<String> {
    let (prefix, rest) = input.split_once("((.(?!")?;
    let host = prefix
        .strip_prefix(r"^https:\/\/")?
        .strip_suffix(r"\/\?q=")?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
    {
        return None;
    }
    let (word, tail) = rest.split_once(r"))+)\+")?;
    let &[x, y] = word.as_bytes() else {
        return None;
    };
    if x == y
        || !x.is_ascii_alphanumeric()
        || !y.is_ascii_alphanumeric()
        || tail.strip_suffix(".+")? != word
    {
        return None;
    }
    let (x, y) = (x as char, y as char);
    Some(format!(
        r"{prefix}(.(?:[^{x}\n]|{x}+[^{x}{y}\n])*{x}*)\+{word}.+"
    ))
}

pub(super) fn compile(input: &str, predicate: bool) -> Option<(Cow<'_, str>, Regex)> {
    let build = |s: &str| {
        RegexBuilder::new(s)
            .size_limit(256 << 10)
            .dfa_size_limit(64 << 10)
            .nest_limit(48)
            .build()
            .ok()
    };
    if let Some(re) = build(input) {
        return Some((Cow::Borrowed(input), re));
    }
    if !predicate {
        return None;
    }
    let (prefix, rest) = input.split_once("(?!")?;
    let (literal, tail) = rest.split_once(')')?;
    // Consuming the first mismatching byte is equivalent only at the end
    // of a branch, and only when no capture is used for substitution.
    if prefix.ends_with('\\') || prefix.contains('[') || !terminal(tail) {
        return None;
    }
    let literal = literal.replace(r"\/", "/");
    if !(1..=32).contains(&literal.len())
        || !literal
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-".contains(&b))
    {
        return None;
    }
    let mut expanded = prefix.to_owned();
    for ch in literal.chars() {
        expanded.push_str(r"(?:\z|[^");
        expanded.push(ch);
        expanded.push(']');
        expanded.push('|');
        expanded.push(ch);
    }
    // Remove the last successful branch so a full literal never matches.
    expanded.truncate(expanded.len() - 2);
    expanded.extend(std::iter::repeat_n(')', literal.len()));
    expanded.push_str(tail);
    let re = build(&expanded)?;
    Some((Cow::Owned(expanded), re))
}

fn terminal(tail: &str) -> bool {
    let mut alternative = false;
    let mut nested = 0usize;
    let mut chars = tail.chars();
    while let Some(c) = chars.next() {
        match c {
            ')' if nested == 0 => alternative = false,
            '|' if nested == 0 => alternative = true,
            '[' | ']' => return false,
            _ if !alternative => return false,
            '(' => nested += 1,
            ')' => nested -= 1,
            '\\' => {
                chars.next();
            }
            _ => (),
        }
    }
    nested == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_classes_only_lower_unescaped_atoms_in_ascii_request_targets() {
        let input = r"(?:/[Uu]sers/\w{32}/|/id/\d+)/[\w&&\D]/\\w/\W";
        assert_eq!(
            url_classes(input),
            r"(?:/[Uu]sers/[A-Za-z0-9_]{32}/|/id/[0-9]+)/[\w&&\D]/\\w/\W"
        );
        let input = r"(?i)^(?:\w{2}|[A-Z]\d|\\w|[\w&&\D])$";
        let original = Regex::new(input).unwrap();
        let lowered = Regex::new(&url_classes(input)).unwrap();
        for a in b'!'..=b'~' {
            for b in b'!'..=b'~' {
                let bytes = [a, b];
                let text = std::str::from_utf8(&bytes).unwrap();
                assert_eq!(original.is_match(text), lowered.is_match(text), "{text}");
            }
        }
        assert_eq!(url_classes(r"(\w{"), r"(\w{");
    }

    #[test]
    fn terminal_checks_use_the_last_possible_end_and_keep_the_original_anchor() {
        for (pattern, url, expected) in [
            (r"^https://a/(a|abad)(?!.*bad)", "https://a/abad", true),
            (r"^https://a/(a|abad)(?!.*bad)", "https://a/abadbad", false),
            (r"aba(?!.*x)", "abaxaba", true),
            (r"aba(?!.*x)", "abaxabax", false),
            (r"^https://a/.*?(?!.*x)", "https://a/xxx", true),
            (
                r"^https://a/(?!(?:.*\?login|.*\.(?:jpg|png)$)).*",
                "https://a/image.jpg",
                false,
            ),
            (
                r"^https://a/(?!(?:.*\?login|.*\.(?:jpg|png)$)).*",
                "https://a/image.jpg?q",
                true,
            ),
            (
                r"^https://a/.*(?<=(big.(png|jpg)))$",
                "https://a/big.jpg",
                true,
            ),
            (
                r"^https://a/.*(?<=(big.(png|jpg)))$",
                "https://a/big.jpg?q",
                false,
            ),
            (r"^https://a/x(?<=png)$", "https://a/xpng", false),
            (r"^https://a/.*(?<=.)$", "https://a/雪", false),
            (r"^https://a/.*(?<=.)$", "https://a/%E9%9B%AA", true),
            (r"^https://a/.*(?!.*x)", "https://a/\nx", false),
        ] {
            let (source, check) = terminal_assertion(pattern).unwrap();
            assert_eq!(
                Regex::new(&source).unwrap().is_match(url) && check.permits(url),
                expected,
                "{pattern} {url}"
            );
        }
        for bad in [
            r"a|b(?!.*c)",
            r"(?i)a(?!.*c)",
            r"a(?!.*x|y)",
            r"a(?!.*^x)",
            r"a(?!.*\bx)",
            r"a(?!x.*)",
            r"a(?!.*x).+",
            r"a(?<=x+)$",
            r"a(?<=x|yz)$",
            r"a(?<=x).*$",
            r"a(?<=x{65})$",
            r"a(?<=x{0})$",
            r"a(?<=\babc)$",
            r"a(?<=ü)$",
            r"a(?!.*x|(?:.*y|z))",
            r"a(?!.*x{1000000})",
            r"a(?<=x)$|b",
        ] {
            assert!(terminal_assertion(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn exclusions_use_fixed_path_offsets_without_consuming_the_tail() {
        let source = r"^https?:\/\/[a-zA-Z0-9_.-]+\.test\/ads\.(?!.*_home)";
        let (re, exclusion) = path_exclusion(source, false).unwrap();
        let re = Regex::new(&re).unwrap();
        for (path, expected) in [
            ("/ads.x", true),
            ("/ads.", true),
            ("/ads.x_home", false),
            ("/other", false),
        ] {
            assert_eq!(
                re.is_match(&format!("https://a.test{path}")) && exclusion.permits(path),
                expected
            );
        }
        let (_, search) = path_exclusion(
            r"^https:\/\/(www\.example)(\.\w{2,4}){1,2}\/search\?(?!.*?(apps=)).*",
            false,
        )
        .unwrap();
        assert!(search.permits("/search?q=apps"));
        assert!(!search.permits("/search?q=x&apps=y"));
        for input in [
            r"^https:\/\/.+\/(?!x).*",
            r"^https:\/\/a\/.*(?!x)",
            r"^https:\/\/a\/(?!.*foo.*)",
            r"^https:\/\/a\/(?!x).+|other",
            r"(^https:\/\/a\/(?!x).+)?foo",
            r"^https:\/\/a\/(?!x|).*",
            r"^https:\/\/a\/(?!x)(?!y)",
        ] {
            assert!(path_exclusion(input, false).is_none(), "{input}");
        }
    }

    #[test]
    fn literal_exclusion_does_not_change_sibling_branches() {
        let input = r"^https://(?:a/(?!strategy\/)|(?:b|c)/)";
        assert!(compile(input, false).is_none());
        let (_, re) = compile(input, true).unwrap();
        for url in [
            "https://a/",
            "https://a/strategy",
            "https://a/strategic",
            "https://b/strategy/ok",
        ] {
            assert!(re.is_match(url));
        }
        assert!(!re.is_match("https://a/strategy/ok"));
        for bad in ["(?!abc).*", "((?!x)|b)z", "(?!x.*)", "(?!x|y)", "((?!x))*"] {
            assert!(compile(bad, true).is_none());
        }
    }
}
