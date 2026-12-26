//! Bounded, declarative subset of Surge and Quantumult X JSON body filters.
use super::BODY_LIMIT;
use crate::common::json_map::CheckedValue;
use nextjson::{Map, Value};
use std::collections::HashSet;

mod collections;
mod entries;
mod predicate;
mod update;
mod walk;
use update::Update;

type Path = Vec<String>;

pub(crate) struct Filter(Vec<Edit>);

enum Edit {
    Set(Path, Value),
    Update(Update),
    Walk(walk::Walk),
    Replace(Vec<Part>, Value),
    SetIf {
        guard: Vec<Part>,
        expected: Value,
        equal: bool,
        path: Path,
        value: Value,
    },
    Delete(Vec<Part>, HashSet<String>),
    DeleteRecursive(String),
    DeleteIndex(Vec<Part>, usize),
    DeleteIndexIf {
        parent: Vec<Part>,
        index: usize,
        tests: [Vec<Test>; 1],
    },
    DeleteIf(Vec<Part>, String, Vec<Vec<Test>>),
}

#[derive(PartialEq)]
enum Part {
    Key(String),
    Index(usize),
}

fn parts(value: Value) -> Option<Vec<Part>> {
    let Value::Array(path) = value else {
        return None;
    };
    if path.len() > 12 {
        return None;
    }
    path.into_iter()
        .map(|v| match v {
            Value::String(key) if key.len() <= 256 => Some(Part::Key(key)),
            Value::Number(n) => Some(Part::Index(usize::try_from(n.as_u128()?).ok()?)),
            _ => None,
        })
        .collect()
}

/// Absent and null parents are harmless for deletion and guarded updates.
/// A key on an array or an index on an object is a type error.
fn lookup<'a>(mut value: &'a mut Value, path: &[Part]) -> Option<Option<&'a mut Value>> {
    for part in path {
        if value.is_null() {
            return Some(None);
        }
        let next = match part {
            Part::Key(key) => value.as_object_mut()?.get_mut(key),
            Part::Index(i) => value.as_array_mut()?.get_mut(*i),
        };
        let Some(next) = next else { return Some(None) };
        value = next;
    }
    Some(Some(value))
}

struct Test {
    field: Path,
    /// Index of the one optional field access, if present. Other accesses
    /// still report type errors, including accesses after the optional one.
    optional_at: Option<u8>,
    positive: bool,
    check: Check,
}

enum Check {
    Group(Vec<Vec<Test>>),
    /// A parenthesized predicate followed by `// false` consumes empty output.
    OrFalse(Vec<Vec<Test>>),
    Any(Vec<Vec<Test>>, bool),
    Equal(Value),
    Text(String),
    OneOf(Vec<Value>),
    Index(Vec<Value>),
    // A constant pipe can still raise a type error when the branch is reached.
    LiteralIndex(Option<Outcome>),
    Has(String),
    Contains(String),
    FallbackText(Box<predicate::FallbackText>),
    StartsWith(String),
    AnyEqual(Path, Value, bool),
    Pattern(regex::Regex),
    Object,
    String,
    Boolean,
    Array,
    Truthy,
    Nonempty,
    EmptyOrFalse,
}

impl Test {
    fn patterns(&self) -> usize {
        match &self.check {
            Check::Pattern(_) => 1,
            Check::FallbackText(filter) => filter.patterns(),
            Check::Group(groups) | Check::OrFalse(groups) | Check::Any(groups, _) => {
                Self::group_patterns(groups)
            }
            _ => 0,
        }
    }

    fn group_patterns(groups: &[Vec<Test>]) -> usize {
        groups.iter().flatten().map(Self::patterns).sum()
    }

    fn comparisons(&self) -> usize {
        match &self.check {
            Check::Group(groups) | Check::OrFalse(groups) | Check::Any(groups, _) => {
                groups.iter().flatten().map(Self::comparisons).sum()
            }
            Check::OneOf(values) | Check::Index(values) => values.len(),
            _ => 1,
        }
    }

    fn cost(&self) -> usize {
        self.field.len()
            + match &self.check {
                Check::Group(groups) | Check::OrFalse(groups) => {
                    1 + groups.iter().flatten().map(Self::cost).sum::<usize>()
                }
                Check::FallbackText(filter) => filter.cost(),
                Check::OneOf(values) | Check::Index(values) => values.len(),
                _ => 1,
            }
    }
}

/// An optional access on an incompatible scalar produces no output. In
/// particular neither negation nor the right side of `or` can revive it.
#[derive(Clone, Copy)]
enum Outcome {
    Boolean(bool),
    Empty,
}

fn matches(row: &Value, alternatives: &[Vec<Test>], budget: &mut usize) -> Option<bool> {
    Some(matches!(
        evaluate(row, alternatives, budget)?,
        Outcome::Boolean(true)
    ))
}

fn evaluate(row: &Value, alternatives: &[Vec<Test>], budget: &mut usize) -> Option<Outcome> {
    'alternative: for tests in alternatives {
        for test in tests {
            let mut field = row;
            for (index, key) in test.field.iter().enumerate() {
                if field.is_null() {
                    break;
                }
                if test.optional_at == Some(index as u8) && !field.is_object() {
                    return Some(Outcome::Empty);
                }
                field = field.as_object()?.get(key).unwrap_or(&Value::Null);
            }
            let matched = match &test.check {
                Check::Group(groups) => match evaluate(field, groups, budget)? {
                    Outcome::Boolean(matched) => matched,
                    Outcome::Empty => return Some(Outcome::Empty),
                },
                Check::OrFalse(groups) => matches(field, groups, budget)?,
                Check::Any(tests, optional) => {
                    // `any` stops at the first truthy output. An optional
                    // access that emits nothing contributes no candidate.
                    let cost: usize = tests.iter().flatten().map(Test::cost).sum();
                    let mut visit = |row: &Value| {
                        *budget = budget.checked_sub(cost)?;
                        matches(row, tests, budget)
                    };
                    let mut found = false;
                    match field {
                        Value::Array(items) => {
                            for item in items {
                                if visit(item)? {
                                    found = true;
                                    break;
                                }
                            }
                        }
                        Value::Object(items) => {
                            for (_, item) in items.iter() {
                                if visit(item)? {
                                    found = true;
                                    break;
                                }
                            }
                        }
                        _ if *optional => (),
                        _ => return None,
                    }
                    found
                }
                Check::Equal(value) => scalar_eq(field, value),
                Check::Text(text) => match field {
                    Value::String(s) => s == text,
                    Value::Null | Value::Bool(_) | Value::Number(_) => {
                        nextjson::to_string(field).ok()? == *text
                    }
                    _ => return None,
                },
                Check::OneOf(values) => values.iter().any(|v| scalar_eq(field, v)),
                Check::LiteralIndex(result) => match (*result)? {
                    Outcome::Boolean(found) => found,
                    Outcome::Empty => return Some(Outcome::Empty),
                },
                Check::Index(values) => {
                    // The base predicate cost covers scalar membership. Charge
                    // for extra comparisons on each possible subsequence.
                    if let Some(seq) = field
                        .as_array()
                        .filter(|seq| (2..=values.len()).contains(&seq.len()))
                    {
                        *budget =
                            budget.checked_sub((values.len() - seq.len() + 1) * (seq.len() - 1))?;
                    }
                    index_found(values, field)
                }
                Check::Has(_) if field.is_null() => false,
                Check::Has(key) => field.as_object()?.contains_key(key),
                Check::Contains(part) => {
                    let text = field.as_str()?;
                    *budget = budget.checked_sub(text.len().div_ceil(16))?;
                    text.contains(part.as_str())
                }
                Check::FallbackText(filter) => filter.matches(field, budget)?,
                Check::StartsWith(prefix) => {
                    let text = field.as_str()?;
                    *budget = budget.checked_sub(text.len().min(prefix.len()).div_ceil(16))?;
                    text.starts_with(prefix)
                }
                Check::AnyEqual(path, expected, optional) => {
                    // Within del(... | select(...)), several matching children
                    // still identify one parent. Inspect every child for errors.
                    let (last, parents) = path.split_last()?;
                    let mut found = false;
                    let mut visit = |mut child: &Value| -> Option<()> {
                        *budget = budget.checked_sub(1 + path.len())?;
                        for key in parents {
                            if child.is_null() {
                                break;
                            }
                            child = child.as_object()?.get(key).unwrap_or(&Value::Null);
                        }
                        if *optional && !child.is_null() && !child.is_object() {
                            return Some(());
                        }
                        let value = if child.is_null() {
                            &Value::Null
                        } else {
                            child.as_object()?.get(last).unwrap_or(&Value::Null)
                        };
                        found |= scalar_eq(value, expected);
                        Some(())
                    };
                    match field {
                        Value::Array(items) => items.iter().try_for_each(visit)?,
                        Value::Object(items) => items.iter().try_for_each(|(_, v)| visit(v))?,
                        _ => (), // []? has no output on a non-container
                    }
                    found
                }
                Check::Pattern(re) => {
                    let text = field.as_str()?;
                    *budget = budget.checked_sub(text.len().div_ceil(16))?;
                    re.is_match(text)
                }
                Check::Array => field.is_array(),
                Check::Object => field.is_object(),
                Check::String => field.is_string(),
                Check::Boolean => matches!(field, Value::Bool(_)),
                Check::Truthy => !matches!(field, Value::Null | Value::Bool(false)),
                Check::Nonempty | Check::EmptyOrFalse => {
                    let empty = match field {
                        Value::Null => true,
                        Value::Bool(false) if matches!(test.check, Check::EmptyOrFalse) => true,
                        Value::Bool(_) => return None,
                        Value::Array(a) => a.is_empty(),
                        Value::Object(o) => o.is_empty(),
                        Value::String(s) => s.is_empty(),
                        Value::Number(n) => n.as_f64() == 0.,
                    };
                    empty == matches!(test.check, Check::EmptyOrFalse)
                }
            };
            if matched != test.positive {
                continue 'alternative;
            }
        }
        return Some(Outcome::Boolean(true));
    }
    Some(Outcome::Boolean(false))
}

fn retain(
    value: &mut Value,
    tests: &[Vec<Test>],
    remove_matches: bool,
    budget: &mut usize,
) -> Option<()> {
    // A jq map on an object yields its values. A deletion must keep the
    // original keys and can only remove entries that the predicate selects.
    if remove_matches && let Some(fields) = value.as_object_mut() {
        let cost: usize = tests.iter().flatten().map(Test::cost).sum();
        *budget = budget.checked_sub(fields.len().checked_mul(cost)?)?;
        let mut valid = true;
        fields.retain(|_, row| {
            valid
                && !matches(row, tests, budget).unwrap_or_else(|| {
                    valid = false;
                    true
                })
        });
        return valid.then_some(());
    }
    let rows = collections::map_rows(value, budget)?;
    let cost: usize = tests.iter().flatten().map(Test::cost).sum();
    *budget = budget.checked_sub(rows.len().checked_mul(cost)?)?;
    let mut write = 0;
    for i in 0..rows.len() {
        if matches(&rows[i], tests, budget)? != remove_matches {
            rows.swap(write, i);
            write += 1;
        }
    }
    rows.truncate(write);
    Some(())
}

fn assignment<'a>(mut current: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    for key in path {
        if current.is_null() {
            *current = Value::Object(Map::new());
        }
        let map = current.as_object_mut()?;
        if !map.contains_key(key) {
            map.insert(key.clone(), Value::Null);
        }
        current = map.get_mut(key)?;
    }
    Some(current)
}

fn delete_keys(current: &mut Value, keys: &HashSet<String>, budget: &mut usize) -> Option<()> {
    if !current.is_null() {
        let map = current.as_object_mut()?;
        if keys.iter().any(|key| map.contains_key(key)) {
            *budget = budget.checked_sub(map.len())?;
            map.retain(|key, _| !keys.contains(key));
        }
    }
    Some(())
}

// Scan a single JSON literal without treating separators inside a string or
// compound value as operators. Bound nesting and allocation before decoding.
fn literal_span(input: &str) -> Option<(&str, &str)> {
    let input = input.trim_start();
    let mut depth = 0usize;
    let mut nodes = 1;
    let mut quoted = false;
    let mut escaped = false;
    let mut end = 0;
    for (i, b) in input.bytes().enumerate() {
        if quoted {
            if !escaped && b == b'"' {
                quoted = false;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            escaped = !escaped && b == b'\\';
        } else {
            match b {
                b'"' => quoted = true,
                b'[' | b'{' => {
                    depth += 1;
                    nodes += 1;
                }
                b']' | b'}' if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                b',' if depth > 0 => nodes += 1,
                b'|' | b')' | b']' | b',' | b';' | b' ' | b'\t' | b'\r' | b'\n' if depth == 0 => {
                    break;
                }
                _ => (),
            }
        }
        if depth > 32 || nodes > 65_536 {
            return None;
        }
        end = i + 1;
    }
    if end == 0 || quoted || depth != 0 {
        return None;
    }
    let (text, rest) = input.split_at(end);
    Some((text, rest.trim_start()))
}

fn json_prefix(input: &str) -> Option<(Value, &str)> {
    let (text, rest) = literal_span(input)?;
    let CheckedValue(value) = nextjson::from_str(text).ok()?;
    Some((value, rest))
}

// jq accepts identifier keys and a trailing comma on objects. Normalize only
// program constants, then let the same strict decoder check structure, escapes
// and duplicate keys. Wire bodies and Map Local data never take this path.
fn jq_container(text: &str) -> Option<CheckedValue> {
    if !text.starts_with(['[', '{']) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut previous = None;
    while let Some(&byte) = rest.as_bytes().first() {
        if byte.is_ascii_whitespace() {
            out.push(byte as char);
            rest = &rest[1..];
            continue;
        } else if byte == b'"' {
            let (quoted, tail) = literal_span(rest)?;
            out.push_str(quoted);
            rest = tail;
        } else if matches!(previous, Some(b'{' | b','))
            && (byte.is_ascii_alphabetic() || byte == b'_')
        {
            let n = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            let (word, tail) = rest.split_at(n);
            rest = tail;
            if rest.trim_start().starts_with(':') {
                if n > 256 {
                    return None;
                }
                out.push('"');
                out.push_str(word);
                out.push('"');
            } else {
                out.push_str(word);
            }
        } else {
            if !byte.is_ascii() {
                return None;
            }
            rest = &rest[1..];
            if byte != b','
                || !rest.trim_start().starts_with('}')
                || matches!(previous, Some(b'{' | b','))
            {
                out.push(byte as char);
            }
        }
        previous = Some(byte);
    }
    nextjson::from_str(&out).ok()
}

struct Parser<'a>(&'a str);

pub(super) fn is_container(text: &str) -> bool {
    matches!(
        json_prefix(text),
        Some((Value::Object(_) | Value::Array(_), ""))
    )
}

/// A few module generators put literal JSON inside another pair of quotes.
/// Validate the JSON and keep its original bytes, including string escapes.
pub(super) fn quoted_json(input: &str) -> Option<(&str, &str)> {
    let text = input.strip_prefix('"')?;
    if !text.starts_with(['{', '[']) {
        return None;
    }
    let (_, tail) = json_prefix(text)?;
    let json = &text[..text.len() - tail.len()];
    Some((json, tail.strip_prefix('"')?))
}

impl Parser<'_> {
    fn eat(&mut self, token: &str) -> bool {
        let Some(rest) = self.0.strip_prefix(token) else {
            return false;
        };
        // A keyword cannot consume the start of an identifier. Likewise
        // `.end` is a field access, while `. end` ends an identity branch.
        if (token == "." || token.ends_with(|c: char| c.is_ascii_alphanumeric()))
            && rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        {
            return false;
        }
        self.0 = rest.trim_start();
        true
    }

    fn literal(&mut self) -> Option<Value> {
        let (text, rest) = literal_span(self.0)?;
        let CheckedValue(value) = nextjson::from_str(text)
            .ok()
            .or_else(|| jq_container(text))?;
        self.0 = rest;
        Some(value)
    }

    // nextjson's 64-bit accessors truncate fractional values. Never narrow a
    // subscript silently, especially in the guard of a destructive update.
    fn subscript(&mut self) -> Option<usize> {
        usize::try_from(self.literal()?.as_number()?.as_u128()?).ok()
    }

    fn expect(&mut self, tokens: &[&str]) -> Option<()> {
        tokens.iter().all(|token| self.eat(token)).then_some(())
    }

    fn guarded_update(&mut self) -> Option<Edit> {
        self.expect(&["(", "getpath", "("])?;
        let mut path = parts(self.literal()?)?;
        self.expect(&[")", "|", "has", "("])?;
        let Value::String(key) = self.literal()? else {
            return None;
        };
        path.push(Part::Key(key));
        self.expect(&[")", ")", "then", "(", "setpath", "("])?;
        // Only lower a guard on exactly the key being updated.
        if path != parts(self.literal()?)? || !self.eat(";") {
            return None;
        }
        let value = self.literal()?;
        self.expect(&[")", ")", "else", ".", "end"])?;
        Some(Edit::Replace(path, value))
    }

    // A read-only test can include an array index. Only a plain object path
    // can be written, so an index never causes sparse allocation.
    fn conditional_set(&mut self) -> Option<Edit> {
        self.expect(&["if"])?;
        let mut guard: Vec<_> = self.path()?.into_iter().map(Part::Key).collect();
        while self.eat("[") {
            let index = self.subscript()?;
            self.expect(&["]"])?;
            guard.push(Part::Index(index));
            if self.0.starts_with('.') {
                guard.extend(self.path()?.into_iter().map(Part::Key));
            }
            if guard.len() > 12 {
                return None;
            }
        }
        let mut equal = self.eat("==");
        if !equal && !self.eat("!=") {
            return None;
        }
        let expected = self.scalar()?;
        self.expect(&["then"])?;
        if self.eat("del") {
            // A single checked index can be removed without creating an
            // array or accidentally applying the guard to another element.
            self.expect(&["("])?;
            let parent: Vec<_> = self.path()?.into_iter().map(Part::Key).collect();
            self.expect(&["["])?;
            let index = self.subscript()?;
            self.expect(&["]", ")"])?;
            self.identity_else()?;
            let tail = guard.strip_prefix(&parent[..])?;
            let (Part::Index(checked), fields) = tail.split_first()? else {
                return None;
            };
            if *checked != index {
                return None;
            }
            let field = fields
                .iter()
                .map(|part| match part {
                    Part::Key(key) => Some(key.clone()),
                    Part::Index(_) => None,
                })
                .collect::<Option<_>>()?;
            let test = Test {
                field,
                optional_at: None,
                positive: equal,
                check: Check::Equal(expected),
            };
            return Some(Edit::DeleteIndexIf {
                parent,
                index,
                tests: [vec![test]],
            });
        }
        let inverted = self
            .0
            .strip_prefix('.')
            .is_some_and(|s| s.trim_start().starts_with("else"));
        if inverted {
            self.expect(&[".", "else"])?;
            equal = !equal;
        }
        let path = self.path()?;
        self.expect(&["="])?;
        let value = self.literal()?;
        if inverted {
            self.expect(&["end"])?;
        } else {
            self.identity_else()?;
        }
        Some(Edit::SetIf {
            guard,
            expected,
            equal,
            path,
            value,
        })
    }

    // jq 1.7 treats a missing else arm as the identity filter.
    fn identity_else(&mut self) -> Option<()> {
        if self.eat("else") {
            self.expect(&["."])?;
        }
        self.expect(&["end"])
    }

    fn path(&mut self) -> Option<Path> {
        let mut keys = Vec::new();
        loop {
            if !keys.is_empty()
                && self
                    .0
                    .strip_prefix('[')
                    .is_some_and(|s| !s.trim_start().starts_with('"'))
            {
                break;
            }
            let dot = if let Some(rest) = self.0.strip_prefix('.') {
                self.0 = rest.trim_start();
                true
            } else {
                false
            };
            if keys.is_empty() && !dot {
                return None;
            }
            let key = if self.eat("[") {
                let Value::String(key) = self.literal()? else {
                    return None;
                };
                self.eat("]").then_some(key)?
            } else if dot && self.0.starts_with('"') {
                let Value::String(key) = self.literal()? else {
                    return None;
                };
                key
            } else if dot {
                let len = self
                    .0
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if len == 0 || self.0.as_bytes()[0].is_ascii_digit() {
                    return None;
                }
                let key = self.0[..len].to_owned();
                self.0 = self.0[len..].trim_start();
                key
            } else {
                break;
            };
            if keys.len() == 12 || key.len() > 256 {
                return None;
            }
            keys.push(key);
        }
        Some(keys)
    }

    fn scalar(&mut self) -> Option<Value> {
        let v = self.literal()?;
        (!v.is_object() && !v.is_array()).then_some(v)
    }

    fn membership(&mut self) -> Option<Check> {
        self.expect(&["("])?;
        let mut values = Vec::new();
        loop {
            if values.len() == 8 {
                return None;
            }
            values.push(self.scalar()?);
            if !self.eat(",") {
                break;
            }
        }
        self.expect(&[")"])?;
        Some(Check::OneOf(values))
    }

    fn comparison(&mut self, field: Path) -> Option<Test> {
        let positive = self.eat("==");
        if !positive && !self.eat("!=") {
            return None;
        }
        Some(Test {
            field,
            optional_at: None,
            positive,
            check: Check::Equal(self.scalar()?),
        })
    }

    fn identifier(&mut self) -> Option<String> {
        let len = self
            .0
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if !(1..=64).contains(&len) || self.0.as_bytes()[0].is_ascii_digit() {
            return None;
        }
        let name = self.0[..len].to_owned();
        self.0 = self.0[len..].trim_start();
        Some(name)
    }

    // A binding lives only inside its own selection. Lower the expression to
    // scalar tests on the original field, without storing runtime variables.
    fn bound_selection(&mut self, field: Path) -> Option<Vec<Vec<Test>>> {
        self.expect(&["$"])?;
        let name = self.identifier()?;
        self.expect(&["|"])?;
        if self.0.starts_with('[') {
            let Value::Array(values) = self.literal()? else {
                return None;
            };
            if !(1..=8).contains(&values.len())
                || values.iter().any(|v| v.is_array() || v.is_object())
            {
                return None;
            }
            self.expect(&["|", "index", "(", "$"])?;
            if self.identifier()? != name {
                return None;
            }
            self.expect(&[")"])?;
            let positive = if self.eat("|") {
                self.expect(&["not"])?;
                false
            } else if self.eat("==") {
                self.expect(&["null"])?;
                false
            } else {
                if self.eat("!=") {
                    self.expect(&["null"])?;
                }
                true
            };
            self.expect(&[")"])?;
            return Some(vec![vec![Test {
                field,
                optional_at: None,
                positive,
                check: Check::Index(values),
            }]]);
        }
        self.comparisons(field, Some(&name), false)
    }

    fn selection(&mut self) -> Option<Vec<Vec<Test>>> {
        self.expect(&["select", "("])?;
        let mut simple = Parser(self.0);
        if let Some(tests) = simple.simple_selection() {
            *self = simple;
            return Some(tests);
        }
        let mut fallback = Parser(self.0);
        if let Some(test) = fallback.fallback_text() {
            *self = fallback;
            return Some(vec![vec![test]]);
        }
        self.grouped_selection()
    }

    fn simple_selection(&mut self) -> Option<Vec<Vec<Test>>> {
        let identity = self
            .0
            .strip_prefix('.')
            .is_some_and(|rest| rest.trim_start().starts_with('|'));
        let first = if identity {
            self.expect(&["."])?;
            Vec::new()
        } else if self.0.starts_with("has") {
            Vec::new()
        } else {
            self.path()?
        };
        if !first.is_empty() && self.eat("as") {
            return self.bound_selection(first);
        }
        if !first.is_empty() && self.eat(")") {
            return Some(vec![vec![Test {
                field: first,
                optional_at: None,
                positive: true,
                check: Check::Truthy,
            }]]);
        }
        let pipe = self.eat("|");
        if pipe && self.eat("tostring") {
            self.expect(&["|", "("])?;
            let mut tests = self.comparisons(first, None, true)?;
            self.expect(&[")"])?;
            for test in tests.iter_mut().flatten() {
                let Check::Equal(Value::String(value)) = &mut test.check else {
                    return None;
                };
                test.check = Check::Text(std::mem::take(value));
            }
            return Some(tests);
        }
        // A pipe changes the input of the entire expression to its right.
        // Never apply a trailing `not` to only part of an and/or expression.
        if (!identity && first.is_empty()) || (pipe && !self.0.starts_with('.')) {
            let check = if self.eat("has") {
                self.expect(&["("])?;
                let Value::String(key) = self.literal()? else {
                    return None;
                };
                self.expect(&[")"])?;
                Check::Has(key)
            } else if pipe && self.eat("IN") {
                self.membership()?
            } else if pipe && self.eat("contains") {
                self.expect(&["("])?;
                let Value::String(part) = self.literal()? else {
                    return None;
                };
                self.expect(&[")"])?;
                Check::Contains(part)
            } else if pipe && self.eat("test") {
                self.regex_test()?
            } else if pipe && self.eat("length") {
                self.expect(&[">", "0"])?;
                Check::Nonempty
            } else if pipe && self.eat("not") {
                let empty = self.eat("or");
                if empty {
                    self.expect(&["length", "==", "0"])?;
                }
                self.expect(&[")"])?;
                return Some(vec![vec![Test {
                    field: first,
                    optional_at: None,
                    positive: empty,
                    check: if empty {
                        Check::EmptyOrFalse
                    } else {
                        Check::Truthy
                    },
                }]]);
            } else {
                return None;
            };
            let positive = !self.eat("|");
            if !positive {
                self.expect(&["not"])?;
            }
            self.expect(&[")"])?;
            return Some(vec![vec![Test {
                field: first,
                optional_at: None,
                positive,
                check,
            }]]);
        }
        self.comparisons(first, None, pipe)
    }

    fn deletion_selection(&mut self) -> Option<Vec<Vec<Test>>> {
        let mut nested = Parser(self.0);
        if nested.expect(&["select", "("]).is_some()
            && let Some(field) = nested.path()
            && nested.eat("[]")
        {
            nested.expect(&["?"])?;
            let path = nested.path()?;
            let optional = nested.eat("?");
            nested.expect(&["=="])?;
            let expected = nested.scalar()?;
            nested.expect(&[")"])?;
            *self = nested;
            return Some(vec![vec![Test {
                field,
                optional_at: None,
                positive: true,
                check: Check::AnyEqual(path, expected, optional),
            }]]);
        }
        self.selection()
    }

    fn comparisons(
        &mut self,
        first: Path,
        variable: Option<&str>,
        pipe: bool,
    ) -> Option<Vec<Vec<Test>>> {
        let mut alternatives = Vec::new();
        let mut tests = Vec::new();
        for index in 0..16 {
            let field = if let Some(name) = variable {
                self.expect(&["$"])?;
                if self.identifier()? != name {
                    return None;
                }
                first.clone()
            } else if pipe {
                self.expect(&["."])?;
                first.clone()
            } else if index == 0 {
                first.clone()
            } else {
                self.path()?
            };
            tests.push(self.comparison(field)?);
            if self.eat("and") {
                continue;
            }
            alternatives.push(std::mem::take(&mut tests));
            if !self.eat("or") {
                self.expect(&[")"])?;
                return Some(alternatives);
            }
        }
        None
    }
}

impl Filter {
    fn delete(mut path: Vec<Part>) -> Option<Edit> {
        Some(match path.pop()? {
            Part::Key(key) => Edit::Delete(path, HashSet::from([key])),
            Part::Index(i) => Edit::DeleteIndex(path, i),
        })
    }

    // Consecutive deletes below one object can share one ordered retain pass.
    // Array deletions remain separate because each changes the following indices.
    pub(super) fn append(&mut self, next: Self) {
        for edit in next.0 {
            match (self.0.last_mut(), edit) {
                (Some(Edit::Delete(parent, keys)), Edit::Delete(path, more)) if *parent == path => {
                    keys.extend(more)
                }
                (_, edit) => self.0.push(edit),
            }
        }
    }

    pub(super) fn compile(source: &str) -> Option<Self> {
        if source.len() > 16_384 {
            return None;
        }
        let mut p = Parser(source.trim());
        if p.0.starts_with("def ") {
            // A single self-contained tree filter. No definition can leak
            // into another rule or shadow an operator in a pipeline.
            let update = p.tree_filter()?;
            return (p.0.is_empty() && update.cost() <= 64)
                .then(|| Self(vec![Edit::Update(update)]));
        }
        if p.0
            .strip_prefix('.')
            .is_some_and(|tail| tail.trim_start().starts_with('|'))
        {
            p.expect(&[".", "|"])?;
        }
        let mut edits = Vec::new();
        loop {
            if p.eat("walk") {
                edits.push(Edit::Walk(p.walk()?));
            } else if p.eat("delpaths") {
                p.expect(&["("])?;
                let Value::Array(paths) = p.literal()? else {
                    return None;
                };
                if paths.is_empty() || paths.len() + edits.len() > 64 {
                    return None;
                }
                let multiple = paths.len() > 1;
                for path in paths {
                    let path = parts(path)?;
                    // Multiple indices in one delpaths call refer to the original array.
                    if multiple && path.iter().any(|v| matches!(v, Part::Index(_))) {
                        return None;
                    }
                    edits.push(Self::delete(path)?);
                }
                p.expect(&[")"])?;
            } else if p
                .0
                .strip_prefix("if")
                .and_then(|rest| rest.trim_start().strip_prefix('('))
                .is_some_and(|rest| rest.trim_start().starts_with("getpath"))
            {
                p.expect(&["if"])?;
                edits.push(p.guarded_update()?);
            } else if p
                .0
                .strip_prefix('.')
                .is_some_and(|s| s.trim_start().starts_with("as $"))
            {
                // Either yield the same root, or filter exactly the array
                // being assigned. Never read from another edit's snapshot.
                p.expect(&[".", "as", "$"])?;
                let name = p.identifier()?;
                p.expect(&["|"])?;
                if p.eat("$") {
                    if p.identifier()? != name || !p.eat("|") {
                        return None;
                    }
                    continue;
                }
                let path = p.path()?;
                p.expect(&["=", "(", "$"])?;
                if p.identifier()? != name || p.path()? != path {
                    return None;
                }
                p.expect(&["|", "map", "("])?;
                let filter = Update::Select(p.selection()?, false);
                p.expect(&[")", ")"])?;
                edits.push(Edit::Update(Update::At(path, Box::new(filter), false)));
            } else if p.0.starts_with('(') || p.0.starts_with("reduce") {
                edits.push(Edit::Update(p.update(0)?));
            } else if p.0.starts_with("if") {
                let mut candidate = Parser(p.0);
                if let Some(edit) = candidate.conditional_set() {
                    edits.push(edit);
                    p = candidate;
                } else {
                    edits.push(Edit::Update(p.update(0)?));
                }
            } else if p.eat("del") {
                p.eat("(").then_some(())?;
                loop {
                    if edits.len() >= 64 {
                        return None;
                    }
                    if p.eat("..") {
                        p.expect(&["|", "select", "("])?;
                        let key = p.single_key()?;
                        p.expect(&["?", ")"])?;
                        edits.push(Edit::DeleteRecursive(key));
                        break;
                    }
                    let mut path = p.path()?;
                    if p.eat("[]") {
                        edits.push(Edit::Update(p.delete_each(path, 0)?));
                        break;
                    }
                    if p.eat("?") {
                        edits.push(Edit::Update(Update::delete_path(path, true)?));
                        if p.eat(",") {
                            continue;
                        }
                        break;
                    }
                    if p.eat("|") {
                        let key = path.pop()?;
                        edits.push(Edit::DeleteIf(
                            path.into_iter().map(Part::Key).collect(),
                            key,
                            p.selection()?,
                        ));
                        break;
                    }
                    edits.push(Self::delete(path.into_iter().map(Part::Key).collect())?);
                    if !p.eat(",") {
                        break;
                    }
                }
                p.eat(")").then_some(())?;
            } else {
                let path = p.path()?;
                edits.push(if let Some(update) = p.self_assignment(&path) {
                    Edit::Update(update)
                } else if p.eat("=") {
                    Edit::Set(path, p.literal()?)
                } else {
                    Edit::Update(p.update_path(path, 0)?)
                });
            }
            if edits.len() > 64 {
                return None;
            }
            if !p.eat("|") {
                break;
            }
        }
        if !p.0.is_empty() {
            return None;
        }
        let mut filter = Self(Vec::new());
        filter.append(Self(edits));
        (filter.cost() <= 64).then_some(filter)
    }

    pub(super) fn cost(&self) -> usize {
        self.0
            .iter()
            .map(|edit| match edit {
                Edit::Update(update) => update.cost(),
                Edit::Walk(walk) => walk.cost(),
                Edit::DeleteIf(_, _, tests) => tests.iter().flatten().map(Test::cost).sum(),
                Edit::Delete(_, keys) => keys.len(),
                _ => 1,
            })
            .sum()
    }

    pub(super) fn patterns(&self) -> usize {
        self.0
            .iter()
            .map(|edit| match edit {
                Edit::Update(update) => update.patterns(),
                Edit::Walk(walk) => walk.patterns(),
                Edit::DeleteIf(_, _, tests) => Test::group_patterns(tests),
                Edit::DeleteIndexIf { tests, .. } => Test::group_patterns(tests),
                _ => 0,
            })
            .sum()
    }

    pub(crate) fn apply(&self, input: &[u8]) -> Option<Vec<u8>> {
        if input.len() > BODY_LIMIT {
            return None;
        }
        let (mut doc, rest) = json_prefix(std::str::from_utf8(input).ok()?)?;
        if !rest.is_empty() {
            return None;
        }
        let mut budget = 262_144usize;
        for edit in &self.0 {
            match edit {
                Edit::Set(path, value) => *assignment(&mut doc, path)? = value.clone(),
                Edit::SetIf {
                    guard,
                    expected,
                    equal,
                    path,
                    value,
                } => {
                    budget = budget.checked_sub(guard.len() + path.len())?;
                    let same = lookup(&mut doc, guard)?
                        .map_or_else(|| expected.is_null(), |v| scalar_eq(v, expected));
                    if same == *equal {
                        *assignment(&mut doc, path)? = value.clone();
                    }
                }
                Edit::Update(update) => update.apply(&mut doc, &mut budget)?,
                Edit::Walk(walk) => {
                    // A root discarded by `empty` cannot be serialized as a body.
                    if !walk.keep(&mut doc, 0, &mut budget)? {
                        return None;
                    }
                }
                Edit::DeleteRecursive(key) => {
                    if !walk::keep_unmarked(&mut doc, key, 0, &mut budget)? {
                        // delpaths([[]]) produces one null, unlike `empty`.
                        doc = Value::Null;
                    }
                }
                Edit::Replace(path, value) => {
                    if let Some(current) = lookup(&mut doc, path)? {
                        *current = value.clone();
                    }
                }
                Edit::Delete(parent, keys) => {
                    let Some(current) = lookup(&mut doc, parent)? else {
                        continue;
                    };
                    delete_keys(current, keys, &mut budget)?;
                }
                Edit::DeleteIf(parent, key, tests) => {
                    let Some(current) = lookup(&mut doc, parent)? else {
                        continue;
                    };
                    if current.is_null() {
                        continue;
                    }
                    let object = current.as_object_mut()?;
                    let Some(value) = object.get(key) else {
                        continue;
                    };
                    budget = budget.checked_sub(tests.iter().flatten().map(Test::cost).sum())?;
                    if matches(value, tests, &mut budget)? {
                        budget = budget.checked_sub(object.len())?;
                        object.remove(key);
                    }
                }
                Edit::DeleteIndex(parent, index) | Edit::DeleteIndexIf { parent, index, .. } => {
                    let Some(current) = lookup(&mut doc, parent)? else {
                        continue;
                    };
                    if current.is_null() {
                        continue;
                    }
                    let array = current.as_array_mut()?;
                    if *index < array.len() {
                        if let Edit::DeleteIndexIf { tests, .. } = edit {
                            budget = budget.checked_sub(tests[0][0].cost())?;
                            if !matches(&array[*index], tests, &mut budget)? {
                                continue;
                            }
                        }
                        budget = budget.checked_sub(array.len() - index)?;
                        array.remove(*index);
                    }
                }
            }
        }
        let output = nextjson::to_string(&doc).ok()?;
        (output.len() <= BODY_LIMIT).then(|| output.into_bytes())
    }
}

// The array on the left is a compile-time list of at most eight scalars.
// jq searches for array arguments as contiguous subsequences. In particular,
// an empty argument has no index, and a match at offset zero is truthy.
fn index_found(values: &[Value], needle: &Value) -> bool {
    let Some(seq) = needle.as_array() else {
        return values.iter().any(|v| scalar_eq(v, needle));
    };
    !seq.is_empty()
        && seq.len() <= values.len()
        && values.windows(seq.len()).any(|items| {
            items
                .iter()
                .zip(seq)
                .all(|(left, right)| scalar_eq(left, right))
        })
}

fn scalar_eq(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (a.as_number(), b.as_number())
        && (x.is_f64() || y.is_f64())
    {
        return x.as_f64() == y.as_f64();
    }
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_deletions_and_string_fallbacks_handle_missing_and_incompatible_values() {
        // The archived Surge spelling joins `?` and `//`. The corresponding
        // libjq program must spell these as two tokens to avoid `?//` binding.
        let source = r#"del(.ad_info, .data.ad_info?, .query_info) | if (.data | type) == "array" then .data |= map(select(.target?.answer_type?// "" | tostring | contains("paid") | not)) else . end"#;
        for text in [source.to_owned(), source.replace("?//", "? //")] {
            let filter = Filter::compile(&text).unwrap();
            let data = br#"{"data":[null,false,1,{},{"target":{"answer_type":false}},{"target":{"answer_type":72}},{"target":{"answer_type":["paid"]}}],"query_info":2,"ad_info":1}"#;
            assert_eq!(filter.apply(data).unwrap(), br#"{"data":[null,false,1,{},{"target":{"answer_type":false}},{"target":{"answer_type":72}}]}"#);
            let object = br#"{"ad_info":1,"data":{"ad_info":1,"other":true},"query_info":2}"#;
            assert_eq!(filter.apply(object).unwrap(), br#"{"data":{"other":true}}"#);
        }
        let filter =
            Filter::compile(r#".rows |= map(select(.v? // "yes" | contains("yes")))"#).unwrap();
        assert_eq!(
            filter
                .apply(br#"{"rows":[false,{},{"v":false},{"v":null},{"v":""},{"v":"yes"}]}"#)
                .unwrap(),
            br#"{"rows":[false,{},{"v":false},{"v":null},{"v":"yes"}]}"#
        );
        assert!(filter.apply(br#"{"rows":[{"v":true}]}"#).is_none());
        let too_deep = source.replace(".target?.answer_type?", &".k?".repeat(13));
        assert!(Filter::compile(&too_deep).is_none());
        assert!(Filter::compile(&source.replace("// \"\"", "// .other")).is_none());
        assert!(Filter::compile("del(.a?,)").is_none());
        let mut budget = 0;
        let tests = Parser(r#"select(.v? // "yes" | contains("y"))"#)
            .selection()
            .unwrap();
        assert!(evaluate(&Value::Null, &tests, &mut budget).is_none());
    }

    #[test]
    fn surge_deletes_keep_array_order_and_updates_require_the_same_key() {
        let filter = Filter::compile(r#"delpaths([["data","cards",0,"ad"]]) | delpaths([["data","cards",1]]) | delpaths([["other"],["data","missing"]]) | if (getpath(["data"]) | has("show")) then (setpath(["data","show"]; false)) else . end"#).unwrap();
        let input = br#"{"data":{"cards":[{"ad":1,"keep":2},3,4],"show":null},"other":1}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"data":{"cards":[{"keep":2},4],"show":false}}"#
        );
        assert_eq!(filter.apply(br#"{"data":{}}"#).unwrap(), br#"{"data":{}}"#);
        assert!(filter.apply(br#"{"data":{"cards":{}}}"#).is_none());
        for bad in [
            r#"delpaths([[]])"#,
            r#"delpaths([["a",-1]])"#,
            r#"delpaths([[0],[1]])"#,
            r#"if (getpath([]) | has("a")) then (setpath(["b"]; true)) else . end"#,
            r#"if (getpath([]) | has("a")) then (setpath(["a"]; true)) else null end"#,
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn object_edits_preserve_quoted_keys_literals_and_missing_parents() {
        let filter = Filter::compile(r#"del(.["a.b"].remove, .missing.keep, .none) | .["113000004"]=[] | .data.banner={"text":"a|b, c)\"","enabled":false} | .data.id=0"#).unwrap();
        let out = filter
            .apply(br#"{"keep":1,"a.b":{"remove":1,"keep":2},"data":null}"#)
            .unwrap();
        assert_eq!(out, br#"{"keep":1,"a.b":{"keep":2},"data":{"banner":{"text":"a|b, c)\"","enabled":false},"id":0},"113000004":[]}"#);
    }

    #[test]
    fn arrays_preserve_order_and_compare_json_scalars() {
        let filter = Filter::compile(r#".data |= map(select(.type!=42 and .name!="商城")) | .data |= map(select(.visible==true))"#).unwrap();
        let input = r#"{"data":[{"visible":true},{"type":42.0,"visible":true},{"name":"商城","visible":true},{},{"type":"42","visible":true}]}"#;
        assert_eq!(
            filter.apply(input.as_bytes()).unwrap(),
            br#"{"data":[{"visible":true},{"type":"42","visible":true}]}"#
        );
        assert!(filter.apply(br#"{"data":[1]}"#).is_none());
        let grouped =
            Filter::compile(r#".groups[].rows |= map(select(.x==1 or .x==2 and .visible==true))"#)
                .unwrap();
        let input =
            br#"{"groups":[{"rows":[{"x":1},{"x":2}]},{"rows":[{"x":3},{"x":2,"visible":true}]}]}"#;
        assert_eq!(
            grouped.apply(input).unwrap(),
            br#"{"groups":[{"rows":[{"x":1}]},{"rows":[{"x":2,"visible":true}]}]}"#
        );
    }

    #[test]
    fn selection_and_deletion_keep_null_distinct_from_absence() {
        for (source, expected) in [
            (
                r#"del(.list[] | select(has("promo")))"#,
                r#"{"list":[{"tag":"keep"},{}]}"#,
            ),
            (
                r#".list |= map(select(has("promo") | not))"#,
                r#"{"list":[{"tag":"keep"},{}]}"#,
            ),
            (
                r#".list |= map(select(.tag | IN("ad","banner") | not))"#,
                r#"{"list":[{"tag":"keep"},{}]}"#,
            ),
            (
                r#".list |= map(select(.tag | . == "ad" or . == "banner"))"#,
                r#"{"list":[{"tag":"ad","promo":null}]}"#,
            ),
            (
                r#".list |= [ .[0] ] | .list |= map(select(.tag | contains("ad") | not))"#,
                r#"{"list":[]}"#,
            ),
            (r#".list |= map(select(.tag | not))"#, r#"{"list":[{}]}"#),
        ] {
            let input = br#"{"list":[{"tag":"ad","promo":null},{"tag":"keep"},{}]}"#;
            assert_eq!(
                Filter::compile(source).unwrap().apply(input).unwrap(),
                expected.as_bytes(),
                "{source}"
            );
        }
        let nested = Filter::compile(
            r#".data |= del(.banner, .ad) | .data.groups[]?.rows |= map(select(.id | IN(1,2)))"#,
        )
        .unwrap();
        assert_eq!(
            nested
                .apply(br#"{"data":{"ad":true,"groups":[{"rows":[{"id":3},{"id":2}]}]}}"#)
                .unwrap(),
            br#"{"data":{"groups":[{"rows":[{"id":2}]}]}}"#
        );
        assert_eq!(
            nested.apply(br#"{"data":{"banner":[]}}"#).unwrap(),
            br#"{"data":{}}"#
        );
        assert_eq!(
            nested.apply(br#"{"data":{"groups":42}}"#).unwrap(),
            br#"{"data":{"groups":42}}"#
        );
        assert!(nested.apply(br#"{"data":42}"#).is_none());
        let first = Filter::compile(".rows |= [.[0]]").unwrap();
        assert_eq!(
            first.apply(br#"{"rows":[]}"#).unwrap(),
            br#"{"rows":[null]}"#
        );
        assert!(first.apply(br#"{"rows":true}"#).is_none());
    }

    #[test]
    fn bounded_patterns_charge_for_scanned_bytes_and_reject_invalid_flags() {
        let filter = Filter::compile(
            r#".data |= map(select(.keyName | test("config\\.(ad|search|recommend)";"i") | not))"#,
        )
        .unwrap();
        assert_eq!(filter.patterns(), 1);
        assert_eq!(
            filter
                .apply(br#"{"data":[{"keyName":"Config.Ad"},{"keyName":"configxsearch"}]}"#)
                .unwrap(),
            br#"{"data":[{"keyName":"configxsearch"}]}"#
        );
        assert!(filter.apply(br#"{"data":[{}]}"#).is_none());
        let repeated =
            Filter::compile(&[r#".data |= map(select(.keyName | test("x")))"#; 5].join(" | "))
                .unwrap();
        let large = format!(r#"{{"data":[{{"keyName":"{}"}}]}}"#, "x".repeat(900_000));
        assert!(repeated.apply(large.as_bytes()).is_none());
        for bad in [
            r#"test("a";"g")"#,
            r#"test("(?=a)")"#,
            r#"test("(")"#,
            r#"test("a{9999999}")"#,
        ] {
            assert!(Filter::compile(&format!(".rows |= map(select(.x | {bad}))")).is_none());
        }
    }

    #[test]
    fn nested_updates_only_touch_selected_rows_and_bound_recursion() {
        let filter = Filter::compile(r#".data.games[].microGames[] |= if .leftIcon? and .leftIcon.type == "aiMode" then del(.leftIcon) else . end"#).unwrap();
        assert_eq!(filter.apply(br#"{"data":{"games":[{"microGames":[{"leftIcon":{"type":"aiMode"},"id":1},{"leftIcon":false},{}]}]}}"#).unwrap(), br#"{"data":{"games":[{"microGames":[{"id":1},{"leftIcon":false},{}]}]}}"#);
        let guarded = Filter::compile(r#"if (.items | type) == "array" then .items |= map(if has("links") then .links |= map(select(.id==1)) else . end) else . end"#).unwrap();
        for unchanged in [r#"{}"#, r#"{"items":1}"#, r#"{"items":[{}]}"#] {
            assert_eq!(
                guarded.apply(unchanged.as_bytes()).unwrap(),
                unchanged.as_bytes()
            );
        }
        assert_eq!(
            guarded
                .apply(br#"{"items":[{"links":[{"id":2},{"id":1}]}]}"#)
                .unwrap(),
            br#"{"items":[{"links":[{"id":1}]}]}"#
        );
        let grouped = Filter::compile(r#". | .rows |= (map(select(. | has("title") | not))) | .rows |= map(del(.banner,."ad-id"))"#).unwrap();
        assert_eq!(
            grouped
                .apply(br#"{"rows":[{"title":null},{"ad-id":1,"id":1}]}"#)
                .unwrap(),
            br#"{"rows":[{"id":1}]}"#
        );
        let deep = format!(
            ".rows |= {}del(.x){}",
            "map(".repeat(4096),
            ")".repeat(4096)
        );
        assert!(Filter::compile(&deep).is_none());
        let too_many = format!(".rows |= map(select({}))", [".x==1"; 17].join(" or "));
        assert!(Filter::compile(&too_many).is_none());
    }

    #[test]
    fn bounded_key_reduction_charges_each_write_and_keeps_input_order() {
        let source = r#"reduce ("b", "a", "b") as $key (.; .data[$key] = [])"#;
        let filter = Filter::compile(source).unwrap();
        assert_eq!(filter.cost(), 3);
        assert_eq!(filter.apply(b"{}").unwrap(), br#"{"data":{"b":[],"a":[]}}"#);
        assert_eq!(
            filter.apply(br#"{"data":{"a":1,"x":false}}"#).unwrap(),
            br#"{"data":{"a":[],"x":false,"b":[]}}"#
        );
        assert!(filter.apply(br#"{"data":[1]}"#).is_none());
        let large = source.replace("[]", &format!(r#""{}""#, "x".repeat(1024)));
        let repeated = Filter::compile(&format!(".rows |= map({large})")).unwrap();
        let rows = format!(r#"{{"rows":[{}]}}"#, ["{}"; 100].join(","));
        assert!(repeated.apply(rows.as_bytes()).is_none());
        for bad in [
            source.replace("$key]", "$other]"),
            source.replace("[]", ".other"),
            source.replace(".;", "{};"),
            source.replace("\"a\"", "1"),
            source.replace("\"a\"", &["\"x\""; 7].join(",")),
            source.replace(".data", &".a".repeat(12)),
        ] {
            assert!(Filter::compile(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn recursive_deletion_uses_the_original_marker_and_preserves_unselected_values() {
        let filter = Filter::compile(
            "del(.base.statistics | select(.ad_str)) | del(.. | select(.block_class?))",
        )
        .unwrap();
        let input = br#"{"base":{"statistics":{"ad_str":0}},"rows":[1,{"block_class":""},{"a":{"block_class":[]}},[{"block_class":false}]],"m":{"block_class":{"block_class":true}}}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"base":{},"rows":[1,{},[{"block_class":false}]]}"#
        );
        let drop = Filter::compile("del(.. | select(.mark?))").unwrap();
        assert_eq!(drop.apply(br#"{"mark":0}"#).unwrap(), b"null");
        assert_eq!(
            drop.apply(br#"[null,1,false,[],{},{"mark":null},{"mark":{}},{"mark":0}]"#)
                .unwrap(),
            br#"[null,1,false,[],{},{"mark":null}]"#
        );
        let mut doc = nextjson::from_str(r#"[{"a":1}]"#).unwrap();
        assert!(walk::keep_unmarked(&mut doc, "mark", 0, &mut 2).is_none());
        assert!(walk::keep_unmarked(&mut doc, "mark", 32, &mut 64).is_none());
        for bad in [
            "del(..)",
            "del(.. | select(.x))",
            "del(.. | select(.x.y?))",
            "del(.. | select(.x? or .y?))",
            "del(.. | select(.x?), .other)",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn chained_selections_and_all_stop_before_unreachable_child_errors() {
        let source = r#".data |= map(select(.statistic.block != "wd_liebiao_2") | select(all(.menuList[]?.statistic2.block; . != "wd_liebiao_3")))"#;
        let filter = Filter::compile(source).unwrap();
        let input = br#"{"data":[{"menuList":[{"statistic2":{"block":"wd_liebiao_3"}},4]},{"statistic":{"block":"wd_liebiao_2"},"menuList":[4]},{"menuList":[{},null]},{}]}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"data":[{"menuList":[{},null]},{}]}"#
        );
        let input = br#"{"data":[{"menuList":17},{"menuList":null},{"menuList":[]},{"menuList":{"i":{"statistic2":{"block":"wd_liebiao_3"}}}}]}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"data":[{"menuList":17},{"menuList":null},{"menuList":[]}]}"#
        );
        assert!(filter.apply(br#"{"data":[{"menuList":[1]}]}"#).is_none());
        let filter = Filter::compile(
            r#".rows |= map(select(.enabled?) | select(all(.items[]?.id; . == 1)))"#,
        )
        .unwrap();
        assert_eq!(filter.apply(br#"{"rows":[1,{"enabled":true,"items":[{"id":1}]},{"enabled":true,"items":[{}]}]}"#).unwrap(),br#"{"rows":[{"enabled":true,"items":[{"id":1}]}]}"#);
        for bad in [
            source.replace("[]?", "[]"),
            source.replace("; . !=", "; .other !="),
            source.replace(".block;", ".block?;"),
            source.replace(".block;", ".block[];"),
            source.replace(" != \"wd_liebiao_2\"", &" == 1 or .x".repeat(16)),
        ] {
            assert!(Filter::compile(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn fractional_subscripts_never_select_a_different_row() {
        for source in [
            r#"delpaths([["rows",0.75]])"#,
            "if .rows[0.5].ad == true then del(.rows[0]) end",
            "if .rows[0].ad == true then del(.rows[0.25]) end",
            ".rows = .rows[0:1.5]",
        ] {
            assert!(Filter::compile(source).is_none(), "{source}");
        }
        let filter = Filter::compile(r#"delpaths([["rows",1.0]])"#).unwrap();
        assert_eq!(
            filter.apply(br#"{"rows":[1,2,3]}"#).unwrap(),
            br#"{"rows":[1,3]}"#
        );
    }

    #[test]
    fn array_index_uses_the_pipe_input_and_errors_only_if_reached() {
        let select = |p: &str| Filter::compile(&format!(".rows |= map(select({p}))")).unwrap();
        let input = br#"{"rows":[{"id":7},{"id":2},null,1]}"#;
        for predicate in [
            ".id? | [7,8] | index(.) | not",
            "[] | index(.)",
            "[7] | index(8)",
            "[7,8] | index([8,7])",
            "[7,8] | index([])",
            "[7] | index(.id?) | not",
            "([7] | index(.id?)) or type == \"object\"",
            "[7] | index(.[-2]?)",
        ] {
            assert_eq!(select(predicate).apply(input).unwrap(), br#"{"rows":[]}"#);
        }
        for predicate in [
            "[7,8] | index(.)",
            "[7] | index(7)",
            "[7,8] | index(.[1])",
            "[7,8] | index(.[-1])",
            "[null] | index(.[4]?)",
            "[7,8,9] | index([8.0,9])",
        ] {
            assert_eq!(select(predicate).apply(input).unwrap(), input);
        }
        let filter = select(r#"(.kind != "skip") and ([7,8] | index(.id) | not)"#);
        assert_eq!(
            filter.apply(br#"{"rows":[{"kind":"skip"}]}"#).unwrap(),
            br#"{"rows":[]}"#
        );
        assert!(filter.apply(input).is_none());
        assert!(select("[7] | index(.id.child?)").apply(input).is_none());
        for bad in [
            "[1] | index($id)",
            "[1] | index(.[0.1])",
            "[1] | index([[1]])",
            "[1] | index([1,2,3,4,5,6,7,8,9])",
            "[1] | index(.) and .id",
            "[[1]] | index(.)",
            "[1,2,3,4,5,6,7,8,9] | index(.)",
        ] {
            assert!(
                Filter::compile(&format!(".rows |= map(select({bad}))")).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn bound_array_index_searches_contiguous_subsequences_with_a_budget() {
        let filter =
            Filter::compile(".rows |= map(select(.tag as $t | [7,8,7,null] | index($t) != null))")
                .unwrap();
        let rows = br#"{"rows":[{"tag":[7,8]},{"tag":[8,7]},{"tag":[]},{"tag":{}},{"tag":7},{"tag":[7,7]},{"tag":[7,null]},{"tag":[7,8,7,null,8]},{}]}"#;
        assert_eq!(
            filter.apply(rows).unwrap(),
            br#"{"rows":[{"tag":[7,8]},{"tag":[8,7]},{"tag":7},{"tag":[7,null]},{}]}"#
        );
        let tests = Parser(".tag as $t | [7,8,7,null] | index($t))")
            .simple_selection()
            .unwrap();
        let row = nextjson::from_str(r#"{"tag":[7,7]}"#).unwrap();
        assert!(matches(&row, &tests, &mut 2).is_none());
        assert_eq!(matches(&row, &tests, &mut 3), Some(false));
    }

    #[test]
    fn fallback_patterns_and_object_maps_preserve_jq_types() {
        let source = r#".rows |= map(select((.title // "" | test("ad|sale"; "i")) | not))"#;
        let filter = Filter::compile(source).unwrap();
        assert_eq!(filter.patterns(), 1);
        let input =
            br#"{"rows":{"a":{"title":"AD"},"b":{"title":false},"c":{"title":"keep"},"d":null}}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"rows":[{"title":false},{"title":"keep"},null]}"#
        );
        assert!(filter.apply(br#"{"rows":[{"title":3}]}"#).is_none());
        let del = Filter::compile(r#"del(.rows[] | select(.title=="AD"))"#).unwrap();
        assert_eq!(
            del.apply(input).unwrap(),
            br#"{"rows":{"b":{"title":false},"c":{"title":"keep"},"d":null}}"#
        );
        let update = Filter::compile(".rows |= map(del(.title))").unwrap();
        assert_eq!(update.apply(input).unwrap(), br#"{"rows":[{},{},{},null]}"#);
    }

    #[test]
    fn local_bindings_and_post_map_selection_keep_rows_in_order() {
        let input = br#"{"rows":[{"tag":"a"},{"tag":"b"},{"tag":null},{}]}"#;
        for (source, expected) in [
            (
                r#".rows |= map(select(.tag as $t | ["a","c"] | index($t) != null))"#,
                r#"{"rows":[{"tag":"a"}]}"#,
            ),
            (
                r#".rows |= map(select(.tag as $t | ["b",null] | index($t) | not))"#,
                r#"{"rows":[{"tag":"a"}]}"#,
            ),
            (
                r#".rows |= map(select(.tag as $t | $t == "b" or $t == "a"))"#,
                r#"{"rows":[{"tag":"a"},{"tag":"b"}]}"#,
            ),
            (
                r#".rows |= map(select(.tag | not or length == 0))"#,
                r#"{"rows":[{"tag":null},{}]}"#,
            ),
        ] {
            assert_eq!(
                Filter::compile(source).unwrap().apply(input).unwrap(),
                expected.as_bytes(),
                "{source}"
            );
        }
        let edit = Filter::compile(
            r#".rows |= map((.items |= map(select(.id==1))) | select(.items | length > 0))"#,
        )
        .unwrap();
        assert_eq!(
            edit.apply(br#"{"rows":[{"items":[{"id":2}]},{"items":[{"id":1},{"id":3}]}]}"#)
                .unwrap(),
            br#"{"rows":[{"items":[{"id":1}]}]}"#
        );
        for bad in [
            r#".rows |= map(select(.tag as $t | [1] | index($bad)))"#,
            r#".rows |= map(select(.tag as $t | [1] | index($t) != false))"#,
            r#".rows |= map(select(.tag as $t | $t==1 or $t2==2))"#,
            r#".rows |= map(select(.tag as $t | [[1]] | index($t)))"#,
            r#".rows |= map(select(.tag as $t | [1,2,3,4,5,6,7,8,9] | index($t)))"#,
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn projections_optional_updates_and_key_filters_preserve_scope() {
        let edit = Filter::compile(r#".data |= {keep: .keep, "a.b": .["a.b"], missing: .missing} | .data.keep? |= map(del(.ad)) | del(.base.statistics | select(.ad_str))"#).unwrap();
        let input = br#"{"data":{"other":1,"a.b":2,"keep":[{"ad":1,"x":4}]},"base":{"statistics":{"ad_str":0},"id":1}}"#;
        assert_eq!(
            edit.apply(input).unwrap(),
            br#"{"data":{"keep":[{"x":4}],"a.b":2,"missing":null},"base":{"id":1}}"#
        );
        let keys =
            Filter::compile(r#".data |= with_entries(select(.key | test("^ad_") | not))"#).unwrap();
        assert_eq!(keys.patterns(), 1);
        assert_eq!(
            keys.apply(br#"{"data":{"ad_id":1,"a":2,"x_ad_":3}}"#)
                .unwrap(),
            br#"{"data":{"a":2,"x_ad_":3}}"#
        );
        let optional = Filter::compile(r#".data.tabs? |= map(select(.ok))"#).unwrap();
        assert_eq!(
            optional.apply(br#"{"data":true}"#).unwrap(),
            br#"{"data":true}"#
        );
        assert!(optional.apply(br#"{"data":{}}"#).is_none());
        let each = Filter::compile(r#".data[]? |= del(.ad)"#).unwrap();
        assert_eq!(
            each.apply(br#"{"data":{"a":{"ad":1},"b":{"id":2}}}"#)
                .unwrap(),
            br#"{"data":{"a":{},"b":{"id":2}}}"#
        );
        assert_eq!(each.apply(b"{}").unwrap(), b"{}");
        for bad in [
            r#".data |= {x: .y}"#,
            r#".a |= {x:.x, x:.x}"#,
            r#".a |= with_entries(select(.value | test("x")))"#,
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn constant_objects_accept_jq_keys_without_relaxing_wire_json() {
        let program = r#".data.tab = [{pos:1, title:"中文, {a:2,} \"", detail: {id_2:null,},},false,true] | .data |= . + {x: 7,}"#;
        let filter = Filter::compile(program).unwrap();
        assert_eq!(
            std::str::from_utf8(&filter.apply(b"{}").unwrap()).unwrap(),
            r#"{"data":{"tab":[{"pos":1,"title":"中文, {a:2,} \"","detail":{"id_2":null}},false,true],"x":7}}"#
        );
        assert!(filter.apply(b"{x:1}").is_none());
        assert!(!is_container("{x:1}"));
        for value in [
            "{a:1,,}",
            "{,}",
            "{a:1,\"\\u0061\":2}",
            "{a: .other}",
            "{a:$x}",
            "{a:1, b:[1,]}",
            "{foo-bar:1}",
            "{(1):true}",
            "{a:1 2}",
            "{a:t rue}",
            "{a:1e 3}",
        ] {
            assert!(
                Filter::compile(&format!(".x = {value}")).is_none(),
                "{value}"
            );
        }
    }

    #[test]
    fn entry_filters_preserve_order_and_never_copy_or_rename_keys() {
        let keys = Filter::compile(r#".data |= (.parts |= (to_entries | map(select(.key as $k | ["b","a"] | index($k))) | from_entries)) | .data.parts |= with_entries(select(.value.isAd != 1))"#).unwrap();
        assert_eq!(
            keys.apply(br#"{"data":{"parts":{"a":{},"other":true,"b":{"isAd":0}},"x":1}}"#)
                .unwrap(),
            br#"{"data":{"parts":{"a":{},"b":{"isAd":0}},"x":1}}"#
        );
        assert_eq!(
            keys.apply(br#"{"data":{"parts":{"b":{"isAd":1},"a":null}}}"#)
                .unwrap(),
            br#"{"data":{"parts":{"a":null}}}"#
        );
        assert!(keys.apply(br#"{"data":{"parts":{"a":7}}}"#).is_none());
        let regex = Filter::compile(
            r#".parts |= (to_entries | map(select(.key | test("^keep_"))) | from_entries)"#,
        )
        .unwrap();
        assert_eq!(regex.patterns(), 1);
        assert_eq!(
            regex.apply(br#"{"parts":{"a":1,"keep_2":false}}"#).unwrap(),
            br#"{"parts":{"keep_2":false}}"#
        );
        let clear = Filter::compile(
            r#".parts |= with_entries(if .key | IN("a", "b") then .value = [] else . end)"#,
        )
        .unwrap();
        assert_eq!(
            clear.apply(br#"{"parts":{"a":null,"c":1}}"#).unwrap(),
            br#"{"parts":{"a":[],"c":1}}"#
        );
        for bad in [
            r#".x |= to_entries | map(select(.key == "a"))"#,
            r#".x |= with_entries(if .key | IN("a") then .key = [] else . end)"#,
            r#".x |= with_entries(select(.key as $a | [1] | index($b)))"#,
            r#".x |= with_entries(select(.other.isAd != 1))"#,
            r#".x |= with_entries(select(.key | test("a")) | .value = 1)"#,
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn conditional_lists_use_the_current_input_and_short_circuit() {
        let filter = Filter::compile(r#".rows |= if . then map(if (.style | startswith("tip")) or (.id | IN(1,2)) then .items = [] elif .style | startswith("banner") then .items |= if . then map(select(.link | startswith("ok")) | del(.extra)) else [] end end) end"#).unwrap();
        let data = br#"{"rows":[{"style":"tipA"},{"style":"x","id":2},{"style":"banner"},{"style":"banner1","items":[{"link":"x"},{"link":"ok1","extra":1}]},{"style":"x"}]}"#;
        assert_eq!(filter.apply(data).unwrap(), br#"{"rows":[{"style":"tipA","items":[]},{"style":"x","id":2,"items":[]},{"style":"banner","items":[]},{"style":"banner1","items":[{"link":"ok1"}]},{"style":"x"}]}"#);
        assert!(filter.apply(br#"{"rows":[{"id":1}]}"#).is_none());
        let projection = Filter::compile(r#".data |= (if . == null then null else {rows, extra} end) | . as $root | .data.rows = ($root.data.rows | map(select(.name == "ok")))"#).unwrap();
        assert_eq!(
            projection
                .apply(br#"{"data":{"rows":[{}, {"name":"ok"}],"x":1}}"#)
                .unwrap(),
            br#"{"data":{"rows":[{"name":"ok"}],"extra":null}}"#
        );
        assert!(projection.apply(br#"{"data":{"items":[]}}"#).is_none());
        for bad in [
            ".x = {a}",
            ". as $a | .x = ($a.y | map(select(.ok)))",
            ". as $a | .x = ($b.x | map(select(.ok)))",
            ".x |= map(select(.id) | empty)",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn reduced_updates_require_paired_literal_paths_and_charge_every_write() {
        let source = r#".data |= (if .items then .items[] = null end | reduce ([["a"], false], [["a"], true], [["meta","n"], 0], [["missing"], 1]) as [$path,$v] (.; if getpath($path) then setpath($path; $v) end))"#;
        let filter = Filter::compile(source).unwrap();
        assert_eq!(
            filter
                .apply(br#"{"data":{"items":[3,4],"a":0,"meta":{"n":true}}}"#)
                .unwrap(),
            br#"{"data":{"items":[null,null],"a":false,"meta":{"n":0}}}"#
        );
        for bad in [
            source.replace("$path;", "$v;"),
            source.replace("$v", "$path"),
            source.replace("getpath($path)", "getpath($v)"),
            source.replace("[\"a\"]", "[0]"),
        ] {
            assert!(Filter::compile(&bad).is_none(), "{bad}");
        }
        let repeated = Filter::compile(&format!(r#".items[] = "{}""#, "x".repeat(4096))).unwrap();
        let flood = format!(r#"{{"items":[{}]}}"#, vec!["0"; 64].join(","));
        assert!(repeated.apply(flood.as_bytes()).is_none());
    }

    #[test]
    fn conditional_assignments_distinguish_index_type_and_absence() {
        let guard = Filter::compile(
            r#"if .data.result[0].materialId == "39017" then . else .data = {} end"#,
        )
        .unwrap();
        let input = br#"{"data":{"result":[{"materialId":"39017"}]}}"#;
        assert_eq!(guard.apply(input).unwrap(), input);
        for other in [
            r#"{"data":{"result":[{"materialId":39017}]}}"#,
            r#"{"data":{"result":[]}}"#,
            "{}",
        ] {
            assert_eq!(guard.apply(other.as_bytes()).unwrap(), br#"{"data":{}}"#);
        }
        assert!(guard.apply(br#"{"data":{"result":{}}}"#).is_none());
        let normal = Filter::compile("if .x[2] != null then .ok = true else . end").unwrap();
        assert_eq!(
            normal.apply(br#"{"x":[0,1,2]}"#).unwrap(),
            br#"{"x":[0,1,2],"ok":true}"#
        );
        assert_eq!(normal.apply(b"{}").unwrap(), b"{}");
        for bad in [
            "if .x[-1] == 1 then . else .a = 2 end",
            "if .x == 1 then .a[5] = 2 else . end",
            "if .x == 1 then . else .a = env end",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn scalar_text_filters_and_embedded_boolean_edits_are_bounded() {
        let filter =
            Filter::compile(r#".rows |= map(select(.type | tostring | (. != "8" and . != "1")))"#)
                .unwrap();
        assert_eq!(
            filter
                .apply(br#"{"rows":[{"type":"8"},{"type":1},{"type":2},{}]}"#)
                .unwrap(),
            br#"{"rows":[{"type":2},{}]}"#
        );
        assert!(filter.apply(br#"{"rows":[{"type":{}}]}"#).is_none());
        let inner = Filter::compile(".info.cronet |= (fromjson | .quic=false | tojson)").unwrap();
        assert_eq!(
            inner
                .apply(br#"{"info":{"cron et":1,"cronet":"{\"quic\":true,\"other\":1}"}}"#)
                .unwrap(),
            br#"{"info":{"cron et":1,"cronet":"{\"quic\":false,\"other\":1}"}}"#
        );
        for invalid in [
            r#"{"info":{"cronet":"{} []"}}"#,
            r#"{"info":{"cronet":"{\"x\":1,\"x\":2}"}}"#,
            r#"{"info":{"cronet":[]}}"#,
        ] {
            assert!(inner.apply(invalid.as_bytes()).is_none());
        }
        for invalid in [
            ".a |= (fromjson | .x=env | tojson)",
            ".a |= (fromjson | .x=true)",
            ".a |= (fromjson | .x=[] | tojson)",
        ] {
            assert!(Filter::compile(invalid).is_none());
        }
    }

    #[test]
    fn rejects_unsupported_programs_bad_documents_and_excessive_work() {
        for bad in [
            "",
            "..",
            ".a=env",
            "del(.)",
            ".a=[1] |",
            ".a=1, .b=2",
            ".a |= map(.)",
            ".[0]=2",
            ".a=1 | .b += 3",
            ".a |= map(select(.x==1 or .y==2 or))",
            ".a |= map(select(.x | IN(1,2,3,4,5,6,7,8,9)))",
            ".a |= map(select(.x | IN(1) | not or .y))",
            ".a |= map(select(has(123)))",
            ".a |= map(select(.x | . == 1 and .y == 2))",
            ".a |= del(.x.y, .x[])",
            "del(.a[] | select(.x==1),.a[2])",
            ".a |= map(if .id then del(.x) else empty end)",
            r#".a={"x":1,"x":2}"#,
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
        assert!(Filter::compile(&[".a=1"; 65].join("|")).is_none());
        let filter = Filter::compile(".a=1").unwrap();
        for invalid in [
            b"\xff".as_slice(),
            b"{} {}",
            br#"{"a":1,"a":2}"#,
            b"[1]",
            b"true",
        ] {
            assert!(filter.apply(invalid).is_none());
        }
        let nested = format!("{{\"x\":{}0{}}}", "[".repeat(33), "]".repeat(33));
        assert!(filter.apply(nested.as_bytes()).is_none());
        let huge = format!("{{\"x\":\"{}\"}}", "a".repeat(BODY_LIMIT - 8));
        assert_eq!(huge.len(), BODY_LIMIT);
        assert!(filter.apply(huge.as_bytes()).is_none());
    }

    #[test]
    fn scoped_any_short_circuits_without_multiplying_the_parent() {
        let filter = Filter::compile(r#".rows |= map(select((.kind | IN("ad","promo")) or (.children? | type == "array" and any(.[]?; .banner? | type=="boolean" and . == true)) | not))"#).unwrap();
        let input = br#"{"rows":[{"kind":"ad"},{"children":[1,{"banner":true},{"banner":true}]},{"children":[null,{"banner":false}]},{"children":1},{}]}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"rows":[{"children":[null,{"banner":false}]},{"children":1},{}]}"#
        );
        let any = Filter::compile(".rows |= map(select(.children | any(.id == 1)))").unwrap();
        assert_eq!(
            any.apply(br#"{"rows":[{"children":[{"id":1},false]},{"children":[]}]}"#)
                .unwrap(),
            br#"{"rows":[{"children":[{"id":1},false]}]}"#
        );
        assert!(
            any.apply(br#"{"rows":[{"children":[false,{"id":1}]}]}"#)
                .is_none()
        );
        assert!(any.apply(br#"{"rows":[{}]}"#).is_none());
        let huge = format!(
            r#"{{"rows":[{{"children":[{}]}}]}}"#,
            vec!["null"; 55_000].join(",")
        );
        let metered =
            Filter::compile(".rows |= map(select(.children | any(.deep.path.to.id == 1)))")
                .unwrap();
        assert!(metered.apply(huge.as_bytes()).is_none());
        for bad in [
            "any(.[]; env)",
            "any(.[]?; .id), .x",
            "any(.[]?; .n | range(3))",
            "any(.id | IN(1,2,3,4,5,6,7,8,9))",
        ] {
            assert!(
                Filter::compile(&format!(".rows |= map(select({bad}))")).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn object_merge_and_indexed_deletion_preserve_unrelated_values() {
        let filter = Filter::compile(r#".obj |= . + {"a":[],"b":false} | if .rows[0].type == "promo" then del(.rows[0]) end | if .obj.ok then .obj.ok=1 end"#).unwrap();
        assert_eq!(
            filter
                .apply(br#"{"obj":{"ok":true,"a":[1]},"rows":[{"type":"promo"},2]}"#)
                .unwrap(),
            br#"{"obj":{"ok":1,"a":[],"b":false},"rows":[2]}"#
        );
        assert_eq!(
            filter.apply(br#"{"rows":[]}"#).unwrap(),
            br#"{"rows":[],"obj":{"a":[],"b":false}}"#
        );
        assert!(filter.apply(br#"{"obj":1}"#).is_none());
        for bad in [
            "if .a[0].x==1 then del(.a[1]) end",
            "if .a[0].x==1 then del(.b[0]) end",
            ".x |= . + [1]",
            ".x |= . + env",
            ".x |= . + {\"a\":1,\"a\":2}",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn walk_steps_modify_only_checked_fields_and_observe_previous_steps() {
        let filter = Filter::compile(r#"walk(if type=="object" then (if .flag==true then .flag=false else . end) | (if (.ads | type=="array") then (.ads=[]) else . end) | (if .flag==false and (.items|type=="array") and (.items|any(.drop? == true)) then empty else . end) else . end)"#).unwrap();
        let input = br#"{"values":[{"flag":true,"ads":[1]},{"flag":true,"items":[1,{"drop":true}]},{"ads":false},{"x":1}]}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"values":[{"flag":false,"ads":[]},{"ads":false},{"x":1}]}"#
        );
        for (guard, action) in [
            (".a==true", ".b=false"),
            (".a!=false", ".a=true"),
            (".a==true", ".a=[1]"),
            (".a", ".a=[]"),
            (".a", "walk(.)"),
        ] {
            assert!(Filter::compile(&format!(r#"walk(if type=="object" then (if {guard} then {action} else . end) else . end)"#)).is_none());
        }
    }

    #[test]
    fn grouped_false_fallback_consumes_empty_but_keeps_type_errors() {
        let rows = br#"{"rows":[null,3,{},false,{"tag":""},{"tag":"xx"},{"tag":false}]}"#;
        let filter = Filter::compile(
            r#".rows |= map(select((((.tag? | type=="string" and length>0) // false) | not)))"#,
        )
        .unwrap();
        assert_eq!(
            filter.apply(rows).unwrap(),
            br#"{"rows":[null,3,{},false,{"tag":""},{"tag":false}]}"#
        );
        let strict =
            Filter::compile(r#".rows |= map(select(((.tag | test("^x")) // false)))"#).unwrap();
        assert_eq!(strict.patterns(), 1);
        assert!(strict.apply(rows).is_none());
        let drop = Filter::compile(
            r#".rows |= map(if type=="object" and (.tag // "") == "xx" then empty else . end)"#,
        )
        .unwrap();
        assert_eq!(drop.apply(rows), filter.apply(rows));
        for predicate in [
            r#"((.tag?) // true)"#,
            r#"(.tag // "") == """#,
            r#"(.tag // "x") == "x""#,
            r#"((.a) or (.b) // false)"#,
        ] {
            assert!(
                Filter::compile(&format!(".rows |= map(select({predicate}))")).is_none(),
                "{predicate}"
            );
        }
    }

    #[test]
    fn grouped_patterns_count_every_guard_and_charge_only_visited_strings() {
        for (source, count, data, expected) in [
            (
                r#".rows |= map(select((.name | test("^a")) or (.tags | any(test("^b")))))"#,
                2,
                r#"{"rows":[{"name":"a"},{"name":"x","tags":["bar",2]},{"name":"x","tags":["no"]}]}"#,
                r#"{"rows":[{"name":"a"},{"name":"x","tags":["bar",2]}]}"#,
            ),
            (
                r#".rows |= map(if (.name | test("^ad";"i")) then del(.name) else . end)"#,
                1,
                r#"{"rows":[{"name":"AD"},{"name":"other"}]}"#,
                r#"{"rows":[{},{"name":"other"}]}"#,
            ),
            (
                r#"def prune: map(if (.name | test("^ad")) then empty else .kids |= (if . then prune else . end) end); .root.kids |= (if . then prune else . end)"#,
                1,
                r#"{"root":{"kids":[{"name":"x","kids":[{"name":"ad"}]},{"name":"ad2"}]}}"#,
                r#"{"root":{"kids":[{"name":"x","kids":[]}]}}"#,
            ),
            (
                r#"walk(if type=="object" then (if (.name | type=="string") and (.name | test("^ad")) then empty else . end) else . end)"#,
                1,
                r#"{"rows":[{"name":"ad"},{"name":"okay"},{}]}"#,
                r#"{"rows":[{"name":"okay"},{}]}"#,
            ),
        ] {
            let filter = Filter::compile(source).unwrap_or_else(|| panic!("{source}"));
            assert_eq!(filter.patterns(), count, "{source}");
            assert_eq!(
                filter.apply(data.as_bytes()).unwrap(),
                expected.as_bytes(),
                "{source}"
            );
        }
        let row = r#".rows |= map(select(.tags | any(test("^x"))))"#;
        let repeated = Filter::compile(&[row; 5].join(" | ")).unwrap();
        let long = "x".repeat(900_000);
        let all = format!(r#"{{"rows":[{{"tags":["{long}"]}}]}}"#);
        assert!(repeated.apply(all.as_bytes()).is_none());
        let early = format!(r#"{{"rows":[{{"tags":["x","{long}"]}}]}}"#);
        assert_eq!(repeated.apply(early.as_bytes()).unwrap(), early.as_bytes());
    }

    #[test]
    fn grouped_selection_short_circuits_and_keeps_the_piped_context() {
        let program = r#".rows |= map(select(.keep == true or ((.x|type=="object") and (.x.name|type=="string") and ((.x.name | . == "a" or . == "b") or (.x.name|contains("-ok"))))))"#;
        let filter = Filter::compile(program).unwrap();
        let input = br#"{"rows":[{"keep":true,"x":false},{"x":4},{"x":{"name":7}},{"x":{"name":"b"}},{"x":{"name":"c-ok"}},{"x":{"name":"c"}}]}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"rows":[{"keep":true,"x":false},{"x":{"name":"b"}},{"x":{"name":"c-ok"}}]}"#
        );
        for invalid in [
            ".rows |= map(select((.a) or .b | . == 1))",
            ".rows |= map(select(.x | . == 1 or .other == 2))",
            ".rows |= map(select((.x | type == \"unknown\")))",
            ".rows |= map(select((.x | env)))",
        ] {
            assert!(Filter::compile(invalid).is_none(), "{invalid}");
        }
        let group = format!("({})", [".a==1"; 9].join(" or "));
        assert!(Filter::compile(&format!(".rows |= map(select({group} and {group}))")).is_none());
        let deep = format!(".rows |= map(select({}.a{}))", "(".repeat(9), ")".repeat(9));
        assert!(Filter::compile(&deep).is_none());
    }

    #[test]
    fn map_prefix_only_truncates_the_same_array_and_deletes_siblings_together() {
        let filter = Filter::compile(r#"(.rows |= map(del(.cfg.a,.cfg.b))) | .rows |= map(if .kind==1 then .items = .items[0:2] else . end | .banner = [])"#).unwrap();
        let input = br#"{"rows":[{"kind":1,"cfg":{"a":1,"b":true,"c":3},"items":[1,2,3]},{"kind":2,"items":[1,2,3]}]}"#;
        assert_eq!(filter.apply(input).unwrap(),br#"{"rows":[{"kind":1,"cfg":{"c":3},"items":[1,2],"banner":[]},{"kind":2,"items":[1,2,3],"banner":[]}]}"#);
        for bad in [
            ".a |= map(.x = .y[0:1])",
            ".a |= map(.x = .x[-1:1])",
            ".a |= map(.x = .x[0:-1])",
            ".a |= map(.x 1)",
            ".a |= map(del(.a.b,.a))",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn optional_predicates_distinguish_empty_from_null_and_false() {
        let rows = br#"{"rows":[1,[],{},null,{"id":false},{"id":2}]}"#;
        let run = |selector: &str| {
            Filter::compile(&format!(".rows |= map({selector})"))
                .unwrap()
                .apply(rows)
        };
        assert_eq!(run("select(.id?)").unwrap(), br#"{"rows":[{"id":2}]}"#);
        assert_eq!(
            run("select((.id? != 2) or .id==2)").unwrap(),
            br#"{"rows":[{},null,{"id":false},{"id":2}]}"#
        );
        assert_eq!(
            run("if .id? then empty else . end").unwrap(),
            br#"{"rows":[{},null,{"id":false}]}"#
        );
        assert!(run("select(.id)").is_none());
        assert!(run("select(.id.x?)").is_none());
        let nested =
            Filter::compile(".rows |= map(if .meta?.code == 1 then empty else . end)").unwrap();
        assert_eq!(
            nested
                .apply(br#"{"rows":[false,{},null,{"meta":{"code":1}},{"meta":{"code":2}}]}"#)
                .unwrap(),
            br#"{"rows":[{},null,{"meta":{"code":2}}]}"#
        );
        assert!(nested.apply(br#"{"rows":[{"meta":false}]}"#).is_none());
    }

    #[test]
    fn self_assignments_consume_only_the_current_subtree() {
        let filter = Filter::compile(r#".rows |= map(.cfg = {id: .cfg.id, name: .cfg.name}) | .items = [.items[] | select(. == "ok")] | . as $full | $full | .items = .items[0:1]"#).unwrap();
        assert_eq!(filter.apply(br#"{"rows":[{"cfg":{"id":3,"extra":1}},{}],"items":[0,"ok","ok"]}"#).unwrap(),br#"{"rows":[{"cfg":{"id":3,"name":null}},{"cfg":{"id":null,"name":null}}],"items":["ok"]}"#);
        for bad in [
            ".rows |= map(.cfg = {id:.other.id})",
            ".x = {a:.x.b}",
            ".x = {a:.x.a,a:.x.a}",
            ".x = [.y[] | select(.ok)]",
            ".x[].y = [.y[] | select(.ok)]",
            ". as $a | $b | .ok=true",
            ". as $a | $a | .copy=$a",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn branches_run_once_and_literal_copies_consume_the_budget() {
        let filter = Filter::compile(r#".rows |= (map(if .ad then empty else . end) | map(if .x == 1 then .x=2 | .child={"ok":true} elif .x == 2 then del(.child) else . end)) | .names |= if .[0].kind == "ad" then .[1:] else . end"#).unwrap();
        let input =
            br#"{"rows":[{"x":1},{"x":2,"child":1},{"ad":true},{}],"names":[{"kind":"ad"},2,3]}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"rows":[{"x":2,"child":{"ok":true}},{"x":2},{}],"names":[2,3]}"#
        );
        let large = format!(r#".rows |= map(.payload=["{}"])"#, "x".repeat(4096));
        let flood = format!(r#"{{"rows":[{}]}}"#, vec!["{}"; 70].join(","));
        assert!(
            Filter::compile(&large)
                .unwrap()
                .apply(flood.as_bytes())
                .is_none()
        );
        let chain = "elif .a then del(.x) ".repeat(8);
        assert!(Filter::compile(&format!("if .b then del(.x) {chain}else . end")).is_none());
        for bad in [
            ".a |= map(.x = .y)",
            ".a |= map(.x = env)",
            ".a |= map(if .x then empty else .a = 1 end)",
            ".a |= map(.b = [1] | empty)",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn nested_deletions_compact_only_the_selected_array() {
        let edit = Filter::compile(r#"del(.groups[].items[] | select(.events[]?.meta.tag? == "ad")) | del(.groups[].config.banner?)"#).unwrap();
        let input = br#"{"groups":[{"items":[{"id":1},{"events":[{"meta":{"tag":"ad"}},{"meta":{"tag":"ad"}}]},{"events":null}],"config":{"banner":1,"keep":2}},{"items":[],"config":false}]}"#;
        assert_eq!(edit.apply(input).unwrap(), br#"{"groups":[{"items":[{"id":1},{"events":null}],"config":{"keep":2}},{"items":[],"config":false}]}"#);
        assert!(edit.apply(br#"{"groups":[{"items":true}]}"#).is_none());
        let skip = Filter::compile("if .ok then del(.data.nested) else . end").unwrap();
        assert_eq!(skip.apply(br#"{"ok":true}"#).unwrap(), br#"{"ok":true}"#);
        assert!(Filter::compile(".rows |= map(select(.tags[]?.item == 1))").is_none());
        assert!(Filter::compile(&format!("del({}.x)", ".rows[]".repeat(9))).is_none());
    }

    #[test]
    fn object_walk_removes_children_before_testing_the_parent_and_limits_work() {
        let drop =
            Filter::compile(r#"walk(if type == "object" and .kind == "ad" then empty else . end)"#)
                .unwrap();
        assert_eq!(
            drop.apply(br#"{"list":[{"kind":"ad"},{"keep":2},null],"x":{"kind":"ad"},"y":false}"#)
                .unwrap(),
            br#"{"list":[{"keep":2},null],"y":false}"#
        );
        assert!(drop.apply(br#"{"kind":"ad"}"#).is_none());
        let post =
            Filter::compile(r#"walk(if type == "object" and has("banner") then empty else . end)"#)
                .unwrap();
        assert_eq!(
            post.apply(br#"{"banner":{"banner":1},"keep":true}"#)
                .unwrap(),
            br#"{"keep":true}"#
        );
        let delete = Filter::compile(
            r#"walk(if type == "object" and .type == "ad" then del(.child) else . end)"#,
        )
        .unwrap();
        assert_eq!(
            delete
                .apply(br#"[{"type":"ad","child":1},{"child":1}]"#)
                .unwrap(),
            br#"[{"type":"ad"},{"child":1}]"#
        );
        for bad in [
            r#"walk(if type == "object" and .x? then .other="" else . end)"#,
            r#"walk(if type == "object" and .x then .x = [1] else . end)"#,
            r#"walk(if type == "array" then empty else . end)"#,
            "walk(walk(.))",
        ] {
            assert!(Filter::compile(bad).is_none(), "{bad}");
        }
        let repeated = Filter::compile(
            &[r#"walk(if type == "object" and has("x") then empty else . end)"#; 4].join("|"),
        )
        .unwrap();
        let large = format!("[{}]", vec!["{}"; 25_000].join(","));
        assert!(repeated.apply(large.as_bytes()).is_none());
    }
}
