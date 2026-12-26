//! Grouped scalar predicates. Preserve evaluation order without distributing
//! nested alternatives, which could multiply both the work and the program size.
use super::{Check, Outcome, Parser, Test, Value, index_found};

/// A single path with `//` consumes empty output as well as null and false.
/// Keep this separate from regular optional predicates, where an empty result
/// discards the row even in the presence of a trailing `not`.
pub(super) struct FallbackText {
    path: Vec<(String, bool)>,
    fallback: String,
    stringify: bool,
    matcher: TextMatcher,
}

enum TextMatcher {
    Contains(String),
    Pattern(regex::Regex),
}

impl FallbackText {
    pub(super) fn cost(&self) -> usize {
        self.path.len()
            + 1
            + match &self.matcher {
                TextMatcher::Contains(needle) => needle.len().div_ceil(16),
                TextMatcher::Pattern(_) => 0,
            }
    }

    pub(super) fn patterns(&self) -> usize {
        usize::from(matches!(self.matcher, TextMatcher::Pattern(_)))
    }

    pub(super) fn matches(&self, mut value: &Value, budget: &mut usize) -> Option<bool> {
        for (key, optional) in &self.path {
            value = match value {
                Value::Object(fields) => fields.get(key).unwrap_or(&Value::Null),
                Value::Null => break,
                _ if *optional => &Value::Null,
                _ => return None,
            };
        }
        let encoded;
        let text = match value {
            Value::Null | Value::Bool(false) => self.fallback.as_str(),
            Value::String(text) => text.as_str(),
            _ if self.stringify => {
                encoded = nextjson::to_string(value).ok()?;
                encoded.as_str()
            }
            _ => return None,
        };
        *budget = budget.checked_sub(text.len().div_ceil(16))?;
        Some(match &self.matcher {
            TextMatcher::Contains(needle) => text.contains(needle),
            TextMatcher::Pattern(re) => re.is_match(text),
        })
    }
}

impl Test {
    fn root(check: Check) -> Self {
        Self {
            field: Vec::new(),
            optional_at: None,
            positive: true,
            check,
        }
    }
}

impl Parser<'_> {
    pub(super) fn fallback_text(&mut self) -> Option<Test> {
        let mut path = Vec::new();
        loop {
            let segment = self.path()?;
            if path.len() + segment.len() > 12 {
                return None;
            }
            path.extend(segment.into_iter().map(|key| (key, false)));
            if !self.eat("?") {
                break;
            }
            path.last_mut()?.1 = true;
            if !self.0.starts_with('.') {
                break;
            }
        }
        self.expect(&["//"])?;
        let Value::String(fallback) = self.literal()? else {
            return None;
        };
        self.expect(&["|"])?;
        let stringify = self.eat("tostring");
        if stringify {
            self.expect(&["|"])?;
        }
        let matcher = if self.eat("test") {
            TextMatcher::Pattern(self.regex()?)
        } else {
            self.expect(&["contains", "("])?;
            let Value::String(needle) = self.literal()? else {
                return None;
            };
            self.expect(&[")"])?;
            TextMatcher::Contains(needle)
        };
        let positive = !self.eat("|");
        if !positive {
            self.expect(&["not"])?;
        }
        self.expect(&[")"])?;
        let mut test = Test::root(Check::FallbackText(Box::new(FallbackText {
            path,
            fallback,
            stringify,
            matcher,
        })));
        test.positive = positive;
        Some(test)
    }

    pub(super) fn regex_test(&mut self) -> Option<Check> {
        self.regex().map(Check::Pattern)
    }

    fn regex(&mut self) -> Option<regex::Regex> {
        self.expect(&["("])?;
        let Value::String(pattern) = self.literal()? else {
            return None;
        };
        if pattern.is_empty() || pattern.len() > 512 {
            return None;
        }
        let ignore_case = self.eat(";");
        if ignore_case && self.literal()?.as_str()? != "i" {
            return None;
        }
        self.expect(&[")"])?;
        regex::RegexBuilder::new(&pattern)
            .case_insensitive(ignore_case)
            .nest_limit(24)
            .size_limit(32 << 10)
            .dfa_size_limit(32 << 10)
            .build()
            .ok()
    }

    // `array | index(expr)` evaluates expr against the literal array. Only
    // `as $var` can carry the preceding row into index. Fold constant lookups
    // once, preserving type errors for short-circuit evaluation at runtime.
    fn literal_index(&mut self) -> Option<Test> {
        let array = self.literal()?;
        let items = array.as_array()?;
        if items.len() > 8 || items.iter().any(|v| v.is_array() || v.is_object()) {
            return None;
        }
        self.expect(&["|", "index", "("])?;
        let result = if self.eat(".[") {
            let index = self.literal()?.as_number()?.as_i128()?;
            self.expect(&["]"])?;
            self.eat("?"); // Array subscripts outside the bounds yield null.
            let index = if index < 0 {
                items.len() as i128 + index
            } else {
                index
            };
            let needle = usize::try_from(index)
                .ok()
                .and_then(|i| items.get(i))
                .unwrap_or(&Value::Null);
            Some(Outcome::Boolean(index_found(items, needle)))
        } else if self.eat(".") {
            Some(Outcome::Boolean(!items.is_empty()))
        } else if self.0.starts_with('.') {
            // The first named key always indexes the array. A later `?`
            // cannot suppress a type error on that first access.
            let path = self.path()?;
            (self.eat("?") && path.len() == 1).then_some(Outcome::Empty)
        } else {
            let needle = self.literal()?;
            if needle.is_object()
                || needle.as_array().is_some_and(|seq| {
                    seq.len() > 8 || seq.iter().any(|v| v.is_array() || v.is_object())
                })
            {
                return None;
            }
            Some(Outcome::Boolean(index_found(items, &needle)))
        };
        self.expect(&[")"])?;
        Some(Test::root(Check::LiteralIndex(result)))
    }

    pub(super) fn grouped_selection(&mut self) -> Option<Vec<Vec<Test>>> {
        self.bounded_predicate(")")
    }

    // A select emits either its input or nothing. Run the next predicate on
    // the same row only after the first accepts it, without distributing `or`.
    pub(super) fn map_selection(&mut self) -> Option<Vec<Vec<Test>>> {
        let first = self.selection()?;
        let Some(tail) = self
            .0
            .strip_prefix('|')
            .map(str::trim_start)
            .filter(|s| s.starts_with("select"))
        else {
            return Some(first);
        };
        self.0 = tail;
        let second = self.selection()?;
        let terms = vec![
            Test::root(Check::Group(first)),
            Test::root(Check::Group(second)),
        ];
        (terms.iter().map(Test::comparisons).sum::<usize>() <= 16).then(|| vec![terms])
    }

    // all(.items[]?.key; . != constant) is true if no child fails the
    // comparison. A plain field path produces one value or an error, never
    // multiple values. The optional iterator can produce zero children.
    fn all_children(&mut self) -> Option<Test> {
        self.expect(&["("])?;
        let field = self.path()?;
        self.expect(&["[]", "?"])?;
        let child = self.path()?;
        self.expect(&[";", "."])?;
        let mut failure = self.comparison(child)?;
        failure.positive = !failure.positive;
        self.expect(&[")"])?;
        Some(Test {
            field,
            optional_at: None,
            positive: false,
            check: Check::Any(vec![vec![failure]], true),
        })
    }

    pub(super) fn bounded_predicate(&mut self, end: &str) -> Option<Vec<Vec<Test>>> {
        let tests = self.predicate_group(0, end)?;
        (tests.iter().flatten().map(Test::comparisons).sum::<usize>() <= 16).then_some(tests)
    }

    fn type_test(&mut self) -> Option<Check> {
        self.expect(&["=="])?;
        Some(match self.literal()?.as_str()? {
            "string" => Check::String,
            "object" => Check::Object,
            "array" => Check::Array,
            "boolean" => Check::Boolean,
            _ => return None,
        })
    }

    // A value returned by `(path | length)` or `(path | type)` is only
    // meaningful here when immediately consumed by its comparison.
    fn parenthesized_value(&mut self) -> Option<Test> {
        let field = self.path()?;
        // For a nonempty string literal, both null and false already compare
        // unequal. Substitution cannot hide an indexing error on a scalar.
        if self.eat("//") {
            self.expect(&["\"\"", ")"])?;
            let test = self.comparison(field)?;
            return matches!(&test.check, Check::Equal(Value::String(s)) if !s.is_empty())
                .then_some(test);
        }
        let optional_at = self.eat("?").then(|| (field.len() - 1) as u8);
        self.expect(&["|"])?;
        let check = if self.eat("length") {
            self.expect(&[")", ">", "0"])?;
            Check::Nonempty
        } else {
            self.expect(&["type", ")"])?;
            self.type_test()?
        };
        Some(Test {
            field,
            optional_at,
            positive: true,
            check,
        })
    }

    fn predicate_group(&mut self, depth: usize, end: &str) -> Option<Vec<Vec<Test>>> {
        if depth > 8 {
            return None;
        }
        let mut alternatives = Vec::new();
        let mut terms = Vec::new();
        for _ in 0..16 {
            let term = if self.eat("(") {
                let mut value = Parser(self.0);
                let mut fallback = Parser(self.0);
                if let Some(test) = value.parenthesized_value() {
                    *self = value;
                    test
                } else if let Some(test) = fallback.fallback_text() {
                    *self = fallback;
                    test
                } else {
                    let group = self.predicate_group(depth + 1, ")")?;
                    if self.eat("//") {
                        // Require ((predicate) // false) so the fallback never
                        // consumes another part of an and/or chain.
                        if end != ")" || !terms.is_empty() || !alternatives.is_empty() {
                            return None;
                        }
                        self.expect(&["false", ")"])?;
                        return Some(vec![vec![Test::root(Check::OrFalse(group))]]);
                    }
                    Test::root(Check::Group(group))
                }
            } else if self.0.starts_with('[') {
                // A pipe binds less tightly than `and` or `or`. Require the
                // array pipeline to occupy its entire parenthesized group.
                if !terms.is_empty() || !alternatives.is_empty() {
                    return None;
                }
                let mut test = self.literal_index()?;
                if self.eat("|") {
                    self.expect(&["not"])?;
                    test.positive = false;
                }
                self.expect(&[end])?;
                return Some(vec![vec![test]]);
            } else if self.eat("type") {
                Test::root(self.type_test()?)
            } else if self.eat("has") {
                self.expect(&["("])?;
                let Value::String(key) = self.literal()? else {
                    return None;
                };
                self.expect(&[")"])?;
                Test::root(Check::Has(key))
            } else if self.eat("all") {
                self.all_children()?
            } else if self.eat("any") {
                self.expect(&["("])?;
                let optional = self.eat(".[]?");
                if optional {
                    self.expect(&[";"])?;
                }
                Test::root(Check::Any(self.predicate_group(depth + 1, ")")?, optional))
            } else if self.eat("IN") {
                Test::root(self.membership()?)
            } else if self.eat("test") {
                Test::root(self.regex_test()?)
            } else if self.eat("startswith") {
                self.expect(&["("])?;
                let Value::String(prefix) = self.literal()? else {
                    return None;
                };
                self.expect(&[")"])?;
                Test::root(Check::StartsWith(prefix))
            } else if self.eat("contains") {
                self.expect(&["("])?;
                let Value::String(part) = self.literal()? else {
                    return None;
                };
                self.expect(&[")"])?;
                Test::root(Check::Contains(part))
            } else if self.eat("length") {
                self.expect(&[">", "0"])?;
                Test::root(Check::Nonempty)
            } else if self.eat("not") {
                Test {
                    positive: false,
                    ..Test::root(Check::Truthy)
                }
            } else {
                let field = if self
                    .0
                    .strip_prefix('.')
                    .is_some_and(|rest| rest.trim_start().starts_with(['=', '!']))
                {
                    self.expect(&["."])?;
                    Vec::new()
                } else {
                    self.path()?
                };
                let optional_at =
                    (!field.is_empty() && self.eat("?")).then(|| (field.len() - 1) as u8);
                if self.eat("|") {
                    // A pipe changes the context for the entire right side up to
                    // the closing parenthesis. It cannot be one term of a chain.
                    if !terms.is_empty() || !alternatives.is_empty() {
                        return None;
                    }
                    let tests = if self
                        .0
                        .strip_prefix('.')
                        .is_some_and(|rest| rest.trim_start().starts_with(['=', '!']))
                    {
                        if end != ")" {
                            return None;
                        }
                        self.comparisons(Vec::new(), None, true)?
                    } else {
                        self.predicate_group(depth + 1, end)?
                    };
                    return Some(vec![vec![Test {
                        field,
                        optional_at,
                        positive: true,
                        check: Check::Group(tests),
                    }]]);
                }
                if self.0.starts_with(['=', '!']) {
                    let mut test = self.comparison(field)?;
                    test.optional_at = optional_at;
                    test
                } else {
                    Test {
                        field,
                        optional_at,
                        positive: true,
                        check: Check::Truthy,
                    }
                }
            };
            terms.push(term);
            if self.eat("and") {
                continue;
            }
            alternatives.push(std::mem::take(&mut terms));
            if !self.eat("or") {
                // `|` binds less tightly than either boolean operator.
                if self.eat("|") {
                    self.expect(&["not"])?;
                    alternatives = vec![vec![Test {
                        positive: false,
                        ..Test::root(Check::Group(alternatives))
                    }]];
                }
                self.expect(&[end])?;
                return Some(alternatives);
            }
        }
        None
    }
}
