//! Object filters preserve the original key and never materialize a temporary
//! array of key/value pairs. Key changes and multi-output expressions are invalid.
use super::{Check, Parser, Test, Value, matches};

pub(super) enum Entries {
    Keys(regex::Regex, bool),
    Names(Vec<Value>, bool),
    Values([Vec<Test>; 1]),
    Clear(Vec<Value>),
}

impl Entries {
    pub(super) fn cost(&self) -> usize {
        match self {
            Self::Keys(..) | Self::Values(_) => 1,
            Self::Names(keys, _) | Self::Clear(keys) => keys.len(),
        }
    }

    pub(super) fn apply(&self, current: &mut Value, budget: &mut usize) -> Option<()> {
        let object = current.as_object_mut()?;
        let cost = match self {
            Self::Values(tests) => tests[0][0].cost(),
            _ => self.cost(),
        };
        *budget = budget.checked_sub(object.len().checked_mul(cost)?)?;
        if let Self::Values(tests) = self {
            let mut valid = true;
            object.retain(|_, value| {
                if !valid {
                    return false;
                }
                matches(value, tests, budget).unwrap_or_else(|| {
                    valid = false;
                    false
                })
            });
            return valid.then_some(());
        }
        for key in object.keys() {
            *budget = budget.checked_sub(key.len().div_ceil(16))?;
        }
        match self {
            Self::Keys(re, positive) => object.retain(|key, _| re.is_match(key) == *positive),
            Self::Names(keys, positive) => {
                object.retain(|key, _| keys.iter().any(|k| k.as_str() == Some(key)) == *positive)
            }
            Self::Clear(keys) => {
                for (key, value) in object.iter_mut() {
                    if keys.iter().any(|k| k.as_str() == Some(key)) {
                        *value = Value::Array(Vec::new());
                    }
                }
            }
            Self::Values(_) => unreachable!(),
        }
        Some(())
    }
}

impl Parser<'_> {
    pub(super) fn entries(&mut self) -> Option<Entries> {
        let expanded = self.eat("to_entries");
        if expanded {
            self.expect(&["|", "map", "("])?;
        } else {
            self.expect(&["with_entries", "("])?;
            if self.eat("if") {
                self.expect(&[".key", "|", "IN"])?;
                let Check::OneOf(keys) = self.membership()? else {
                    return None;
                };
                self.expect(&["then", ".value", "=", "[", "]", "else", ".", "end", ")"])?;
                return Some(Entries::Clear(keys));
            }
        }
        let mut tests = self.selection()?;
        self.expect(&[")"])?;
        if expanded {
            self.expect(&["|", "from_entries"])?;
        }
        if tests.len() != 1 || tests[0].len() != 1 {
            return None;
        }
        let mut test = tests[0].pop()?;
        if test.field == ["key"] {
            return match test.check {
                Check::Pattern(re) => Some(Entries::Keys(re, test.positive)),
                Check::Index(keys) | Check::OneOf(keys) => {
                    Some(Entries::Names(keys, test.positive))
                }
                _ => None,
            };
        }
        if test.field.first()? != "value" || !matches!(test.check, Check::Equal(_)) {
            return None;
        }
        test.field.remove(0);
        test.optional_at = test.optional_at.and_then(|n| n.checked_sub(1));
        Some(Entries::Values([vec![test]]))
    }
}
