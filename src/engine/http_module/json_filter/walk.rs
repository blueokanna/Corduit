//! Bounded object filters. Each child is visited at most once per traversal.
use super::{Check, Outcome, Parser, Test, Value, evaluate};

pub(super) struct Walk(Vec<Step>);

struct Step {
    guard: Vec<Vec<Test>>,
    effect: Effect,
}

enum Effect {
    Drop,
    Delete(String),
    Replace(String, Value),
    DeleteInList(String, String),
}

impl Parser<'_> {
    pub(super) fn single_key(&mut self) -> Option<String> {
        let mut path = self.path()?;
        (path.len() == 1).then(|| path.pop().unwrap())
    }

    pub(super) fn walk(&mut self) -> Option<Walk> {
        self.expect(&["(", "if", "type", "==", "\"object\""])?;
        let mut steps = Vec::new();
        if self.eat("and") {
            steps.push(self.walk_step()?);
        } else {
            self.expect(&["then"])?;
            loop {
                if steps.len() == 8 {
                    return None;
                }
                self.expect(&["(", "if"])?;
                let guard = self.bounded_predicate("then")?;
                let grouped = self.eat("(");
                let effect = if self.eat("empty") {
                    Effect::Drop
                } else {
                    let key = self.single_key()?;
                    self.expect(&["="])?;
                    let value = self.literal()?;
                    // Only update the field whose original type/value was
                    // checked. In particular, never construct missing paths.
                    if !checked_replacement(&guard, &key, &value) {
                        return None;
                    }
                    Effect::Replace(key, value)
                };
                if grouped {
                    self.expect(&[")"])?;
                }
                self.expect(&["else", ".", "end", ")"])?;
                steps.push(Step { guard, effect });
                if !self.eat("|") {
                    break;
                }
            }
        }
        self.expect(&["else", ".", "end", ")"])?;
        Some(Walk(steps))
    }

    fn walk_step(&mut self) -> Option<Step> {
        let guard = self.guard()?;
        self.expect(&["then"])?;
        let effect = if self.eat("empty") {
            Effect::Drop
        } else if self.eat("del") {
            self.expect(&["("])?;
            let key = self.single_key()?;
            self.expect(&[")"])?;
            Effect::Delete(key)
        } else {
            let key = self.single_key()?;
            if self.eat("=") {
                self.expect(&["\"\""])?;
                if !matches!(guard.check, Check::Truthy)
                    || guard.field != std::slice::from_ref(&key)
                {
                    return None;
                }
                Effect::Replace(key, Value::String(String::new()))
            } else {
                if !guard.field.is_empty() || !matches!(&guard.check, Check::Has(k) if k == &key) {
                    return None;
                }
                self.expect(&[
                    "|=",
                    "map",
                    "(",
                    "if",
                    "type",
                    "==",
                    "\"object\"",
                    "and",
                    "has",
                    "(",
                ])?;
                let Value::String(child) = self.literal()? else {
                    return None;
                };
                self.expect(&[")", "then", "del", "("])?;
                if self.single_key()? != child {
                    return None;
                }
                self.expect(&[")", "else", ".", "end", ")"])?;
                Effect::DeleteInList(key, child)
            }
        };
        Some(Step {
            guard: vec![vec![guard]],
            effect,
        })
    }
}

fn checked_replacement(guard: &[Vec<Test>], key: &str, value: &Value) -> bool {
    let [terms] = guard else { return false };
    let [test] = terms.as_slice() else {
        return false;
    };
    if !test.positive {
        return false;
    }
    match &test.check {
        Check::Group(inner) if test.field.is_empty() => checked_replacement(inner, key, value),
        Check::Equal(Value::Bool(_)) => test.field == [key] && matches!(value, Value::Bool(_)),
        Check::Group(inner)
            if test.field == [key] && value.as_array().is_some_and(Vec::is_empty) =>
        {
            matches!(inner.as_slice(), [terms] if matches!(terms.as_slice(), [test] if test.field.is_empty() && test.positive && matches!(test.check, Check::Array)))
        }
        _ => false,
    }
}

impl Step {
    fn cost(&self) -> usize {
        self.guard.iter().flatten().map(Test::cost).sum::<usize>()
            + if matches!(self.effect, Effect::DeleteInList(..)) {
                3
            } else {
                1
            }
    }
}

// `del(.. | select(.key?))` selects paths in the original document. A
// matching parent removes all descendants, so no path list is needed.
pub(super) fn keep_unmarked(
    value: &mut Value,
    key: &str,
    depth: usize,
    budget: &mut usize,
) -> Option<bool> {
    if depth > 32 {
        return None;
    }
    *budget = budget.checked_sub(1)?;
    if let Value::Object(fields) = value {
        *budget = budget.checked_sub(1)?;
        if fields
            .get(key)
            .is_some_and(|v| !matches!(v, Value::Null | Value::Bool(false)))
        {
            return Some(false);
        }
    }
    retain_children(value, |child| keep_unmarked(child, key, depth + 1, budget))?;
    Some(true)
}

fn retain_children(
    value: &mut Value,
    mut keep: impl FnMut(&mut Value) -> Option<bool>,
) -> Option<()> {
    let mut valid = true;
    let mut visit = |child: &mut Value| {
        !valid
            || keep(child).unwrap_or_else(|| {
                valid = false;
                true
            })
    };
    match value {
        Value::Array(rows) => rows.retain_mut(visit),
        Value::Object(object) => object.retain(|_, child| visit(child)),
        _ => (),
    }
    valid.then_some(())
}

impl Walk {
    pub(super) fn patterns(&self) -> usize {
        self.0
            .iter()
            .map(|step| Test::group_patterns(&step.guard))
            .sum()
    }

    pub(super) fn cost(&self) -> usize {
        self.0.iter().map(Step::cost).sum()
    }

    pub(super) fn keep(&self, value: &mut Value, depth: usize, budget: &mut usize) -> Option<bool> {
        if depth > 32 {
            return None;
        }
        *budget = budget.checked_sub(1)?;
        retain_children(value, |child| self.keep(child, depth + 1, budget))?;
        if !value.is_object() {
            return Some(true);
        }
        for step in &self.0 {
            *budget = budget.checked_sub(step.cost())?;
            match evaluate(value, &step.guard, budget)? {
                Outcome::Boolean(false) => continue,
                Outcome::Empty => return Some(false),
                Outcome::Boolean(true) => (),
            }
            if !step.apply(value, budget)? {
                return Some(false);
            }
        }
        Some(true)
    }
}

impl Step {
    fn apply(&self, value: &mut Value, budget: &mut usize) -> Option<bool> {
        let object = value.as_object_mut()?;
        match &self.effect {
            Effect::Drop => return Some(false),
            Effect::Replace(key, value) => *object.get_mut(key)? = value.clone(),
            Effect::Delete(key) => {
                *budget = budget.checked_sub(object.len())?;
                object.remove(key);
            }
            Effect::DeleteInList(key, child) => {
                let rows = object.get_mut(key)?.as_array_mut()?;
                *budget = budget.checked_sub(rows.len())?;
                for row in rows {
                    if let Some(fields) = row.as_object_mut()
                        && fields.contains_key(child)
                    {
                        *budget = budget.checked_sub(fields.len())?;
                        fields.remove(child);
                    }
                }
            }
        }
        Some(true)
    }
}
