//! Map forms where ordinary in-place retention would change jq semantics.
use super::{Outcome, Parser, Path, Test, Update, Value, assignment, evaluate, matches};

pub(super) enum Collection {
    Children { path: Path, test: [Vec<Test>; 1] },
    Tree { key: String, guard: Vec<Vec<Test>> },
    Arrays { guard: Vec<Vec<Test>> },
    Objects { guard: Vec<Vec<Test>> },
}

impl Parser<'_> {
    // map(select(.items[].type != "ad")) emits one copy of the parent
    // per successful comparison, including repeated identical parents.
    pub(super) fn child_selection(&mut self) -> Option<Collection> {
        self.expect(&["select", "("])?;
        let path = self.path()?;
        self.expect(&["[]"])?;
        let field = self.path()?;
        let test = self.comparison(field)?;
        self.expect(&[")"])?;
        Some(Collection::Children {
            path,
            test: [vec![test]],
        })
    }

    fn guarded_call(&mut self, name: &str) -> Option<()> {
        self.expect(&["|=", "(", "if", ".", "then"])?;
        if self.identifier()? != name {
            return None;
        }
        self.expect(&["else", ".", "end", ")"])
    }

    // Lower a structural traversal, never evaluate arbitrary jq definitions.
    // Each surviving node can only descend into one named child collection.
    pub(super) fn tree_filter(&mut self) -> Option<Update> {
        self.expect(&["def"])?;
        let name = self.identifier()?;
        if matches!(
            name.as_str(),
            "map"
                | "empty"
                | "if"
                | "then"
                | "else"
                | "elif"
                | "end"
                | "def"
                | "as"
                | "and"
                | "or"
                | "reduce"
                | "foreach"
                | "try"
                | "catch"
                | "label"
                | "break"
                | "module"
                | "import"
                | "include"
                | "true"
                | "false"
                | "null"
                | "type"
                | "not"
                | "length"
                | "any"
                | "IN"
                | "map_values"
                | "with_entries"
                | "select"
        ) {
            return None;
        }
        self.expect(&[":"])?;
        if self.eat("if") {
            self.expect(&["type", "==", "\"object\"", "then"])?;
            if self.eat("with_entries") {
                return self.object_filter(&name);
            }
            return self.array_filter(&name);
        }
        self.expect(&["map", "(", "if"])?;
        let guard = self.bounded_predicate("then")?;
        self.expect(&["empty", "else"])?;
        let mut child = self.path()?;
        let key = child.pop()?;
        if !child.is_empty() {
            return None;
        }
        self.guarded_call(&name)?;
        self.expect(&["end", ")", ";"])?;
        let root = self.path()?;
        if root.last()? != &key {
            return None;
        }
        self.guarded_call(&name)?;
        let filter = Update::Collection(Collection::Tree { key, guard });
        Some(Update::At(root, Box::new(filter), false))
    }

    // `select(.value | ((predicate) | not))` drops the entry on a true
    // predicate or on empty output. Only surviving object values recurse.
    fn object_filter(&mut self, name: &str) -> Option<Update> {
        self.expect(&["(", "select", "(", ".value", "|", "(", "("])?;
        let guard = self.bounded_predicate(")")?;
        self.expect(&["|", "not", ")", ")", ")", "|", "map_values", "("])?;
        if self.identifier()? != name {
            return None;
        }
        self.expect(&[")", "else", ".", "end", ";"])?;
        (self.identifier()? == name).then_some(Update::Collection(Collection::Objects { guard }))
    }

    // Only a direct call on the elements of an array can reenter this
    // definition. Objects are leaves, even when they contain further arrays.
    fn array_filter(&mut self, name: &str) -> Option<Update> {
        self.expect(&["if"])?;
        let guard = self.bounded_predicate("then")?;
        self.expect(&[
            "empty",
            "else",
            ".",
            "end",
            "elif",
            "type",
            "==",
            "\"array\"",
            "then",
            "map",
            "(",
        ])?;
        if self.identifier()? != name {
            return None;
        }
        self.expect(&[")", "else", ".", "end", ";"])?;
        let root = self.path()?;
        self.expect(&["|=", "map", "(", "map", "("])?;
        if self.identifier()? != name {
            return None;
        }
        self.expect(&[")", ")"])?;
        let filter = Update::Collection(Collection::Arrays { guard });
        Some(Update::At(root, Box::new(filter), false))
    }
}

// jq's map accepts objects and returns an array of their values in key order.
pub(super) fn map_rows<'a>(value: &'a mut Value, budget: &mut usize) -> Option<&'a mut Vec<Value>> {
    if value.is_object() {
        *value = Value::Array(rows(value, budget)?);
    }
    value.as_array_mut()
}

fn rows(value: &mut Value, budget: &mut usize) -> Option<Vec<Value>> {
    match std::mem::replace(value, Value::Null) {
        Value::Array(items) => Some(items),
        Value::Object(mut fields) => {
            *budget = budget.checked_sub(fields.len())?;
            Some(
                fields
                    .iter_mut()
                    .map(|(_, v)| std::mem::replace(v, Value::Null))
                    .collect(),
            )
        }
        _ => None,
    }
}

// Charge the entire parent before cloning. The same budget covers repeated
// expansion in later pipeline stages, even when those rows are later deleted.
fn charge_copies(value: &Value, extra: usize, depth: usize, budget: &mut usize) -> Option<()> {
    if depth > 32 {
        return None;
    }
    *budget = budget.checked_sub(extra.checked_mul(4)?)?;
    match value {
        Value::Array(items) => {
            for item in items {
                charge_copies(item, extra, depth + 1, budget)?;
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields.iter() {
                *budget = budget.checked_sub(extra.checked_mul(key.len().div_ceil(4))?)?;
                charge_copies(field, extra, depth + 1, budget)?;
            }
        }
        Value::String(text) => {
            *budget = budget.checked_sub(extra.checked_mul(text.len().div_ceil(4))?)?
        }
        _ => (),
    }
    Some(())
}

impl Collection {
    pub(super) fn cost(&self) -> usize {
        match self {
            Self::Children { path, test } => path.len() + test[0][0].cost() + 1,
            Self::Tree { guard, .. } | Self::Arrays { guard } | Self::Objects { guard } => {
                2 + guard.iter().flatten().map(Test::cost).sum::<usize>()
            }
        }
    }

    pub(super) fn apply(&self, value: &mut Value, budget: &mut usize) -> Option<()> {
        match self {
            Self::Tree { key, guard } => tree(value, key, guard, 0, self.cost(), budget),
            Self::Objects { guard } => filter_object(value, guard, 0, self.cost(), budget),
            Self::Arrays { guard } => {
                let mut groups = rows(value, budget)?;
                *budget = budget.checked_sub(groups.len())?;
                let cost = self.cost();
                for group in &mut groups {
                    filter_array(group, guard, 1, cost, budget)?;
                }
                *value = Value::Array(groups);
                Some(())
            }
            Self::Children { path, test } => {
                let input = rows(value, budget)?;
                let mut output = Vec::with_capacity(input.len());
                for parent in input {
                    *budget = budget.checked_sub(1 + path.len())?;
                    let mut list = &parent;
                    for key in path {
                        list = list.as_object()?.get(key)?;
                    }
                    let mut count = 0;
                    let mut visit = |item: &Value| {
                        *budget = budget.checked_sub(test[0][0].cost())?;
                        count += usize::from(matches(item, test, budget)?);
                        Some(())
                    };
                    match list {
                        Value::Array(items) => items.iter().try_for_each(visit)?,
                        Value::Object(fields) => {
                            fields.iter().try_for_each(|(_, item)| visit(item))?
                        }
                        _ => return None,
                    }
                    if count > 1 {
                        charge_copies(&parent, count - 1, 0, budget)?;
                        output.extend((1..count).map(|_| parent.clone()));
                    }
                    if count != 0 {
                        output.push(parent);
                    }
                }
                *value = Value::Array(output);
                Some(())
            }
        }
    }
}

fn filter_object(
    value: &mut Value,
    guard: &[Vec<Test>],
    depth: usize,
    cost: usize,
    budget: &mut usize,
) -> Option<()> {
    let Value::Object(fields) = value else {
        return Some(());
    };
    if depth >= 32 {
        return None;
    }
    *budget = budget.checked_sub(fields.len().checked_mul(cost)?)?;
    let mut valid = true;
    fields.retain(|_, child| {
        if !valid {
            return true;
        }
        match evaluate(child, guard, budget) {
            Some(Outcome::Boolean(keep_out)) => !keep_out,
            Some(Outcome::Empty) => false,
            None => {
                valid = false;
                true
            }
        }
    });
    if !valid {
        return None;
    }
    for (_, child) in fields.iter_mut() {
        filter_object(child, guard, depth + 1, cost, budget)?;
    }
    Some(())
}

fn filter_array(
    value: &mut Value,
    guard: &[Vec<Test>],
    depth: usize,
    cost: usize,
    budget: &mut usize,
) -> Option<()> {
    if depth >= 32 {
        return None;
    }
    let mut items = rows(value, budget)?;
    let mut write = 0;
    for i in 0..items.len() {
        *budget = budget.checked_sub(1)?;
        if items[i].is_array() {
            filter_array(&mut items[i], guard, depth + 1, cost, budget)?;
        } else if items[i].is_object() {
            *budget = budget.checked_sub(cost)?;
            if !matches!(evaluate(&items[i], guard, budget)?, Outcome::Boolean(false)) {
                continue;
            }
        }
        items.swap(write, i);
        write += 1;
    }
    items.truncate(write);
    *value = Value::Array(items);
    Some(())
}

fn tree(
    value: &mut Value,
    key: &String,
    guard: &[Vec<Test>],
    depth: usize,
    cost: usize,
    budget: &mut usize,
) -> Option<()> {
    if matches!(value, Value::Null | Value::Bool(false)) {
        return Some(());
    }
    if depth >= 32 {
        return None;
    }
    let mut items = rows(value, budget)?;
    let mut write = 0;
    for i in 0..items.len() {
        *budget = budget.checked_sub(cost)?;
        // An empty condition produces no row. Prune before visiting children,
        // including malformed subtrees masked by the parent's condition.
        if let Outcome::Boolean(false) = evaluate(&items[i], guard, budget)? {
            *budget = budget.checked_sub(key.len().div_ceil(8))?;
            let child = assignment(&mut items[i], std::slice::from_ref(key))?;
            tree(child, key, guard, depth + 2, cost, budget)?;
            items.swap(write, i);
            write += 1;
        }
    }
    items.truncate(write);
    *value = Value::Array(items);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::super::Filter;

    #[test]
    fn object_recursion_checks_children_before_descent_and_stops_at_arrays() {
        let source = r#"def prune: if type=="object" then with_entries(select(.value | ((type=="object" and (.name | IN("ad", "game"))) | not))) | map_values(prune) else . end; prune"#;
        let filter = Filter::compile(source).unwrap();
        let input = br#"{"name":"ad","a":{"name":"game"},"b":{"name":3,"child":{"name":"ad"}},"c":[{"name":"game"}],"d":null,"e":false}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"name":"ad","b":{"name":3},"c":[{"name":"game"}],"d":null,"e":false}"#
        );
        for input in [r#"[{"name":"game"}]"#, "{}", "3", "false", "null"] {
            assert_eq!(filter.apply(input.as_bytes()).unwrap(), input.as_bytes());
        }
        let has_error = Filter::compile(&source.replace(r#"type=="object" and "#, "")).unwrap();
        assert!(has_error.apply(br#"{"a":42}"#).is_none());
        assert_eq!(
            has_error.apply(br#"{"a":{"name":"ad","x":42}}"#).unwrap(),
            b"{}"
        );
        for bad in [
            source.replace("map_values(prune)", "map_values(other)"),
            source.replace("; prune", "; prune | .a"),
            source.replace("else . end", "else .end"),
            source.replace(".value", ".key"),
            source.replace("| not", "| ."),
        ] {
            assert!(Filter::compile(&bad).is_none());
        }
    }

    #[test]
    fn array_recursion_stops_at_objects_and_preserves_scalar_rows() {
        let program = r#"def r: if type=="object" then if has("campaign") and (.campaign|type=="string") and (.campaign|test("\\S")) then empty else . end elif type=="array" then map(r) else . end; .rows |= map(map(r))"#;
        let filter = Filter::compile(program).unwrap();
        assert_eq!(filter.patterns(), 1);
        let input = br#"{"rows":[[{"campaign":"xyz"},{"campaign":" "},[{"campaign":1},1,null,{},[{"campaign":"x"}]],{"items":[{"campaign":"keep"}]}],{"one":true,"two":{"campaign":"remove"}}]}"#;
        assert_eq!(filter.apply(input).unwrap(), br#"{"rows":[[{"campaign":" "},[{"campaign":1},1,null,{},[]],{"items":[{"campaign":"keep"}]}],[true]]}"#);
        for bad in [r#"{}"#, r#"{"rows":[1]}"#, r#"{"rows":[null]}"#] {
            assert!(filter.apply(bad.as_bytes()).is_none());
        }
        // Preserve source order even if an earlier deletion removes the input.
        let mut deleted = Filter::compile("del(.rows)").unwrap();
        deleted.append(filter);
        assert!(deleted.apply(input).is_none());
        for bad in [
            program.replacen("map(r)", "map(other)", 1),
            program.replace("map(map(r))", "map(map(other))"),
            program.replace("then map(r)", "then r"),
            program.replace("then empty", "then map(r)"),
            program.replace("else . end", "else [] end"),
            format!("{program} | r"),
        ] {
            assert!(Filter::compile(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn child_comparisons_preserve_multiplicity_order_and_type_errors() {
        let source = r#".rows |= map(select(.list[].kind != "skip"))"#;
        let filter = Filter::compile(source).unwrap();
        let input = br#"{"rows":[{"list":[null,{}, {"kind":"skip"}]},{"list":[]},{"list":{"a":{},"b":{"kind":"skip"}}}]}"#;
        assert_eq!(filter.apply(input).unwrap(), br#"{"rows":[{"list":[null,{},{"kind":"skip"}]},{"list":[null,{},{"kind":"skip"}]},{"list":{"a":{},"b":{"kind":"skip"}}}]}"#);
        for bad in [
            r#"{"rows":[{}]}"#,
            r#"{"rows":[{"list":[{},4]}]}"#,
            r#"{"rows":[{"list":false}]}"#,
        ] {
            assert!(filter.apply(bad.as_bytes()).is_none(), "{bad}");
        }
        let large = format!(
            r#"{{"rows":[{{"list":[{}null],"value":"{}"}}]}}"#,
            "{},".repeat(64),
            "x".repeat(32_768)
        );
        // Even an immediately discarded expansion must pay for every copy.
        let discard = Filter::compile(&format!("{source} | del(.rows)")).unwrap();
        assert!(discard.apply(large.as_bytes()).is_none());
        for invalid in [
            ".list[]?.kind",
            ".list[].kind[]",
            ".list[].kind?",
            ".list[].sub[].kind",
        ] {
            assert!(Filter::compile(&source.replace(".list[].kind", invalid)).is_none());
        }
    }

    #[test]
    fn tree_filter_prunes_before_descent_and_only_reenters_the_named_children() {
        let source = "def prune: map(if .data.drop? == true then empty else .kids |= (if . then prune else . end) end); .root.kids |= (if . then prune else . end)";
        let filter = Filter::compile(source).unwrap();
        let input = br#"{"root":{"kids":{"a":{"data":{"drop":true},"kids":42},"b":{"kids":[null,{"data":1},{"kids":false}]},"c":{"id":1}}}}"#;
        assert_eq!(
            filter.apply(input).unwrap(),
            br#"{"root":{"kids":[{"kids":[{"kids":null},{"kids":false}]},{"id":1,"kids":null}]}}"#
        );
        assert_eq!(filter.apply(b"{}").unwrap(), br#"{"root":{"kids":null}}"#);
        assert!(
            filter
                .apply(br#"{"root":{"kids":[{"kids":42}]}}"#)
                .is_none()
        );
        for invalid in [
            source.replacen("then prune", "then other", 1),
            source.replace(".root.kids", ".root.other"),
            source.replace(".kids |=", ".deep.kids |="),
            source.replace("else . end", "else [] end"),
            source.replace("then empty", "then prune"),
            source.replace("prune", "reduce"),
            source.replace("prune", "and"),
            source.replace("then prune", "thenprune"),
            source.replace("then empty", "thenempty"),
            source.replace("empty else", "emptyelse"),
            source.replace("if . then", "if .then"),
            source.replace("else . end", "else .end"),
            format!("{source} | prune"),
        ] {
            assert!(Filter::compile(&invalid).is_none(), "{invalid}");
        }
    }
}
