//! Updates produce a single value. Only explicitly parsed collection operations
//! can change the number of rows in a list.
use super::collections::Collection;
use super::entries::Entries;
use super::{
    Check, HashSet, Map, Outcome, Parser, Path, Test, Value, assignment, delete_keys, evaluate,
    matches, retain,
};

const MAX_DEPTH: usize = 8;

pub(super) enum Update {
    At(Path, Box<Self>, bool),
    Existing(Path, Box<Self>),
    Each { optional: bool, item: Box<Self> },
    Map(Box<Self>, Option<Box<Self>>),
    Branches(Vec<(Vec<Test>, Self)>),
    Sequence(Vec<Self>),
    Literal(Value, usize),
    SetKeys(Vec<String>, Value, usize),
    Merge(Map, usize),
    Prefix(usize),
    DropFirst([Vec<Test>; 1]),
    Select(Vec<Vec<Test>>, bool),
    Collection(Collection),
    Delete(HashSet<String>),
    OptionalDelete(String),
    Project(Vec<String>),
    Entries(Entries),
    EmbeddedBool(Path, bool),
    First,
}

impl Update {
    pub(super) fn delete_path(mut path: Path, optional: bool) -> Option<Self> {
        let key = path.pop()?;
        let delete = if optional {
            Self::OptionalDelete(key)
        } else {
            Self::Delete(HashSet::from([key]))
        };
        Some(if path.is_empty() {
            delete
        } else {
            Self::Existing(path, Box::new(delete))
        })
    }

    pub(super) fn cost(&self) -> usize {
        match self {
            Self::At(_, inner, _) | Self::Existing(_, inner) | Self::Each { item: inner, .. } => {
                inner.cost()
            }
            Self::Map(item, after) => item.cost() + after.as_deref().map_or(0, Self::cost),
            Self::Branches(branches) => branches
                .iter()
                .map(|(guards, item)| {
                    guards.iter().map(Test::comparisons).sum::<usize>() + item.cost()
                })
                .sum(),
            Self::Sequence(items) => items.iter().map(Self::cost).sum(),
            Self::Literal(..) | Self::Prefix(_) => 1,
            Self::Merge(fields, _) => fields.len(),
            Self::DropFirst(_) => 2,
            Self::Select(tests, _) => tests.iter().flatten().map(Test::comparisons).sum(),
            Self::Collection(filter) => filter.cost(),
            Self::Delete(keys) => keys.len(),
            Self::Project(keys) | Self::SetKeys(keys, ..) => keys.len(),
            Self::Entries(entries) => entries.cost(),
            Self::First | Self::OptionalDelete(_) | Self::EmbeddedBool(..) => 1,
        }
    }

    pub(super) fn patterns(&self) -> usize {
        match self {
            Self::At(_, inner, _) | Self::Existing(_, inner) | Self::Each { item: inner, .. } => {
                inner.patterns()
            }
            Self::Branches(branches) => branches
                .iter()
                .map(|(guards, item)| {
                    guards.iter().map(Test::patterns).sum::<usize>() + item.patterns()
                })
                .sum(),
            Self::Sequence(items) => items.iter().map(Self::patterns).sum(),
            Self::Map(item, after) => item.patterns() + after.as_deref().map_or(0, Self::patterns),
            Self::Entries(Entries::Keys(..)) => 1,
            Self::Entries(Entries::Values(tests)) | Self::DropFirst(tests) => {
                Test::group_patterns(tests)
            }
            Self::Select(tests, _) => Test::group_patterns(tests),
            Self::Collection(
                Collection::Tree { guard, .. }
                | Collection::Arrays { guard }
                | Collection::Objects { guard },
            ) => Test::group_patterns(guard),
            Self::Collection(Collection::Children { test, .. }) => Test::group_patterns(test),
            _ => 0,
        }
    }

    pub(super) fn apply(&self, current: &mut Value, budget: &mut usize) -> Option<()> {
        *budget = budget.checked_sub(1)?;
        match self {
            Self::Existing(path, inner) => {
                *budget = budget.checked_sub(path.len())?;
                let mut target = current;
                for key in path {
                    if target.is_null() {
                        return Some(());
                    }
                    let Some(next) = target.as_object_mut()?.get_mut(key) else {
                        return Some(());
                    };
                    target = next;
                }
                inner.apply(target, budget)?;
            }
            Self::At(path, inner, optional_key) => {
                // Repeated assignments can materialize missing parent objects.
                // Account for keys before cloning any of them into a row.
                let cost: usize = path.iter().map(|k| 1 + k.len().div_ceil(8)).sum();
                *budget = budget.checked_sub(cost)?;
                if matches!(**inner, Self::Each { optional: true, .. }) {
                    let mut value = current;
                    for key in path {
                        if value.is_null() {
                            return Some(());
                        }
                        let Some(next) = value.as_object_mut()?.get_mut(key) else {
                            return Some(());
                        };
                        value = next;
                    }
                    inner.apply(value, budget)?;
                } else {
                    let (key, parents) = path.split_last()?;
                    let parent = assignment(current, parents)?;
                    if *optional_key && !parent.is_null() && !parent.is_object() {
                        return Some(());
                    }
                    inner.apply(assignment(parent, std::slice::from_ref(key))?, budget)?;
                }
            }
            Self::Each { optional, item } => match current {
                Value::Array(rows) => {
                    for row in rows {
                        item.apply(row, budget)?;
                    }
                }
                Value::Object(fields) => {
                    for (_, value) in fields.iter_mut() {
                        item.apply(value, budget)?;
                    }
                }
                _ if *optional => (),
                _ => return None,
            },
            Self::Map(item, after) => {
                for row in super::collections::map_rows(current, budget)? {
                    item.apply(row, budget)?;
                }
                if let Some(select) = after {
                    select.apply(current, budget)?;
                }
            }
            Self::Branches(branches) => {
                for (guards, inner) in branches {
                    *budget = budget.checked_sub(guards.iter().map(Test::cost).sum())?;
                    // General updates must yield one value. An empty condition
                    // cannot be approximated by running the else branch.
                    let Outcome::Boolean(selected) =
                        evaluate(current, std::slice::from_ref(guards), budget)?
                    else {
                        return None;
                    };
                    if selected {
                        inner.apply(current, budget)?;
                        break;
                    }
                }
            }
            Self::Sequence(items) => {
                for item in items {
                    item.apply(current, budget)?;
                }
            }
            Self::Literal(value, cost) => {
                *budget = budget.checked_sub(*cost)?;
                *current = value.clone();
            }
            Self::SetKeys(keys, value, cost) => {
                *budget = budget.checked_sub(*cost)?;
                for key in keys {
                    *assignment(current, std::slice::from_ref(key))? = value.clone();
                }
            }
            Self::Merge(fields, cost) => {
                *budget = budget.checked_sub(*cost)?;
                if current.is_null() {
                    *current = Value::Object(Map::new());
                }
                let object = current.as_object_mut()?;
                for (key, value) in fields.iter() {
                    object.insert(key.to_owned(), value.clone());
                }
            }
            Self::Prefix(limit) => {
                if !current.is_null() {
                    let rows = current.as_array_mut()?;
                    *budget = budget.checked_sub(rows.len().saturating_sub(*limit))?;
                    rows.truncate(*limit);
                }
            }
            Self::DropFirst(tests) => {
                if current.is_null() {
                    return Some(());
                }
                let rows = current.as_array_mut()?;
                *budget = budget.checked_sub(tests[0][0].cost())?;
                if let Some(first) = rows.first()
                    && matches(first, tests, budget)?
                {
                    *budget = budget.checked_sub(rows.len())?;
                    rows.remove(0);
                }
            }
            Self::Select(tests, remove) => retain(current, tests, *remove, budget)?,
            Self::Collection(filter) => filter.apply(current, budget)?,
            Self::Delete(keys) => {
                *budget = budget.checked_sub(keys.len())?;
                delete_keys(current, keys, budget)?;
            }
            Self::OptionalDelete(key) => {
                if let Some(map) = current.as_object_mut()
                    && map.contains_key(key)
                {
                    *budget = budget.checked_sub(map.len())?;
                    map.remove(key);
                }
            }
            Self::Project(keys) => {
                *budget = budget.checked_sub(keys.iter().map(|k| 1 + k.len().div_ceil(8)).sum())?;
                if !current.is_null() && !current.is_object() {
                    return None;
                }
                let mut projected = Map::new();
                for key in keys {
                    let value = current
                        .get_mut(key)
                        .map(|v| std::mem::replace(v, Value::Null))
                        .unwrap_or(Value::Null);
                    projected.insert(key.clone(), value);
                }
                *current = Value::Object(projected);
            }
            Self::Entries(entries) => entries.apply(current, budget)?,
            Self::EmbeddedBool(path, value) => {
                let text = current.as_str()?;
                *budget = budget.checked_sub(
                    text.len().div_ceil(4)
                        + path.iter().map(|k| 1 + k.len().div_ceil(8)).sum::<usize>(),
                )?;
                let (mut doc, rest) = super::json_prefix(text)?;
                if !rest.is_empty() {
                    return None;
                }
                *assignment(&mut doc, path)? = Value::Bool(*value);
                let serialized = nextjson::to_string(&doc).ok()?;
                if serialized.len() > super::BODY_LIMIT {
                    return None;
                }
                *current = Value::String(serialized);
            }
            Self::First => {
                if current.is_null() {
                    *current = Value::Array(Vec::new());
                }
                let rows = current.as_array_mut()?;
                rows.truncate(1);
                if rows.is_empty() {
                    rows.push(Value::Null);
                }
            }
        }
        Some(())
    }
}

impl Parser<'_> {
    // Reuse same-name projection for both `x |= {a:.a}` and
    // `x = {a:.x.a}`. The latter reads every field from this same input.
    fn projection(&mut self, parent: &[String]) -> Option<Update> {
        self.expect(&["{"])?;
        let mut keys = Vec::new();
        for _ in 0..64 {
            let key = if self.0.starts_with('"') {
                let Value::String(key) = self.literal()? else {
                    return None;
                };
                key
            } else {
                self.identifier()?
            };
            if keys.contains(&key) || key.len() > 256 {
                return None;
            }
            if self.eat(":") {
                if self.path()?.split_last()? != (&key, parent) {
                    return None;
                }
            } else if !parent.is_empty() {
                // `{a}` reads `.a` from the current input, not `.parent.a`.
                return None;
            }
            keys.push(key);
            if self.eat("}") {
                return Some(Update::Project(keys));
            }
            self.expect(&[","])?;
        }
        None
    }

    /// These operations are only valid when the two paths have the same
    /// input. A left-hand iterator would change that relationship.
    pub(super) fn self_assignment(&mut self, path: &[String]) -> Option<Update> {
        let mut p = Parser(self.0);
        p.expect(&["="])?;
        let update = if p.eat("[") {
            if p.path()? != path {
                return None;
            }
            p.expect(&["[]", "|"])?;
            let tests = p.selection()?;
            p.expect(&["]"])?;
            Update::Select(tests, false)
        } else if p.0.starts_with('{') {
            p.projection(path)?
        } else {
            if p.path()? != path {
                return None;
            }
            p.expect(&["[", "0", ":"])?;
            let limit = p.subscript()?;
            p.expect(&["]"])?;
            Update::Prefix(limit)
        };
        *self = p;
        Some(Update::At(path.to_vec(), Box::new(update), false))
    }

    // A deletion never allocates missing ancestors. Only the innermost
    // array is compacted, so traversal cannot invalidate an outer index.
    pub(super) fn delete_each(&mut self, path: Path, depth: usize) -> Option<Update> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let inner = if self.eat("|") {
            Update::Select(self.deletion_selection()?, true)
        } else {
            let child = self.path()?;
            let item = if self.eat("[]") {
                self.delete_each(child, depth + 1)?
            } else {
                Update::delete_path(child, self.eat("?"))?
            };
            Update::Each {
                optional: false,
                item: Box::new(item),
            }
        };
        Some(Update::Existing(path, Box::new(inner)))
    }

    pub(super) fn update_path(&mut self, path: Path, depth: usize) -> Option<Update> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let optional_key = self.eat("?");
        let inner = if !optional_key && self.eat("[]") {
            let optional = self.eat("?");
            let item = if self.eat("|=") {
                self.right_hand_side(depth + 1)?
            } else if self.eat("=") {
                let before = self.0.len();
                let value = self.literal()?;
                Update::Literal(value, before - self.0.len())
            } else {
                let child = self.path()?;
                self.update_path(child, depth + 1)?
            };
            Update::Each {
                optional,
                item: Box::new(item),
            }
        } else if self.eat("=") {
            // Charge each clone by source size, including every container and
            // key, even when a subsequent operation removes the result.
            let before = self.0.len();
            let value = self.literal()?;
            let cost = before - self.0.len();
            Update::Literal(value, cost.max(1))
        } else {
            self.expect(&["|="])?;
            self.right_hand_side(depth + 1)?
        };
        Some(Update::At(path, Box::new(inner), optional_key))
    }

    fn right_hand_side(&mut self, depth: usize) -> Option<Update> {
        // Parentheses grouping the right side of |= are part of that update.
        // Additional parentheses still consume a nesting level.
        if self
            .0
            .strip_prefix('(')
            .is_some_and(|s| !s.trim_start().starts_with("fromjson"))
        {
            self.expect(&["("])?;
            let inner = self.pipeline(depth)?;
            self.expect(&[")"])?;
            Some(inner)
        } else {
            self.update(depth)
        }
    }

    pub(super) fn guard(&mut self) -> Option<Test> {
        let mut field = Vec::new();
        let mut optional_at = None;
        let check = if self.eat("type") {
            self.expect(&["=="])?;
            match self.literal()?.as_str()? {
                "object" => Check::Object,
                "array" => Check::Array,
                _ => return None,
            }
        } else if self.eat("has") {
            self.expect(&["("])?;
            let Value::String(key) = self.literal()? else {
                return None;
            };
            self.expect(&[")"])?;
            Check::Has(key)
        } else if self.eat("(") {
            field = self.path()?;
            let optional = self.eat("?");
            optional_at = optional.then(|| (field.len() - 1) as u8);
            self.expect(&["|"])?;
            if self.eat("length") {
                self.expect(&[">", "0", ")"])?;
                Check::Nonempty
            } else if !optional && self.eat("has") {
                self.expect(&["("])?;
                let Value::String(key) = self.literal()? else {
                    return None;
                };
                self.expect(&[")", ")"])?;
                Check::Has(key)
            } else {
                self.expect(&["type", ")", "==", "\"array\""])?;
                Check::Array
            }
        } else {
            if self.0.strip_prefix('.').is_some_and(|rest| {
                rest.starts_with(char::is_whitespace) && rest.trim_start().starts_with("then")
            }) {
                self.expect(&["."])?;
            } else {
                field = self.path()?;
                optional_at = self.eat("?").then(|| (field.len() - 1) as u8);
                if optional_at.is_some() && self.0.starts_with('.') {
                    field.extend(self.path()?);
                    if field.len() > 12 {
                        return None;
                    }
                }
            }
            if self.0.starts_with(['=', '!']) {
                let mut test = self.comparison(field)?;
                test.optional_at = optional_at;
                return Some(test);
            }
            Check::Truthy
        };
        Some(Test {
            field,
            optional_at,
            positive: true,
            check,
        })
    }

    fn branch_guards(&mut self) -> Option<Vec<Test>> {
        let mut simple = Parser(self.0);
        let mut guards = Vec::new();
        while let Some(guard) = simple.guard() {
            guards.push(guard);
            if simple.eat("then") {
                *self = simple;
                return Some(guards);
            }
            if guards.len() == 8 || !simple.eat("and") {
                break;
            }
        }
        let group = self.bounded_predicate("then")?;
        Some(vec![Test {
            field: Vec::new(),
            optional_at: None,
            positive: true,
            check: Check::Group(group),
        }])
    }

    // The list is part of the program. Compile each pair to a guarded write
    // on the very same path, in order, without a runtime variable store.
    fn reduce_paths(&mut self) -> Option<Update> {
        self.expect(&["("])?;
        if self.0.starts_with('"') {
            return self.reduce_keys();
        }
        let mut steps = Vec::new();
        loop {
            if steps.len() == 8 {
                return None;
            }
            self.expect(&["["])?;
            let Value::Array(keys) = self.literal()? else {
                return None;
            };
            if !(1..=12).contains(&keys.len()) {
                return None;
            }
            let path = keys
                .into_iter()
                .map(|key| match key {
                    Value::String(key) if key.len() <= 256 => Some(key),
                    _ => None,
                })
                .collect::<Option<Path>>()?;
            self.expect(&[","])?;
            let before = self.0.len();
            let value = self.literal()?;
            let write = Update::Literal(value, before - self.0.len());
            self.expect(&["]"])?;
            let test = Test {
                field: path.clone(),
                optional_at: None,
                positive: true,
                check: Check::Truthy,
            };
            steps.push(Update::Branches(vec![(
                vec![test],
                Update::At(path, Box::new(write), false),
            )]));
            if !self.eat(",") {
                break;
            }
        }
        self.expect(&[")", "as", "[", "$"])?;
        let key = self.identifier()?;
        self.expect(&[",", "$"])?;
        let value = self.identifier()?;
        if key == value {
            return None;
        }
        self.expect(&["]", "(", ".", ";", "if", "getpath", "(", "$"])?;
        if self.identifier()? != key {
            return None;
        }
        self.expect(&[")", "then", "setpath", "(", "$"])?;
        if self.identifier()? != key {
            return None;
        }
        self.expect(&[";", "$"])?;
        if self.identifier()? != value {
            return None;
        }
        self.expect(&[")"])?;
        self.identity_else()?;
        self.expect(&[")"])?;
        Some(Update::Sequence(steps))
    }

    // A finite list of literal keys can only write to one fixed parent. The
    // right side cannot depend on a previous iteration or another variable.
    fn reduce_keys(&mut self) -> Option<Update> {
        let mut keys = Vec::new();
        loop {
            let Value::String(key) = self.literal()? else {
                return None;
            };
            if keys.len() == 8 || key.len() > 256 {
                return None;
            }
            keys.push(key);
            if !self.eat(",") {
                break;
            }
        }
        self.expect(&[")", "as", "$"])?;
        let name = self.identifier()?;
        self.expect(&["(", ".", ";"])?;
        let parent = self.path()?;
        self.expect(&["[", "$"])?;
        if parent.len() >= 12 || self.identifier()? != name {
            return None;
        }
        self.expect(&["]", "="])?;
        let before = self.0.len();
        let value = self.literal()?;
        let size = before - self.0.len();
        self.expect(&[")"])?;
        let cost = keys.iter().map(|k| 1 + k.len().div_ceil(8) + size).sum();
        let write = Update::SetKeys(keys, value, cost);
        Some(Update::At(parent, Box::new(write), false))
    }

    // Only parse a pipeline inside an explicit group or branch. A following
    // top-level pipe must still see the original root as its input.
    fn pipeline(&mut self, depth: usize) -> Option<Update> {
        let first = self.update(depth)?;
        if !self.eat("|") {
            return Some(first);
        }
        let mut items = vec![first];
        loop {
            if items.len() == 8 {
                return None;
            }
            items.push(self.update(depth)?);
            if !self.eat("|") {
                return Some(Update::Sequence(items));
            }
        }
    }

    pub(super) fn update(&mut self, depth: usize) -> Option<Update> {
        if depth > MAX_DEPTH {
            return None;
        }
        if self.eat("reduce") {
            return self.reduce_paths();
        }
        if self.eat("null") {
            return Some(Update::Literal(Value::Null, 4));
        }
        if self.eat("(") {
            if self.eat("fromjson") {
                self.expect(&["|"])?;
                let path = self.path()?;
                self.expect(&["="])?;
                let Value::Bool(value) = self.literal()? else {
                    return None;
                };
                self.expect(&["|", "tojson", ")"])?;
                return Some(Update::EmbeddedBool(path, value));
            }
            let inner = self.pipeline(depth + 1)?;
            self.expect(&[")"])?;
            return Some(inner);
        }
        if self.eat("if") {
            if self.0.starts_with(".[0]") {
                self.expect(&[".[0]"])?;
                let field = self.path()?;
                let test = self.comparison(field)?;
                self.expect(&["then", ".[1:]", "else", ".", "end"])?;
                return Some(Update::DropFirst([vec![test]]));
            }
            let mut branches = Vec::new();
            loop {
                if branches.len() == 8 {
                    return None;
                }
                let guards = self.branch_guards()?;
                branches.push((guards, self.pipeline(depth + 1)?));
                if !self.eat("elif") {
                    break;
                }
            }
            if self.eat("else") && !self.eat(".") {
                let fallback = if self.eat("[") {
                    self.expect(&["]"])?;
                    Update::Literal(Value::Array(Vec::new()), 2)
                } else {
                    self.projection(&[])?
                };
                // An empty conjunction always succeeds, after all elifs.
                branches.push((Vec::new(), fallback));
            }
            self.expect(&["end"])?;
            return Some(Update::Branches(branches));
        }
        if self.eat("map") {
            self.expect(&["("])?;
            let mut drop = Parser(self.0);
            if drop.eat("if")
                && let Some(guards) = drop.branch_guards()
                && drop.expect(&["empty", "else", ".", "end", ")"]).is_some()
            {
                *self = drop;
                // Retain only explicit false. A condition with no output
                // omits the row just as `then empty` does.
                let test = Test {
                    field: Vec::new(),
                    optional_at: None,
                    positive: false,
                    check: Check::Group(vec![guards]),
                };
                return Some(Update::Select(vec![vec![test]], false));
            }
            let inner = if self.0.starts_with("select") {
                let mut child = Parser(self.0);
                let select = if let Some(filter) = child.child_selection() {
                    *self = child;
                    Update::Collection(filter)
                } else {
                    Update::Select(self.map_selection()?, false)
                };
                if self.eat("|") {
                    let item = self.pipeline(depth + 1)?;
                    Update::Sequence(vec![select, Update::Map(Box::new(item), None)])
                } else {
                    select
                }
            } else {
                let mut item = self.update(depth + 1)?;
                let mut after = None;
                if self.eat("|") {
                    if self.0.starts_with("select") {
                        after = Some(Box::new(Update::Select(self.selection()?, false)));
                    } else {
                        item = Update::Sequence(vec![item, self.pipeline(depth + 1)?]);
                    }
                }
                Update::Map(Box::new(item), after)
            };
            self.expect(&[")"])?;
            return Some(inner);
        }
        if self.0.starts_with("with_entries") || self.0.starts_with("to_entries") {
            return Some(Update::Entries(self.entries()?));
        }
        if self.0.starts_with('{') {
            return self.projection(&[]);
        }
        if self.eat("del") {
            self.expect(&["("])?;
            let mut parent = self.path()?;
            if self.eat("?") {
                self.expect(&[")"])?;
                return Update::delete_path(parent, true);
            }
            let mut keys = HashSet::from([parent.pop()?]);
            while self.eat(",") {
                let mut path = self.path()?;
                let key = path.pop()?;
                if path != parent || keys.len() == 64 || !keys.insert(key) {
                    return None;
                }
            }
            self.expect(&[")"])?;
            let delete = Update::Delete(keys);
            return Some(if parent.is_empty() {
                delete
            } else {
                Update::Existing(parent, Box::new(delete))
            });
        }
        if self
            .0
            .strip_prefix('.')
            .is_some_and(|rest| rest.trim_start().starts_with('+'))
        {
            self.expect(&[".", "+"])?;
            let before = self.0.len();
            let Value::Object(fields) = self.literal()? else {
                return None;
            };
            if fields.is_empty() || fields.len() > 64 {
                return None;
            }
            return Some(Update::Merge(fields, before - self.0.len()));
        }
        if self.0.starts_with('.') {
            let path = self.path()?;
            if let Some(update) = self.self_assignment(&path) {
                return Some(update);
            }
            return self.update_path(path, depth);
        }
        self.expect(&["[", ".", "[", "0", "]", "]"])?;
        Some(Update::First)
    }
}
