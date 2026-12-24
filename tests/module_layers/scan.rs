use super::{
    Graph, layer,
    tokens::{Token, lex},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

fn at<'a>(tokens: &[Token<'a>], i: usize) -> &'a str {
    tokens.get(i).map_or("", |t| t.text)
}

// Only test code is unreachable in every production build. Keep unknown
// feature, target and user cfg values reachable on either side of a branch.
fn cfg(meta: &[Token<'_>]) -> Option<bool> {
    match (at(meta, 0), at(meta, 1)) {
        ("test" | "false", "") => Some(false),
        ("true", "") => Some(true),
        ("not", "(") => cfg(&meta[1].inner).map(|v| !v),
        (op @ ("any" | "all"), "(") => {
            let all = op == "all";
            let mut result = Some(all);
            for item in meta[1]
                .inner
                .split(|t| t.text == ",")
                .filter(|s| !s.is_empty())
            {
                match cfg(item) {
                    Some(v) if v != all => return Some(v),
                    None => result = None,
                    _ => (),
                }
            }
            result
        }
        _ => None,
    }
}

#[derive(Default)]
struct Attrs {
    excluded: bool,
    exported: bool,
    fixed: bool,
    paths: Vec<PathBuf>,
}

impl Attrs {
    fn apply(&mut self, meta: &[Token<'_>], definite: bool) {
        match (at(meta, 0), at(meta, 1)) {
            ("test", "") if definite => self.excluded = true,
            ("macro_export", _) => self.exported = true,
            ("cfg", "(") if definite => self.excluded |= cfg(&meta[1].inner) == Some(false),
            ("cfg_attr", "(") => {
                let mut args = meta[1].inner.split(|t| t.text == ",");
                let active = args.next().and_then(cfg);
                if active != Some(false) {
                    for arg in args {
                        self.apply(arg, definite && active == Some(true));
                    }
                }
            }
            ("path", "=") => {
                let raw = at(meta, 2);
                let start = raw.find('"').expect("literal #[path]");
                let path = &raw[start + 1..raw.rfind('"').unwrap()];
                self.paths.push(if start == 0 {
                    PathBuf::from(path.replace("\\\\", "\\"))
                } else {
                    path.into()
                });
                self.fixed |= definite;
            }
            _ => (),
        }
    }
}

fn imports<'a>(
    tree: &'a [Token<'a>],
    path: &mut Vec<&'a Token<'a>>,
    f: &mut impl FnMut(&[&Token<'_>], Option<&Token<'_>>),
) {
    let saved = path.len();
    let mut tree = tree;
    while let Some((first, rest)) = tree.split_first() {
        match first.text {
            "{" => {
                for child in first.inner.split(|t| t.text == ",") {
                    imports(child, path, f);
                }
            }
            "*" => f(path, None),
            "::" => {
                tree = rest;
                continue;
            }
            _ => {
                if at(rest, 0) == "::" {
                    path.push(first);
                    tree = &rest[1..];
                    continue;
                }
                if first.text != "self" {
                    path.push(first);
                }
                let binding = if at(rest, 0) == "as" {
                    rest.get(1)
                } else {
                    path.last().copied()
                };
                f(path, binding);
            }
        }
        break;
    }
    path.truncate(saved);
}

#[derive(Clone, Default)]
struct Scope {
    roots: BTreeSet<String>,
    engine_aliases: BTreeSet<String>,
    locals: BTreeSet<String>,
}

struct Scan<'a> {
    graph: &'a mut Graph,
    source: &'a str,
    in_config: bool,
    depth: usize,
    file: &'a Path,
    dir: PathBuf,
    path_dir: PathBuf,
    scope: Scope,
}

impl Scan<'_> {
    fn root_prefix(&self, path: &[&Token<'_>]) -> Option<usize> {
        let first = path.first()?.name();
        if matches!(first, "crate" | "corduit") || self.scope.roots.contains(first) {
            return Some(1);
        }
        let parents = path.iter().take_while(|t| t.text == "super").count();
        let offset = parents + usize::from(first == "self");
        if offset == 0 {
            return None;
        }
        if path
            .get(offset)
            .is_some_and(|t| self.scope.roots.contains(t.name()))
        {
            return Some(offset + 1);
        }
        (parents == self.depth).then_some(offset)
    }

    fn engine_prefix(&self, path: &[&Token<'_>]) -> Option<usize> {
        if let Some(n) = self.root_prefix(path) {
            return path
                .get(n)
                .is_some_and(|t| t.name() == "engine")
                .then_some(n + 1);
        }
        let parents = path.iter().take_while(|t| t.text == "super").count();
        if parents + 1 == self.depth {
            return Some(parents);
        }
        let offset = parents + usize::from(path.first()?.text == "self");
        let name = path.get(offset)?.name();
        (self.scope.engine_aliases.contains(name)
            || (name == "engine" && !self.scope.locals.contains(name)))
        .then_some(offset + 1)
    }

    fn reference(
        &mut self,
        path: &[&Token<'_>],
        absolute: bool,
        glob: bool,
        binding: Option<&Token<'_>>,
    ) {
        let Some(&first) = path.first() else { return };
        if self.in_config
            && let Some(n) = self.engine_prefix(path)
            && let Some(target) = path.get(n)
            && matches!(target.name(), "inbound" | "outbound" | "routing" | "script")
        {
            self.graph.errors.push(format!(
                "{}:{}: engine::config -> engine::{} (keep validation independent of runtime services)",
                self.file.display(),
                target.line,
                target.name()
            ));
        }
        let head = if let Some(n) = self.root_prefix(path) {
            match path.get(n) {
                Some(&id) => id,
                None if glob => first,
                None => return,
            }
        } else {
            if layer(first.name()).is_none()
                || (self.depth != 0 && !absolute && self.scope.locals.contains(first.name()))
            {
                return;
            }
            first
        };
        if self.depth == 0 {
            if let Some(alias) = binding {
                self.graph.export(alias.name().into(), head.name());
            }
        } else {
            self.graph.references.insert((
                self.source.into(),
                head.name().into(),
                self.file.to_owned(),
                head.line,
            ));
        }
    }

    fn module(&mut self, id: &Token<'_>, body: &Token<'_>, attrs: Attrs) {
        let name = id.name();
        let conditional = !attrs.paths.is_empty();
        for path in attrs
            .paths
            .into_iter()
            .map(Some)
            .chain((!attrs.fixed).then_some(None))
        {
            let mut child = Scan {
                source: if self.depth == 0 { name } else { self.source },
                in_config: self.in_config
                    || (self.depth == 1 && self.source == "engine" && name == "config"),
                graph: self.graph,
                depth: self.depth + 1,
                file: self.file,
                dir: self.dir.join(name),
                path_dir: self.dir.clone(),
                scope: Scope {
                    roots: self.scope.roots.clone(),
                    ..Default::default()
                },
            };
            if body.text == "{" {
                if let Some(path) = path {
                    child.dir = self.dir.join(path);
                }
                child.path_dir = child.dir.clone();
                child.items(&body.inner);
                continue;
            }
            let file = if let Some(path) = path {
                let file = self.path_dir.join(path);
                child.dir = file.parent().unwrap().to_owned();
                file
            } else {
                let flat = child.dir.with_extension("rs");
                let index = child.dir.join("mod.rs");
                if conditional && !flat.is_file() && !index.is_file() {
                    continue;
                }
                if index.is_file() { index } else { flat }
            };
            if !file.is_file() {
                child.graph.errors.push(format!(
                    "{}:{}: cannot find module `{name}` at {}",
                    self.file.display(),
                    id.line,
                    file.display()
                ));
                continue;
            }
            assert!(child.depth < 128, "recursive module at {}", file.display());
            child.file = &file;
            child.path_dir = file.parent().unwrap().to_owned();
            let text =
                fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            child.items(&lex(&text));
        }
    }

    fn items(&mut self, tokens: &[Token<'_>]) {
        if self.depth == 1 {
            self.graph.export(self.source.into(), self.source);
            if layer(self.source).is_none() {
                self.graph.errors.push(format!(
                    "{}: add `{}` and its direct dependencies to LAYERS",
                    self.file.display(),
                    self.source
                ));
            }
        }
        self.block(tokens);
    }

    fn block(&mut self, tokens: &[Token<'_>]) {
        // Bind aliases before following paths in this lexical scope, even when
        // their imports follow a use site in the same block.
        let binds = tokens
            .iter()
            .any(|t| matches!(t.text, "mod" | "use" | "extern"));
        let saved = binds.then(|| self.scope.clone());
        if binds {
            self.walk(tokens, true);
        }
        self.walk(tokens, false);
        if let Some(scope) = saved {
            self.scope = scope;
        }
    }

    fn walk(&mut self, tokens: &[Token<'_>], bind: bool) {
        let mut i = 0;
        while i < tokens.len() {
            let mut attrs = Attrs::default();
            while at(tokens, i) == "#" {
                let inner = at(tokens, i + 1) == "!";
                let j = i + 1 + usize::from(inner);
                if at(tokens, j) != "[" {
                    break;
                }
                attrs.apply(&tokens[j].inner, true);
                if inner && attrs.excluded {
                    return;
                }
                i = j + 1;
            }
            if attrs.excluded {
                // Groups are single tokens. Skip the complete item, statement,
                // field or arm, including its signature and nested blocks.
                let comma = !matches!(
                    at(tokens, i),
                    "pub"
                        | "use"
                        | "fn"
                        | "impl"
                        | "type"
                        | "struct"
                        | "enum"
                        | "trait"
                        | "async"
                        | "unsafe"
                );
                while i < tokens.len() {
                    let text = tokens[i].text;
                    i += 1;
                    if matches!(text, ";" | "{") || (comma && text == ",") {
                        break;
                    }
                }
                continue;
            }
            if at(tokens, i) == "pub" {
                i += if at(tokens, i + 1) == "(" { 2 } else { 1 };
            }
            let Some(token) = tokens.get(i) else { break };
            match token.text {
                "mod" if matches!(at(tokens, i + 2), ";" | "{") => {
                    if bind {
                        self.scope.locals.insert(tokens[i + 1].name().into());
                    } else {
                        self.module(&tokens[i + 1], &tokens[i + 2], attrs);
                    }
                    i += 3;
                }
                "extern"
                    if at(tokens, i + 1) == "crate"
                        && at(tokens, i + 2) == "self"
                        && at(tokens, i + 3) == "as" =>
                {
                    if bind {
                        self.scope.roots.insert(tokens[i + 4].name().into());
                    }
                    i += 5;
                }
                "use" if at(tokens, i + 1) != "<" => {
                    let start = i + 1;
                    i = start;
                    while i < tokens.len() && at(tokens, i) != ";" {
                        i += 1;
                    }
                    imports(&tokens[start..i], &mut Vec::new(), &mut |path, binding| {
                        if !bind {
                            self.reference(
                                path,
                                at(tokens, start) == "::",
                                binding.is_none(),
                                binding,
                            );
                        } else if let Some(id) = binding {
                            if self.root_prefix(path) == Some(path.len()) {
                                self.scope.roots.insert(id.name().into());
                            } else {
                                if self.in_config && self.engine_prefix(path) == Some(path.len()) {
                                    self.scope.engine_aliases.insert(id.name().into());
                                }
                                self.scope.locals.insert(id.name().into());
                            }
                        }
                    });
                }
                _ if bind => i += 1,
                "macro_rules" if attrs.exported && at(tokens, i + 1) == "!" => {
                    self.graph.export(tokens[i + 2].name().into(), self.source);
                    i += 3;
                }
                "stringify" if at(tokens, i + 1) == "!" => i += 3,
                _ if token.ident() && at(tokens, i + 1) == "::" => {
                    let absolute = i > 0 && at(tokens, i - 1) == "::";
                    let mut path = vec![token];
                    i += 1;
                    while at(tokens, i) == "::" && tokens.get(i + 1).is_some_and(Token::ident) {
                        path.push(&tokens[i + 1]);
                        i += 2;
                    }
                    if path.len() > 1 {
                        self.reference(&path, absolute, false, None);
                    }
                }
                _ => {
                    if !token.inner.is_empty() {
                        self.block(&token.inner);
                    }
                    i += 1;
                }
            }
        }
    }
}

pub(super) fn scan(file: &Path, source: &str) -> Graph {
    let mut graph = Graph::default();
    let dir = file.parent().unwrap().to_owned();
    Scan {
        graph: &mut graph,
        source: "<root>",
        in_config: false,
        depth: 0,
        file,
        path_dir: dir.clone(),
        dir,
        scope: Scope::default(),
    }
    .items(&lex(source));
    graph
}
