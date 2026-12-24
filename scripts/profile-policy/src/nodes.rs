use super::{Value, group, label_text};
use std::collections::{BTreeMap, BTreeSet};

fn flag_at(text: &str) -> Option<&str> {
    let mut start = None;
    for (index, ch) in text.char_indices() {
        if ('🇦'..='🇿').contains(&ch) {
            if let Some(first) = start {
                return Some(&text[first..index + ch.len_utf8()]);
            }
            start = Some(index);
        } else {
            start = None;
        }
    }
    None
}

pub(super) fn flagged(name: &str, categories: &[Value], matched: &[usize]) -> Option<String> {
    let explicit = flag_at(name);
    let inferred = || {
        matched.iter().find_map(|&index| {
            categories[index]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .find_map(flag_at)
        })
    };
    let Some(flag) = explicit.or_else(inferred) else {
        return Some(name.to_owned());
    };
    let label = label_text(&name.replacen(flag, "", 1));
    if label.is_empty() {
        return Some(flag.into());
    }
    Some(format!("{flag} {label}"))
}

/// Expand dialer-proxy references into static Corduit relays. Leave the public
/// label on the group and use a distinct leaf for the final handshake. Never
/// turn a missing intermediary into a direct connection to the exit node.
pub(super) fn chains(
    nodes: &mut [Value],
    aliases: &BTreeMap<String, String>,
    groups: &mut Vec<Value>,
) -> Option<()> {
    let mut parents = BTreeMap::new();
    let mut leaves = BTreeMap::new();
    let mut reserved: BTreeSet<String> = nodes
        .iter()
        .map(|n| n["name"].as_str().map(String::from))
        .collect::<Option<_>>()?;
    for (index, node) in nodes.iter_mut().enumerate() {
        let name = node["name"].as_str()?.to_owned();
        let map = node.as_object_mut()?;
        let leaf = if let Some(parent) = map.remove("dialer-proxy") {
            let reference = label_text(parent.as_str()?);
            let target = aliases.get(&reference).cloned().unwrap_or(reference);
            parents.insert(name.clone(), target);
            let private = format!("链路节点 {}", index + 1);
            if !reserved.insert(private.clone()) {
                return None;
            }
            map.insert("name".into(), private.clone().into());
            private
        } else {
            name.clone()
        };
        leaves.insert(name, Value::String(leaf));
    }
    for name in parents.keys() {
        let mut path = Vec::new();
        let mut current = name;
        loop {
            let hop = leaves.get(current)?;
            if path.len() == 8 || path.contains(hop) {
                return None;
            }
            path.push(hop.clone());
            let Some(parent) = parents.get(current) else {
                break;
            };
            current = parent;
        }
        path.reverse();
        groups.push(group(name, "relay", &path));
    }
    Some(())
}
