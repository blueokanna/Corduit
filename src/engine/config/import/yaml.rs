//! Single-document YAML import. NextJson builds the tree before exposing any
//! tokens, so protect key identity and defer alias copies until after decoding.
mod guard;
mod scalar;

use super::{Error, Map, Result, Value, invalid};
use nextjson::formats::{Yaml, decode_with};
use std::collections::HashMap;

const MAX_DEPTH: usize = 48;
const MAX_EVENTS: usize = 524_288;

fn error(message: &str) -> Error {
    invalid("YAML", message)
}

fn malformed() -> Error {
    error("malformed or unsupported YAML")
}

fn depth_limit() -> Error {
    error("profile nesting exceeds 48 levels")
}

#[derive(Clone, Copy)]
enum Reference<'a> {
    Anchor(&'a str),
    Alias(&'a str),
}

struct Document<'a> {
    references: HashMap<usize, Reference<'a>>,
    anchors: HashMap<&'a str, Value>,
    index: usize,
    copy_budget: CopyBudget,
}

pub(super) fn decode(input: &str) -> Result<Value> {
    decode_with_limit(input, super::Config::MAX_PROFILE_BYTES)
}

pub(super) fn decode_with_limit(input: &str, limit: usize) -> Result<Value> {
    if input.len() > limit {
        return Err(invalid("$", "YAML document exceeds size limit"));
    }
    let guarded = guard::prepare(input.strip_prefix('\u{feff}').unwrap_or(input))?;
    let tree: Value = decode_with(guarded.yaml.as_bytes(), Yaml).map_err(|_| malformed())?;
    let mut doc = Document {
        references: guarded.references,
        anchors: HashMap::new(),
        index: 0,
        copy_budget: CopyBudget {
            nodes: MAX_EVENTS,
            bytes: limit,
        },
    };
    let value = doc.value(tree, 0)?;
    if doc.index != guarded.nodes || !doc.references.is_empty() {
        return Err(malformed());
    }
    Ok(value)
}

impl Document<'_> {
    fn value(&mut self, value: Value, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(depth_limit());
        }
        let reference = self.references.remove(&self.index);
        self.index += 1;
        if let Some(Reference::Alias(name)) = reference {
            if !value.is_null() {
                return Err(malformed());
            }
            let value = self
                .anchors
                .get(name)
                .ok_or_else(|| error("unknown or recursive alias"))?;
            return self.copy_budget.copy(value, depth);
        }
        let value = match value {
            Value::Object(map) => self.mapping(map, depth)?,
            Value::Array(mut items) => {
                for item in &mut items {
                    *item = self.value(std::mem::replace(item, Value::Null), depth + 1)?;
                }
                Value::Array(items)
            }
            scalar => scalar,
        };
        if let Some(Reference::Anchor(name)) = reference {
            let saved = self.copy_budget.copy(&value, depth)?;
            if self.anchors.insert(name, saved).is_some() {
                return Err(error("duplicate YAML anchor"));
            }
        }
        Ok(value)
    }

    fn mapping(&mut self, fields: Map, depth: usize) -> Result<Value> {
        let mut map = Map::with_capacity(fields.len());
        let mut defaults = None;
        for (key, value) in fields {
            // Map preserves insertion order. Check the source ordinal before
            // associating any references with this value, then discard it.
            let (index, key) = key.split_once(' ').ok_or_else(malformed)?;
            if index.parse::<usize>().ok() != Some(self.index) || key.is_empty() {
                return Err(malformed());
            }
            if map.contains_key(key) || (key == "<<" && defaults.is_some()) {
                return Err(error("duplicate mapping key"));
            }
            if key == "<<" {
                if !matches!(self.references.get(&self.index), Some(Reference::Alias(_))) {
                    return Err(error("merge requires a mapping alias"));
                }
                let Value::Object(fields) = self.value(value, depth + 1)? else {
                    return Err(error("merge requires a mapping alias"));
                };
                defaults = Some(fields);
            } else {
                map.insert(key.to_owned(), self.value(value, depth + 1)?);
            }
        }
        if let Some(fields) = defaults {
            for (key, value) in fields {
                if !map.contains_key(&key) {
                    map.insert(key, value);
                }
            }
        }
        Ok(Value::Object(map))
    }
}

// Charge every retained anchor and alias before cloning. A short alias chain
// can otherwise exceed the parser's input, event and nesting limits.
struct CopyBudget {
    nodes: usize,
    bytes: usize,
}

impl CopyBudget {
    fn copy(&mut self, value: &Value, depth: usize) -> Result<Value> {
        if !self.charge(value, depth) {
            return Err(error("YAML expansion exceeds nesting or size limits"));
        }
        Ok(value.clone())
    }

    fn charge(&mut self, value: &Value, depth: usize) -> bool {
        if depth > MAX_DEPTH || self.nodes == 0 {
            return false;
        }
        self.nodes -= 1;
        match value {
            Value::Array(items) => items.iter().all(|item| self.charge(item, depth + 1)),
            Value::Object(map) => map
                .iter()
                .all(|(key, item)| self.spend(key.len()) && self.charge(item, depth + 1)),
            Value::String(text) => self.spend(text.len()),
            _ => true,
        }
    }

    fn spend(&mut self, bytes: usize) -> bool {
        let Some(left) = self.bytes.checked_sub(bytes) else {
            return false;
        };
        self.bytes = left;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::Config;

    #[test]
    fn duplicate_checks_use_decoded_keys_in_each_mapping() {
        for input in [
            "payload: []\n\"pay\\u006coad\": []",
            "- name: a\n  'name': b",
            r#"{x: [{name: a, "n\x61me": b}]}"#,
            r#"{'a''b': 1, "a'b": 2}"#,
            r##"{"a\"#:,": 1, 'a"#:,': 2}"##,
            r#"{"\U0001F642": 1, "\ud83d\ude42": 2}"#,
            "x: &a {k: 1}\ny: {<<: *a, \"\\u003c<\": *a}",
        ] {
            let err = super::decode(input).unwrap_err().to_string();
            assert!(err.contains("duplicate"), "{input}: {err}");
        }
        let doc = super::decode(r#"[{01: a, 1: b, "\\u0031": c}, {1: d}]"#).unwrap();
        assert_eq!(doc[0]["01"].as_str(), Some("a"));
        assert_eq!(doc[0]["1"].as_str(), Some("b"));
        assert_eq!(doc[0][r"\u0031"].as_str(), Some("c"));
        assert_eq!(doc[1]["1"].as_str(), Some("d"));
    }

    #[test]
    fn flow_and_block_references_are_ordered_and_merges_are_shallow() {
        let doc = super::decode(
            r#"
base: &base # anchor on a block
  name: first
  nested: {a: 1, b: 2}
  pin: &pin '0012'
items:
- &second {name: second, <<: *base, nested: {b: 3}}
- <<: *second
  name: third
- [ &pair [*pin, '*pin'], *pair, '&pin', ]
last: *second
"#,
        )
        .unwrap();
        let items = &doc["items"];
        assert_eq!(items[0]["name"].as_str(), Some("second"));
        assert_eq!(items[1]["name"].as_str(), Some("third"));
        assert_eq!(items[1]["nested"].as_object().unwrap().len(), 1);
        assert_eq!(items[1]["nested"]["b"].as_i64(), Some(3));
        assert_eq!(items[1]["pin"].as_str(), Some("0012"));
        assert_eq!(items[2][0], items[2][1]);
        assert_eq!(items[2][1][1].as_str(), Some("*pin"));
        assert_eq!(items[2][2].as_str(), Some("&pin"));
        assert_eq!(doc["last"], items[0]);
        for input in [
            "[&a 1, &a 2]",
            "[*later, &later 1]",
            "&a {x: *a}",
            "&a [ &b [*a] ]",
            "x: &a 1\ny: &b *a",
            "x: &a []\ny: {<<: *a}",
            "{<<: {a: b}}",
            "x: &a {}\ny: {<<: [*a]}",
            "x: &a {}\ny: {<<: '*a'}",
            "&key name: x",
        ] {
            assert!(super::decode(input).is_err(), "{input}");
        }
    }

    #[test]
    fn scalar_content_survives_syntax_like_text_and_native_flow_export() {
        let input = r#"--- # comment
values: ["\" # , ] : \\ \x41\u0042\U0001F642\b", # ignore [
         'it''s # {a: 1}', https://host/path#fragment, 1e3, 1.00, 'true', "0009", ]
plain: don't # ignore ' and ,
block: |-
  ---
  # password: &a [*a]
  ...
fold: >-
  alpha
  beta
... # end
"#;
        let doc = super::decode(&format!("\u{feff}{}", input.replace('\n', "\r\n"))).unwrap();
        let values = doc["values"].as_array().unwrap();
        assert_eq!(values.len(), 7);
        for (value, text) in values.iter().zip([
            "\" # , ] : \\ AB🙂\x08",
            "it's # {a: 1}",
            "https://host/path#fragment",
            "1e3",
            "1.00",
            "true",
            "0009",
        ]) {
            assert_eq!(value.as_str(), Some(text));
        }
        assert_eq!(doc["plain"].as_str(), Some("don't"));
        assert_eq!(doc["block"].as_str(), Some("---\n# password: &a [*a]\n..."));
        assert_eq!(doc["fold"].as_str(), Some("alpha beta"));
        let profile = Config::import_yaml(
            r#"proxies:
  - {name: t, type: trojan, server: node.test, port: 443, password: '0009'}
rules: ['MATCH,t']"#,
        )
        .unwrap();
        let again = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
        assert_eq!(
            again.config.outbounds[0].options["password"].as_str(),
            Some("0009")
        );
    }

    #[test]
    fn markers_comments_and_block_endings_do_not_change_values() {
        for (source, expected) in [
            ("v: |\n  secret", "secret"),
            ("v: |\n  secret\n", "secret\n"),
            ("v: |+\n  secret\n  ", "secret\n"),
            ("v: |+\n\n\n", "\n\n"),
            ("v: |2-\n    secret  \n", "  secret  "),
            ("--- {v: # comment\n  '--- content'}\n...", "--- content"),
        ] {
            assert_eq!(super::decode(source).unwrap()["v"].as_str(), Some(expected));
        }
        assert_eq!(
            super::decode("---token").unwrap().as_str(),
            Some("---token")
        );
    }

    #[test]
    fn rejects_malformed_syntax_before_values_can_be_ignored_or_reinterpreted() {
        for input in [
            "",
            "# only a comment",
            "--- secret: ignored\nport: 80",
            "---\n---\n{}",
            "{}\n...\n---\n{}",
            "{}\n... secret",
            "{} trailing",
            "x: !!str secret",
            "{x: !str secret}",
            "a: 'secret",
            "a: 'a' secret",
            "a: \"secret\"#not-separated",
            r#"a: "\q""#,
            r#"a: "\uD800""#,
            r#"a: "\uD800\u1234""#,
            r#"a: "\U00110000""#,
            "a: [secret,, x]",
            "a: [secret}",
            "a: {key}",
            "a: {key:[]}",
            "a: |\n    \n  secret",
            "a: {x: 1 y: 2}",
            "a: [a: secret]",
            "a: [\"secret\" \"more\"]",
            "a: b: c",
            "a: {[]: secret}",
            "'': secret",
            "? key\n: value",
            "x: |00\n  secret",
            "x: |\n   first\n  secret",
            "x: 18446744073709551616",
            "x:\n\tkey: secret",
            "- one: value\n   two: secret",
            "x: [\n---\nsecret]",
        ] {
            let err = super::decode(input).expect_err(input).to_string();
            assert!(!err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn source_and_expansion_have_separate_limits() {
        let raw = "[&a {abcdefghij: 123}, *a, *a, *a]";
        assert!(super::decode_with_limit(raw, 40).is_ok());
        assert!(
            super::decode_with_limit(raw, 39)
                .unwrap_err()
                .to_string()
                .contains("expansion")
        );
        assert!(super::decode_with_limit("\u{feff}[]", 4).is_err());
        let nested = |depth| format!("a:\n  - b: {}1{}", "[".repeat(depth), "]".repeat(depth));
        assert!(super::decode(&nested(45)).is_ok());
        assert!(
            super::decode(&nested(46))
                .unwrap_err()
                .to_string()
                .contains("nesting")
        );
        let block = |depth: usize| {
            (0..depth)
                .map(|i| format!("{}k:\n", " ".repeat(i)))
                .collect::<String>()
        };
        assert!(super::decode(&block(48)).is_ok());
        assert!(super::decode(&block(49)).is_err());
        let events = format!("[{}]", "0,".repeat(super::MAX_EVENTS - 5));
        assert!(
            super::decode(&events)
                .unwrap_err()
                .to_string()
                .contains("events")
        );
        let nodes = format!("[&a [{}], {}]", "0,".repeat(1024), "*a,".repeat(511));
        assert!(
            super::decode(&nodes)
                .unwrap_err()
                .to_string()
                .contains("expansion")
        );
    }

    #[test]
    fn imports_clash_yaml_with_dual_stack_transport_and_custom_rules() {
        let profile = Config::import_yaml(
            r#"
mixed-port: 17890
proxies:
  - name: edge
    type: vless
    server: '2001:db8::1'
    port: 443
    uuid: 550e8400-e29b-41d4-a716-446655440000
    network: xhttp
    xhttp-opts: {mode: stream-up, path: /bridge, headers: {X-Code: '0012'}}
proxy-groups:
  - {name: auto, type: load-balance, strategy: smart, proxies: [edge]}
rules:
  - IP-CIDR6,2001:db8:abcd::/48,auto,no-resolve
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let yaml = profile.to_yaml().unwrap();
        let config = Config::import_yaml(&yaml).unwrap().config;
        assert_eq!(
            config.outbounds[0].options["xhttp-opts"]["headers"]["X-Code"].as_str(),
            Some("0012")
        );
        assert_eq!(config.rules[0].outbound, "auto");
        assert!(config.rules[0].no_resolve);
    }

    #[test]
    fn templates_expand_before_transport_validation_and_preserve_rule_order() {
        let raw = r#"
proxies:
  - &node {name: first, type: trojan, server: a.test, port: 443, password: '001', network: grpc, grpcSettings: {serviceName: edge}}
  - {name: second, <<: *node, server: b.test}
proxy-groups:
  - {name: best, type: smart, proxies: [first, second]}
rules:
  - 'AND,((DOMAIN-REGEX,^[a-z]{1,3}[)]?\.test$),(NETWORK,tcp)),best'
  - MATCH,REJECT
"#;
        let imported = Config::import_yaml(raw).unwrap();
        let nodes = &imported.config.outbounds;
        assert_eq!(nodes[1].server.as_deref(), Some("b.test"));
        assert_eq!(
            nodes[1].options["grpc-opts"]["serviceName"].as_str(),
            Some("edge")
        );
        assert_eq!(nodes[2].options["strategy"].as_str(), Some("smart"));
        assert_eq!(imported.config.rules[0].outbound, "best");
        assert_eq!(imported.config.rules[1].outbound, "REJECT");
        for invalid in [
            raw.replace("b.test", "b.test, network: ws"),
            raw.replace("type: smart", "type: smart, strategy: round-robin"),
            raw.replace("<<: *node", "<<: *node, <<: *node"),
        ] {
            assert!(Config::import_yaml(&invalid).is_err());
        }
    }

    #[test]
    fn alias_expansion_charges_cloned_bytes_and_depth() {
        let large = "a".repeat(64 * 1024);
        let raw = format!("data: [&s '{large}', {}]", "*s,".repeat(260));
        assert!(
            super::decode(&raw)
                .unwrap_err()
                .to_string()
                .contains("expansion")
        );
        let raw = format!("a: &a [[[ok]]]\nb: {}*a{}", "[".repeat(46), "]".repeat(46));
        assert!(
            super::decode(&raw)
                .unwrap_err()
                .to_string()
                .contains("expansion")
        );
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_yaml_without_exposing_values() {
        for raw in [
            "proxies: []\n'proxies': [secret]",
            "rules: [secret]\n---\nrules: []",
            "proxies: &secret [*secret]",
            "rules: !secret []",
            "proxies: [{<<: {name: secret}}]",
            "proxies: [{password: secret, type: unsupported}]",
            "rules: ['MATCH,secret']",
            "rules: [secret",
        ] {
            let err = Config::import_yaml(raw).unwrap_err().to_string();
            assert!(!err.contains("secret"), "{err}");
        }
        let deep = format!("rules: {}{}", "[".repeat(64), "]".repeat(64));
        assert!(
            Config::import_yaml(&deep)
                .unwrap_err()
                .to_string()
                .contains("nesting")
        );
    }
}
