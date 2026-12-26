//! Compile-time policy for a Clash proxy subscription. Endpoint DNS from
//! the subscription requires an explicit choice by the module author.
mod dns;
mod nodes;
use nextjson::{Map, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;

const POLICY: &[u8] = include_bytes!("../policy.json");
const LIMIT: usize = 16 << 20;

thread_local! {
    static DOCUMENT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: u32) -> u32 {
    DOCUMENT.with_borrow_mut(|bytes| {
        if len as usize > LIMIT {
            return u32::MAX;
        }
        bytes.resize(len as usize, 0);
        bytes.as_mut_ptr() as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn transform(ptr: u32, len: u32) -> u64 {
    DOCUMENT.with_borrow_mut(|bytes| {
        if bytes.as_ptr() as u32 != ptr || bytes.len() != len as usize {
            return 0;
        }
        let Some(output) = rewrite(bytes) else {
            return 0;
        };
        *bytes = output;
        ((bytes.as_ptr() as u32 as u64) << 32) | bytes.len() as u64
    })
}

fn group(name: &str, kind: &str, members: &[Value]) -> Value {
    let mut g = Map::new();
    let icon = match (kind, name) {
        ("smart", _) => "material:auto_awesome",
        ("url-test", _) => "material:speed",
        ("relay", _) => "material:route",
        (_, "手动选择") => "material:touch_app",
        (_, "自建节点") => "material:dns",
        (_, "AdBlock") => "material:shield",
        (_, "GitHub") => "material:code",
        (_, "AI") => "material:psychology",
        (_, "YouTube" | "TikTok" | "Netflix" | "Disney+") => "material:movie",
        (_, "Steam") => "material:sports_esports",
        (_, "Telegram" | "Discord") => "material:chat",
        (_, "家宽") => "material:home",
        _ => "material:public",
    };
    g.insert("icon".into(), icon.into());
    g.insert("name".into(), name.into());
    g.insert("type".into(), kind.into());
    g.insert("proxies".into(), Value::Array(members.to_vec()));
    Value::Object(g)
}

struct Term {
    text: String,
    word: bool,
    category: usize,
}

/// Build the search index once per document. Matching a label only visits
/// terms starting with a byte in that label. Short country codes need word
/// boundaries so that, for instance, 'US' does not match 'Australia'.
struct Classifier {
    terms: [Vec<Term>; 256],
    excluded: Vec<bool>,
}

impl Classifier {
    fn new(policy: &Value, categories: &[Value]) -> Option<Self> {
        let mut terms: [Vec<Term>; 256] = std::array::from_fn(|_| Vec::new());
        let mut excluded = Vec::with_capacity(categories.len());
        let skip = policy["exclude-groups"].as_array()?;
        let mut add = |term: &Value, category| {
            let text = term.as_str()?.to_ascii_lowercase();
            let word =
                (2..=3).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphabetic());
            let first = *text.as_bytes().first()?;
            terms[first as usize].push(Term {
                text,
                word,
                category,
            });
            Some(())
        };
        for term in policy["exclude"].as_array()? {
            add(term, categories.len())?;
        }
        for (index, spec) in categories.iter().enumerate() {
            let (name, aliases) = spec.as_array()?.split_first()?;
            excluded.push(skip.contains(name));
            for term in aliases {
                add(term, index)?;
            }
        }
        Some(Self { terms, excluded })
    }

    fn classify(&self, label: &str, local: bool, matched: &mut Vec<usize>) -> bool {
        let bytes = label.as_bytes();
        for (pos, &first) in bytes.iter().enumerate() {
            for term in &self.terms[first as usize] {
                if !bytes[pos..].starts_with(term.text.as_bytes()) {
                    continue;
                }
                if term.word
                    && ((pos > 0 && bytes[pos - 1].is_ascii_alphabetic())
                        || bytes
                            .get(pos + term.text.len())
                            .is_some_and(u8::is_ascii_alphabetic))
                {
                    continue;
                }
                if term.category == self.excluded.len() {
                    if !local {
                        return false;
                    }
                } else if !matched.contains(&term.category) {
                    matched.push(term.category);
                }
            }
        }
        local || !matched.iter().any(|&i| self.excluded[i])
    }
}

// Read a complete number on either side of a multiplier. In particular,
// `10.5x` must not accidentally enter the `0.5x` group.
fn rate(label: &str) -> Option<&'static str> {
    let number = |c: char| c.is_ascii_digit() || c == '.';
    for (i, sign) in label.match_indices(['x', '倍', '*', '×', '✕', '✖', '⨯', '⨉']) {
        let before = label[..i].trim_end();
        let after = label[i + sign.len()..].trim_start();
        let left = &before[before.trim_end_matches(number).len()..];
        let right = &after[..after.len() - after.trim_start_matches(number).len()];
        let token = if left.is_empty() { right } else { left };
        if let Ok(n) = token.parse::<f64>() {
            if n <= 0.5 {
                return Some("低倍率");
            }
            if n >= 2.0 {
                return Some("高倍率");
            }
        }
    }
    None
}

fn label_text(raw: &str) -> String {
    raw.chars().filter(|ch| !matches!(*ch, '\u{ad}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'))
        .collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ")
}

fn rule_set(providers: &mut Map, root: &str, file: &str, target: &str, ip: bool) -> Option<Value> {
    let folder = if ip { "geoip" } else { "geosite" };
    let name = format!("{folder}-{file}");
    let mut spec = Map::new();
    spec.insert("type".into(), "http".into());
    spec.insert(
        "behavior".into(),
        if ip { "ipcidr" } else { "domain" }.into(),
    );
    spec.insert("format".into(), "mrs".into());
    spec.insert("interval".into(), Value::from(86400u64));
    spec.insert(
        "url".into(),
        Value::String(format!("{root}{folder}/{file}.mrs")),
    );
    spec.insert(
        "path".into(),
        Value::String(format!("./ruleset/{name}.mrs")),
    );
    if providers
        .insert(name.clone(), Value::Object(spec))
        .is_some()
    {
        return None;
    }
    let suffix = if ip { ",no-resolve" } else { "" };
    Some(Value::String(format!("RULE-SET,{name},{target}{suffix}")))
}

fn services(policy: &Value, profile: &mut Value, selectors: &[Value]) -> Option<()> {
    let root = policy["rules-base"].as_str()?;
    let mut providers = Map::new();
    let mut priority = Vec::new();
    let mut domains = Vec::new();
    let mut addresses = Vec::new();
    let minimal = policy["minimal"].as_bool()?;
    domains.push(rule_set(&mut providers, root, "private", "DIRECT", true)?);
    for file in policy["direct-sites"].as_array()? {
        let target = if file.as_str()? == "private" {
            "DIRECT"
        } else {
            "直连"
        };
        domains.push(rule_set(
            &mut providers,
            root,
            file.as_str()?,
            target,
            false,
        )?);
    }
    let groups = profile
        .as_object_mut()?
        .get_mut("proxy-groups")?
        .as_array_mut()?;
    if policy["block-foreign-quic"].as_bool()? {
        domains.push(Value::from(
            "AND,((PROTOCOL,QUIC),(NOT,((OR,((RULE-SET,geosite-cn),(RULE-SET,geoip-cn)))))),REJECT",
        ));
        let _ = rule_set(&mut providers, root, "cn", "直连", false)?;
    }
    let services = if minimal {
        &[][..]
    } else {
        policy["services"].as_array()?.as_slice()
    };
    for service in services {
        let row = service.as_array()?;
        let group_name = row.first()?.as_str()?;
        let mut choices = vec![
            Value::from("默认代理"),
            Value::from("DIRECT"),
            Value::from("REJECT"),
        ];
        choices.extend_from_slice(selectors);
        if let Some(preferred) = row.get(3)
            && let Some(index) = choices.iter().position(|v| v == preferred)
        {
            choices[..=index].rotate_right(1);
        }
        groups.push(group(group_name, "select", &choices));
        let rules = if group_name == "AdBlock" {
            &mut priority
        } else {
            &mut domains
        };
        rules.push(rule_set(
            &mut providers,
            root,
            row.get(1)?.as_str()?,
            group_name,
            false,
        )?);
        if let Some(file) = row.get(2).and_then(Value::as_str).filter(|f| !f.is_empty()) {
            addresses.push(rule_set(&mut providers, root, file, group_name, true)?);
        }
    }
    domains.push(rule_set(
        &mut providers,
        root,
        "geolocation-!cn",
        "默认代理",
        false,
    )?);
    domains.push(rule_set(&mut providers, root, "cn", "直连", true)?);
    let doc = profile.as_object_mut()?;
    let rules = doc.get_mut("rules")?.as_array_mut()?;
    let fallback = rules.pop()?;
    priority.append(rules);
    *rules = priority;
    rules.extend(domains);
    rules.extend(addresses);
    rules.push(if minimal {
        Value::from("MATCH,默认代理")
    } else {
        fallback
    });

    let mut exceptions = [
        "geosite-private",
        "geosite-geolocation-cn",
        "geosite-cn",
        "geosite-googlefcm",
    ]
    .into_iter()
    .filter(|name| providers.contains_key(name))
    .map(|name| Value::String(format!("rule-set:{name}")))
    .peekable();
    if exceptions.peek().is_some() {
        if !doc.contains_key("dns") {
            doc.insert("dns".into(), Value::Object(Map::new()));
        }
        let dns = doc.get_mut("dns")?.as_object_mut()?;
        if !dns.contains_key("fake-ip-filter") {
            dns.insert("fake-ip-filter".into(), Value::Array(Vec::new()));
        }
        let filters = dns.get_mut("fake-ip-filter")?.as_array_mut()?;
        for entry in exceptions {
            if !filters.contains(&entry) {
                filters.push(entry);
            }
        }
    }
    doc.insert("rule-providers".into(), Value::Object(providers));
    Some(())
}

fn rewrite(bytes: &[u8]) -> Option<Vec<u8>> {
    rewrite_with(bytes, nextjson::from_slice(POLICY).ok()?)
}

fn rewrite_with(bytes: &[u8], mut policy: Value) -> Option<Vec<u8>> {
    let mut profile = policy.as_object_mut()?.remove("profile")?;
    let groups = profile
        .as_object_mut()?
        .get_mut("proxy-groups")?
        .as_array_mut()?;
    let mut input: Value = nextjson::from_slice(bytes).ok()?;
    let Value::Array(mut nodes) = input.as_object_mut()?.remove("proxies")? else {
        return None;
    };
    let source_count = nodes.len();
    nodes.extend_from_slice(policy["custom-proxies"].as_array()?);
    if nodes.len() > 10000 {
        return None;
    }
    let mut accepted = Vec::new();
    let mut aliases = BTreeMap::new();
    let mut custom = Vec::new();
    let mut other = Vec::new();
    let mut names = BTreeMap::<String, usize>::new();
    let mut all = Vec::new();
    let categories = policy["groups"].as_array()?;
    let classifier = Classifier::new(&policy, categories)?;
    let mut members = vec![Vec::new(); categories.len()];
    for (index, mut node) in nodes.into_iter().enumerate() {
        let local = index >= source_count;
        let ty = node
            .as_object()?
            .get("type")?
            .as_str()?
            .to_ascii_lowercase();
        if matches!(
            ty.as_str(),
            "direct" | "reject" | "rematch" | "dns" | "tailscale" | "ts"
        ) {
            continue;
        }
        let name = label_text(node.as_object()?.get("name")?.as_str()?);
        if name.is_empty() || name.len() > 512 {
            return None;
        }
        let label = name.to_ascii_lowercase();
        let mut matched = Vec::new();
        if let Some(tier) = rate(&label)
            && let Some(i) = categories
                .iter()
                .position(|spec| spec[0].as_str() == Some(tier))
        {
            matched.push(i);
        }
        if !classifier.classify(&label, local, &mut matched) {
            continue;
        }
        matched.sort_unstable();
        let original = name;
        let mut name = if policy["region-flags"].as_bool()? {
            nodes::flagged(&original, categories, &matched)?
        } else {
            original.clone()
        };
        if local && names.contains_key(&name) {
            name = format!("自建-{name}");
        }
        if name.len() > 512 {
            return None;
        }
        aliases.entry(original).or_insert_with(|| name.clone());
        node.as_object_mut()?
            .insert("name".into(), name.clone().into());
        if let Some(index) = names.insert(name.clone(), accepted.len()) {
            // Do not silently switch credentials when normalized labels collide.
            if accepted[index] != node {
                return None;
            }
            names.insert(name, index);
            continue;
        }
        if local {
            custom.push(Value::from(name.as_str()));
        }
        if matched.is_empty() {
            other.push(Value::from(name.as_str()));
        }
        for i in matched {
            members[i].push(Value::from(name.as_str()));
        }
        all.push(Value::String(name));
        accepted.push(node);
    }
    if all.is_empty() {
        return None;
    }
    nodes::chains(&mut accepted, &aliases, groups)?;
    groups.push(group("自动选择", "url-test", &all));
    groups.push(group("智能选择", "smart", &all));
    let mut selectors = Vec::new();
    if !custom.is_empty() {
        groups.push(group("自建节点", "select", &custom));
        selectors.push(Value::from("自建节点"));
    }
    if !other.is_empty() && !policy["minimal"].as_bool()? {
        groups.push(group("其他地区", "select", &other));
        selectors.push(Value::from("其他地区"));
    }
    for (spec, bucket) in categories.iter().zip(members) {
        if policy["minimal"].as_bool()? {
            break;
        }
        if bucket.is_empty() {
            continue;
        }
        let name = spec.as_array()?.first()?.as_str()?;
        let auto = format!("{name}-自动选择");
        let smart = format!("{name}-智能选择");
        let mut options = Vec::new();
        if policy["regional-auto"].as_bool()? {
            groups.push(group(&auto, "url-test", &bucket));
            options.push(Value::String(auto));
        }
        if policy["regional-smart"].as_bool()? {
            groups.push(group(&smart, "smart", &bucket));
            options.push(Value::String(smart));
        }
        options.extend(bucket);
        groups.push(group(name, "select", &options));
        selectors.push(Value::from(name));
    }
    let node_count = all.len();
    all.extend_from_slice(&selectors);
    groups.push(group("手动选择", "select", &all));
    if policy["include-all-in-services"].as_bool()? {
        selectors.extend_from_slice(&all[..node_count]);
    }
    if policy["import-node-dns"].as_bool()? {
        dns::merge(
            &mut profile,
            &input,
            &accepted[..accepted.len() - custom.len()],
        )?;
    }
    drop(input);
    if policy["remote-rules"].as_bool()? {
        services(&policy, &mut profile, &selectors)?;
    }
    profile
        .as_object_mut()?
        .insert("proxies".into(), Value::Array(accepted));
    nextjson::to_vec(&profile)
        .ok()
        .filter(|data| data.len() <= LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured(changes: &[(&str, bool)]) -> Value {
        let mut policy: Value = nextjson::from_slice(POLICY).unwrap();
        for &(key, flag) in changes {
            *policy.as_object_mut().unwrap().get_mut(key).unwrap() = flag.into();
        }
        policy
    }

    #[test]
    fn custom_names_and_minimal_rules_are_consistent() {
        let source =
            br#"{"proxies":[{"name":"HK1","type":"socks5","server":"one.test","port":1080}]}"#;
        let mut policy = configured(&[("minimal", true), ("block-foreign-quic", true)]);
        let custom: Value = nextjson::from_slice(source).unwrap();
        policy
            .as_object_mut()
            .unwrap()
            .insert("custom-proxies".into(), custom["proxies"].clone());
        let output: Value = nextjson::from_slice(&rewrite_with(source, policy).unwrap()).unwrap();
        let groups = output["proxy-groups"].as_array().unwrap();
        let names: Vec<_> = groups.iter().map(|g| g["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"自建节点"));
        assert!(!names.contains(&"香港") && !names.contains(&"Google"));
        assert_eq!(output["proxies"][1]["name"].as_str(), Some("自建-🇭🇰 HK1"));
        let providers = output["rule-providers"].as_object().unwrap();
        for name in ["geosite-cn", "geoip-cn"] {
            assert!(providers.contains_key(name));
        }
        let filters = output["dns"]["fake-ip-filter"].as_array().unwrap();
        assert!(filters.contains(&Value::from("rule-set:geosite-cn")));
        assert!(!filters.contains(&Value::from("rule-set:geosite-googlefcm")));
        let rules = output["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r.as_str().unwrap().starts_with("AND,((PROTOCOL,QUIC)"))
        );
        assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,默认代理"));
    }

    #[test]
    fn local_only_policy_retains_fallback_without_dangling_references() {
        let source =
            br#"{"proxies":[{"name":"JP1","type":"socks5","server":"one.test","port":1080}]}"#;
        let policy = configured(&[
            ("remote-rules", false),
            ("regional-auto", false),
            ("regional-smart", false),
            ("region-flags", false),
        ]);
        let output: Value = nextjson::from_slice(&rewrite_with(source, policy).unwrap()).unwrap();
        assert!(output["rule-providers"].as_object().unwrap().is_empty());
        assert!(
            !output["dns"]
                .as_object()
                .unwrap()
                .contains_key("fake-ip-filter")
        );
        assert_eq!(
            output["rules"].as_array().unwrap().last().unwrap().as_str(),
            Some("MATCH,漏网之鱼")
        );
        let japan = output["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"].as_str() == Some("日本"))
            .unwrap();
        assert_eq!(japan["proxies"].as_array().unwrap(), &[Value::from("JP1")]);
    }

    #[test]
    fn endpoint_overrides_are_opt_in_and_only_match_retained_servers() {
        let bytes = br#"{"hosts":{"+.test":"203.0.113.10","x.a.test":"203.0.113.11","y.test":"127.0.0.1","other.org":"203.0.113.12"},"dns":{"nameserver-policy":{"+.test":["127.0.0.1","https://9.9.9.9/dns-query#DIRECT"],"elsewhere.org":"8.8.8.8"}},"proxies":[{"name":"one","type":"socks5","server":"x.a.test","port":1080},{"name":"two","type":"socks5","server":"y.test","port":1080}]}"#;
        let output: Value = nextjson::from_slice(&rewrite(bytes).unwrap()).unwrap();
        assert!(
            !output["dns"]
                .as_object()
                .unwrap()
                .contains_key("proxy-server-hosts")
        );
        let mut policy: Value = nextjson::from_slice(POLICY).unwrap();
        policy
            .as_object_mut()
            .unwrap()
            .insert("import-node-dns".into(), true.into());
        let output: Value = nextjson::from_slice(&rewrite_with(bytes, policy).unwrap()).unwrap();
        assert!(!output["dns"].as_object().unwrap().contains_key("hosts"));
        assert!(
            !output["dns"]["nameserver-policy"]
                .as_object()
                .unwrap()
                .contains_key("y.test")
        );
        let hosts = output["dns"]["proxy-server-hosts"].as_object().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts["x.a.test"].as_str(), Some("203.0.113.11"));
        let dns = &output["dns"]["proxy-server-nameserver-policy"];
        assert_eq!(dns["y.test"][0].as_str(), Some("https://9.9.9.9/dns-query"));
        assert!(!dns.as_object().unwrap().contains_key("elsewhere.org"));
    }
}
