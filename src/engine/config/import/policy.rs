//! Compile profile composition into ordinary indexed tables and relay groups.
//! The packet path never interprets a document or expands a named classifier.
use super::*;

fn name<'a>(v: &'a Value, path: &str) -> Result<&'a str> {
    let s = text(v, path)?;
    if s.is_empty()
        || s.len() > 128
        || s.trim() != s
        || s.contains([',', '(', ')'])
        || s.contains(char::is_control)
    {
        return Err(invalid(path, "invalid name"));
    }
    Ok(s)
}

fn required(map: &mut Map, key: &str) -> Result<Value> {
    map.remove(key)
        .ok_or_else(|| invalid(key, "missing required field"))
}

fn done(map: &Map, path: &str) -> Result<()> {
    if let Some(key) = map.keys().next() {
        return Err(unknown(path, key));
    }
    Ok(())
}

pub(super) fn chains(root: &mut Map, out: &mut Vec<OutboundConfig>) -> Result<()> {
    let chains = array(root, "chains")?;
    if chains.len() > 256 {
        return Err(invalid("chains", "too many paths"));
    }
    for (i, item) in chains.into_iter().enumerate() {
        let path = format!("chains[{i}]");
        let mut fields = object(item, &path)?;
        let tag = name(&required(&mut fields, "name")?, &path)?.to_owned();
        if matches!(tag.as_str(), "DIRECT" | "REJECT") {
            return Err(invalid(&path, "reserved path name"));
        }
        let mut entries = vec![required(&mut fields, "entry")?];
        entries.extend(array(&mut fields, "alternate-entries")?);
        let via = array(&mut fields, "via")?;
        let exit = required(&mut fields, "exit")?;
        let udp = fields.remove("disable-udp").unwrap_or(Value::Bool(false));
        done(&fields, &path)?;
        if via.len() > 6 || entries.len() > 8 || udp.as_bool().is_none() {
            return Err(invalid(
                &path,
                "expected at most eight hops, eight entries and a boolean disable-udp",
            ));
        }
        let mut unique = HashSet::new();
        for hop in entries.iter().chain(&via).chain([&exit]) {
            if !unique.insert(name(hop, &path)?) {
                return Err(invalid(&path, "duplicate hop"));
            }
        }
        let group = |tag, outbound_type, members| OutboundConfig {
            tag,
            outbound_type,
            server: None,
            port: None,
            options: HashMap::from([
                ("outbounds".into(), Value::Array(members)),
                ("disable-udp".into(), udp.clone()),
            ]),
        };
        let multiple = entries.len() > 1;
        let mut paths = Vec::new();
        for (index, entry) in entries.into_iter().enumerate() {
            let mut hops = Vec::with_capacity(2 + via.len());
            hops.push(entry);
            hops.extend_from_slice(&via);
            hops.push(exit.clone());
            let label = if multiple {
                format!("{tag}/entry-{}", index + 1)
            } else {
                tag.clone()
            };
            if multiple {
                paths.push(Value::from(label.clone()));
            }
            out.push(group(label, OutboundType::Relay, hops));
        }
        if multiple {
            // A chain declares only its hops. Do not open every path to the
            // default probe site when the profile is activated.
            let mut fallback = group(tag, OutboundType::Fallback, paths);
            fallback.options.insert("passive".into(), Value::Bool(true));
            out.push(fallback);
        }
    }
    Ok(())
}

pub(super) fn lower(
    tree: Value,
    aliases: &Map,
    root: &mut Vec<RuleConfig>,
    tables: &mut HashMap<String, Vec<RuleConfig>>,
) -> Result<()> {
    let mut tree = object(tree, "policy-tree")?;
    let classifiers = object(required(&mut tree, "classifiers")?, "classifiers")?;
    let actions = object(required(&mut tree, "actions")?, "actions")?;
    let nodes = object(required(&mut tree, "nodes")?, "nodes")?;
    let entry = required(&mut tree, "entry")?;
    let entry = name(&entry, "entry")?;
    done(&tree, "policy-tree")?;
    if nodes.len() > 1024
        || !nodes.contains_key(entry)
        || classifiers.len() > 4096
        || actions.len() > 4096
    {
        return Err(invalid(
            "policy-tree",
            "unknown entry or excessive graph size",
        ));
    }
    let mut left = Config::MAX_PROFILE_BYTES;
    let mut used_actions = HashSet::new();
    let mut used_classes = HashSet::new();
    let mut stack = vec![entry.to_owned()];
    let mut visited = HashSet::new();
    while let Some(id) = stack.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let path = format!("policy-tree.nodes.{id}");
        let edges = nodes
            .get(&id)
            .and_then(Value::as_array)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid(&path, "unknown or empty node"))?;
        let mut table = Vec::new();
        for (index, edge) in edges.iter().enumerate() {
            let path = format!("{path}[{index}]");
            let fields = edge
                .as_object()
                .ok_or_else(|| invalid(&path, "expected an edge"))?;
            let when = fields.get("when");
            if fields.len() != 1 + usize::from(when.is_some()) {
                return Err(invalid(
                    &path,
                    "expected when and exactly one of then or next",
                ));
            }
            let predicate = match when {
                Some(class) => {
                    let class = name(class, &path)?;
                    used_classes.insert(class);
                    let p = classifiers
                        .get(class)
                        .and_then(Value::as_str)
                        .ok_or_else(|| invalid(&path, "unknown classifier"))?;
                    if p.trim().is_empty()
                        || p.contains(char::is_control)
                        || matches!(
                            p.split(',')
                                .next()
                                .unwrap()
                                .trim()
                                .to_ascii_lowercase()
                                .as_str(),
                            "sub-rule" | "sub_rule" | "match" | "final"
                        )
                    {
                        return Err(invalid(&path, "expected a non-terminal predicate"));
                    }
                    p
                }
                None => "MATCH",
            };
            let (jump, target) = match (fields.get("next"), fields.get("then")) {
                (Some(next), None) => {
                    let next = name(next, &path)?;
                    if !nodes.contains_key(next) {
                        return Err(invalid(&path, "unknown branch"));
                    }
                    stack.push(next.to_owned());
                    (true, next)
                }
                (None, Some(action)) => {
                    let action = name(action, &path)?;
                    used_actions.insert(action);
                    let target = actions
                        .get(action)
                        .ok_or_else(|| invalid(&path, "unknown action"))?;
                    if when.is_none() && index + 1 != edges.len() {
                        return Err(invalid(&path, "unreachable edge after default action"));
                    }
                    (false, name(target, &path)?)
                }
                _ => return Err(invalid(&path, "expected then or next")),
            };
            let cost =
                predicate.len() + (2 + predicate.matches('(').count()) * (256 + target.len());
            left = left
                .checked_sub(cost)
                .ok_or_else(|| invalid(&path, "expanded graph exceeds budget"))?;
            let rule = if jump {
                rules::condition(
                    &format!("SUB-RULE,({predicate})"),
                    target,
                    &path,
                    0,
                    aliases,
                )?
            } else {
                rules::condition(predicate, target, &path, 0, aliases)?
            };
            table.push(rule);
        }
        if tables.insert(id, table).is_some() {
            return Err(invalid(&path, "duplicate rule table"));
        }
    }
    if visited.len() != nodes.len()
        || used_classes.len() != classifiers.len()
        || used_actions.len() != actions.len()
    {
        return Err(invalid(
            "policy-tree",
            "unreachable node or unused declaration",
        ));
    }
    if root.is_empty()
        && tables[entry]
            .last()
            .is_none_or(|r| r.rule_type != RuleType::Match)
    {
        return Err(invalid(
            "policy-tree",
            "an entry without following rules requires a default action",
        ));
    }
    root.insert(
        0,
        rules::condition("SUB-RULE,(MATCH)", entry, "policy-tree.entry", 0, aliases)?,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROFILE: &str = r#"mixed-port: 17890
proxies:
  - { name: a, type: socks5, server: 127.0.0.1, port: 1081 }
  - { name: b, type: socks5, server: 127.0.0.1, port: 1082 }
  - { name: home, type: http, server: home.test, port: 3128 }
chains:
  - { name: residential, entry: a, alternate-entries: [b], exit: home }
policy-tree:
  entry: start
  classifiers: { web: 'DST-PORT,443', game: 'PROCESS-NAME,game.exe', site: 'DOMAIN-SUFFIX,video.test' }
  actions: { media: residential, deny: REJECT, local: DIRECT }
  nodes:
    start:
      - { when: web, next: apps }
      - { when: game, then: deny }
      - { then: local }
    apps:
      - { when: site, then: media }
"#;

    #[test]
    fn policy_graph_runtime_shared_branch_resume_and_udp_eligibility() {
        use crate::engine::routing::{Network, RouteRequest};
        let engine =
            crate::engine::Corduit::new(Config::import_yaml(PROFILE).unwrap().config).unwrap();
        let manager = engine.proxy_manager();
        let router = manager.router();
        let registry = manager.outbound_manager();
        let initial = router.rule_hits();
        let mut request = RouteRequest {
            domain: Some("cdn.video.test"),
            dst_port: Some(443),
            network: Network::Tcp,
            ..Default::default()
        };
        let trace = router.explain(&request, registry);
        assert_eq!(trace.outbound, "residential");
        assert_eq!(trace.steps.last().unwrap().table.as_deref(), Some("apps"));
        assert_eq!(router.rule_hits(), initial);
        assert_eq!(
            router.route_with_outbounds(&request, registry).outbound,
            "residential"
        );
        request.network = Network::Udp;
        let trace = router.explain(&request, registry);
        assert_eq!(trace.outbound, "DIRECT");
        assert!(trace.steps.iter().any(|s| s.event == "ineligible"));
        request.network = Network::Tcp;
        request.domain = Some("nonmatching.test");
        request.process_name = Some("game.exe");
        let trace = router.explain(&request, registry);
        assert_eq!(trace.outbound, "REJECT");
        assert!(
            trace
                .steps
                .iter()
                .any(|s| s.event == "resume" && s.target == "apps")
        );
        assert_eq!(router.route(&request).outbound, "REJECT");
        assert_eq!(router.rule_hits()[0], initial[0] + 2);
    }

    #[test]
    fn policy_graph_keeps_the_exit_across_entry_changes() {
        let profile = Config::import_yaml(PROFILE).unwrap();
        let copy = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
        let paths: Vec<_> = copy
            .config
            .outbounds
            .iter()
            .filter(|n| n.outbound_type == OutboundType::Relay)
            .map(|n| n.group_list("outbounds").unwrap())
            .collect();
        assert_eq!(paths, [["a", "home"], ["b", "home"]]);
        let fallback = copy
            .config
            .outbounds
            .iter()
            .find(|n| n.tag == "residential")
            .unwrap();
        assert_eq!(fallback.options["passive"].as_bool(), Some(true));
        assert_eq!(copy.config.sub_rules["apps"][0].outbound, "residential");
        for (a, b) in [
            ("next: apps", "next: start"),
            ("then: media", "next: start"),
            ("when: game", "when: missing"),
            ("entry: a", "entry: home"),
            ("exit: home", "exit: missing"),
            ("then: local", "then: missing"),
        ] {
            assert!(Config::import_yaml(&PROFILE.replace(a, b)).is_err(), "{b}");
        }
    }
}
