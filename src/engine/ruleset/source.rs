//! Decode sing-box's versioned JSON source rule sets.

use super::succinct::DomainMatcher;
use super::{
    DomainCondition, HeadlessRule, LogicalMode, MAX_LOGICAL_DEPTH, RuleBudget, Transport,
    append_port_ranges, compile_regex, srs,
};
use crate::engine::error::{Error, Result};
use crate::engine::geo::ipset::IpRangeSet;
use ipnet::IpNet;
use nextjson::{Map, Value};

pub(crate) fn decode(mut document: Map) -> Result<Vec<HeadlessRule>> {
    let version = document
        .remove("version")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| Error::config("Sing-box source rule set requires an integer 'version'"))?;
    if !(u64::from(srs::MIN_VERSION)..=u64::from(srs::MAX_VERSION)).contains(&version) {
        return Err(Error::config(format!(
            "Unsupported sing-box source rule set version {version}"
        )));
    }
    let rules = document.remove("rules");
    reject_remaining(&document)?;
    read_rules(rules, 0, &mut RuleBudget::default())
}

fn read_rules(
    value: Option<Value>,
    depth: usize,
    budget: &mut RuleBudget,
) -> Result<Vec<HeadlessRule>> {
    if depth > MAX_LOGICAL_DEPTH {
        return Err(Error::config(format!(
            "Logical rules nest deeper than {MAX_LOGICAL_DEPTH} levels"
        )));
    }
    let Some(Value::Array(rules)) = value else {
        return Err(Error::config(
            "Sing-box source rule set requires a 'rules' array",
        ));
    };
    if rules.is_empty() {
        return Err(Error::config("Sing-box source rule set has no rules"));
    }
    budget.spend_entries(rules.len())?;
    rules
        .into_iter()
        .enumerate()
        .map(|(index, rule)| {
            read_rule(rule, depth, budget)
                .map_err(|error| Error::config(format!("Sing-box source rule {index}: {error}")))
        })
        .collect()
}

fn read_rule(value: Value, depth: usize, budget: &mut RuleBudget) -> Result<HeadlessRule> {
    let Value::Object(mut fields) = value else {
        return Err(Error::config("Sing-box source rule must be an object"));
    };
    let invert = match fields.remove("invert") {
        None => false,
        Some(Value::Bool(invert)) => invert,
        _ => return Err(Error::config("Rule 'invert' must be a boolean")),
    };
    let kind = match fields.remove("type") {
        None => String::new(),
        Some(Value::String(kind)) => kind,
        _ => return Err(Error::config("Rule 'type' must be a string")),
    };
    match kind.as_str() {
        "" | "default" => read_default(fields, invert, budget),
        "logical" => {
            let mode = match fields.remove("mode").as_ref().and_then(Value::as_str) {
                Some("and") => LogicalMode::And,
                Some("or") => LogicalMode::Or,
                _ => return Err(Error::config("Logical rule 'mode' must be 'and' or 'or'")),
            };
            let children = fields.remove("rules");
            reject_remaining(&fields)?;
            Ok(HeadlessRule {
                logical: Some((mode, read_rules(children, depth + 1, budget)?)),
                invert,
                ..HeadlessRule::default()
            })
        }
        _ => Err(Error::config(format!(
            "Unsupported sing-box rule type '{kind}'"
        ))),
    }
}

fn read_default(mut fields: Map, invert: bool, budget: &mut RuleBudget) -> Result<HeadlessRule> {
    let exact = strings(&mut fields, "domain", budget)?;
    let suffix = strings(&mut fields, "domain_suffix", budget)?;
    for domain in exact.iter().chain(&suffix) {
        if domain
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || domain.trim_matches('.').is_empty()
        {
            return Err(Error::config(format!("Invalid rule domain '{domain}'")));
        }
    }
    let domains = DomainMatcher::build(exact, suffix);
    let src_ports = ports(&mut fields, "source_port", "source_port_range", budget)?;
    let ports = ports(&mut fields, "port", "port_range", budget)?;
    let domain_keywords = strings(&mut fields, "domain_keyword", budget)?;
    budget.spend_keywords(domain_keywords.len())?;
    let mut network = Vec::new();
    for value in strings(&mut fields, "network", budget)? {
        let transport = Transport::parse(&value)
            .ok_or_else(|| Error::config(format!("Unsupported rule network '{value}'")))?;
        if !network.contains(&transport) {
            network.push(transport);
        }
    }
    let rule = HeadlessRule {
        domains: (!domains.is_empty()).then_some(DomainCondition::Marked(domains)),
        domain_keywords: domain_keywords
            .into_iter()
            .map(String::into_boxed_str)
            .collect(),
        domain_regexes: regexes(&mut fields, "domain_regex", budget)?,
        ip_cidr: networks(&mut fields, "ip_cidr", budget)?,
        src_ip_cidr: networks(&mut fields, "source_ip_cidr", budget)?,
        ports,
        src_ports,
        process_names: strings(&mut fields, "process_name", budget)?
            .into_iter()
            .map(String::into_boxed_str)
            .collect(),
        process_paths: strings(&mut fields, "process_path", budget)?
            .into_iter()
            .map(String::into_boxed_str)
            .collect(),
        process_path_regexes: regexes(&mut fields, "process_path_regex", budget)?,
        network,
        invert,
        ..HeadlessRule::default()
    };
    for key in ["network_is_expensive", "network_is_constrained"] {
        if matches!(fields.get(key), Some(Value::Bool(false))) {
            fields.remove(key);
        }
    }
    reject_remaining(&fields)?;
    if rule.condition_count() == 0 {
        return Err(Error::config("Sing-box source rule has no conditions"));
    }
    Ok(rule)
}

fn reject_remaining(fields: &Map) -> Result<()> {
    if let Some((key, _)) = fields.iter().next() {
        return Err(Error::config(format!(
            "Unsupported sing-box rule set field '{key}'"
        )));
    }
    Ok(())
}

fn list(fields: &mut Map, key: &str, budget: &mut RuleBudget) -> Result<Vec<Value>> {
    let values = match fields.remove(key) {
        None => return Ok(Vec::new()),
        Some(Value::Array(values)) => values,
        Some(value) => vec![value],
    };
    budget.spend_entries(values.len())?;
    Ok(values)
}

fn strings(fields: &mut Map, key: &str, budget: &mut RuleBudget) -> Result<Vec<String>> {
    list(fields, key, budget)?
        .into_iter()
        .map(|value| match value {
            Value::String(value) if !value.trim().is_empty() => Ok(value),
            _ => Err(Error::config(format!(
                "Rule '{key}' requires nonempty strings"
            ))),
        })
        .collect()
}

fn regexes(fields: &mut Map, key: &str, budget: &mut RuleBudget) -> Result<Vec<regex::Regex>> {
    let patterns = strings(fields, key, budget)?;
    budget.spend_regexes(patterns.len())?;
    patterns
        .iter()
        .map(|pattern| compile_regex(pattern))
        .collect()
}

fn ports(
    fields: &mut Map,
    key: &str,
    range_key: &str,
    budget: &mut RuleBudget,
) -> Result<Vec<(u16, u16)>> {
    let mut ports = Vec::new();
    for value in list(fields, key, budget)? {
        let port = value
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| {
                Error::config(format!("Rule '{key}' requires integers from 0 to 65535"))
            })?;
        ports.push((port, port));
    }
    for part in strings(fields, range_key, budget)? {
        append_port_ranges(&mut ports, &part, budget)?;
    }
    Ok(ports)
}

fn networks(fields: &mut Map, key: &str, budget: &mut RuleBudget) -> Result<Option<IpRangeSet>> {
    let prefixes = strings(fields, key, budget)?;
    if prefixes.is_empty() {
        return Ok(None);
    }
    let mut set = IpRangeSet::new();
    for prefix in prefixes {
        let network = prefix
            .parse::<IpNet>()
            .or_else(|_| prefix.parse::<std::net::IpAddr>().map(IpNet::from))
            .map_err(|_| Error::config(format!("Invalid '{key}' address or CIDR '{prefix}'")))?;
        set.insert_net(network);
    }
    set.finish();
    Ok(Some(set))
}
