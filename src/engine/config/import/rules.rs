use super::*;
use crate::engine::ruleset::{Transport, compile_regex, parse_port_ranges};
use RuleType::*;

const MAX_DEPTH: usize = 8;

/// Lower a terminal routing action once, before compiling the normal rule
/// indexes. Parsing the predicate separately keeps its target unambiguous.
pub(super) fn action(value: Value, path: &str, aliases: &Map) -> Result<RuleConfig> {
    let mut fields = object(value, path)?;
    let predicate = fields
        .remove("match")
        .ok_or_else(|| invalid(path, "missing match"))?;
    let action = fields
        .remove("action")
        .ok_or_else(|| invalid(path, "missing action"))?;
    let outbound = fields.remove("outbound");
    let target = match (text(&action, path)?, outbound.as_ref()) {
        ("route", Some(name)) => text(name, path)?,
        ("direct", None) => "DIRECT",
        ("reject", None) => "REJECT",
        _ => {
            return Err(invalid(
                path,
                "expected route with outbound, direct or reject",
            ));
        }
    };
    if target.trim() != target
        || target.contains([',', '(', ')'])
        || target.contains(char::is_control)
    {
        return Err(invalid(path, "invalid action target"));
    }
    let no_resolve = match fields.remove("no-resolve") {
        Some(Value::Bool(flag)) => flag,
        None => false,
        _ => return Err(invalid(path, "no-resolve must be a boolean")),
    };
    if let Some(key) = fields.keys().next() {
        return Err(unknown(path, key));
    }
    let predicate = text(&predicate, path)?;
    if predicate.contains(char::is_control) {
        return Err(invalid(path, "invalid control character in predicate"));
    }
    let mut rule = condition(predicate.trim(), target, path, 0, aliases)?;
    rule.no_resolve = no_resolve;
    Ok(rule)
}

/// Parse one Clash routing rule. Profile import additionally checks target and provider names.
pub fn parse_clash_rule(line: &str) -> Result<RuleConfig> {
    let rule = parse(line, "rule", &Map::new())?;
    validate(&rule, "rule", 0, None)?;
    crate::engine::routing::Router::validate_predicates(std::slice::from_ref(&rule))?;
    Ok(rule)
}

pub(super) fn native(value: Value, path: &str) -> Result<RuleConfig> {
    let mut map = object(value, path)?;
    rename(&mut map, "no-resolve", "no_resolve", path)?;
    strict(map, path)
}

pub(super) fn geosite_providers(root: &mut Map, providers: &[RuleProviderConfig]) -> Result<Map> {
    use crate::engine::rule_provider::RuleProviderBehavior;
    let key = "geosite-providers";
    let Some(value) = root.remove(key) else {
        return Ok(Map::new());
    };
    let aliases = object(value, key)?;
    let domains: HashSet<_> = providers
        .iter()
        .filter(|p| p.behavior == RuleProviderBehavior::Domain)
        .map(|p| p.name.as_str())
        .collect();
    for (category, value) in aliases.iter() {
        let provider = text(value, key)?;
        if category.is_empty()
            || category.contains(['@', '!', ','])
            || category.contains(char::is_whitespace)
            || provider.len() > 255
            || !domains.contains(provider)
        {
            return Err(invalid(
                key,
                "expected a GEOSITE category and a declared domain provider",
            ));
        }
    }
    Ok(aliases)
}

pub(super) fn parse(line: &str, path: &str, aliases: &Map) -> Result<RuleConfig> {
    let (body, last) = line
        .rsplit_once(',')
        .ok_or_else(|| invalid(path, "missing rule target"))?;
    let no_resolve = last.trim().eq_ignore_ascii_case("no-resolve");
    let (body, target) = if no_resolve {
        body.rsplit_once(',')
            .ok_or_else(|| invalid(path, "missing rule target"))?
    } else {
        (body, last)
    };
    let mut rule = condition(body.trim(), target.trim(), path, 0, aliases)?;
    rule.no_resolve = no_resolve;
    Ok(rule)
}

// Regex escapes and character classes can contain a logical rule delimiter.
fn delimiters(input: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut escaped = false;
    let mut brackets = 0usize;
    input.char_indices().filter(move |&(_, ch)| {
        if std::mem::take(&mut escaped) {
            return false;
        }
        match ch {
            '\\' => escaped = true,
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            _ => return brackets == 0,
        }
        false
    })
}

fn extra_fields(value: &str, kind: RuleType) -> bool {
    if kind != DomainRegex {
        return value.contains(',');
    }
    let mut lower = None;
    delimiters(value).any(|(i, ch)| {
        match ch {
            '{' => lower = Some(i + 1),
            '}' => lower = None,
            ',' => {
                let Some(start) = lower.take() else {
                    return true;
                };
                let min = value[start..i].trim();
                let rest = value[i + 1..]
                    .trim_start()
                    .trim_start_matches(|c: char| c.is_ascii_digit());
                return min.is_empty()
                    || !min.bytes().all(|b| b.is_ascii_digit())
                    || !rest.trim_start().starts_with('}');
            }
            _ => {}
        }
        false
    })
}

fn condition(
    body: &str,
    target: &str,
    path: &str,
    depth: usize,
    aliases: &Map,
) -> Result<RuleConfig> {
    if depth > MAX_DEPTH {
        return Err(invalid(path, "rule nesting exceeds 8 levels"));
    }
    let (kind, payload) = body
        .split_once(',')
        .map_or((body, None), |(k, p)| (k, Some(p.trim())));
    let kind = kind.trim().to_ascii_lowercase();
    let rule_type = match kind.as_str() {
        "final" => Match,
        "src-ip-cidr6" => SrcIpCidr,
        _ => RuleType::parse(&kind)
            .ok_or_else(|| invalid(&format!("{path}.type"), "unknown rule type"))?,
    };
    let mut rule = RuleConfig {
        rule_type,
        outbound: target.into(),
        ..Default::default()
    };
    match (rule_type, payload) {
        (Match, None) => {}
        (Match, Some(_)) | (_, None) => return Err(invalid(path, "wrong number of rule fields")),
        (And | Or | Not, Some(group)) => {
            let malformed = || invalid(path, "malformed logical rule");
            let mut rest = group
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .ok_or_else(malformed)?
                .trim();
            while !rest.is_empty() {
                if !rest.starts_with('(') {
                    return Err(malformed());
                }
                let mut level = 0;
                let end = delimiters(rest)
                    .find_map(|(i, ch)| {
                        match ch {
                            '(' => level += 1,
                            ')' => level -= 1,
                            _ => {}
                        }
                        (level == 0).then_some(i)
                    })
                    .ok_or_else(malformed)?;
                let child_path = format!("{path}.rules[{}]", rule.rules.len());
                let child =
                    condition(rest[1..end].trim(), target, &child_path, depth + 1, aliases)?;
                rule.rules.push(
                    nextjson::to_value(&child)
                        .map_err(|_| invalid(&child_path, "invalid child rule"))?,
                );
                rest = rest[end + 1..].trim();
                if rest.is_empty() {
                    break;
                }
                rest = rest.strip_prefix(',').ok_or_else(malformed)?.trim();
                if rest.is_empty() {
                    return Err(malformed());
                }
            }
        }
        (_, Some(value)) => {
            if extra_fields(value, rule_type) {
                return Err(invalid(path, "unexpected rule fields or modifier"));
            }
            if kind.ends_with("cidr6") && !value.contains(':') {
                return Err(invalid(path, "expected IPv6 CIDR"));
            }
            if rule_type == Geosite
                && let Some(provider) = aliases.get(value)
            {
                rule.rule_type = RuleSet;
                rule.payload = text(provider, path)?.to_owned();
            } else if rule_type == ProxyMode {
                rule.payload = value.to_ascii_lowercase();
            } else {
                rule.payload = value.into();
            }
        }
    }
    Ok(rule)
}

type References<'a> = (&'a HashSet<&'a str>, &'a HashSet<&'a str>);

pub(super) fn validate(
    rule: &RuleConfig,
    path: &str,
    depth: usize,
    refs: Option<References<'_>>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid(path, "rule nesting exceeds 8 levels"));
    }
    if rule.outbound.trim().is_empty()
        || refs.is_some_and(|(tags, _)| !tags.contains(rule.outbound.as_str()))
    {
        return Err(invalid(
            &format!("{path}.outbound"),
            "missing or unknown outbound",
        ));
    }
    let value = rule.payload.as_str();
    let ty = rule.rule_type;
    if rule.no_resolve && !matches!(ty, IpCidr | Geoip | RuleSet) {
        return Err(invalid(path, "no-resolve is unsupported for this rule"));
    }
    if matches!(ty, And | Or | Not) {
        if !value.is_empty() || rule.rules.is_empty() || (ty == Not && rule.rules.len() != 1) {
            return Err(invalid(path, "invalid logical rule arity or payload"));
        }
        for (i, child) in rule.rules.iter().enumerate() {
            let nested = format!("{path}.rules[{i}]");
            let child = strict::<RuleConfig>(object(child.clone(), &nested)?, &nested)?;
            validate(&child, &nested, depth + 1, refs)?;
        }
        return Ok(());
    }
    if !rule.rules.is_empty() {
        return Err(invalid(&format!("{path}.rules"), "unexpected child rules"));
    }
    let valid = match ty {
        Match => value.is_empty(),
        _ if value.trim().is_empty() => false,
        DomainRegex => compile_regex(value).is_ok(),
        IpCidr | SrcIpCidr => value.parse::<ipnet::IpNet>().is_ok(),
        SrcPort | DstPort | InPort => {
            !value.contains([':', '/'])
                && !value.split(',').any(|s| s.trim().is_empty())
                && parse_port_ranges([value]).is_ok()
        }
        Network => Transport::parse(value).is_some(),
        ProxyMode => Mode::parse(value).is_some(),
        RuleSet => refs.is_none_or(|(_, sets)| sets.contains(value)),
        Geosite | Geoip => !value.contains(['@', '!']) && !value.contains(char::is_whitespace),
        _ => true,
    };
    if !valid {
        return Err(invalid(
            &format!("{path}.payload"),
            if ty == RuleSet {
                "unknown rule provider"
            } else {
                "invalid rule payload"
            },
        ));
    }
    Ok(())
}
