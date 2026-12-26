use super::*;
use RuleType::*;
use rule_compiler::{MAX_RULE_DEPTH, PredicateValidator};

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
        ("reject-drop", None) => "REJECT-DROP",
        ("reject-no-drop", None) => "REJECT-NO-DROP",
        _ => {
            return Err(invalid(
                path,
                "expected route with outbound, direct, reject, reject-drop or reject-no-drop",
            ));
        }
    };
    if target.trim() != target
        || target.contains([',', '(', ')'])
        || target.contains(char::is_control)
    {
        return Err(invalid(path, "invalid action target"));
    }
    let mut flag = |name: &str| match fields.remove(name) {
        Some(Value::Bool(value)) => Ok(value),
        None => Ok(false),
        _ => Err(invalid(path, &format!("{name} must be a boolean"))),
    };
    let no_resolve = flag("no-resolve")?;
    let extended_matching = flag("extended-matching")?;
    let pre_matching = flag("pre-matching")?;
    if let Some(key) = fields.keys().next() {
        return Err(unknown(path, key));
    }
    let predicate = text(&predicate, path)?;
    if predicate.contains(char::is_control) {
        return Err(invalid(path, "invalid control character in predicate"));
    }
    let mut rule = condition(predicate.trim(), target, path, 0, aliases)?;
    rule.no_resolve = no_resolve;
    rule.pre_matching = pre_matching;
    rule.extended_matching = extended_matching;
    Ok(rule)
}

/// Parse one Clash routing rule. Profile import additionally checks target and provider names.
pub fn parse_clash_rule(line: &str) -> Result<RuleConfig> {
    let rule = parse(line, "rule", &Map::new())?;
    validate(&rule, "rule", 0, None, &mut PredicateValidator::default())?;
    Ok(rule)
}

pub(super) fn native(value: Value, path: &str) -> Result<RuleConfig> {
    let mut map = object(value, path)?;
    rename(&mut map, "no-resolve", "no_resolve", path)?;
    rename(&mut map, "extended-matching", "extended_matching", path)?;
    rename(&mut map, "pre-matching", "pre_matching", path)?;
    rename(&mut map, "reject-tinygif", "reject_tinygif", path)?;
    rename(&mut map, "reject-drop", "reject_drop", path)?;
    strict(map, path)
}

pub(super) fn geosite_providers(root: &mut Map, providers: &[RuleProviderConfig]) -> Result<Map> {
    use crate::engine::config::subscriptions::RuleProviderBehavior;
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
    // Predicates with modifiers have a single, comma-free payload. Split from the left
    // so an outbound named `src` or `no-resolve` is still unambiguous.
    if let Some((kind, rest)) = line.split_once(',')
        && RuleType::parse(&kind.trim().to_ascii_lowercase()).is_some_and(has_modifiers)
    {
        let mut fields = rest.split(',');
        let payload = fields.next().unwrap();
        let target = fields
            .next()
            .ok_or_else(|| invalid(path, "missing rule target"))?;
        let mut rule = condition(
            &line[..kind.len() + 1 + payload.len()],
            target.trim(),
            path,
            0,
            aliases,
        )?;
        apply_modifiers(&mut rule, fields, path)?;
        return Ok(rule);
    }
    let (body, last) = line
        .rsplit_once(',')
        .ok_or_else(|| invalid(path, "missing rule target"))?;
    if last.trim().eq_ignore_ascii_case("extended-matching")
        && let Some((predicate, target)) = body.rsplit_once(',')
        && predicate
            .split_once(',')
            .is_some_and(|(kind, _)| kind.trim().eq_ignore_ascii_case("url-regex"))
    {
        let mut rule = condition(predicate.trim(), target.trim(), path, 0, aliases)?;
        rule.extended_matching = true;
        return Ok(url_action(rule));
    }
    if last.trim().eq_ignore_ascii_case("pre-matching")
        && let Some((predicate, target)) = body.rsplit_once(',')
        && (target.trim() == "REJECT" || drop_policy(target.trim()).is_some())
    {
        let mut rule = condition(predicate.trim(), target.trim(), path, 0, aliases)?;
        rule.pre_matching = true;
        return Ok(rule);
    }
    condition(body.trim(), last.trim(), path, 0, aliases).map(url_action)
}

pub(super) fn drop_policy(target: &str) -> Option<bool> {
    if target.eq_ignore_ascii_case("REJECT-DROP") {
        Some(true)
    } else if target.eq_ignore_ascii_case("REJECT-NO-DROP") {
        Some(false)
    } else {
        None
    }
}

fn url_action(mut rule: RuleConfig) -> RuleConfig {
    if rule.rule_type == UrlRegex && rule.outbound.eq_ignore_ascii_case("REJECT-TINYGIF") {
        rule.outbound = "REJECT".into();
        rule.reject_tinygif = true;
    }
    rule
}

fn ip_predicate(kind: RuleType) -> bool {
    matches!(kind, IpCidr | IpSuffix | IpAsn | Geoip | RuleSet)
}

fn domain_predicate(kind: RuleType) -> bool {
    matches!(
        kind,
        Domain | DomainSuffix | DomainKeyword | DomainWildcard | RuleSet
    )
}

fn has_modifiers(kind: RuleType) -> bool {
    ip_predicate(kind) || domain_predicate(kind)
}

fn apply_modifiers<'a>(
    rule: &mut RuleConfig,
    fields: impl Iterator<Item = &'a str>,
    path: &str,
) -> Result<()> {
    let (mut src, mut no_resolve) = (false, false);
    for field in fields.map(str::trim) {
        if !src && ip_predicate(rule.rule_type) && field.eq_ignore_ascii_case("src") {
            src = true;
        } else if !no_resolve
            && ip_predicate(rule.rule_type)
            && field.eq_ignore_ascii_case("no-resolve")
        {
            no_resolve = true;
        } else if !rule.extended_matching
            && domain_predicate(rule.rule_type)
            && field.eq_ignore_ascii_case("extended-matching")
        {
            rule.extended_matching = true;
        } else if !rule.pre_matching && field.eq_ignore_ascii_case("pre-matching") {
            rule.pre_matching = true;
        } else {
            return Err(invalid(path, "unsupported or repeated rule modifier"));
        }
    }
    if src {
        if rule.extended_matching {
            return Err(invalid(
                path,
                "src and extended-matching cannot be combined",
            ));
        }
        rule.rule_type = match rule.rule_type {
            IpCidr => SrcIpCidr,
            IpSuffix => SrcIpSuffix,
            IpAsn => SrcIpAsn,
            Geoip => SrcGeoip,
            RuleSet => SrcRuleSet,
            _ => return Err(invalid(path, "src requires a destination IP rule")),
        };
    } else {
        // Source addresses never trigger DNS, regardless of modifier order.
        rule.no_resolve = no_resolve;
    }
    Ok(())
}

// Regex escapes and character classes can contain a logical rule delimiter.
fn delimiters(input: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut escaped = false;
    let mut brackets = 0usize;
    let mut quoted = false;
    let mut field_start = false;
    input.char_indices().filter(move |&(_, ch)| {
        if std::mem::take(&mut escaped) {
            return false;
        }
        let opening = field_start && ch == '"' && brackets == 0;
        field_start = ch == ',' || (field_start && ch.is_whitespace());
        match ch {
            '\\' => escaped = true,
            '"' if quoted || opening => quoted = !quoted,
            _ if quoted => return false,
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            _ => return brackets == 0,
        }
        false
    })
}

fn quoted_payload(value: &str, path: &str) -> Result<String> {
    let mut escaped = false;
    for (i, ch) in value[1..].char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        if ch == '"' {
            if i + 2 != value.len() {
                return Err(invalid(path, "unexpected quoted rule fields"));
            }
            return Ok(value[1..i + 1].replace("\\\"", "\""));
        }
        escaped = ch == '\\';
    }
    Err(invalid(path, "unterminated HTTP rule payload"))
}

fn extra_fields(value: &str, kind: RuleType) -> bool {
    if !matches!(
        kind,
        DomainRegex | ProcessNameRegex | ProcessPathRegex | UrlRegex
    ) {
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

pub(super) fn condition(
    body: &str,
    target: &str,
    path: &str,
    depth: usize,
    aliases: &Map,
) -> Result<RuleConfig> {
    if depth > MAX_RULE_DEPTH {
        return Err(invalid(path, "rule nesting exceeds 8 levels"));
    }
    let (kind, payload) = body
        .split_once(',')
        .map_or((body, None), |(k, p)| (k, Some(p.trim())));
    let kind = kind.trim().to_ascii_lowercase();
    let rule_type = match kind.as_str() {
        "final" => Match,
        "dest-port" => DstPort,
        "src-ip" => SrcIpCidr,
        "host" => Domain,
        "host-suffix" => DomainSuffix,
        "host-keyword" => DomainKeyword,
        "host-wildcard" => DomainWildcard,
        "ip6-cidr" => IpCidr,
        "protocol" if matches!(payload, Some("TCP" | "UDP")) => Network,
        "src-ip-cidr6" => SrcIpCidr,
        _ => RuleType::parse(&kind)
            .ok_or_else(|| invalid(&format!("{path}.type"), "unknown rule type"))?,
    };
    // Each logical operand inherits its target. Bound that expansion before
    // allocating the nested JSON representation, even for a single long line.
    if depth == 0
        && matches!(rule_type, And | Or | Not | SubRule)
        && (1 + body.matches('(').count()).saturating_mul(128 + target.len())
            > Config::MAX_PROFILE_BYTES
    {
        return Err(invalid(
            path,
            "expanded logical rule exceeds document budget",
        ));
    }
    // Logical children inherit the canonical outbound. Only the terminal
    // rule carries a response policy. SUB-RULE targets are table names.
    let reject_drop = if depth == 0 && rule_type != SubRule {
        drop_policy(target)
    } else {
        None
    };
    let target = if reject_drop.is_some() {
        "REJECT"
    } else {
        target
    };
    let mut rule = RuleConfig {
        rule_type,
        outbound: target.into(),
        reject_drop,
        ..Default::default()
    };
    match (rule_type, payload) {
        (Match, None) => {}
        (Match, Some(_)) | (_, None) => return Err(invalid(path, "wrong number of rule fields")),
        (SubRule, Some(group)) => {
            if depth != 0 {
                return Err(invalid(path, "SUB-RULE cannot be a logical operand"));
            }
            let guard = group
                .strip_prefix('(')
                .and_then(|g| g.strip_suffix(')'))
                .ok_or_else(|| invalid(path, "SUB-RULE requires a parenthesized guard"))?;
            let child = condition(guard.trim(), target, path, depth + 1, aliases)?;
            rule.rules.push(
                nextjson::to_value(&child).map_err(|_| invalid(path, "invalid SUB-RULE guard"))?,
            );
        }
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
            let value = if depth > 0
                && rule_type == UrlRegex
                && let Some((value, flag)) = value.rsplit_once(',')
                && flag.trim().eq_ignore_ascii_case("extended-matching")
            {
                rule.extended_matching = true;
                value.trim()
            } else if depth > 0
                && has_modifiers(rule_type)
                && let Some((value, modifiers)) = value.split_once(',')
            {
                apply_modifiers(&mut rule, modifiers.split(','), path)?;
                value.trim()
            } else {
                value
            };
            if matches!(rule_type, UrlRegex | UserAgent) && value.starts_with('"') {
                rule.payload = quoted_payload(value, path)?;
                return Ok(rule);
            }
            if extra_fields(value, rule_type) {
                return Err(invalid(path, "unexpected rule fields or modifier"));
            }
            if kind.ends_with("cidr6") && !value.contains(':') {
                return Err(invalid(path, "expected IPv6 CIDR"));
            }
            if kind == "src-ip" && !value.contains('/') {
                let ip = value
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| invalid(path, "invalid source IP"))?;
                rule.payload = ipnet::IpNet::from(ip).to_string();
            } else if rule_type == Geosite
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

type References<'a> = (
    &'a HashSet<&'a str>,
    &'a std::collections::HashMap<&'a str, subscriptions::RuleProviderBehavior>,
);

pub(super) fn validate(
    rule: &RuleConfig,
    path: &str,
    depth: usize,
    refs: Option<References<'_>>,
    predicates: &mut PredicateValidator,
) -> Result<()> {
    if depth > MAX_RULE_DEPTH {
        return Err(invalid(path, "rule nesting exceeds 8 levels"));
    }
    if rule.outbound.trim().is_empty()
        || (rule.rule_type != SubRule
            && refs.is_some_and(|(tags, _)| !tags.contains(rule.outbound.as_str())))
    {
        return Err(invalid(
            &format!("{path}.outbound"),
            "missing or unknown outbound",
        ));
    }
    let value = rule.payload.as_str();
    let ty = rule.rule_type;
    if rule.reject_drop.is_some()
        && (depth != 0 || ty == SubRule || rule.outbound != "REJECT" || rule.reject_tinygif)
    {
        return Err(invalid(path, "invalid reject-drop policy"));
    }
    if rule.reject_tinygif && (depth != 0 || ty != UrlRegex || rule.outbound != "REJECT") {
        return Err(invalid(path, "expected a URL rejection for REJECT-TINYGIF"));
    }
    if rule.pre_matching && (depth != 0 || ty == SubRule) {
        return Err(invalid(path, "unsupported nested pre-matching rule"));
    }
    if rule.extended_matching && !domain_predicate(ty) && ty != UrlRegex {
        return Err(invalid(path, "unsupported extended-matching predicate"));
    }
    if rule.no_resolve && !matches!(ty, IpCidr | IpSuffix | IpAsn | Geoip | RuleSet) {
        return Err(invalid(path, "no-resolve is unsupported for this rule"));
    }
    if matches!(ty, And | Or | Not | SubRule) {
        if rule.pre_matching {
            predicates
                .validate(rule)
                .map_err(|_| invalid(path, "invalid pre-matching condition"))?;
        }
        if !value.is_empty()
            || rule.rules.is_empty()
            || (matches!(ty, Not | SubRule) && rule.rules.len() != 1)
            || (ty == SubRule && depth != 0)
        {
            return Err(invalid(path, "invalid logical rule arity or payload"));
        }
        for (i, child) in rule.rules.iter().enumerate() {
            let nested = format!("{path}.rules[{i}]");
            let child = strict::<RuleConfig>(object(child.clone(), &nested)?, &nested)?;
            if ty == SubRule {
                let target = HashSet::from([rule.outbound.as_str()]);
                validate(
                    &child,
                    &nested,
                    depth + 1,
                    refs.map(|(_, sets)| (&target, sets)),
                    predicates,
                )?;
            } else {
                validate(&child, &nested, depth + 1, refs, predicates)?;
            }
        }
        return Ok(());
    }
    if !rule.rules.is_empty() {
        return Err(invalid(&format!("{path}.rules"), "unexpected child rules"));
    }
    let valid = match ty {
        Match => value.is_empty(),
        _ if value.trim().is_empty() => false,
        IpCidr | SrcIpCidr | IpSuffix | SrcIpSuffix | ProxyMode => value.trim() == value,
        RuleSet => refs.is_none_or(|(_, sets)| sets.contains_key(value)),
        SrcRuleSet => refs.is_none_or(|(_, sets)| {
            sets.get(value) == Some(&subscriptions::RuleProviderBehavior::IpCidr)
        }),
        Geosite | Geoip | SrcGeoip => {
            !value.contains(['@', '!']) && !value.contains(char::is_whitespace)
        }
        _ => true,
    };
    if !valid || predicates.validate(rule).is_err() {
        return Err(invalid(
            &format!("{path}.payload"),
            if ty == SrcRuleSet {
                "expected an ipcidr rule provider"
            } else if ty == RuleSet {
                "unknown rule provider"
            } else {
                "invalid rule payload"
            },
        ));
    }
    Ok(())
}
