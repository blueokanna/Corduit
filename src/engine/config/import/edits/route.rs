use super::{Config, HashMap, HashSet, Result, RuleConfig, RuleType, Value, check_target, invalid};
use std::borrow::Cow;

pub(super) fn qx_target<'a>(name: &'a str, path: &str) -> Result<&'a str> {
    check_target(name, path)?;
    match name.to_ascii_lowercase().as_str() {
        "direct" => Ok("DIRECT"),
        "reject" => Ok("REJECT"),
        "no-resolve"
        | "pre-matching"
        | "extended-matching"
        | "force-cellular"
        | "multi-interface"
        | "multi-interface-balance" => Err(invalid(path, "unexpected filter modifier")),
        key if key.starts_with("via-interface=")
            || key.starts_with("reject-")
            || key.starts_with("reject_") =>
        {
            Err(invalid(path, "unsupported filter policy"))
        }
        _ => Ok(name),
    }
}

/// Split only the supported flat filter grammar. Validate a discarded action
/// too, so a force-policy cannot silently erase an interface constraint.
pub(super) fn qx_filter<'a>(line: &'a str, path: &str) -> Result<(&'a str, Option<&'a str>, bool)> {
    let bad = || invalid(path, "invalid or unsupported Quantumult X filter");
    let (kind, _) = line.split_once(',').ok_or_else(bad)?;
    let kind = kind.trim().to_ascii_lowercase();
    let ip = matches!(
        kind.as_str(),
        "ip-cidr" | "ip-cidr6" | "ip6-cidr" | "ip-asn" | "geoip"
    );
    if !ip
        && !matches!(
            kind.as_str(),
            "host"
                | "host-suffix"
                | "host-keyword"
                | "host-wildcard"
                | "domain"
                | "domain-suffix"
                | "domain-keyword"
                | "domain-wildcard"
                | "user-agent"
        )
    {
        return Err(bad());
    }
    let (line, no_resolve) = match line.rsplit_once(',') {
        Some((body, option))
            if ip && option.trim().eq_ignore_ascii_case("no-resolve") && body.contains(',') =>
        {
            (body, true)
        }
        _ => (line, false),
    };
    let (condition, action) = line.rsplit_once(',').ok_or_else(bad)?;
    let Some((_, value)) = condition.split_once(',') else {
        return Ok((line, None, no_resolve));
    };
    if value.contains(',') {
        return Err(bad());
    }
    Ok((condition, Some(qx_target(action.trim(), path)?), no_resolve))
}

/// Some QX lists put globs in HOST and HOST-SUFFIX instead of HOST-WILDCARD.
/// Preserve the suffix boundary and keep each wildcard inside one DNS label.
/// Only emit regex syntax here, never copy it from the remote list.
pub(super) fn qx_domain(rule: &mut RuleConfig, path: &str) -> Result<()> {
    let suffix = match rule.rule_type {
        RuleType::Domain => false,
        RuleType::DomainSuffix => true,
        _ => return Ok(()),
    };
    let bad = || invalid(path, "invalid Quantumult X domain");
    if rule.payload.ends_with('.') {
        rule.payload.pop();
        if rule.payload.is_empty() || rule.payload.ends_with('.') {
            return Err(bad());
        }
    }
    let name = &rule.payload;
    if !name.contains(['*', '?']) {
        return Ok(());
    }
    if name.len() > 253 || !name.bytes().any(|c| c.is_ascii_alphanumeric()) {
        return Err(bad());
    }
    let mut pattern = String::from(if suffix { "(?:^|[.])" } else { "^" });
    for (i, label) in name.split('.').enumerate() {
        if !(1..=63).contains(&label.len()) || label.starts_with('-') || label.ends_with('-') {
            return Err(bad());
        }
        if i > 0 {
            pattern.push_str("[.]");
        }
        if label.bytes().all(|b| b == b'*') {
            pattern.push_str("[^.]+");
            continue;
        }
        let mut star = false;
        for byte in label.bytes() {
            match byte {
                b'*' if star => continue,
                b'*' => pattern.push_str("[^.]*"),
                b'?' => pattern.push_str("[^.]"),
                b'_' | b'-' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' => pattern.push(byte as char),
                _ => return Err(bad()),
            }
            star = byte == b'*';
        }
    }
    // Inline regexes see the original hostname. A DNS root dot is optional,
    // just as it is for literal DOMAIN and DOMAIN-SUFFIX predicates.
    pattern.push_str("[.]?$");
    rule.rule_type = RuleType::DomainRegex;
    rule.payload = pattern;
    Ok(())
}

/// Logical predicates store a copy of the terminal target on every child.
/// Limit total replacement bytes before copying a long tag into a wide tree.
fn inherit_target(
    children: &mut [Value],
    old: &str,
    new: &str,
    depth: usize,
    left: &mut usize,
) -> Result<()> {
    let bad = || {
        invalid(
            "outbound_map",
            "invalid logical rule or expansion limit exceeded",
        )
    };
    if !children.is_empty() && depth > super::rule_compiler::MAX_RULE_DEPTH {
        return Err(bad());
    }
    for child in children {
        let fields = child.as_object_mut().ok_or_else(bad)?;
        let target = fields.get_mut("outbound").ok_or_else(bad)?;
        if target.as_str() != Some(old) {
            return Err(bad());
        }
        *left = left.checked_sub(new.len()).ok_or_else(bad)?;
        *target = Value::from(new);
        if let Some(nested) = fields.get_mut("rules") {
            inherit_target(
                nested.as_array_mut().ok_or_else(bad)?,
                old,
                new,
                depth + 1,
                left,
            )?;
        }
    }
    Ok(())
}

pub(super) fn map_missing(
    batch: &mut [RuleConfig],
    base: &Config,
    mappings: &HashMap<String, String>,
) -> Result<usize> {
    if mappings.is_empty() {
        return Ok(0);
    }
    let path = "outbound_map";
    if mappings.len() > 128 {
        return Err(invalid(path, "too many policy names"));
    }
    let tags: HashSet<_> = base
        .outbounds
        .iter()
        .map(|node| node.tag.as_str())
        .collect();
    for (old, new) in mappings {
        check_target(old, path)?;
        check_target(new, path)?;
        let name = old.to_ascii_uppercase();
        if tags.contains(old.as_str())
            || !tags.contains(new.as_str())
            || matches!(name.as_str(), "DIRECT" | "REJECT" | "PASS" | "DROP")
            || name.starts_with("REJECT-")
            || name.starts_with("REJECT_")
        {
            return Err(invalid(
                path,
                "expected a missing policy and an existing outbound",
            ));
        }
    }
    let mut left = Config::MAX_PROFILE_BYTES;
    let mut used = HashSet::new();
    let mut count = 0;
    for rule in batch {
        if rule.rule_type == RuleType::SubRule {
            continue;
        }
        if let Some((name, target)) = mappings.get_key_value(&rule.outbound) {
            left = left
                .checked_sub(target.len())
                .ok_or_else(|| invalid(path, "expanded rules exceed document budget"))?;
            inherit_target(&mut rule.rules, name, target, 1, &mut left)?;
            rule.outbound.clone_from(target);
            used.insert(name);
            count += 1;
        }
    }
    if used.len() != mappings.len() {
        return Err(invalid(path, "unused policy mapping"));
    }
    Ok(count)
}

/// Some standalone rewrite lists use space-separated DOMAIN and IP filters.
/// Limit this dialect to complete built-in actions. A URL regex containing
/// spaces must never be mistaken for a route.
pub(super) fn spaced_filter(line: &str) -> Option<String> {
    let mut parts = inline_comment(line).split_ascii_whitespace();
    let kind = parts.next()?;
    let ip = matches!(kind, "IP-CIDR" | "IP-CIDR6");
    if !ip && !matches!(kind, "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD") {
        return None;
    }
    let value = parts.next()?;
    if value.contains(',') {
        return None;
    }
    let mut action = parts.next()?;
    if action == "url" && !ip {
        action = parts.next()?;
    }
    if !matches!(action, "DIRECT" | "REJECT") {
        return None;
    }
    let modifier = match parts.next() {
        None => "",
        Some("no-resolve") if ip && parts.next().is_none() => ",no-resolve",
        _ => return None,
    };
    Some(format!("{kind},{value},{action}{modifier}"))
}

pub(super) fn inline_comment(line: &str) -> &str {
    let mut quoted = None;
    let mut escaped = false;
    let mut space = false;
    for (i, c) in line.char_indices() {
        if std::mem::take(&mut escaped) {
            space = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if quoted == Some(c) {
            quoted = None;
        } else if quoted.is_none() {
            if matches!(c, '\'' | '"') {
                quoted = Some(c);
            } else if space && (matches!(c, '#' | ';') || line[i..].starts_with("//")) {
                return line[..i].trim_end();
            }
        }
        space = c.is_whitespace();
    }
    line
}

/// Normalize the action before expanding nested predicates. Preserve supported
/// modifiers for the compiler, including on a normalized rejection.
pub(super) fn normalize(line: &str) -> (Cow<'_, str>, bool) {
    let line = inline_comment(line);
    let original = || (Cow::Borrowed(line), false);
    let Some((kind, _)) = line.split_once(',') else {
        return original();
    };
    let kind = kind.trim().to_ascii_lowercase();
    let domain = matches!(
        kind.as_str(),
        "domain"
            | "domain-suffix"
            | "domain-keyword"
            | "domain-wildcard"
            | "domain-set"
            | "url-regex"
            | "rule-set"
    );
    let ip = matches!(
        kind.as_str(),
        "ip-cidr" | "ip-cidr6" | "ip-asn" | "geoip" | "rule-set"
    );
    let early_flow = matches!(
        kind.as_str(),
        "and"
            | "or"
            | "not"
            | "dest-port"
            | "dst-port"
            | "src-port"
            | "src-ip"
            | "src-ip-cidr"
            | "src-ip-cidr6"
    );
    let (mut early, mut extended, mut no_resolve) = (false, false, false);
    let mut rest = line;
    while let Some((head, last)) = rest.rsplit_once(',') {
        match last.trim().to_ascii_lowercase().as_str() {
            "pre-matching" if !early && (ip || domain || early_flow) => early = true,
            "extended-matching" if !extended && domain => extended = true,
            "no-resolve" if !no_resolve && ip => no_resolve = true,
            _ => break,
        }
        rest = head;
    }
    let Some((condition, action)) = rest.rsplit_once(',') else {
        return original();
    };
    // A list may omit the target, in which case the last field is a payload.
    if !condition.contains(',') && !matches!(kind.as_str(), "match" | "final") {
        return original();
    }
    let mut adapted = false;
    let action = match action.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => "DIRECT",
        "REJECT" => "REJECT",
        "REJECT-NO-DROP" => {
            adapted = true;
            "REJECT-NO-DROP"
        }
        "REJECT-DROP" => {
            adapted = true;
            "REJECT-DROP"
        }
        _ => return original(),
    };
    let modifier = if no_resolve { ",no-resolve" } else { "" };
    let extra = if extended { ",extended-matching" } else { "" };
    let priority = if early { ",pre-matching" } else { "" };
    (
        Cow::Owned(format!("{condition},{action}{modifier}{extra}{priority}")),
        adapted,
    )
}
