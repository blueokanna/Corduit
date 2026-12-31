//! Shared predicate compilation for offline validation and live rule tables.
mod url;
use super::{Config, Mode, RuleConfig, RuleType};
use crate::engine::error::{Error, Result};
use crate::engine::predicate as wasm;
use crate::engine::ruleset::{
    TrafficCondition, Transport as Network, compile_glob, compile_literal_glob, compile_regex,
    compile_regex_with_case, parse_port_ranges,
};
use ipnet::IpNet;
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

/// Nesting limit for `and` / `or` / `not` rules. A cycle is impossible in a
/// tree, but a deeply nested config would otherwise recurse until the stack
/// gives out during compilation.
pub(in crate::engine) const MAX_RULE_DEPTH: usize = 8;

#[derive(Debug)]
pub(in crate::engine) struct CompiledRule {
    pub(in crate::engine) rule_type: RuleType,
    /// Canonical pattern. Domain and process patterns are lowercased once at
    /// compile time so matching never allocates or re-parses.
    pub(in crate::engine) pattern: String,
    pub(in crate::engine) outbound: String,
    pub(in crate::engine) matcher: Matcher,
    /// `no-resolve` skips the lookup but can reuse an earlier answer.
    pub(in crate::engine) no_resolve: bool,
    pub(in crate::engine) extended_matching: bool,
    pub(in crate::engine) pre_matching: bool,
    pub(in crate::engine) reject_tinygif: bool,
    pub(in crate::engine) reject_drop: Option<bool>,
    /// Connections this rule has decided since it was compiled.
    pub(in crate::engine) hits: AtomicU64,
}

/// Each rule needs at most one compiled operand. Keep large, rare programs
/// out of the contiguous rule table, including the common exact-domain case.
#[derive(Debug)]
pub(in crate::engine) enum Matcher {
    Text,
    Regex(Box<Regex>),
    FixedUrl(Box<url::FixedUrl>),
    Glob(Box<regex::bytes::Regex>),
    Wasm(Arc<wasm::Program>),
    Ip(IpNet),
    Ports(Box<[(u16, u16)]>),
    Numbers(Box<[(u32, u32)]>),
    Network(Network),
    Traffic(TrafficCondition),
    Children(Box<[CompiledRule]>),
}

/// Check unreachable definitions too. Cache the longest path from each
/// table so a shared child cannot hide a depth violation on another path.
pub(in crate::engine) fn validate_sub_rules(config: &Config) -> Result<()> {
    if config.sub_rules.values().flatten().any(|r| r.pre_matching) {
        return Err(Error::config(
            "pre-matching is only available in the main table",
        ));
    }
    if config
        .rules
        .iter()
        .chain(config.sub_rules.values().flatten())
        .any(|r| r.pre_matching || r.reject_tinygif || r.reject_drop.is_some())
        && !config
            .outbounds
            .iter()
            .any(|node| node.tag == "REJECT" && node.outbound_type == super::OutboundType::Reject)
    {
        return Err(Error::config(
            "pre-matching and rejection policies require a REJECT outbound",
        ));
    }
    fn height<'a>(
        config: &'a Config,
        name: &'a str,
        depth: usize,
        heights: &mut HashMap<&'a str, Option<usize>>,
    ) -> Result<usize> {
        if depth > MAX_RULE_DEPTH {
            return Err(Error::config("SUB-RULE nesting exceeds 8 tables"));
        }
        if let Some(done) = heights.get(name) {
            return done.ok_or_else(|| Error::config(format!("SUB-RULE cycle at '{name}'")));
        }
        let table = config
            .sub_rules
            .get(name)
            .ok_or_else(|| Error::config(format!("Unknown SUB-RULE table '{name}'")))?;
        if table.is_empty()
            || name.trim().is_empty()
            || name.trim() != name
            || name.contains(char::is_control)
        {
            return Err(Error::config(
                "SUB-RULE requires a valid name and a nonempty table",
            ));
        }
        heights.insert(name, None);
        let mut longest = 1;
        for rule in table.iter().filter(|r| r.rule_type == RuleType::SubRule) {
            longest = longest.max(1 + height(config, &rule.outbound, depth + 1, heights)?);
        }
        if longest > MAX_RULE_DEPTH {
            return Err(Error::config("SUB-RULE nesting exceeds 8 tables"));
        }
        heights.insert(name, Some(longest));
        Ok(longest)
    }
    let mut heights = HashMap::new();
    for name in config.sub_rules.keys().chain(
        config
            .rules
            .iter()
            .filter(|r| r.rule_type == RuleType::SubRule)
            .map(|r| &r.outbound),
    ) {
        height(config, name, 1, &mut heights)?;
    }
    Ok(())
}

pub(in crate::engine) fn compile_table(
    rules: &[RuleConfig],
    budget: &mut wasm::Budget,
) -> Result<Vec<CompiledRule>> {
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in rules {
        compiled.push(compile_rule(rule, 0, budget)?);
    }
    Ok(compiled)
}

/// Validate one profile against a single module budget, including named tables.
#[derive(Default)]
pub(super) struct PredicateValidator {
    budget: wasm::Budget,
}

impl PredicateValidator {
    pub(super) fn new(config: &Config) -> Result<Self> {
        Ok(Self {
            budget: wasm::Budget::with_scripts(&config.wasm_scripts)?,
        })
    }

    pub(super) fn validate(&mut self, rule: &RuleConfig) -> Result<()> {
        compile_matcher(rule, 0, &mut self.budget).map(drop)
    }
}

/// Decode and compile one level of nested rules.
///
/// Children arrive as untyped values because `RuleConfig` cannot hold a
/// `Vec<RuleConfig>` — see the field's own note. Check the depth before
/// decoding each level.
fn compile_nested_rules(
    rules: &[nextjson::Value],
    depth: usize,
    budget: &mut wasm::Budget,
) -> Result<Vec<CompiledRule>> {
    if depth > MAX_RULE_DEPTH {
        return Err(Error::config(format!(
            "Routing rules nest deeper than {MAX_RULE_DEPTH} levels"
        )));
    }

    let mut compiled = Vec::with_capacity(rules.len());
    for value in rules {
        let rule: RuleConfig = nextjson::from_value(value.clone())
            .map_err(|error| Error::config(format!("Invalid nested routing rule: {error}")))?;
        compiled.push(compile_rule(&rule, depth, budget)?);
    }
    Ok(compiled)
}

fn early_predicate(kind: RuleType) -> bool {
    use RuleType::*;
    matches!(
        kind,
        Domain
            | DomainSuffix
            | DomainKeyword
            | DomainWildcard
            | IpCidr
            | IpAsn
            | Geoip
            | SrcIpCidr
            | DstPort
            | SrcPort
            | RuleSet
            | And
            | Or
            | Not
    )
}

fn early_child(rule: &CompiledRule) -> bool {
    early_predicate(rule.rule_type)
        && match &rule.matcher {
            Matcher::Children(children) => children.iter().all(early_child),
            _ => true,
        }
}

fn compile_matcher(rule: &RuleConfig, depth: usize, budget: &mut wasm::Budget) -> Result<Matcher> {
    let rule_type = rule.rule_type;
    if rule.reject_drop.is_some()
        && (depth != 0
            || rule_type == RuleType::SubRule
            || rule.outbound != "REJECT"
            || rule.reject_tinygif)
    {
        return Err(Error::config(
            "reject-drop requires a top-level REJECT without a GIF response",
        ));
    }
    if rule.reject_tinygif
        && (depth != 0 || rule_type != RuleType::UrlRegex || rule.outbound != "REJECT")
    {
        return Err(Error::config(
            "REJECT-TINYGIF requires a top-level URL rejection",
        ));
    }
    if rule.pre_matching && (depth != 0 || rule.outbound != "REJECT" || !early_predicate(rule_type))
    {
        return Err(Error::config(
            "pre-matching requires a supported top-level rejection",
        ));
    }
    if rule.extended_matching
        && !matches!(
            rule_type,
            RuleType::Domain
                | RuleType::DomainSuffix
                | RuleType::DomainKeyword
                | RuleType::DomainWildcard
                | RuleType::RuleSet
                | RuleType::UrlRegex
        )
    {
        return Err(Error::config(
            "extended-matching requires a domain, URL or rule-set predicate",
        ));
    }
    let outbound = rule.outbound.as_str();

    if rule_type == RuleType::SubRule
        && (depth != 0 || rule.rules.len() != 1 || !rule.payload.is_empty())
    {
        return Err(Error::config("SUB-RULE requires a single top-level guard"));
    }
    let children = if matches!(
        rule_type,
        RuleType::And | RuleType::Or | RuleType::Not | RuleType::SubRule
    ) {
        let children = compile_nested_rules(&rule.rules, depth + 1, budget)?;
        if rule.pre_matching && !children.iter().all(early_child) {
            return Err(Error::config("unsupported logical pre-matching operand"));
        }
        match rule_type {
            RuleType::And | RuleType::Or if children.is_empty() => {
                return Err(Error::config(format!(
                    "{rule_type:?} rule for '{outbound}' has no child rules"
                )));
            }
            RuleType::Not if children.len() != 1 => {
                return Err(Error::config(format!(
                    "not rule for '{outbound}' takes exactly one child rule, got {}",
                    children.len()
                )));
            }
            _ => {}
        }
        children
    } else {
        Vec::new()
    };

    // `match` is the catch-all and the combinators carry their condition in
    // their children, so an empty payload is only wrong anywhere else.
    if !matches!(
        rule_type,
        RuleType::And | RuleType::Or | RuleType::Not | RuleType::Match | RuleType::SubRule
    ) && rule.payload.trim().is_empty()
    {
        return Err(Error::config(format!(
            "{rule_type:?} rule for '{outbound}' has an empty payload"
        )));
    }

    if rule_type == RuleType::ProxyMode && Mode::parse(rule.payload.trim()).is_none() {
        return Err(Error::config(format!(
            "proxy-mode rule for '{outbound}' names '{}'; expected 'rule', 'global' or \
             'direct'",
            rule.payload
        )));
    }

    if !rule.rules.is_empty() && children.is_empty() {
        return Err(Error::config("Only logical rules accept child rules"));
    }
    if rule.no_resolve
        && !matches!(
            rule_type,
            RuleType::IpCidr
                | RuleType::IpSuffix
                | RuleType::IpAsn
                | RuleType::Geoip
                | RuleType::RuleSet
        )
    {
        return Err(Error::config(
            "no-resolve requires a destination IP rule or rule set",
        ));
    }
    let matcher = match rule_type {
        RuleType::UrlRegex => match url::FixedUrl::parse(&rule.payload) {
            Some(fixed) => Matcher::FixedUrl(Box::new(fixed)),
            None => Matcher::Regex(Box::new(compile_regex_with_case(&rule.payload, false)?)),
        },
        RuleType::UserAgent => Matcher::Glob(Box::new(compile_literal_glob(&rule.payload)?)),
        RuleType::HttpMethod => {
            for method in rule.payload.split('/') {
                if method.is_empty()
                    || !method.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
                    })
                {
                    return Err(Error::config(
                        "HTTP-METHOD expects slash-separated HTTP tokens",
                    ));
                }
            }
            Matcher::Text
        }
        RuleType::DomainRegex | RuleType::ProcessNameRegex | RuleType::ProcessPathRegex => {
            Matcher::Regex(Box::new(compile_regex(&rule.payload)?))
        }
        RuleType::DomainWildcard
        | RuleType::ProcessNameWildcard
        | RuleType::ProcessPathWildcard => Matcher::Glob(Box::new(compile_glob(&rule.payload)?)),
        RuleType::Wasm => Matcher::Wasm(Arc::new(wasm::Program::compile(&rule.payload, budget)?)),
        RuleType::Script => Matcher::Wasm(budget.script(&rule.payload)?),
        RuleType::IpCidr | RuleType::SrcIpCidr | RuleType::IpSuffix | RuleType::SrcIpSuffix => {
            Matcher::Ip(
                rule.payload.trim().parse::<IpNet>().map_err(|e| {
                    Error::config(format!("Invalid IP mask '{}': {e}", rule.payload))
                })?,
            )
        }
        RuleType::SrcPort | RuleType::DstPort | RuleType::InPort => {
            Matcher::Ports(compile_port_ranges(&rule.payload)?.into_boxed_slice())
        }
        RuleType::Uid
        | RuleType::ProcessPid
        | RuleType::Dscp
        | RuleType::IpAsn
        | RuleType::SrcIpAsn => compile_numbers(rule_type, &rule.payload)?,
        RuleType::And | RuleType::Or | RuleType::Not | RuleType::SubRule => {
            Matcher::Children(children.into_boxed_slice())
        }
        RuleType::InType | RuleType::InUser
            if rule.payload.split('/').any(|p| p.trim().is_empty()) =>
        {
            return Err(Error::config("Empty inbound alternative"));
        }
        RuleType::Network => Matcher::Network(Network::parse(&rule.payload).ok_or_else(|| {
            Error::config(format!(
                "Invalid network '{}': expected 'tcp' or 'udp'",
                rule.payload
            ))
        })?),
        RuleType::Protocol => Matcher::Traffic(
            TrafficCondition::protocol(&rule.payload)
                .ok_or_else(|| Error::config("Unsupported PROTOCOL predicate"))?,
        ),
        RuleType::HostnameType => {
            Matcher::Traffic(TrafficCondition::hostname(&rule.payload).ok_or_else(|| {
                Error::config("HOSTNAME-TYPE expects IPv4, IPv6, DOMAIN or SIMPLE")
            })?)
        }
        _ => Matcher::Text,
    };

    Ok(matcher)
}

fn compile_rule(
    rule: &RuleConfig,
    depth: usize,
    budget: &mut wasm::Budget,
) -> Result<CompiledRule> {
    let matcher = compile_matcher(rule, depth, budget)?;
    let rule_type = rule.rule_type;
    let pattern = if rule_type == RuleType::Wasm {
        String::new()
    } else if matches!(
        rule_type,
        RuleType::Domain
            | RuleType::DomainSuffix
            | RuleType::DomainKeyword
            | RuleType::ProcessName
            | RuleType::ProcessPath
            | RuleType::InType
            | RuleType::InUser
            | RuleType::InName
    ) {
        rule.payload.trim().to_ascii_lowercase()
    } else {
        rule.payload.clone()
    };

    Ok(CompiledRule {
        rule_type,
        pattern,
        outbound: rule.outbound.clone(),
        matcher,
        no_resolve: rule.no_resolve,
        extended_matching: rule.extended_matching,
        pre_matching: rule.pre_matching,
        reject_tinygif: rule.reject_tinygif,
        reject_drop: rule.reject_drop,
        hits: AtomicU64::new(0),
    })
}

/// Clash uses slash-separated alternatives, native profiles also use commas.
pub(in crate::engine) fn compile_port_ranges(pattern: &str) -> Result<Vec<(u16, u16)>> {
    if pattern.contains(':') {
        return Err(Error::config("Expected a port or a hyphenated port range"));
    }
    parse_port_ranges(pattern.split('/'))
}

fn compile_numbers(kind: RuleType, pattern: &str) -> Result<Matcher> {
    let invalid = || Error::config(format!("Invalid {kind:?} number or range"));
    let number = |s: &str| {
        let s = s.trim();
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        s.parse::<u32>().map_err(|_| invalid())
    };
    let mut ranges = Vec::new();
    for piece in pattern.split('/') {
        let (a, b) = piece.split_once('-').unwrap_or((piece, piece));
        let (lo, hi) = (number(a)?, number(b)?);
        if lo > hi
            || (kind == RuleType::Dscp && hi > 63)
            || (matches!(
                kind,
                RuleType::ProcessPid | RuleType::IpAsn | RuleType::SrcIpAsn
            ) && lo == 0)
        {
            return Err(invalid());
        }
        ranges.push((lo, hi));
    }
    Ok(Matcher::Numbers(ranges.into_boxed_slice()))
}
