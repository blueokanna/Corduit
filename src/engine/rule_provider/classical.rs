use super::{ClassicalRuleType, CompiledRuleEntry};
use crate::engine::error::{Error, Result};
use crate::engine::geo::ipset::IpRangeSet;
use crate::engine::ruleset::succinct::DomainMatcher;
use crate::engine::ruleset::{
    DomainCondition, HeadlessRule, LogicalMode, MAX_LOGICAL_DEPTH, ProcessGlob, RuleBudget,
    TrafficCondition, Transport, append_port_ranges, compile_glob, compile_regex,
};
use ipnet::IpNet;
use std::borrow::Cow;

const MAX_TREE_NODES: usize = 4096;

pub(super) fn parse(line: &str, budget: &mut RuleBudget) -> Result<CompiledRuleEntry> {
    parse_with_scope(line, budget, false)
}

pub(super) fn parse_with_scope(
    line: &str,
    budget: &mut RuleBudget,
    pre_matching: bool,
) -> Result<CompiledRuleEntry> {
    let mut parser = Parser {
        remaining: line,
        budget,
        nodes: 0,
        pre_matching,
    };
    let entry = parser.rule(0)?;
    if !parser.remaining.trim().is_empty() {
        return Err(syntax("unexpected text after the rule"));
    }
    Ok(entry)
}

struct Parser<'a, 'b> {
    remaining: &'a str,
    budget: &'b mut RuleBudget,
    nodes: usize,
    pre_matching: bool,
}

impl<'a> Parser<'a, '_> {
    fn rule(&mut self, depth: usize) -> Result<CompiledRuleEntry> {
        if depth > MAX_LOGICAL_DEPTH {
            return Err(syntax(format!(
                "nesting exceeds {MAX_LOGICAL_DEPTH} levels"
            )));
        }
        self.nodes += 1;
        if self.nodes > MAX_TREE_NODES {
            return Err(syntax(format!(
                "logical rule exceeds {MAX_TREE_NODES} nodes"
            )));
        }
        self.budget.spend_entries(1)?;
        let end = self
            .remaining
            .find([',', '(', ')'])
            .ok_or_else(|| syntax("expected a rule type and comma"))?;
        let (kind, tail) = self.remaining.split_at(end);
        let kind = kind.trim().to_ascii_uppercase();
        self.remaining = tail
            .strip_prefix(',')
            .ok_or_else(|| syntax("expected a comma after the rule type"))?;
        let (mode, invert) = match kind.as_str() {
            "AND" => (LogicalMode::And, false),
            "OR" => (LogicalMode::Or, false),
            "NOT" => (LogicalMode::And, true),
            _ => {
                let payload = if depth == 0 {
                    std::mem::take(&mut self.remaining)
                } else {
                    self.leaf_payload()?
                };
                return leaf(&kind, payload, depth != 0 || self.pre_matching, self.budget);
            }
        };

        self.expect('(')?;
        let mut children = Vec::new();
        loop {
            self.expect('(')?;
            children.push(into_headless(self.rule(depth + 1)?)?);
            self.expect(')')?;
            if self.take(')') {
                break;
            }
            self.expect(',')?;
        }
        if invert && children.len() != 1 {
            return Err(syntax("NOT requires exactly one child"));
        }
        Ok(condition(HeadlessRule {
            logical: Some((mode, children)),
            invert,
            ..HeadlessRule::default()
        }))
    }

    fn leaf_payload(&mut self) -> Result<&'a str> {
        // Mihomo balances raw parentheses in the child payload, including regex
        // groups. A comma inside this child remains part of the leaf payload.
        let mut parens = 0;
        for (offset, byte) in self.remaining.bytes().enumerate() {
            match byte {
                b'(' => parens += 1,
                b')' if parens == 0 => {
                    let (payload, tail) = self.remaining.split_at(offset);
                    self.remaining = tail;
                    return Ok(payload);
                }
                b')' => parens -= 1,
                _ => {}
            }
        }
        Err(syntax("missing ')' after child rule"))
    }

    fn take(&mut self, delimiter: char) -> bool {
        let Some(tail) = self.remaining.trim_start().strip_prefix(delimiter) else {
            return false;
        };
        self.remaining = tail;
        true
    }

    fn expect(&mut self, delimiter: char) -> Result<()> {
        if self.take(delimiter) {
            Ok(())
        } else {
            Err(syntax(format!("expected '{delimiter}'")))
        }
    }
}

fn leaf(
    kind: &str,
    payload: &str,
    strict: bool,
    budget: &mut RuleBudget,
) -> Result<CompiledRuleEntry> {
    let invalid = || syntax(format!("unsupported or invalid {kind} rule"));
    let regex = matches!(
        kind,
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
    );
    let mut parts = payload.split(',').map(str::trim);
    let pattern = if regex {
        let payload = payload.trim();
        // Mihomo trims spaces around comma-separated tokens before rejoining them.
        if payload
            .split(',')
            .any(|part| part != part.trim_matches(' '))
        {
            let parts: Vec<_> = payload
                .split(',')
                .map(|part| part.trim_matches(' '))
                .collect();
            Cow::Owned(parts.join(","))
        } else {
            Cow::Borrowed(payload)
        }
    } else {
        Cow::Borrowed(parts.next().unwrap_or_default())
    };
    let pattern = pattern.as_ref();
    if pattern.is_empty() {
        return Err(invalid());
    }
    if kind == "IP-ASN" {
        let number = pattern.parse::<u32>().map_err(|_| invalid())?;
        let modifier = parts.next();
        if number == 0
            || !pattern.bytes().all(|b| b.is_ascii_digit())
            || modifier.is_some_and(|s| !s.eq_ignore_ascii_case("no-resolve"))
            || parts.next().is_some()
        {
            return Err(invalid());
        }
        return Ok(CompiledRuleEntry::IpAsn {
            number,
            no_resolve: modifier.is_some(),
        });
    }
    if (strict || matches!(kind, "PROTOCOL" | "HOSTNAME-TYPE")) && !regex {
        let (mut src, mut no_resolve) = (false, false);
        for modifier in parts.clone() {
            if modifier.eq_ignore_ascii_case("src")
                && !src
                && matches!(kind, "IP-CIDR" | "IP-CIDR6")
            {
                src = true;
            } else if modifier.eq_ignore_ascii_case("no-resolve")
                && !no_resolve
                && matches!(kind, "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR")
            {
                no_resolve = true;
            } else {
                return Err(syntax(format!("unexpected parameter in {kind} rule")));
            }
        }
    }
    if regex || kind.ends_with("-WILDCARD") {
        budget.spend_regexes(1)?;
    } else if kind == "DOMAIN-KEYWORD" {
        budget.spend_keywords(1)?;
    }

    let rule_type = match kind {
        "DOMAIN" => ClassicalRuleType::Domain,
        "DOMAIN-SUFFIX" => ClassicalRuleType::DomainSuffix,
        "DOMAIN-KEYWORD" => ClassicalRuleType::DomainKeyword,
        "DOMAIN-REGEX" => ClassicalRuleType::DomainRegex,
        "IP-CIDR" | "IP-CIDR6" => {
            let (mut src, mut no_resolve) = (false, false);
            for modifier in parts {
                src |= modifier.eq_ignore_ascii_case("src");
                no_resolve |= modifier.eq_ignore_ascii_case("no-resolve");
            }
            if src {
                ClassicalRuleType::SrcIpCidr
            } else if no_resolve {
                return pattern
                    .parse()
                    .map(CompiledRuleEntry::IpCidrNoResolve)
                    .map_err(|_| invalid());
            } else {
                ClassicalRuleType::IpCidr
            }
        }
        "SRC-IP-CIDR" | "SRC-IP" => ClassicalRuleType::SrcIpCidr,
        "PROCESS-NAME" => ClassicalRuleType::ProcessName,
        _ => {
            let mut rule = HeadlessRule::default();
            match kind {
                "DOMAIN-WILDCARD" => {
                    rule.domains = Some(DomainCondition::Glob(compile_glob(pattern)?))
                }
                "PROCESS-PATH" => rule.process_paths.push(pattern.into()),
                "PROCESS-NAME-REGEX" => rule.process_name_regexes.push(compile_regex(pattern)?),
                "PROCESS-PATH-REGEX" => rule.process_path_regexes.push(compile_regex(pattern)?),
                "PROCESS-NAME-WILDCARD" => {
                    rule.process_glob = Some(Box::new(ProcessGlob::Name(compile_glob(pattern)?)))
                }
                "PROCESS-PATH-WILDCARD" => {
                    rule.process_glob = Some(Box::new(ProcessGlob::Path(compile_glob(pattern)?)))
                }
                "NETWORK" => rule
                    .network
                    .push(Transport::parse(pattern).ok_or_else(invalid)?),
                "PROTOCOL" => {
                    rule.traffic = Some(TrafficCondition::protocol(pattern).ok_or_else(invalid)?)
                }
                "HOSTNAME-TYPE" => {
                    rule.traffic = Some(TrafficCondition::hostname(pattern).ok_or_else(invalid)?)
                }
                "DST-PORT" | "DEST-PORT" | "SRC-PORT" => {
                    let ports = if kind != "SRC-PORT" {
                        &mut rule.ports
                    } else {
                        &mut rule.src_ports
                    };
                    for (i, part) in pattern.split('/').enumerate() {
                        if i != 0 {
                            budget.spend_entries(1)?;
                        }
                        append_port_ranges(ports, part, budget)?;
                    }
                }
                _ => return Err(invalid()),
            }
            if rule.condition_count() == 0 {
                return Err(invalid());
            }
            return Ok(condition(rule));
        }
    };
    let regex = if rule_type == ClassicalRuleType::DomainRegex {
        let compiled = compile_regex(pattern);
        if strict {
            Some(compiled?)
        } else {
            compiled.ok()
        }
    } else {
        None
    };
    Ok(CompiledRuleEntry::Classical {
        rule_type,
        pattern: if kind == "SRC-IP" && !pattern.contains('/') {
            IpNet::from(pattern.parse::<std::net::IpAddr>().map_err(|_| invalid())?).to_string()
        } else {
            pattern.to_owned()
        },
        regex,
    })
}

fn into_headless(entry: CompiledRuleEntry) -> Result<HeadlessRule> {
    let mut rule = HeadlessRule::default();
    match entry {
        CompiledRuleEntry::ClassicalCondition(condition) => return Ok(*condition),
        CompiledRuleEntry::IpCidrNoResolve(network) => {
            rule.ip_cidr = Some(ip_set(network));
            rule.ip_cidr_no_resolve = true;
        }
        CompiledRuleEntry::Classical {
            rule_type,
            pattern,
            regex,
        } => match rule_type {
            ClassicalRuleType::Domain | ClassicalRuleType::DomainSuffix => {
                let fields = [pattern];
                let domains = match rule_type {
                    ClassicalRuleType::Domain => DomainMatcher::build(fields, []),
                    _ => DomainMatcher::build([], fields),
                };
                if domains.is_empty() {
                    return Err(syntax("invalid domain child"));
                }
                rule.domains = Some(DomainCondition::Marked(domains));
            }
            ClassicalRuleType::DomainKeyword => rule.domain_keywords.push(pattern.into()),
            ClassicalRuleType::DomainRegex => rule.domain_regexes.extend(regex),
            ClassicalRuleType::IpCidr | ClassicalRuleType::SrcIpCidr => {
                let network = pattern
                    .parse()
                    .map_err(|_| syntax(format!("invalid CIDR child '{pattern}'")))?;
                if rule_type == ClassicalRuleType::IpCidr {
                    rule.ip_cidr = Some(ip_set(network));
                } else {
                    rule.src_ip_cidr = Some(ip_set(network));
                }
            }
            ClassicalRuleType::ProcessName => rule.process_names.push(pattern.into()),
        },
        _ => return Err(syntax("unsupported child rule")),
    }
    Ok(rule)
}

fn ip_set(network: IpNet) -> IpRangeSet {
    let mut set = IpRangeSet::new();
    set.insert_net(network);
    set.finish();
    set
}

fn condition(rule: HeadlessRule) -> CompiledRuleEntry {
    CompiledRuleEntry::ClassicalCondition(Box::new(rule))
}

fn syntax(message: impl std::fmt::Display) -> Error {
    Error::config(format!("Invalid Mihomo classical rule: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ruleset::MAX_GLOB_BYTES;

    #[test]
    fn refuses_ambiguous_or_unsafe_logical_syntax() {
        for line in [
            "AND,()",
            "AND,(DOMAIN,example.test)",
            "OR,((DOMAIN,example.test),)",
            "OR,((DOMAIN,example.test),,(DOMAIN,another.test))",
            "OR,((DOMAIN,example.test)(DOMAIN,another.test))",
            "OR,((DOMAIN,example.test)junk,(DOMAIN,another.test))",
            "AND,((DOMAIN,example.test)),DIRECT",
            "AND,((DOMAIN,example.test),(NETWORK,udp)",
            "NOT,((DOMAIN,example.test),(NETWORK,udp))",
            "NOT,((IP-CIDR,not-a-cidr))",
            "NOT,((DOMAIN,example.test,PROXY))",
            "NOT,((MATCH,all))",
            "NOT,((RULE-SET,other))",
            "NOT,((PROCESS-NAME-REGEX,(?=unsupported)))",
            "NOT,((DOMAIN-REGEX,unbalanced[)])",
        ] {
            assert!(parse(line, &mut RuleBudget::default()).is_err(), "{line}");
        }
    }

    #[test]
    fn bounds_depth_width_and_nested_regex_work() {
        let nested = |depth| {
            format!(
                "{}DOMAIN,test.example{}",
                "NOT,((".repeat(depth),
                "))".repeat(depth)
            )
        };
        assert!(parse(&nested(MAX_LOGICAL_DEPTH), &mut RuleBudget::default()).is_ok());
        let error = parse(&nested(10_000), &mut RuleBudget::default()).unwrap_err();
        assert!(error.to_string().contains("nesting"), "{error}");

        let wide = format!(
            "OR,({}(DOMAIN,example.test))",
            "(DOMAIN,example.test),".repeat(MAX_TREE_NODES - 1)
        );
        let error = parse(&wide, &mut RuleBudget::default()).unwrap_err();
        assert!(error.to_string().contains("nodes"), "{error}");

        let oversized = format!("DOMAIN-WILDCARD,{}", "?".repeat(MAX_GLOB_BYTES + 1));
        let error = parse(&oversized, &mut RuleBudget::default()).unwrap_err();
        assert!(error.to_string().contains("bytes"), "{error}");

        let mut budget = RuleBudget::default();
        budget
            .spend_regexes(crate::engine::ruleset::MAX_RULE_SET_REGEXES - 1)
            .unwrap();
        let error = parse(
            "OR,((DOMAIN-WILDCARD,*.test),(PROCESS-NAME-REGEX,curl))",
            &mut budget,
        )
        .unwrap_err();
        assert!(error.to_string().contains("regular expressions"), "{error}");
    }
}
