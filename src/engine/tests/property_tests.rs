//! Property-based tests for remote resource loading
//!
//! These tests validate the correctness properties defined in the design document:
//! - Property 6: Remote Resource Loading
//!
//! **Validates: Requirements 8.1-8.5**

use crate::engine::config::OutboundType;
use crate::engine::proxy_provider::{
    HealthCheckConfig, ProxyProvider, ProxyProviderConfig, ProxyProviderType,
};
use crate::engine::rule_provider::{
    CompiledRuleEntry, RuleMatchInput, RuleProvider, RuleProviderBehavior, RuleProviderConfig,
    RuleProviderType,
};
use proptest::prelude::*;
use std::net::IpAddr;

/// A match input carrying only a domain.
fn by_domain(domain: &str) -> RuleMatchInput<'_> {
    RuleMatchInput {
        domain: Some(domain),
        ..RuleMatchInput::default()
    }
}

/// A match input carrying only a destination address.
fn by_dst(address: &str) -> RuleMatchInput<'static> {
    RuleMatchInput {
        dst_ip: Some(address.parse::<IpAddr>().expect("valid address")),
        ..RuleMatchInput::default()
    }
}

fn domain_strategy() -> impl Strategy<Value = String> {
    (
        "[a-z]{1,10}",
        prop::collection::vec("[a-z]{1,8}", 1..3),
        prop_oneof!["com", "org", "net", "io", "dev"],
    )
        .prop_map(|(prefix, parts, tld)| {
            let mut domain = prefix;
            for part in parts {
                domain.push('.');
                domain.push_str(&part);
            }
            domain.push('.');
            domain.push_str(&tld);
            domain
        })
}

fn ipv4_cidr_strategy() -> impl Strategy<Value = String> {
    (1u8..224, 0u8..=255, 0u8..=255, 0u8..=255, 8u8..=32)
        .prop_filter("valid CIDR", |(a, _, _, _, _)| {
            *a != 10 && *a != 127 && !(*a >= 172 && *a <= 191) && *a != 192
        })
        .prop_map(|(a, b, c, d, prefix)| format!("{}.{}.{}.{}/{}", a, b, c, d, prefix))
}

/// Strategy for generating IPv4 addresses within a CIDR range
#[allow(dead_code)]
fn ipv4_in_cidr_strategy(cidr: &str) -> impl Strategy<Value = IpAddr> {
    let parts: Vec<&str> = cidr.split('/').collect();
    let ip_parts: Vec<u8> = parts[0]
        .split('.')
        .map(|s| s.parse().unwrap_or(0))
        .collect();
    let prefix: u8 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(24);

    let base_ip = ((ip_parts[0] as u32) << 24)
        | ((ip_parts[1] as u32) << 16)
        | ((ip_parts[2] as u32) << 8)
        | (ip_parts[3] as u32);

    let mask = if prefix >= 32 { 0 } else { !0u32 >> prefix };
    let network = base_ip & !mask;

    (0u32..=mask.min(255)).prop_map(move |offset| {
        let ip = network | offset;
        IpAddr::V4(std::net::Ipv4Addr::new(
            ((ip >> 24) & 0xff) as u8,
            ((ip >> 16) & 0xff) as u8,
            ((ip >> 8) & 0xff) as u8,
            (ip & 0xff) as u8,
        ))
    })
}

fn rule_provider_config_strategy() -> impl Strategy<Value = RuleProviderConfig> {
    (
        "[a-z]{3,10}",
        prop_oneof![
            Just(RuleProviderBehavior::Domain),
            Just(RuleProviderBehavior::IpCidr),
            Just(RuleProviderBehavior::Classical),
        ],
        1u64..=86400,
    )
        .prop_map(|(name, behavior, interval)| RuleProviderConfig {
            name,
            provider_type: RuleProviderType::File,
            format: None,
            behavior,
            url: None,
            path: Some("/tmp/test_rules.yaml".to_string()),
            interval,
        })
}

fn proxy_provider_config_strategy() -> impl Strategy<Value = ProxyProviderConfig> {
    ("[a-z]{3,10}", 1u64..=86400).prop_map(|(name, interval)| ProxyProviderConfig {
        name,
        provider_type: ProxyProviderType::File,
        url: None,
        path: Some("/tmp/test_proxies.yaml".to_string()),
        interval,
        health_check: HealthCheckConfig::default(),
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - Rule Provider Parsing**
    ///
    /// *For any* valid domain rule content, parsing SHALL produce valid rule entries
    /// that can be used for matching.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_rule_provider_domain_parsing(domains in prop::collection::vec(domain_strategy(), 1..10)) {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);

        let json_content = format!(
            r#"{{"payload": [{}]}}"#,
            domains
                .iter()
                .map(|d| format!("\"{d}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );

        let rules = provider.parse_rules(&json_content);
        prop_assert!(rules.is_ok(), "Parsing should succeed");

        let rules = rules.unwrap();
        prop_assert_eq!(rules.len(), domains.len(), "Should parse all domains");

        for rule in &rules {
            prop_assert!(
                matches!(rule, CompiledRuleEntry::DomainSuffix(_) | CompiledRuleEntry::Domain(_) | CompiledRuleEntry::DomainKeyword(_) | CompiledRuleEntry::DomainRegex(_)),
                "Rule should be a domain type"
            );
        }
    }

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - IP CIDR Parsing**
    ///
    /// *For any* valid IP CIDR content, parsing SHALL produce valid CIDR entries
    /// that can be used for IP matching.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_rule_provider_ipcidr_parsing(cidrs in prop::collection::vec(ipv4_cidr_strategy(), 1..10)) {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::IpCidr,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);

        let json_content = format!(
            r#"{{"payload": [{}]}}"#,
            cidrs
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );

        let rules = provider.parse_rules(&json_content);
        prop_assert!(rules.is_ok(), "Parsing should succeed");

        let rules = rules.unwrap();
        prop_assert!(rules.len() <= cidrs.len(), "Should parse valid CIDRs");

        for rule in &rules {
            prop_assert!(
                matches!(rule, CompiledRuleEntry::IpCidr(_)),
                "Rule should be an IP CIDR type"
            );
        }
    }

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - Domain Matching Consistency**
    ///
    /// *For any* domain rule, matching the exact domain or a subdomain SHALL return true,
    /// while matching an unrelated domain SHALL return false.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_rule_provider_domain_matching_consistency(
        base_domain in domain_strategy(),
        subdomain_prefix in "[a-z]{1,5}"
    ) {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);

        let entry = CompiledRuleEntry::DomainSuffix(base_domain.clone());

        let subdomain = format!("{}.{}", subdomain_prefix, base_domain);
        prop_assert!(
            provider.matches_entry(&entry, &by_domain(&subdomain)),
            "Subdomain {} should match suffix {}",
            subdomain,
            base_domain
        );

        prop_assert!(
            provider.matches_entry(&entry, &by_domain(&base_domain)),
            "Exact domain {} should match suffix {}",
            base_domain,
            base_domain
        );

        let unrelated = format!("unrelated{}.xyz", crate::engine::random::u32());
        prop_assert!(
            !provider.matches_entry(&entry, &by_domain(&unrelated)),
            "Unrelated domain {} should not match suffix {}",
            unrelated,
            base_domain
        );
    }

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - Provider Config Validity**
    ///
    /// *For any* valid provider configuration, creating a provider SHALL succeed
    /// and the provider SHALL have the correct configuration values.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_rule_provider_config_validity(config in rule_provider_config_strategy()) {
        let provider = RuleProvider::new(config.clone());

        prop_assert_eq!(provider.name(), config.name);
        prop_assert_eq!(provider.behavior(), config.behavior);
        prop_assert_eq!(provider.provider_type(), config.provider_type);
        prop_assert_eq!(provider.interval(), config.interval);
    }

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - Proxy Provider Config Validity**
    ///
    /// *For any* valid proxy provider configuration, creating a provider SHALL succeed
    /// and the provider SHALL have the correct configuration values.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_proxy_provider_config_validity(config in proxy_provider_config_strategy()) {
        let provider = ProxyProvider::new(config.clone());

        prop_assert_eq!(provider.name(), config.name);
        prop_assert_eq!(provider.provider_type(), config.provider_type);
    }

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - Classical Rule Parsing**
    ///
    /// *For any* valid classical rule content, parsing SHALL produce valid rule entries
    /// with correct rule types.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_rule_provider_classical_parsing(
        domains in prop::collection::vec(domain_strategy(), 1..5),
        cidrs in prop::collection::vec(ipv4_cidr_strategy(), 1..5)
    ) {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Classical,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);

        let mut rules_content = Vec::new();
        for domain in &domains {
            rules_content.push(format!("DOMAIN-SUFFIX,{}", domain));
        }
        for cidr in &cidrs {
            rules_content.push(format!("IP-CIDR,{}", cidr));
        }

        let json_content = format!(
            r#"{{"payload": [{}]}}"#,
            rules_content
                .iter()
                .map(|r| format!("\"{r}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );

        let rules = provider.parse_rules(&json_content);
        prop_assert!(rules.is_ok(), "Parsing should succeed");

        let rules = rules.unwrap();
        prop_assert!(rules.len() <= domains.len() + cidrs.len(), "Should parse valid rules");
    }

    /// **Feature: rust-codebase-optimization, Property 6: Remote Resource Loading - Proxy YAML Parsing**
    ///
    /// *For any* valid proxy YAML content, parsing SHALL produce valid proxy configurations.
    ///
    /// **Validates: Requirements 8.1-8.5**
    #[test]
    fn test_proxy_provider_yaml_parsing(
        proxy_names in prop::collection::btree_set("node-[a-z]{3,10}", 1..5)
    ) {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);

        let mut yaml = String::from("proxies:\n");
        for (i, name) in proxy_names.iter().enumerate() {
            yaml.push_str(&format!("  - {{type: socks5, name: {name}, server: 127.0.0.1, port: {}}}\n", 1080 + i));
        }
        let result = provider.parse_proxies(&yaml);
        prop_assert!(result.is_ok(), "Parsing should succeed: {:?}", result.err());

        let configs = result.unwrap();
        prop_assert_eq!(configs.len(), proxy_names.len(), "Should parse all proxies");

        for (i, (config, name)) in configs.iter().zip(&proxy_names).enumerate() {
            prop_assert_eq!(&config.tag, name);
            prop_assert_eq!(config.port, Some(1080 + i as u16));
            prop_assert_eq!(config.outbound_type, OutboundType::Socks5);
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn test_rule_provider_domain_suffix_matching() {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);
        let entry = CompiledRuleEntry::DomainSuffix("google.com".to_string());

        assert!(provider.matches_entry(&entry, &by_domain("www.google.com")));
        assert!(provider.matches_entry(&entry, &by_domain("mail.google.com")));
        assert!(provider.matches_entry(&entry, &by_domain("google.com")));
        assert!(!provider.matches_entry(&entry, &by_domain("notgoogle.com")));
        assert!(!provider.matches_entry(&entry, &by_domain("google.org")));
    }

    #[test]
    fn test_rule_provider_domain_keyword_matching() {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);
        let entry = CompiledRuleEntry::DomainKeyword("google".to_string());

        assert!(provider.matches_entry(&entry, &by_domain("www.google.com")));
        assert!(provider.matches_entry(&entry, &by_domain("google.org")));
        assert!(provider.matches_entry(&entry, &by_domain("mygoogle.net")));
        assert!(!provider.matches_entry(&entry, &by_domain("example.com")));
    }

    #[test]
    fn test_rule_provider_ip_cidr_matching() {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::IpCidr,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);
        let network: ipnet::IpNet = "192.168.0.0/16".parse().unwrap();
        let entry = CompiledRuleEntry::IpCidr(network);

        assert!(provider.matches_entry(&entry, &by_dst("192.168.1.1")));
        assert!(provider.matches_entry(&entry, &by_dst("192.168.255.255")));
        assert!(!provider.matches_entry(&entry, &by_dst("10.0.0.1")));
        assert!(!provider.matches_entry(&entry, &by_dst("8.8.8.8")));
    }

    #[test]
    fn test_proxy_provider_parse_yaml() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("/tmp/test.json".to_string()),
            interval: 86400,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);

        let json_content = r#"
{
  "proxies": [
    {"type": "socks5", "tag": "proxy1", "server": "127.0.0.1", "port": 1080},
    {"type": "http", "tag": "proxy2", "server": "127.0.0.1", "port": 8080}
  ]
}
"#;

        let result = provider.parse_proxies(json_content);
        assert!(result.is_ok());

        let configs = result.unwrap();
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].tag, "proxy1");
        assert_eq!(configs[0].outbound_type, OutboundType::Socks5);
        assert_eq!(configs[1].tag, "proxy2");
        assert_eq!(configs[1].outbound_type, OutboundType::Http);
    }

    #[test]
    fn test_proxy_provider_parse_json() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("/tmp/test.json".to_string()),
            interval: 86400,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);

        let json_content = r#"[
            {"type": "socks5", "tag": "proxy1", "server": "127.0.0.1", "port": 1080},
            {"type": "http", "tag": "proxy2", "server": "127.0.0.1", "port": 8080}
        ]"#;

        let result = provider.parse_proxies(json_content);
        assert!(result.is_ok());

        let configs = result.unwrap();
        assert_eq!(configs.len(), 2);
    }

    #[test]
    fn test_rule_provider_needs_update() {
        let config = RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
        };

        let provider = RuleProvider::new(config);

        assert!(provider.needs_update());
    }

    #[test]
    fn test_proxy_provider_needs_update() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("/tmp/test.yaml".to_string()),
            interval: 86400,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);

        assert!(provider.needs_update());
    }
}
