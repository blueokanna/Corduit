//! Strict, offline import. No runtime providers, listeners or global settings are touched.
pub(crate) mod codec;
mod edits;
pub use edits::{
    ImportReport, ModuleImportOptions, ModuleRepair, ProfileEdits, SystemProxyEdits,
    SystemProxyExceptions, presets,
};
mod links;
mod nodes;
mod openvpn;
mod policy;
use super::fields::{invalid, text, unknown};
pub(in crate::engine) use nodes::provider_candidates;
pub(crate) use nodes::provider_nodes;
mod providers;
mod rules;
mod settings;
mod sing_box;
mod sudoku_link;
#[cfg(test)]
mod tests;
mod vless_link;
mod yaml;

use super::subscriptions::{ProxyProviderConfig, RuleProviderConfig};
use super::*;
use crate::common::json_map::CheckedValue;
use crate::engine::error::{Error, Result};
use nextjson::{Map, NsonSchema, TypeSchema, Value};
use std::collections::HashSet;

pub use rules::parse_clash_rule;

/// A native profile including its own provider declarations. Serialized JSON contains secrets.
#[derive(Clone, NsonSerialize)]
pub struct ImportedConfig {
    #[njson(flatten)]
    pub config: Config,
    pub proxy_providers: Vec<ProxyProviderConfig>,
    pub rule_providers: Vec<RuleProviderConfig>,
}

impl std::fmt::Debug for ImportedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedConfig")
            .field("outbounds", &self.config.outbounds.len())
            .field("rules", &self.config.rules.len())
            .finish_non_exhaustive()
    }
}

impl Config {
    pub(crate) const MAX_PROFILE_BYTES: usize = 16 * 1024 * 1024;

    /// Import native or Clash-shaped JSON, including provider metadata, without loading it.
    pub fn import_json(input: &str) -> Result<ImportedConfig> {
        import_config_json(input)
    }

    /// Decode one YAML profile, then run the same offline checks as JSON import.
    pub fn import_yaml(input: &str) -> Result<ImportedConfig> {
        import_value(yaml::decode(input)?)
    }

    /// Decode TOML without guessing the format on a parse failure.
    pub fn import_toml(input: &str) -> Result<ImportedConfig> {
        import_value(codec::toml(input)?)
    }

    /// Decode a single bounded RustBinary profile, including provider declarations.
    pub fn import_binary(input: &[u8]) -> Result<ImportedConfig> {
        if input.is_empty() || input.len() > Self::MAX_PROFILE_BYTES {
            return Err(invalid("$", "invalid binary profile length"));
        }
        let CheckedValue(doc) = codec::binary_options()
            .deserialize(input)
            .map_err(|_| invalid("$", "invalid RustBinary profile or duplicate key"))?;
        import_value(doc)
    }

    pub(crate) fn import_text(input: &str) -> Result<ImportedConfig> {
        import_value(codec::profile_text(input)?)
    }

    /// Decode JSON, YAML, proxy links or a self-contained OpenVPN client file
    /// without opening endpoint credentials or accepting provider file paths.
    pub fn import_portable_text(input: &str) -> Result<ImportedConfig> {
        Self::import_portable(codec::profile_text(input)?)
    }

    /// Check endpoint references before protocol constructors can open files.
    /// A host still has to review listeners, providers and routes before activation.
    pub(in crate::engine) fn import_portable(doc: Value) -> Result<ImportedConfig> {
        let (mut profile, clash_nodes) = parse_profile(doc)?;
        for provider in &mut profile.proxy_providers {
            if provider.provider_type == subscriptions::ProxyProviderType::File {
                return Err(invalid(
                    "proxy-providers",
                    "file sources require a local profile",
                ));
            }
            provider.path = None;
        }
        for provider in &mut profile.rule_providers {
            if provider.provider_type == subscriptions::RuleProviderType::File {
                return Err(invalid(
                    "rule-providers",
                    "file sources require a local profile",
                ));
            }
            provider.path = None;
        }
        profile.check_portable_endpoints()?;
        profile.check(clash_nodes)?;
        Ok(profile)
    }

    /// Read a .toml, .rbin, .json, YAML, share list or .ovpn profile with a bounded allocation.
    pub fn import_file(path: impl AsRef<std::path::Path>) -> Result<ImportedConfig> {
        let path = path.as_ref();
        let bytes = codec::read_bounded(path)?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if ext.eq_ignore_ascii_case("rbin") {
            return Self::import_binary(&bytes);
        }
        let input =
            std::str::from_utf8(&bytes).map_err(|_| invalid("$", "expected UTF-8 profile"))?;
        if ext.eq_ignore_ascii_case("toml") {
            Self::import_toml(input)
        } else if ext.eq_ignore_ascii_case("json") {
            Self::import_json(input)
        } else {
            Self::import_text(input)
        }
    }
}

impl ImportedConfig {
    pub(in crate::engine) fn check_portable_endpoints(&self) -> Result<()> {
        for (i, inbound) in self.config.inbounds.iter().enumerate() {
            if matches!(
                inbound.inbound_type,
                InboundType::Tproxy | InboundType::Redir
            ) {
                return Err(invalid(
                    &format!("inbounds[{i}]"),
                    "transparent listeners require a local profile",
                ));
            }
            if matches!(
                inbound.inbound_type,
                InboundType::Trojan | InboundType::Vless | InboundType::GostRelay
            ) || (inbound.inbound_type == InboundType::Mitm
                && inbound.options.iter().any(|(key, value)| {
                    matches!(key.as_str(), "ca-key-file" | "ca-cert-file")
                        || (matches!(key.as_str(), "ca-key" | "ca-cert" | "upstream-ca-cert")
                            && !nodes::inline_pem(value))
                }))
            {
                return Err(invalid(
                    &format!("inbounds[{i}]"),
                    "TLS file references require a local profile",
                ));
            }
        }
        for (i, node) in self.config.outbounds.iter().enumerate() {
            nodes::check_portable(node)
                .map_err(|message| invalid(&format!("outbounds[{i}]"), message))?;
        }
        Ok(())
    }

    /// Export native YAML with provider declarations. The text contains credentials.
    pub fn to_yaml(&self) -> Result<String> {
        self.validate()?;
        let native = nextjson::to_value(self).map_err(|_| invalid("$", "cannot encode profile"))?;
        let block = nextjson::formats::encode_with(&native, nextjson::formats::Yaml)
            .ok()
            .and_then(|data| String::from_utf8(data).ok());
        if let Some(text) = block
            && yaml::decode(&text).is_ok_and(|doc| doc == native)
        {
            return Ok(text);
        }
        let flow = nextjson::to_string_pretty(&native)
            .map_err(|_| invalid("$", "cannot encode YAML flow document"))?;
        if !yaml::decode(&flow).is_ok_and(|doc| doc == native) {
            return Err(invalid(
                "$",
                "profile cannot be represented as YAML within limits",
            ));
        }
        Ok(flow)
    }

    /// Export the validated native profile. The result contains plaintext credentials.
    pub fn to_binary(&self) -> Result<Vec<u8>> {
        self.validate()?;
        codec::binary_options()
            .serialize(self)
            .map_err(|_| invalid("$", "cannot encode RustBinary profile within limits"))
    }

    /// Recheck a modified profile using only its declared providers.
    pub fn validate(&self) -> Result<()> {
        self.check(None)
    }

    fn check(&self, clash_nodes: Option<usize>) -> Result<()> {
        let config = &self.config;
        providers::validate(
            &self.proxy_providers,
            &self.rule_providers,
            clash_nodes.is_some(),
        )?;
        settings::validate(config)?;

        let tags = tracing::dispatcher::with_default(&tracing::Dispatch::none(), || {
            nodes::validate(self, clash_nodes)
        })?;
        let sets = self
            .rule_providers
            .iter()
            .map(|p| (p.name.as_str(), p.behavior))
            .collect();
        validator::ConfigValidator::validate_dns_providers(&config.dns, &sets)?;
        validator::ConfigValidator::validate_dns_outbounds(config)?;
        let mut predicates = rule_compiler::PredicateValidator::new(config)?;
        for (i, rule) in config.rules.iter().enumerate() {
            rules::validate(
                rule,
                &format!("rules[{i}]"),
                0,
                Some((&tags, &sets)),
                &mut predicates,
            )?;
        }
        for (name, table) in &config.sub_rules {
            for (i, rule) in table.iter().enumerate() {
                rules::validate(
                    rule,
                    &format!("sub-rules[{name}][{i}]"),
                    0,
                    Some((&tags, &sets)),
                    &mut predicates,
                )?;
            }
        }
        validator::ConfigValidator::validate_cross_references(config, &self.proxy_providers)
            .map_err(|_| invalid("$", "configuration failed engine validation"))
    }
}

/// Convert a complete JSON profile. Clash profiles without port keys default to a local
/// mixed listener on 7890. Explicit zero ports disable the corresponding listeners.
/// Provider contents and Geo databases are only resolved when the engine runs.
pub fn import_config_json(input: &str) -> Result<ImportedConfig> {
    import_value(codec::json(input)?)
}

pub(crate) fn split_ffi_profile(
    input: &str,
) -> Result<(Value, Vec<ProxyProviderConfig>, Vec<RuleProviderConfig>)> {
    let mut root = object(codec::json(input)?, "$")?;
    if let Some(dns) = root.get_mut("dns").and_then(Value::as_object_mut) {
        for key in [
            "enhanced-mode",
            "fake-ip-range",
            "fake-ip-filter",
            "fake-ip-filter-mode",
            "always-real-ip",
            "fake-ip-ttl",
        ] {
            rename(dns, key, &key.replace('-', "_"), "dns")?;
        }
    }
    if let Some(value) = root.remove("general") {
        let mut fields = object(value, "general")?;
        settings::normalize_tun(&mut root, &mut fields)?;
        root.insert("general".into(), Value::Object(fields));
    }
    let (proxies, rules) = providers::read(&mut root, false)?;
    providers::validate(&proxies, &rules, false)?;
    Ok((Value::Object(root), proxies, rules))
}

fn import_value(doc: Value) -> Result<ImportedConfig> {
    let (profile, clash_nodes) = parse_profile(doc)?;
    profile.check(clash_nodes)?;
    Ok(profile)
}

fn parse_profile(doc: Value) -> Result<(ImportedConfig, Option<usize>)> {
    let mut root = match doc {
        Value::Array(nodes) if !nodes.is_empty() && nodes.len() <= 10_000 => {
            let mut root = Map::new();
            root.insert("proxies".into(), Value::Array(nodes));
            root
        }
        doc => object(doc, "$")?,
    };
    let sing_rules = sing_box::normalize(&mut root)?;
    let native = ["general", "inbounds", "outbounds"]
        .iter()
        .any(|k| root.contains_key(k));
    let string_rules = root
        .get("rules")
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            rules.first().is_some_and(|v| {
                v.is_string() || v.as_object().is_some_and(|o| o.contains_key("match"))
            })
        });
    let clash = !native
        && (string_rules
            || root.contains_key("policy-tree")
            || root.keys().any(|key| {
                matches!(
                    key,
                    "proxies"
                        | "proxy-groups"
                        | "proxy-providers"
                        | "rule-providers"
                        | "mixed-port"
                        | "socks-port"
                        | "port"
                )
            }));
    let (general, inbounds) = settings::listeners(&mut root, clash)?;
    let (mut dns, respect_rules) = settings::dns(&mut root, clash)?;
    let (proxy_providers, rule_providers) = providers::read(&mut root, clash)?;
    let (mut outbounds, clash_nodes) = nodes::read(&mut root, clash)?;
    policy::chains(&mut root, &mut outbounds)?;
    if clash {
        settings::clash_dns_routes(&mut dns, &outbounds, &rule_providers, respect_rules)?;
    }
    let aliases = if clash {
        rules::geosite_providers(&mut root, &rule_providers)?
    } else {
        Map::new()
    };
    let resolve_alias = |selector: &str| {
        use crate::common::domain::DomainSelector;
        if let Ok(Some(DomainSelector::GeoSite(category))) = DomainSelector::parse(selector)
            && let Some(provider) = aliases.get(category).and_then(Value::as_str)
        {
            return format!("rule-set:{provider}");
        }
        selector.to_owned()
    };
    if !aliases.is_empty() {
        for selector in &mut dns.fake_ip_filter {
            *selector = resolve_alias(selector);
        }
        for policy in [
            &mut dns.nameserver_policy,
            &mut dns.proxy_server_nameserver_policy,
        ] {
            for (key, servers) in std::mem::take(policy) {
                let key = key
                    .split(',')
                    .map(resolve_alias)
                    .collect::<Vec<_>>()
                    .join(",");
                if policy.insert(key, servers).is_some() {
                    return Err(invalid("dns", "duplicate nameserver policy alias"));
                }
            }
        }
    }
    let parse_table = |values: Vec<Value>, label: &str| {
        values
            .into_iter()
            .enumerate()
            .map(|(i, value)| {
                let path = format!("{label}[{i}]");
                if value.as_object().is_some_and(|m| m.contains_key("match")) {
                    rules::action(value, &path, &aliases)
                } else if clash {
                    rules::parse(text(&value, &path)?, &path, &aliases)
                } else {
                    rules::native(value, &path)
                }
            })
            .collect::<Result<Vec<_>>>()
    };
    let mut rules = parse_table(array(&mut root, "rules")?, "rules")?;
    if let Some(imported) = sing_rules {
        rules = imported;
    }
    rename(&mut root, "wasm-scripts", "wasm_scripts", "$")?;
    let mut wasm_scripts = HashMap::new();
    if let Some(value) = root.remove("wasm_scripts") {
        for (name, value) in object(value, "wasm-scripts")? {
            wasm_scripts.insert(name, decode(value, "wasm-scripts")?);
        }
    }
    rename(&mut root, "sub-rules", "sub_rules", "$")?;
    let mut sub_rules = HashMap::new();
    if let Some(value) = root.remove("sub_rules") {
        for (name, value) in object(value, "sub-rules")? {
            let Value::Array(values) = value else {
                return Err(invalid("sub-rules", "expected arrays of rules"));
            };
            let table = parse_table(values, &format!("sub-rules[{name}]"))?;
            sub_rules.insert(name, table);
        }
    }
    if let Some(tree) = root.remove("policy-tree") {
        policy::lower(tree, &aliases, &mut rules, &mut sub_rules)?;
    }
    if let Some(key) = root.keys().next() {
        return Err(unknown("$", key));
    }
    let profile = ImportedConfig {
        config: Config {
            general,
            dns,
            inbounds,
            outbounds,
            rules,
            sub_rules,
            wasm_scripts,
        },
        proxy_providers,
        rule_providers,
    };
    Ok((profile, clash_nodes))
}

fn object(value: Value, path: &str) -> Result<Map> {
    value
        .into_object()
        .ok_or_else(|| invalid(path, "expected an object"))
}

fn array(root: &mut Map, key: &str) -> Result<Vec<Value>> {
    match root.remove(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => Ok(values),
        _ => Err(invalid(key, "expected an array")),
    }
}

fn rename(map: &mut Map, from: &str, to: &str, path: &str) -> Result<()> {
    if let Some(value) = map.remove(from)
        && map.insert(to.to_owned(), value).is_some()
    {
        return Err(invalid(&format!("{path}.{from}"), "conflicting aliases"));
    }
    Ok(())
}

fn decode<T: for<'de> NsonDeserialize<'de>>(value: Value, path: &str) -> Result<T> {
    nextjson::from_value(value).map_err(|_| invalid(path, "missing or invalid field"))
}

// Check keys before derived decoders can discard fields outside their contract.
fn strict<T: for<'de> NsonDeserialize<'de> + NsonSchema>(map: Map, path: &str) -> Result<T> {
    if let TypeSchema::Struct(schema) = T::SCHEMA {
        for key in map.keys() {
            if !schema.fields.iter().any(|f| f.name == key) {
                return Err(unknown(path, key));
            }
        }
    }
    decode(Value::Object(map), path)
}
