use super::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

// Expand a source wildcard only for retained proxy endpoints. A subscription
// must never install a wildcard covering arbitrary application lookups.
fn scoped<'a>(table: Option<&'a Map>, endpoints: &BTreeSet<String>) -> BTreeMap<String, &'a Value> {
    let mut result = BTreeMap::new();
    let Some(table) = table else { return result };
    let index: BTreeMap<_, _> = table
        .iter()
        .map(|(k, v)| (k.trim_end_matches('.').to_ascii_lowercase(), v))
        .collect();
    for name in endpoints {
        let mut suffix = name.as_str();
        let mut hit = index.get(name);
        while hit.is_none() {
            hit = index.get(&format!("+.{suffix}"));
            if suffix != name {
                hit = hit
                    .or_else(|| index.get(&format!("*.{suffix}")))
                    .or_else(|| index.get(&format!(".{suffix}")));
            }
            let Some((_, rest)) = suffix.split_once('.') else {
                break;
            };
            suffix = rest;
        }
        if let Some(value) = hit {
            result.insert(name.clone(), *value);
        }
    }
    result
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value.as_str().into_iter().chain(
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    )
}

fn usable(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
            IpAddr::V6(v6) => !v6.is_unicast_link_local(),
        }
}

/// Preserve explicit node DNS only when enabled in the local policy. Keep the
/// server name for TLS. Local static mappings and exact DNS policy take priority.
pub(super) fn merge(profile: &mut Value, source: &Value, nodes: &[Value]) -> Option<()> {
    let names: BTreeSet<_> = nodes
        .iter()
        .filter_map(|node| node.as_object()?.get("server")?.as_str())
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 253
                && name.parse::<IpAddr>().is_err()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        })
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let dns = profile.as_object_mut()?.get_mut("dns")?.as_object_mut()?;
    let mut hosts = match dns.remove("proxy-server-hosts") {
        Some(Value::Object(m)) => m,
        None => Map::new(),
        _ => return None,
    };
    let root = source.as_object()?;
    let source_dns = root.get("dns").and_then(Value::as_object);
    for original in [
        source_dns.and_then(|m| m.get("proxy-server-hosts")),
        root.get("hosts"),
        source_dns.and_then(|m| m.get("hosts")),
    ] {
        for (name, value) in scoped(original.and_then(Value::as_object), &names) {
            if !hosts.contains_key(&name)
                && let Some(ip) = strings(value)
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .find(|ip| usable(*ip))
            {
                hosts.insert(name, Value::String(ip.to_string()));
            }
        }
    }
    let mut policy = match dns.remove("proxy-server-nameserver-policy") {
        Some(Value::Object(m)) => m,
        None => Map::new(),
        _ => return None,
    };
    for key in ["proxy-server-nameserver-policy", "nameserver-policy"] {
        let original = source_dns
            .and_then(|m| m.get(key))
            .and_then(Value::as_object);
        for (name, value) in scoped(original, &names) {
            if hosts.contains_key(&name) || policy.contains_key(&name) {
                continue;
            }
            let mut servers = Vec::new();
            for server in strings(value) {
                let server = server.split('#').next()?.trim();
                let raw = server
                    .strip_prefix("https://")
                    .or_else(|| server.strip_prefix("tls://"));
                let host = raw.map_or(server, |url| url.split('/').next().unwrap_or_default());
                let ip = host
                    .parse::<std::net::SocketAddr>()
                    .map(|a| a.ip())
                    .or_else(|_| host.trim_matches(['[', ']']).parse::<IpAddr>());
                if ip.is_ok_and(usable) && servers.len() < 8 && server.len() <= 2048 {
                    servers.push(Value::from(server));
                }
            }
            if !servers.is_empty() {
                policy.insert(name, Value::Array(servers));
            }
        }
    }
    if !hosts.is_empty() {
        dns.insert("proxy-server-hosts".into(), Value::Object(hosts));
    }
    if !policy.is_empty() {
        dns.insert(
            "proxy-server-nameserver-policy".into(),
            Value::Object(policy),
        );
    }
    Some(())
}
