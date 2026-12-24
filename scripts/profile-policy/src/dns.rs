use super::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selectors {
    Subscription,
    Corduit,
}

#[derive(Default)]
struct DomainIndex<'a> {
    labels: BTreeMap<String, DomainIndex<'a>>,
    exact: Option<&'a Value>,
    suffix: Option<&'a Value>,
    subdomains: Option<&'a Value>,
}

type Match<'a> = ((usize, usize, u8), &'a Value);

impl<'a> DomainIndex<'a> {
    fn insert(&mut self, pattern: &str, value: &'a Value, selectors: Selectors) {
        let pattern = pattern.trim().trim_end_matches('.');
        let (body, suffix, subdomains) = if let Some(body) = pattern.strip_prefix("+.") {
            (body, true, false)
        } else if let Some(body) = pattern.strip_prefix('.') {
            (
                body,
                selectors == Selectors::Corduit,
                selectors == Selectors::Subscription,
            )
        } else if selectors == Selectors::Corduit
            && let Some(body) = pattern.strip_prefix("*.")
        {
            (body, true, false)
        } else {
            (pattern, false, false)
        };
        if body.len() > 253
            || body.split('.').any(|label| {
                if label == "*" {
                    return selectors == Selectors::Subscription && (suffix || subdomains);
                }
                label.is_empty()
                    || label.len() > 63
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return;
        }
        let mut index = self;
        for label in body.rsplit('.') {
            index = index.labels.entry(label.to_ascii_lowercase()).or_default();
        }
        let target = if suffix {
            &mut index.suffix
        } else if subdomains {
            &mut index.subdomains
        } else {
            &mut index.exact
        };
        target.get_or_insert(value);
    }

    fn find(&self, name: &str, literals: usize, depth: usize, best: &mut Option<Match<'a>>) {
        let remainder = !name.is_empty();
        let candidate = match (remainder, self.exact, self.subdomains) {
            (false, Some(value), _) => Some((2, value)),
            (true, _, Some(value)) => Some((1, value)),
            _ => self.suffix.map(|value| (0, value)),
        };
        if let Some((specificity, value)) = candidate {
            // Prefer literal labels, then more steps, then an exact match.
            let rank = (literals, depth, specificity);
            if best.is_none_or(|(previous, _)| rank > previous) {
                *best = Some((rank, value));
            }
        }
        if remainder {
            let (name, label) = name.rsplit_once('.').unwrap_or(("", name));
            if let Some(child) = self.labels.get(label) {
                child.find(name, literals + 1, depth + 1, best);
            }
            if let Some(child) = self.labels.get("*") {
                child.find(name, literals, depth + 1, best);
            }
        }
    }
}

// Expand source selectors only to names that the transformed profile retains.
fn scoped<'a, 'b>(
    table: Option<&'a Map>,
    endpoints: &'b BTreeSet<String>,
    selectors: Selectors,
) -> Vec<(&'b str, &'a Value)> {
    let Some(table) = table else {
        return Vec::new();
    };
    let mut index = DomainIndex::default();
    for (patterns, value) in table.iter() {
        for pattern in patterns.split(',') {
            index.insert(pattern, value, selectors);
        }
    }
    endpoints
        .iter()
        .filter_map(|name| {
            let mut best = None;
            index.find(name, 0, 0, &mut best);
            best.map(|(_, value)| (name.as_str(), value))
        })
        .collect()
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

fn literal_upstream(server: &str) -> bool {
    if server.is_empty() || server.len() > 2048 || server.contains('?') {
        return false;
    }
    let (endpoint, identity) = server
        .split_once('#')
        .map_or((server, None), |(address, name)| (address, Some(name)));
    let (scheme, endpoint) = endpoint.split_once("://").unwrap_or(("udp", endpoint));
    if !matches!(scheme, "udp" | "tcp" | "tls" | "https" | "quic" | "h3") {
        return false;
    }
    if let Some(name) = identity {
        // Route and interface annotations are ambiguous with a TLS name.
        // Preserve only an explicit qualified identity on an encrypted URI.
        let name = name.strip_suffix('.').unwrap_or(name);
        if matches!(scheme, "udp" | "tcp")
            || !name.contains('.')
            || name.len() > 253
            || !name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return false;
        }
    }
    let host = match endpoint.split_once('/') {
        Some((host, path)) if matches!(scheme, "https" | "h3") => {
            if !path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
                return false;
            }
            host
        }
        Some(_) => return false,
        None => endpoint,
    };
    if let Ok(socket) = host.parse::<std::net::SocketAddr>() {
        return socket.port() != 0 && usable(socket.ip());
    }
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>()
        .is_ok_and(usable)
}

/// Preserve explicit node DNS only when enabled in the local policy. Keep the
/// server name for TLS. A local endpoint mapping or policy always takes priority.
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
    let mut policy = match dns.remove("proxy-server-nameserver-policy") {
        Some(Value::Object(m)) => m,
        None => Map::new(),
        _ => return None,
    };
    let protected: BTreeSet<_> = [Some(&hosts), Some(&policy)]
        .into_iter()
        .flat_map(|table| scoped(table, &names, Selectors::Corduit))
        .map(|(name, _)| name)
        .collect();
    let root = source.as_object()?;
    let source_dns = root.get("dns").and_then(Value::as_object);
    for original in [
        source_dns.and_then(|m| m.get("proxy-server-hosts")),
        root.get("hosts"),
        source_dns.and_then(|m| m.get("hosts")),
    ] {
        for (name, value) in scoped(
            original.and_then(Value::as_object),
            &names,
            Selectors::Subscription,
        ) {
            if !protected.contains(name)
                && !hosts.contains_key(name)
                && let Some(ip) = strings(value)
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .find(|ip| usable(*ip))
            {
                hosts.insert(name.into(), Value::String(ip.to_string()));
            }
        }
    }
    for key in ["proxy-server-nameserver-policy", "nameserver-policy"] {
        let original = source_dns
            .and_then(|m| m.get(key))
            .and_then(Value::as_object);
        for (name, value) in scoped(original, &names, Selectors::Subscription) {
            if protected.contains(name) || hosts.contains_key(name) || policy.contains_key(name) {
                continue;
            }
            let servers: Vec<_> = strings(value)
                .map(str::trim)
                .map(|server| server.strip_suffix("#DIRECT").unwrap_or(server))
                .filter(|server| literal_upstream(server))
                .take(8)
                .map(Value::from)
                .collect();
            if !servers.is_empty() {
                policy.insert(name.into(), Value::Array(servers));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_label_wildcards_match_only_the_expected_retained_names() {
        let table: Value = nextjson::from_str(
            r#"{
            "+.example": "suffix", "node.*.example, *.edge.test": "wildcard",
            "node.a.example": "exact", ".private.test": "subdomains"
        }"#,
        )
        .unwrap();
        let names = [
            "node.a.example",
            "node.b.example",
            "node.deep.b.example",
            "edge.test",
            "one.edge.test",
            "a.one.edge.test",
            "private.test",
            "a.b.private.test",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let got: BTreeMap<_, _> = scoped(table.as_object(), &names, Selectors::Subscription)
            .into_iter()
            .map(|(name, value)| (name, value.as_str().unwrap()))
            .collect();
        assert_eq!(
            got,
            BTreeMap::from([
                ("node.a.example", "exact"),
                ("node.b.example", "wildcard"),
                ("node.deep.b.example", "suffix"),
                ("one.edge.test", "wildcard"),
                ("a.b.private.test", "subdomains"),
            ])
        );
    }

    #[test]
    fn local_proxy_dns_wins_over_imported_hosts_and_upstreams() {
        let mut local: Value = nextjson::from_str(
            r#"{"dns": {
            "proxy-server-nameserver-policy": {"*.local.test, edge.*.example": ["192.0.2.53"]},
            "proxy-server-hosts": {"+.pinned.test": "192.0.2.7"}
        }}"#,
        )
        .unwrap();
        let source: Value = nextjson::from_str(r#"{
            "hosts": {"local.test, edge.a.example, node.pinned.test, node.public.test": "192.0.2.17"},
            "dns":{"nameserver-policy": {"+.test": ["192.0.2.54"]}}
        }"#).unwrap();
        let nodes: Value = nextjson::from_str(
            r#"[
            {"server":"LOCAL.TEST."}, {"server":"edge.a.example"}, {"server":"node.pinned.test"},
            {"server":"node.public.test"}, {"server":"dns.public.test"}
        ]"#,
        )
        .unwrap();
        merge(&mut local, &source, nodes.as_array().unwrap()).unwrap();
        let hosts = local["dns"]["proxy-server-hosts"].as_object().unwrap();
        let policy = local["dns"]["proxy-server-nameserver-policy"]
            .as_object()
            .unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts["+.pinned.test"].as_str(), Some("192.0.2.7"));
        assert_eq!(hosts["node.public.test"].as_str(), Some("192.0.2.17"));
        assert_eq!(policy.len(), 2);
        assert_eq!(policy["dns.public.test"][0].as_str(), Some("192.0.2.54"));
        assert_eq!(
            policy["*.local.test, edge.*.example"][0].as_str(),
            Some("192.0.2.53")
        );
    }
}
