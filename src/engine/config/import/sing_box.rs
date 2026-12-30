//! Strict translation of the supported sing-box listener and routing subset.
//! Keep the native validator in charge of endpoint, group and rule checks.
use super::*;
use crate::common::json_map::exact_u64;

fn duration(map: &mut Map, field: &str, key: &str, unit_ms: u64, path: &str) -> Result<()> {
    let Some(raw) = map.remove(field) else {
        return Ok(());
    };
    let value = text(&raw, path)?;
    let number = [("ms", 1), ("s", 1_000), ("m", 60_000), ("h", 3_600_000)]
        .into_iter()
        .find_map(|(suffix, factor)| value.strip_suffix(suffix).map(|n| (n, factor)))
        .and_then(|(n, factor)| n.bytes().all(|b| b.is_ascii_digit()).then_some((n, factor)))
        .and_then(|(n, factor)| n.parse::<u64>().ok()?.checked_mul(factor))
        .filter(|ms| *ms > 0 && ms.is_multiple_of(unit_ms))
        .ok_or_else(|| invalid(&format!("{path}.{field}"), "invalid or inexact duration"))?;
    if map
        .insert(key.into(), Value::from(number / unit_ms))
        .is_some()
    {
        return Err(invalid(path, "conflicting duration fields"));
    }
    Ok(())
}

fn udp_over_tcp(map: &mut Map, path: &str) -> Result<()> {
    let Some(value) = map.remove("udp_over_tcp") else {
        return Ok(());
    };
    if map.contains_key("udp-over-tcp") || map.contains_key("udp-over-tcp-version") {
        return Err(invalid(path, "conflicting UDP over TCP options"));
    }
    let enabled = match value {
        Value::Bool(enabled) => enabled,
        Value::Object(mut options) => {
            let enabled = options
                .remove("enabled")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| invalid(path, "expected UDP over TCP enabled flag"))?;
            if let Some(version) = options.remove("version") {
                if !enabled || !matches!(exact_u64(&version), Some(1 | 2)) {
                    return Err(invalid(path, "invalid UDP over TCP version"));
                }
                map.insert("udp-over-tcp-version".into(), version);
            }
            if let Some(key) = options.keys().next() {
                return Err(unknown(path, key));
            }
            enabled
        }
        _ => return Err(invalid(path, "expected UDP over TCP settings")),
    };
    map.insert("udp-over-tcp".into(), Value::Bool(enabled));
    Ok(())
}

pub(super) fn outbound(map: &mut Map, path: &str, kind: OutboundType) -> Result<()> {
    use OutboundType::*;
    if !matches!(
        kind,
        Http | Socks5 | Shadowsocks | Vless | Vmess | Trojan | AnyTls | Hysteria2 | Tuic
    ) {
        return Err(invalid(path, "unsupported sing-box outbound"));
    }
    rename(map, "server_port", "port", path)?;
    if matches!(kind, Socks5 | Shadowsocks) {
        udp_over_tcp(map, path)?;
    }
    if kind == AnyTls {
        duration(
            map,
            "idle_session_check_interval",
            "idle-session-check-interval",
            1000,
            path,
        )?;
        duration(
            map,
            "idle_session_timeout",
            "idle-session-timeout",
            1000,
            path,
        )?;
        rename(map, "min_idle_session", "min-idle-session", path)?;
    }
    if kind == Tuic {
        if map.contains_key("token") || map.contains_key("version") {
            return Err(invalid(path, "sing-box TUIC requires UUID and password"));
        }
        rename(map, "udp_relay_mode", "udp-relay-mode", path)?;
        rename(map, "zero_rtt_handshake", "zero-rtt-handshake", path)?;
        duration(map, "heartbeat", "heartbeat-interval", 1, path)?;
    }
    if kind == Hysteria2 {
        rename(map, "up_mbps", "up", path)?;
        rename(map, "down_mbps", "down", path)?;
        if let Some(obfs) = map.remove("obfs") {
            let mut settings = object(obfs, path)?;
            let password = settings
                .remove("password")
                .ok_or_else(|| invalid(path, "missing obfs password"))?;
            if settings.remove("type").as_ref().and_then(Value::as_str) != Some("salamander")
                || !settings.is_empty()
                || map.insert("obfs-password".into(), password).is_some()
            {
                return Err(invalid(path, "unsupported or conflicting Hysteria2 obfs"));
            }
            map.insert("obfs".into(), Value::from("salamander"));
        }
    }
    if matches!(kind, Vless | Vmess | Trojan)
        && let Some(transport) = map.get_mut("transport").and_then(Value::as_object_mut)
        && transport.get("type").and_then(Value::as_str) == Some("grpc")
    {
        rename(transport, "service_name", "grpc-service-name", path)?;
    }
    if kind == Socks5
        && map
            .remove("version")
            .is_some_and(|v| v.as_str() != Some("5"))
    {
        return Err(invalid(path, "only SOCKS5 is supported here"));
    }
    if kind == Vmess {
        rename(map, "alter_id", "alter-id", path)?;
        rename(map, "security", "cipher", path)?;
    }
    if matches!(kind, Vless | Vmess) {
        rename(map, "packet_encoding", "packet-encoding", path)?;
        if map
            .get("packet-encoding")
            .is_some_and(|value| !matches!(value.as_str(), Some("" | "packetaddr" | "xudp")))
        {
            return Err(invalid(path, "unsupported sing-box packet encoding"));
        }

        // An empty string explicitly disables the sing-box VLESS XUDP default.
        if kind == Vless && !map.contains_key("packet-encoding") {
            map.insert("packet-encoding".into(), Value::from("xudp"));
        }
    }
    let quic = matches!(kind, Hysteria2 | Tuic);
    let tls_required = quic || matches!(kind, Trojan | AnyTls);
    if let Some(tls) = map.remove("tls") {
        if !tls_required && !matches!(kind, Http | Vless | Vmess) {
            return Err(invalid(path, "unexpected TLS settings"));
        }
        let mut tls = object(tls, path)?;
        let enabled = tls
            .remove("enabled")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| invalid(path, "expected explicit TLS enabled flag"))?;
        if !enabled && (!tls.is_empty() || tls_required) {
            return Err(invalid(
                path,
                "disabled TLS with TLS settings or TLS-only protocol",
            ));
        }
        for (name, value) in tls {
            let key = match name.as_str() {
                "server_name" => "sni",
                "insecure" => "skip-cert-verify",
                "alpn" => "alpn",
                "disable_sni" if kind == Tuic => "disable-sni",
                _ => return Err(unknown(path, &name)),
            };
            if map.insert(key.into(), value).is_some() {
                return Err(invalid(path, "duplicate TLS option"));
            }
        }
        if !quic {
            map.insert("tls".into(), Value::Bool(enabled));
        }
    } else if tls_required {
        return Err(invalid(path, "explicit TLS settings required"));
    } else if kind == Vless {
        // Native VLESS enables TLS by default. sing-box requires an enabled block.
        map.insert("tls".into(), Value::Bool(false));
    }
    Ok(())
}

fn port_range(value: &Value, path: &str) -> Result<String> {
    let bad = || invalid(path, "invalid port range");
    let (start, end) = text(value, path)?.split_once(':').ok_or_else(bad)?;
    let bound = |s: &str, default| {
        if s.is_empty() {
            return Ok(default);
        }
        s.parse::<u16>()
            .ok()
            .filter(|n| *n != 0 && s.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(bad)
    };
    let low = bound(start, 1)?;
    let high = bound(end, u16::MAX)?;
    if low > high || (start.is_empty() && end.is_empty()) {
        return Err(bad());
    }
    Ok(format!("{low}-{high}"))
}

fn combine(
    kind: RuleType,
    mut children: Vec<RuleConfig>,
    target: &str,
    path: &str,
) -> Result<RuleConfig> {
    if kind != RuleType::Not && children.len() == 1 {
        return Ok(children.pop().unwrap());
    }
    if children.is_empty() {
        return Err(invalid(path, "empty condition"));
    }
    let rules = children
        .into_iter()
        .map(|r| nextjson::to_value(&r).map_err(|_| invalid(path, "invalid condition")))
        .collect::<Result<_>>()?;
    Ok(RuleConfig {
        rule_type: kind,
        outbound: target.into(),
        rules,
        ..Default::default()
    })
}

fn condition(
    mut map: Map,
    target: &str,
    path: &str,
    depth: usize,
    left: &mut usize,
) -> Result<RuleConfig> {
    use RuleType::*;
    if depth > rule_compiler::MAX_RULE_DEPTH {
        return Err(invalid(path, "excessive route depth"));
    }
    let invert = map
        .remove("invert")
        .map(|v| decode::<bool>(v, path))
        .transpose()?
        .unwrap_or(false);
    let ty = map.remove("type").unwrap_or_else(|| Value::from("default"));
    let mut rule = match text(&ty, path)? {
        "logical" => {
            let kind = match map.remove("mode").as_ref().and_then(Value::as_str) {
                Some("or") => Or,
                Some("and") => And,
                _ => return Err(invalid(path, "invalid logical mode")),
            };
            let rows = array(&mut map, "rules")?;
            if let Some(key) = map.keys().next() {
                return Err(unknown(path, key));
            }
            let children = rows
                .into_iter()
                .map(|row| condition(object(row, path)?, target, path, depth + 1, left))
                .collect::<Result<_>>()?;
            combine(kind, children, target, path)?
        }
        "default" => {
            let mut groups = Vec::new();
            let mut destination = Vec::new();
            let mut ports = Vec::new();
            let mut source_ports = Vec::new();
            for (field, value) in map {
                let kind = match field.as_str() {
                    "domain" => Domain,
                    "domain_suffix" => DomainSuffix,
                    "domain_keyword" => DomainKeyword,
                    "domain_regex" => DomainRegex,
                    "ip_cidr" => IpCidr,
                    "source_ip_cidr" => SrcIpCidr,
                    "port" | "port_range" => DstPort,
                    "source_port" | "source_port_range" => SrcPort,
                    "network" => Network,
                    "process_name" => ProcessName,
                    "process_path" => ProcessPath,
                    "process_path_regex" => ProcessPathRegex,
                    "inbound" => InName,
                    _ => return Err(unknown(path, &field)),
                };
                let values = match value {
                    Value::Array(values) => values,
                    one => vec![one],
                };
                if values.is_empty() {
                    return Err(invalid(path, "empty condition list"));
                }
                let mut alternatives = Vec::new();
                for value in values {
                    let payload = match kind {
                        DstPort | SrcPort if field.ends_with("_range") => port_range(&value, path)?,
                        DstPort | SrcPort => exact_u64(&value)
                            .filter(|n| (1..=65535).contains(n))
                            .ok_or_else(|| invalid(path, "invalid port"))?
                            .to_string(),
                        Network => match text(&value, path)? {
                            "tcp" => "TCP".into(),
                            "udp" => "UDP".into(),
                            _ => return Err(invalid(path, "unknown transport")),
                        },
                        _ => text(&value, path)?.to_owned(),
                    };
                    if payload.is_empty()
                        || payload.contains(char::is_control)
                        || (kind == DomainSuffix && payload.starts_with('.'))
                    {
                        return Err(invalid(path, "unsupported or ambiguous match value"));
                    }
                    *left = left
                        .checked_sub(384 + target.len() + payload.len())
                        .ok_or_else(|| invalid(path, "expanded rules exceed profile budget"))?;
                    alternatives.push(RuleConfig {
                        rule_type: kind,
                        outbound: target.into(),
                        payload,
                        no_resolve: matches!(kind, IpCidr | SrcIpCidr),
                        ..Default::default()
                    });
                }
                match kind {
                    Domain | DomainSuffix | DomainKeyword | DomainRegex | IpCidr => {
                        destination.extend(alternatives)
                    }
                    DstPort => ports.extend(alternatives),
                    SrcPort => source_ports.extend(alternatives),
                    _ => groups.push(combine(Or, alternatives, target, path)?),
                }
            }
            for alternatives in [destination, ports, source_ports] {
                if !alternatives.is_empty() {
                    groups.push(combine(Or, alternatives, target, path)?);
                }
            }
            combine(And, groups, target, path)?
        }
        _ => return Err(invalid(path, "unsupported route type")),
    };
    if invert {
        rule = combine(Not, vec![rule], target, path)?;
    }
    Ok(rule)
}

pub(super) fn normalize(root: &mut Map) -> Result<Option<Vec<RuleConfig>>> {
    let listeners = root
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|rows| rows.iter().any(|r| r.get("listen_port").is_some()));
    let outbound_list = root.len() == 1
        && root
            .get("outbounds")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().any(|r| r.get("server_port").is_some()));
    if !listeners && !root.contains_key("route") && !outbound_list {
        return Ok(None);
    }
    if let Some(key) = root
        .keys()
        .find(|k| !matches!(*k, "route" | "inbounds" | "outbounds"))
    {
        return Err(unknown("$", key));
    }
    // Only an omitted listener list gets the loopback subscription default.
    let mut inbounds = if root.contains_key("inbounds") {
        array(root, "inbounds")?
    } else {
        vec![nextjson::json!({"type":"mixed","listen":"127.0.0.1","listen_port":7890})]
    };
    for (index, v) in inbounds.iter_mut().enumerate() {
        let path = format!("inbounds[{index}]");
        let mut map = object(std::mem::replace(v, Value::Null), &path)?;
        if !matches!(
            map.get("type").and_then(Value::as_str),
            Some("mixed" | "socks" | "http")
        ) || !map.contains_key("listen_port")
        {
            return Err(invalid(&path, "unsupported listener"));
        }
        rename(&mut map, "listen_port", "port", &path)?;
        if !map.contains_key("tag") {
            map.insert("tag".into(), Value::from(format!("in-{index}")));
        }
        *v = Value::Object(map);
    }
    root.insert("inbounds".into(), Value::Array(inbounds));
    let mut out = array(root, "outbounds")?;
    let mut route = object(
        root.remove("route")
            .unwrap_or_else(|| Value::Object(Map::new())),
        "route",
    )?;
    let final_tag = route
        .remove("final")
        .or_else(|| out.first()?.get("tag").cloned())
        .ok_or_else(|| invalid("route.final", "missing outbound"))?;

    // Validate references before adding internal targets. A typo in a group
    // or final tag must never turn into a direct route.
    let declared: HashSet<_> = out
        .iter()
        .filter_map(|row| row.get("tag")?.as_str())
        .collect();
    if !declared.contains(text(&final_tag, "route.final")?) {
        return Err(invalid("route.final", "unknown outbound"));
    }
    for row in &out {
        if let Some(members) = row.get("outbounds").and_then(Value::as_array) {
            for member in members {
                if !declared.contains(text(member, "outbounds")?) {
                    return Err(invalid("outbounds", "unknown group member"));
                }
            }
        }
    }
    let mut rows = Vec::new();
    let mut left = Config::MAX_PROFILE_BYTES;
    let mut reject = false;
    for (i, row) in array(&mut route, "rules")?.into_iter().enumerate() {
        let path = format!("route.rules[{i}]");
        let mut map = object(row, &path)?;
        let action = map.remove("action").unwrap_or_else(|| Value::from("route"));
        let name = map.remove("outbound");
        let target = match (text(&action, &path)?, name.as_ref()) {
            ("route", Some(v)) if declared.contains(text(v, &path)?) => text(v, &path)?,
            ("reject", None) => {
                reject = true;
                "REJECT"
            }
            _ => return Err(invalid(&path, "unsupported route action")),
        };
        rows.push(condition(map, target, &path, 0, &mut left)?);
    }
    if let Some(key) = route.keys().next() {
        return Err(unknown("route", key));
    }
    if !out
        .iter()
        .any(|o| o.get("type").and_then(Value::as_str) == Some("direct"))
    {
        let tag = (0..=declared.len())
            .map(|n| format!("corduit-direct-{n}"))
            .find(|name| !declared.contains(name.as_str()))
            .unwrap();
        out.push(nextjson::json!({"type":"direct","tag":tag}));
    }
    if reject {
        if out
            .iter()
            .any(|o| o.get("tag").and_then(Value::as_str) == Some("REJECT"))
        {
            return Err(invalid("outbounds", "reserved rejection tag"));
        }
        out.push(nextjson::from_str(r#"{"type":"reject","tag":"REJECT"}"#).unwrap());
    }
    root.insert("outbounds".into(), Value::Array(out));
    rows.push(RuleConfig {
        rule_type: RuleType::Match,
        outbound: text(&final_tag, "route.final")?.into(),
        ..Default::default()
    });
    Ok(Some(rows))
}

#[cfg(test)]
mod compatibility;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::routing::{Network, RouteRequest};
    const PROFILE: &str = r#"{
      "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":12340}],
      "outbounds":[{"type":"direct","tag":"local"},{"type":"socks","tag":"alpha","server":"127.0.0.1","server_port":1080,"version":"5"},{"type":"http","tag":"beta","server":"edge.test","server_port":443,"tls":{"enabled":true,"server_name":"edge.test"}},{"type":"selector","tag":"pool","outbounds":["alpha","beta"]}],
      "route":{"rules":[{"domain_suffix":["example.org"],"domain":"origin.test","port":[443,8443],"network":"tcp","outbound":"pool"},{"process_name":"blocked.exe","action":"reject"}],"final":"local"}
    }"#;
    #[test]
    fn sing_box_profile_preserves_vless_tls_and_packet_encoding_defaults() {
        for (extra, tls, encoding) in [
            ("", false, "xudp"),
            (r#", "packet_encoding":"""#, false, ""),
            (
                r#", "tls":{"enabled":true}, "packet_encoding":"packetaddr""#,
                true,
                "packetaddr",
            ),
        ] {
            let source = format!(
                r#"{{"outbounds":[{{"type":"vless","tag":"remote","server":"edge.test","server_port":443,"uuid":"186d9288-78d7-48a7-9415-49aca63c5cc6"{extra}}}],"route":{{"final":"remote"}}}}"#
            );
            let profile = Config::import_json(&source).unwrap();
            let listener = &profile.config.inbounds[0];
            assert_eq!(listener.listen, "127.0.0.1");
            assert_eq!(listener.port, 7890);
            assert!(
                Config::import_json(
                    &source.replace("\"outbounds\":", "\"inbounds\":[],\"outbounds\":")
                )
                .is_err()
            );
            let list = source.replace(",\"route\":{\"final\":\"remote\"}", "");
            assert!(!list.contains("\"route\""));
            assert_eq!(
                Config::import_json(&list)
                    .unwrap()
                    .config
                    .rules
                    .last()
                    .unwrap()
                    .outbound,
                "remote"
            );
            let options = &profile.config.outbounds[0].options;
            assert_eq!(options["tls"].as_bool(), Some(tls));
            assert_eq!(options["packet-encoding"].as_str(), Some(encoding));
            assert_eq!(profile.config.rules.last().unwrap().outbound, "remote");
            assert!(
                Config::import_json(
                    &source.replace("\"final\":\"remote\"", "\"final\":\"corduit-direct-0\"")
                )
                .is_err()
            );
        }
    }

    #[test]
    fn sing_box_profile_keeps_alternatives_and_conjunctions() {
        let parsed = Config::import_json(PROFILE).unwrap();
        let engine = crate::engine::Corduit::new(
            Config::import_binary(&parsed.to_binary().unwrap())
                .unwrap()
                .config,
        )
        .unwrap();
        let router = engine.proxy_manager().router();
        for (domain, port, process, expected) in [
            ("origin.test", 8443, None, "pool"),
            ("shop.example.org", 443, None, "pool"),
            ("shop.example.org", 80, None, "local"),
            ("other.test", 80, Some("blocked.exe"), "REJECT"),
        ] {
            let request = RouteRequest {
                domain: Some(domain),
                dst_port: Some(port),
                network: Network::Tcp,
                process_name: process,
                ..Default::default()
            };
            assert_eq!(router.route(&request).outbound, expected);
        }
        for (key, value) in [
            ("domain_suffix", "geosite"),
            ("version\":\"5", "version\":\"4"),
            ("server_name", "unhandled"),
            ("\"route\":", "\"rules\":[],\"route\":"),
            ("\"pool\"}", "\"absent\"}"),
        ] {
            assert!(
                Config::import_json(&PROFILE.replace(key, value)).is_err(),
                "{value}"
            );
        }
    }
}
