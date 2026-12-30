use super::*;
use crate::common::json_map::exact_u64;
use crate::engine::config::group_options;
use OutboundType::*;

pub(super) fn read(root: &mut Map, clash: bool) -> Result<(Vec<OutboundConfig>, Option<usize>)> {
    let mut nodes = Vec::new();
    let mut count = None;
    for key in if clash {
        &["proxies", "proxy-groups"][..]
    } else {
        &["outbounds"][..]
    } {
        let group = *key == "proxy-groups";
        if group {
            count = Some(nodes.len());
        }
        for (i, value) in array(root, key)?.into_iter().enumerate() {
            let path = format!("{key}[{i}]");
            let map = if clash && !group {
                proxy_map(value, &path)?
            } else {
                object(value, &path)?
            };
            let node = parse_node(map, &path, clash, group)?;
            nodes.push(node);
        }
    }
    if clash {
        for (tag, outbound_type) in [("DIRECT", Direct), ("REJECT", Reject)] {
            nodes.push(OutboundConfig {
                tag: tag.into(),
                outbound_type,
                server: None,
                port: None,
                options: HashMap::new(),
            });
        }
    }
    Ok((nodes, count))
}

fn proxy_map(value: Value, path: &str) -> Result<Map> {
    match value {
        Value::String(link) => links::node(&link, path),
        value => object(value, path),
    }
}

fn parse_node(mut map: Map, path: &str, clash: bool, group: bool) -> Result<OutboundConfig> {
    if clash {
        if map.contains_key("tag") || map.contains_key("outbounds") {
            return Err(invalid(path, "mixed profile dialects"));
        }
        rename(&mut map, "name", "tag", path)?;
        if group {
            rename(&mut map, "proxies", "outbounds", path)?;
        }
        if let Some(Value::String(ty)) = map.get_mut("type") {
            ty.make_ascii_lowercase();
            if !group && ty == "hy2" {
                *ty = "hysteria2".into();
            }
            if group && ty == "smart" {
                *ty = "load-balance".into();
                if map
                    .insert("strategy".into(), Value::from("smart"))
                    .is_some()
                {
                    return Err(invalid(path, "smart group already defines its strategy"));
                }
            }
        }
    }
    let ty = map
        .get("type")
        .and_then(Value::as_str)
        .and_then(OutboundConfig::node_kind)
        .ok_or_else(|| invalid(&format!("{path}.type"), "unknown outbound type"))?;
    if clash && (group != ty.is_group() || matches!(ty, Direct | Reject)) {
        return Err(invalid(
            &format!("{path}.type"),
            "unexpected node or group type",
        ));
    }
    if !map.get("tag").is_some_and(Value::is_string) {
        let name = if clash { "name" } else { "tag" };
        return Err(invalid(
            &format!("{path}.{name}"),
            "missing or invalid name",
        ));
    }
    if ty == Naive {
        rename(&mut map, "server_port", "port", path)?;
        for key in [
            "extra_headers",
            "udp_over_tcp",
            "udp_over_tcp_version",
            "certificate_public_key_sha256",
        ] {
            rename(&mut map, key, &key.replace('_', "-"), path)?;
        }
        if map.get("tls").is_some_and(Value::is_object) {
            let location = format!("{path}.tls");
            let mut tls = object(map.remove("tls").unwrap(), &location)?;
            if tls.remove("enabled") != Some(Value::Bool(true))
                || tls
                    .remove("insecure")
                    .is_some_and(|v| v.as_bool() != Some(false))
            {
                return Err(invalid(&location, "NaiveProxy requires verified TLS"));
            }
            for (key, value) in tls {
                let field = match key.as_str() {
                    "server_name" => "server-name",
                    "certificate_public_key_sha256" => "certificate-public-key-sha256",
                    "alpn" => "alpn",
                    _ => return Err(unknown(&location, &key)),
                };
                if map.insert(field.into(), value).is_some() {
                    return Err(invalid(&location, "conflicting NaiveProxy TLS options"));
                }
            }
            map.insert("tls".into(), Value::Bool(true));
        }
    } else if !clash && map.contains_key("server_port") {
        sing_box::outbound(&mut map, path, ty)?;
    }
    if clash
        && !group
        && let Some(Value::String(raw)) = map.get("port")
        && raw.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port) = raw.parse::<u16>()
    {
        map.insert("port".into(), port.into());
    }
    if let Some(port) = map.get("port")
        && !port.is_null()
        && !matches!(exact_u64(port), Some(1..=65535))
    {
        return Err(invalid(&format!("{path}.port"), "expected port 1..65535"));
    }
    if ty == Sudoku {
        rename(&mut map, "httpmask", "http-mask", path)?;
        for key in [
            "custom_table",
            "custom_tables",
            "enable_pure_downlink",
            "packed_uplink",
            "padding_min",
            "padding_max",
            "http_mask",
        ] {
            rename(&mut map, key, &key.replace('_', "-"), path)?;
        }
    }
    if matches!(ty, Vless | Vmess | Trojan) {
        for (alias, key) in [
            ("xhttpSettings", "xhttp-opts"),
            ("grpcSettings", "grpc-opts"),
            ("wsSettings", "ws-opts"),
            ("httpupgradeSettings", "httpupgrade-opts"),
            ("httpUpgradeSettings", "httpupgrade-opts"),
        ] {
            rename(&mut map, alias, key, path)?;
        }
    }
    if clash && matches!(ty, Vless | Vmess | Trojan) {
        rename(&mut map, "client-fingerprint", "fingerprint", path)?;
        clash_stream(&mut map, path)?;
        if ty == Vless {
            clash_vless(&mut map, path)?;
            reality_aliases(&mut map, path)?;
            for field in ["flow", "security", "packet-encoding", "fingerprint"] {
                if let Some(Value::String(value)) = map.get_mut(field) {
                    value.make_ascii_lowercase();
                }
            }
        }
        if let Some(value) = map.remove("reality-opts") {
            let location = format!("{path}.reality-opts");
            let mut settings = object(value, &location)?;
            if ty == Vless {
                reality_aliases(&mut settings, &location)?;
            }
            if map.get("security").is_some_and(|v| {
                !v.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("reality"))
            }) || !settings.contains_key("public-key")
            {
                return Err(invalid(
                    &location,
                    "conflicting security or missing public key",
                ));
            }
            for (key, value) in settings {
                // Mihomo's optional TLS group capability is distinct from a
                // required certificate verifier. Corduit offers X25519 only.
                if key == "support-x25519mlkem768" {
                    if !value.is_bool() {
                        return Err(invalid(&format!("{location}.{key}"), "expected a boolean"));
                    }
                    continue;
                }
                if !matches!(key.as_str(), "public-key" | "short-id" | "spider-x") {
                    return Err(unknown(&location, &key));
                }
                if map.insert(key, value).is_some() {
                    return Err(invalid(&location, "duplicate REALITY option"));
                }
            }
            map.insert("security".into(), Value::from("reality"));
        }
    }
    let node: OutboundConfig = decode(Value::Object(map), path)?;
    if clash && matches!(node.tag.to_ascii_uppercase().as_str(), "DIRECT" | "REJECT") {
        return Err(invalid(&format!("{path}.name"), "reserved builtin name"));
    }
    Ok(node)
}

fn clash_stream(map: &mut Map, path: &str) -> Result<()> {
    let mut network = map
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    // Marzban emits empty per-transport maps even for raw TCP.
    if matches!(network.as_str(), "raw" | "tcp") {
        for key in ["tcp-opts", "raw-opts"] {
            if map
                .get(key)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty)
            {
                map.remove(key);
            }
        }
    }
    if network == "gun" {
        network = "grpc".into();
        map.insert("network".into(), Value::from("grpc"));
        rename(map, "gun-opts", "grpc-opts", path)?;
    }
    if matches!(network.as_str(), "ws" | "websocket")
        && let Some(opts) = map.get_mut("ws-opts").and_then(Value::as_object_mut)
    {
        let mut flag = |key| match opts.remove(key) {
            None => Ok(false),
            Some(Value::Bool(value)) => Ok(value),
            _ => Err(invalid(path, "expected a boolean HTTPUpgrade flag")),
        };
        let upgrade = flag("v2ray-http-upgrade")?;
        // Marzban also requests a client-side scheduling optimization. Always
        // verify the 101 response before sending any proxy credentials.
        if flag("v2ray-http-upgrade-fast-open")? && !upgrade {
            return Err(invalid(path, "HTTPUpgrade fast open requires HTTPUpgrade"));
        }
        if upgrade {
            rename(map, "ws-opts", "httpupgrade-opts", path)?;
            map.insert("network".into(), Value::from("httpupgrade"));
        }
    }
    if map.get("alpn").is_some_and(Value::is_string)
        && let Some(Value::String(protocols)) = map.remove("alpn")
    {
        links::alpn(map, &protocols).ok_or_else(|| invalid(path, "invalid ALPN list"))?;
    }
    // Panels often supply the same browser ALPN pair to every node. Only
    // advertise the protocol usable by this transport, if actually offered.
    let required = match network.as_str() {
        "ws" | "websocket" | "httpupgrade" | "http-upgrade" => "http/1.1",
        "grpc" | "h2" | "http2" | "xhttp" | "splithttp" => "h2",
        _ => return Ok(()),
    };
    if let Some(Value::Array(list)) = map.get_mut("alpn")
        && list.len() == 2
        && list.iter().any(|v| v.as_str() == Some("h2"))
        && list.iter().any(|v| v.as_str() == Some("http/1.1"))
    {
        list.retain(|v| v.as_str() == Some(required));
    }
    Ok(())
}

fn clash_vless(map: &mut Map, path: &str) -> Result<()> {
    // Shared VMess/VLESS panel templates add these inactive VMess defaults.
    rename(map, "alter-id", "alterId", path)?;
    if map
        .remove("alterId")
        .is_some_and(|v| exact_u64(&v) != Some(0) && v.as_str() != Some("0"))
        || map
            .remove("cipher")
            .is_some_and(|v| !matches!(v.as_str(), Some("auto" | "none" | "")))
    {
        return Err(invalid(path, "unexpected VMess settings for VLESS"));
    }
    if map.get("flow").is_some_and(Value::is_null) {
        map.remove("flow");
    }
    rename(map, "serverName", "sni", path)?;
    if let (Some(sni), Some(alias)) = (
        map.get("sni").and_then(Value::as_str),
        map.get("servername").and_then(Value::as_str),
    ) && sni.eq_ignore_ascii_case(alias)
    {
        map.remove("servername");
    }
    rename(map, "packetEncoding", "packet-encoding", path)?;
    rename(map, "packet_encoding", "packet-encoding", path)?;
    for (key, encoding) in [("xudp", "xudp"), ("packet-addr", "packetaddr")] {
        if let Some(value) = map.remove(key) {
            let enabled = value
                .as_bool()
                .ok_or_else(|| invalid(path, "invalid UDP encoding flag"))?;
            if enabled
                && map
                    .insert("packet-encoding".into(), encoding.into())
                    .is_some()
            {
                return Err(invalid(path, "conflicting UDP encodings"));
            }
        }
    }
    for key in ["mux", "smux", "multiplex"] {
        if let Some(value) = map.remove(key)
            && value.as_bool() != Some(false)
            && value
                .as_object()
                .and_then(|m| m.get("enabled"))
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err(invalid(path, "unsupported VLESS multiplexing"));
        }
    }
    Ok(())
}

fn reality_aliases(map: &mut Map, path: &str) -> Result<()> {
    for (alias, key) in [
        ("publicKey", "public-key"),
        ("public_key", "public-key"),
        ("shortId", "short-id"),
        ("short_id", "short-id"),
        ("spiderX", "spider-x"),
        ("spider_x", "spider-x"),
    ] {
        rename(map, alias, key, path)?;
    }
    if map.get("short-id").is_some_and(Value::is_null) {
        map.insert("short-id".into(), Value::from(""));
    }
    Ok(())
}

fn check_endpoint(node: &OutboundConfig, p: &str) -> Result<()> {
    if !node.valid_icon() {
        return Err(invalid(
            &format!("{p}.icon"),
            "expected a Material symbol or an HTTPS icon URL",
        ));
    }
    if let Some((field, feature)) = node.missing_requirement() {
        return Err(invalid(
            &format!("{p}.{field}"),
            &format!("requires feature {feature}"),
        ));
    }
    if node.outbound_type.is_group() || matches!(node.outbound_type, Direct | Reject | Rematch) {
        if node.server.is_some() || node.port.is_some() {
            return Err(invalid(p, "unexpected endpoint"));
        }
    } else if !node.outbound_type.validates_own_endpoint() {
        node.server_endpoint(p)?;
    }
    Ok(())
}

pub(super) fn inline_pem(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.trim_start().starts_with("-----BEGIN "))
}

/// Remote node declarations must not select local credentials, persistent
/// identities or services. Tailscale and WireGuard private keys are inline
/// key material, unlike IKEv2's `private-key` path alias.
pub(super) fn check_portable(node: &OutboundConfig) -> std::result::Result<(), &'static str> {
    let kind = node.outbound_type;
    for key in ["skip-cert-verify", "tls-insecure", "insecure"] {
        for flag in [
            node.options.get(key),
            node.options
                .get("plugin-opts")
                .and_then(|opts| opts.get(key)),
        ]
        .into_iter()
        .flatten()
        {
            if flag.as_bool() != Some(false)
                && !flag.as_str().is_some_and(|s| {
                    ["0", "false", "no", "off"]
                        .iter()
                        .any(|v| s.trim().eq_ignore_ascii_case(v))
                })
            {
                return Err("subscriptions require TLS certificate verification");
            }
        }
    }
    if !matches!(
        kind,
        Ikev2 | Sstp | AnyConnect | GlobalProtect | OpenVpn | Tailscale
    ) {
        return Ok(());
    }
    for (field, value) in &node.options {
        let pem = match field.as_str() {
            "mesh-inbound" | "mesh" if kind == Tailscale => {
                return Err("tailnet services must be declared in the local profile");
            }
            "state" | "state-file" | "stateFile" if kind == Tailscale => {
                return Err("tailnet state requires a local profile");
            }
            "ca-cert" | "ca" | "server-ca" | "server-cert" | "root-ca" | "control-ca"
            | "ca-certificate" => true,
            "tls-auth" | "tls-crypt" if kind == OpenVpn => {
                if !value.as_str().is_some_and(|s| {
                    s.lines()
                        .any(|line| line.trim() == "-----BEGIN OpenVPN Static key V1-----")
                }) {
                    return Err("OpenVPN control keys must be inline PEM in a subscription");
                }
                false
            }
            "client-cert" | "client-certificate" | "certificate" | "cert" | "client-key"
            | "private-key" | "privateKey" | "key" => matches!(kind, Ikev2 | OpenVpn),
            _ => false,
        };
        if pem && !inline_pem(value) {
            return Err("certificates and keys must be inline PEM in a subscription");
        }
    }
    Ok(())
}

pub(crate) fn provider_nodes(input: &str) -> Result<Vec<OutboundConfig>> {
    let nodes = provider_candidates(input)?;
    for (i, node) in nodes.iter().enumerate() {
        validator::ConfigValidator::validate_protocol(node).map_err(|_| {
            invalid(
                &format!("proxies[{i}]"),
                "invalid protocol settings or credentials",
            )
        })?;
    }
    Ok(nodes)
}

/// Refresh validates each changed node when constructing it. Keep the structural
/// checks here so unchanged nodes need no new key schedules or transports.
pub(in crate::engine) fn provider_candidates(input: &str) -> Result<Vec<OutboundConfig>> {
    let values = match codec::subscription(input)? {
        Value::Array(values) => values,
        Value::Object(mut root) if root.len() == 1 && root.contains_key("proxies") => {
            array(&mut root, "proxies")?
        }
        Value::Object(mut root) if root.len() == 1 && root.contains_key("outbounds") => {
            array(&mut root, "outbounds")?
        }
        _ => return Err(invalid("$", "expected a proxy array or a proxies document")),
    };
    if values.is_empty() {
        return Err(invalid("proxies", "empty proxy subscription"));
    }
    let mut tags = HashSet::new();
    values
        .into_iter()
        .enumerate()
        .map(|(i, value)| {
            let path = format!("proxies[{i}]");
            let map = proxy_map(value, &path)?;
            let clash = map.contains_key("name");
            let node = parse_node(map, &path, clash, false)?;
            if node.outbound_type.is_group()
                || matches!(node.outbound_type, Direct | Reject | Rematch)
            {
                return Err(invalid(&path, "expected an outbound proxy"));
            }
            if node.tag.trim().is_empty()
                || node.tag.contains(['\r', '\n', '\0'])
                || matches!(node.tag.to_ascii_uppercase().as_str(), "DIRECT" | "REJECT")
                || !tags.insert(node.tag.clone())
            {
                return Err(invalid(&path, "invalid, reserved or duplicate proxy name"));
            }
            check_portable(&node).map_err(|message| invalid(&path, message))?;
            check_endpoint(&node, &path)?;
            validate_node_options(&node, &path)?;
            Ok(node)
        })
        .collect()
}

pub(super) fn validate(profile: &ImportedConfig, clash: Option<usize>) -> Result<HashSet<&str>> {
    let path = |i| match clash {
        Some(n) if i >= n => format!("proxy-groups[{}]", i - n),
        Some(_) => format!("proxies[{i}]"),
        None => format!("outbounds[{i}]"),
    };
    let providers: HashSet<_> = profile
        .proxy_providers
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    let nodes = &profile.config.outbounds;
    let mut tags = HashSet::new();
    for (i, node) in nodes.iter().enumerate() {
        if node.tag.trim().is_empty()
            || node.tag.contains(['\r', '\n', '\0'])
            || !tags.insert(node.tag.as_str())
        {
            return Err(invalid(&path(i), "empty or duplicate outbound name"));
        }
    }
    let mut groups = HashMap::new();
    for (i, node) in nodes.iter().enumerate() {
        let p = path(i);
        check_endpoint(node, &p)?;
        node.validate_options()
            .map_err(|_| invalid(&p, "invalid or reserved outbound option"))?;
        if node.outbound_type.is_group() {
            let mut members = Vec::new();
            let mut has_provider = false;
            for (key, names) in [("outbounds", &tags), ("use", &providers)] {
                let label = if clash.is_some() && key == "outbounds" {
                    "proxies"
                } else {
                    key
                };
                if let Some(value) = node.options.get(key) {
                    if let Some(items) = value.as_array() {
                        if let Some(j) = items.iter().position(|item| !item.is_string()) {
                            return Err(invalid(&format!("{p}.{label}[{j}]"), "expected a name"));
                        }
                    } else if clash.is_some() {
                        return Err(invalid(&format!("{p}.{label}"), "expected an array"));
                    }
                }
                let list = node
                    .group_list(key)
                    .map_err(|_| invalid(&format!("{p}.{label}"), "expected string array"))?;
                for (j, name) in list.iter().enumerate() {
                    if !names.contains(name.as_str()) {
                        return Err(invalid(&format!("{p}.{label}[{j}]"), "unknown reference"));
                    }
                }
                if key == "outbounds" {
                    members = list;
                } else {
                    has_provider = !list.is_empty();
                }
            }
            if members.is_empty() && !has_provider {
                return Err(invalid(&p, "empty proxy group"));
            }
            group(node, &p)?;
            groups.insert(node.tag.as_str(), members);
        } else {
            validate_node_options(node, &p)?;
            validator::ConfigValidator::validate_protocol(node).map_err(|_| {
                if node.outbound_type == Vless {
                    invalid(&p, "invalid VLESS configuration")
                } else {
                    invalid(&p, "invalid protocol settings or credentials")
                }
            })?;
        }
    }
    let mut depths = HashMap::new();
    let mut visiting = HashSet::new();
    for (i, node) in nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.outbound_type.is_group())
    {
        validator::ConfigValidator::validate_group_depth(
            &node.tag,
            &groups,
            &mut depths,
            &mut visiting,
        )
        .map_err(|_| invalid(&path(i), "group cycle or nesting exceeds 32 levels"))?;
    }
    if !nodes.iter().any(|n| n.outbound_type == Direct) {
        return Err(invalid("outbounds", "missing direct outbound"));
    }
    Ok(tags)
}

fn group(node: &OutboundConfig, path: &str) -> Result<()> {
    let strategy = node
        .options
        .get("strategy")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    for (key, v) in &node.options {
        let valid = match key.as_str() {
            "use" | "outbounds" | "icon" => true,
            "disable-udp" => v.as_bool().is_some(),
            "passive" => node.outbound_type == Fallback && v.is_bool(),
            "strategy" => {
                node.outbound_type == Loadbalance
                    && matches!(
                        strategy.as_str(),
                        "smart"
                            | "round-robin"
                            | "round_robin"
                            | "roundrobin"
                            | "rr"
                            | "consistent-hashing"
                            | "consistent_hashing"
                            | "ch"
                            | "sticky-sessions"
                            | "sticky_sessions"
                            | "sticky"
                    )
            }
            "url" => v.as_str().is_some_and(|s| providers::url(s, false)),
            "urls" => {
                strategy == "smart"
                    && v.as_array().is_some_and(|urls| {
                        (1..=group_options::MAX_URLS).contains(&urls.len())
                            && urls
                                .iter()
                                .all(|u| u.as_str().is_some_and(|s| providers::url(s, false)))
                    })
            }
            "tolerance" => exact_u64(v).is_some(),
            "timeout" | "interval" => exact_u64(v).is_some_and(|n| n > 0),
            _ => return Err(unknown(path, key)),
        };
        if !valid {
            return Err(invalid(&format!("{path}.{key}"), "invalid group option"));
        }
    }
    if strategy == "smart" {
        let url = node
            .options
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(group_options::DEFAULT_TEST_URL);
        let timeout = node
            .options
            .get("timeout")
            .and_then(exact_u64)
            .map(std::time::Duration::from_millis)
            .unwrap_or(group_options::DEFAULT_TEST_TIMEOUT);
        group_options::probe_targets(node, url, timeout)
            .map_err(|_| invalid(path, "invalid group configuration"))?;
    }
    if node.outbound_type == Relay {
        group_options::check_relay_members(&node.group_list("outbounds")?)
            .map_err(|_| invalid(path, "invalid group configuration"))?;
        if node.options.contains_key("use") {
            return Err(invalid(path, "a relay requires static hops"));
        }
    }
    Ok(())
}
