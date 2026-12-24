use super::*;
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
            let node = parse_node(object(value, &path)?, &path, clash, group)?;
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
        .and_then(OutboundType::parse)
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
    if let Some(port) = map.get("port")
        && !port.is_null()
        && !port.as_u64().is_some_and(|p| (1..=65535).contains(&p))
    {
        return Err(invalid(&format!("{path}.port"), "expected port 1..65535"));
    }
    if matches!(ty, Vless | Vmess | Trojan) {
        for (alias, key) in [
            ("xhttpSettings", "xhttp-opts"),
            ("grpcSettings", "grpc-opts"),
            ("wsSettings", "ws-opts"),
        ] {
            rename(&mut map, alias, key, path)?;
        }
    }
    if clash && matches!(ty, Vless | Vmess | Trojan) {
        rename(&mut map, "client-fingerprint", "fingerprint", path)?;
        if let Some(value) = map.remove("reality-opts") {
            let location = format!("{path}.reality-opts");
            let settings = object(value, &location)?;
            if map.contains_key("security") || !settings.contains_key("public-key") {
                return Err(invalid(
                    &location,
                    "conflicting security or missing public key",
                ));
            }
            for (key, value) in settings {
                if !matches!(key.as_str(), "public-key" | "short-id") {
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
        if node.server.as_deref().is_none_or(|s| {
            s.is_empty() || s.contains(char::is_whitespace) || s.contains(['/', '@', '\0'])
        }) {
            return Err(invalid(&format!("{p}.server"), "invalid server"));
        }
        if node.port.unwrap_or(0) == 0 {
            return Err(invalid(&format!("{p}.port"), "missing or invalid port"));
        }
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
    if !matches!(kind, Ikev2 | Sstp | OpenVpn | Tailscale) {
        return Ok(());
    }
    for (field, value) in &node.options {
        let pem = match field.as_str() {
            "mesh-inbound" if kind == Tailscale => {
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
        validator::ConfigValidator::validate_protocol(node)
            .map_err(|_| invalid(&format!("proxies[{i}]"), "invalid protocol settings or credentials"))?;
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
            let map = object(value, &path)?;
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
            options(&node, &path)?;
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
            options(node, &p)?;
            validator::ConfigValidator::validate_protocol(node).map_err(|_| {
                if node.outbound_type == Vless {
                    invalid(
                        &p,
                        &format!("invalid VLESS configuration for outbound '{}'", node.tag),
                    )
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
            "tolerance" => v.as_u64().is_some(),
            "timeout" | "interval" => v.as_u64().is_some_and(|n| n > 0),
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
            .and_then(Value::as_u64)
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

fn nested(value: &Value, path: &str, allowed: &str) -> Result<()> {
    let map = value
        .as_object()
        .ok_or_else(|| invalid(path, "expected an options object"))?;
    for (key, v) in map.iter() {
        if !allowed.split_ascii_whitespace().any(|k| k == key) {
            return Err(unknown(path, key));
        }
        let valid = match key {
            "headers" => v.as_object().is_some_and(|h| {
                h.iter().all(|(k, v)| {
                    !k.is_empty() && !k.contains(['\n', '\r', ':']) && text(v, path).is_ok()
                })
            }),
            "tls" | "skip-cert-verify" | "mux" | "v2ray-http-upgrade" => v.is_bool(),
            "version" => v.as_u64() == Some(3) || v.as_str() == Some("3"),
            _ => text(v, path).is_ok(),
        };
        if !valid {
            return Err(invalid(&format!("{path}.{key}"), "invalid nested option"));
        }
    }
    Ok(())
}

pub(in crate::engine) fn options(node: &OutboundConfig, path: &str) -> Result<()> {
    if node.outbound_type == Rematch {
        return node
            .rematch_targets()
            .map(drop)
            .map_err(|e| invalid(path, &e.to_string()));
    }
    let extended = match node.outbound_type {
        OpenVpn => Some(
            "proto sni mtu username password client-cert client-key ca-cert skip-cert-verify \
             tls-auth tls-crypt auth key-direction",
        ),
        Ikev2 => Some(
            "auth auth-method method psk preshared-key pre-shared-key preSharedKey shared-secret secret \
             username user eap-username password eap-password client-cert client-certificate certificate cert \
             client-key private-key privateKey key ca-cert ca server-ca server-cert root-ca ca-certificate \
             server-id remote-id remote-identity local-id local-identity identity local-address localAddress \
             ip ipv6 inner-address mtu nat-t request-internal-ip",
        ),
        Sstp => Some(
            "username user password auth auth-method method ca-cert ca server-ca server-cert root-ca \
             ca-certificate skip-cert-verify sni server-name servername local-address localAddress ip mtu",
        ),
        Tailscale => Some(
            "auth-key authKey authkey preauth-key preAuthKey control-url controlUrl control-server server-url \
             serverUrl login-server hostname state state-file stateFile private-key privateKey machine-key machineKey \
             node-key nodeKey control-key controlKey server-public-key serverPublicKey peer-public-key \
             peerPublicKey public-key publicKey static-peer endpoint preshared-key presharedKey local-address \
             localAddress ip ipv6 mtu advertise-exit-node ca-cert ca server-ca server-cert root-ca control-ca \
             ca-certificate mesh-inbound",
        ),
        Easytier => Some(
            "network-name networkName network-secret networkSecret secret peer-id peerId hostname \
             instance-name local-address localAddress ip ipv4 ipv6 mtu protocol peer server-url control-url \
             public-server relay-server credential static-peer secure-mode secureMode",
        ),
        _ => None,
    };
    if let Some(allowed) = extended {
        let bools = [
            "nat-t",
            "request-internal-ip",
            "skip-cert-verify",
            "advertise-exit-node",
            "secure-mode",
            "secureMode",
        ];
        let numbers = ["mtu"];
        for (key, value) in &node.options {
            if key == "icon" {
                continue;
            }
            if !allowed.split_ascii_whitespace().any(|k| k == key) {
                return Err(unknown(path, key));
            }
            let ok = if key == "mesh-inbound" {
                value.is_array()
            } else if bools.contains(&key.as_str()) {
                value.is_bool()
            } else if numbers.contains(&key.as_str()) {
                value.as_u64().is_some()
            } else if key == "key-direction" {
                matches!(value.as_u64(), Some(0 | 1)) || matches!(value.as_str(), Some("0" | "1"))
            } else if matches!(key.as_str(), "peer-id" | "peerId") {
                value.is_string() || value.as_u64().is_some()
            } else {
                value.is_string()
            };
            if !ok {
                return Err(invalid(&format!("{path}.{key}"), "invalid protocol option"));
            }
        }
        if matches!(node.outbound_type, Sstp | OpenVpn)
            && let Some(v) = node.options.get("skip-cert-verify")
            && v.as_bool() == Some(true)
        {
            return Err(invalid(
                &format!("{path}.skip-cert-verify"),
                "tunnel requires certificate verification",
            ));
        }
        return Ok(());
    }
    let allowed = match node.outbound_type {
        Direct | Reject => "",
        Socks5 => "username password udp",
        Socks4 => "user-id username version udp",
        Http => "username password tls security sni skip-cert-verify alpn fingerprint",
        GostRelay => "username password tls sni udp nodelay",
        AnyTls => {
            "password tls security sni servername server-name server_name skip-cert-verify alpn fingerprint udp udp-over-tcp udp-over-tcp-version idle-session-check-interval idle-session-timeout min-idle-session"
        }
        Ssh => "username password private-key host-key udp",
        Mieru => "username password protocol udp",
        ShadowQuic => "username password sni server-name udp",
        Shadowsocks => {
            "cipher method password udp plugin plugin-opts udp-over-tcp udp-over-tcp-version"
        }
        ShadowsocksR => {
            "cipher method password protocol obfs obfs-host obfs_host protocol-param protocol_param udp"
        }
        Snell => {
            "psk password version obfs obfs-host obfs-uri reuse client-id client_id user-id udp"
        }
        Vless => {
            "uuid flow packet-encoding network transport xhttp-opts grpc-opts ws-opts tls sni servername server-name server_name encryption skip-cert-verify alpn udp security fingerprint public-key short-id"
        }
        Vmess => {
            "uuid alterId alter-id cipher packet-encoding network transport ws-opts grpc-opts xhttp-opts tls sni servername server-name server_name skip-cert-verify alpn udp security fingerprint public-key short-id mldsa65-verify spider-x"
        }
        Trojan => {
            "password network transport ws-opts grpc-opts xhttp-opts tls sni servername server-name server_name skip-cert-verify alpn udp security fingerprint public-key short-id mldsa65-verify spider-x"
        }
        Naive => {
            "username user password tls sni server-name alpn udp udp-over-tcp udp-over-tcp-version"
        }
        Masque | ConnectIp => "sni username password alpn udp",
        Wireguard => {
            "private-key privateKey public-key publicKey peer-public-key preshared-key presharedKey pre-shared-key local-address localAddress ip ipv6 mtu udp"
        }
        Tuic => {
            "version token uuid password alpn sni skip-cert-verify disable-sni congestion-controller congestion_control udp-relay-mode reduce-rtt zero-rtt-handshake heartbeat-interval udp"
        }
        Hysteria => {
            "auth auth-str password obfs disable-mtu-discovery alpn sni skip-cert-verify up up-mbps down down-mbps udp"
        }
        Hysteria2 => {
            "password auth obfs obfs-password sni skip-cert-verify alpn up down disable-mtu-discovery udp"
        }
        ShadowTls => {
            "password version sni server-name tls-host fingerprint client-fingerprint alpn insecure skip-cert-verify tls-insecure"
        }
        _ => return Err(invalid(path, "unexpected group")),
    };
    let opts = &node.options;
    if node.outbound_type == Naive {
        if opts.contains_key("sni") && opts.contains_key("server-name") {
            return Err(invalid(path, "conflicting NaiveProxy server names"));
        }
        if (opts.contains_key("username") || opts.contains_key("user"))
            != opts.contains_key("password")
        {
            return Err(invalid(
                path,
                "NaiveProxy requires both username and password or neither",
            ));
        }
        if let Some(alpn) = opts.get("alpn")
            && !alpn
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0].as_str() == Some("h2"))
        {
            return Err(invalid(
                path,
                "NaiveProxy requires h2 as the only ALPN protocol",
            ));
        }
    }
    let string = |key: &str| {
        opts.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let security = string("security");
    let tls = opts.get("tls").and_then(Value::as_bool).unwrap_or(
        !matches!(node.outbound_type, Http | Vmess)
            || (node.outbound_type == Http && security == "tls"),
    );
    for aliases in [
        "cipher method",
        "alterId alter-id",
        "username user",
        "psk password auth auth-str",
        "obfs-host obfs_host",
        "protocol-param protocol_param",
        "private-key privateKey",
        "public-key publicKey peer-public-key",
        "preshared-key presharedKey pre-shared-key",
        "local-address localAddress ip ipv6",
        "congestion-controller congestion_control",
        "reduce-rtt zero-rtt-handshake",
        "client-id client_id user-id",
        "up up-mbps",
        "down down-mbps",
        "skip-cert-verify insecure tls-insecure",
        "fingerprint client-fingerprint",
    ] {
        if let Some(key) = aliases
            .split_whitespace()
            .filter(|k| opts.contains_key(*k))
            .nth(1)
        {
            return Err(invalid(&format!("{path}.{key}"), "conflicting aliases"));
        }
    }
    for (key, v) in opts {
        if key == "icon" {
            continue;
        }
        if !allowed.split_ascii_whitespace().any(|k| k == key) {
            return Err(unknown(path, key));
        }
        let valid = match key.as_str() {
            "tls" if matches!(node.outbound_type, Naive | AnyTls) => v.as_bool() == Some(true),
            "idle-session-check-interval" | "idle-session-timeout" | "min-idle-session" => {
                v.as_u64().is_some()
            }
            "udp-over-tcp" => {
                v.is_bool()
                    && !(v.as_bool() == Some(true)
                        && opts.get("udp").and_then(Value::as_bool) == Some(false))
            }
            "udp-over-tcp-version" if node.outbound_type == AnyTls => {
                matches!(v.as_u64(), Some(1 | 2))
                    && opts.get("udp-over-tcp").and_then(Value::as_bool) != Some(false)
                    && opts.get("udp").and_then(Value::as_bool) != Some(false)
            }
            "udp-over-tcp-version" => {
                matches!(v.as_u64(), Some(1 | 2))
                    && opts.get("udp-over-tcp").and_then(Value::as_bool) == Some(true)
            }
            "version" if node.outbound_type == Tuic => matches!(v.as_u64(), Some(4 | 5)),
            "username" | "user" | "password" if node.outbound_type == Naive => {
                v.as_str().is_some_and(|s| {
                    !s.is_empty()
                        && !s.contains(char::is_control)
                        && (key == "password" || !s.contains(':'))
                })
            }
            "server-name" if node.outbound_type == Naive => {
                text(v, path).is_ok_and(|s| !s.contains(char::is_control))
            }
            "security" => {
                tls && (security == "tls" || (security == "reality" && node.outbound_type != Http))
            }
            "public-key" | "short-id" | "mldsa65-verify" | "spider-x"
                if node.outbound_type != Wireguard =>
            {
                security == "reality" && v.is_string()
            }
            "sni" | "servername" | "fingerprint" => {
                tls && text(v, path).is_ok_and(|s| !s.contains(char::is_control))
            }
            "auth" | "auth-str" | "password"
                if matches!(node.outbound_type, Hysteria | Hysteria2 | Tuic) =>
            {
                v.as_str()
                    .is_some_and(|s| !s.is_empty() && !s.contains(char::is_control))
            }
            "alpn" if node.outbound_type == Hysteria => {
                text(v, path).is_ok_and(|s| s.len() <= 255 && !s.contains(char::is_control))
            }
            "alpn" if matches!(node.outbound_type, Masque | ConnectIp) => {
                v.as_array().is_some_and(|a| {
                    a.len() == 1
                        && (matches!(a[0].as_str(), Some("h2" | "http/1.1"))
                            || node.outbound_type == Masque
                                && cfg!(feature = "quic")
                                && a[0].as_str() == Some("h3"))
                })
            }
            "skip-cert-verify" => v.is_bool() && (tls || v.as_bool() == Some(false)),
            "tls" | "insecure" | "tls-insecure" | "disable-sni" | "nodelay" => v.is_bool(),
            "udp" if matches!(node.outbound_type, Wireguard | Masque | ConnectIp) => {
                v.as_bool() == Some(true)
            }
            "udp" if matches!(node.outbound_type, Socks4 | Ssh) => v.as_bool() == Some(false),
            "udp" if node.outbound_type == Naive || opts.contains_key("plugin") => {
                v.as_bool() == Some(false)
                    || (v.as_bool() == Some(true)
                        && opts.get("udp-over-tcp").and_then(Value::as_bool) == Some(true))
            }
            "udp" => v.is_bool(),
            "reuse" | "disable-mtu-discovery" | "reduce-rtt" | "zero-rtt-handshake" => {
                v.as_bool() == Some(false)
            }
            "alterId" | "alter-id" => v.as_u64().is_some_and(|n| n <= u16::MAX as u64),
            "mtu" => v.as_u64().is_some_and(|n| (576..=65472).contains(&n)),
            "local-address" | "localAddress" | "ip" | "ipv6" => v.as_str().is_some_and(|s| {
                let addr = s
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .or_else(|| s.parse::<ipnet::IpNet>().ok().map(|net| net.addr()));
                addr.is_some_and(|addr| match key.as_str() {
                    "ip" => addr.is_ipv4(),
                    "ipv6" => addr.is_ipv6(),
                    _ => true,
                })
            }),
            "heartbeat-interval" => v.as_u64().is_some_and(|n| (100..=86_400_000).contains(&n)),
            "udp-relay-mode" => matches!(string(key).as_str(), "native" | "quic"),
            "congestion-controller" | "congestion_control" => {
                matches!(string(key).as_str(), "new_reno" | "new-reno" | "newreno")
            }
            "obfs" if node.outbound_type == Hysteria2 => {
                string(key) == "salamander" && opts.contains_key("obfs-password")
            }
            "obfs-password" => opts.contains_key("obfs") && text(v, path).is_ok(),
            "up" | "up-mbps" | "down" | "down-mbps" => {
                v.as_u64().is_some_and(|n| n <= u32::MAX as u64)
            }
            "version" if node.outbound_type == Snell => v.as_u64().is_some(),
            "alpn" if !matches!(node.outbound_type, ShadowTls | Hysteria) => {
                tls && v.as_array().is_some_and(|a| {
                    !a.is_empty()
                        && a.iter().all(|p| {
                            text(p, path)
                                .is_ok_and(|s| s.len() <= 255 && !s.contains(char::is_control))
                        })
                        && a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.len() + 1)
                            .sum::<usize>()
                            <= 16384
                })
            }
            "transport" => v.is_object() || v.is_string(),
            "plugin" => text(v, path).is_ok(),
            "plugin-opts" => {
                let keys = match string("plugin").as_str() {
                    "obfs" | "obfs-local" | "simple-obfs" => "mode host uri path method",
                    "v2ray-plugin" => {
                        "mode host path headers tls skip-cert-verify sni mux v2ray-http-upgrade"
                    }
                    "shadow-tls" => "host password version",
                    _ => {
                        return Err(invalid(
                            &format!("{path}.plugin"),
                            "missing or unsupported plugin",
                        ));
                    }
                };
                nested(v, &format!("{path}.{key}"), keys)?;
                true
            }
            "xhttp-opts" | "grpc-opts" | "ws-opts" => v.is_object(),
            "flow" => matches!(
                v.as_str(),
                Some("" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
            ),
            "packet-encoding" => matches!(
                v.as_str(),
                Some("" | "none" | "plain" | "xudp" | "packetaddr")
            ),
            "cipher" if node.outbound_type == Vmess => v.as_str().is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "auto"
                        | "aes-128-gcm"
                        | "aes128gcm"
                        | "chacha20-poly1305"
                        | "chacha20poly1305"
                        | "none"
                        | "zero"
                )
            }),
            _ => v.is_string(),
        };
        if !valid {
            return Err(invalid(&format!("{path}.{key}"), "invalid protocol option"));
        }
    }
    Ok(())
}
