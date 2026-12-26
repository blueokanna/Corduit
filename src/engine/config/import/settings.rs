use super::*;
use std::net::IpAddr;

fn ip(value: &str) -> Option<IpAddr> {
    value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(value)
        .parse()
        .ok()
}

pub(super) fn normalize_tun(root: &mut Map, general: &mut Map) -> Result<()> {
    if let Some(v) = root.remove("sniffer")
        && general.insert("sniffer".into(), v).is_some()
    {
        return Err(invalid("sniffer", "also present in general"));
    }
    if let Some(value) = general.get_mut("sniffer").filter(|v| !v.is_null()) {
        let options = value
            .as_object_mut()
            .ok_or_else(|| invalid("sniffer", "expected an object"))?;
        for key in [
            "force-dns-mapping",
            "override-destination",
            "parse-pure-ip",
            "force-domain",
            "skip-domain",
            "skip-src-address",
            "skip-dst-address",
        ] {
            rename(options, &key.replace('-', "_"), key, "sniffer")?;
        }
        if let Some(protocols) = value.get_mut("sniff").and_then(Value::as_object_mut) {
            for key in ["HTTP", "TLS", "QUIC"] {
                rename(protocols, &key.to_ascii_lowercase(), key, "sniffer.sniff")?;
                let Some(options) = protocols.get_mut(key).and_then(Value::as_object_mut) else {
                    continue;
                };
                rename(
                    options,
                    "override_destination",
                    "override-destination",
                    &format!("sniffer.sniff.{key}"),
                )?;
                if let Some(ports) = options.get_mut("ports").and_then(Value::as_array_mut) {
                    for port in ports {
                        if let Some(number) = port.as_u64() {
                            *port = Value::String(number.to_string());
                        }
                    }
                }
            }
        }
        let s = decode::<SnifferSettings>(value.clone(), "sniffer")?;
        s.compile()?;
    }
    if let Some(value) = root.remove("tun")
        && general.insert("tun".into(), value).is_some()
    {
        return Err(invalid("tun", "also present in general"));
    }
    if let Some(value) = general.get_mut("tun") {
        let map = value
            .as_object_mut()
            .ok_or_else(|| invalid("tun", "expected an object"))?;
        for key in [
            "auto-route",
            "strict-route",
            "auto-detect-interface",
            "dns-mode",
            "dns-hijack",
            "route-exclude-address",
        ] {
            rename(map, &key.replace('-', "_"), key, "tun")?;
        }
        let tun = strict::<TunSettings>(map.clone(), "tun")?;
        tun.validate()?;
    }
    Ok(())
}

pub(super) fn listeners(
    root: &mut Map,
    clash: bool,
) -> Result<(GeneralConfig, Vec<InboundConfig>)> {
    let mut fields = Map::new();
    let mut http = None;
    if clash {
        let default_port = !["port", "mixed-port", "socks-port"]
            .iter()
            .any(|k| root.contains_key(k));
        if default_port {
            fields.insert("mixed_port".into(), Value::from(7890u16));
        }
        for key in [
            "port",
            "mixed-port",
            "socks-port",
            "bind-address",
            "allow-lan",
            "mode",
            "log-level",
            "ipv6",
            "authentication",
            "tcp-concurrent",
            "external-controller",
            "secret",
        ] {
            let Some(mut value) = root.remove(key) else {
                continue;
            };
            if key.ends_with("port") {
                let port: u16 = decode(value.clone(), key)?;
                if port == 0 {
                    continue;
                }
                if key == "port" {
                    http = Some(port);
                    continue;
                }
            }
            if matches!(key, "mode" | "log-level") {
                value = Value::String(text(&value, key)?.to_ascii_lowercase());
            }
            if value.is_null() {
                return Err(invalid(key, "null is not a setting"));
            }
            fields.insert(key.replace('-', "_"), value);
        }
        if default_port && fields.get("allow_lan").and_then(Value::as_bool) == Some(true) {
            return Err(invalid(
                "mixed-port",
                "explicit listener required for LAN access",
            ));
        }
    } else if let Some(value) = root.remove("general") {
        fields = object(value, "general")?;
    }
    if let Some(auth) = fields.get_mut("authentication")
        && !auth.is_null()
    {
        let list = auth
            .as_array_mut()
            .ok_or_else(|| invalid("general.authentication", "expected an array"))?;
        for (i, item) in list.iter_mut().enumerate() {
            let path = format!("general.authentication[{i}]");
            if clash {
                let (username, password) = text(item, &path)?
                    .split_once(':')
                    .ok_or_else(|| invalid(&path, "expected username:password"))?;
                *item = nextjson::to_value(&AuthenticationConfig {
                    username: username.into(),
                    password: password.into(),
                })
                .map_err(|_| invalid(&path, "invalid credentials"))?;
            } else {
                strict::<AuthenticationConfig>(object(item.clone(), &path)?, &path)?;
            }
        }
    }
    normalize_tun(root, &mut fields)?;
    let explicit_bind = fields.contains_key("bind_address");
    let mut general: GeneralConfig = strict(fields, "general")?;
    let mut inbounds = Vec::new();
    if !clash {
        for (i, value) in array(root, "inbounds")?.into_iter().enumerate() {
            inbounds.push(decode(value, &format!("inbounds[{i}]"))?);
        }
        return Ok((general, inbounds));
    }
    if !explicit_bind || general.bind_address == "*" {
        general.bind_address = if general.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        }
        .into();
    }
    let bind =
        ip(&general.bind_address).ok_or_else(|| invalid("bind-address", "expected IP address"))?;
    if !general.allow_lan && !bind.is_loopback() {
        return Err(invalid(
            "bind-address",
            "non-loopback listener requires allow-lan",
        ));
    }
    for (port, inbound_type, tag) in [
        (http, InboundType::Http, "http-in"),
        (general.socks_port, InboundType::Socks5, "socks-in"),
        (general.mixed_port, InboundType::Mixed, "mixed-in"),
    ] {
        if let Some(port) = port {
            inbounds.push(InboundConfig {
                port,
                inbound_type,
                tag: tag.into(),
                listen: general.bind_address.clone(),
                options: HashMap::new(),
            });
        }
    }
    Ok((general, inbounds))
}

pub(super) fn dns(root: &mut Map, clash: bool) -> Result<(DnsConfig, bool)> {
    let mut map = match root.remove("dns") {
        Some(value) => object(value, "dns")?,
        None => Map::new(),
    };
    if clash
        && let Some(hosts) = root.remove("hosts")
        && map.insert("hosts".into(), hosts).is_some()
    {
        return Err(invalid("dns.hosts", "also present at root"));
    }
    rename(&mut map, "nameserver", "nameservers", "dns")?;
    let respect_rules = match clash.then(|| map.remove("respect-rules")).flatten() {
        Some(Value::Bool(value)) => value,
        None => false,
        _ => return Err(invalid("dns.respect-rules", "expected a boolean")),
    };
    if let Some(Value::Object(hosts)) = map.get_mut("hosts") {
        for (_, entry) in hosts.iter_mut() {
            if let Value::Array(values) = entry {
                if !(1..=128).contains(&values.len())
                    || values.iter().any(|v| {
                        v.as_str()
                            .is_none_or(|s| s.trim().parse::<IpAddr>().is_err())
                    })
                {
                    return Err(invalid("dns.hosts", "expected 1 to 128 IP literals"));
                }
                *entry = Value::String(
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(","),
                );
            }
        }
    }
    for key in [
        "fallback-filter",
        "enhanced-mode",
        "default-nameserver",
        "proxy-server-nameserver",
        "proxy-server-nameserver-policy",
        "proxy-server-hosts",
        "direct-nameserver",
        "direct-nameserver-follow-policy",
        "nameserver-policy",
        "fake-ip-range",
        "fake-ip-filter",
        "fake-ip-filter-mode",
        "always-real-ip",
        "fake-ip-ttl",
        "use-hosts",
        "use-local-host-item-for-proxy",
        "encrypted-dns-follow-outbound-mode",
        "concurrent-encrypted-dns",
        "cache-size",
        "query-budget-ms",
        "max-ttl-cap",
        "negative-ttl-cap",
        "stale-window-secs",
        "dnssec-trust-anchors",
    ] {
        rename(&mut map, &key.replace('-', "_"), key, "dns")?;
    }
    if let Some(Value::Object(persist)) = map.get_mut("persist") {
        rename(
            persist,
            "save_interval_ms",
            "save-interval-ms",
            "dns.persist",
        )?;
        rename(persist, "frame_limit", "frame-limit", "dns.persist")?;
    }
    if let Some(value) = map.get_mut("fallback-filter") {
        let mut filter = object(value.clone(), "dns.fallback-filter")?;
        rename(
            &mut filter,
            "geoip_code",
            "geoip-code",
            "dns.fallback-filter",
        )?;
        strict::<FallbackFilterConfig>(filter.clone(), "dns.fallback-filter")?;
        *value = Value::Object(filter);
    }
    for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        if let Some(Value::Object(policy)) = map.get_mut(key) {
            for (_, value) in policy.iter_mut() {
                if value.is_string() {
                    *value = Value::Array(vec![std::mem::replace(value, Value::Null)]);
                }
            }
        }
    }
    Ok((strict(map, "dns")?, respect_rules))
}

pub(super) fn clash_dns_routes(
    dns: &mut DnsConfig,
    outbounds: &[OutboundConfig],
    providers: &[RuleProviderConfig],
    respect_rules: bool,
) -> Result<()> {
    let groups: HashSet<_> = outbounds
        .iter()
        .filter(|o| o.outbound_type.is_group())
        .map(|o| o.tag.as_str())
        .collect();
    for endpoint in &mut dns.nameservers {
        if let Some((url, tag)) = endpoint.split_once('#')
            && groups.contains(tag)
            && ["https://", "tls://", "tcp://", "quic://", "h3://"]
                .iter()
                .any(|scheme| url.starts_with(scheme))
        {
            let url = match url {
                "https://dns.cloudflare.com/dns-query" | "https://cloudflare-dns.com/dns-query" => {
                    "https://1.1.1.1/dns-query"
                }
                "https://dns.google/dns-query" => "https://8.8.8.8/dns-query",
                other => other,
            };
            *endpoint = format!("{url}#proxy={tag}");
        }
    }
    if respect_rules
        && !crate::dns::engine_resolver::proxied::outbound(&dns.nameservers)
            .is_ok_and(|group| group.is_some())
    {
        return Err(invalid(
            "dns.respect-rules",
            "expected supported DNS endpoints with explicit proxy group selectors",
        ));
    }
    let names: HashSet<_> = providers.iter().map(|p| p.name.as_str()).collect();
    for policy in [
        &mut dns.nameserver_policy,
        &mut dns.proxy_server_nameserver_policy,
    ] {
        for (mut key, servers) in std::mem::take(policy) {
            if key.starts_with("rule-set:") && key.contains(',') {
                key = key
                    .split(',')
                    .map(str::trim)
                    .map(|item| {
                        if !item.contains(':') && names.contains(item) {
                            format!("rule-set:{item}")
                        } else {
                            item.to_owned()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
            }
            if policy.insert(key, servers).is_some() {
                return Err(invalid("dns", "duplicate rule-set policy"));
            }
        }
    }
    // Clash permits several domain providers or GeoSite categories in one selector.
    let mut filters = Vec::with_capacity(dns.fake_ip_filter.len());
    for entry in std::mem::take(&mut dns.fake_ip_filter) {
        let Some((kind @ ("rule-set" | "geosite"), list)) = entry.trim().split_once(':') else {
            filters.push(entry);
            continue;
        };
        if !list.contains(',') || (kind == "rule-set" && names.contains(list.trim())) {
            filters.push(entry);
            continue;
        }
        for (index, name) in list.split(',').map(str::trim).enumerate() {
            if name.is_empty() || filters.len() >= 65_536 {
                return Err(invalid(
                    "dns.fake-ip-filter",
                    "empty or excessive selectors",
                ));
            }
            filters.push(
                if index > 0 && (name.starts_with("rule-set:") || name.starts_with("geosite:")) {
                    name.to_owned()
                } else {
                    format!("{kind}:{name}")
                },
            );
        }
    }
    dns.fake_ip_filter = filters;
    // Empty-answer policies must never opt a name into a whitelist. The TUN
    // responder checks the selected resolver policy before synthesizing an A.
    if dns.fake_ip_filter_mode == FakeIpFilterMode::Whitelist {
        return Ok(());
    }
    for (key, servers) in &dns.nameserver_policy {
        if servers.as_slice() == ["rcode://success"] {
            for selector in key.split(',').map(str::trim) {
                if !dns.fake_ip_filter.iter().any(|s| s == selector) {
                    dns.fake_ip_filter.push(selector.to_owned());
                }
            }
        }
    }
    Ok(())
}

pub(super) fn validate(config: &Config) -> Result<()> {
    if config.general.external_ui.is_some() {
        return Err(invalid(
            "general.external_ui",
            "dashboard files are unsupported",
        ));
    }
    for (i, auth) in config.general.authentication.iter().flatten().enumerate() {
        if auth.username.is_empty()
            || auth.username.contains(':')
            || auth.password.is_empty()
            || auth.username.len() > 255
            || auth.password.len() > 255
        {
            return Err(invalid(
                &format!("general.authentication[{i}]"),
                "invalid credential length or username",
            ));
        }
    }
    if let Some(addr) = &config.general.external_controller {
        crate::engine::config::ExternalControllerConfig::parse(
            addr,
            config.general.secret.as_deref(),
        )
        .and_then(|controller| controller.guard())
        .map_err(|_| {
            invalid(
                "general.external_controller",
                "invalid address or missing secret for remote access",
            )
        })?;
    }
    validator::ConfigValidator::validate_general(&config.general)
        .map_err(|_| invalid("general", "invalid controller, address or port"))?;
    let dns = &config.dns;
    validator::ConfigValidator::validate_dns_upstreams(dns)?;
    for (i, addr) in dns.hosts.values().enumerate() {
        if DnsConfig::host_addresses(addr).is_none() {
            return Err(invalid(
                &format!("dns.hosts[{i}]"),
                "expected IP addresses, use dns.aliases for exact DNS aliases",
            ));
        }
    }
    validator::ConfigValidator::validate_dns_settings(dns)
        .map_err(|_| invalid("dns", "invalid resolver settings"))?;
    if config.inbounds.is_empty() {
        return Err(invalid(
            "inbounds",
            "at least one enabled listener is required",
        ));
    }
    let mut tags = HashSet::new();
    let mut binds = HashSet::new();
    for (i, inbound) in config.inbounds.iter().enumerate() {
        let path = format!("inbounds[{i}]");
        if matches!(
            inbound.inbound_type,
            InboundType::Http | InboundType::Socks5 | InboundType::Mixed
        ) && let Some(key) = inbound.options.keys().find(|key| {
            !cfg!(feature = "tls-mitm") || !matches!(key.as_str(), "allowed-hosts" | "tun-mitm")
        }) {
            return Err(unknown(&path, key));
        }
        let addr = ip(&inbound.listen)
            .ok_or_else(|| invalid(&format!("{path}.listen"), "expected an IP address"))?;
        if !tags.insert(&inbound.tag)
            || !binds.insert((addr, inbound.port))
            || inbound.tag.trim().is_empty()
        {
            return Err(invalid(&path, "empty name or duplicate listener"));
        }
        validator::ConfigValidator::validate_inbound(
            inbound,
            config.general.authentication.as_deref(),
        )
        .map_err(|_| invalid(&path, "invalid or unsupported listener configuration"))?;
    }
    crate::engine::config::inspection::validate_tun_links(&config.inbounds)
}
