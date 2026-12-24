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

pub(super) fn dns(root: &mut Map, clash: bool) -> Result<DnsConfig> {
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
        "fake-ip-ttl",
        "use-hosts",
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
    strict(map, "dns")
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
        if addr.trim().parse::<IpAddr>().is_err() {
            return Err(invalid(
                &format!("dns.hosts[{i}]"),
                "host aliases are unsupported",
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
        if !matches!(
            inbound.inbound_type,
            InboundType::Mitm
                | InboundType::Tproxy
                | InboundType::Redir
                | InboundType::Trojan
                | InboundType::Vless
                | InboundType::GostRelay
                | InboundType::Shadowsocks
                | InboundType::Snell
        ) && let Some(key) = inbound.options.keys().next()
        {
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
    Ok(())
}
