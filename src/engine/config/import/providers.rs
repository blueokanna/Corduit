use super::*;
use crate::engine::config::subscriptions::HealthCheckConfig;

fn entries(root: &mut Map, key: &str, clash: bool) -> Result<Vec<Value>> {
    if !clash {
        return array(root, key);
    }
    let Some(value) = root.remove(key) else {
        return Ok(Vec::new());
    };
    object(value, key)?
        .into_iter()
        .enumerate()
        .map(|(i, (name, entry))| {
            let path = format!("{key}[{i}]");
            let mut fields = object(entry, &path)?;
            if fields.insert("name".into(), Value::String(name)).is_some() {
                return Err(invalid(&path, "duplicate provider name"));
            }
            Ok(Value::Object(fields))
        })
        .collect()
}

fn keys(clash: bool) -> (&'static str, &'static str) {
    if clash {
        ("proxy-providers", "rule-providers")
    } else {
        ("proxy_providers", "rule_providers")
    }
}

pub(super) fn read(
    root: &mut Map,
    clash: bool,
) -> Result<(Vec<ProxyProviderConfig>, Vec<RuleProviderConfig>)> {
    let (proxy_key, rule_key) = keys(clash);
    let mut proxies = Vec::new();
    let mut rules = Vec::new();
    for (i, value) in entries(root, proxy_key, clash)?.into_iter().enumerate() {
        let path = format!("{proxy_key}[{i}]");
        let mut map = object(value, &path)?;
        rename(&mut map, "health-check", "health_check", &path)?;
        if let Some(health) = map.get("health_check") {
            let path = format!("{path}.health-check");
            strict::<HealthCheckConfig>(object(health.clone(), &path)?, &path)?;
        }
        proxies.push(strict(map, &path)?);
    }
    for (i, value) in entries(root, rule_key, clash)?.into_iter().enumerate() {
        let path = format!("{rule_key}[{i}]");
        let mut fields = object(value, &path)?;
        if let Some(format) = fields.get("format").and_then(Value::as_str) {
            match format {
                "binary" | "srs" => {
                    if !fields.contains_key("behavior") {
                        fields.insert("behavior".into(), Value::from("classical"));
                    }
                }
                "mrs" | "text" | "txt" => {}
                _ => {
                    return Err(invalid(
                        &format!("{path}.format"),
                        "expected srs, binary, mrs or text",
                    ));
                }
            }
        }
        rules.push(strict(fields, &path)?);
    }
    Ok((proxies, rules))
}

pub(super) fn url(value: &str, https_only: bool) -> bool {
    crate::common::http::parse_url(value).is_ok_and(|u| !https_only || u.scheme == "https")
}

pub(super) fn validate(
    proxy_providers: &[ProxyProviderConfig],
    rule_providers: &[RuleProviderConfig],
    clash: bool,
) -> Result<()> {
    let (proxy_key, rule_key) = keys(clash);
    let mut seen = HashSet::new();
    let proxies = proxy_providers.iter().enumerate().map(|(i, p)| {
        (
            proxy_key,
            i,
            &p.name,
            p.provider_type.as_str(),
            &p.path,
            &p.url,
            p.interval,
        )
    });
    let rules = rule_providers.iter().enumerate().map(|(i, p)| {
        (
            rule_key,
            i,
            &p.name,
            p.provider_type.as_str(),
            &p.path,
            &p.url,
            p.interval,
        )
    });
    for (key, i, name, kind, file, source, interval) in proxies.chain(rules) {
        let path = format!("{key}[{i}]");
        if name.trim().is_empty() || !seen.insert((key, name)) {
            return Err(invalid(
                &format!("{path}.name"),
                "empty or duplicate provider",
            ));
        }
        if interval < 60 {
            return Err(invalid(
                &format!("{path}.interval"),
                "minimum is 60 seconds",
            ));
        }
        if file
            .as_ref()
            .is_some_and(|s| s.trim().is_empty() || s.contains('\0'))
            || (kind == "file" && file.is_none())
        {
            return Err(invalid(&format!("{path}.path"), "expected a file path"));
        }
        if (kind == "http" && !source.as_ref().is_some_and(|s| url(s, true)))
            || (kind == "file" && source.is_some())
        {
            return Err(invalid(
                &format!("{path}.url"),
                "only HTTP providers accept URLs and require HTTPS",
            ));
        }
    }
    for (i, p) in proxy_providers.iter().enumerate() {
        let check = &p.health_check;
        if !url(&check.url, false) || check.timeout == 0 || check.interval == 0 {
            return Err(invalid(
                &format!("{proxy_key}[{i}].health-check"),
                "invalid probe URL or timing",
            ));
        }
    }
    Ok(())
}
