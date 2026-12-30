//! Convert explicit share links to the same checked proxy objects as a profile.
use super::{HashSet, Map, Result, Value, invalid, sudoku_link, vless_link};
use crate::common::{domain::is_hostname, url::Url};
use crate::engine::resources::unescape;
use std::borrow::Cow;

mod standard;

/// Map the transport portion of Xray-style links to the same options that
/// imported Clash nodes use. The transport parser validates paths and hosts.
pub(super) fn stream(map: &mut Map, network: &str, fields: &Map) -> Option<()> {
    let field = |k| fields.get(k).and_then(Value::as_str).unwrap_or("");
    let (host, path) = (field("host"), field("path"));
    let (authority, service, mode) = (field("authority"), field("serviceName"), field("mode"));
    let network = match network.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "httpupgrade" | "http-upgrade" => "httpupgrade",
        "grpc" | "gun" => "grpc",
        "h2" | "http2" | "http" => "h2",
        "xhttp" | "splithttp" => "xhttp",
        _ => return None,
    };
    // XBoard includes the gRPC default even on TCP, WS and HTTP links.
    if network != "grpc" && (!service.is_empty() || !authority.is_empty())
        || !matches!(network, "grpc" | "xhttp") && !matches!(mode, "" | "multi")
    {
        return None;
    }
    if network == "tcp" {
        return (host.is_empty() && matches!(path, "" | "/")).then_some(());
    }
    let mut opts = Map::new();
    if network == "grpc" {
        if !service.is_empty() && !path.is_empty() || !host.is_empty() && !authority.is_empty() {
            return None;
        }
        let service = if service.is_empty() { path } else { service };
        let authority = if authority.is_empty() {
            host
        } else {
            authority
        };
        opts.insert("grpc-service-name".into(), service.into());
        if !authority.is_empty() {
            opts.insert("authority".into(), authority.into());
        }
        if !mode.is_empty() {
            opts.insert("grpc-mode".into(), mode.into());
        }
    } else {
        if !path.is_empty() {
            opts.insert("path".into(), path.into());
        }
        if !host.is_empty() {
            let value = if network == "h2" {
                Value::Array(host.split(',').map(|s| Value::from(s.trim())).collect())
            } else {
                Value::from(host)
            };
            opts.insert("host".into(), value);
        }
        if network == "xhttp" && !mode.is_empty() {
            opts.insert("mode".into(), mode.into());
        }
    }
    map.insert("network".into(), network.into());
    map.insert(format!("{network}-opts"), Value::Object(opts));
    Some(())
}

pub(super) fn alpn(map: &mut Map, protocols: &str) -> Option<()> {
    if !protocols.is_empty() {
        let values = protocols
            .split(',')
            .map(|s| Value::from(s.trim()))
            .collect::<Vec<_>>();
        if values.len() > 32 || values.iter().any(|s| s.as_str() == Some("")) {
            return None;
        }
        map.insert("alpn".into(), Value::Array(values));
    }
    Some(())
}

const NAIVE: &str = "naive+https://";
const NAIVE_QUIC: &str = "naive+quic://";

fn lines(input: &str) -> impl Iterator<Item = &str> {
    input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
}

fn is_list(input: &str) -> bool {
    lines(input).next().is_some_and(|s| {
        vless_link::matches(s)
            || standard::matches(s)
            || s.starts_with(sudoku_link::SCHEME)
            || s.starts_with(NAIVE)
            || s.starts_with(NAIVE_QUIC)
    })
}

/// Try a single Base64 envelope only for link lists. Never reinterpret an
/// arbitrary decoded document as a local profile or follow a nested URL.
pub(super) fn list(input: &str) -> Option<Cow<'_, str>> {
    if is_list(input) {
        return Some(Cow::Borrowed(input));
    }
    if input.is_empty()
        || !input
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c.is_ascii_whitespace() || b"+/-_=".contains(&c))
    {
        return None;
    }
    let compact: String = input.split_ascii_whitespace().collect();
    if compact.contains(['+', '/']) && compact.contains(['-', '_']) {
        return None;
    }
    let decoded = String::from_utf8(crate::crypto::codec::base64url_decode(&compact)?).ok()?;
    is_list(decoded.trim_start_matches('\u{feff}')).then_some(Cow::Owned(decoded))
}

pub(super) fn valid_host(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok() || is_hostname(s.strip_suffix('.').unwrap_or(s))
}

pub(super) fn document(input: &str, profile: bool) -> Result<Value> {
    let mut nodes = Vec::new();
    let mut names = HashSet::new();
    let mut select = false;
    for line in lines(input.trim_start_matches('\u{feff}')) {
        // Only the raw Base64URL format reserves a comma as a list separator.
        let count = if line.starts_with(sudoku_link::SCHEME) {
            usize::MAX
        } else {
            1
        };
        for link in line.splitn(count, ',').map(str::trim) {
            if nodes.len() >= 10_000 {
                return Err(invalid("proxies", "too many proxy links"));
            }
            let path = format!("proxies[{}]", nodes.len());
            let mut proxy = node(link, &path)?;
            if let Some(Value::String(name)) = proxy.get_mut("name") {
                if vless_link::matches(link) || standard::matches(link) {
                    select = true;
                    // A bare list has no external references. Match the app's
                    // deterministic numbering without renaming YAML targets.
                    while matches!(
                        name.to_ascii_uppercase().as_str(),
                        "DIRECT" | "REJECT" | "GLOBAL"
                    ) || name == "Proxy"
                        || names.contains(name.as_str())
                    {
                        name.push_str(&format!(" ({})", nodes.len() + 1));
                        if name.chars().count() > 512 {
                            return Err(invalid(&path, "duplicate or oversized proxy name"));
                        }
                    }
                }
                names.insert(name.clone());
            }
            nodes.push(Value::Object(proxy));
        }
    }
    Ok(proxy_document(nodes, profile && select))
}

pub(super) fn proxy_document(nodes: Vec<Value>, select: bool) -> Value {
    let mut root = Map::new();
    if select {
        let members: Vec<_> = nodes.iter().map(|node| node["name"].clone()).collect();
        root.insert(
            "proxy-groups".into(),
            nextjson::json!([{"type":"select", "name":"Proxy", "proxies":members}]),
        );
        root.insert("rules".into(), nextjson::json!(["MATCH,Proxy"]));
    }
    root.insert("proxies".into(), Value::Array(nodes));
    Value::Object(root)
}

pub(super) fn node(link: &str, path: &str) -> Result<Map> {
    if standard::matches(link) {
        return standard::node(link)
            .ok_or_else(|| invalid(path, "invalid or unsupported share link"));
    }
    if vless_link::matches(link) {
        return vless_link::node(link)
            .ok_or_else(|| invalid(path, "invalid or unsupported VLESS link"));
    }
    if link.starts_with(sudoku_link::SCHEME) {
        return sudoku_link::node(link, path);
    }
    // Do not include any part of the supplied URI in errors.
    let quic = link.starts_with(NAIVE_QUIC);
    let mut node = link
        .strip_prefix(if quic { NAIVE_QUIC } else { NAIVE })
        .filter(|s| s.len() <= 16384)
        .and_then(naive)
        .ok_or_else(|| invalid(path, "invalid or unsupported proxy link"))?;
    if quic {
        node.insert("quic".into(), true.into());
    }
    Ok(node)
}

fn naive(input: &str) -> Option<Map> {
    let (input, tag) = input.split_once('#').unwrap_or((input, ""));
    let tag = unescape(tag).ok()?;
    if tag.len() > 255 || tag.contains(char::is_control) || input.contains(char::is_whitespace) {
        return None;
    }
    let (authority, query) = input.split_once('?').unwrap_or((input, ""));
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains(['/', '\\']) {
        return None;
    }
    let mut map = Map::new();
    let endpoint = if let Some((userinfo, endpoint)) = authority.split_once('@') {
        let (user, password) = userinfo.split_once(':')?;
        map.insert("username".into(), Value::String(unescape(user).ok()?));
        map.insert("password".into(), Value::String(unescape(password).ok()?));
        endpoint
    } else {
        authority
    };
    if endpoint.contains(['@', '+']) {
        return None;
    }
    let url = Url::parse(&format!("https://{endpoint}")).ok()?;
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    if !valid_host(host) || endpoint.starts_with('[') != host.contains(':') || port == 0 {
        return None;
    }
    let name = match tag.trim() {
        "" if host.contains(':') => format!("[{host}]:{port}"),
        "" => format!("{host}:{port}"),
        tag => tag.to_owned(),
    };
    map.insert("type".into(), Value::from("naive"));
    map.insert("name".into(), Value::String(name));
    map.insert("server".into(), Value::from(host));
    map.insert("port".into(), Value::from(port));
    let mut padding = false;
    for field in query.split_terminator('&') {
        let (key, value) = field.split_once('=')?;
        let value = unescape(value).ok()?;
        match key {
            "padding" if !padding && matches!(value.as_str(), "1" | "true") => padding = true,
            "sni" if !map.contains_key("sni") && valid_host(&value) => {
                map.insert("sni".into(), Value::String(value));
            }
            "certificate-public-key-sha256" if !map.contains_key(key) => {
                map.insert(key.into(), Value::String(value));
            }
            "extra-headers" if !map.contains_key(key) => {
                let mut headers = Map::new();
                for line in value.split_terminator("\r\n") {
                    let (name, text) = line.split_once(':')?;
                    if headers.len() >= 32
                        || headers
                            .insert(
                                name.to_ascii_lowercase(),
                                Value::from(text.trim_matches([' ', '\t'])),
                            )
                            .is_some()
                    {
                        return None;
                    }
                }
                map.insert(key.into(), Value::Object(headers));
            }
            _ => return None,
        }
    }
    Some(map)
}

#[cfg(test)]
mod tests {
    use super::super::{Config, provider_nodes};

    #[test]
    fn naive_public_key_pins_survive_profile_and_subscription_import() {
        const EC: &str = "pK3VvQ9VQrKyQDqf/93GtV166XsYtcRbkNk9WYkyFRw=";
        const RSA: &str = "WuWokEW3B1lEZcAZHeo62RD8SBCz889rKtq66+TfE58=";
        let node = format!(
            r#"{{"type":"naive","tag":"n","server":"192.0.2.10","server_port":443,"tls":{{"enabled":true,"server_name":"edge.test","alpn":["h2"],"certificate_public_key_sha256":["{EC}","{RSA}"]}}}}"#
        );
        let expected = provider_nodes(&format!("[{node}]")).unwrap().remove(0);
        let raw = node.replace(EC, EC.trim_end_matches('='));
        assert!(provider_nodes(&format!("[{raw}]")).is_ok());
        assert_eq!(expected.options["server-name"].as_str(), Some("edge.test"));
        assert_eq!(
            expected.options["certificate-public-key-sha256"],
            nextjson::json!([EC, RSA])
        );
        let yaml = format!(
            "proxies: [{{name: n, type: naive, server: 192.0.2.10, port: 443, tls: true, server-name: edge.test, alpn: [h2], certificate-public-key-sha256: ['{EC}', '{RSA}']}}]"
        );
        let profile = Config::import_yaml(&yaml).unwrap();
        assert_eq!(profile.config.outbounds[0], expected);
        assert_eq!(
            Config::import_binary(&profile.to_binary().unwrap())
                .unwrap()
                .config
                .outbounds[0],
            expected
        );
        for invalid in [
            node.replace(RSA, EC.trim_end_matches('=')),
            node.replace(EC, ""),
            node.replace(EC, "AQID"),
            node.replace(EC, &EC.replace("FRw=", "FRx=")),
            node.replace(EC, &EC.replace("FRw=", "FRx")),
            node.replace(EC, &EC.replace('=', " ")),
            node.replace(EC, &EC.replace('/', "_")),
            node.replace(&format!(r#"["{EC}","{RSA}"]"#), "[]"),
            node.replace(&format!(r#"["{EC}","{RSA}"]"#), "null"),
            node.replace("\"enabled\":true", "\"enabled\":false"),
            node.replace("\"enabled\":true", "\"enabled\":true,\"insecure\":true"),
            node.replace("\"enabled\":true", "\"enabled\":true,\"disable_sni\":true"),
            node.replace("\"tls\":", "\"port\":443,\"tls\":"),
            node.replace(
                "\"tls\":",
                &format!(r#""certificate-public-key-sha256":"{EC}","tls":"#),
            ),
            node.replace("\"tls\":", "\"sni\":\"other.test\",\"tls\":"),
            node.replace("\"tls\":", "\"server-name\":\"edge.test\",\"tls\":"),
            node.replace("\"tls\":", "\"alpn\":[\"h2\"],\"tls\":"),
            node.replace(
                "\"tls\":",
                &format!(r#""certificate_public_key_sha256":"{EC}","tls":"#),
            ),
        ] {
            assert!(
                provider_nodes(&format!("[{invalid}]")).is_err(),
                "{invalid}"
            );
        }
        let link = format!(
            "naive+https://edge.test?certificate-public-key-sha256={}",
            RSA.replace('+', "%2B")
        );
        assert_eq!(
            provider_nodes(&link).unwrap()[0].options["certificate-public-key-sha256"].as_str(),
            Some(RSA)
        );
        assert!(provider_nodes(&format!("{link}&certificate-public-key-sha256={EC}")).is_err());
        for len in [8, 9] {
            let pins = (0..len)
                .map(|i| courierust::courierust_crypto::base64::encode(&[i; 32]))
                .collect::<Vec<_>>()
                .join("', '");
            assert_eq!(
                Config::import_yaml(&yaml.replace(&format!("{EC}', '{RSA}"), &pins)).is_ok(),
                len == 8
            );
        }
    }

    #[test]
    fn naive_quic_nodes_keep_the_transport_across_import_and_export() {
        use crate::engine::{OutboundConfig, OutboundType};
        let wire = r#"{"type":"naive+quic","tag":"edge","server":"edge.test","port":443}"#;
        let node: OutboundConfig = nextjson::from_str(wire).unwrap();
        assert_eq!(node.outbound_type, OutboundType::Naive);
        assert_eq!(node.options["quic"].as_bool(), Some(true));
        let exported = nextjson::to_string(&node).unwrap();
        assert!(!exported.contains("naive+quic"));
        assert_eq!(
            nextjson::from_str::<OutboundConfig>(&exported).unwrap(),
            node
        );
        let native = format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"local","listen":"127.0.0.1","port":7890}}],"outbounds":[{wire},{{"type":"direct","tag":"DIRECT"}}]}}"#
        );
        let yaml = "proxies: [{type: Naive+QUIC, name: edge, server: edge.test, port: 443}]";
        let supported = cfg!(feature = "quic");
        for input in [yaml, &native, "naive+quic://edge.test#edge"] {
            let profile = Config::import_portable_text(input);
            assert_eq!(profile.is_ok(), supported, "{input}: {profile:?}");
            if let Ok(profile) = profile {
                assert_eq!(profile.config.outbounds[0], node);
                let restored = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
                assert_eq!(restored.config.outbounds[0], node);
            }
        }
        for extra in ["", ", quic: true", ", alpn: [h3], quic: true"] {
            let subscription = yaml.replace("443}", &format!("443{extra}}}"));
            assert_eq!(provider_nodes(&subscription).is_ok(), supported);
        }
        for field in [
            r#""quic":false"#,
            r#""quic":"true""#,
            r#""quic":null"#,
            r#""alpn":["h2"]"#,
            r#""alpn":["h3","h2"]"#,
            r#""alpn":[]"#,
        ] {
            let invalid = wire.replace('}', &format!(",{field}}}"));
            assert!(
                nextjson::from_str::<OutboundConfig>(&invalid).is_err(),
                "{field}"
            );
            assert!(provider_nodes(&format!("[{invalid}]")).is_err(), "{field}");
        }
    }

    #[test]
    fn naive_share_links_are_strict_and_preserve_escaped_fields() {
        let link = "naive+https://u%40a:p%3A%2B+%26%23@[2001:db8::7]:8443/?padding=1&extra-headers=X-A%3A%20abc%0D%0AX-B%3A%20one%3Atwo#%E9%9B%AA%20A";
        let public = "naive+https://edge.example";
        let list = format!("# nodes\n{link}\n{public}");
        let profile = Config::import_portable_text(&list).unwrap();
        let nodes = provider_nodes(&list).unwrap();
        assert_eq!(nodes[0].tag, "雪 A");
        assert_eq!(nodes[0].server.as_deref(), Some("2001:db8::7"));
        assert_eq!(nodes[0].port, Some(8443));
        assert_eq!(nodes[0].options["username"].as_str(), Some("u@a"));
        assert_eq!(nodes[0].options["password"].as_str(), Some("p:++&#"));
        assert_eq!(
            nodes[0].options["extra-headers"]["x-b"].as_str(),
            Some("one:two")
        );
        assert_eq!(profile.config.outbounds[0].options, nodes[0].options);
        assert_eq!(nodes[1].tag, "edge.example:443");
        assert_eq!(nodes[1].port, Some(443));
        assert!(Config::import_yaml(&format!("proxies: ['{link}']")).is_ok());
        for tail in [
            "u@x.test",
            "u:secret@x.test:0",
            "u:secret@@x.test",
            "u:secret@x.test/path",
            "[example.org]",
            "u:secret%zz@x.test",
            "u%3A:secret@x.test",
            "x.test?padding=false",
            "x.test?padding=1&padding=1",
            "x.test?skip-cert-verify=true",
            "x.test?extra-headers=Host%3Aevil",
            "x.test?extra-headers=X%3Aa%0D%0Ax%3Ab",
            "x.test?extra-headers=X%3Aa%0Ab",
            "x.test#n%0A",
        ] {
            let err = Config::import_portable_text(&format!("naive+https://{tail}"))
                .unwrap_err()
                .to_string();
            assert!(!err.contains("secret"));
        }
        let h3 = provider_nodes("naive+quic://x.test");
        assert_eq!(h3.is_ok(), cfg!(feature = "quic"));
        if let Ok(nodes) = h3 {
            assert_eq!(nodes[0].options["quic"].as_bool(), Some(true));
        }
    }
}
