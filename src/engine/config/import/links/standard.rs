//! Convert the supported URI dialects to the normal, validated node schema.
//! Decode delimiters only after splitting their enclosing grammar. Neither
//! credentials nor encoded links belong in diagnostics.
use super::{Map, Value, unescape, valid_host};
use crate::common::json_map::exact_u64;
use crate::crypto::codec::base64url_decode;

const SCHEMES: [&str; 4] = ["ss", "trojan", "socks5", "vmess"];

fn split(link: &str) -> Option<(&'static str, &str)> {
    let (scheme, rest) = link.split_once("://")?;
    Some((
        SCHEMES
            .into_iter()
            .find(|s| scheme.eq_ignore_ascii_case(s))?,
        rest,
    ))
}

pub(super) fn matches(link: &str) -> bool {
    split(link).is_some()
}

fn decode(raw: &str) -> Option<String> {
    if raw.is_empty() || (raw.contains(['+', '/']) && raw.contains(['-', '_'])) {
        return None;
    }
    String::from_utf8(base64url_decode(raw)?).ok()
}

fn escaped(value: &str) -> Option<String> {
    let s = unescape(value).ok()?;
    (!s.contains(char::is_control)).then_some(s)
}

fn decimal(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn endpoint(kind: &str, host: &str, port: u16, name: &str) -> Option<Map> {
    if !valid_host(host)
        || port == 0
        || name.chars().count() > 512
        || name.contains(char::is_control)
    {
        return None;
    }
    let mut map = Map::new();
    let name = match name.trim() {
        "" if host.contains(':') => format!("[{host}]:{port}"),
        "" => format!("{host}:{port}"),
        label => label.to_owned(),
    };
    map.insert("type".into(), kind.into());
    map.insert("name".into(), name.into());
    map.insert("server".into(), host.into());
    map.insert("port".into(), port.into());
    Some(map)
}

fn transport(map: &mut Map, network: &str, host: &str, path: &str, service: &str) -> Option<()> {
    match network {
        "tcp" | "raw" | "" if host.is_empty() && matches!(path, "" | "/") && service.is_empty() => {
        }
        "ws" if service.is_empty() => {
            let mut opts = Map::new();
            if !path.is_empty() {
                opts.insert("path".into(), path.into());
            }
            if !host.is_empty() {
                opts.insert("host".into(), host.into());
            }
            map.insert("network".into(), "ws".into());
            map.insert("ws-opts".into(), Value::Object(opts));
        }
        "grpc" if host.is_empty() && path.is_empty() && !service.is_empty() => {
            map.insert("network".into(), "grpc".into());
            map.insert(
                "grpc-opts".into(),
                nextjson::json!({"grpc-service-name":service}),
            );
        }
        _ => return None,
    }
    Some(())
}

fn alpn(map: &mut Map, protocols: &str) -> Option<()> {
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

fn trojan(map: &mut Map, query: &str) -> Option<()> {
    let mut options = Map::new();
    for pair in query.split_terminator('&') {
        let (key, raw) = pair.split_once('=')?;
        let key = escaped(key)?;
        let key = match key.as_str() {
            "peer" | "serverName" => "sni",
            "insecure" => "allowInsecure",
            k => k,
        };
        let value = escaped(raw)?;
        match key {
            "security" if value == "tls" => (),
            "allowInsecure" if matches!(value.as_str(), "0" | "false") => (),
            "type" | "sni" | "alpn" | "host" | "path" | "serviceName" => (),
            _ => return None,
        }
        if options.insert(key.into(), value.into()).is_some() {
            return None;
        }
    }
    let field = |k| options.get(k).and_then(Value::as_str).unwrap_or("");
    if !field("sni").is_empty() {
        map.insert("sni".into(), field("sni").into());
    }
    alpn(map, field("alpn"))?;
    transport(
        map,
        field("type"),
        field("host"),
        field("path"),
        field("serviceName"),
    )
}

fn vmess(raw: &str) -> Option<Map> {
    let Value::Object(obj) = super::super::codec::json(&decode(raw)?).ok()? else {
        return None;
    };
    for (key, value) in obj.iter() {
        match key {
            "v" | "port" | "aid" => (),
            "ps" | "add" | "id" | "net" | "type" | "host" | "path" | "tls" | "sni" | "alpn"
            | "scy"
                if value
                    .as_str()
                    .is_some_and(|s| !s.contains(char::is_control)) => {}
            _ => return None,
        }
    }
    let integer = |v: &Value| match v.as_str() {
        Some(s) => decimal(s),
        None => u16::try_from(exact_u64(v)?).ok(),
    };
    let field = |k| obj.get(k).and_then(Value::as_str).unwrap_or("");
    if integer(obj.get("v")?)? != 2 || !matches!(field("type"), "" | "none") {
        return None;
    }
    let mut map = endpoint(
        "vmess",
        field("add"),
        integer(obj.get("port")?)?,
        field("ps"),
    )?;
    let tls = match field("tls") {
        "" | "none" => false,
        "tls" => true,
        _ => return None,
    };
    if !tls && (!field("sni").is_empty() || !field("alpn").is_empty()) {
        return None;
    }
    map.insert("uuid".into(), field("id").into());
    map.insert("tls".into(), tls.into());
    if let Some(aid) = obj.get("aid") {
        map.insert("alter-id".into(), integer(aid)?.into());
    }
    for (src, dst) in [("scy", "cipher"), ("sni", "sni")] {
        if !field(src).is_empty() {
            map.insert(dst.into(), field(src).into());
        }
    }
    alpn(&mut map, field("alpn"))?;
    transport(&mut map, field("net"), field("host"), field("path"), "")?;
    Some(map)
}

pub(super) fn node(link: &str) -> Option<Map> {
    if link.len() > 65_536 || link.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (kind, raw) = split(link)?;
    if kind == "vmess" {
        return vmess(raw);
    }
    let (raw, name) = raw.split_once('#').unwrap_or((raw, ""));
    let (authority, query) = raw.split_once('?').unwrap_or((raw, ""));
    if kind != "trojan" && !query.is_empty() {
        return None;
    }
    // Legacy Shadowsocks wraps the complete method:password@host:port. Its
    // credentials are literal bytes and may themselves contain ':' or '@'.
    let legacy = if kind == "ss" && !authority.contains('@') {
        Some(decode(authority)?)
    } else {
        None
    };
    let authority = legacy
        .as_deref()
        .unwrap_or_else(|| authority.strip_suffix('/').unwrap_or(authority));
    let (user, addr) = authority.rsplit_once('@').unwrap_or(("", authority));
    if legacy.is_none()
        && (user.contains(['@', '/', '\\']) || (user.is_empty() && authority.contains('@')))
    {
        return None;
    }
    let (host, port) = addr.rsplit_once(':')?;
    let host = if host.starts_with('[') {
        let host = host.strip_prefix('[')?.strip_suffix(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        host
    } else if host.contains(':') {
        return None;
    } else {
        host
    };
    let mut map = endpoint(kind, host, decimal(port)?, &escaped(name)?)?;
    match kind {
        "ss" => {
            let decoded;
            let (method, password) = if legacy.is_some() {
                let (method, password) = user.split_once(':')?;
                (method, password.to_owned())
            } else if let Some((method, password)) = user.split_once(':') {
                (method, escaped(password)?)
            } else {
                decoded = decode(&escaped(user)?)?;
                let (method, password) = decoded.split_once(':')?;
                (method, password.to_owned())
            };
            if method.is_empty() || password.is_empty() || password.contains(char::is_control) {
                return None;
            }
            map.insert("cipher".into(), method.into());
            map.insert("password".into(), password.into());
        }
        "trojan" if !user.is_empty() => {
            map.insert("password".into(), escaped(user)?.into());
            trojan(&mut map, query)?;
        }
        "socks5" => {
            if !user.is_empty() {
                let (username, password) = user.split_once(':')?;
                if username.is_empty() || password.is_empty() {
                    return None;
                }
                map.insert("username".into(), escaped(username)?.into());
                map.insert("password".into(), escaped(password)?.into());
            }
        }
        _ => return None,
    }
    Some(map)
}

#[cfg(test)]
mod tests {
    use super::super::super::{Config, provider_nodes};
    use courierust::courierust_crypto::base64::encode;

    #[test]
    fn share_links_mixed_plain_and_base64_lists_preserve_credentials_and_routing() {
        let ss = encode(b"aes-128-gcm:a:@%25");
        let old = encode(b"aes-256-gcm:a@b:123@host.test:8000");
        let vm=encode(br#"{"v":"2","add":"vm.test","port":443,"id":"186d9288-78d7-48a7-9415-49aca63c5cc6","aid":"0","net":"ws","host":"ws.test","path":"/t","tls":"tls","sni":"vm.test","ps":"VM"}"#);
        let list = format!(
            "ss://{ss}@[2001:db8::1]:8080#SS\nss://{old}#legacy\ntrojan://a%40b%3A%2B@edge.test:443?security=tls&sni=tls.test&type=ws&host=ws.test&path=%2Fentry#TLS\nsocks5://user:1%3A2@127.0.0.1:1080#local\nvmess://{vm}"
        );
        for text in [&list, &encode(list.as_bytes())] {
            let nodes = provider_nodes(text).unwrap();
            let profile = Config::import_portable_text(text).unwrap();
            assert_eq!(nodes.len(), 5);
            assert_eq!(nodes, profile.config.outbounds[..5]);
            assert_eq!(profile.config.rules[0].outbound, "Proxy");
            assert_eq!(nodes[0].options["password"].as_str(), Some("a:@%25"));
            assert_eq!(nodes[1].options["password"].as_str(), Some("a@b:123"));
            assert_eq!(nodes[2].options["password"].as_str(), Some("a@b:+"));
            assert_eq!(nodes[2].options["ws-opts"]["path"].as_str(), Some("/entry"));
            assert_eq!(nodes[3].options["password"].as_str(), Some("1:2"));
            assert_eq!(nodes[4].options["tls"].as_bool(), Some(true));
            assert_eq!(
                nodes[4].options["ws-opts"]["host"].as_str(),
                Some("ws.test")
            );
        }
    }

    #[test]
    fn share_links_reject_unknown_options_and_ambiguous_credentials_atomically() {
        for bad in [
            "ss://aes-128-gcm:secret@a.test:443?plugin=other",
            "trojan://secret@a.test:443?allowInsecure=1",
            "trojan://secret@a.test:443?sni=a.test&peer=b.test",
            "socks5://a:secret@a@b:443",
            "socks5://a:secret@::1:443",
            "socks5://a:secret@a.test:+1",
            "ss://unknown@a.test:0",
            "vmess://bad!",
        ] {
            let list = format!("socks5://127.0.0.1:1080\n{bad}");
            let err = Config::import_portable_text(&list).unwrap_err().to_string();
            assert!(!err.contains("secret"));
            assert!(provider_nodes(&encode(list.as_bytes())).is_err());
        }
    }
}
