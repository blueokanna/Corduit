//! Convert the supported URI dialects to the normal, validated node schema.
//! Decode delimiters only after splitting their enclosing grammar. Neither
//! credentials nor encoded links belong in diagnostics.
use super::{Map, Value, alpn, stream, unescape, valid_host};
use crate::common::json_map::exact_u64;
use crate::crypto::codec::base64url_decode;

const SCHEMES: [&str; 9] = [
    "ss",
    "trojan",
    "socks5",
    "socks",
    "vmess",
    "hy2",
    "hysteria2",
    "anytls",
    "tuic",
];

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

fn tls_query(map: &mut Map, query: &str, kind: &str) -> Option<()> {
    let mut seen = super::HashSet::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, raw) = pair.split_once('=')?;
        let key = escaped(key)?;
        let key = match key.as_str() {
            "peer" | "serverName" => "sni",
            "insecure" | "allow_insecure" => "allowInsecure",
            "congestion_control" | "congestion_controller" => "congestion-controller",
            "udp_relay_mode" => "udp-relay-mode",
            "fp" => "fingerprint",
            k => k,
        };
        if !seen.insert(key.to_owned()) {
            return None;
        }
        let value = escaped(raw)?;
        match key {
            "allowInsecure" if matches!(value.as_str(), "0" | "false") => continue,
            "alpn" => {
                alpn(map, &value)?;
                continue;
            }
            "sni" if !value.is_empty() => (),
            "obfs" | "obfs-password" if kind == "hysteria2" && !value.is_empty() => (),
            "fingerprint" if kind == "anytls" => (),
            "congestion-controller" | "udp-relay-mode" if kind == "tuic" => (),
            _ => return None,
        }
        map.insert(key.into(), value.into());
    }
    Some(())
}

fn vmess(raw: &str) -> Option<Map> {
    let Value::Object(obj) = super::super::codec::json(&decode(raw)?).ok()? else {
        return None;
    };
    for (key, value) in obj.iter() {
        match key {
            "v" | "port" | "aid" => (),
            "ps" | "add" | "id" | "net" | "type" | "host" | "path" | "tls" | "sni" | "alpn"
            | "scy" | "fp"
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
    // XBoard repeats the selected transport in the legacy header field.
    let redundant = matches!(field("net"), "ws" | "grpc" | "h2" | "httpupgrade" | "xhttp")
        && field("type") == field("net");
    if obj.get("v").is_some_and(|v| integer(v) != Some(2))
        || !redundant && !matches!(field("type"), "" | "none")
    {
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
    for (src, dst) in [("scy", "cipher"), ("sni", "sni"), ("fp", "fingerprint")] {
        if !field(src).is_empty() {
            map.insert(dst.into(), field(src).into());
        }
    }
    alpn(&mut map, field("alpn"))?;
    stream(&mut map, field("net"), &obj)?;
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
    let kind = if kind == "socks" { "socks5" } else { kind };
    if matches!(kind, "ss" | "socks5") && !query.is_empty() {
        return None;
    }
    let legacy = if !authority.contains('@')
        && (kind == "ss" || kind == "socks5" && !authority.contains(':'))
    {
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
    if addr.contains(['@', '/', '?', '#', '\\']) || authority.starts_with('@') {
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
    let kind = if kind == "hy2" { "hysteria2" } else { kind };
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
            super::vless_link::stream_query(&mut map, query, true)?;
        }
        "hysteria2" | "anytls" | "tuic" if !user.is_empty() => {
            let password = if kind == "tuic" {
                let (id, password) = user.split_once(':')?;
                map.insert("uuid".into(), escaped(id)?.into());
                password
            } else {
                user
            };
            map.insert("password".into(), escaped(password)?.into());
            tls_query(&mut map, query, kind)?;
        }
        "socks5" => {
            if !user.is_empty() {
                let (username, password) = if let Some((username, password)) = user.split_once(':')
                {
                    if legacy.is_some() {
                        (username.to_owned(), password.to_owned())
                    } else {
                        (escaped(username)?, escaped(password)?)
                    }
                } else {
                    let decoded = decode(&escaped(user)?)?;
                    let (username, password) = decoded.split_once(':')?;
                    (username.to_owned(), password.to_owned())
                };
                if username.is_empty()
                    || password.is_empty()
                    || username.contains(char::is_control)
                    || password.contains(char::is_control)
                {
                    return None;
                }
                map.insert("username".into(), username.into());
                map.insert("password".into(), password.into());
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
    fn socks_credentials_have_an_unambiguous_boundary() {
        for source in [
            "socks5://u:p%40ss%3A%2B@edge.example:1080".to_owned(),
            format!("socks://{}@edge.example:1080", encode(b"u:p@ss:+")),
            format!("socks://{}", encode(b"u:p@ss:+@edge.example:1080")),
        ] {
            let node = provider_nodes(&source).unwrap().remove(0);
            assert_eq!(node.options["username"].as_str(), Some("u"));
            assert_eq!(node.options["password"].as_str(), Some("p@ss:+"));
        }
        for bad in [
            "socks://@host:7",
            "socks://secret@host:7",
            "socks5://host:7?tls=1",
        ] {
            assert!(provider_nodes(bad).is_err());
        }
    }

    #[test]
    fn repeated_panel_fields_must_describe_the_same_endpoint_and_transport() {
        let vm = r#"{"add":"vm.example","port":"443","id":"186d9288-78d7-48a7-9415-49aca63c5cc6","aid":"0","net":"grpc","type":"grpc","path":"echo","tls":"tls","ps":"VM"}"#;
        let mixed = format!(
            "trojan://test@tr.example:443?peer=tr.example&sni=tr.example&allowInsecure=0&type=ws&path=%2Fup#TR\nvmess://{}\nanytls://a%40b%3A%2B@a.example:443?sni=tls.example&insecure=0#AT",
            encode(vm.as_bytes())
        );
        let nodes = provider_nodes(&mixed).unwrap();
        assert_eq!(
            nodes,
            Config::import_portable_text(&mixed)
                .unwrap()
                .config
                .outbounds[..3]
        );
        assert_eq!(nodes[0].options["sni"].as_str(), Some("tr.example"));
        assert_eq!(
            nodes[1].options["grpc-opts"]["grpc-service-name"].as_str(),
            Some("echo")
        );
        assert_eq!(nodes[2].options["password"].as_str(), Some("a@b:+"));
        let fingerprinted = [
            mixed.replace("&type=ws", "&fp=chrome&type=ws"),
            format!(
                "vmess://{}",
                encode(
                    vm.replace(r#""ps":"VM""#, r#""fp":"chrome","ps":"VM""#)
                        .as_bytes()
                )
            ),
        ];
        for link in fingerprinted {
            if cfg!(feature = "tls13") {
                let nodes = provider_nodes(&link).unwrap();
                assert_eq!(nodes[0].options["fingerprint"].as_str(), Some("chrome"));
            } else {
                assert!(provider_nodes(&link).is_err());
                assert!(Config::import_portable_text(&link).is_err());
            }
        }
        for bad in [
            mixed.replace("peer=tr", "peer=other"),
            mixed.replace("peer=", "sni="),
            mixed.replace("insecure=0", "insecure=1"),
            format!(
                "vmess://{}",
                encode(
                    vm.replace("\"type\":\"grpc\"", "\"type\":\"ws\"")
                        .as_bytes()
                )
            ),
        ] {
            assert!(provider_nodes(&bad).is_err());
        }
    }

    #[cfg(all(feature = "tuic", feature = "hysteria2"))]
    #[test]
    fn quic_links_preserve_auth_and_reject_unsupported_wire_settings() {
        let mixed = "hy2://token%40x@h.example:443/?alpn=h3&insecure=0&obfs=salamander&obfs-password=pa%2Bss#HY\ntuic://186d9288-78d7-48a7-9415-49aca63c5cc6:pa%3Ass@t.example:443?alpn=h3&congestion_control=new_reno&udp_relay_mode=quic#TU";
        let nodes = provider_nodes(mixed).unwrap();
        assert_eq!(
            nodes,
            Config::import_portable_text(mixed)
                .unwrap()
                .config
                .outbounds[..2]
        );
        assert_eq!(nodes[0].options["obfs-password"].as_str(), Some("pa+ss"));
        assert_eq!(nodes[1].options["password"].as_str(), Some("pa:ss"));
        assert_eq!(nodes[1].options["udp-relay-mode"].as_str(), Some("quic"));
        for bad in [
            mixed.replace("insecure=0", "insecure=1"),
            mixed.replace("new_reno", "cubic"),
            mixed.replace("quic#", "quic&udp-relay-mode=native#"),
            mixed.replace("salamander", "other"),
            mixed.replace("186d9288", "zzzzzzzz"),
        ] {
            assert!(provider_nodes(&bad).is_err());
        }
    }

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
