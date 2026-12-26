//! VLESS share URIs. Authentication and transport checks run on the resulting
//! node just as they do for a Clash mapping. Never put the URI in an error.
use super::{HashSet, Map, Value, links::valid_host};
use crate::common::url::Url;
use crate::engine::resources::unescape;

pub(super) fn matches(link: &str) -> bool {
    link.get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("vless://"))
}

pub(super) fn node(link: &str) -> Option<Map> {
    if link.len() > 65_536 || link.contains(char::is_control) {
        return None;
    }
    let url = Url::parse(link).ok()?;
    let host = url.host_str()?;
    let port = url.port()?;
    let id = url.username();
    let endpoint = link.split_once('@')?.1.split(['/', '?', '#']).next()?;
    if !valid_host(host)
        || port == 0
        || endpoint.contains('+')
        || endpoint.starts_with('[') != host.contains(':')
        || url.password().is_some()
        || !matches!(id.len(), 32 | 36)
        || !matches!(url.path(), "" | "/")
    {
        return None;
    }
    let name = unescape(url.fragment().unwrap_or_default()).ok()?;
    if name.chars().count() > 512 || name.contains(char::is_control) {
        return None;
    }
    let mut node = Map::new();
    node.insert(
        "name".into(),
        Value::from(match name.trim() {
            "" => endpoint,
            label => label,
        }),
    );
    node.insert("type".into(), Value::from("vless"));
    node.insert("server".into(), Value::from(host));
    node.insert("port".into(), Value::from(port));
    node.insert("uuid".into(), Value::from(id));
    node.insert("tls".into(), true.into());

    let mut seen = HashSet::new();
    for pair in url.query()?.split_terminator('&') {
        let (key, raw) = pair.split_once('=')?;
        // URI parameters use percent escapes. A literal '+' is a Base64 digit.
        let key = unescape(key).ok()?;
        let key = match key.as_str() {
            "pbk" | "publicKey" => "public-key",
            "sid" | "shortId" => "short-id",
            "spx" | "spiderX" => "spider-x",
            "fp" | "client-fingerprint" => "fingerprint",
            "serverName" | "servername" | "server-name" => "sni",
            "packetEncoding" => "packet-encoding",
            "allowInsecure" => "insecure",
            key => key,
        };
        let value = unescape(raw).ok()?;
        if value.contains(char::is_control) || !seen.insert(key.to_owned()) {
            return None;
        }
        match key {
            "headerType" | "encryption" if matches!(value.as_str(), "" | "none") => (),
            "insecure" if matches!(value.as_str(), "0" | "false") => (),
            "host" | "pqv" | "fingerprint" | "alpn" if value.is_empty() => (),
            "path" if matches!(value.as_str(), "" | "/") => (),
            "type" if matches!(value.to_ascii_lowercase().as_str(), "" | "raw" | "tcp") => (),
            "alpn" => {
                let protocols = value.split(',').map(|s| Value::from(s.trim())).collect();
                node.insert(key.into(), Value::Array(protocols));
            }
            "security" | "flow" | "packet-encoding" | "fingerprint" | "sni" | "public-key"
            | "short-id" | "spider-x" => {
                node.insert(key.into(), Value::String(value));
            }
            _ => return None,
        }
    }
    // Do not infer TLS for a link which specifies no security mode.
    node.contains_key("security").then_some(node)
}

#[cfg(test)]
mod tests {
    use super::super::{Config, provider_nodes};

    const URI: &str = "vless://186d9288-78d7-48a7-9415-49aca63c5cc6@edge.example:443?security=reality&flow=xtls-rprx-vision&pbk=3-Dh4uPk5ebn6Onq6-zt7u_w8fLz9PX29_j5-vv8_f4&sid=0012&fp=chrome";

    #[test]
    fn rejects_bad_or_ambiguous_links_without_leaking_credentials() {
        for bad in [
            URI.replace("reality", "tls"),
            URI.replace("reality", "none"),
            URI.replace("0012", "bad"),
            URI.replace("0012", "112233445566778899"),
            URI.replace("0012", "zz"),
            URI.replace("186d9288", "bad-uuid"),
            URI.replace("3-Dh", "3+Dh"),
            URI.replace("443", "0"),
            URI.replace("443", "65536"),
            URI.replace("443?", "443/path?"),
            URI.replace("pbk=", "pbk=invalid"),
            format!("{URI}&shortId=abc0"),
            format!("{URI}&security=tls"),
            format!("{URI}&pqv=unsupported"),
            format!("{URI}&allowInsecure=1"),
            format!("{URI}&packetEncoding=none"),
            format!("{URI}&type=ws"),
            format!("{URI}&spx=%0A"),
            format!("{URI}#name%0D"),
        ] {
            let source = format!("{URI}#first\n{bad}");
            let err = Config::import_portable_text(&source)
                .unwrap_err()
                .to_string();
            assert!(!err.contains("186d9288") && !err.contains("3-Dh4uPk"));
            assert!(provider_nodes(&source).is_err());
        }
        for text in [
            "<html>login</html>",
            "https://example.org/private",
            "dW5rbm93bjovL3g=",
        ] {
            assert!(Config::import_portable_text(text).is_err());
            assert!(provider_nodes(text).is_err());
        }
        let encoded = courierust::courierust_crypto::base64::encode(URI.as_bytes());
        for invalid in [
            format!("{encoded}==="),
            format!("{encoded}!"),
            format!("{encoded}\n{URI}"),
        ] {
            assert!(Config::import_portable_text(&invalid).is_err());
            assert!(provider_nodes(&invalid).is_err());
        }
    }

    #[cfg(feature = "reality")]
    #[test]
    fn aliases_and_escaped_keys_survive_both_imports() {
        let link = URI
            .replace(
                "pbk=3-Dh4uPk5ebn6Onq6-zt7u_w8fLz9PX29_j5-vv8_f4",
                "publicKey=3+Dh4uPk5ebn6Onq6%2Bzt7u/w8fLz9PX29/j5+vv8/f4%3D",
            )
            .replace("sid=0012", "shortId=")
            .replace("vless:", "VLESS:");
        let link = format!("{link}&spiderX=%2F&packetEncoding=xudp&alpn=h2%2Chttp%2F1.1#HK%201");
        let profile =
            Config::import_yaml(&format!("proxies: ['{link}']\nrules: ['MATCH,HK 1']")).unwrap();
        let node = &profile.config.outbounds[0];
        assert_eq!(profile.config.rules[0].outbound, node.tag);
        assert_eq!(node.options, provider_nodes(&link).unwrap()[0].options);
        assert_eq!(node.options["short-id"].as_str(), Some(""));
        assert_eq!(node.options["spider-x"].as_str(), Some("/"));
        assert_eq!(node.options["alpn"][1].as_str(), Some("http/1.1"));
        assert_eq!(node.options["packet-encoding"].as_str(), Some("xudp"));
    }

    #[cfg(feature = "reality")]
    #[test]
    fn clash_block_options_keep_short_id_and_group_targets() {
        let document = r#"
proxies:
  - name: HK
    type: vless
    server: edge.example
    port: 443
    uuid: 186d9288-78d7-48a7-9415-49aca63c5cc6
    network: tcp
    security: REALITY
    flow: XTLS-RPRX-VISION
    serverName: cover.example
    packetEncoding: XUDP
    reality-opts:
      publicKey: 3-Dh4uPk5ebn6Onq6-zt7u_w8fLz9PX29_j5-vv8_f4
      shortId: 00001234
      support-x25519mlkem768: true
      spiderX: /
proxy-groups:
  - {name: Select, type: select, proxies: [Auto, DIRECT]}
  - {name: Auto, type: url-test, proxies: [HK]}
rules: ['DOMAIN,local.test,DIRECT', 'MATCH,Select']
"#;
        let config = Config::import_portable_text(document).unwrap().config;
        let options = &config.outbounds[0].options;
        assert_eq!(options["short-id"].as_str(), Some("00001234"));
        assert!(!options.contains_key("support-x25519mlkem768"));
        let disabled = document.replace(
            "support-x25519mlkem768: true",
            "support-x25519mlkem768: false",
        );
        let (feed, _) = disabled.split_once("proxy-groups:").unwrap();
        assert_eq!(provider_nodes(feed).unwrap()[0].options, *options);
        assert_eq!(options["sni"].as_str(), Some("cover.example"));
        assert_eq!(
            config.outbounds[1].group_list("outbounds").unwrap(),
            ["Auto", "DIRECT"]
        );
        assert_eq!(config.rules[1].outbound, "Select");
        for invalid in [
            document.replace("[HK]", "[Select]"),
            document.replace("[HK]", "[HK, missing]"),
            document.replace("MATCH,Select", "MATCH,missing"),
            document.replace("security: REALITY", "security: tls"),
            document.replace("shortId:", "short-id: abcd\n      shortId:"),
            document.replace("mlkem768: true", "mlkem768: 'true'"),
            document.replace("support-x25519mlkem768", "require-x25519mlkem768"),
        ] {
            assert!(Config::import_portable_text(&invalid).is_err());
        }
    }
}
