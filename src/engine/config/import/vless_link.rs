//! VLESS share URIs. Authentication and transport checks run on the resulting
//! node just as they do for a Clash mapping. Never put the URI in an error.
use super::{HashSet, Map, Value, links};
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
    if !links::valid_host(host)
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
    stream_query(&mut node, url.query()?, false)?;
    Some(node)
}

/// Trojan shares the Xray URI transport and REALITY parameters. TLS is
/// mandatory for Trojan, whereas VLESS needs an explicit security mode.
pub(super) fn stream_query(node: &mut Map, query: &str, trojan: bool) -> Option<()> {
    let mut seen = HashSet::new();
    let mut transport = Map::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, raw) = pair.split_once('=')?;
        // URI parameters use percent escapes. A literal '+' is a Base64 digit.
        let key = unescape(key).ok()?;
        let key = match key.as_str() {
            "pbk" | "publicKey" | "public_key" => "public-key",
            "sid" | "shortId" | "short_id" => "short-id",
            "spx" | "spiderX" | "spider_x" => "spider-x",
            "fp" | "client-fingerprint" => "fingerprint",
            "peer" if trojan => "servername",
            "serverName" | "server-name" | "server_name" => "servername",
            "packetEncoding" | "packet_encoding" => "packet-encoding",
            "allowInsecure" | "allow_insecure" => "insecure",
            key => key,
        };
        let mut value = unescape(raw).ok()?;
        if value.contains(char::is_control) || !seen.insert(key.to_owned()) {
            return None;
        }
        if matches!(
            key,
            "security" | "mode" | "encryption" | "headerType" | "insecure" | "fingerprint"
        ) {
            value.make_ascii_lowercase();
        }
        match key {
            "headerType" | "encryption" if matches!(value.as_str(), "" | "none") => (),
            "insecure" if matches!(value.as_str(), "0" | "false") => (),
            "pqv" | "fingerprint" | "packet-encoding" | "flow" if value.is_empty() => (),
            "packet-encoding" | "flow" if trojan => return None,
            "sni" | "servername" => {
                // XBoard emits both keys. Only coalesce identical names, and
                // keep rejecting repeated keys and conflicting destinations.
                if let Some(previous) = node.get("sni") {
                    if !previous.as_str()?.eq_ignore_ascii_case(&value) {
                        return None;
                    }
                } else {
                    node.insert("sni".into(), value.into());
                }
            }
            "type" | "host" | "path" | "serviceName" | "authority" | "mode" => {
                transport.insert(key.into(), value.into());
            }
            "alpn" => links::alpn(node, &value)?,
            "security" | "flow" | "packet-encoding" | "fingerprint" | "public-key" | "short-id"
            | "spider-x" => {
                node.insert(key.into(), Value::String(value));
            }
            _ => return None,
        }
    }
    match node.get("security").and_then(Value::as_str) {
        None if trojan => (),
        Some("tls" | "reality") => {
            node.insert("tls".into(), true.into());
        }
        Some("none") if !trojan => {
            node.remove("security");
            node.insert("tls".into(), false.into());
        }
        _ => return None,
    };
    let network = transport
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    links::stream(node, network, &transport)
}

#[cfg(test)]
mod tests {
    use super::super::{Config, provider_nodes};

    const URI: &str = "vless://186d9288-78d7-48a7-9415-49aca63c5cc6@edge.example:443?security=reality&flow=xtls-rprx-vision&pbk=3-Dh4uPk5ebn6Onq6-zt7u_w8fLz9PX29_j5-vv8_f4&sid=0012&fp=chrome";

    #[cfg(feature = "reality")]
    #[test]
    fn panel_vision_after_four_nodes_keeps_identity_and_group_order() {
        let list = format!(
            "ss://aes-128-gcm:demo@a.example:443#A\ntrojan://test@b.example:443#B\nsocks5://c.example:1080#C\nss://aes-256-gcm:demo@d.example:443#D\n{URI}&type=tcp&mode=multi&sni=cover.example&servername=cover.example&spx=%2F#雪山%2001"
        );
        let encoded = courierust::courierust_crypto::base64::encode(list.as_bytes());
        let url_safe = encoded
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        for text in [&list, &encoded, &url_safe] {
            let profile = Config::import_portable_text(text).unwrap();
            let nodes = provider_nodes(text).unwrap();
            assert_eq!(nodes.len(), 5);
            assert_eq!(nodes, profile.config.outbounds[..5]);
            assert_eq!(nodes[4].options["sni"].as_str(), Some("cover.example"));
            assert_eq!(nodes[4].options["short-id"].as_str(), Some("0012"));
            assert_eq!(nodes[4].options["flow"].as_str(), Some("xtls-rprx-vision"));
            assert_eq!(
                profile.config.outbounds[5].group_list("outbounds").unwrap(),
                ["A", "B", "C", "D", "雪山 01"]
            );
        }
        for bad in [
            list.replace("servername=cover", "servername=other"),
            list.replace("servername=", "sni="),
            list.replace("multi", "unknown"),
        ] {
            assert!(provider_nodes(&bad).is_err());
            assert!(Config::import_portable_text(&bad).is_err());
        }
    }

    #[test]
    fn marzban_upgrade_keeps_the_http_handshake_and_target() {
        let yaml = r#"proxies:
  - name: upgrade
    type: vless
    server: edge.example
    port: '443'
    uuid: 186d9288-78d7-48a7-9415-49aca63c5cc6
    network: ws
    flow: null
    tls: true
    alpn: 'h2,http/1.1'
    ws-opts:
      path: /up
      headers: {Host: cdn.example}
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: true
"#;
        let nodes = provider_nodes(yaml).unwrap();
        let opts = &nodes[0].options;
        assert_eq!(opts["network"].as_str(), Some("httpupgrade"));
        assert_eq!(opts["alpn"], nextjson::json!(["http/1.1"]));
        assert_eq!(
            opts["httpupgrade-opts"],
            nextjson::json!({"path":"/up", "headers":{"Host":"cdn.example"}})
        );
        assert!(!opts.contains_key("ws-opts"));
        for bad in [
            yaml.replace("upgrade: true", "upgrade: false"),
            yaml.replace("fast-open: true", "fast-open: 'true'"),
            yaml.replace("'443'", "'+443'"),
            yaml.replace("'443'", "'65536'"),
        ] {
            assert!(provider_nodes(&bad).is_err());
        }
    }

    #[test]
    fn panel_transports_keep_their_wire_options() {
        let authority = URI.split_once('?').unwrap().0;
        let links = [
            "security=tls&type=ws&host=ws.example&path=%2Fapi%3Fa%3D1&mode=multi&alpn=h2,http%2F1.1",
            "security=tls&type=grpc&serviceName=echo&authority=grpc.example&mode=multi&alpn=h2",
            "security=tls&type=httpupgrade&path=%2Fup&host=web.example",
            "security=tls&type=xhttp&path=%2Fx&host=cdn.example&mode=stream-one",
            "security=none&type=ws&host=local.example&path=%2Fsocket",
            "security=tls&type=http&path=%2Fh2&host=one.example,two.example&mode=multi",
        ].map(|query| format!("{authority}?{query}")).join("\n");
        let nodes = provider_nodes(&links).unwrap();
        assert_eq!(
            Config::import_portable_text(&links)
                .unwrap()
                .config
                .outbounds[..6],
            nodes
        );
        assert_eq!(
            nodes[0].options["ws-opts"]["path"].as_str(),
            Some("/api?a=1")
        );
        assert_eq!(nodes[0].options["alpn"], nextjson::json!(["http/1.1"]));
        assert_eq!(
            nodes[1].options["grpc-opts"]["grpc-mode"].as_str(),
            Some("multi")
        );
        assert_eq!(
            nodes[1].options["grpc-opts"]["authority"].as_str(),
            Some("grpc.example")
        );
        assert_eq!(
            nodes[2].options["httpupgrade-opts"]["host"].as_str(),
            Some("web.example")
        );
        assert_eq!(
            nodes[3].options["xhttp-opts"]["mode"].as_str(),
            Some("stream-one")
        );
        assert_eq!(nodes[4].options["tls"].as_bool(), Some(false));
        assert_eq!(
            nodes[5].options["h2-opts"]["host"],
            nextjson::json!(["one.example", "two.example"])
        );
        for bad in [
            "type=ws",
            "security=none&flow=xtls-rprx-vision",
            "security=none&sni=cover.example",
            "security=tls&type=grpc&serviceName=x&mode=bogus",
            "security=tls&type=ws&alpn=h2",
            "security=tls&type=xhttp&extra=bad",
            "security=tls&type=ws&path=%2F%0A",
        ] {
            assert!(
                provider_nodes(&format!("{authority}?{bad}")).is_err(),
                "{bad}"
            );
        }
    }

    #[cfg(feature = "reality")]
    #[test]
    fn clash_panel_defaults_are_scoped_to_import() {
        let yaml = r#"proxies:
  - name: HK
    type: vless
    server: edge.example
    port: '443'
    uuid: 186d9288-78d7-48a7-9415-49aca63c5cc6
    alterId: 0
    cipher: auto
    tls: true
    servername: cover.example
    network: raw
    raw-opts: {}
    flow: xtls-rprx-vision
    xudp: true
    smux: {enabled: false}
    reality-opts: {public-key: 3-Dh4uPk5ebn6Onq6-zt7u_w8fLz9PX29_j5-vv8_f4, short-id: null}
"#;
        let nodes = provider_nodes(yaml).unwrap();
        let options = &nodes[0].options;
        assert_eq!(options["short-id"].as_str(), Some(""));
        assert_eq!(options["packet-encoding"].as_str(), Some("xudp"));
        assert!(!options.contains_key("smux") && !options.contains_key("cipher"));
        assert_eq!(
            Config::import_portable_text(yaml).unwrap().config.outbounds[0],
            nodes[0]
        );
        for bad in [
            yaml.replace("enabled: false", "enabled: true"),
            yaml.replace("auto", "aes-128-gcm"),
            yaml.replace("alterId: 0", "alterId: 6"),
            yaml.replace("xudp: true", "xudp: true\n    packet-encoding: plain"),
            yaml.replace("raw-opts: {}", "raw-opts: {header: http}"),
        ] {
            assert!(provider_nodes(&bad).is_err());
        }
    }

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
