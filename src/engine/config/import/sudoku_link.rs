//! Decode Sudoku share links into the same checked node format as YAML.
use super::{Map, Result, Value, codec, invalid};
use crate::common::json_map::exact_u64;
use crate::crypto::codec::base64url_decode;
use zeroize::Zeroizing;

pub(super) const SCHEME: &str = "sudoku://";

pub(super) fn node(link: &str, path: &str) -> Result<Map> {
    // Never interpolate an untrusted link, decoded field or secret into an error.
    let bad = || invalid(path, "invalid Sudoku share link");
    let encoded = link
        .strip_prefix(SCHEME)
        .filter(|s| {
            (1..=16384).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .ok_or_else(bad)?;
    let raw = Zeroizing::new(base64url_decode(encoded).ok_or_else(bad)?);
    let mut fields = codec::json(std::str::from_utf8(&raw).map_err(|_| bad())?)
        .map_err(|_| bad())?
        .into_object()
        .ok_or_else(bad)?;
    let host = fields.remove("h").ok_or_else(bad)?;
    let hostname = host
        .as_str()
        .filter(|s| super::links::valid_host(s))
        .ok_or_else(bad)?;
    let port = fields
        .remove("p")
        .as_ref()
        .and_then(exact_u64)
        .filter(|n| (1..=65535).contains(n))
        .ok_or_else(bad)?;
    let name = fields.remove("n").unwrap_or_else(|| Value::from(""));
    let name = match name.as_str().ok_or_else(bad)?.trim() {
        "" if hostname.contains(':') => format!("[{hostname}]:{port}"),
        "" => format!("{hostname}:{port}"),
        s => s.to_owned(),
    };
    // The publisher's local mixed listener never owns the importing host's port.
    if fields
        .remove("m")
        .is_some_and(|v| !matches!(exact_u64(&v), Some(0..=65535)))
    {
        return Err(bad());
    }
    let packed = fields
        .remove("x")
        .unwrap_or(Value::Bool(false))
        .as_bool()
        .ok_or_else(bad)?;
    let disabled = fields
        .remove("hd")
        .unwrap_or(Value::Bool(false))
        .as_bool()
        .ok_or_else(bad)?;
    let mut mask = Map::new();
    for (key, name) in [
        ("hm", "mode"),
        ("hh", "host"),
        ("hy", "path-root"),
        ("ht", "tls"),
    ] {
        let Some(value) = fields.remove(key) else {
            continue;
        };
        if !(if key == "ht" {
            value.is_bool()
        } else {
            value.is_string()
        }) {
            return Err(bad());
        }
        mask.insert(name.into(), value);
    }
    let mut out = Map::new();
    // An omitted hd selects legacy mode, whereas hd=true bypasses the mask.
    if !disabled {
        out.insert("http-mask".into(), Value::Object(mask));
    }
    if let Some(mux) = fields.remove("hx") {
        if !matches!(mux.as_str(), Some("auto" | "on" | "off")) {
            return Err(invalid(path, "Unsupported Sudoku session multiplexing"));
        }
        out.insert("multiplex".into(), mux);
    }
    out.insert("type".into(), Value::from("sudoku"));
    out.insert("name".into(), Value::String(name));
    out.insert("server".into(), host);
    out.insert("port".into(), Value::from(port));
    out.insert("key".into(), fields.remove("k").ok_or_else(bad)?);
    // An absent e denotes the upstream's unencrypted mode, never the YAML default.
    out.insert("aead".into(), fields.remove("e").ok_or_else(bad)?);
    out.insert("enable-pure-downlink".into(), Value::Bool(!packed));
    out.insert("padding-min".into(), Value::from(5u8));
    out.insert("padding-max".into(), Value::from(15u8));
    for (key, value) in fields {
        let key = match key.as_str() {
            "a" => "ascii",
            "t" => "custom-table",
            "ts" => "custom-tables",
            _ => return Err(bad()),
        };
        out.insert(key.into(), value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::{Config, provider_nodes};
    use courierust::courierust_crypto::base64;

    fn link(extra: &str) -> String {
        link_with_ports("443", "9234", extra)
    }

    fn link_with_ports(port: &str, mixed: &str, extra: &str) -> String {
        let json = format!(
            r#"{{"h":"2001:db8::1","p":{port},"m":{mixed},"k":"01{}","a":"up_ascii_down_entropy","e":"aes-128-gcm",{extra}}}"#,
            "00".repeat(31)
        );
        let payload = base64::encode(json.as_bytes())
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        format!("sudoku://{payload}")
    }

    #[test]
    fn sudoku_ports_are_checked_before_creating_profile_or_provider_nodes() {
        for (port, mixed) in [
            ("443.5", "0"),
            ("443", "9234.25"),
            ("0", "0"),
            ("65536", "0"),
        ] {
            let link = link_with_ports(port, mixed, r#""hd":true"#);
            assert!(Config::import_portable_text(&link).is_err());
            assert!(provider_nodes(&link).is_err());
        }
        let link = link_with_ports("65535.0", "0", r#""hd":true"#);
        assert_eq!(provider_nodes(&link).unwrap()[0].port, Some(65535));
    }

    #[test]
    fn raw_sudoku_links_validate_like_profile_and_provider_nodes() {
        let packed = link(r#""n":"雪","hd":true,"x":true,"ts":["xpxvvpvv","vpvxpxvv"]"#);
        let pure = link(r#""hd":true,"hx":"auto","t":"xpxvvpvv""#);
        let input = format!("\u{feff}# nodes\n{packed}, {pure}\n");
        let profile = Config::import_portable_text(&input).unwrap();
        let stream = provider_nodes(&link(
            r#""hm":"stream","ht":true,"hh":"edge.test:8443","hy":"edge_1""#,
        ))
        .unwrap();
        let options = crate::engine::config::sudoku_options::Options::parse(&stream[0]).unwrap();
        assert_eq!(options.port, 8443);
        assert_eq!(options.mask.tls_name(), Some("edge.test"));
        assert!(
            matches!(&options.mask, crate::engine::config::sudoku_options::HttpMask::Session(session)
            if session.authority == "edge.test:8443" && session.prefix == "/edge_1" && session.reuse)
        );
        for extra in [
            r#""hd":false,"hm":"legacy","hy":"/edge_1/""#,
            r#""hy":"edge_1""#,
        ] {
            let legacy = provider_nodes(&link(extra)).unwrap();
            let options =
                crate::engine::config::sudoku_options::Options::parse(&legacy[0]).unwrap();
            assert!(
                matches!(&options.mask, crate::engine::config::sudoku_options::HttpMask::Legacy(head)
                if head.starts_with(b"GET /edge_1/ HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n"))
            );
        }
        assert!(profile.config.inbounds.iter().all(|v| v.port != 9234));
        let nodes = provider_nodes(&input).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "雪");
        assert_eq!(nodes[1].tag, "[2001:db8::1]:443");
        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(node.options["enable-pure-downlink"].as_bool(), Some(i == 1));
            assert_eq!(node.options["padding-min"].as_u64(), Some(5));
            assert_eq!(node.options["padding-max"].as_u64(), Some(15));
            assert_eq!(node.options, profile.config.outbounds[i].options);
        }
        let yaml = format!("proxies: ['{packed}']\nrules: ['MATCH,雪']");
        assert!(Config::import_yaml(&yaml).is_ok());
        assert!(provider_nodes(&format!("{packed}\n{packed}")).is_err());
        for extra in [
            r#""hd":false,"hm":"unknown""#,
            r#""ht":true"#,
            r#""hh":"edge.test""#,
            r#""hy":"bad/path""#,
            r#""hd":true,"hx":"on""#,
            r#""hd":true,"x":"true""#,
            r#""hd":true,"p":444"#,
            r#""hd":true,"unknown":true"#,
        ] {
            let bad = link(extra);
            let error = Config::import_portable_text(&format!("{pure}\n{bad}"))
                .unwrap_err()
                .to_string();
            assert!(!error.contains(&bad) && !error.contains(&"00".repeat(31)));
        }
    }
}
