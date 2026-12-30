//! Import a self-contained OpenVPN client as one proxy per remote. Never
//! delegate parsing to a system client or follow a path supplied by a provider.
use super::{Config, HashSet, Map, Result, Value, invalid, links};

pub(super) fn matches(source: &str) -> bool {
    let mut client = false;
    let mut remote = false;
    for raw in source.lines() {
        match raw.split_ascii_whitespace().next() {
            Some("client" | "tls-client" | "<ca>" | "<cert>") => client = true,
            Some("remote") => remote = true,
            _ => continue,
        }
        if client && remote {
            return true;
        }
    }
    false
}

fn protocol(value: &str) -> Option<&'static str> {
    match value {
        "udp" => Some("udp"),
        "tcp-client" | "tcp" => Some("tcp"),
        _ => None,
    }
}

fn number(text: &str) -> Option<u16> {
    if text.len() > 5 || !text.bytes().all(|v| v.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|v| *v > 0)
}

fn direction(options: &mut Map, value: &str) -> bool {
    matches!(value, "0" | "1")
        && options
            .insert("key-direction".into(), value.into())
            .is_none_or(|old| old.as_str() == Some(value))
}

fn field(tag: &str) -> Option<&'static str> {
    Some(match tag {
        "ca" => "ca-cert",
        "cert" => "client-cert",
        "key" => "client-key",
        "tls-auth" => "tls-auth",
        "tls-crypt" => "tls-crypt",
        "auth-user-pass" => "username",
        _ => return None,
    })
}

fn block<'a>(
    tag: &str,
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
    options: &mut Map,
) -> Option<()> {
    let key = field(tag)?;
    if options.contains_key(key) {
        return None;
    }
    let end = format!("</{tag}>");
    let mut data = String::new();
    for (_, line) in lines {
        if line.trim() == end {
            if tag == "auth-user-pass" {
                let mut values = data.lines();
                for name in ["username", "password"] {
                    let v = values.next()?;
                    if v.is_empty()
                        || v.len() > 127
                        || v.trim() != v
                        || v.contains(char::is_control)
                    {
                        return None;
                    }
                    options.insert(name.into(), v.into());
                }
                return values.next().is_none().then_some(());
            }
            let pem = data.trim();
            if matches!(key, "tls-auth" | "tls-crypt") {
                if !pem
                    .lines()
                    .any(|line| line.trim() == "-----BEGIN OpenVPN Static key V1-----")
                {
                    return None;
                }
            } else if !pem.starts_with("-----BEGIN ") {
                return None;
            }
            options.insert(key.into(), format!("{pem}\n").into());
            return Some(());
        }
        if line.trim_start().starts_with('<')
            || line.contains('\0')
            || data.len() + line.len() + 1 > 256 * 1024
        {
            return None;
        }
        data.push_str(line);
        data.push('\n');
    }
    None
}

/// Return only line numbers in errors. Even an unrecognized directive could
/// be part of an unterminated credential block.
pub(super) fn document(input: &str, profile: bool) -> Result<Value> {
    let mut line = 0;
    parse(input, profile, &mut line).ok_or_else(|| {
        invalid(
            &format!("openvpn[{line}]"),
            "invalid or unsupported self-contained OpenVPN client profile",
        )
    })
}

fn parse(input: &str, profile: bool, line: &mut usize) -> Option<Value> {
    if input.len() > 1024 * 1024 {
        return None;
    }
    let mut lines = input.lines().enumerate();
    let mut defaults = Map::new();
    let mut seen = HashSet::new();
    let mut requested = HashSet::new();
    let mut remotes = Vec::new();
    let mut client = false;
    let mut port = 1194;
    let mut proto = "udp";
    while let Some((index, raw)) = lines.next() {
        *line = index + 1;
        let text = raw.trim();
        if text.is_empty() || text.starts_with(['#', ';']) {
            continue;
        }
        if let Some(tag) = text.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            block(tag, &mut lines, &mut defaults)?;
            continue;
        }
        let mut parts = text
            .split_ascii_whitespace()
            .take_while(|s| !s.starts_with(['#', ';']));
        let option = parts.next()?;
        if !matches!(option, "remote" | "verb") && !seen.insert(option) {
            return None;
        }
        let args = parts.take(4).collect::<Vec<_>>();
        match (option, args.as_slice()) {
            ("client" | "tls-client", []) => client = true,
            ("dev", [v])
                if v.strip_prefix("tun")
                    .is_some_and(|s| s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit())) => {}
            ("dev-type", ["tun"]) | ("remote-cert-tls", ["server"]) => {}
            ("proto", [v]) => proto = protocol(v)?,
            ("port" | "rport", [v]) if seen.insert("remote-port") => port = number(v)?,
            ("remote", [host, rest @ ..])
                if rest.len() <= 2 && remotes.len() < 64 && links::valid_host(host) =>
            {
                let remote_port = if rest.is_empty() {
                    None
                } else {
                    Some(number(rest[0])?)
                };
                let remote_proto = if rest.len() == 2 {
                    Some(protocol(rest[1])?)
                } else {
                    None
                };
                remotes.push((*host, remote_port, remote_proto));
            }
            ("tun-mtu", [v]) => {
                defaults.insert(
                    "mtu".into(),
                    number(v).filter(|n| (576..=1500).contains(n))?.into(),
                );
            }
            ("auth-user-pass", []) => {
                requested.insert("username");
            }
            ("key-direction", [v]) if direction(&mut defaults, v) => {}
            ("auth", [v]) => {
                let digest = v.to_ascii_uppercase();
                if !matches!(digest.as_str(), "SHA1" | "SHA256" | "SHA384" | "SHA512") {
                    return None;
                }
                defaults.insert("auth".into(), digest.into());
            }
            ("cipher" | "data-ciphers" | "ncp-ciphers", [names])
                if (option != "cipher" || !names.contains(':'))
                    && names.split(':').any(|s| {
                        s.eq_ignore_ascii_case("AES-128-GCM")
                            || s.eq_ignore_ascii_case("AES-256-GCM")
                    }) => {}
            ("tls-version-min", ["1.2"])
            | ("allow-compression", ["no"])
            | ("resolv-retry", ["infinite"])
            | ("verb" | "sndbuf" | "rcvbuf" | "explicit-exit-notify", [_])
            | (
                "pull"
                | "nobind"
                | "persist-key"
                | "persist-tun"
                | "auth-nocache"
                | "remote-random"
                | "fast-io"
                | "explicit-exit-notify"
                | "mute-replay-warnings",
                [],
            ) => {}
            (key, ["[inline]", flags @ ..]) => {
                match flags {
                    [] => {}
                    [d] if key == "tls-auth" && direction(&mut defaults, d) => {}
                    _ => return None,
                }
                requested.insert(field(key)?);
            }
            _ => return None,
        }
    }
    if !client
        || remotes.is_empty()
        || !requested.iter().all(|key| defaults.contains_key(key))
        || defaults.contains_key("client-key") != defaults.contains_key("client-cert")
        || !defaults.contains_key("client-key") && !defaults.contains_key("username")
        || defaults.contains_key("tls-crypt") && defaults.contains_key("tls-auth")
        || defaults.contains_key("key-direction") && !defaults.contains_key("tls-auth")
    {
        return None;
    }
    if !defaults.contains_key("tls-auth") {
        defaults.remove("auth");
    }
    // Bound inline material before cloning it for the remote list.
    if defaults
        .values()
        .filter_map(Value::as_str)
        .map(str::len)
        .sum::<usize>()
        * remotes.len()
        > Config::MAX_PROFILE_BYTES
    {
        return None;
    }
    let mut nodes = Vec::with_capacity(remotes.len());
    for (i, (server, p, transport)) in remotes.into_iter().enumerate() {
        let mut node = defaults.clone();
        node.insert("type".into(), "openvpn".into());
        node.insert("name".into(), format!("OpenVPN {}", i + 1).into());
        node.insert("server".into(), server.into());
        node.insert("port".into(), p.unwrap_or(port).into());
        node.insert("proto".into(), transport.unwrap_or(proto).into());
        nodes.push(Value::Object(node));
    }
    Some(links::proxy_document(nodes, profile))
}

#[cfg(test)]
mod tests {
    use super::super::{Config, provider_nodes};
    const CLIENT: &str = "client\r\ndev tun\r\nremote vpn.example\r\nremote 2001:db8::8 443 tcp-client\r\nproto udp\r\nrport 1195\r\nremote-cert-tls server\r\n<auth-user-pass>\r\nfixture\r\nlocal-only\r\n</auth-user-pass>\r\n";

    #[cfg(feature = "ip-tunnel")]
    #[test]
    fn client_and_subscription_keep_all_remotes() {
        let config = Config::import_portable_text(CLIENT).unwrap().config;
        let nodes = provider_nodes(CLIENT).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(config.outbounds[..2], nodes);
        assert_eq!(config.outbounds[2].tag, "Proxy");
        assert_eq!(nodes[0].port, Some(1195));
        assert_eq!(nodes[0].options["proto"].as_str(), Some("udp"));
        assert_eq!(nodes[1].port, Some(443));
        assert_eq!(nodes[1].options["proto"].as_str(), Some("tcp"));
        assert_eq!(nodes[1].options["password"].as_str(), Some("local-only"));
    }

    #[test]
    fn external_side_effects_and_conflicting_directives_are_redacted() {
        for extra in [
            "ca local.pem",
            "auth-user-pass file",
            "script-security 2",
            "up plugin",
            "plugin remote",
            "<key>\nsecret.key\n</key>",
            "comp-lzo",
            "proto tcp-client",
            "key-direction 0",
            "remote other.example 0",
            "remote other.example 1194 tcp-server",
            "<ca>\nfile.pem\n</ca>",
            "management 127.0.0.1 1234",
            "<tls-crypt>\nstatic.key\n</tls-crypt>",
            "cipher AES-128-CBC",
            "verify-x509-name another.test name",
            "<ca>",
        ] {
            let input = format!("{CLIENT}{extra}\n");
            assert!(provider_nodes(&input).is_err());
            let error = Config::import_portable_text(&input)
                .unwrap_err()
                .to_string();
            assert!(
                !error.contains("local-only")
                    && !error.contains("vpn.example")
                    && !error.contains(extra)
            );
        }
    }
}
