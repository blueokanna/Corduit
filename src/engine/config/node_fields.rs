//! Accepted fields, aliases and value types for individual outbounds.
use super::fields::{invalid, text, unknown};
use super::{OutboundConfig, OutboundType::*};
use crate::common::json_map::{exact_i64, exact_u64};
use crate::engine::error::Result;
use nextjson::Value;

pub(super) const MAX_ALPN_BYTES: usize = 16 * 1024;

impl OutboundConfig {
    pub(super) fn server_endpoint(&self, path: &str) -> Result<(&str, u16)> {
        let server = self
            .server
            .as_deref()
            .filter(|name| {
                !name.is_empty()
                    && !name.contains(['/', '@'])
                    && !name.contains(|c: char| c.is_whitespace() || c.is_control())
            })
            .ok_or_else(|| invalid(&format!("{path}.server"), "invalid server"))?;
        let server = crate::common::socket::bracketed_ipv6(server).unwrap_or(server);
        if server.contains(['[', ']', ':']) && server.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid(
                &format!("{path}.server"),
                "invalid IPv6 literal or embedded port",
            ));
        }
        let port = self
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid(&format!("{path}.port"), "missing or invalid port"))?;
        Ok((server, port))
    }
}

fn nested(value: &Value, path: &str, allowed: &str) -> Result<()> {
    let map = value
        .as_object()
        .ok_or_else(|| invalid(path, "expected an options object"))?;
    for (key, v) in map.iter() {
        if !allowed.split_ascii_whitespace().any(|k| k == key) {
            return Err(unknown(path, key));
        }
        let valid = match key {
            "headers" => v.as_object().is_some_and(|h| {
                h.iter().all(|(k, v)| {
                    !k.is_empty() && !k.contains(['\n', '\r', ':']) && text(v, path).is_ok()
                })
            }),
            "tls" | "skip-cert-verify" | "mux" | "v2ray-http-upgrade" => v.is_bool(),
            "version" => exact_u64(v) == Some(3) || v.as_str() == Some("3"),
            _ => text(v, path).is_ok(),
        };
        if !valid {
            return Err(invalid(&format!("{path}.{key}"), "invalid nested option"));
        }
    }
    Ok(())
}

pub(in crate::engine) fn validate_node_options(node: &OutboundConfig, path: &str) -> Result<()> {
    if node.outbound_type == Rematch {
        return node
            .rematch_targets()
            .map(drop)
            .map_err(|e| invalid(path, &e.to_string()));
    }
    let extended = match node.outbound_type {
        Tsubasa => Some("ip ipv6 mtu password post-quantum paths obfuscation fec"),
        AnyConnect => Some("cookie sni server-name mtu ca-cert skip-cert-verify"),
        GlobalProtect => Some(
            "username authcookie portal domain computer sni server-name mtu ca-cert skip-cert-verify",
        ),
        OpenVpn => Some(
            "proto sni mtu username password client-cert client-key ca-cert skip-cert-verify \
             tls-auth tls-crypt auth key-direction",
        ),
        Ikev2 => Some(
            "auth auth-method method psk preshared-key pre-shared-key preSharedKey shared-secret secret \
             username user eap-username password eap-password client-cert client-certificate certificate cert \
             client-key private-key privateKey key ca-cert ca server-ca server-cert root-ca ca-certificate \
             server-id remote-id remote-identity local-id local-identity identity local-address localAddress \
             ip ipv6 inner-address mtu nat-t request-internal-ip",
        ),
        Sstp => Some(
            "username user password auth auth-method method ca-cert ca server-ca server-cert root-ca \
             ca-certificate skip-cert-verify sni server-name servername local-address localAddress ip ipv6-address mtu",
        ),
        Tailscale => Some(
            "auth-key authKey authkey preauth-key preAuthKey control-url controlUrl control-server server-url \
             serverUrl login-server hostname state state-file stateFile private-key privateKey machine-key machineKey \
             node-key nodeKey control-key controlKey server-public-key serverPublicKey peer-public-key \
             peerPublicKey public-key publicKey static-peer endpoint preshared-key presharedKey local-address \
             localAddress ip ipv6 mtu advertise-exit-node ca-cert ca server-ca server-cert root-ca control-ca \
             ca-certificate mesh-inbound mesh",
        ),
        Easytier => Some(
            "network-name networkName network-secret networkSecret secret peer-id peerId hostname \
             instance-name local-address localAddress ip ipv4 ipv6 mtu protocol peer server-url control-url \
             public-server relay-server credential static-peer secure-mode secureMode",
        ),
        _ => None,
    };
    if let Some(allowed) = extended {
        let bools = [
            "nat-t",
            "request-internal-ip",
            "skip-cert-verify",
            "advertise-exit-node",
            "secure-mode",
            "secureMode",
            "post-quantum",
            "fec",
        ];
        let numbers = ["mtu", "paths"];
        for (key, value) in &node.options {
            if key == "icon" {
                continue;
            }
            if !allowed.split_ascii_whitespace().any(|k| k == key) {
                return Err(unknown(path, key));
            }
            let ok = if key == "mesh" {
                value.is_object()
            } else if key == "mesh-inbound" {
                value.is_array()
            } else if bools.contains(&key.as_str()) {
                value.is_bool()
            } else if numbers.contains(&key.as_str()) {
                exact_u64(value).is_some()
            } else if key == "key-direction" {
                matches!(exact_u64(value), Some(0 | 1)) || matches!(value.as_str(), Some("0" | "1"))
            } else if matches!(key.as_str(), "peer-id" | "peerId") {
                value.is_string() || exact_u64(value).is_some()
            } else {
                value.is_string()
            };
            if !ok {
                return Err(invalid(&format!("{path}.{key}"), "invalid protocol option"));
            }
        }
        if matches!(
            node.outbound_type,
            Sstp | OpenVpn | AnyConnect | GlobalProtect
        ) && let Some(v) = node.options.get("skip-cert-verify")
            && v.as_bool() == Some(true)
        {
            return Err(invalid(
                &format!("{path}.skip-cert-verify"),
                "tunnel requires certificate verification",
            ));
        }
        return Ok(());
    }
    let allowed = match node.outbound_type {
        Direct | Reject => "",
        Socks5 => "username password udp udp-over-tcp udp-over-tcp-version",
        Socks4 => "user-id username version udp udp-over-tcp udp-over-tcp-version",
        Http => {
            "username password tls security sni skip-cert-verify alpn fingerprint udp udp-over-tcp udp-over-tcp-version"
        }
        GostRelay => "username password tls sni udp nodelay",
        AnyTls => {
            "password tls security sni servername server-name server_name skip-cert-verify alpn fingerprint udp udp-over-tcp udp-over-tcp-version idle-session-check-interval idle-session-timeout min-idle-session"
        }
        Ssh => {
            "username password private-key host-key udp udp-tunnel-ipv4 udp-tunnel-ipv6 udp-tunnel-unit udp-tunnel-mtu"
        }
        Mieru => "username password protocol udp low-entropy-mode low-entropy-rotation",
        Sudoku => {
            "key aead ascii custom-table custom-tables enable-pure-downlink packed-uplink padding-min padding-max udp http-mask multiplex transport"
        }
        ShadowQuic => "username password sni server-name udp",
        Shadowsocks => {
            "cipher method password udp plugin plugin-opts udp-over-tcp udp-over-tcp-version"
        }
        ShadowsocksR => {
            "cipher method password protocol obfs obfs-host obfs_host protocol-param protocol_param udp"
        }
        Snell => {
            "psk password version obfs obfs-host obfs-uri reuse client-id client_id user-id userkey user-key mode udp"
        }
        Vless => {
            "uuid flow packet-encoding network transport xhttp-opts grpc-opts h2-opts ws-opts httpupgrade-opts tls sni servername server-name server_name encryption skip-cert-verify alpn udp security fingerprint public-key short-id spider-x"
        }
        Vmess => {
            "uuid alterId alter-id cipher packet-encoding network transport ws-opts grpc-opts h2-opts xhttp-opts httpupgrade-opts tls sni servername server-name server_name skip-cert-verify alpn udp security fingerprint public-key short-id mldsa65-verify spider-x"
        }
        Trojan => {
            "password network transport ws-opts grpc-opts h2-opts xhttp-opts httpupgrade-opts tls sni servername server-name server_name skip-cert-verify alpn udp security fingerprint public-key short-id mldsa65-verify spider-x"
        }
        Naive => {
            "username user password tls sni server-name alpn quic udp udp-over-tcp udp-over-tcp-version extra-headers certificate-public-key-sha256"
        }
        Masque | ConnectIp => "sni username password alpn udp",
        Wireguard => {
            "private-key privateKey public-key publicKey peer-public-key preshared-key presharedKey pre-shared-key local-address localAddress ip ipv6 mtu udp amnezia-wg-option reserved remote-dns-resolve dns"
        }
        Tuic => {
            "version token uuid password alpn sni skip-cert-verify disable-sni congestion-controller congestion_control udp-relay-mode reduce-rtt zero-rtt-handshake heartbeat-interval udp"
        }
        Hysteria => {
            "auth auth-str password obfs disable-mtu-discovery alpn sni skip-cert-verify up up-mbps down down-mbps udp"
        }
        Hysteria2 => {
            "password auth obfs obfs-password sni skip-cert-verify alpn up down disable-mtu-discovery udp"
        }
        ShadowTls => {
            "password version sni server-name tls-host fingerprint client-fingerprint alpn insecure skip-cert-verify tls-insecure ss-opts udp udp-over-tcp udp-over-tcp-version"
        }
        _ => return Err(invalid(path, "unexpected group")),
    };
    let opts = &node.options;
    if node.outbound_type == Naive {
        if opts.contains_key("sni") && opts.contains_key("server-name") {
            return Err(invalid(path, "conflicting NaiveProxy server names"));
        }
        if (opts.contains_key("username") || opts.contains_key("user"))
            != opts.contains_key("password")
        {
            return Err(invalid(
                path,
                "NaiveProxy requires both username and password or neither",
            ));
        }
        super::proxy_options::NaiveOptions::uses_quic(node)?;
    }
    let string = |key: &str| {
        opts.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let security = string("security");
    let tls = opts.get("tls").and_then(Value::as_bool).unwrap_or(
        !matches!(node.outbound_type, Http | Vmess)
            || (node.outbound_type == Http && security == "tls"),
    );
    for aliases in [
        "cipher method",
        "alterId alter-id",
        "username user",
        "psk password auth auth-str",
        "obfs-host obfs_host",
        "protocol-param protocol_param",
        "private-key privateKey",
        "public-key publicKey peer-public-key",
        "preshared-key presharedKey pre-shared-key",
        if node.outbound_type == Wireguard && opts.contains_key("ip") {
            "local-address localAddress ip"
        } else {
            "local-address localAddress ip ipv6"
        },
        "congestion-controller congestion_control",
        "reduce-rtt zero-rtt-handshake",
        "client-id client_id user-id",
        "up up-mbps",
        "down down-mbps",
        "skip-cert-verify insecure tls-insecure",
        "fingerprint client-fingerprint",
    ] {
        if let Some(key) = aliases
            .split_whitespace()
            .filter(|k| opts.contains_key(*k))
            .nth(1)
        {
            return Err(invalid(&format!("{path}.{key}"), "conflicting aliases"));
        }
    }
    for (key, v) in opts {
        if key == "icon" {
            continue;
        }
        if !allowed.split_ascii_whitespace().any(|k| k == key) {
            return Err(unknown(path, key));
        }
        let valid = match key.as_str() {
            "tls" if matches!(node.outbound_type, Naive | AnyTls) => v.as_bool() == Some(true),
            "idle-session-check-interval" | "idle-session-timeout" | "min-idle-session" => {
                exact_u64(v).is_some()
            }
            "udp-over-tcp" => {
                v.is_bool()
                    && !(v.as_bool() == Some(true)
                        && opts.get("udp").and_then(Value::as_bool) == Some(false))
            }
            "ss-opts" if node.outbound_type == ShadowTls => {
                nested(v, &format!("{path}.{key}"), "cipher method password")?;
                true
            }
            "udp-over-tcp-version" if node.outbound_type == ShadowTls => {
                matches!(exact_u64(v), Some(1 | 2))
            }
            "udp-over-tcp-version" if node.outbound_type == AnyTls => {
                matches!(exact_u64(v), Some(1 | 2))
                    && opts.get("udp-over-tcp").and_then(Value::as_bool) != Some(false)
                    && opts.get("udp").and_then(Value::as_bool) != Some(false)
            }
            "udp-over-tcp-version" => {
                matches!(exact_u64(v), Some(1 | 2))
                    && opts.get("udp-over-tcp").and_then(Value::as_bool) == Some(true)
            }
            "version" if node.outbound_type == Tuic => matches!(exact_u64(v), Some(4 | 5)),
            "version" if node.outbound_type == ShadowTls => {
                matches!(exact_u64(v), Some(1..=3))
                    || matches!(v.as_str().map(str::trim), Some("1" | "2" | "3"))
            }
            "username" | "user" | "password" if node.outbound_type == Naive => {
                v.as_str().is_some_and(|s| {
                    !s.is_empty()
                        && !s.contains(char::is_control)
                        && (key == "password" || !s.contains(':'))
                })
            }
            "extra-headers" if node.outbound_type == Naive => v.is_object(),
            "certificate-public-key-sha256" if node.outbound_type == Naive => {
                v.is_string() || v.is_array()
            }
            "quic" if node.outbound_type == Naive => v.is_bool(),
            "server-name" if node.outbound_type == Naive => {
                text(v, path).is_ok_and(|s| !s.contains(char::is_control))
            }
            "security" => {
                tls && (security == "tls" || (security == "reality" && node.outbound_type != Http))
            }
            "public-key" | "short-id" | "mldsa65-verify" | "spider-x"
                if node.outbound_type != Wireguard =>
            {
                security == "reality" && v.is_string()
            }
            "sni" | "servername" | "fingerprint" => {
                tls && text(v, path).is_ok_and(|s| !s.contains(char::is_control))
            }
            "auth" | "auth-str" | "password"
                if matches!(node.outbound_type, Hysteria | Hysteria2 | Tuic) =>
            {
                v.as_str()
                    .is_some_and(|s| !s.is_empty() && !s.contains(char::is_control))
            }
            "alpn" if node.outbound_type == Hysteria => {
                text(v, path).is_ok_and(|s| s.len() <= 255 && !s.contains(char::is_control))
            }
            "alpn" if matches!(node.outbound_type, Masque | ConnectIp) => {
                v.as_array().is_some_and(|a| {
                    a.len() == 1
                        && (matches!(a[0].as_str(), Some("h2" | "http/1.1"))
                            || node.outbound_type == Masque
                                && cfg!(feature = "quic")
                                && a[0].as_str() == Some("h3"))
                })
            }
            "skip-cert-verify" => v.is_bool() && (tls || v.as_bool() == Some(false)),
            "tls" | "insecure" | "tls-insecure" | "disable-sni" | "nodelay" => v.is_bool(),
            "udp" if matches!(node.outbound_type, Wireguard | Masque | ConnectIp) => {
                v.as_bool() == Some(true)
            }
            "udp"
                if matches!(node.outbound_type, Naive | Http | Socks4)
                    || opts.contains_key("plugin") =>
            {
                v.as_bool() == Some(false)
                    || (v.as_bool() == Some(true)
                        && opts.get("udp-over-tcp").and_then(Value::as_bool) == Some(true))
            }
            "udp" => v.is_bool(),
            "udp-tunnel-unit" | "udp-tunnel-mtu" => exact_u64(v).is_some(),
            "low-entropy-mode" => matches!(exact_u64(v), Some(0 | 32 | 40 | 48 | 56)),
            "low-entropy-rotation" => matches!(exact_i64(v), Some(-15..=15)),
            "reuse" | "disable-mtu-discovery" | "reduce-rtt" | "zero-rtt-handshake" => {
                v.as_bool() == Some(false)
            }
            "alterId" | "alter-id" => exact_u64(v).is_some_and(|n| n <= u16::MAX as u64),
            "mtu" => matches!(exact_u64(v), Some(576..=65472)),
            "amnezia-wg-option" => v.is_object(),
            "remote-dns-resolve" => v.is_bool(),
            "dns" => v.as_array().is_some_and(|servers| {
                (1..=8).contains(&servers.len()) && servers.iter().all(Value::is_string)
            }),
            "reserved" => {
                v.is_string()
                    || v.as_array().is_some_and(|bytes| {
                        bytes.len() == 3
                            && bytes.iter().all(|b| matches!(exact_u64(b), Some(0..=255)))
                    })
            }
            "local-address" | "localAddress" | "ip" | "ipv6" => v.as_str().is_some_and(|s| {
                let addr = s
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .or_else(|| s.parse::<ipnet::IpNet>().ok().map(|net| net.addr()));
                addr.is_some_and(|addr| match key.as_str() {
                    "ip" => addr.is_ipv4(),
                    "ipv6" => addr.is_ipv6(),
                    _ => true,
                })
            }),
            "heartbeat-interval" => matches!(exact_u64(v), Some(100..=86_400_000)),
            "udp-relay-mode" => matches!(string(key).as_str(), "native" | "quic"),
            "congestion-controller" | "congestion_control" => {
                matches!(string(key).as_str(), "new_reno" | "new-reno" | "newreno")
            }
            "obfs" if node.outbound_type == Hysteria2 => {
                string(key) == "salamander" && opts.contains_key("obfs-password")
            }
            "obfs-password" => opts.contains_key("obfs") && text(v, path).is_ok(),
            "up" | "up-mbps" | "down" | "down-mbps" => {
                exact_u64(v).is_some_and(|n| n <= u32::MAX as u64)
            }
            "version" if node.outbound_type == Snell => exact_u64(v).is_some(),
            "alpn" if !matches!(node.outbound_type, ShadowTls | Hysteria) => {
                tls && v.as_array().is_some_and(|a| {
                    !a.is_empty()
                        && a.iter().all(|p| {
                            text(p, path)
                                .is_ok_and(|s| s.len() <= 255 && !s.contains(char::is_control))
                        })
                        && a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.len() + 1)
                            .sum::<usize>()
                            <= MAX_ALPN_BYTES
                })
            }
            "transport" => v.is_object() || v.is_string(),
            "http-mask" => v.is_bool() || v.is_object(),
            "enable-pure-downlink" | "packed-uplink" => v.is_bool(),
            "custom-tables" => v
                .as_array()
                .is_some_and(|a| (1..=32).contains(&a.len()) && a.iter().all(Value::is_string)),
            "padding-min" | "padding-max" => matches!(exact_u64(v), Some(0..=100)),
            "plugin" => text(v, path).is_ok(),
            "plugin-opts" => {
                let keys = match string("plugin").as_str() {
                    "obfs" | "obfs-local" | "simple-obfs" => "mode host uri path method",
                    "v2ray-plugin" => {
                        "mode host path headers tls skip-cert-verify sni mux v2ray-http-upgrade"
                    }
                    "shadow-tls" => "host password version",
                    _ => {
                        return Err(invalid(
                            &format!("{path}.plugin"),
                            "missing or unsupported plugin",
                        ));
                    }
                };
                nested(v, &format!("{path}.{key}"), keys)?;
                true
            }
            "xhttp-opts" | "grpc-opts" | "h2-opts" | "ws-opts" | "httpupgrade-opts" => {
                v.is_object()
            }
            "flow" => matches!(
                v.as_str(),
                Some("" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
            ),
            "packet-encoding" => matches!(
                v.as_str(),
                Some("" | "none" | "plain" | "xudp" | "packetaddr")
            ),
            "cipher" if node.outbound_type == Vmess => v.as_str().is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "auto"
                        | "aes-128-gcm"
                        | "aes128gcm"
                        | "chacha20-poly1305"
                        | "chacha20poly1305"
                        | "none"
                        | "zero"
                )
            }),
            _ => v.is_string(),
        };
        if !valid {
            return Err(invalid(&format!("{path}.{key}"), "invalid protocol option"));
        }
    }
    Ok(())
}
