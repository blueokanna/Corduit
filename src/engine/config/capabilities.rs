//! Offline transport inspection. These records contain no server names, tags,
//! credentials or raw options. The index refers to the original typed list.
use super::{Config, InboundType, OutboundConfig, OutboundType};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointDirection {
    Inbound,
    Outbound,
}

/// Delivery contract of the engine's UDP submission path. A persistent
/// underlying transport alone does not imply support for multiple responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpDelivery {
    Unsupported,
    /// A blocking exchange can deliver at most one response per submission.
    SingleReply,
    /// A live association can deliver responses independently of submissions.
    Association,
    /// The peer must first enable datagrams during negotiation.
    NegotiatedSingleReply,
    /// The peer must permit UDP before a persistent association can be opened.
    NegotiatedAssociation,
    /// The selected group member determines the contract at dispatch time.
    SelectedMember,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointCapabilities {
    pub direction: EndpointDirection,
    pub index: usize,
    pub protocol: &'static str,
    /// Protocol generation, where the protocol has a numeric version.
    pub version: Option<u64>,
    pub missing_feature: Option<&'static str>,
    /// For groups, the chosen member must also support TCP.
    pub tcp: bool,
    pub udp: UdpDelivery,
}

impl Config {
    /// Inspect the compiled build and declared transport options without
    /// binding sockets or loading providers. Call `ImportedConfig::validate`
    /// separately for option types, dependencies and platform prerequisites.
    pub fn endpoint_capabilities(&self) -> impl Iterator<Item = EndpointCapabilities> + '_ {
        let inbounds = self.inbounds.iter().enumerate().map(|(index, inbound)| {
            use InboundType::*;
            let kind = inbound.inbound_type;
            let udp = match kind {
                Trojan | Vless | GostRelay | Shadowsocks | Snell
                    if inbound
                        .options
                        .get("udp")
                        .is_some_and(|v| v.as_bool() != Some(true)) =>
                {
                    UdpDelivery::Unsupported
                }
                Socks5 | Mixed | Trojan | Vless | GostRelay | Shadowsocks | Snell => {
                    UdpDelivery::Association
                }
                Tproxy
                    if cfg!(any(target_os = "android", target_os = "linux"))
                        && inbound.transparent_udp().unwrap_or(false) =>
                {
                    UdpDelivery::Association
                }
                Http | Mitm | Redir | Tproxy | Tun => UdpDelivery::Unsupported,
            };
            EndpointCapabilities {
                direction: EndpointDirection::Inbound,
                index,
                protocol: kind.as_str(),
                version: match kind {
                    Socks5 => Some(5),
                    GostRelay => Some(1),
                    Snell => inbound
                        .options
                        .get("version")
                        .map_or(Some(4), crate::common::json_map::exact_u64),
                    _ => None,
                },
                missing_feature: kind.disabled_feature(),
                tcp: kind.disabled_feature().is_none()
                    && kind != Tun
                    && (!matches!(kind, Redir | Tproxy)
                        || cfg!(any(target_os = "android", target_os = "linux"))),
                udp,
            }
        });
        inbounds.chain(self.outbounds.iter().enumerate().map(|(index, node)| {
            let mut caps = node.capabilities(index);
            if node.outbound_type == OutboundType::Relay
                && caps.missing_feature.is_none()
                && super::proxy_options::flag(node, "disable-udp", false)
                    .is_ok_and(|disabled| !disabled)
                && let Some(exit) = node
                    .options
                    .get("outbounds")
                    .and_then(|members| members.as_array()?.last()?.as_str())
                    .and_then(|tag| self.outbounds.iter().find(|hop| hop.tag == tag))
                && super::chain_options::supports_uot_exit(exit)
            {
                caps.udp = UdpDelivery::Association;
            }
            caps
        }))
    }
}

impl OutboundConfig {
    pub(super) fn missing_requirement(&self) -> Option<(&'static str, &'static str)> {
        if let Some(feature) = self.outbound_type.disabled_feature() {
            return Some(("type", feature));
        }
        if !cfg!(feature = "shadowtls")
            && self.outbound_type == OutboundType::Shadowsocks
            && self
                .options
                .get("plugin")
                .and_then(|v| v.as_str())
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("shadow-tls"))
        {
            return Some(("plugin", "shadowtls"));
        }
        if !cfg!(feature = "quic")
            && self.outbound_type == OutboundType::Naive
            && self.options.get("quic").and_then(|v| v.as_bool()) == Some(true)
        {
            return Some(("quic", "quic"));
        }
        if !cfg!(feature = "quic")
            && matches!(
                self.outbound_type,
                OutboundType::Masque | OutboundType::Naive
            )
            && self
                .options
                .get("alpn")
                .and_then(|v| v.as_array())
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("h3")))
        {
            return Some(("alpn", "quic"));
        }
        if !cfg!(feature = "reality")
            && self
                .options
                .get("security")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("reality"))
        {
            return Some(("security", "reality"));
        }
        if !cfg!(feature = "tls13")
            && self
                .options
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .is_some_and(|name| !name.trim().is_empty())
        {
            return Some(("fingerprint", "tls13"));
        }
        None
    }

    fn capabilities(&self, index: usize) -> EndpointCapabilities {
        use OutboundType::*;
        use UdpDelivery::*;
        let kind = self.outbound_type;
        let version = match kind {
            Socks4 => Some(4),
            Socks5 => Some(5),
            Tuic => self.options.get("version").map_or_else(
                || {
                    Some(if self.options.contains_key("token") {
                        4
                    } else {
                        5
                    })
                },
                crate::common::json_map::exact_u64,
            ),
            Hysteria | GostRelay | AnyConnect => Some(1),
            Hysteria2 | Ikev2 | Ssh => Some(2),
            ShadowTls => self.options.get("version").map_or(Some(3), |value| {
                crate::common::json_map::exact_u64(value)
                    .or_else(|| value.as_str()?.trim().parse().ok())
            }),
            Mieru => Some(3),
            Snell => self
                .options
                .get("version")
                .map_or(Some(4), crate::common::json_map::exact_u64),
            _ => None,
        };
        let missing_feature = self.missing_requirement().map(|(_, feature)| feature);
        let enabled = self
            .options
            .get("udp")
            .is_none_or(|v| v.as_bool() == Some(true));
        let uot = self
            .options
            .get("udp-over-tcp")
            .map_or(kind == AnyTls, |v| v.as_bool() == Some(true));
        let udp = match kind {
            Socks4 | Socks5 | Vless | Vmess | Trojan | Shadowsocks | Snell | ShadowsocksR
            | Hysteria | Hysteria2 | Tuic | Naive | Http | AnyTls | Mieru | Sudoku | GostRelay
            | ShadowQuic
                if !enabled =>
            {
                Unsupported
            }
            Shadowsocks
                if !uot
                    && self
                        .options
                        .get("plugin")
                        .and_then(|v| v.as_str())
                        .is_some_and(|name| !name.trim().is_empty()) =>
            {
                Unsupported
            }
            Socks4 | Http | Naive | AnyTls if uot => Association,
            ShadowTls
                if enabled
                    && self.options.contains_key("ss-opts")
                    && (uot || self.options.contains_key("udp")) =>
            {
                Association
            }
            Ssh if cfg!(feature = "ip-tunnel")
                && self.options.get("udp").and_then(|v| v.as_bool()) == Some(true) =>
            {
                Association
            }
            Direct | Socks5 | Vless | Shadowsocks | Wireguard | Masque | ConnectIp | Ikev2
            | Sstp | AnyConnect | GlobalProtect | Tailscale | Easytier | OpenVpn | Tsubasa
            | Trojan | Tuic | Hysteria | Snell | ShadowsocksR | Mieru | Sudoku | GostRelay
            | ShadowQuic | Vmess => Association,
            Hysteria2 => NegotiatedAssociation,
            Selector | Urltest | Fallback | Loadbalance
                if self.options.get("disable-udp").and_then(|v| v.as_bool()) == Some(true) =>
            {
                Unsupported
            }
            Selector | Urltest | Fallback | Loadbalance => SelectedMember,
            Reject | Rematch | ShadowTls | Naive | Socks4 | Http | Relay | Ssh | AnyTls => {
                Unsupported
            }
        };
        EndpointCapabilities {
            direction: EndpointDirection::Outbound,
            index,
            protocol: kind.as_str(),
            version,
            missing_feature,
            tcp: missing_feature.is_none() && !matches!(kind, Masque | Reject | Rematch),
            udp: if missing_feature.is_none() {
                udp
            } else {
                Unsupported
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn naive_http3_requirements_are_reported_for_both_spellings() {
        let mut cfg = Config::import_yaml(
            "proxies: [{type: naive, name: n, server: n.test, port: 443}]\nrules: ['MATCH,n']",
        )
        .unwrap()
        .config;
        for (key, value) in [
            ("quic", nextjson::json!(true)),
            ("alpn", nextjson::json!(["h3"])),
        ] {
            let node = &mut cfg.outbounds[0];
            node.options.clear();
            node.options.insert(key.into(), value);
            assert_eq!(
                node.missing_requirement(),
                (!cfg!(feature = "quic")).then_some((key, "quic"))
            );
            let cap = cfg
                .endpoint_capabilities()
                .find(|cap| cap.direction == EndpointDirection::Outbound && cap.protocol == "naive")
                .unwrap();
            assert_eq!(
                cap.missing_feature,
                (!cfg!(feature = "quic")).then_some("quic")
            );
            assert_eq!(cap.tcp, cfg!(feature = "quic"));
            assert_eq!(cap.udp, UdpDelivery::Unsupported);
            cfg.outbounds[0]
                .options
                .insert("udp-over-tcp".into(), nextjson::json!(true));
            assert_eq!(
                cfg.outbounds[0].capabilities(0).udp,
                if cfg!(feature = "quic") {
                    UdpDelivery::Association
                } else {
                    UdpDelivery::Unsupported
                }
            );
        }
    }
    #[test]
    fn offline_report_tracks_direction_features_and_udp_options() {
        let mut profile = Config::import_yaml(
            r#"socks-port: 19080
proxies:
  - {type: socks5, name: enabled, server: upstream.example, port: 1080}
  - {type: socks5, name: disabled, server: upstream.example, port: 1081, udp: false}
proxy-groups:
  - {name: pool, type: select, proxies: [enabled, disabled]}
rules: ['MATCH,pool']"#,
        )
        .unwrap();
        let config = &mut profile.config;
        let caps: Vec<_> = config.endpoint_capabilities().collect();
        assert_eq!(caps[0].direction, EndpointDirection::Inbound);
        assert_eq!(caps[0].version, Some(5));
        assert_eq!(caps[1].direction, EndpointDirection::Outbound);
        assert_eq!(caps[1].udp, UdpDelivery::Association);
        assert_eq!(caps[2].udp, UdpDelivery::Unsupported);
        assert_eq!(caps[3].udp, UdpDelivery::SelectedMember);
        assert!(!format!("{caps:?}").contains("upstream.example"));
        config.outbounds[0].outbound_type = OutboundType::Tuic;
        let tuic = config.endpoint_capabilities().nth(1).unwrap();
        assert_eq!(
            tuic.missing_feature,
            (!cfg!(feature = "tuic")).then_some("tuic")
        );
        assert_eq!(
            tuic.udp,
            if cfg!(feature = "tuic") {
                UdpDelivery::Association
            } else {
                UdpDelivery::Unsupported
            }
        );
    }

    #[test]
    fn transparent_udp_requires_tproxy_explicit_opt_in_and_kernel_support() {
        let mut config: Config = nextjson::from_str(
            r#"{
            "inbounds":[{"tag":"capture","type":"tproxy","listen":"0.0.0.0","port":12345}]
        }"#,
        )
        .unwrap();
        let delivery = |config: &Config| config.endpoint_capabilities().next().unwrap().udp;
        assert_eq!(delivery(&config), UdpDelivery::Unsupported);
        config.inbounds[0]
            .options
            .insert("udp".into(), "true".into());
        assert!(config.inbounds[0].validate_options().is_err());
        assert_eq!(delivery(&config), UdpDelivery::Unsupported);
        config.inbounds[0].options.insert("udp".into(), true.into());
        config.inbounds[0].validate_options().unwrap();
        assert_eq!(
            delivery(&config),
            if cfg!(any(target_os = "linux", target_os = "android")) {
                UdpDelivery::Association
            } else {
                UdpDelivery::Unsupported
            }
        );
        config.inbounds[0].inbound_type = InboundType::Redir;
        assert!(config.inbounds[0].validate_options().is_err());
        assert_eq!(delivery(&config), UdpDelivery::Unsupported);
        config.inbounds[0]
            .options
            .insert("udp".into(), false.into());
        config.inbounds[0].validate_options().unwrap();
    }

    #[test]
    fn strict_import_and_binary_reload_keep_the_same_delivery_contract() {
        use UdpDelivery::{Association, Unsupported};
        let import = |fields: &str| {
            Config::import_yaml(&format!(
                "proxies:\n  - {{name: node, server: upstream.example, port: 443, {fields}}}\nrules: ['MATCH,node']"
            ))
        };
        for (fields, version, udp) in [
            ("type: naive", None, Unsupported),
            ("type: http", None, Unsupported),
            (
                "type: socks4, version: 4a, udp-over-tcp: true",
                Some(4),
                Association,
            ),
            ("type: socks4, version: '4'", Some(4), Unsupported),
            (
                "type: http, udp-over-tcp: true, udp-over-tcp-version: 2",
                None,
                Association,
            ),
            (
                "type: naive, udp: true, udp-over-tcp: true, udp-over-tcp-version: 1",
                None,
                Association,
            ),
            (
                "type: anytls, password: secret, udp-over-tcp-version: 1",
                None,
                Association,
            ),
            (
                "type: anytls, password: secret, udp-over-tcp-version: 2, min-idle-session: 1",
                None,
                Association,
            ),
            (
                "type: anytls, password: secret, udp-over-tcp: false",
                None,
                Unsupported,
            ),
            (
                "type: ss, password: secret, cipher: aes-128-gcm, plugin: obfs, plugin-opts: {mode: http}, udp: true, udp-over-tcp: true",
                None,
                Association,
            ),
            (
                "type: mieru, protocol: tcp, username: user, password: secret",
                Some(3),
                Association,
            ),
            (
                "type: gost-relay, udp: false, nodelay: true",
                Some(1),
                Unsupported,
            ),
            ("type: snell, version: 3, psk: secret", Some(3), Association),
            (
                "type: vless, uuid: 00112233-4455-6677-8899-aabbccddeeff, flow: xtls-rprx-vision-udp443, packet-encoding: xudp",
                None,
                Association,
            ),
            (
                "type: vless, uuid: 00112233-4455-6677-8899-aabbccddeeff, packet-encoding: plain",
                None,
                Association,
            ),
            #[cfg(feature = "hysteria2")]
            (
                "type: hysteria2, password: secret",
                Some(2),
                UdpDelivery::NegotiatedAssociation,
            ),
            #[cfg(feature = "hysteria2")]
            (
                "type: hysteria2, password: secret, udp: false",
                Some(2),
                Unsupported,
            ),
            #[cfg(feature = "tuic")]
            (
                "type: tuic, token: secret, udp: false",
                Some(4),
                Unsupported,
            ),
            #[cfg(feature = "quic")]
            (
                "type: shadowquic, username: user, password: secret, sni: edge.example",
                None,
                Association,
            ),
            #[cfg(feature = "ip-tunnel")]
            (
                "type: openvpn, proto: tcp, username: user, password: secret",
                None,
                Association,
            ),
        ] {
            let profile = import(fields).unwrap_or_else(|e| panic!("{fields}: {e}"));
            let before = profile.config.outbounds[0].capabilities(0);
            assert_eq!((before.version, before.udp), (version, udp), "{fields}");
            let reloaded = Config::import_binary(&profile.to_binary().unwrap()).unwrap();
            assert_eq!(reloaded.config.outbounds[0].capabilities(0), before);
        }
        for invalid in [
            "type: naive, udp: true",
            "type: http, udp: true",
            "type: socks4, version: '4', udp-over-tcp: true",
            "type: socks4, udp: true",
            "type: http, udp: false, udp-over-tcp: true",
            "type: naive, udp: false, udp-over-tcp: true",
            "type: anytls, password: secret, udp-over-tcp-version: 3",
            "type: anytls, password: secret, udp: false, udp-over-tcp-version: 1",
            "type: anytls, password: secret, udp-over-tcp: false, udp-over-tcp-version: 2",
            "type: anytls, password: secret, idle-session-timeout: 0",
            "type: ss, password: secret, cipher: aes-128-gcm, udp-over-tcp-version: 2",
            "type: ssh, username: user, password: secret",
            "type: mieru, username: user, password: secret, protocol: udp",
            "type: vmess, uuid: 00112233-4455-6677-8899-aabbccddeeff, packet-encoding: unknown",
            "type: vmess, uuid: 00112233-4455-6677-8899-aabbccddeeff, packet-encoding: true",
            "type: vless, uuid: 00112233-4455-6677-8899-aabbccddeeff, flow: xtls-rprx-vision, packet-encoding: packetaddr",
            "type: vless, uuid: 00112233-4455-6677-8899-aabbccddeeff, flow: xtls-rprx-vision, packet-encoding: plain",
            "type: vless, uuid: 00112233-4455-6677-8899-aabbccddeeff, flow: xtls-rprx-vision-udp443, network: ws",
        ] {
            assert!(import(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn delivery_accounts_for_stream_framing_plugins_and_explicit_opt_out() {
        use OutboundType::*;
        use UdpDelivery::*;
        let mut profile = Config::import_yaml(
            "socks-port: 1080\nproxies: [{type: socks5, name: node, server: example.org, port: 1080}]\nrules: ['MATCH,node']",
        )
        .unwrap();
        let node = &mut profile.config.outbounds[0];
        for kind in [
            Trojan,
            Vless,
            Snell,
            ShadowsocksR,
            Tuic,
            Hysteria,
            Mieru,
            GostRelay,
            ShadowQuic,
            AnyTls,
        ] {
            node.outbound_type = kind;
            node.options.clear();
            let expected = if kind.disabled_feature().is_some() {
                Unsupported
            } else {
                Association
            };
            assert_eq!(node.capabilities(0).udp, expected, "{kind:?}");
            node.options.insert("udp".into(), false.into());
            assert_eq!(node.capabilities(0).udp, Unsupported, "{kind:?}");
        }
        node.outbound_type = Tuic;
        node.options.clear();
        assert_eq!(node.capabilities(0).version, Some(5));
        node.options.insert("token".into(), "test-only".into());
        assert_eq!(node.capabilities(0).version, Some(4));
        for kind in [Naive, Shadowsocks] {
            node.outbound_type = kind;
            node.options.clear();
            if kind == Shadowsocks {
                node.options.insert("plugin".into(), "obfs".into());
            }
            assert_eq!(node.capabilities(0).udp, Unsupported);
            node.options.insert("udp-over-tcp".into(), true.into());
            assert_eq!(node.capabilities(0).udp, Association);
            node.options.insert("udp".into(), false.into());
            assert_eq!(node.capabilities(0).udp, Unsupported);
        }
        node.outbound_type = Shadowsocks;
        node.options.clear();
        node.options.insert("plugin".into(), "shadow-tls".into());
        node.options.insert("udp-over-tcp".into(), true.into());
        let plugin = node.capabilities(0);
        assert_eq!(
            plugin.missing_feature,
            (!cfg!(feature = "shadowtls")).then_some("shadowtls")
        );
        assert_eq!(plugin.tcp, cfg!(feature = "shadowtls"));
        assert_eq!(
            plugin.udp,
            if cfg!(feature = "shadowtls") {
                Association
            } else {
                Unsupported
            }
        );
        for kind in [
            InboundType::Vless,
            InboundType::Trojan,
            InboundType::GostRelay,
            InboundType::Shadowsocks,
            InboundType::Snell,
        ] {
            profile.config.inbounds[0].inbound_type = kind;
            profile.config.inbounds[0].options.clear();
            assert_eq!(
                profile.config.endpoint_capabilities().next().unwrap().udp,
                Association
            );
            profile.config.inbounds[0]
                .options
                .insert("udp".into(), false.into());
            assert_eq!(
                profile.config.endpoint_capabilities().next().unwrap().udp,
                Unsupported
            );
        }
    }
}
