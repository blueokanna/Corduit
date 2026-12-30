use super::group_options::MAX_GROUP_DEPTH;
use super::subscriptions::ProxyProviderConfig;
use crate::engine::config::*;
use crate::engine::error::{Error, Result};
use std::collections::{HashMap, HashSet};

/// Configuration validator
pub struct ConfigValidator;

impl ConfigValidator {
    /// Validate the entire configuration
    pub fn validate(config: &Config) -> Result<()> {
        Self::validate_dns_providers(&config.dns, &HashMap::new())?;
        Self::validate_with_providers(config, &[])
    }

    pub(crate) fn validate_with_providers(
        config: &Config,
        providers: &[ProxyProviderConfig],
    ) -> Result<()> {
        Self::validate_general(&config.general)?;
        Self::validate_dns(&config.dns)?;
        Self::validate_inbounds(&config.inbounds, config.general.authentication.as_deref())?;
        Self::validate_outbounds(&config.outbounds)?;
        Self::validate_dns_outbounds(config)?;
        let mut predicates = rule_compiler::PredicateValidator::new(config)?;
        for rule in config
            .rules
            .iter()
            .chain(config.sub_rules.values().flatten())
        {
            if rule.outbound.is_empty() {
                return Err(Error::config("Rule outbound cannot be empty"));
            }
            predicates.validate(rule)?;
        }
        Self::validate_cross_references(config, providers)
    }

    /// Validate general configuration
    pub(super) fn validate_general(general: &GeneralConfig) -> Result<()> {
        general.tun.validate()?;
        if !(1..=86400).contains(&general.tcp_idle_timeout_secs) {
            return Err(Error::config(
                "general.tcp_idle_timeout_secs must be between 1 and 86400",
            ));
        }
        if !(1..=86400).contains(&general.udp_idle_timeout_secs) {
            return Err(Error::config(
                "general.udp_idle_timeout_secs must be between 1 and 86400",
            ));
        }
        if let Some(settings) = &general.sniffer {
            settings.compile()?;
        }
        for (label, port) in [
            ("socks_port", general.socks_port),
            ("mixed_port", general.mixed_port),
        ] {
            if port == Some(0) {
                return Err(Error::config(format!(
                    "Invalid {label}: must be between 1 and 65535"
                )));
            }
        }

        if general.bind_address.is_empty() {
            return Err(Error::config("bind_address cannot be empty"));
        }

        crate::engine::config::ExternalControllerConfig::from_general(general)
            .map_err(Error::config)?;

        if general.external_ui.is_some() {
            tracing::warn!(
                "external-ui is configured but this build serves no static dashboard \
                 files, so the setting has no effect"
            );
        }

        if !general.ipv6
            && general.bind_address.contains(':')
            && !general.bind_address.starts_with('[')
        {
            return Err(Error::config(
                "IPv6 bind address requires ipv6 to be enabled",
            ));
        }

        Ok(())
    }

    /// The engine uses upstreams even when the client-facing listener is off.
    pub(super) fn validate_dns(dns: &DnsConfig) -> Result<()> {
        Self::validate_dns_upstreams(dns)?;
        Self::validate_dns_settings(dns)
    }

    pub(super) fn validate_dns_upstreams(dns: &DnsConfig) -> Result<()> {
        let follow = crate::dns::engine_resolver::proxied::follow(
            dns.encrypted_dns_follow_outbound_mode,
            dns.concurrent_encrypted_dns,
            &dns.nameservers,
            &dns.nameserver_policy,
            &dns.fallback,
            dns.dnssec,
        )
        .map_err(Error::config)?;
        let proxied = crate::dns::engine_resolver::proxied::outbound(&dns.nameservers)
            .map_err(Error::config)?
            .is_some();
        if proxied
            && (dns.proxy_server_nameserver.is_empty() || !dns.fallback.is_empty() || dns.dnssec)
        {
            return Err(Error::config(
                "Proxied DNS requires proxy-server-nameserver and does not support fallback or local DNSSEC",
            ));
        }
        let mut needs_bootstrap = false;
        let mut has_bootstrap = false;
        let mut static_hosts = None;
        let mut check_group = |label: &str,
                               servers: &[String],
                               policy: bool,
                               follows: bool|
         -> Result<bool> {
            if servers
                .iter()
                .any(|s| s.trim() == crate::dns::Upstream::PHYSICAL)
            {
                let default = label == "nameservers";
                if (!default && !label.starts_with("nameserver-policy["))
                    || dns.persist.is_some()
                    || (default && !dns.fallback.is_empty())
                {
                    return Err(Error::config(
                        "Physical DNS requires a memory-only default or split group without default fallback",
                    ));
                }
                crate::dns::physical::validate(servers, default).map_err(Error::config)?;
            }
            let mut tunneled = None;
            for (index, server) in servers.iter().enumerate() {
                let routed = label == "nameservers" && proxied;
                let endpoint = if routed {
                    server.split_once("#proxy=").unwrap().0
                } else {
                    server
                };
                let upstream = crate::dns::Upstream::parse(endpoint)
                    .map_err(|error| Error::config(format!("dns.{label}[{index}]: {error}")))?;
                if label == "default-nameserver" && upstream.needs_bootstrap() {
                    return Err(Error::config(format!(
                        "dns.default-nameserver[{index}] must use an IP literal"
                    )));
                }
                needs_bootstrap |= upstream.needs_bootstrap();
                has_bootstrap |= !policy && !routed && !follows && upstream.is_literal();
                if follows
                    && upstream.needs_bootstrap()
                    && !has_bootstrap
                    && dns.default_nameserver.is_empty()
                {
                    let table = static_hosts.get_or_insert_with(|| {
                        let mut table = recurse_x::hosts::HostsTable::default();
                        for (name, addresses) in dns.active_hosts() {
                            let _ = table.insert(&crate::dns::pattern::host_key(name), &addresses);
                        }
                        table
                    });
                    if !recurse_x::Name::from_ascii(upstream.host())
                        .is_ok_and(|name| table.lookup(&name).is_some())
                    {
                        return Err(Error::config(format!(
                            "dns.{label}[{index}] requires a static host address or independent default-nameserver"
                        )));
                    }
                }
                let tunnel = upstream.protocol() == crate::dns::UpstreamProtocol::Masque;
                if tunneled.replace(tunnel).is_some_and(|old| old != tunnel) {
                    return Err(Error::config(format!(
                        "dns.{label}[{index}]: MASQUE cannot share a group with direct DNS"
                    )));
                }
            }
            Ok(tunneled.unwrap_or(false))
        };
        let tunneled = check_group("nameservers", &dns.nameservers, false, follow.primary)?;
        let fallback_tunneled = check_group("fallback", &dns.fallback, false, false)?;
        check_group("default-nameserver", &dns.default_nameserver, false, false)?;
        if tunneled && !dns.fallback.is_empty() && !fallback_tunneled {
            return Err(Error::config(
                "dns.fallback must use MASQUE with a MASQUE default group",
            ));
        }

        check_group(
            "proxy-server-nameserver",
            &dns.proxy_server_nameserver,
            true,
            false,
        )?;
        check_group("direct-nameserver", &dns.direct_nameserver, true, false)?;
        if dns.direct_nameserver_follow_policy && dns.direct_nameserver.is_empty() {
            return Err(Error::config(
                "dns.direct-nameserver-follow-policy requires direct-nameserver",
            ));
        }
        let aliases = crate::dns::Aliases::compile(&dns.aliases).map_err(Error::config)?;
        if !aliases.is_empty() && !dns.use_hosts {
            return Err(Error::config("dns.aliases requires use-hosts"));
        }
        for (label, policy) in [
            ("nameserver-policy", &dns.nameserver_policy),
            (
                "proxy-server-nameserver-policy",
                &dns.proxy_server_nameserver_policy,
            ),
        ] {
            let (routes, dispatch) = crate::dns::engine_resolver::compile_nameserver_policy(
                policy.keys().map(|key| (key.as_str(), 2)),
            )
            .map_err(|reason| Error::config(format!("dns.{label}: {reason}")))?;
            if !aliases.is_empty() && dispatch.overlaps_alias(&routes, &aliases) {
                return Err(Error::config(format!(
                    "dns.aliases conflicts with dns.{label}"
                )));
            }
            for (selectors, servers) in policy {
                if servers.as_slice() == ["rcode://success"]
                    && selectors
                        .split(',')
                        .all(|s| s.trim().starts_with("rule-set:"))
                {
                    continue;
                }
                if servers.is_empty() {
                    return Err(Error::config(format!(
                        "dns.{label} contains an empty group"
                    )));
                }
                let follows = label == "nameserver-policy" && follow.policies.contains(selectors);
                check_group(&format!("{label}['{selectors}']"), servers, true, follows)?;
            }
        }
        if dns.dnssec && needs_bootstrap && !has_bootstrap {
            return Err(Error::config(
                "dns.dnssec requires a literal bootstrap server for named upstreams",
            ));
        }
        if (dns.dnssec || dns.persist.is_some())
            && dns.nameservers.is_empty()
            && dns.nameserver_policy.is_empty()
        {
            return Err(Error::config(
                "DNSSEC and persistence require at least one forwarding group",
            ));
        }
        crate::dns::engine_resolver::trust_anchors(dns.dnssec, dns.dnssec_trust_anchors.as_deref())
            .map_err(Error::config)?;
        if let Some(cache) = &dns.persist {
            cache.validate().map_err(Error::config)?;
        }
        Ok(())
    }

    pub(super) fn validate_dns_settings(dns: &DnsConfig) -> Result<()> {
        if dns.use_local_host_item_for_proxy && !dns.use_hosts {
            return Err(Error::config(
                "dns.use-local-host-item-for-proxy requires use-hosts",
            ));
        }
        if dns.enable {
            dns.listen
                .trim()
                .parse::<std::net::SocketAddr>()
                .map_err(|error| Error::config(format!("dns.listen: {error}")))?;
        }
        for pattern in &dns.fallback_filter.domain {
            recurse_x::pattern::DomainPattern::parse(pattern).map_err(|error| {
                Error::config(format!("dns.fallback-filter.domain '{pattern}': {error}"))
            })?;
        }

        crate::tun_config::FakeIpConfig::from_cidr(&dns.fake_ip_range)
            .map_err(|error| Error::config(format!("dns.{error}")))?;

        if dns.always_real_ip.len() > crate::common::domain::MAX_HOST_GLOBS {
            return Err(Error::config("too many dns.always-real-ip patterns"));
        }
        for pattern in &dns.always_real_ip {
            crate::common::domain::dns_glob(pattern)
                .map_err(|error| Error::config(format!("dns.always-real-ip: {error}")))?;
        }
        let mut globs = dns.always_real_ip.len();
        for entry in &dns.fake_ip_filter {
            if crate::common::domain::filter_glob(entry, &mut globs)
                .map_err(|error| Error::config(format!("dns.fake-ip-filter: {error}")))?
                .is_some()
            {
                continue;
            }
            if crate::common::domain::DomainSelector::parse(entry)
                .map_err(|error| Error::config(format!("dns.fake-ip-filter: {error}")))?
                .is_none()
            {
                recurse_x::pattern::DomainPattern::parse(entry)
                    .map_err(|error| Error::config(format!("dns.fake-ip-filter: {error}")))?;
            }
        }

        for network in &dns.fallback_filter.ipcidr {
            if !network.contains('/') || recurse_x::cidr::IpCidr::parse(network.trim()).is_none() {
                return Err(Error::config(format!(
                    "dns.fallback-filter.ipcidr '{network}' is not a CIDR"
                )));
            }
        }

        let aliases = crate::dns::Aliases::compile(&dns.aliases).map_err(Error::config)?;
        for (label, hosts) in [
            ("hosts", &dns.hosts),
            ("proxy-server-hosts", &dns.proxy_server_hosts),
        ] {
            use recurse_x::pattern::DomainPattern;
            let mut seen = HashSet::new();
            for (host, address) in hosts {
                let unique = DomainPattern::parse(host).is_ok_and(|pattern| {
                    pattern != DomainPattern::Any
                        && seen.insert(pattern.to_string())
                        && !aliases.sources().any(|name| pattern.matches(name))
                });
                if !unique
                    || if label == "hosts" {
                        DnsConfig::host_addresses(address).is_none()
                    } else {
                        address.trim().parse::<std::net::IpAddr>().is_err()
                    }
                {
                    return Err(Error::config(format!(
                        "dns.{label} requires a unique specific domain pattern and valid IP addresses"
                    )));
                }
            }
        }

        if !(1..=65_536).contains(&dns.cache_size) {
            return Err(Error::config("dns.cache-size must be in 1..65536"));
        }
        if !(1..=60_000).contains(&dns.query_budget_ms) {
            return Err(Error::config("dns.query-budget-ms must be in 1..60000"));
        }
        if dns.max_ttl_cap > 604_800
            || dns.negative_ttl_cap > 300
            || dns.stale_window_secs > 259_200
        {
            return Err(Error::config(
                "DNS cache TTL or stale window exceeds its limit",
            ));
        }

        Ok(())
    }

    pub(crate) fn validate_dns_providers(
        dns: &DnsConfig,
        providers: &std::collections::HashMap<&str, super::subscriptions::RuleProviderBehavior>,
    ) -> Result<()> {
        use super::subscriptions::RuleProviderBehavior;
        use crate::common::domain::DomainSelector;

        for (label, entry) in dns
            .fake_ip_filter
            .iter()
            .map(|e| ("fake-ip-filter", e.as_str()))
            .chain(dns.policy_selectors().map(|e| ("nameserver-policy", e)))
        {
            let rule = DomainSelector::parse(entry)
                .map_err(|error| Error::config(format!("dns.{label}: {error}")))?;
            if let Some(DomainSelector::RuleSet(name)) = rule
                && providers.get(name) != Some(&RuleProviderBehavior::Domain)
            {
                return Err(Error::config(format!(
                    "dns.{label} requires a declared domain provider for '{name}'"
                )));
            }
        }
        Ok(())
    }

    /// Validate inbound configurations
    fn validate_inbounds(
        inbounds: &[InboundConfig],
        authentication: Option<&[AuthenticationConfig]>,
    ) -> Result<()> {
        if inbounds.is_empty() {
            return Err(Error::config("At least one inbound must be configured"));
        }

        let mut tags = std::collections::HashSet::new();

        for inbound in inbounds {
            if !tags.insert(&inbound.tag) {
                return Err(Error::config(format!(
                    "Duplicate inbound tag: {}",
                    inbound.tag
                )));
            }
            Self::validate_inbound(inbound, authentication)?;
        }
        super::inspection::validate_tun_links(inbounds)
    }

    pub(super) fn validate_inbound(
        inbound: &InboundConfig,
        authentication: Option<&[AuthenticationConfig]>,
    ) -> Result<()> {
        inbound
            .validate_options()
            .map_err(|e| Error::config(e.to_string()))?;
        if inbound.tag.is_empty() {
            return Err(Error::config("Inbound tag cannot be empty"));
        }

        if inbound.listen.is_empty() {
            return Err(Error::config(format!(
                "Inbound {} listen address cannot be empty",
                inbound.tag
            )));
        }

        if inbound.port == 0 {
            return Err(Error::config(format!(
                "Inbound {} has invalid port",
                inbound.tag
            )));
        }

        match inbound.inbound_type {
            InboundType::Http | InboundType::Socks5 | InboundType::Mixed => {
                if inbound.options.contains_key("tun-mitm") {
                    super::inspection::inspection_hosts(inbound, authentication)?;
                } else {
                    super::inspection::allowed_hosts(inbound)?;
                }
            }
            InboundType::Trojan
            | InboundType::Vless
            | InboundType::GostRelay
            | InboundType::Shadowsocks
            | InboundType::Snell => {
                super::listener_options::ListenerOptions::parse(inbound)?;
            }
            InboundType::Redir | InboundType::Tproxy => {
                #[cfg(not(any(target_os = "android", target_os = "linux")))]
                {
                    return Err(Error::config(format!(
                        "Inbound type {:?} requires a Linux or Android kernel",
                        inbound.inbound_type
                    )));
                }
            }
            InboundType::Tun => {
                return Err(Error::config(
                    "A `tun` entry in `inbounds` is not supported: TUN mode is started \
                         through the platform entry points, not the listener list"
                        .to_string(),
                ));
            }
            InboundType::Mitm => {
                if let Some(feature) = inbound.inbound_type.disabled_feature() {
                    return Err(Error::config(format!(
                        "Inbound '{}' requires the `{feature}` cargo feature, which this build \
                             disabled; rebuild with `--features {feature}`",
                        inbound.tag
                    )));
                }
                super::inspection::inspection_hosts(inbound, authentication)?;
                for (key, value) in &inbound.options {
                    if key == "allowed-hosts" {
                        continue;
                    }
                    if !matches!(
                        key.as_str(),
                        "ca-cert" | "ca-key" | "ca-cert-file" | "ca-key-file" | "upstream-ca-cert"
                    ) {
                        return Err(Error::config(format!(
                            "Inbound '{}': unknown MITM option '{key}'",
                            inbound.tag
                        )));
                    }
                    if value.as_str().is_none_or(|s| s.trim().is_empty()) {
                        return Err(Error::config(format!(
                            "Inbound '{}': MITM option '{key}' must be a string",
                            inbound.tag
                        )));
                    }
                }
                for (key, alias) in [("ca-cert", "ca-cert-file"), ("ca-key", "ca-key-file")] {
                    if inbound.options.contains_key(key) && inbound.options.contains_key(alias) {
                        return Err(Error::config("Conflicting MITM authority options"));
                    }
                }
                let cert = inbound
                    .options
                    .get("ca-cert")
                    .or_else(|| inbound.options.get("ca-cert-file"));
                let key = inbound
                    .options
                    .get("ca-key")
                    .or_else(|| inbound.options.get("ca-key-file"));
                if cert.is_some() != key.is_some() || (cert.is_some() && cert == key) {
                    return Err(Error::config(format!(
                        "Inbound '{}': MITM ca-cert and ca-key must be configured together",
                        inbound.tag
                    )));
                }
            }
        }

        Ok(())
    }

    pub(super) fn validate_protocol(config: &OutboundConfig) -> Result<()> {
        use super::proxy_options::{
            GostRelayOptions, HttpOptions, MieruOptions, Socks4Options, Socks5Options,
        };
        match config.outbound_type {
            OutboundType::Direct | OutboundType::Reject => Ok(()),
            OutboundType::Rematch => config.rematch_targets().map(drop),
            OutboundType::Http => HttpOptions::parse(config).map(drop),
            OutboundType::GostRelay => GostRelayOptions::parse(config).map(drop),
            OutboundType::Mieru => MieruOptions::parse(config).map(drop),
            OutboundType::Sudoku => super::sudoku_options::Options::parse(config).map(drop),
            OutboundType::Ssh => super::ssh_options::SshOptions::parse(config).map(drop),
            OutboundType::Masque | OutboundType::ConnectIp => {
                super::masque_options::MasqueOptions::parse(config).map(drop)
            }
            #[cfg(feature = "shadowtls")]
            OutboundType::ShadowTls => {
                super::shadowtls_options::ShadowTlsOptions::parse(config).map(drop)
            }
            OutboundType::Naive => super::proxy_options::NaiveOptions::parse(config).map(drop),
            OutboundType::Vless => super::v2ray_options::VlessOptions::parse(config).map(drop),
            OutboundType::Vmess => super::v2ray_options::VmessOptions::parse(config).map(drop),
            OutboundType::Trojan => super::v2ray_options::TrojanOptions::parse(config).map(drop),
            OutboundType::AnyTls => super::anytls_options::AnyTlsOptions::parse(config).map(drop),
            OutboundType::Socks4 => Socks4Options::parse(config).map(drop),
            OutboundType::Socks5 => Socks5Options::parse(config).map(drop),
            OutboundType::Snell => super::snell_options::SnellOptions::parse(config).map(drop),
            OutboundType::ShadowsocksR => super::ssr_options::SsrOptions::parse(config).map(drop),
            OutboundType::Shadowsocks => {
                super::shadowsocks_options::ShadowsocksOptions::parse(config).map(drop)
            }
            #[cfg(feature = "quic")]
            OutboundType::Tuic
            | OutboundType::Hysteria
            | OutboundType::Hysteria2
            | OutboundType::ShadowQuic => super::quic_options::validate(config),
            #[cfg(feature = "ip-tunnel")]
            OutboundType::Wireguard
            | OutboundType::Ikev2
            | OutboundType::Sstp
            | OutboundType::AnyConnect
            | OutboundType::GlobalProtect
            | OutboundType::Tsubasa
            | OutboundType::OpenVpn => super::vpn_options::validate(config),
            #[cfg(any(feature = "tailscale", feature = "easytier"))]
            OutboundType::Tailscale | OutboundType::Easytier => {
                super::mesh_options::validate(config)
            }
            #[cfg(not(feature = "shadowtls"))]
            OutboundType::ShadowTls => Err(disabled_protocol_error(&config.tag, "shadowtls")),
            #[cfg(not(feature = "quic"))]
            OutboundType::Tuic
            | OutboundType::Hysteria
            | OutboundType::Hysteria2
            | OutboundType::ShadowQuic => Err(disabled_protocol_error(
                &config.tag,
                config.outbound_type.disabled_feature().unwrap_or("quic"),
            )),
            #[cfg(not(feature = "ip-tunnel"))]
            OutboundType::Wireguard
            | OutboundType::Ikev2
            | OutboundType::Sstp
            | OutboundType::AnyConnect
            | OutboundType::GlobalProtect
            | OutboundType::Tsubasa
            | OutboundType::OpenVpn => Err(disabled_protocol_error(
                &config.tag,
                config
                    .outbound_type
                    .disabled_feature()
                    .unwrap_or("ip-tunnel"),
            )),
            #[cfg(not(any(feature = "tailscale", feature = "easytier")))]
            OutboundType::Tailscale | OutboundType::Easytier => Err(disabled_protocol_error(
                &config.tag,
                config.outbound_type.as_str(),
            )),
            OutboundType::Selector
            | OutboundType::Urltest
            | OutboundType::Fallback
            | OutboundType::Loadbalance
            | OutboundType::Relay => Err(Error::config("Expected an individual outbound")),
        }
    }

    /// Validate outbound configurations
    fn validate_outbounds(outbounds: &[OutboundConfig]) -> Result<()> {
        if outbounds.is_empty() {
            return Err(Error::config("At least one outbound must be configured"));
        }

        let mut tags = std::collections::HashSet::new();
        let mut has_direct = false;

        for outbound in outbounds {
            outbound
                .validate_options()
                .map_err(|e| Error::config(e.to_string()))?;
            // Check for duplicate tags
            if !tags.insert(&outbound.tag) {
                return Err(Error::config(format!(
                    "Duplicate outbound tag: {}",
                    outbound.tag
                )));
            }

            // Validate tag
            if outbound.tag.is_empty() {
                return Err(Error::config("Outbound tag cannot be empty"));
            }

            if let Some((field, feature)) = outbound.missing_requirement() {
                if field == "type" {
                    return Err(disabled_protocol_error(&outbound.tag, feature));
                }
                return Err(Error::config(format!(
                    "Outbound '{}' option '{field}' requires the `{feature}` cargo feature",
                    outbound.tag
                )));
            }

            match outbound.outbound_type {
                OutboundType::Direct => has_direct = true,
                OutboundType::Reject => {}
                OutboundType::Rematch => {
                    outbound.rematch_targets()?;
                }
                kind if kind.is_group() => {}
                kind => {
                    if !kind.validates_own_endpoint() {
                        outbound.server_endpoint(&outbound.tag)?;
                    }
                    if matches!(
                        outbound.outbound_type,
                        OutboundType::Snell
                            | OutboundType::Naive
                            | OutboundType::ShadowsocksR
                            | OutboundType::GostRelay
                            | OutboundType::AnyTls
                            | OutboundType::Mieru
                            | OutboundType::Sudoku
                            | OutboundType::Ssh
                            | OutboundType::OpenVpn
                            | OutboundType::ShadowQuic
                    ) {
                        super::validate_node_options(outbound, &outbound.tag)?;
                    }
                    Self::validate_protocol(outbound).map_err(|_| {
                        Error::config(format!(
                            "Invalid {} configuration for outbound '{}'",
                            outbound.outbound_type.as_str().to_ascii_uppercase(),
                            outbound.tag
                        ))
                    })?;
                }
            }
        }

        // Ensure there's at least one direct outbound
        if !has_direct {
            return Err(Error::config(
                "At least one direct outbound must be configured",
            ));
        }

        Ok(())
    }

    /// Keep DNS errors independent of profile-supplied tags and URLs so the
    /// importer can report them without disclosing credentials.
    pub(super) fn validate_dns_outbounds(config: &Config) -> Result<()> {
        if config.dns.concurrent_encrypted_dns
            && !config.dns.encrypted_dns_follow_outbound_mode
            && !config
                .outbounds
                .iter()
                .any(|o| o.tag == "DIRECT" && o.outbound_type == OutboundType::Direct)
        {
            return Err(Error::config(
                "Concurrent direct DNS requires a direct outbound tagged DIRECT",
            ));
        }
        if let Some(group) = crate::dns::engine_resolver::proxied::outbound(&config.dns.nameservers)
            .map_err(Error::config)?
            && !config
                .outbounds
                .iter()
                .any(|o| o.tag == group && o.outbound_type.is_group())
        {
            return Err(Error::config("DNS references an unknown proxy group"));
        }
        Ok(())
    }

    /// Native and imported profiles reach this point with validated endpoints and predicates.
    pub(super) fn validate_cross_references(
        config: &Config,
        providers: &[ProxyProviderConfig],
    ) -> Result<()> {
        rule_compiler::validate_sub_rules(config)?;
        super::chain_options::validate_chains(&config.outbounds)?;
        let outbound_tags: HashSet<_> = config.outbounds.iter().map(|o| o.tag.as_str()).collect();
        let rematches: HashSet<_> = config
            .outbounds
            .iter()
            .filter(|o| o.outbound_type == OutboundType::Rematch)
            .map(|o| o.tag.as_str())
            .collect();

        // Check that all rule outbound references exist
        for rule in config
            .rules
            .iter()
            .chain(config.sub_rules.values().flatten())
        {
            if rule.rule_type != RuleType::SubRule
                && !outbound_tags.contains(rule.outbound.as_str())
            {
                return Err(Error::config(format!(
                    "Rule references non-existent outbound: {}",
                    rule.outbound
                )));
            }
        }

        let provider_names: HashSet<&str> = providers
            .iter()
            .map(|provider| provider.name.as_str())
            .collect();
        let mut groups = HashMap::new();

        for outbound in &config.outbounds {
            if !outbound.outbound_type.is_group() {
                continue;
            }

            let members = outbound.group_list("outbounds")?;
            let sources = outbound.group_list("use")?;

            if members.is_empty() && sources.is_empty() {
                return Err(Error::config(format!(
                    "Proxy group '{}' must reference at least one outbound",
                    outbound.tag
                )));
            }

            // Proxy providers supply dynamic outbound tags that are not known
            // at config-validation time. When any provider is declared, member
            // references that are neither static outbounds nor builtins are
            // allowed (they are resolved at group-construction time); when no
            // provider is declared the check stays strict so typos fail early.
            let has_dynamic_tags = !provider_names.is_empty();

            for member in &members {
                if rematches.contains(member.as_str()) {
                    return Err(Error::config(format!(
                        "Rematch '{member}' must be a rule target, not a group member"
                    )));
                }
                let is_builtin =
                    member.eq_ignore_ascii_case("direct") || member.eq_ignore_ascii_case("reject");
                let is_static = outbound_tags.contains(member.as_str())
                    || provider_names.contains(member.as_str());
                if !is_builtin && !is_static && !has_dynamic_tags {
                    return Err(Error::config(format!(
                        "Proxy group '{}' references non-existent outbound: {}",
                        outbound.tag, member
                    )));
                }
            }

            // A group's `use:` option must reference a declared proxy provider.
            for use_name in sources {
                if !provider_names.contains(use_name.as_str()) {
                    return Err(Error::config(format!(
                        "Proxy group '{}' references unknown proxy provider: {}",
                        outbound.tag, use_name
                    )));
                }
            }
            groups.insert(outbound.tag.as_str(), members);
        }

        let mut depths = HashMap::new();
        let mut visiting = HashSet::new();
        for tag in groups.keys() {
            Self::validate_group_depth(tag, &groups, &mut depths, &mut visiting)?;
        }
        Ok(())
    }

    // The data plane follows group membership recursively, so bound both the
    // validation walk and the longest path through the compiled group graph.
    pub(super) fn validate_group_depth<'a>(
        tag: &'a str,
        groups: &'a HashMap<&str, Vec<String>>,
        depths: &mut HashMap<&'a str, usize>,
        visiting: &mut HashSet<&'a str>,
    ) -> Result<usize> {
        let Some(members) = groups.get(tag) else {
            return Ok(0);
        };
        if let Some(&depth) = depths.get(tag) {
            return Ok(depth);
        }
        if !visiting.insert(tag) {
            return Err(Error::config(format!(
                "Proxy group cycle involving '{tag}'"
            )));
        }
        let depth_error = || {
            Error::config(format!(
                "Proxy group '{tag}' exceeds {MAX_GROUP_DEPTH} levels of nesting"
            ))
        };
        if visiting.len() > MAX_GROUP_DEPTH {
            return Err(depth_error());
        }

        let mut depth = 1;
        for member in members {
            depth = depth.max(Self::validate_group_depth(member, groups, depths, visiting)? + 1);
        }
        if depth > MAX_GROUP_DEPTH {
            return Err(depth_error());
        }
        visiting.remove(tag);
        depths.insert(tag, depth);
        Ok(depth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_credentials_and_tls_flags_cannot_fall_back_to_anonymous_plaintext() {
        for (kind, options) in [
            ("socks4", r#""user-id":12345"#),
            ("socks5", r#""username":12345,"password":false"#),
            ("http", r#""username":12345,"password":false"#),
            ("http", r#""tls":"true""#),
        ] {
            let node: OutboundConfig = nextjson::from_str(&format!(
                r#"{{"type":"{kind}","tag":"edge","server":"localhost","port":1080,{options}}}"#
            ))
            .unwrap();
            let error = ConfigValidator::validate_protocol(&node).unwrap_err();
            assert!(!error.to_string().contains("12345"));
        }
    }

    #[test]
    fn individual_proxy_parsers_reject_unusable_endpoints() {
        for kind in [
            OutboundType::Socks4,
            OutboundType::Socks5,
            OutboundType::Http,
        ] {
            let mut node = OutboundConfig {
                outbound_type: kind,
                tag: "edge".into(),
                server: Some("localhost".into()),
                port: Some(0),
                options: Default::default(),
            };
            let error = ConfigValidator::validate_protocol(&node).unwrap_err();
            assert!(error.to_string().contains("edge.port"));
            node.port = Some(1080);
            for name in ["", "bad name", "user@host", "host/path", "bad\u{7f}host"] {
                node.server = Some(name.into());
                let error = ConfigValidator::validate_protocol(&node).unwrap_err();
                assert!(error.to_string().contains("edge.server"));
            }
            node.server = Some("::1".into());
            ConfigValidator::validate_protocol(&node).unwrap();
        }
    }

    #[cfg(not(feature = "ip-tunnel"))]
    #[test]
    fn connect_ip_requires_tunnelling_even_with_valid_masque_parameters() {
        let mut node: OutboundConfig = nextjson::from_str(
            r#"{"type":"masque","tag":"edge","server":"proxy.example","port":443}"#,
        )
        .unwrap();
        ConfigValidator::validate_protocol(&node).unwrap();
        node.outbound_type = OutboundType::ConnectIp;
        let error = ConfigValidator::validate_protocol(&node).unwrap_err();
        assert!(error.to_string().contains("--features ip-tunnel"));
        node.outbound_type = OutboundType::Tsubasa;
        let error = ConfigValidator::validate_protocol(&node).unwrap_err();
        assert!(error.to_string().contains("--features ip-tunnel"));
    }

    #[test]
    fn json_proxy_groups_reject_partial_or_malformed_lists() {
        for extra in [
            r#""outbounds":["DIRECT",false]"#,
            r#""outbounds":["DIRECT"],"use":[123]"#,
            r#""outbounds":["DIRECT"],"use":"[broken""#,
        ] {
            let config: Config = nextjson::from_str(&format!(
                r#"{{"inbounds":[{{"type":"mixed","tag":"in","port":7890}}],
                   "outbounds":[{{"type":"direct","tag":"DIRECT"}},{{"type":"selector","tag":"A",{extra}}}]}}"#
            ))
            .unwrap();
            assert!(
                ConfigValidator::validate_with_providers(&config, &[]).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn rejects_cycles_in_proxy_group_membership() {
        let config: Config = nextjson::from_str(
            r#"{
                "inbounds":[{"type":"mixed","tag":"local","listen":"127.0.0.1","port":7890}],
                "outbounds":[
                    {"type":"direct","tag":"DIRECT"},
                    {"type":"selector","tag":"A","outbounds":["B"]},
                    {"type":"selector","tag":"B","outbounds":["A"]}
                ]
            }"#,
        )
        .unwrap();
        let error = ConfigValidator::validate_with_providers(&config, &[]).unwrap_err();
        assert!(error.to_string().contains("group cycle"), "{error}");
    }

    #[test]
    fn rejects_unusable_fake_ip_ranges_before_tun_startup() {
        for range in ["198.18.0.0/15", "198.18.0.0/25", "fd00::/64"] {
            let dns = DnsConfig {
                fake_ip_range: range.into(),
                ..DnsConfig::default()
            };
            let error = ConfigValidator::validate_dns(&dns).unwrap_err().to_string();
            assert!(error.contains(range), "{error}");
        }
    }

    #[test]
    fn malformed_dns_upstreams_are_rejected_before_startup() {
        for server in [
            "",
            "garbage server",
            "udp://127.0.0.1:0",
            "ftp://dns.test",
            "https://dns.test:65536/dns-query?token=private-token",
            "https://[2001:db8::1]/private-token#bad..name",
        ] {
            for field in [
                "nameservers",
                "fallback",
                "default-nameserver",
                "nameserver-policy",
            ] {
                let mut dns = DnsConfig::default();
                match field {
                    "nameservers" => dns.nameservers = vec![server.into()],
                    "fallback" => dns.fallback = vec![server.into()],
                    "default-nameserver" => dns.default_nameserver = vec![server.into()],
                    _ => {
                        dns.nameserver_policy
                            .insert("+.private.test".into(), vec![server.into()]);
                    }
                }
                let error = ConfigValidator::validate_dns(&dns).unwrap_err().to_string();
                assert!(error.contains(field), "{field}, {server}: {error}");
                assert!(!error.contains("private-token"));
            }
        }
    }

    #[test]
    fn invalid_hosts_and_fake_ip_exceptions_fail_before_installation() {
        for (host, ip) in [("*", "::1"), ("bad..test", "::1"), ("a.test", "b.test")] {
            let dns = DnsConfig {
                hosts: [(host.into(), ip.into())].into(),
                ..Default::default()
            };
            assert!(ConfigValidator::validate_dns(&dns).is_err());
        }
        let dns = DnsConfig {
            fake_ip_filter: vec!["time.*..test".into()],
            ..Default::default()
        };
        assert!(ConfigValidator::validate_dns(&dns).is_err());
    }

    #[test]
    fn dns_policy_and_bootstrap_syntax_are_validated() {
        for pattern in [
            "*",
            "bad..test",
            "+.",
            "a.test,",
            "a.test, A.TEST.",
            "+.a.test, *.a.test",
            "rule-set: ",
            "geosite:",
            "rule-set:x,rule-set: x",
            "unknown:cn",
        ] {
            let mut dns = DnsConfig::default();
            dns.nameserver_policy
                .insert(pattern.into(), vec!["127.0.0.1".into()]);
            assert!(ConfigValidator::validate_dns(&dns).is_err(), "{pattern}");
        }
        let dns = DnsConfig {
            default_nameserver: vec!["https://dns.test/dns-query".into()],
            ..DnsConfig::default()
        };
        assert!(
            ConfigValidator::validate_dns(&dns)
                .unwrap_err()
                .to_string()
                .contains("IP literal")
        );

        let mut dns = DnsConfig::default();
        dns.fallback_filter.domain = vec!["bad..test".into()];
        assert!(
            ConfigValidator::validate_dns(&dns)
                .unwrap_err()
                .to_string()
                .contains("fallback-filter.domain")
        );
        dns.fallback_filter.domain =
            vec!["*".into(), "time.*.test".into(), "+.private.test".into()];
        ConfigValidator::validate_dns(&dns).unwrap();
    }

    #[test]
    fn test_valid_config() {
        let config = Config {
            inbounds: vec![InboundConfig {
                inbound_type: InboundType::Http,
                tag: "http-in".to_string(),
                listen: "127.0.0.1".to_string(),
                port: 7890,
                options: Default::default(),
            }],
            outbounds: vec![
                OutboundConfig {
                    outbound_type: OutboundType::Direct,
                    tag: "direct".to_string(),
                    server: None,
                    port: None,
                    options: Default::default(),
                },
                OutboundConfig {
                    outbound_type: OutboundType::Socks5,
                    tag: "proxy".to_string(),
                    server: Some("127.0.0.1".to_string()),
                    port: Some(1080),
                    options: Default::default(),
                },
            ],
            rules: vec![RuleConfig {
                rule_type: RuleType::Match,
                payload: "".to_string(),
                outbound: "direct".to_string(),
                process_name: None,
                ..RuleConfig::default()
            }],
            ..Config::default()
        };

        assert!(ConfigValidator::validate(&config).is_ok());
    }

    /// Inbound types without a listener must be rejected at validation time
    /// rather than accepted and skipped at startup. Linux and Android provide
    /// real TCP listeners for REDIRECT and TPROXY.
    #[test]
    fn validates_transparent_and_listenerless_inbound_types() {
        for inbound_type in [InboundType::Redir, InboundType::Tproxy, InboundType::Tun] {
            let config = Config {
                general: GeneralConfig::default(),
                dns: DnsConfig::default(),
                inbounds: vec![InboundConfig {
                    inbound_type,
                    tag: "in".to_string(),
                    listen: "127.0.0.1".to_string(),
                    port: 7890,
                    options: Default::default(),
                }],
                outbounds: vec![OutboundConfig {
                    outbound_type: OutboundType::Direct,
                    tag: "direct".to_string(),
                    server: None,
                    port: None,
                    options: Default::default(),
                }],
                ..Config::default()
            };

            let result = ConfigValidator::validate(&config);
            match inbound_type {
                InboundType::Tun => {
                    let error = result.expect_err("TUN remains platform-owned").to_string();
                    assert!(error.contains("TUN"), "unexpected error: {error}");
                }
                InboundType::Redir | InboundType::Tproxy => {
                    #[cfg(any(target_os = "android", target_os = "linux"))]
                    assert!(result.is_ok(), "transparent inbound rejected: {result:?}");
                    #[cfg(not(any(target_os = "android", target_os = "linux")))]
                    {
                        let error = result
                            .expect_err("transparent inbound needs Linux")
                            .to_string();
                        assert!(
                            error.contains("Linux or Android"),
                            "unexpected error: {error}"
                        );
                    }
                }
                InboundType::Http
                | InboundType::Socks5
                | InboundType::Mixed
                | InboundType::Trojan
                | InboundType::Vless
                | InboundType::GostRelay
                | InboundType::Shadowsocks
                | InboundType::Snell
                | InboundType::Mitm => unreachable!(),
            }
        }
    }

    #[test]
    fn test_invalid_config_no_inbound() {
        let config = Config {
            general: GeneralConfig::default(),
            dns: DnsConfig::default(),
            inbounds: vec![],
            outbounds: vec![OutboundConfig {
                outbound_type: OutboundType::Direct,
                tag: "direct".to_string(),
                server: None,
                port: None,
                options: Default::default(),
            }],
            ..Config::default()
        };

        assert!(ConfigValidator::validate(&config).is_err());
    }

    #[test]
    fn test_invalid_config_no_direct_outbound() {
        let config = Config {
            general: GeneralConfig::default(),
            dns: DnsConfig::default(),
            inbounds: vec![InboundConfig {
                inbound_type: InboundType::Http,
                tag: "http-in".to_string(),
                listen: "127.0.0.1".to_string(),
                port: 7890,
                options: Default::default(),
            }],
            outbounds: vec![OutboundConfig {
                outbound_type: OutboundType::Socks5,
                tag: "proxy".to_string(),
                server: Some("127.0.0.1".to_string()),
                port: Some(1080),
                options: Default::default(),
            }],
            ..Config::default()
        };

        assert!(ConfigValidator::validate(&config).is_err());
    }

    /// A protocol whose cargo feature this build disabled must be rejected at
    /// validation time with a message naming the feature — fail closed, never
    /// a silent fallback to a direct connection.
    #[test]
    fn feature_gated_outbounds_fail_closed() {
        for (outbound_type, feature) in [
            (OutboundType::Wireguard, "wireguard"),
            (OutboundType::Tuic, "tuic"),
            (OutboundType::Hysteria2, "hysteria2"),
            (OutboundType::Hysteria, "hysteria"),
        ] {
            let mut config = Config {
                general: GeneralConfig::default(),
                dns: DnsConfig::default(),
                inbounds: vec![InboundConfig {
                    inbound_type: InboundType::Http,
                    tag: "http-in".to_string(),
                    listen: "127.0.0.1".to_string(),
                    port: 7890,
                    options: Default::default(),
                }],
                outbounds: vec![
                    OutboundConfig {
                        outbound_type: OutboundType::Direct,
                        tag: "direct".to_string(),
                        server: None,
                        port: None,
                        options: Default::default(),
                    },
                    OutboundConfig {
                        outbound_type,
                        tag: "proxy".to_string(),
                        server: Some("example.com".to_string()),
                        port: Some(443),
                        options: Default::default(),
                    },
                ],
                ..Config::default()
            };

            match outbound_type.disabled_feature() {
                Some(missing) => {
                    assert_eq!(missing, feature);
                    let error = ConfigValidator::validate(&config)
                        .expect_err("a disabled protocol must be rejected")
                        .to_string();
                    assert!(
                        error.contains(feature),
                        "error must name the missing feature: {error}"
                    );
                }
                None => {
                    assert!(ConfigValidator::validate(&config).is_err());
                    let options = &mut config.outbounds[1].options;
                    if outbound_type == OutboundType::Wireguard {
                        for (key, value) in [("private-key", 1), ("public-key", 2)] {
                            options.insert(
                                key.into(),
                                nextjson::Value::String(
                                    courierust::courierust_crypto::base64::encode(&[value; 32]),
                                ),
                            );
                        }
                    } else {
                        options.insert("password".into(), nextjson::Value::from("test-pass"));
                        if outbound_type == OutboundType::Tuic {
                            options.insert(
                                "uuid".into(),
                                nextjson::Value::from("f8a3a191-6215-459d-9220-670f062f39a0"),
                            );
                        }
                    }
                    ConfigValidator::validate(&config).expect("valid feature configuration");
                    if outbound_type == OutboundType::Tuic {
                        for (name, valid) in [
                            ("new_reno", true),
                            ("new-reno", true),
                            ("newreno", true),
                            ("bbr", false),
                            ("cubic", false),
                        ] {
                            config.outbounds[1].options.insert(
                                "congestion-controller".into(),
                                nextjson::Value::from(name),
                            );
                            assert_eq!(ConfigValidator::validate(&config).is_ok(), valid, "{name}");
                        }
                        config.outbounds[1].options.remove("congestion-controller");
                    }
                    if outbound_type != OutboundType::Wireguard {
                        config.outbounds[1]
                            .options
                            .insert("skip-cert-verify".into(), nextjson::Value::from("false"));
                        assert!(ConfigValidator::validate(&config).is_err());
                    }
                }
            }
        }
    }
}
