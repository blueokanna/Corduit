pub(super) mod anytls_options;
mod capabilities;
pub(super) mod chain_options;
pub use capabilities::{EndpointCapabilities, EndpointDirection, UdpDelivery};
mod controller;
mod fields;
pub(super) mod group_options;
mod icon;
pub(super) mod sudoku_options;
pub use icon::{IconMetadata, MaterialIcon, MaterialSymbolFamily};
pub(super) mod listener_options;
pub(super) mod masque_options;
#[cfg(any(feature = "tailscale", feature = "easytier"))]
pub(super) mod mesh_options;
mod node_fields;
pub(super) mod proxy_options;
#[cfg(feature = "quic")]
pub(super) mod quic_options;
pub(super) mod rule_compiler;
pub(super) mod shadowsocks_options;
#[cfg(feature = "shadowtls")]
pub(super) mod shadowtls_options;
pub(super) mod snell_options;
pub(super) mod ssh_options;
pub(super) mod ssr_options;
pub(super) mod transport;
pub(super) mod v2ray_options;
#[cfg(feature = "ip-tunnel")]
pub(super) mod vpn_options;
pub use controller::ExternalControllerConfig;
mod import;
pub(crate) mod inspection;
pub mod subscriptions;
use crate::dns::engine_resolver::{
    default_max_ttl_cap, default_negative_ttl_cap, default_query_budget_ms,
    default_stale_window_secs,
};
pub(crate) mod sniffer;
mod tun;
pub use sniffer::{SniffProtocol, SniffProtocols, SnifferSettings};
pub mod validator;
mod wire;
pub use crate::tun_config::FakeIpFilterMode;
pub use tun::TunSettings;

pub(super) use import::provider_candidates;
pub use import::{
    ImportReport, ImportedConfig, ModuleImportOptions, ModuleRepair, ProfileEdits,
    SystemProxyEdits, SystemProxyExceptions, import_config_json, parse_clash_rule, presets,
};
pub(crate) use import::{codec, provider_nodes, split_ffi_profile};
pub(super) use node_fields::validate_node_options;

use nextjson::{NsonDeserialize, NsonSerialize};
use std::collections::HashMap;

/// Main configuration structure
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize, Default)]
pub struct Config {
    /// General settings
    #[njson(default)]
    pub general: GeneralConfig,

    /// DNS configuration
    #[njson(default)]
    pub dns: DnsConfig,

    /// Inbound configurations
    #[njson(default)]
    pub inbounds: Vec<InboundConfig>,

    /// Outbound configurations
    #[njson(default)]
    pub outbounds: Vec<OutboundConfig>,

    /// Routing rules
    #[njson(default)]
    pub rules: Vec<RuleConfig>,

    /// Named, ordered routing tables. SUB-RULE stores the table name in its
    /// target and a single guard in its child list.
    #[njson(default, alias = "sub-rules", with = "crate::common::json_map")]
    pub sub_rules: HashMap<String, Vec<RuleConfig>>,
    /// Named hexadecimal WebAssembly predicates shared by all routing tables.
    #[njson(default, alias = "wasm-scripts", with = "crate::common::json_map")]
    pub wasm_scripts: HashMap<String, String>,
}

impl Config {
    /// Validate a standalone configuration without inheriting process providers.
    /// Use [`ImportedConfig::validate`] to check a profile with subscriptions.
    pub fn validate(&self) -> crate::engine::error::Result<()> {
        crate::engine::config::validator::ConfigValidator::validate(self)
    }

    /// Create a new config with validation
    pub fn new_validated(
        general: GeneralConfig,
        dns: DnsConfig,
        inbounds: Vec<InboundConfig>,
        outbounds: Vec<OutboundConfig>,
        rules: Vec<RuleConfig>,
    ) -> crate::engine::error::Result<Self> {
        let config = Self {
            general,
            dns,
            inbounds,
            outbounds,
            rules,
            sub_rules: HashMap::new(),
            wasm_scripts: HashMap::new(),
        };
        config.validate()?;
        Ok(config)
    }
}

/// General configuration
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct GeneralConfig {
    /// Absent settings preserve automatic, rule-driven observation.
    #[njson(default)]
    pub sniffer: Option<SnifferSettings>,
    #[njson(default)]
    pub tun: TunSettings,

    /// Listening port for SOCKS5 proxy.
    ///
    /// Read by the TUN startup path to decide which local inbound captured
    /// traffic is handed to.
    pub socks_port: Option<u16>,

    /// Listening port for mixed proxy.
    pub mixed_port: Option<u16>,

    /// Authentication settings
    pub authentication: Option<Vec<AuthenticationConfig>>,

    /// Allow LAN access
    #[njson(default)]
    pub allow_lan: bool,

    /// Address an inbound falls back to when no inbound declares its own listen
    /// address.
    #[njson(default = "default_bind_address")]
    pub bind_address: String,

    /// Mode: Rule, Global, Direct
    #[njson(default)]
    pub mode: Mode,

    /// Log level
    #[njson(default)]
    pub log_level: LogLevel,

    /// IPv6 support
    #[njson(default)]
    pub ipv6: bool,

    /// Try a name's addresses concurrently instead of one after another.
    ///
    /// A name often has several addresses and only some of them work; dialling
    /// them in order makes the client wait out every dead one. Racing them costs
    /// extra sockets and succeeds as soon as *any* address answers.
    #[njson(default)]
    pub tcp_concurrent: bool,

    /// Close TCP relays after this many seconds without payload progress.
    #[njson(
        default = "default_tcp_idle_timeout_secs",
        alias = "tcp-idle-timeout-secs"
    )]
    pub tcp_idle_timeout_secs: u32,

    /// Close UDP sessions that use the general inactivity budget after this many seconds.
    #[njson(
        default = "default_udp_idle_timeout_secs",
        alias = "udp-idle-timeout-secs"
    )]
    pub udp_idle_timeout_secs: u32,

    /// External controller settings
    pub external_controller: Option<String>,

    /// External UI
    pub external_ui: Option<String>,

    /// Secret for external controller
    pub secret: Option<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            sniffer: None,
            tun: TunSettings::default(),
            socks_port: None,
            mixed_port: None,
            authentication: None,
            allow_lan: false,
            bind_address: default_bind_address(),
            mode: Mode::default(),
            log_level: LogLevel::default(),
            ipv6: false,
            tcp_concurrent: false,
            tcp_idle_timeout_secs: default_tcp_idle_timeout_secs(),
            udp_idle_timeout_secs: default_udp_idle_timeout_secs(),
            external_controller: None,
            external_ui: None,
            secret: None,
        }
    }
}

pub(crate) fn default_tcp_idle_timeout_secs() -> u32 {
    crate::common::stream::RELAY_IDLE_TIMEOUT.as_secs() as u32
}

pub(crate) const fn default_udp_idle_timeout_secs() -> u32 {
    90
}

/// When an answer is suspect enough to re-resolve through the fallback set.
///
/// The reason a fallback set exists at all is poisoning: a tampered answer
/// usually shows up either as an address that has no business being handed out
/// (a private or reserved one), or as a domain the operator already knows is a
/// target. These are the three ways to say "do not trust this answer".
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(rename_all = "kebab-case")]
pub struct FallbackFilterConfig {
    /// Treat an answer that resolves into the domestic country as suspect.
    #[njson(default = "default_enabled_true")]
    pub geoip: bool,

    /// Which country the primary resolvers are assumed to sit inside.
    #[njson(default = "default_geoip_code", alias = "geoip_code")]
    pub geoip_code: String,

    /// Networks that make an answer suspect, e.g. `127.0.0.0/8`.
    #[njson(default)]
    pub ipcidr: Vec<String>,

    /// Domains that always go through the fallback set.
    #[njson(default)]
    pub domain: Vec<String>,
}

impl Default for FallbackFilterConfig {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: default_geoip_code(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
        }
    }
}

fn default_geoip_code() -> String {
    "CN".to_string()
}

fn default_enabled_true() -> bool {
    true
}

fn default_fake_ip_range() -> String {
    // The host-address spelling (`198.18.0.1/16` rather than `198.18.0.0/16`),
    // which is what profiles carry. The pool is derived from the network address
    // either way, so both describe the same range — but echoing the range the
    // profile named leaves one less difference to reconcile during a config
    // round-trip.
    "198.18.0.1/16".to_string()
}

fn default_fake_ip_ttl() -> u32 {
    10
}

fn default_dns_cache_size() -> usize {
    4096
}

/// DNS configuration.
///
/// Keys are kebab-case, the spelling every profile in the wild uses, with the
/// underscore spelling accepted as an alias so profiles written against earlier
/// versions of this engine keep working.
///
/// Every field here is read by something. That is a deliberate constraint: a
/// DNS setting that parses and is then ignored is worse than one that is
/// rejected, because the operator has no way to tell the difference and will
/// debug the wrong layer.
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(rename_all = "kebab-case")]
pub struct DnsConfig {
    /// Enable the DNS section.
    #[njson(default)]
    pub enable: bool,

    /// Allow AAAA lookups. The address family of the DNS server is independent.
    #[njson(default = "default_enabled_true")]
    pub ipv6: bool,

    /// Address the client-facing DNS server listens on.
    #[njson(default = "default_dns_listen")]
    pub listen: String,

    /// Upstream resolvers, tried in order.
    #[njson(default = "default_dns_nameservers")]
    pub nameservers: Vec<String>,

    /// Resolvers used for an answer the filter rejects; see
    /// [`FallbackFilterConfig`].
    ///
    /// Empty by default, and deliberately not seeded the way `nameservers` is.
    /// A fallback list is what arms the bogus-address signal, so seeding it
    /// would re-resolve every answer that happens to be private or reserved —
    /// including a proxy node that legitimately lives at a LAN address. An
    /// operator who wants that behaviour names the servers; a default must not
    /// decide it for them.
    #[njson(default)]
    pub fallback: Vec<String>,

    /// Resolvers used only to resolve a resolver's own hostname.
    ///
    /// A `doh://` or `dot://` upstream is a hostname, and resolving that
    /// hostname through the very server it names is circular. This set breaks
    /// the loop. When it is empty, the plain-address upstreams from
    /// `nameservers` are used; when there are none of those either, the system
    /// resolver is the last resort.
    #[njson(default, alias = "default_nameserver")]
    pub default_nameserver: Vec<String>,

    /// Upstreams for node addresses, independent of payload lookups.
    #[njson(default, alias = "proxy_server_nameserver")]
    pub proxy_server_nameserver: Vec<String>,
    #[njson(default, alias = "proxy_server_nameserver_policy")]
    #[njson(with = "crate::common::json_map")]
    pub proxy_server_nameserver_policy: HashMap<String, Vec<String>>,
    /// Static addresses scoped to proxy handshakes. Never served to DNS clients.
    #[njson(
        default,
        alias = "proxy_server_hosts",
        with = "crate::common::json_map"
    )]
    pub proxy_server_hosts: HashMap<String, String>,
    /// Upstreams used only after a DIRECT decision.
    #[njson(default, alias = "direct_nameserver")]
    pub direct_nameserver: Vec<String>,
    #[njson(default, alias = "direct_nameserver_follow_policy")]
    pub direct_nameserver_follow_policy: bool,

    /// Resolution mode.
    #[njson(default, alias = "enhanced_mode")]
    pub enhanced_mode: DnsMode,

    /// Per-suffix resolver overrides (`nameserver-policy`): keys like
    /// `+.example.com`, values are upstream server strings. Applies to the
    /// engine's own outbound server names (node domains).
    #[njson(default, alias = "nameserver_policy")]
    #[njson(with = "crate::common::json_map")]
    pub nameserver_policy: std::collections::HashMap<String, Vec<String>>,

    /// When to re-resolve through `fallback`.
    #[njson(default, alias = "fallback_filter")]
    pub fallback_filter: FallbackFilterConfig,

    /// Address pool handed out in fake-IP mode, in CIDR form.
    #[njson(default = "default_fake_ip_range", alias = "fake_ip_range")]
    pub fake_ip_range: String,

    /// Domain selectors interpreted according to `fake_ip_filter_mode`.
    #[njson(default, alias = "fake_ip_filter")]
    pub fake_ip_filter: Vec<String>,
    #[njson(default, alias = "fake_ip_filter_mode")]
    pub fake_ip_filter_mode: FakeIpFilterMode,
    /// Whole-host globs which bypass synthesis even under a whitelist.
    #[njson(default, alias = "always_real_ip")]
    pub always_real_ip: Vec<String>,

    /// TTL handed to the client for a fake address, in seconds.
    ///
    /// The mapping behind a fake address lives only in this process, so this
    /// bounds how long a client can keep dialling an address that may no longer
    /// be mapped. Ten seconds is short on purpose: a longer TTL widens exactly
    /// that window, and nothing is gained by widening it.
    #[njson(default = "default_fake_ip_ttl", alias = "fake_ip_ttl")]
    pub fake_ip_ttl: u32,

    /// Static host entries. Each value is an IP or an ordered comma-separated list.
    #[njson(default)]
    #[njson(with = "crate::common::json_map")]
    pub hosts: std::collections::HashMap<String, String>,

    /// Exact local DNS aliases. Each target is resolved under its own policy.
    #[njson(default, with = "crate::common::json_map")]
    pub aliases: HashMap<String, String>,

    /// Whether `hosts` is consulted at all.
    #[njson(default = "default_enabled_true", alias = "use_hosts")]
    pub use_hosts: bool,

    /// Send a matching static host address as the final proxy destination.
    /// This never invokes a resolver or changes the domain used for routing.
    #[njson(default, alias = "use_local_host_item_for_proxy")]
    pub use_local_host_item_for_proxy: bool,

    /// Route DNS transport connections through the active outbound mode.
    #[njson(default, alias = "encrypted_dns_follow_outbound_mode")]
    pub encrypted_dns_follow_outbound_mode: bool,
    /// Query all encrypted default endpoints within one shared deadline.
    #[njson(default, alias = "concurrent_encrypted_dns")]
    pub concurrent_encrypted_dns: bool,

    /// Entries the resolver's forward cache may hold.
    #[njson(default = "default_dns_cache_size", alias = "cache_size")]
    pub cache_size: usize,
    #[njson(default = "default_query_budget_ms", alias = "query_budget_ms")]
    pub query_budget_ms: u64,
    #[njson(default = "default_max_ttl_cap", alias = "max_ttl_cap")]
    pub max_ttl_cap: u32,
    #[njson(default = "default_negative_ttl_cap", alias = "negative_ttl_cap")]
    pub negative_ttl_cap: u32,
    #[njson(default = "default_stale_window_secs", alias = "stale_window_secs")]
    pub stale_window_secs: u32,
    /// Validate forwarded answers locally, including cached data.
    #[njson(default)]
    pub dnssec: bool,
    #[njson(default, alias = "dnssec_trust_anchors")]
    pub dnssec_trust_anchors: Option<Vec<crate::dns::DnssecTrustAnchor>>,
    #[njson(default)]
    pub persist: Option<crate::dns::DnsPersistence>,
}

impl DnsConfig {
    pub(in crate::engine) fn policy_selectors(&self) -> impl Iterator<Item = &str> {
        self.nameserver_policy
            .keys()
            .chain(self.proxy_server_nameserver_policy.keys())
            .flat_map(|key| key.split(','))
            .map(str::trim)
    }

    /// The resolver's view of this section.
    ///
    /// Built here rather than in the resolver so the dependency runs one way:
    /// the engine knows about DNS, DNS does not know about engine config.
    pub fn resolver_settings(&self) -> crate::dns::engine_resolver::EngineDnsSettings {
        let mut hosts = HashMap::new();
        let mut host_lists = HashMap::new();
        for (name, addresses) in self.active_hosts() {
            if let [ip] = addresses.as_slice() {
                hosts.insert(name.to_owned(), *ip);
            } else {
                host_lists.insert(name.to_owned(), addresses);
            }
        }
        crate::dns::engine_resolver::EngineDnsSettings {
            ipv6: self.ipv6,
            nameservers: self.nameservers.clone(),
            fallback: self.fallback.clone(),
            default_nameserver: self.default_nameserver.clone(),
            proxy_servers: self.proxy_server_nameserver.clone(),
            proxy_policy: self.proxy_server_nameserver_policy.clone(),
            proxy_hosts: self
                .proxy_server_hosts
                .iter()
                .filter(|_| self.use_hosts)
                .filter_map(|(name, value)| Some((name.clone(), value.trim().parse().ok()?)))
                .collect(),
            direct_servers: self.direct_nameserver.clone(),
            direct_follow_policy: self.direct_nameserver_follow_policy,
            use_local_host_item_for_proxy: self.use_local_host_item_for_proxy && self.use_hosts,
            follow_outbound: self.encrypted_dns_follow_outbound_mode,
            concurrent_encrypted_dns: self.concurrent_encrypted_dns,
            policy: self.nameserver_policy.clone(),
            hosts,
            host_lists,
            aliases: self.aliases.clone(),
            cache_size: self.cache_size,
            query_budget_ms: self.query_budget_ms,
            max_ttl_cap: self.max_ttl_cap,
            negative_ttl_cap: self.negative_ttl_cap,
            stale_window_secs: self.stale_window_secs,
            dnssec: self.dnssec,
            dnssec_trust_anchors: self.dnssec_trust_anchors.clone(),
            persist: self.persist.clone(),
            geoip: self.fallback_filter.geoip,
            geoip_code: self.fallback_filter.geoip_code.clone(),
            fallback_ipcidr: self.fallback_filter.ipcidr.clone(),
            fallback_domain: self.fallback_filter.domain.clone(),
        }
    }

    /// The fake-IP pool as a network, when it parses.
    ///
    /// Returns `Err` with the offending text so validation can name it rather
    /// than silently falling back to a default pool the operator never asked
    /// for.
    pub fn fake_ip_network(&self) -> std::result::Result<ipnet::IpNet, String> {
        self.fake_ip_range
            .trim()
            .parse::<ipnet::IpNet>()
            .map_err(|error| format!("invalid fake-ip-range '{}': {error}", self.fake_ip_range))
    }

    pub(super) fn host_addresses(value: &str) -> Option<Vec<std::net::IpAddr>> {
        let mut addrs = Vec::new();
        for (i, item) in value.split(',').enumerate() {
            if i >= 128 {
                return None;
            }
            let address = item.trim().parse().ok()?;
            if !addrs.contains(&address) {
                addrs.push(address);
            }
        }
        Some(addrs)
    }

    pub(crate) fn active_hosts(&self) -> impl Iterator<Item = (&str, Vec<std::net::IpAddr>)> {
        self.hosts
            .iter()
            .filter(|_| self.use_hosts)
            .filter_map(|(name, value)| Some((name.as_str(), Self::host_addresses(value)?)))
    }

    /// Look up an exact configuration key. Runtime wildcard matching uses RecurseX.
    pub fn host_entry(&self, name: &str) -> Option<&str> {
        if !self.use_hosts {
            return None;
        }
        let wanted = name.trim_end_matches('.');
        self.hosts
            .iter()
            .find(|(host, _)| host.trim_end_matches('.').eq_ignore_ascii_case(wanted))
            .map(|(_, address)| address.as_str())
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            ipv6: true,
            listen: default_dns_listen(),
            nameservers: default_dns_nameservers(),
            fallback: Vec::new(),
            default_nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            proxy_server_nameserver_policy: HashMap::new(),
            proxy_server_hosts: HashMap::new(),
            direct_nameserver: Vec::new(),
            direct_nameserver_follow_policy: false,
            enhanced_mode: DnsMode::default(),
            nameserver_policy: std::collections::HashMap::new(),
            fallback_filter: FallbackFilterConfig::default(),
            fake_ip_range: default_fake_ip_range(),
            fake_ip_filter: Vec::new(),
            fake_ip_filter_mode: FakeIpFilterMode::default(),
            always_real_ip: Vec::new(),
            fake_ip_ttl: default_fake_ip_ttl(),
            hosts: std::collections::HashMap::new(),
            aliases: HashMap::new(),
            use_hosts: true,
            use_local_host_item_for_proxy: false,
            encrypted_dns_follow_outbound_mode: false,
            concurrent_encrypted_dns: false,
            cache_size: default_dns_cache_size(),
            query_budget_ms: default_query_budget_ms(),
            max_ttl_cap: default_max_ttl_cap(),
            negative_ttl_cap: default_negative_ttl_cap(),
            stale_window_secs: default_stale_window_secs(),
            dnssec: false,
            dnssec_trust_anchors: None,
            persist: None,
        }
    }
}

/// Inbound configuration
#[derive(Debug, Clone, NsonDeserialize)]
#[njson(try_from = "crate::common::json_map::CheckedValue")]
pub struct InboundConfig {
    /// Inbound type
    #[njson(rename = "type")]
    pub inbound_type: InboundType,

    /// Tag for routing
    pub tag: String,

    /// Listening address
    #[njson(default = "default_bind_address")]
    pub listen: String,

    /// Listening port
    pub port: u16,

    /// Protocol-specific options
    #[njson(flatten)]
    pub options: HashMap<String, nextjson::Value>,
}

/// Outbound configuration
#[derive(Clone, PartialEq, NsonDeserialize)]
#[njson(try_from = "crate::common::json_map::CheckedValue")]
pub struct OutboundConfig {
    /// Outbound type
    #[njson(rename = "type")]
    pub outbound_type: OutboundType,

    /// Tag for routing
    pub tag: String,

    /// Server address
    pub server: Option<String>,

    /// Server port
    pub port: Option<u16>,

    /// Protocol-specific options
    #[njson(flatten)]
    pub options: HashMap<String, nextjson::Value>,
}

// Options contain session cookies, private keys, passwords and nested
// protocol credentials. Diagnostic output must never print their values.
impl std::fmt::Debug for OutboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundConfig")
            .field("outbound_type", &self.outbound_type)
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("option_count", &self.options.len())
            .finish()
    }
}

impl OutboundConfig {
    /// A rematch changes routing metadata without opening a socket. An
    /// omitted field preserves its previous value. An empty field clears it.
    pub(in crate::engine) fn rematch_targets(
        &self,
    ) -> crate::engine::error::Result<(Option<&str>, Option<&str>)> {
        use crate::engine::error::Error;
        let option = |key: &str| {
            self.options
                .get(key)
                .map(|value| {
                    value
                        .as_str()
                        .filter(|s| s.trim() == *s && !s.contains(char::is_control))
                        .ok_or_else(|| Error::config(format!("Invalid rematch field '{key}'")))
                })
                .transpose()
        };
        let name = option("target-rematch-name")?;
        let table = option("target-sub-rule")?;
        if (name.is_none() && table.is_none())
            || self.server.is_some()
            || self.port.is_some()
            || self.options.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "target-rematch-name" | "target-sub-rule" | "icon"
                )
            })
        {
            return Err(Error::config(
                "Rematch requires target-rematch-name or target-sub-rule and no transport options",
            ));
        }
        Ok((name, table))
    }

    /// Group lists may be JSON arrays or strings containing an encoded array.
    pub(crate) fn group_list(&self, key: &str) -> crate::engine::error::Result<Vec<String>> {
        let invalid = || {
            crate::engine::error::Error::config(format!(
                "Proxy group '{}' requires an array of strings for '{key}'",
                self.tag
            ))
        };
        match self.options.get(key) {
            None => Ok(Vec::new()),
            Some(nextjson::Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned).ok_or_else(invalid))
                .collect(),
            Some(nextjson::Value::String(encoded)) => {
                nextjson::from_str(encoded).map_err(|_| invalid())
            }
            Some(_) => Err(invalid()),
        }
    }
}

/// Routing rule configuration
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct RuleConfig {
    /// Rule type
    #[njson(rename = "type")]
    pub rule_type: RuleType,

    /// Payload (match pattern). Empty for the logical combinators, whose
    /// condition lives in [`RuleConfig::rules`].
    #[njson(default)]
    pub payload: String,

    /// Target outbound tag
    pub outbound: String,

    /// Process name (legacy single-purpose field kept for older profiles;
    /// `process-name` rules read their pattern from `payload`)
    #[njson(default)]
    pub process_name: Option<String>,

    /// `no-resolve` prevents this rule from starting a DNS lookup. A literal
    /// destination or addresses obtained earlier in this decision remain usable.
    #[njson(default)]
    pub no_resolve: bool,

    /// Also test the observed TLS SNI or HTTP authority on domain predicates.
    #[njson(default)]
    pub extended_matching: bool,

    /// Prioritize this rejection and check it before a TUN DNS reply or SYN-ACK.
    #[njson(default)]
    pub pre_matching: bool,

    /// Answer a visible URL rejection with a transparent GIF instead of an error.
    #[njson(default)]
    pub reject_tinygif: bool,

    /// Explicit REJECT-DROP (true) or REJECT-NO-DROP (false). When absent,
    /// ordinary rejections use the router's per-destination rate limit.
    #[njson(default)]
    pub reject_drop: Option<bool>,

    /// Child rules for `and` / `or` / `not`.
    ///
    /// Decoded on demand rather than typed as `Vec<RuleConfig>`: the derived
    /// schema constant of a type that contains itself is self-referential, and
    /// the compiler rejects that cycle outright. The router decodes one level
    /// at a time and checks the logical rule depth during compilation.
    #[njson(
        default,
        deserialize_with = "crate::common::json_map::deserialize_values"
    )]
    pub rules: Vec<nextjson::Value>,
}

/// Placeholder values for programmatic construction.
///
/// Every field that has no meaningful default is rejected by
/// [`config::validator`](crate::engine::config::validator) when it is left
/// empty, so a `Default` rule can never reach the router unnoticed.
impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            rule_type: RuleType::Domain,
            payload: String::new(),
            outbound: String::new(),
            process_name: None,
            no_resolve: false,
            extended_matching: false,
            pre_matching: false,
            reject_tinygif: false,
            reject_drop: None,
            rules: Vec::new(),
        }
    }
}

/// Authentication configuration
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct AuthenticationConfig {
    pub username: String,
    pub password: String,
}

/// Proxy mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl_config_enum!(Mode {
    Rule => "rule",
    Global => "global",
    Direct => "direct",
});

/// Log level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    #[default]
    Info,
    Warning,
    Error,
    Debug,
    Silent,
}

impl_config_enum!(LogLevel {
    Info => "info",
    Warning => "warning" | "warn",
    Error => "error",
    Debug => "debug",
    Silent => "silent",
});

/// DNS mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    Normal,
    FakeIp,
}

impl_config_enum!(DnsMode {
    Normal => "normal" | "redir-host" | "redir_host" | "redir",
    FakeIp => "fake-ip" | "fakeip" | "fake_ip",
});

impl_config_enum!(FakeIpFilterMode {
    Blacklist => "blacklist",
    Whitelist => "whitelist",
});

/// Inbound protocol types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundType {
    Http,
    Socks5,
    Mixed,
    Redir,
    Tproxy,
    Tun,
    Mitm,
    Trojan,
    Vless,
    GostRelay,
    Shadowsocks,
    Snell,
}

impl_config_enum!(InboundType {
    Http => "http",
    Socks5 => "socks5" | "socks",
    Mixed => "mixed",
    Redir => "redir",
    Tproxy => "tproxy",
    Tun => "tun",
    Mitm => "mitm" | "tls-mitm" | "tls_mitm" | "https-mitm" | "ssl-mitm",
    Trojan => "trojan",
    Vless => "vless",
    GostRelay => "gost-relay" | "gost",
    Shadowsocks => "shadowsocks" | "ss",
    Snell => "snell",
});

impl InboundType {
    /// Cargo feature required for this inbound type, if any.
    pub const fn disabled_feature(self) -> Option<&'static str> {
        match self {
            Self::Mitm if !cfg!(feature = "tls-mitm") => Some("tls-mitm"),
            _ => None,
        }
    }
}

/// Outbound protocol types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundType {
    Direct,
    Reject,
    Shadowsocks,
    ShadowsocksR,
    Snell,
    Vmess,
    Vless,
    Trojan,
    Wireguard,
    Tuic,
    Hysteria,
    Hysteria2,
    ShadowTls,
    Naive,
    GostRelay,
    AnyTls,
    Ssh,
    Mieru,
    Sudoku,
    OpenVpn,
    Tsubasa,
    ShadowQuic,
    Masque,
    ConnectIp,
    Ikev2,
    Sstp,
    AnyConnect,
    GlobalProtect,
    Tailscale,
    Easytier,
    Socks5,
    Socks4,
    Http,
    // Proxy group types
    Selector,
    Urltest,
    Fallback,
    Loadbalance,
    Relay,
    /// Restart rule evaluation with updated metadata before dialing.
    Rematch,
}

impl_config_enum!(OutboundType {
    Direct => "direct",
    Reject => "reject",
    Shadowsocks => "shadowsocks" | "ss",
    ShadowsocksR => "shadowsocksr" | "ssr",
    Snell => "snell",
    Vmess => "vmess",
    Vless => "vless",
    Trojan => "trojan",
    Wireguard => "wireguard",
    Tuic => "tuic",
    // `hysteria` is deliberately *not* an alias of `hysteria2`: the two are
    // different protocols, and a profile that says `hysteria` means v1.
    Hysteria => "hysteria" | "hysteria1" | "hy1",
    Hysteria2 => "hysteria2" | "hy2",
    ShadowTls => "shadowtls" | "shadow-tls",
    // `naive+https` is the spelling sing-box uses for the same client: the
    // tunnel is HTTPS-only, so the two names mean one thing here.
    Naive => "naive" | "naiveproxy" | "naive-proxy" | "naive+https",
    GostRelay => "gost-relay" | "gost",
    AnyTls => "anytls",
    Ssh => "ssh",
    Mieru => "mieru",
    Sudoku => "sudoku",
    OpenVpn => "openvpn",
    Tsubasa => "tsubasa",
    ShadowQuic => "shadowquic",
    Masque => "masque" | "connect-udp",
    ConnectIp => "connect-ip",
    Ikev2 => "ikev2" | "ike" | "ipsec" | "ipsec-ikev2",
    Sstp => "sstp",
    AnyConnect => "anyconnect" | "cstp",
    GlobalProtect => "globalprotect" | "global-protect" | "gpst" | "globalconnect",
    Tailscale => "tailscale" | "ts",
    Easytier => "easytier" | "et",
    Socks5 => "socks5" | "socks",
    // `socks4a` names the same outbound: the dialect is chosen per target
    // (`version` in the options pins it when a server needs the 4 form).
    Socks4 => "socks4" | "socks4a" | "socks4-a",
    Http => "http",
    Selector => "selector" | "select",
    Urltest => "url-test" | "urltest",
    Fallback => "fallback",
    Loadbalance => "load-balance" | "loadbalance",
    Relay => "relay",
    Rematch => "rematch",
});

impl OutboundType {
    pub(super) const fn validates_own_endpoint(self) -> bool {
        matches!(self, Self::Tailscale | Self::Easytier)
    }

    /// Whether this is a policy *over* outbounds rather than a way out of the
    /// machine.
    ///
    /// A group has no server and dials nothing of its own, so anything asking
    /// "is this a proxy?" has to ask this first — and the answer is one list,
    /// not one match per caller.
    pub const fn is_group(self) -> bool {
        matches!(
            self,
            Self::Selector | Self::Urltest | Self::Fallback | Self::Loadbalance | Self::Relay
        )
    }

    /// The cargo feature this build would have needed for the outbound to be
    /// constructible: `Some(feature)` when the protocol was **not** compiled
    /// in, `None` when it is available.
    ///
    /// Both config validation and the outbound factory consult this, so a
    /// config naming a disabled protocol fails closed with one actionable
    /// message instead of degrading to a direct connection.
    pub const fn disabled_feature(self) -> Option<&'static str> {
        match self {
            OutboundType::Wireguard if !cfg!(feature = "wireguard") => Some("wireguard"),
            OutboundType::ConnectIp
            | OutboundType::OpenVpn
            | OutboundType::Tsubasa
            | OutboundType::AnyConnect
            | OutboundType::GlobalProtect
                if !cfg!(feature = "ip-tunnel") =>
            {
                Some("ip-tunnel")
            }
            OutboundType::ShadowQuic if !cfg!(feature = "quic") => Some("quic"),
            OutboundType::Ikev2 if !cfg!(feature = "ikev2") => Some("ikev2"),
            OutboundType::Sstp if !cfg!(feature = "sstp") => Some("sstp"),
            OutboundType::Tailscale if !cfg!(feature = "tailscale") => Some("tailscale"),
            OutboundType::Easytier if !cfg!(feature = "easytier") => Some("easytier"),
            OutboundType::Tuic if !cfg!(feature = "tuic") => Some("tuic"),
            OutboundType::Hysteria if !cfg!(feature = "hysteria") => Some("hysteria"),
            OutboundType::Hysteria2 if !cfg!(feature = "hysteria2") => Some("hysteria2"),
            OutboundType::ShadowTls if !cfg!(feature = "shadowtls") => Some("shadowtls"),
            _ => None,
        }
    }
}

/// Error for a config that names a protocol this build disabled. `feature` is
/// the cargo feature that turns it on (see [`OutboundType::disabled_feature`]).
pub(crate) fn disabled_protocol_error(tag: &str, feature: &str) -> crate::engine::error::Error {
    crate::engine::error::Error::config(format!(
        "Outbound '{tag}' requires the `{feature}` cargo feature, which this build \
         disabled; rebuild with `--features {feature}`"
    ))
}

/// Rule types
///
/// Spelling follows the vocabulary the profiles this engine consumes are
/// written in; aliases accept the underscore form that hand-written configs and
/// proxy tools commonly use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    DomainWildcard,
    UrlRegex,
    UserAgent,
    HttpMethod,
    /// An inline, bounded WebAssembly predicate over connection metadata.
    Wasm,
    Script,
    Geoip,
    SrcGeoip,
    IpCidr,
    SrcIpCidr,
    IpSuffix,
    SrcIpSuffix,
    IpAsn,
    SrcIpAsn,
    SrcPort,
    DstPort,
    InPort,
    InType,
    InUser,
    InName,
    RematchName,
    Uid,
    ProcessPid,
    Dscp,
    ProcessName,
    ProcessPath,
    ProcessNameWildcard,
    ProcessPathWildcard,
    ProcessNameRegex,
    ProcessPathRegex,
    Network,
    /// Application protocol observed on a packet or visible HTTP exchange.
    Protocol,
    /// Form of the destination supplied by the client, before DNS or sniffing.
    HostnameType,
    RuleSet,
    /// Match the source against a provider declared with behavior `ipcidr`.
    SrcRuleSet,
    Geosite,
    /// A mode guard: matches the routing mode the engine is in.
    ///
    /// Some profile dialects express "direct" and "global" as *rules* guarded by
    /// this condition, because they have no native mode short-circuit; this engine
    /// has one, so the two arrive at the same behaviour from opposite directions.
    /// Recognising the condition is what lets such a profile load at all.
    ProxyMode,
    And,
    Or,
    Not,
    SubRule,
    Match,
}

impl_config_enum!(RuleType {
    Domain => "domain",
    DomainSuffix => "domain-suffix" | "domain_suffix",
    DomainKeyword => "domain-keyword" | "domain_keyword",
    DomainRegex => "domain-regex" | "domain_regex",
    DomainWildcard => "domain-wildcard" | "domain_wildcard",
    UrlRegex => "url-regex" | "url_regex",
    UserAgent => "user-agent" | "user_agent",
    HttpMethod => "http-method" | "http_method",
    Wasm => "wasm",
    Script => "script",
    Geoip => "geoip",
    SrcGeoip => "src-geoip" | "src_geoip",
    IpCidr => "ip-cidr" | "ip_cidr" | "ip-cidr6" | "ip_cidr6",
    SrcIpCidr => "src-ip-cidr" | "src_ip_cidr",
    IpSuffix => "ip-suffix" | "ip_suffix",
    SrcIpSuffix => "src-ip-suffix" | "src_ip_suffix",
    IpAsn => "ip-asn" | "ip_asn",
    SrcIpAsn => "src-ip-asn" | "src_ip_asn",
    SrcPort => "src-port" | "src_port",
    DstPort => "dst-port" | "dst_port",
    InPort => "in-port" | "in_port",
    InType => "in-type" | "in_type",
    InUser => "in-user" | "in_user",
    InName => "in-name" | "in_name",
    RematchName => "rematch-name" | "rematch_name",
    Uid => "uid",
    ProcessPid => "process-pid" | "process_pid",
    Dscp => "dscp",
    ProcessName => "process-name" | "process_name",
    ProcessPath => "process-path" | "process_path",
    ProcessNameWildcard => "process-name-wildcard" | "process_name_wildcard",
    ProcessPathWildcard => "process-path-wildcard" | "process_path_wildcard",
    ProcessNameRegex => "process-name-regex" | "process_name_regex",
    ProcessPathRegex => "process-path-regex" | "process_path_regex",
    Network => "network",
    Protocol => "protocol",
    HostnameType => "hostname-type" | "hostname_type",
    RuleSet => "rule-set" | "rule_set",
    SrcRuleSet => "src-rule-set" | "src_rule_set",
    Geosite => "geosite",
    ProxyMode => "proxy-mode" | "proxy_mode",
    And => "and",
    Or => "or",
    Not => "not",
    SubRule => "sub-rule" | "sub_rule",
    Match => "match",
});

fn default_bind_address() -> String {
    "127.0.0.1".to_string()
}

fn default_dns_nameservers() -> Vec<String> {
    vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]
}

fn default_dns_listen() -> String {
    "127.0.0.1:53".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_profile_limits_reach_resolver_settings() {
        let port = 5353;
        let profile = Config::import_yaml(&format!(
            r#"
mixed-port: 17890
dns:
  nameserver: ['127.0.0.1:{port}']
  query-budget-ms: 1250
  max_ttl_cap: 15
  negative-ttl-cap: 12
  stale-window-secs: 0
"#
        ))
        .unwrap();
        let settings = profile.config.dns.resolver_settings();
        assert_eq!(settings.query_budget_ms, 1250);
        assert_eq!(settings.max_ttl_cap, 15);
        assert_eq!(settings.negative_ttl_cap, 12);
        assert_eq!(settings.stale_window_secs, 0);
        for invalid in [
            "query-budget-ms: 0",
            "negative-ttl-cap: 301",
            "max-ttl-cap: 604801",
            "stale-window-secs: 259201",
            "cache-size: 65537",
            "max_ttl_cap: 20, max-ttl-cap: 25",
        ] {
            assert!(
                Config::import_yaml(&format!("mixed-port: 17890\ndns: {{{invalid}}}")).is_err()
            );
        }
    }

    #[test]
    fn json_dns_maps_preserve_distinct_names_and_reject_duplicate_entries() {
        let dns: DnsConfig =
            nextjson::from_str(r#"{"hosts":{"a.test":"192.0.2.1","\"a.test\"":"192.0.2.2"}}"#)
                .unwrap();
        assert_eq!(dns.hosts["a.test"], "192.0.2.1");
        assert_eq!(dns.hosts["\"a.test\""], "192.0.2.2");
        for input in [
            r#"{"hosts":{"a.test":"192.0.2.1","\u0061.test":"192.0.2.2"}}"#,
            r#"{"nameserver-policy":{"a.test":["1.1.1.1"],"a.test":["8.8.8.8"]}}"#,
        ] {
            assert!(nextjson::from_str::<DnsConfig>(input).is_err(), "{input}");
        }
    }

    #[test]
    fn json_child_rules_reject_duplicate_fields_before_compilation() {
        let rule = r#"{"type":"not","outbound":"A","rules":[{"type":"match","type":"domain","outbound":"A"}]}"#;
        assert!(nextjson::from_str::<RuleConfig>(rule).is_err());
    }

    /// The compatibility contract for the DNS section.
    ///
    /// Profiles write kebab-case, the Flutter layer builds snake_case, and both
    /// have to land on the same field. A one-sided rename here
    /// silently stops the app's DNS settings from applying at all, which is
    /// the failure this test exists to prevent.
    #[test]
    fn disabling_hosts_excludes_static_answers_from_both_resolvers() {
        let mut dns = DnsConfig::default();
        dns.hosts.insert("home.test".into(), "2001:db8::1".into());
        assert_eq!(dns.resolver_settings().hosts.len(), 1);
        dns.use_hosts = false;
        assert!(dns.host_entry("home.test").is_none());
        assert!(dns.resolver_settings().hosts.is_empty());
    }

    #[test]
    fn dns_keys_accept_both_spellings() {
        let kebab: DnsConfig = nextjson::from_str(
            r#"{"enable":true,"enhanced-mode":"fake-ip",
                "nameserver-policy":{"+.a.com":["1.1.1.1"]},
                "fake-ip-range":"198.19.0.0/16","cache-size":99,
                "default-nameserver":["223.5.5.5"],"use-hosts":false}"#,
        )
        .expect("kebab-case DNS config");

        let snake: DnsConfig = nextjson::from_str(
            r#"{"enable":true,"enhanced_mode":"fake-ip",
                "nameserver_policy":{"+.a.com":["1.1.1.1"]},
                "fake_ip_range":"198.19.0.0/16","cache_size":99,
                "default_nameserver":["223.5.5.5"],"use_hosts":false}"#,
        )
        .expect("snake_case DNS config");

        assert_eq!(kebab.enhanced_mode, snake.enhanced_mode);
        assert_eq!(kebab.nameserver_policy, snake.nameserver_policy);
        assert_eq!(kebab.use_hosts, snake.use_hosts);
        assert_eq!(kebab.cache_size, snake.cache_size);
        assert_eq!(kebab.default_nameserver, snake.default_nameserver);

        // Values, not just equality: a `default` that fired on both sides would
        // make the assertions above pass while nothing was parsed.
        assert_eq!(kebab.enhanced_mode, DnsMode::FakeIp);
        assert_eq!(kebab.fake_ip_range, "198.19.0.0/16");
        assert_eq!(kebab.cache_size, 99);
        assert!(!kebab.use_hosts);
        assert_eq!(kebab.nameserver_policy["+.a.com"], vec!["1.1.1.1"]);
    }

    /// The DNS-mode vocabulary, which three layers spell differently.
    ///
    /// mihomo writes `redir-host` and accepts `normal` for the same behaviour,
    /// this engine's own configs write `normal`, and a hand-edited file may
    /// write `redir`. All of them mean "answer with real addresses"; only the
    /// fake-IP family means otherwise. A value outside both families is a
    /// config mistake and is refused while the document is read — accepting it
    /// would leave a whole profile unable to start over one word.
    #[test]
    fn dns_mode_accepts_every_spelling_of_the_two_behaviours() {
        for spelling in ["normal", "redir-host", "redir_host", "redir"] {
            assert_eq!(
                DnsMode::parse(spelling),
                Some(DnsMode::Normal),
                "{spelling} means real answers"
            );
        }
        for spelling in ["fake-ip", "fakeip", "fake_ip"] {
            assert_eq!(
                DnsMode::parse(spelling),
                Some(DnsMode::FakeIp),
                "{spelling} means the fake pool"
            );
        }
        assert_eq!(DnsMode::parse("bogus"), None);
        assert_eq!(DnsMode::parse("redir-hosted"), None);

        // The spellings reach the config document too, not just the parser.
        let redir_host: DnsConfig =
            nextjson::from_str(r#"{"enable":true,"enhanced-mode":"redir-host"}"#)
                .expect("the redir-host spelling");
        assert_eq!(redir_host.enhanced_mode, DnsMode::Normal);
    }

    /// The mode guard reads from a profile, so the vocabulary is a compatibility
    /// surface: both spellings have to land on the same variant, and an unknown
    /// rule type must stay an error rather than become a rule that never fires.
    #[test]
    fn the_mode_guard_accepts_both_spellings() {
        for spelling in ["proxy-mode", "proxy_mode"] {
            let document =
                format!(r#"{{"type":"{spelling}","payload":"global","outbound":"PROXY"}}"#);
            let rule: RuleConfig = nextjson::from_str(&document).expect("the rule decodes");
            assert_eq!(rule.rule_type, RuleType::ProxyMode, "{spelling}");
            assert_eq!(rule.payload, "global");
            assert_eq!(rule.outbound, "PROXY");
        }

        assert_eq!(RuleType::ProxyMode.as_str(), "proxy-mode");
        assert_eq!(RuleType::parse("proxy-mode"), Some(RuleType::ProxyMode));
        assert_eq!(RuleType::parse("proxy_mode"), Some(RuleType::ProxyMode));
        assert!(
            nextjson::from_str::<RuleConfig>(
                r#"{"type":"unknown-mode","payload":"global","outbound":"X"}"#
            )
            .is_err()
        );
    }

    /// A field the caller never mentions keeps the engine default instead of
    /// being flattened to the zero value.
    ///
    /// `fallback` is the exception that proves the rule: it stays empty, because
    /// a fallback list arms the bogus-address signal and a default must not arm
    /// it for a profile whose proxy node sits on a private address.
    #[test]
    fn absent_dns_keys_keep_their_defaults() {
        let partial: DnsConfig =
            nextjson::from_str(r#"{"enable":true}"#).expect("minimal DNS config");
        let default = DnsConfig::default();
        assert_eq!(partial.nameservers, default.nameservers);
        assert_eq!(partial.nameservers, vec!["8.8.8.8", "1.1.1.1"]);
        assert_eq!(partial.fake_ip_range, default.fake_ip_range);
        assert_eq!(partial.fake_ip_range, "198.18.0.1/16");
        assert_eq!(partial.cache_size, default.cache_size);
        assert!(partial.use_hosts);

        assert!(partial.fallback.is_empty());
        assert_eq!(partial.fallback, default.fallback);
    }

    /// The default range's host-address spelling has to resolve to the same
    /// network rather than being rejected; garbage has to name itself, because a
    /// silent fall back to a default pool the operator never asked for is worse
    /// than a refusal to start.
    #[test]
    fn fake_ip_range_must_be_a_cidr() {
        let valid = DnsConfig {
            fake_ip_range: "198.18.0.0/16".to_string(),
            ..DnsConfig::default()
        };
        assert!(valid.fake_ip_network().is_ok());

        let host_address_spelling = DnsConfig {
            fake_ip_range: "198.18.0.1/16".to_string(),
            ..DnsConfig::default()
        };
        let network = host_address_spelling.fake_ip_network().expect("parses");
        assert_eq!(network.prefix_len(), 16);
        // The pool starts three addresses into the range, so this is the first
        // address the client can actually be handed.
        assert!(
            network.contains(&"198.18.0.3".parse::<std::net::IpAddr>().expect("ip")),
            "the derived network must contain the first allocation"
        );

        let invalid = DnsConfig {
            fake_ip_range: "not-a-cidr".to_string(),
            ..DnsConfig::default()
        };
        let error = invalid
            .fake_ip_network()
            .expect_err("garbage must be rejected");
        assert!(
            error.contains("not-a-cidr"),
            "message must name the value: {error}"
        );
    }

    /// Every configuration enum has two string readers: the one the
    /// deserializer uses and [`impl_config_enum`]'s `parse`. Both are generated
    /// from a single list, and this is what keeps that true — a spelling that
    /// reached one table but not the other would be a value that loads from a
    /// profile but cannot be set at runtime, or the reverse.
    #[test]
    fn the_two_string_readers_agree_on_every_spelling() {
        for spelling in ["silent", "error", "warning", "warn", "info", "debug"] {
            let decoded: LogLevel = nextjson::from_str(&format!("\"{spelling}\""))
                .unwrap_or_else(|e| panic!("`{spelling}` must decode: {e}"));
            assert_eq!(LogLevel::parse(spelling), Some(decoded), "`{spelling}`");
        }
        assert_eq!(LogLevel::parse("trace"), None, "not part of the vocabulary");
        assert_eq!(
            LogLevel::parse("Info"),
            None,
            "parse is exact; callers normalise"
        );

        for spelling in ["rule", "global", "direct"] {
            let decoded: Mode =
                nextjson::from_str(&format!("\"{spelling}\"")).expect("a known mode");
            assert_eq!(Mode::parse(spelling), Some(decoded), "`{spelling}`");
        }
        assert_eq!(Mode::parse("bypass"), None);

        // Aliases are the interesting half: they exist so that hand-written
        // configs keep loading, and they have to appear in both readers.
        for spelling in [
            "domain-suffix",
            "domain_suffix",
            "ip-cidr",
            "ip_cidr",
            "rule-set",
            "rule_set",
        ] {
            let decoded: RuleType =
                nextjson::from_str(&format!("\"{spelling}\"")).expect("a known rule type");
            assert_eq!(RuleType::parse(spelling), Some(decoded), "`{spelling}`");
        }
        assert_eq!(RuleType::parse("domain_suffixes"), None);
    }

    /// Group detection and the spellings the DTOs print.
    ///
    /// Both used to be decided per call site — one as a five-arm `match` that
    /// returned `Option`, one as `format!("{:?}")` — and the two answers
    /// disagreed: the debug form spells the same group `urltest` where every
    /// profile and every other DTO says `url-test`.
    #[test]
    fn group_types_are_recognised_and_spelled_the_way_profiles_write_them() {
        for group in [
            OutboundType::Selector,
            OutboundType::Urltest,
            OutboundType::Fallback,
            OutboundType::Loadbalance,
            OutboundType::Relay,
        ] {
            assert!(group.is_group(), "{group:?} is a policy over outbounds");
        }
        for proxy in [
            OutboundType::Direct,
            OutboundType::Reject,
            OutboundType::Shadowsocks,
            OutboundType::Vmess,
            OutboundType::Socks5,
        ] {
            assert!(!proxy.is_group(), "{proxy:?} dials a server of its own");
        }

        assert_eq!(OutboundType::Urltest.as_str(), "url-test");
        assert_eq!(OutboundType::Loadbalance.as_str(), "load-balance");
        assert_eq!(OutboundType::ShadowTls.as_str(), "shadowtls");
        assert_eq!(RuleType::DomainSuffix.as_str(), "domain-suffix");
        assert_eq!(RuleType::RuleSet.as_str(), "rule-set");
    }
}
