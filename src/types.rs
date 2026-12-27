use crate::dns::engine_resolver::{
    default_max_ttl_cap, default_negative_ttl_cap, default_query_budget_ms,
    default_stale_window_secs,
};
use nextjson::{NsonDeserialize, NsonSerialize};

#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct CorduitConfig {
    /// General settings
    pub general: GeneralConfig,

    /// DNS configuration
    pub dns: DnsConfig,

    /// Inbound configurations
    pub inbounds: Vec<InboundConfig>,

    /// Outbound configurations
    pub outbounds: Vec<OutboundConfig>,

    /// Routing rules
    pub rules: Vec<RuleConfig>,
    #[njson(default, alias = "sub-rules", with = "crate::common::json_map")]
    pub sub_rules: std::collections::HashMap<String, Vec<RuleConfig>>,
    #[njson(default, alias = "wasm-scripts", with = "crate::common::json_map")]
    pub wasm_scripts: std::collections::HashMap<String, String>,
}

/// General configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct GeneralConfig {
    #[njson(default)]
    pub sniffer: Option<crate::engine::config::SnifferSettings>,
    #[njson(default)]
    pub tun: crate::engine::config::TunSettings,
    pub socks_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub authentication: Option<Vec<AuthenticationConfig>>,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: String,
    pub log_level: String,
    pub ipv6: bool,
    pub tcp_concurrent: bool,
    #[njson(
        default = "crate::engine::config::default_tcp_idle_timeout_secs",
        alias = "tcp-idle-timeout-secs"
    )]
    pub tcp_idle_timeout_secs: u32,
    #[njson(
        default = "crate::engine::config::default_udp_idle_timeout_secs",
        alias = "udp-idle-timeout-secs"
    )]
    pub udp_idle_timeout_secs: u32,
    pub external_controller: Option<String>,
    pub external_ui: Option<String>,
    pub secret: Option<String>,
}

/// DNS configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct DnsConfig {
    #[njson(default)]
    pub ipv6: Option<bool>,
    pub enable: bool,
    pub listen: String,
    pub nameservers: Vec<String>,
    pub fallback: Vec<String>,
    #[njson(alias = "enhanced-mode")]
    pub enhanced_mode: String,
    #[njson(default)]
    #[njson(with = "crate::common::json_map")]
    pub nameserver_policy: std::collections::HashMap<String, Vec<String>>,
    /// Resolvers used only to resolve a resolver's own hostname.
    #[njson(default)]
    pub default_nameserver: Vec<String>,
    #[njson(default, alias = "proxy-server-nameserver")]
    pub proxy_server_nameserver: Vec<String>,
    #[njson(
        default,
        alias = "proxy-server-nameserver-policy",
        with = "crate::common::json_map"
    )]
    pub proxy_server_nameserver_policy: std::collections::HashMap<String, Vec<String>>,
    #[njson(
        default,
        alias = "proxy-server-hosts",
        with = "crate::common::json_map"
    )]
    pub proxy_server_hosts: std::collections::HashMap<String, String>,
    #[njson(default, alias = "direct-nameserver")]
    pub direct_nameserver: Vec<String>,
    #[njson(default, alias = "direct-nameserver-follow-policy")]
    pub direct_nameserver_follow_policy: bool,
    #[njson(default, alias = "use-local-host-item-for-proxy")]
    pub use_local_host_item_for_proxy: bool,
    #[njson(default, alias = "encrypted-dns-follow-outbound-mode")]
    pub encrypted_dns_follow_outbound_mode: bool,
    #[njson(default, alias = "concurrent-encrypted-dns")]
    pub concurrent_encrypted_dns: bool,
    /// When an answer is suspect enough to re-resolve through `fallback`.
    #[njson(default)]
    pub fallback_filter: Option<DnsFallbackFilterDto>,
    /// Fake-IP pool in CIDR form. `None` keeps the engine default rather than
    /// replacing it with an empty string.
    #[njson(default, alias = "fake-ip-range")]
    pub fake_ip_range: Option<String>,
    #[njson(default, alias = "fake-ip-filter")]
    pub fake_ip_filter: Vec<String>,
    #[njson(default, alias = "fake-ip-filter-mode")]
    pub fake_ip_filter_mode: crate::engine::config::FakeIpFilterMode,
    #[njson(default, alias = "always-real-ip")]
    pub always_real_ip: Vec<String>,
    /// TTL handed to the client for a fake address. `None` keeps the engine
    /// default rather than replacing it with zero.
    #[njson(default, alias = "fake-ip-ttl")]
    pub fake_ip_ttl: Option<u32>,
    /// Static host entries.
    #[njson(default)]
    #[njson(with = "crate::common::json_map")]
    pub hosts: std::collections::HashMap<String, String>,
    #[njson(default, with = "crate::common::json_map")]
    pub aliases: std::collections::HashMap<String, String>,
    /// Whether `hosts` is consulted. `None` keeps the engine default.
    #[njson(default)]
    pub use_hosts: Option<bool>,
    /// Forward-cache capacity. `None` keeps the engine default.
    #[njson(default)]
    pub cache_size: Option<usize>,
    #[njson(default)]
    pub query_budget_ms: Option<u64>,
    #[njson(default)]
    pub max_ttl_cap: Option<u32>,
    #[njson(default)]
    pub negative_ttl_cap: Option<u32>,
    #[njson(default)]
    pub stale_window_secs: Option<u32>,
    #[njson(default)]
    pub dnssec: bool,
    #[njson(default, alias = "dnssec-trust-anchors")]
    pub dnssec_trust_anchors: Option<Vec<crate::dns::DnssecTrustAnchor>>,
    #[njson(default)]
    pub persist: Option<crate::dns::DnsPersistence>,
}

/// `fallback-filter` for FFI.
#[derive(Debug, Clone, Default, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct DnsFallbackFilterDto {
    #[njson(default)]
    pub geoip: Option<bool>,
    #[njson(default)]
    pub geoip_code: Option<String>,
    #[njson(default)]
    pub ipcidr: Vec<String>,
    #[njson(default)]
    pub domain: Vec<String>,
}

/// Inbound configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct InboundConfig {
    pub inbound_type: String,
    pub tag: String,
    pub listen: String,
    pub port: u16,
    pub options: String, // JSON string for complex options
}

/// Outbound configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct OutboundConfig {
    pub outbound_type: String,
    pub tag: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub options: String, // JSON string for complex options
}

/// Routing rule configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct RuleConfig {
    pub rule_type: String,
    /// Match pattern. Empty for the logical combinators.
    #[njson(default)]
    pub payload: String,
    pub outbound: String,
    #[njson(default)]
    pub process_name: Option<String>,
    /// `no-resolve` modifier, carried through to the engine unchanged.
    #[njson(default)]
    pub no_resolve: bool,
    #[njson(default)]
    pub extended_matching: bool,
    #[njson(default)]
    pub pre_matching: bool,
    #[njson(default)]
    pub reject_tinygif: bool,
    #[njson(default)]
    pub reject_drop: Option<bool>,
    /// Child rules for `and` / `or` / `not`, carried through as untyped values
    /// so nesting depth is not fixed by this DTO.
    #[njson(
        default,
        deserialize_with = "crate::common::json_map::deserialize_values"
    )]
    pub rules: Vec<nextjson::Value>,
}

/// Authentication configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct AuthenticationConfig {
    pub username: String,
    pub password: String,
}

/// Proxy status information
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ProxyStatus {
    pub running: bool,
    pub inbound_count: u32,
    pub outbound_count: u32,
    pub connection_count: u32,
    pub memory_usage: u64,
    pub uptime: u64,
}

/// Traffic statistics
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct TrafficStats {
    pub upload: u64,
    pub download: u64,
    pub upload_speed: u64,
    pub download_speed: u64,
}

/// Connection information
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ConnectionInfo {
    pub id: String,
    pub host: String,
    pub destination: String,
    pub upload: u64,
    pub download: u64,
    pub start_time: u64,
    pub rule: String,
    pub chains: Vec<String>,
}

/// System information
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct SystemInfo {
    pub platform: String,
    pub version: String,
    pub memory_total: u64,
    pub memory_used: u64,
    pub cpu_cores: u32,
    pub cpu_threads: u32,
    pub cpu_name: String,
    pub cpu_usage: f64,
}

/// Latency test result
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct LatencyTestResult {
    pub proxy_name: String,
    pub latency_ms: Option<u32>,
    pub success: bool,
    pub error: Option<String>,
}

/// Local JSON-RPC server status (never exposes the token itself).
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct RpcServerStatus {
    /// Whether the server's accept loop is running.
    pub running: bool,
    /// The bound address, e.g. `"127.0.0.1:8000"` (`None` when stopped).
    pub addr: Option<String>,
    /// Whether a bearer token is required (always `true` while running).
    pub token_set: bool,
}

/// External controller status (never exposes the secret).
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ExternalControllerStatus {
    /// Whether the controller's accept loop is running.
    pub running: bool,
    /// The bound address, e.g. `"127.0.0.1:9090"` (`None` when stopped).
    pub addr: Option<String>,
    /// Whether requests must present `general.secret`.
    pub secret_required: bool,
}

/// Active connection for tracking
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ActiveConnection {
    pub id: String,
    pub inbound_tag: String,
    pub outbound_tag: String,
    pub host: String,
    pub destination_ip: Option<String>,
    pub destination_port: u16,
    pub protocol: String,
    pub network: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub start_time: u64,
    pub rule: String,
    pub rule_payload: String,
    pub process_name: Option<String>,
}

/// TUN mode status
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct TunStatus {
    pub enabled: bool,
    pub interface_name: Option<String>,
    /// Configured interface MTU, when Corduit owns the interface settings.
    pub mtu: Option<u32>,
    pub error: Option<String>,
}

/// One AppContainer package's loopback exemption state.
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct UwpLoopbackEntry {
    /// Package identity name, e.g. `Microsoft.WindowsCalculator`.
    pub name: String,
    /// Package family name, the identity the exemption is stored under.
    pub family: String,
    /// Whether the AppContainer may currently reach loopback.
    pub exempt: bool,
}

// ============== QUIC Proxy Types ==============

/// QUIC proxy configuration for FFI
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct QuicProxyConfig {
    /// Server address (host:port)
    pub server: String,
    /// Server port
    pub port: u16,
    /// Password for authentication
    pub password: String,
    /// Cipher type (aes-256-gcm, chacha20-poly1305, etc.)
    pub cipher: String,
    /// SNI server name for camouflage
    pub server_name: Option<String>,
    /// ALPN protocols
    pub alpn: Option<Vec<String>>,
    /// Skip certificate verification
    pub skip_cert_verify: bool,
    /// Enable 0-RTT
    pub zero_rtt: bool,
    /// Enable UDP relay
    pub udp_relay: bool,
    /// Congestion control (cubic, bbr, newreno)
    pub congestion_control: Option<String>,
    /// Idle timeout in seconds
    pub idle_timeout: Option<u32>,
}

/// QUIC connection status
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct QuicConnectionStatus {
    pub connected: bool,
    pub server: String,
    pub rtt_ms: Option<u32>,
    pub zero_rtt_accepted: bool,
    pub streams_count: u32,
    pub error: Option<String>,
}

// ============== Design Document Compliant DTO Types ==============

/// Traffic statistics DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct TrafficStatsDto {
    pub upload: u64,
    pub download: u64,
    pub total_upload: u64,
    pub total_download: u64,
    pub connection_count: u32,
    pub uptime_secs: u64,
}

/// Connection DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ConnectionDto {
    pub id: String,
    pub src_addr: String,
    pub dst_addr: String,
    pub dst_domain: Option<String>,
    pub protocol: String,
    pub outbound: String,
    pub upload: u64,
    pub download: u64,
    pub start_time: i64,
    pub rule: Option<String>,
}

/// Proxy info DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ProxyInfoDto {
    pub tag: String,
    #[njson(default)]
    pub icon: Option<String>,
    pub protocol_type: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub latency_ms: Option<u64>,
    pub alive: bool,
}

/// Proxy group DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ProxyGroupDto {
    pub tag: String,
    #[njson(default)]
    pub icon: Option<String>,
    pub group_type: String,
    pub proxies: Vec<String>,
    pub selected: String,
}

/// Proxy latency DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ProxyLatencyDto {
    pub tag: String,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

/// Rule DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct RuleDto {
    pub rule_type: String,
    pub payload: String,
    pub outbound: String,
    pub matched_count: u64,
}

/// DNS config DTO (Design Document Compliant)
#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct DnsConfigDto {
    pub enable: bool,
    #[njson(default = "dns_ipv6_default")]
    pub ipv6: bool,
    #[njson(default)]
    pub use_local_host_item_for_proxy: bool,
    #[njson(default)]
    pub encrypted_dns_follow_outbound_mode: bool,
    #[njson(default)]
    pub concurrent_encrypted_dns: bool,
    pub listen: String,
    pub enhanced_mode: String,
    pub nameservers: Vec<String>,
    pub fallback: Vec<String>,
    #[njson(default)]
    #[njson(with = "crate::common::json_map")]
    pub nameserver_policy: std::collections::HashMap<String, Vec<String>>,
    #[njson(default)]
    pub default_nameserver: Vec<String>,
    #[njson(default)]
    pub proxy_server_nameserver: Vec<String>,
    #[njson(default, with = "crate::common::json_map")]
    pub proxy_server_nameserver_policy: std::collections::HashMap<String, Vec<String>>,
    #[njson(default)]
    pub direct_nameserver: Vec<String>,
    #[njson(default)]
    pub direct_nameserver_follow_policy: bool,
    #[njson(default)]
    pub fallback_filter: DnsFallbackFilterDto,
    #[njson(default)]
    pub fake_ip_range: String,
    #[njson(default)]
    pub fake_ip_filter: Vec<String>,
    #[njson(default)]
    pub fake_ip_filter_mode: crate::engine::config::FakeIpFilterMode,
    #[njson(default)]
    pub always_real_ip: Vec<String>,
    #[njson(default)]
    pub fake_ip_ttl: u32,
    /// Number of static host entries in effect. The entries themselves are not
    /// exported: a UI only needs the count, and a hosts file can be large.
    #[njson(default)]
    pub host_count: usize,
    #[njson(default)]
    pub alias_count: usize,
    #[njson(default)]
    pub proxy_server_host_count: usize,
    #[njson(default)]
    pub use_hosts: bool,
    #[njson(default)]
    pub cache_size: usize,
    #[njson(default = "default_query_budget_ms")]
    pub query_budget_ms: u64,
    #[njson(default = "default_max_ttl_cap")]
    pub max_ttl_cap: u32,
    #[njson(default = "default_negative_ttl_cap")]
    pub negative_ttl_cap: u32,
    #[njson(default = "default_stale_window_secs")]
    pub stale_window_secs: u32,
    #[njson(default)]
    pub dnssec: bool,
    #[njson(default)]
    pub dnssec_trust_anchors: Option<Vec<crate::dns::DnssecTrustAnchor>>,
    #[njson(default)]
    pub persist: Option<crate::dns::DnsPersistence>,
}

// ============== From Trait Implementations for DTO Types ==============

impl TrafficStatsDto {
    /// Create a new TrafficStatsDto with default values
    pub fn new() -> Self {
        Self {
            upload: 0,
            download: 0,
            total_upload: 0,
            total_download: 0,
            connection_count: 0,
            uptime_secs: 0,
        }
    }

    /// Create from upload/download values
    pub fn from_traffic(
        upload: u64,
        download: u64,
        connection_count: u32,
        uptime_secs: u64,
    ) -> Self {
        Self {
            upload,
            download,
            total_upload: upload,
            total_download: download,
            connection_count,
            uptime_secs,
        }
    }
}

impl Default for TrafficStatsDto {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionDto {
    /// Create a new ConnectionDto
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        src_addr: String,
        dst_addr: String,
        dst_domain: Option<String>,
        protocol: String,
        outbound: String,
        upload: u64,
        download: u64,
        start_time: i64,
        rule: Option<String>,
    ) -> Self {
        Self {
            id,
            src_addr,
            dst_addr,
            dst_domain,
            protocol,
            outbound,
            upload,
            download,
            start_time,
            rule,
        }
    }
}

impl ProxyInfoDto {
    /// Create a new ProxyInfoDto
    pub fn new(
        tag: String,
        protocol_type: String,
        server: Option<String>,
        port: Option<u16>,
    ) -> Self {
        Self {
            tag,
            icon: None,
            protocol_type,
            server,
            port,
            latency_ms: None,
            alive: true,
        }
    }

    /// Set latency
    pub fn with_latency(mut self, latency_ms: Option<u64>) -> Self {
        self.latency_ms = latency_ms;
        self
    }

    /// Set alive status
    pub fn with_alive(mut self, alive: bool) -> Self {
        self.alive = alive;
        self
    }
}

impl ProxyGroupDto {
    /// Create a new ProxyGroupDto
    pub fn new(tag: String, group_type: String, proxies: Vec<String>, selected: String) -> Self {
        Self {
            tag,
            icon: None,
            group_type,
            proxies,
            selected,
        }
    }
}

impl ProxyLatencyDto {
    /// Create a successful latency result
    pub fn success(tag: String, latency_ms: u64) -> Self {
        Self {
            tag,
            latency_ms: Some(latency_ms),
            error: None,
        }
    }

    /// Create a failed latency result
    pub fn failure(tag: String, error: String) -> Self {
        Self {
            tag,
            latency_ms: None,
            error: Some(error),
        }
    }
}

impl RuleDto {
    /// Create a new RuleDto
    pub fn new(rule_type: String, payload: String, outbound: String) -> Self {
        Self {
            rule_type,
            payload,
            outbound,
            matched_count: 0,
        }
    }

    /// Set matched count
    pub fn with_matched_count(mut self, count: u64) -> Self {
        self.matched_count = count;
        self
    }
}

impl DnsConfigDto {
    /// Create a new DnsConfigDto
    pub fn new(
        enable: bool,
        listen: String,
        enhanced_mode: String,
        nameservers: Vec<String>,
        fallback: Vec<String>,
    ) -> Self {
        Self {
            enable,
            listen,
            enhanced_mode,
            nameservers,
            fallback,
            ..Self::default()
        }
    }
}

fn dns_ipv6_default() -> bool {
    true
}

impl Default for DnsConfigDto {
    fn default() -> Self {
        Self {
            enable: false,
            ipv6: dns_ipv6_default(),
            use_local_host_item_for_proxy: false,
            encrypted_dns_follow_outbound_mode: false,
            concurrent_encrypted_dns: false,
            listen: "127.0.0.1:53".to_string(),
            enhanced_mode: "redir-host".to_string(),
            nameservers: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            fallback: Vec::new(),
            nameserver_policy: std::collections::HashMap::new(),
            default_nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            proxy_server_nameserver_policy: Default::default(),
            direct_nameserver: Vec::new(),
            direct_nameserver_follow_policy: false,
            fallback_filter: DnsFallbackFilterDto::default(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_filter: Vec::new(),
            fake_ip_filter_mode: Default::default(),
            always_real_ip: Vec::new(),
            fake_ip_ttl: 10,
            host_count: 0,
            alias_count: 0,
            proxy_server_host_count: 0,
            use_hosts: true,
            cache_size: 4096,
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

// ============== Conversion from corduit-core types ==============

/// Convert from TrackedConnection to ConnectionDto
impl ConnectionDto {
    /// Create from a TrackedConnection reference
    pub fn from_tracked_connection(
        conn: &crate::engine::connection_tracker::TrackedConnection,
    ) -> Self {
        Self {
            id: conn.id.clone(),
            src_addr: format!("{}:{}", conn.host, conn.destination_port),
            dst_addr: conn.destination_ip().unwrap_or_default(),
            dst_domain: Some(conn.host.clone()),
            protocol: conn.protocol.clone(),
            outbound: conn.outbound_tag.clone(),
            upload: conn.get_upload(),
            download: conn.get_download(),
            start_time: conn.start_timestamp as i64,
            rule: Some(conn.rule.clone()),
        }
    }
}

/// Convert from OutboundConfig to ProxyInfoDto
impl ProxyInfoDto {
    /// Create from an OutboundConfig reference
    pub fn from_outbound_config(config: &crate::engine::OutboundConfig) -> Self {
        Self {
            tag: config.tag.clone(),
            icon: config.icon().map(str::to_owned),
            protocol_type: config.outbound_type.as_str().to_string(),
            server: config.server.clone(),
            port: config.port,
            latency_ms: None,
            alive: true,
        }
    }
}

/// Convert from OutboundConfig to ProxyGroupDto (for group types)
impl ProxyGroupDto {
    /// Create from an OutboundConfig reference (for group types only)
    pub fn from_outbound_config(config: &crate::engine::OutboundConfig) -> Option<Self> {
        if !config.outbound_type.is_group() {
            return None;
        }

        let key = if config.options.contains_key("outbounds") {
            "outbounds"
        } else {
            "proxies"
        };
        let proxies = config.group_list(key).ok()?;
        let selected = if config.outbound_type == crate::engine::OutboundType::Relay {
            String::new()
        } else {
            proxies.first().cloned().unwrap_or_default()
        };

        Some(Self {
            tag: config.tag.clone(),
            icon: config.icon().map(str::to_owned),
            group_type: config.outbound_type.as_str().to_string(),
            proxies,
            selected,
        })
    }
}

/// Convert from RuleConfig to RuleDto
impl RuleDto {
    /// Create from a RuleConfig reference
    pub fn from_rule_config(config: &crate::engine::RuleConfig) -> Self {
        Self {
            rule_type: config.rule_type.as_str().to_string(),
            payload: config.payload.clone(),
            outbound: config.outbound.clone(),
            matched_count: 0,
        }
    }
}

/// Convert from DnsConfig to DnsConfigDto
impl DnsConfigDto {
    /// Create from a DnsConfig reference
    pub fn from_dns_config(config: &crate::engine::DnsConfig) -> Self {
        Self {
            enable: config.enable,
            ipv6: config.ipv6,
            use_local_host_item_for_proxy: config.use_local_host_item_for_proxy,
            encrypted_dns_follow_outbound_mode: config.encrypted_dns_follow_outbound_mode,
            concurrent_encrypted_dns: config.concurrent_encrypted_dns,
            listen: config.listen.clone(),
            enhanced_mode: config.enhanced_mode.as_str().to_string(),
            nameservers: config.nameservers.clone(),
            fallback: config.fallback.clone(),
            nameserver_policy: config.nameserver_policy.clone(),
            default_nameserver: config.default_nameserver.clone(),
            proxy_server_nameserver: config.proxy_server_nameserver.clone(),
            proxy_server_nameserver_policy: config.proxy_server_nameserver_policy.clone(),
            direct_nameserver: config.direct_nameserver.clone(),
            direct_nameserver_follow_policy: config.direct_nameserver_follow_policy,
            fallback_filter: DnsFallbackFilterDto {
                geoip: Some(config.fallback_filter.geoip),
                geoip_code: Some(config.fallback_filter.geoip_code.clone()),
                ipcidr: config.fallback_filter.ipcidr.clone(),
                domain: config.fallback_filter.domain.clone(),
            },
            fake_ip_range: config.fake_ip_range.clone(),
            fake_ip_filter: config.fake_ip_filter.clone(),
            fake_ip_filter_mode: config.fake_ip_filter_mode,
            always_real_ip: config.always_real_ip.clone(),
            fake_ip_ttl: config.fake_ip_ttl,
            host_count: config.hosts.len(),
            alias_count: config.aliases.len(),
            proxy_server_host_count: config.proxy_server_hosts.len(),
            use_hosts: config.use_hosts,
            cache_size: config.cache_size,
            query_budget_ms: config.query_budget_ms,
            max_ttl_cap: config.max_ttl_cap,
            negative_ttl_cap: config.negative_ttl_cap,
            stale_window_secs: config.stale_window_secs,
            dnssec: config.dnssec,
            dnssec_trust_anchors: config.dnssec_trust_anchors.clone(),
            persist: config.persist.clone(),
        }
    }
}

/// RecurseX counters for the current profile, excluding clients of the standalone listener.
#[derive(Debug, Clone, NsonSerialize)]
pub struct DnsStatsDto {
    pub configured: bool,
    pub primary: Option<ResolverStatsDto>,
    pub fallback: Option<ResolverStatsDto>,
    pub live_groups: Vec<DnsPolicyStatsDto>,
}

/// Numeric IDs avoid exposing the profile's domains, provider names or upstream URLs.
#[derive(Debug, Clone, NsonSerialize)]
pub struct DnsPolicyStatsDto {
    pub role: String,
    pub group: usize,
    pub stats: ResolverStatsDto,
}

#[derive(Debug, Clone, NsonSerialize)]
pub struct ResolverStatsDto {
    pub queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub served_stale: u64,
    pub prefetches: u64,
    pub coalesced: u64,
    pub policy_routed: u64,
    pub fallback_triggered: u64,
    pub failure_cache_hits: u64,
    pub avg_resolve_us: u64,
}

impl From<recurse_x::stats::StatsSnapshot> for ResolverStatsDto {
    fn from(stats: recurse_x::stats::StatsSnapshot) -> Self {
        Self {
            queries: stats.queries,
            cache_hits: stats.cache_hits,
            cache_misses: stats.cache_misses,
            served_stale: stats.served_stale,
            prefetches: stats.prefetches,
            coalesced: stats.coalesced,
            policy_routed: stats.policy_routed,
            fallback_triggered: stats.fallback_triggered,
            failure_cache_hits: stats.failure_cache_hits,
            avg_resolve_us: stats.avg_resolve_us,
        }
    }
}
