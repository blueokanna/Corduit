//! Provider declarations shared by offline profile import and live subscriptions.

use nextjson::{NsonDeserialize, NsonSerialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProviderType {
    Http,
    File,
}

crate::impl_config_enum!(ProxyProviderType {
    Http => "http",
    File => "file",
});

#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ProxyProviderConfig {
    pub name: String,
    #[njson(rename = "type")]
    pub provider_type: ProxyProviderType,
    pub url: Option<String>,
    pub path: Option<String>,
    #[njson(default = "default_proxy_interval")]
    pub interval: u64,
    #[njson(default)]
    pub health_check: HealthCheckConfig,
}

#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct HealthCheckConfig {
    #[njson(default = "default_health_check_enabled")]
    pub enable: bool,
    #[njson(default = "default_health_check_url")]
    pub url: String,
    #[njson(default = "default_health_check_interval")]
    pub interval: u64,
    #[njson(default = "default_health_check_timeout")]
    pub timeout: u64,
    #[njson(default)]
    pub lazy: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enable: default_health_check_enabled(),
            url: default_health_check_url(),
            interval: default_health_check_interval(),
            timeout: default_health_check_timeout(),
            lazy: false,
        }
    }
}

fn default_proxy_interval() -> u64 {
    3600
}

fn default_health_check_enabled() -> bool {
    true
}

fn default_health_check_url() -> String {
    super::group_options::DEFAULT_TEST_URL.to_owned()
}

fn default_health_check_interval() -> u64 {
    300
}

fn default_health_check_timeout() -> u64 {
    5000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderType {
    Http,
    File,
}

crate::impl_config_enum!(RuleProviderType {
    Http => "http",
    File => "file",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderBehavior {
    Domain,
    IpCidr,
    Classical,
}

crate::impl_config_enum!(RuleProviderBehavior {
    Domain => "domain",
    IpCidr => "ip-cidr" | "ipcidr" | "ip_cidr",
    Classical => "classical",
});

#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize)]
pub struct RuleProviderConfig {
    pub name: String,
    #[njson(rename = "type")]
    pub provider_type: RuleProviderType,
    pub behavior: RuleProviderBehavior,
    /// An explicit format pins the decoder. Absent declarations use content detection.
    pub format: Option<crate::engine::ruleset::Format>,
    pub url: Option<String>,
    pub path: Option<String>,
    #[njson(default = "default_rule_interval")]
    pub interval: u64,
}

fn default_rule_interval() -> u64 {
    86400
}
