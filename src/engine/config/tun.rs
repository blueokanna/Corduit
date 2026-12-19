use crate::engine::error::{Error, Result};
use nextjson::{NsonDeserialize, NsonSerialize};

fn enabled() -> bool {
    true
}
fn stack() -> String {
    "solidtcp".into()
}
fn dns_mode() -> String {
    "auto".into()
}

/// Packet processing and desktop capture settings. Host VPNs own their OS routes.
#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize)]
#[njson(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TunSettings {
    /// Request native desktop capture on process API startup.
    #[njson(default)]
    pub enable: bool,
    #[njson(default = "stack")]
    pub stack: String,
    pub device: Option<String>,
    pub mtu: Option<u16>,
    #[njson(default = "enabled", alias = "auto_route")]
    pub auto_route: bool,
    #[njson(default, alias = "strict_route")]
    pub strict_route: bool,
    #[njson(default = "enabled", alias = "auto_detect_interface")]
    pub auto_detect_interface: bool,
    pub interface: Option<String>,
    #[njson(default, alias = "route_exclude_address")]
    pub route_exclude_address: Vec<String>,
    #[njson(default = "dns_mode", alias = "dns_mode")]
    pub dns_mode: String,
    #[njson(default, alias = "dns_hijack")]
    pub dns_hijack: Vec<String>,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            enable: false,
            stack: stack(),
            device: None,
            mtu: None,
            auto_route: true,
            strict_route: false,
            auto_detect_interface: true,
            interface: None,
            route_exclude_address: Vec::new(),
            dns_mode: dns_mode(),
            dns_hijack: Vec::new(),
        }
    }
}

impl TunSettings {
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.stack.eq_ignore_ascii_case("solidtcp") {
            return Err(Error::config("tun.stack must be solidtcp"));
        }
        if self.mtu.is_some_and(|mtu| mtu < 1280) {
            return Err(Error::config("tun.mtu must be 1280..65535"));
        }
        for name in [self.device.as_deref(), self.interface.as_deref()]
            .into_iter()
            .flatten()
        {
            if name.trim() != name
                || name.is_empty()
                || name.len() > 128
                || name.starts_with('-')
                || name
                    .chars()
                    .any(|c| !(c.is_alphanumeric() || "_-. ()".contains(c)))
            {
                return Err(Error::config("invalid tun.device or tun.interface"));
            }
        }
        if !self.auto_detect_interface && self.interface.is_none() {
            return Err(Error::config(
                "tun.interface is required when auto-detect-interface is false",
            ));
        }
        if self.interface.is_some() && self.interface == self.device {
            return Err(Error::config("tun.interface must differ from tun.device"));
        }
        if !self.auto_route && (self.strict_route || !self.route_exclude_address.is_empty()) {
            return Err(Error::config(
                "tun.strict-route and route-exclude-address require auto-route",
            ));
        }
        if self.dns_hijack.len() > 256 || self.route_exclude_address.len() > 1024 {
            return Err(Error::config(
                "tun supports at most 256 DNS selectors and 1024 excluded prefixes",
            ));
        }
        self.exclusions()?;
        crate::netstack::solidtcp::dns::validate_interception(&self.dns_mode, &self.dns_hijack)
            .map_err(|_| Error::config("invalid tun.dns-mode or tun.dns-hijack"))
    }

    pub(crate) fn exclusions(&self) -> Result<Vec<ipnet::IpNet>> {
        self.route_exclude_address
            .iter()
            .enumerate()
            .map(|(i, raw)| {
                let net = raw.parse::<ipnet::IpNet>().map_err(|_| {
                    Error::config(format!("invalid tun.route-exclude-address[{i}]"))
                })?;
                if net != net.trunc() {
                    return Err(Error::config(format!(
                        "host bits set in tun.route-exclude-address[{i}]"
                    )));
                }
                Ok(net)
            })
            .collect()
    }

    #[cfg(any(
        target_os = "android",
        target_env = "ohos",
        target_os = "ios",
        target_os = "macos"
    ))]
    pub(crate) fn validate_host(&self, mtu: u16) -> Result<()> {
        if self.enable
            || self.device.is_some()
            || self.interface.is_some()
            || self.strict_route
            || !self.auto_route
            || !self.route_exclude_address.is_empty()
            || self.mtu.is_some_and(|n| n != mtu)
        {
            return Err(Error::config(
                "configure VPN activation, interface, routes and MTU in the platform host",
            ));
        }
        Ok(())
    }
}
