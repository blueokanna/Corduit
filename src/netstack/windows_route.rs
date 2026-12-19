//! Windows route management for TUN/VPN mode
//!
//! This module handles Windows routing table manipulation for global proxy mode.
//! It adds/removes routes to redirect traffic through the TUN interface.

mod network;
pub(crate) use network::{Network, interface_index};

use ipnet::IpNet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use tracing::{error, info, warn};

/// Validate a Windows network interface name before it is embedded into
/// PowerShell / netsh command lines.
///
/// Interface names flow into interpolated PowerShell `-Command` strings such
/// as `Set-NetIPInterface -InterfaceAlias '{}' -InterfaceMetric 1`. Although
/// the name is wrapped in single quotes, a name containing `'`, `"`, `` ` ``,
/// `$` or command separators could break out of the string and execute
/// arbitrary commands (CWE-78). Such characters are rejected outright, while
/// Unicode adapter names (e.g. Chinese "以太网") remain fully supported.
pub(crate) fn sanitize_interface_name(name: &str) -> Result<&str, String> {
    if name.is_empty() || name.len() > 128 {
        return Err("invalid interface name: must be 1..=128 characters".to_string());
    }
    if name.chars().any(|c| {
        matches!(
            c,
            '\'' | '"' | '`' | '$' | ';' | '&' | '|' | '<' | '>' | '\r' | '\n' | '\0'
        )
    }) {
        return Err(format!(
            "interface name contains characters unsafe for the shell: {name:?}"
        ));
    }
    Ok(name)
}

/// Windows route manager for TUN mode
pub struct WindowsRouteManager {
    /// TUN interface name
    interface_name: String,
    /// TUN gateway address
    gateway: Ipv4Addr,
    /// Original default gateway (saved for restoration)
    original_gateway: Option<String>,
    /// Original interface index
    original_interface: Option<u32>,
    /// Whether routes are currently active
    routes_active: bool,
    /// Routes owned by this manager, in creation order.
    added_routes: Vec<WindowsRouteEntry>,
    ipv6_routes: Vec<(String, u32, Ipv6Addr)>,
}

struct WindowsRouteEntry {
    destination: String,
    mask: String,
    gateway: String,
    interface_index: u32,
}

fn excluded_half(exclusions: &[IpNet], start: std::net::IpAddr) -> bool {
    exclusions
        .iter()
        .any(|net| net.prefix_len() <= 1 && net.contains(&start))
}

impl WindowsRouteManager {
    /// Create a new route manager
    pub fn new(interface_name: &str, gateway: Ipv4Addr) -> Self {
        Self {
            interface_name: interface_name.to_string(),
            gateway,
            original_gateway: None,
            original_interface: None,
            routes_active: false,
            added_routes: Vec::new(),
            ipv6_routes: Vec::new(),
        }
    }

    fn get_interface_index(&self) -> Result<u32, String> {
        network::interface_index(sanitize_interface_name(&self.interface_name)?)
    }

    /// Enable global mode by adding routes through TUN
    pub fn enable_global_mode(&mut self, excluded_ips: &[Ipv4Addr]) -> Result<(), String> {
        if self.routes_active {
            info!("Routes already active, skipping");
            return Ok(());
        }

        let network = Network::snapshot(&self.interface_name)?;
        self.enable_with_network(excluded_ips, &network, true, &[])
    }

    pub(crate) fn enable_with_network(
        &mut self,
        excluded_ips: &[Ipv4Addr],
        network: &Network,
        auto_route: bool,
        exclusions: &[IpNet],
    ) -> Result<(), String> {
        let tun = self.get_interface_index()?;
        self.original_interface = network.v4.map(|(index, _)| index);
        self.original_gateway = network.v4.map(|(_, gateway)| gateway.to_string());
        if self.original_interface == Some(tun) || network.v6 == Some(tun) {
            return Err("TUN cannot be its own outbound interface".into());
        }
        if network.v4.is_none() && !excluded_ips.is_empty() {
            return Err("IPv4 exclusions require an IPv4 default route".into());
        }
        crate::common::socket::set_outbound_interfaces(self.original_interface, network.v6);
        self.routes_active = true;
        let mut install = || -> Result<(), String> {
            if !auto_route {
                return Ok(());
            }
            let prefixes = IpNet::aggregate(
                &exclusions
                    .iter()
                    .copied()
                    .chain(
                        excluded_ips
                            .iter()
                            .copied()
                            .map(|ip| IpNet::from(std::net::IpAddr::V4(ip))),
                    )
                    .collect::<Vec<_>>(),
            );
            if let Some((index, gateway)) = network.v4 {
                for net in &prefixes {
                    if let IpNet::V4(prefix) = net
                        && prefix.prefix_len() > 1
                    {
                        self.add_managed_route(
                            &prefix.network().to_string(),
                            &prefix.netmask().to_string(),
                            &gateway.to_string(),
                            index,
                        )?;
                    }
                }
                for prefix in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(128, 0, 0, 0)] {
                    if !excluded_half(&prefixes, prefix.into()) {
                        self.add_managed_route(
                            &prefix.to_string(),
                            "128.0.0.0",
                            &self.gateway.to_string(),
                            tun,
                        )?;
                    }
                }
            }
            if let Some(index) = network.v6 {
                for net in &prefixes {
                    if let IpNet::V6(prefix) = net
                        && prefix.prefix_len() > 1
                    {
                        self.add_ipv6_route(&prefix.to_string(), index, network.gateway6)?;
                    }
                }
                self.enable_ipv6_routes(tun, &prefixes)?;
            }
            Ok(())
        };
        install().map_err(|error| match self.disable_global_mode() {
            Ok(()) => error,
            Err(rollback) => format!("{error}, rollback failed: {rollback}"),
        })
    }

    fn enable_ipv6_routes(&mut self, interface: u32, exclusions: &[IpNet]) -> Result<(), String> {
        // Reusing an existing adapter is supported; only add the owned address
        // when absent. Numeric interface indices avoid shell quoting ambiguity.
        let script = format!(
            "$ErrorActionPreference='Stop'; if (-not (Get-NetIPAddress -InterfaceIndex {interface} -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq 'fd7a:115c:a1e0::1')) {{ New-NetIPAddress -InterfaceIndex {interface} -IPAddress 'fd7a:115c:a1e0::1' -PrefixLength 126 -PolicyStore ActiveStore | Out-Null }}"
        );
        let output = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .map_err(|error| format!("Cannot configure TUN IPv6: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "Cannot configure TUN IPv6: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        for ip in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(1u128 << 127)] {
            if !excluded_half(exclusions, ip.into()) {
                self.add_ipv6_route(&format!("{ip}/1"), interface, Ipv6Addr::UNSPECIFIED)?;
            }
        }
        Ok(())
    }

    fn add_ipv6_route(
        &mut self,
        prefix: &str,
        interface: u32,
        gateway: Ipv6Addr,
    ) -> Result<(), String> {
        let output = Command::new("netsh")
            .args([
                "interface",
                "ipv6",
                "add",
                "route",
                &format!("prefix={prefix}"),
                &format!("interface={interface}"),
                &format!("nexthop={gateway}"),
                "metric=1",
                "store=active",
            ])
            .output()
            .map_err(|error| format!("Cannot add IPv6 capture route: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "Cannot add IPv6 route {prefix}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        self.ipv6_routes.push((prefix.into(), interface, gateway));
        Ok(())
    }

    /// Disable global mode by removing TUN routes
    pub fn disable_global_mode(&mut self) -> Result<(), String> {
        if !self.routes_active {
            info!("Routes not active, skipping");
            return Ok(());
        }

        info!("Disabling global mode routes");

        let mut failed_v6 = Vec::new();
        for (prefix, interface, gateway) in std::mem::take(&mut self.ipv6_routes).into_iter().rev()
        {
            let output = Command::new("netsh")
                .args([
                    "interface",
                    "ipv6",
                    "delete",
                    "route",
                    &format!("prefix={prefix}"),
                    &format!("interface={interface}"),
                    &format!("nexthop={gateway}"),
                    "store=active",
                ])
                .output();
            if !output.is_ok_and(|output| output.status.success()) {
                failed_v6.push((prefix, interface, gateway));
            }
        }
        failed_v6.reverse();
        self.ipv6_routes = failed_v6;
        let mut failed = Vec::new();
        for route in std::mem::take(&mut self.added_routes).into_iter().rev() {
            let output = Command::new("route")
                .args([
                    "delete",
                    &route.destination,
                    "mask",
                    &route.mask,
                    &route.gateway,
                    "if",
                    &route.interface_index.to_string(),
                ])
                .output();
            match output {
                Ok(output) if output.status.success() => {
                    info!("Removed route: {} mask {}", route.destination, route.mask);
                }
                Ok(output) => {
                    let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    warn!("Failed to remove route {}: {}", route.destination, message);
                    failed.push(route);
                }
                Err(error) => {
                    warn!("Failed to remove route {}: {}", route.destination, error);
                    failed.push(route);
                }
            }
        }
        failed.reverse();
        self.added_routes = failed;
        self.routes_active = !self.added_routes.is_empty() || !self.ipv6_routes.is_empty();
        if self.routes_active {
            return Err(format!(
                "{} managed route(s) could not be removed",
                self.added_routes.len() + self.ipv6_routes.len()
            ));
        }

        crate::common::socket::set_outbound_interface_index(None);
        info!("Global mode routes disabled");
        Ok(())
    }

    /// Check if routes are currently active
    pub fn is_active(&self) -> bool {
        self.routes_active
    }

    /// Add a specific route through TUN
    pub fn add_route(&mut self, destination: &str, mask: &str) -> Result<(), String> {
        let if_index = self.get_interface_index()?;
        self.add_managed_route(destination, mask, &self.gateway.to_string(), if_index)
    }

    /// Remove a specific route
    pub fn remove_route(&self, destination: &str, mask: &str) -> Result<(), String> {
        let result = Command::new("route")
            .args(["delete", destination, "mask", mask])
            .output()
            .map_err(|e| format!("Route command failed: {}", e))?;

        if result.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&result.stderr);
            Err(format!("Failed to remove route: {}", stderr))
        }
    }

    /// Exclude a specific IP from TUN routing (for proxy server)
    pub fn exclude_ip(&mut self, ip: &str) -> Result<(), String> {
        // Get the original gateway to route excluded IPs
        let gateway = self
            .original_gateway
            .clone()
            .ok_or_else(|| "Original gateway not saved".to_string())?;

        let if_index = self
            .original_interface
            .ok_or_else(|| "Original interface not saved".to_string())?;

        self.add_managed_route(ip, "255.255.255.255", &gateway, if_index)
    }

    fn add_managed_route(
        &mut self,
        destination: &str,
        mask: &str,
        gateway: &str,
        interface_index: u32,
    ) -> Result<(), String> {
        let result = Command::new("route")
            .args([
                "add",
                destination,
                "mask",
                mask,
                gateway,
                "metric",
                "1",
                "if",
                &interface_index.to_string(),
            ])
            .output()
            .map_err(|e| format!("Route command failed: {}", e))?;

        if result.status.success() {
            self.added_routes.push(WindowsRouteEntry {
                destination: destination.to_string(),
                mask: mask.to_string(),
                gateway: gateway.to_string(),
                interface_index,
            });
            info!("Added managed route: {} mask {}", destination, mask);
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&result.stderr).trim().to_string();
            Err(format!(
                "Failed to add route {destination} mask {mask}: {stderr}"
            ))
        }
    }
}

impl Drop for WindowsRouteManager {
    fn drop(&mut self) {
        if self.routes_active
            && let Err(e) = self.disable_global_mode()
        {
            error!("Failed to cleanup routes on drop: {}", e);
        }
    }
}

/// Set Windows DNS servers for the TUN interface
pub fn set_tun_dns(interface_name: &str, dns_servers: &[Ipv4Addr]) -> Result<(), String> {
    // Reject shell-unsafe adapter names before interpolation (CWE-78).
    let interface_name = sanitize_interface_name(interface_name)?;

    // First, set DNS for the TUN interface. The first entry is written with
    // `validate=no`: `netsh`'s probe cannot validate the tunnel's virtual
    // resolver, and without the flag the command prompts on a stdin that is
    // not attached, leaving the address unwritten.
    for (i, dns) in dns_servers.iter().enumerate() {
        let action = if i == 0 { "set" } else { "add" };
        let mut args = vec![
            "interface".to_string(),
            "ip".to_string(),
            action.to_string(),
            "dns".to_string(),
            format!("name=\"{}\"", interface_name),
        ];
        if i == 0 {
            args.push("source=static".to_string());
        }
        args.push(format!("addr={}", dns));
        if i == 0 {
            args.push("register=primary".to_string());
            args.push("validate=no".to_string());
        }
        let result = Command::new("netsh")
            .args(&args)
            .output()
            .map_err(|e| format!("netsh command failed: {e}"))?;

        if !result.status.success() {
            return Err(format!(
                "Failed to set DNS {dns}: {} {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            ));
        }
    }

    let output = Command::new("powershell")
        .args([
            "-Command",
            &format!(
                "Set-NetIPInterface -InterfaceAlias '{}' -InterfaceMetric 1 -ErrorAction Stop",
                interface_name
            ),
        ])
        .output()
        .map_err(|error| format!("Cannot set TUN interface metric: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "Cannot set TUN interface metric: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    info!("TUN DNS configured: {:?}", dns_servers);
    Ok(())
}

/// Flush DNS cache
pub fn flush_dns_cache() -> Result<(), String> {
    let result = Command::new("ipconfig")
        .args(["/flushdns"])
        .output()
        .map_err(|e| format!("ipconfig command failed: {}", e))?;

    if result.status.success() {
        info!("DNS cache flushed");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&result.stderr);
        Err(format!("Failed to flush DNS: {}", stderr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_only_suppress_fully_covered_capture_routes() {
        let exclusions = ["128.0.0.0/1", "0.0.0.0/2", "fd00::/8"].map(|s| s.parse().unwrap());
        assert!(excluded_half(
            &exclusions,
            Ipv4Addr::new(128, 0, 0, 0).into()
        ));
        assert!(!excluded_half(&exclusions, Ipv4Addr::UNSPECIFIED.into()));
        let all_v6 = ["::/0".parse().unwrap()];
        for v6 in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(1u128 << 127)] {
            assert!(!excluded_half(&exclusions, v6.into()));
            assert!(excluded_half(&all_v6, v6.into()));
        }
        assert!(!excluded_half(&all_v6, Ipv4Addr::UNSPECIFIED.into()));
    }

    #[test]
    fn test_route_manager_creation() {
        let manager = WindowsRouteManager::new("Corduit", Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(manager.interface_name, "Corduit");
        assert!(!manager.is_active());
    }
}
