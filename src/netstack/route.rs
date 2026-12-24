//! Route management for TUN mode. Each platform keeps its own cleanup journal.
use crate::netstack::error::{NetStackError, Result};
use std::net::IpAddr;

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
mod desktop;
#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub use desktop::DesktopRouteOptions;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
pub(super) use desktop::valid_device;

/// Route entry for tracking added routes.
#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub gateway: Option<IpAddr>,
    pub interface_index: u32,
    pub metric: u32,
}

/// Platform route manager for TUN mode.
#[derive(Default)]
pub struct RouteManager {
    tun_interface_index: Option<u32>,
    excluded_addresses: Vec<IpAddr>,
    tun_interface_name: Option<String>,
    #[cfg(windows)]
    windows: Option<super::WindowsRouteManager>,
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    desktop: desktop::Capture,
}

impl RouteManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_tun_interface(&mut self, index: u32) {
        self.tun_interface_index = Some(index);
    }

    pub fn set_tun_interface_name(&mut self, name: impl Into<String>) {
        self.tun_interface_name = Some(name.into());
    }

    pub fn exclude_address(&mut self, addr: IpAddr) {
        if !self.excluded_addresses.contains(&addr) {
            self.excluded_addresses.push(addr);
        }
    }

    /// Use the same exclusive IP Helper operations as the Windows runtime.
    #[cfg(windows)]
    pub fn setup_routes(&mut self, tun_gateway: std::net::Ipv4Addr) -> Result<()> {
        use super::windows_route::{Network, WindowsRouteManager, alias, interface_index, luid};
        use NetStackError::RoutingError;
        if self.windows.is_some() {
            return Err(RoutingError("Restore existing routes first".into()));
        }
        let index = self
            .tun_interface_index
            .ok_or_else(|| RoutingError("TUN interface index not set".into()))?;
        let id = luid(index).map_err(RoutingError)?;
        let name = alias(index).map_err(RoutingError)?;
        if let Some(expected) = &self.tun_interface_name
            && interface_index(expected).map_err(RoutingError)? != index
        {
            return Err(RoutingError("TUN name and index disagree".into()));
        }
        let network = Network::snapshot(&name).map_err(RoutingError)?;
        let exclusions: Vec<_> = self
            .excluded_addresses
            .iter()
            .copied()
            .map(ipnet::IpNet::from)
            .collect();
        let mut manager = WindowsRouteManager::for_adapter(&name, tun_gateway, id);
        let installed = manager.enable_with_network(&[], &network, true, &exclusions);
        if installed.is_ok() || manager.is_active() {
            self.windows = Some(manager);
        }
        installed.map_err(RoutingError)
    }

    #[cfg(windows)]
    pub fn restore_routes(&mut self) -> Result<()> {
        if let Some(manager) = &mut self.windows {
            manager
                .disable_global_mode()
                .map_err(NetStackError::RoutingError)?;
            self.windows = None;
        }
        Ok(())
    }

    #[cfg(all(
        unix,
        not(any(
            target_os = "macos",
            all(target_os = "linux", not(target_env = "ohos"))
        ))
    ))]
    pub fn setup_routes(&mut self, _tun_gateway: std::net::Ipv4Addr) -> Result<()> {
        Err(NetStackError::RoutingError(
            "Route management is not implemented for this platform".into(),
        ))
    }

    #[cfg(all(
        unix,
        not(any(
            target_os = "macos",
            all(target_os = "linux", not(target_env = "ohos"))
        ))
    ))]
    pub fn restore_routes(&mut self) -> Result<()> {
        Ok(())
    }
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
impl Drop for RouteManager {
    fn drop(&mut self) {
        if self.desktop.active()
            && let Err(error) = self.restore_routes()
        {
            tracing::warn!("TUN route cleanup failed: {error}");
        }
    }
}

#[cfg(test)]
#[test]
fn route_exclusions_preserve_both_families_and_deduplicate() {
    let mut routes = RouteManager::new();
    let addrs = ["192.0.2.5", "2001:db8::5"].map(|s| s.parse().unwrap());
    for ip in addrs.into_iter().cycle().take(4) {
        routes.exclude_address(ip);
    }
    assert_eq!(routes.excluded_addresses, addrs);
}
