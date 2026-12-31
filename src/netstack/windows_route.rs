//! Windows dual-stack TUN routing. Only successful, exclusive IP Helper
//! additions enter the journal. Uninstall by the original key in reverse order.
mod adapter;
mod dns;
mod native;
mod network;
pub(super) use adapter::AdapterSettings;
use native::{OwnedAddress, Route};
pub(super) use native::{alias, luid};
pub(crate) use network::{Network, interface_index};

use crate::common::socket::DISCOVERY;
use ipnet::{IpNet, Ipv4Net};
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

pub(crate) fn sanitize_interface_name(name: &str) -> Result<&str, String> {
    if name.is_empty() || name.len() > 128 {
        return Err("invalid interface name: must be 1..=128 bytes".into());
    }
    if name.contains([
        '\'', '"', '`', '$', ';', '&', '|', '<', '>', '\r', '\n', '\0',
    ]) {
        return Err(format!(
            "interface name contains characters unsafe for the shell: {name:?}"
        ));
    }
    Ok(name)
}

/// Windows route manager for TUN mode. The journal survives cleanup errors
/// so the caller can retry before releasing the adapter.
pub struct WindowsRouteManager {
    interface_name: String,
    gateway: Ipv4Addr,
    physical: Option<(u64, Ipv4Addr)>,
    tun: Option<u64>,
    egress: Option<crate::common::socket::EgressGuard>,
    process_guard: Option<super::wfp::AppRouteGuard>,
    added_routes: Mutex<Vec<Route>>,
    ipv6_address: Option<OwnedAddress>,
}

fn ipv4_prefix(destination: &str, mask: &str) -> Result<IpNet, String> {
    let addr = destination.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
    let mask = u32::from(mask.parse::<Ipv4Addr>().map_err(|e| e.to_string())?);
    let prefix = Ipv4Net::new(addr, mask.leading_ones() as u8).map_err(|e| e.to_string())?;
    if u32::from(prefix.netmask()) != mask || prefix.network() != addr {
        return Err("Expected a contiguous IPv4 mask and a network address".into());
    }
    Ok(prefix.into())
}

fn remove_owned(
    routes: &mut Vec<Route>,
    prefix: IpNet,
    tun: Option<u64>,
    delete: impl FnOnce(Route) -> Result<(), String>,
) -> Result<(), String> {
    let index = routes
        .iter()
        .position(|entry| entry.prefix == prefix && Some(entry.interface) == tun)
        .ok_or_else(|| format!("No owned TUN route for {prefix}"))?;
    delete(routes[index])?;
    routes.remove(index);
    Ok(())
}

fn restore(
    routes: &mut Vec<Route>,
    mut delete: impl FnMut(Route) -> Result<(), String>,
) -> Result<(), String> {
    while let Some(&route) = routes.last() {
        delete(route)?;
        routes.pop();
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiscoveryPath {
    Tunnel,
    Loopback,
    Other,
}

impl DiscoveryPath {
    fn from_source(source: IpAddr, tun: u64) -> Result<Self, String> {
        if source.is_loopback() {
            Ok(Self::Loopback)
        } else if native::source_on_adapter(source, tun)? {
            Ok(Self::Tunnel)
        } else {
            Ok(Self::Other)
        }
    }

    fn needs_route(self, table_interface: Option<u32>, tun: u32) -> bool {
        // Locally joined groups can return interface zero and a loopback source.
        // Preserve a real route selected by another application.
        table_interface.map_or(self != Self::Other, |index| index == tun)
    }
}

impl WindowsRouteManager {
    pub fn new(interface_name: &str, gateway: Ipv4Addr) -> Self {
        Self {
            interface_name: interface_name.into(),
            gateway,
            physical: None,
            tun: None,
            egress: None,
            process_guard: None,
            added_routes: Mutex::default(),
            ipv6_address: None,
        }
    }

    pub(crate) fn for_adapter(name: &str, gateway: Ipv4Addr, id: u64) -> Self {
        let mut manager = Self::new(name, gateway);
        manager.tun = Some(id);
        manager
    }

    fn current_luid(&self) -> Result<u64, String> {
        let luid = network::interface_luid(sanitize_interface_name(&self.interface_name)?)?;
        // SAFETY: ConvertInterfaceAliasToLuid initialized the full 64-bit union.
        let value = unsafe { luid.Value };
        if self.tun.is_some_and(|id| id != value) {
            return Err("TUN adapter changed, restore the old routes first".into());
        }
        Ok(value)
    }

    /// Block new non-loopback connections from selected executables when the
    /// next hop is outside this active adapter. Keep the returned guard alive
    /// through route teardown. Installing filters requires Windows BFE access.
    pub fn guard_applications(
        &self,
        executables: &[std::path::PathBuf],
    ) -> Result<super::wfp::AppRouteGuard, String> {
        if !self.is_active() {
            return Err("Enable TUN routing before protecting applications".into());
        }
        super::wfp::AppRouteGuard::attach(self.current_luid()?, executables)
            .map_err(|error| format!("Cannot install WFP application filters: {error}"))
    }

    /// Require the active Wintun next hop for new non-loopback connections
    /// from these processes. The signed Corduit ALE driver must be loaded.
    /// An empty slice releases the session. Protection follows the route journal
    /// through rollback and ends after successful teardown.
    pub fn set_process_guard(&mut self, pids: &[u32]) -> Result<(), String> {
        if pids.is_empty() {
            self.process_guard = None;
            return Ok(());
        }
        if !self.is_active() {
            return Err("Enable TUN routing before protecting processes".into());
        }
        if self.process_guard.is_some() {
            return Err("Process filters already installed on this adapter".into());
        }
        let guard = super::wfp::AppRouteGuard::attach_processes(self.current_luid()?, pids)
            .map_err(|error| format!("Cannot install WFP process filters: {error}"))?;
        self.process_guard = Some(guard);
        Ok(())
    }

    /// Enable the available address families with IPv4 host exclusions.
    pub fn enable_global_mode(&mut self, excluded_ips: &[Ipv4Addr]) -> Result<(), String> {
        if self.is_active() {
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
        if self.is_active()
            || !self.added_routes.get_mut().is_empty()
            || self.ipv6_address.is_some()
        {
            return Err("Restore the current routes before enabling TUN routing".into());
        }
        let tun = self.current_luid()?;
        let v4 = network
            .v4
            .map(|(index, gateway)| native::luid(index).map(|id| (id, gateway)))
            .transpose()?;
        let v6 = network.v6.map(native::luid).transpose()?;
        if v4.is_some_and(|(id, _)| id == tun)
            || v6 == Some(tun)
            || network
                .multicast
                .is_some_and(|route| route.interface == tun)
        {
            return Err("TUN cannot be its own outbound interface".into());
        }
        if v4.is_none() && !excluded_ips.is_empty() {
            return Err("IPv4 exclusions require an IPv4 default route".into());
        }
        self.egress = Some(crate::common::socket::EgressGuard::claim(
            network.v4.map(|v| v.0),
            network.v6,
            network
                .multicast
                .map(|route| native::index(route.interface))
                .transpose()?,
        )?);
        self.physical = v4;
        self.tun = Some(tun);
        if !auto_route {
            return Ok(());
        }
        let prefixes = IpNet::aggregate(
            &exclusions
                .iter()
                .copied()
                .chain(excluded_ips.iter().map(|ip| IpNet::from(IpAddr::V4(*ip))))
                .collect::<Vec<_>>(),
        );
        self.install(tun, v6, network.gateway6, network.multicast, &prefixes)
            .map_err(|error| match self.disable_global_mode() {
                Ok(()) => error,
                Err(rollback) => format!("{error}, rollback failed: {rollback}"),
            })
    }

    fn install(
        &mut self,
        tun: u64,
        v6: Option<u64>,
        gateway6: Ipv6Addr,
        multicast: Option<Route>,
        exclusions: &[IpNet],
    ) -> Result<(), String> {
        use crate::tun_config::{capture_prefixes, outside_system_bypass};
        self.preserve_discovery(tun, multicast)?;
        for prefix in exclusions
            .iter()
            .copied()
            .filter(|prefix| prefix.prefix_len() > 1)
            .flat_map(outside_system_bypass)
        {
            match prefix {
                IpNet::V4(_) => {
                    if let Some((id, gateway)) = self.physical {
                        self.add(prefix, id, gateway.into())?;
                    }
                }
                IpNet::V6(_) => {
                    if let Some(id) = v6 {
                        self.add(prefix, id, gateway6.into())?;
                    }
                }
            }
        }
        let gateway4 = self
            .physical
            .map(|_| native::gateway(tun, self.gateway))
            .transpose()?;
        if v6.is_some() {
            OwnedAddress::install(tun, native::TUN6.into(), 126, &mut self.ipv6_address)?;
        }
        for prefix in capture_prefixes(exclusions) {
            match prefix {
                IpNet::V4(_) => {
                    if let Some(gateway) = gateway4 {
                        self.add(prefix, tun, gateway.into())?;
                    }
                }
                IpNet::V6(_) if v6.is_some() => {
                    self.add(prefix, tun, Ipv6Addr::UNSPECIFIED.into())?
                }
                IpNet::V6(_) => (),
            }
        }
        Ok(())
    }

    fn preserve_discovery(&mut self, tun: u64, route: Option<Route>) -> Result<(), String> {
        let Some(route) = route else {
            return Ok(());
        };
        let index = native::index(tun)?;
        for destination in DISCOVERY {
            self.preserve_group(tun, index, destination, route)?;
        }
        Ok(())
    }

    fn preserve_group(
        &mut self,
        tun: u64,
        index: u32,
        destination: Ipv4Addr,
        route: Route,
    ) -> Result<(), String> {
        let table_interface = native::best_ipv4_interface(destination)?;
        let path = native::multicast_source(destination)
            .and_then(|source| DiscoveryPath::from_source(source, tun))
            .unwrap_or(DiscoveryPath::Other);
        if path.needs_route(table_interface, index) {
            let route = Route {
                prefix: IpAddr::V4(destination).into(),
                ..route
            };
            self.record_route(route, true)?;
        }
        if path == DiscoveryPath::Tunnel {
            refresh_group(index, destination)?;
        }
        Ok(())
    }

    fn add(&mut self, prefix: IpNet, interface: u64, via: IpAddr) -> Result<(), String> {
        self.record_route(
            Route {
                prefix,
                interface,
                via,
            },
            false,
        )
    }

    fn record_route(&mut self, route: Route, allow_existing: bool) -> Result<(), String> {
        let journal = self.added_routes.get_mut();
        journal.try_reserve(1).map_err(|error| error.to_string())?;
        if route.install(allow_existing)? {
            journal.push(route);
        }
        Ok(())
    }

    /// Restore the recorded routes, then release the owned IPv6 address and egress pins.
    pub fn disable_global_mode(&mut self) -> Result<(), String> {
        restore(self.added_routes.get_mut(), Route::remove)?;
        if let Some(address) = &self.ipv6_address {
            address.remove()?;
            self.ipv6_address = None;
        }
        self.process_guard = None;
        self.egress = None;
        self.tun = None;
        self.physical = None;
        Ok(())
    }

    pub fn is_active(&self) -> bool {
        self.egress.is_some()
    }

    /// Exclusively add a route through this TUN, even in manual routing mode.
    pub fn add_route(&mut self, destination: &str, mask: &str) -> Result<(), String> {
        let prefix = ipv4_prefix(destination, mask)?;
        let tun = self.current_luid()?;
        let gateway = native::gateway(tun, self.gateway)?;
        self.add(prefix, tun, gateway.into())?;
        self.tun = Some(tun);
        Ok(())
    }

    /// Only an owned TUN route can be removed here. Physical exclusions are
    /// restored by `disable_global_mode` after the capture routes are gone.
    pub fn remove_route(&self, destination: &str, mask: &str) -> Result<(), String> {
        let prefix = ipv4_prefix(destination, mask)?;
        remove_owned(
            &mut self.added_routes.lock(),
            prefix,
            self.tun,
            Route::remove,
        )
    }

    pub fn exclude_ip(&mut self, ip: &str) -> Result<(), String> {
        let addr = ip.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
        let (interface, gateway) = self.physical.ok_or("No original IPv4 gateway")?;
        self.add(IpAddr::V4(addr).into(), interface, gateway.into())
    }
}

fn refresh_group(index: u32, destination: Ipv4Addr) -> Result<(), String> {
    let output = system_command("netsh.exe")?
        .creation_flags(CREATE_NO_WINDOW.0)
        .args(["interface", "ipv4", "delete", "destinationcache"])
        .arg(format!("interface={index}"))
        .arg(format!("address={destination}"))
        .output()
        .map_err(|e| format!("Cannot refresh TUN multicast path: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "Cannot refresh TUN multicast path to {destination}: {}",
            output.status
        ));
    }
    Ok(())
}

impl Drop for WindowsRouteManager {
    fn drop(&mut self) {
        if let Err(error) = self.disable_global_mode() {
            tracing::error!(%error, "Failed to clean up Windows TUN routes");
        }
    }
}

/// Explicit one-shot configuration. TunDevice keeps its own rollback journal.
pub fn set_tun_dns(interface_name: &str, dns_servers: &[Ipv4Addr]) -> Result<(), String> {
    let luid = network::interface_luid(sanitize_interface_name(interface_name)?)?;
    let mut settings = AdapterSettings::new(unsafe { luid.Value });
    settings
        .apply(None, dns_servers)
        .map_err(|cause| match settings.restore() {
            Ok(()) => cause,
            Err(rollback) => format!("{cause}, rollback failed: {rollback}"),
        })
}

fn system_command(executable: &str) -> Result<Command, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut dir = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(Some(&mut dir)) } as usize;
    if len == 0 || len >= dir.len() {
        return Err("Cannot locate the Windows system directory".into());
    }
    let system = std::path::PathBuf::from(std::ffi::OsString::from_wide(&dir[..len]));
    Ok(Command::new(system.join(executable)))
}

/// Flush the Windows DNS cache.
pub fn flush_dns_cache() -> Result<(), String> {
    let result = system_command("ipconfig.exe")?
        .arg("/flushdns")
        .output()
        .map_err(|e| format!("ipconfig command failed: {e}"))?;
    if result.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Failed to flush DNS cache: {}",
            String::from_utf8_lossy(&result.stderr)
        ))
    }
}

#[cfg(test)]
mod tests;
