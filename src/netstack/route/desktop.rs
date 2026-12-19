//! Split defaults preserve more specific LAN routes. Only successful additions
//! enter the journal, including when startup fails halfway through a family.
use super::{IpAddr, NetStackError, Result};
use ipnet::IpNet;

/// Native Linux TUN and macOS utun routing policy. Configure device name and MTU
/// separately on [`crate::netstack::TunConfig`] before opening the device.
#[derive(Debug, Clone)]
pub struct DesktopRouteOptions {
    /// Install split defaults and physical bypass routes for available families.
    pub auto_route: bool,
    /// Require both IPv4 and IPv6 egress before enabling automatic routing.
    pub strict_route: bool,
    /// Destination prefixes that must remain outside the tunnel.
    pub route_exclude_address: Vec<IpNet>,
    /// Discover physical default interfaces when no interface was supplied.
    pub auto_detect_interface: bool,
    /// Restrict egress to this physical interface, overriding auto-detection.
    pub interface: Option<String>,
}

impl Default for DesktopRouteOptions {
    fn default() -> Self {
        Self {
            auto_route: true,
            strict_route: false,
            route_exclude_address: Vec::new(),
            auto_detect_interface: true,
            interface: None,
        }
    }
}

#[derive(Debug, PartialEq)]
struct DefaultRoute {
    interface: String,
    gateway: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
fn linux_default(output: &str, requested: Option<&str>) -> Result<Option<DefaultRoute>> {
    let mut best = None;
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() != Some(&"default") {
            return Err(NetStackError::RoutingError(format!(
                "Unsupported default route: {line}"
            )));
        }
        if fields.contains(&"from") || fields.contains(&"nexthop") {
            return Err(NetStackError::RoutingError(format!(
                "Ambiguous default route: {line}"
            )));
        }
        if fields.iter().any(|s| matches!(*s, "linkdown" | "dead")) {
            continue;
        }
        let field = |key| fields.windows(2).find(|p| p[0] == key).map(|p| p[1]);
        let interface = field("dev")
            .ok_or_else(|| NetStackError::RoutingError("Default route has no device".into()))?;
        if requested.is_some_and(|name| name != interface) {
            continue;
        }
        let metric = field("metric")
            .unwrap_or("0")
            .parse::<u32>()
            .map_err(|_| NetStackError::RoutingError("Invalid default route metric".into()))?;
        if best.as_ref().is_some_and(|(cost, _)| *cost <= metric) {
            continue;
        }
        let gateway = field("via")
            .map(str::parse::<IpAddr>)
            .transpose()?
            .map(|ip| ip.to_string());
        best = Some((
            metric,
            DefaultRoute {
                interface: interface.into(),
                gateway,
            },
        ));
    }
    Ok(best.map(|(_, route)| route))
}

#[cfg(any(target_os = "macos", test))]
fn darwin_default(output: &str) -> Result<DefaultRoute> {
    let field = |key: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(key).map(str::trim))
            .filter(|v| !v.is_empty())
    };
    let interface = field("interface:")
        .ok_or_else(|| NetStackError::RoutingError("Default route has no interface".into()))?;
    if field("flags:").is_some_and(|flags| flags.contains("REJECT") || flags.contains("BLACKHOLE"))
    {
        return Err(NetStackError::RoutingError("Unusable Darwin route".into()));
    }
    let gateway = field("gateway:")
        .filter(|value| !value.starts_with("link#") && *value != interface)
        .map(|value| match value.parse::<std::net::Ipv6Addr>() {
            Ok(ip) if ip.is_unicast_link_local() => format!("{ip}%{interface}"),
            _ => value.to_owned(),
        });
    Ok(DefaultRoute {
        interface: interface.into(),
        gateway,
    })
}

#[derive(Debug, Clone, PartialEq)]
struct Route {
    network: IpNet,
    interface: String,
    gateway: Option<String>,
    capture: bool,
}

#[cfg(any(target_os = "macos", test))]
fn darwin_route_args(route: &Route, operation: &str) -> Vec<String> {
    let net = route.network;
    let host = net.prefix_len() == net.max_prefix_len();
    let mut args = vec![
        "-n".into(),
        operation.into(),
        if net.addr().is_ipv6() {
            "-inet6"
        } else {
            "-inet"
        }
        .into(),
        if host { "-host" } else { "-net" }.into(),
        if host {
            net.addr().to_string()
        } else {
            net.to_string()
        },
    ];
    if operation != "get" {
        if let Some(gateway) = &route.gateway {
            args.extend([gateway.clone(), "-ifp".into(), route.interface.clone()]);
        } else {
            args.extend(["-interface".into(), route.interface.clone()]);
        }
    }
    args
}

fn validate_default(tun: &str, route: &DefaultRoute, v6: bool) -> Result<()> {
    let name = &route.interface;
    if name == tun || matches!(name.as_str(), "lo" | "lo0") || !valid_device(name) {
        return Err(NetStackError::RoutingError(format!(
            "Invalid physical interface {name:?}"
        )));
    }
    if let Some(gateway) = &route.gateway {
        let (address, scope) = gateway
            .split_once('%')
            .map_or((gateway.as_str(), None), |(ip, zone)| (ip, Some(zone)));
        let ip = address.parse::<IpAddr>()?;
        if ip.to_canonical().is_ipv6() != v6
            || ip.is_ipv6() != v6
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
            || scope.is_some_and(|zone| !v6 || zone != name)
        {
            return Err(NetStackError::RoutingError(format!(
                "Invalid gateway {gateway} on {name}"
            )));
        }
    }
    Ok(())
}

pub(in crate::netstack) fn valid_device(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() < 16
        && !name.starts_with('-')
        && !name.contains(['/', ':', '%'])
        && !name.contains(char::is_whitespace)
        && !name.contains(char::is_control)
}

impl DesktopRouteOptions {
    fn requested_interface(&self, tun: &str) -> Result<Option<&str>> {
        if !self.auto_route && (self.strict_route || !self.route_exclude_address.is_empty()) {
            return Err(NetStackError::InvalidConfig(
                "strict-route and route-exclude-address require auto-route".into(),
            ));
        }
        match self.interface.as_deref() {
            Some(name) if !valid_device(name) || matches!(name, "lo" | "lo0") || name == tun => {
                Err(NetStackError::InvalidConfig(format!(
                    "Invalid egress interface {name:?}"
                )))
            }
            None if !self.auto_detect_interface => Err(NetStackError::InvalidConfig(
                "A physical interface is required when auto-detect-interface is disabled".into(),
            )),
            interface => Ok(interface),
        }
    }
}

fn canonical_net(net: IpNet) -> IpNet {
    let net = net.trunc();
    if let IpNet::V6(v6) = net
        && let Some(v4) = v6.addr().to_ipv4_mapped()
    {
        // A truncated prefix can retain the mapped marker only at /96 or longer.
        return IpNet::new(v4.into(), v6.prefix_len() - 96).expect("mapped IPv4 prefix");
    }
    net
}

fn plan(
    tun: &str,
    defaults: &[Option<DefaultRoute>; 2],
    excluded: &[IpAddr],
    options: &DesktopRouteOptions,
) -> Result<Vec<Route>> {
    let requested = options.requested_interface(tun)?;
    if options.strict_route && defaults.iter().any(Option::is_none) {
        return Err(NetStackError::RoutingError(
            "Strict routing requires both IPv4 and IPv6 physical default routes".into(),
        ));
    }
    if !valid_device(tun) || defaults.iter().all(Option::is_none) {
        return Err(NetStackError::RoutingError(
            "No usable TUN or physical default route".into(),
        ));
    }
    for (i, route) in defaults.iter().enumerate() {
        if let Some(route) = route {
            validate_default(tun, route, i == 1)?;
            if requested.is_some_and(|name| name != route.interface) {
                return Err(NetStackError::RoutingError(format!(
                    "Default route uses unexpected interface {}",
                    route.interface
                )));
            }
        }
    }
    let mut routes = Vec::new();
    if !options.auto_route {
        return Ok(routes);
    }
    let prefixes = options
        .route_exclude_address
        .iter()
        .copied()
        .chain(excluded.iter().copied().map(IpNet::from))
        .map(canonical_net)
        .filter(|net| !(net.addr().is_loopback() && net.broadcast().is_loopback()))
        .collect();
    let prefixes = IpNet::aggregate(&prefixes);
    for network in prefixes.iter().copied().filter(|net| net.prefix_len() > 1) {
        if let Some(default) = &defaults[usize::from(network.addr().is_ipv6())] {
            routes.push(Route {
                network,
                interface: default.interface.clone(),
                gateway: default.gateway.clone(),
                capture: false,
            });
        }
    }
    for (family, networks) in [["0.0.0.0/1", "128.0.0.0/1"], ["::/1", "8000::/1"]]
        .iter()
        .enumerate()
    {
        let Some(default) = &defaults[family] else {
            continue;
        };
        for network in networks {
            let network: IpNet = network.parse().expect("split default prefix");
            // A /0 or /1 bypass takes the place of a capture half. Never
            // replace the system default or compete with it at the same prefix.
            let bypass = prefixes.iter().any(|net| net.contains(&network));
            routes.push(Route {
                network,
                interface: if bypass {
                    default.interface.clone()
                } else {
                    tun.into()
                },
                gateway: if bypass {
                    default.gateway.clone()
                } else {
                    None
                },
                capture: !bypass,
            });
        }
    }
    routes.sort_by_key(|route| route.capture);
    Ok(routes)
}

// Prefer ordinary unicast destinations, then jump across entire excluded
// ranges. Iterating one address at a time can hang even on a single IPv6 /64.
fn probe(route: &Route, routes: &[Route]) -> Result<IpAddr> {
    let net = route.network;
    if net.prefix_len() != 1 {
        return Ok(net
            .hosts()
            .nth(137)
            .or_else(|| net.hosts().next())
            .unwrap_or(net.addr()));
    }
    let preferred = match (net.addr().is_ipv6(), net.addr().is_unspecified()) {
        (false, true) => ["64.6.64.6", "1.1.1.1"],
        (false, false) => ["203.0.113.137", "198.51.100.137"],
        (true, true) => ["2001:db8:ffff::137", "2606:4700:4700::1111"],
        (true, false) => ["fd12:3456:789a::137", "fc12:3456:789a::137"],
    };
    for ip in preferred {
        let ip = ip.parse::<IpAddr>()?;
        if !route.capture || !routes.iter().any(|r| !r.capture && r.network.contains(&ip)) {
            return Ok(ip);
        }
    }
    let mut blocked: Vec<IpNet> = routes
        .iter()
        .filter(|r| !r.capture)
        .map(|r| r.network)
        .collect();
    blocked.extend(
        [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "224.0.0.0/3",
            "::/127",
            "fe80::/10",
            "ff00::/8",
        ]
        .map(|s| s.parse::<IpNet>().expect("reserved network")),
    );
    blocked.sort_unstable_by_key(IpNet::network);
    let mut ip = net.network();
    for prefix in blocked {
        if !prefix.contains(&ip) {
            continue;
        }
        if prefix.broadcast() >= net.broadcast() {
            return Err(NetStackError::RoutingError(format!(
                "No unicast probe outside exclusions in {net}"
            )));
        }
        ip = match prefix.broadcast() {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) + 1).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) + 1).into()),
        };
    }
    Ok(ip)
}

// Query the kernel without sending packets. Check both halves of each family
// and repeat with a physical scope to catch a bypass that still selects TUN.
fn verify_routes(
    routes: &[Route],
    defaults: &[Option<DefaultRoute>; 2],
    mut lookup: impl FnMut(IpAddr, Option<&str>) -> Result<String>,
) -> Result<()> {
    let check = |target: IpAddr, actual: String, expected: &str| {
        if actual == expected {
            Ok(())
        } else {
            Err(NetStackError::RoutingError(format!(
                "Route to {target} uses {actual}, expected {expected}"
            )))
        }
    };
    if routes.is_empty() {
        // Manual routing can still direct unbound traffic to TUN. Verify that
        // binding the actual outbound sockets selects a physical path.
        for (default, target) in defaults.iter().zip(["64.6.64.6", "2001:db8:ffff::137"]) {
            if let Some(default) = default {
                let target = target.parse()?;
                check(
                    target,
                    lookup(target, Some(&default.interface))?,
                    &default.interface,
                )?;
            }
        }
    }
    for route in routes {
        let target = probe(route, routes)?;
        check(target, lookup(target, None)?, &route.interface)?;
        if !route.capture {
            continue;
        }
        let default = defaults[usize::from(target.is_ipv6())]
            .as_ref()
            .expect("planned family");
        check(
            target,
            lookup(target, Some(&default.interface))?,
            &default.interface,
        )?;
    }
    Ok(())
}

#[derive(Default)]
struct Journal(Vec<Route>);

impl Journal {
    fn install(
        &mut self,
        routes: Vec<Route>,
        mut apply: impl FnMut(&Route, bool) -> Result<bool>,
        verify: impl FnOnce(&[Route]) -> Result<()>,
    ) -> Result<()> {
        let installed = routes.iter().try_for_each(|route| {
            // Reused physical routes must be verified but never deleted.
            if apply(route, true)? {
                self.0.push(route.clone());
            }
            Ok(())
        });
        if let Err(error) = installed.and_then(|()| verify(&routes)) {
            return match self.restore(apply) {
                Ok(()) => Err(error),
                Err(rollback) => Err(NetStackError::RoutingError(format!(
                    "{error}, rollback failed: {rollback}"
                ))),
            };
        }
        Ok(())
    }

    fn restore(&mut self, mut apply: impl FnMut(&Route, bool) -> Result<bool>) -> Result<()> {
        let mut result = Ok(());
        for i in (0..self.0.len()).rev() {
            // Do not expose bypass traffic to a capture route left for retry.
            if !self.0[i].capture && self.0.last().is_some_and(|r| r.capture) {
                break;
            }
            if let Err(error) = apply(&self.0[i], false) {
                result = Err(error);
            } else {
                self.0.remove(i);
            }
        }
        result
    }
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(super) use native::Capture;

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
mod native;

#[cfg(test)]
mod tests;
