use super::*;
use crate::common::socket;
use crate::netstack::route::RouteManager;
use std::process::Command;

#[derive(Default)]
pub(crate) struct Capture {
    tun: Option<fastun::Tun>,
    journal: Journal,
    ipv6_address: Option<IpNet>,
    pinned: bool,
}

impl Capture {
    pub(crate) fn active(&self) -> bool {
        self.pinned
    }
    fn release_if_empty(&mut self) -> Result<()> {
        if self.pinned && self.journal.0.is_empty() {
            if let (Some(device), Some(address)) = (&self.tun, self.ipv6_address) {
                if let Err(error) = device.remove_address(address)
                    && !matches!(
                        error.raw_os_error(),
                        Some(libc::EADDRNOTAVAIL | libc::ENOENT | libc::ENODEV)
                    )
                {
                    return Err(error.into());
                }
                self.ipv6_address = None;
            }
            socket::clear_egress(crate::dns::trusted::clear);
            self.pinned = false;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn ip_command() -> Result<Command> {
    let path = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .ok_or_else(|| {
            NetStackError::RoutingError("iproute2 is required to inspect default routes".into())
        })?;
    Ok(Command::new(path))
}

fn default_route(v6: bool, requested: Option<&str>) -> Result<Option<DefaultRoute>> {
    #[cfg(target_os = "linux")]
    let output = ip_command()?
        .args([if v6 { "-6" } else { "-4" }, "route", "show", "default"])
        .output()?;
    #[cfg(target_os = "macos")]
    let output = {
        let mut cmd = Command::new("/sbin/route");
        cmd.env("LC_ALL", "C")
            .args(["-n", "get", if v6 { "-inet6" } else { "-inet" }]);
        if let Some(name) = requested {
            cmd.args(["-ifscope", name]);
        }
        cmd.arg("default").output()?
    };
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        #[cfg(target_os = "macos")]
        if error.contains("not in table") || error.contains("No such process") {
            return Ok(None);
        }
        return Err(NetStackError::RoutingError(error.trim().into()));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    #[cfg(target_os = "linux")]
    return linux_default(&text, requested);
    #[cfg(target_os = "macos")]
    darwin_default(&text).map(Some)
}

fn lookup(target: IpAddr, scope: Option<&str>) -> Result<String> {
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut cmd = ip_command()?;
        cmd.args([if target.is_ipv6() { "-6" } else { "-4" }, "route", "get"])
            .arg(target.to_string());
        if let Some(name) = scope {
            cmd.args(["oif", name]);
        }
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut cmd = Command::new("/sbin/route");
        cmd.args([
            "-n",
            "get",
            if target.is_ipv6() { "-inet6" } else { "-inet" },
        ]);
        if let Some(name) = scope {
            cmd.args(["-ifscope", name]);
        }
        cmd.arg(target.to_string());
        cmd
    };
    let output = cmd.env("LC_ALL", "C").output()?;
    if !output.status.success() {
        return Err(NetStackError::RoutingError(format!(
            "Route lookup for {target}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    #[cfg(target_os = "linux")]
    {
        let mut fields = text.split_whitespace();
        fields
            .find(|&field| field == "dev")
            .and_then(|_| fields.next())
            .map(str::to_owned)
            .ok_or_else(|| {
                NetStackError::RoutingError(format!("Missing route device for {target}"))
            })
    }
    #[cfg(target_os = "macos")]
    Ok(darwin_default(&text)?.interface)
}

#[cfg(target_os = "linux")]
fn existing_bypass(route: &Route) -> Result<bool> {
    let family = if route.network.addr().is_ipv6() {
        "-6"
    } else {
        "-4"
    };
    let output = ip_command()?
        .args([family, "route", "show", "exact"])
        .arg(route.network.to_string())
        .output()?;
    if !output.status.success() {
        return Err(NetStackError::RoutingError(
            String::from_utf8_lossy(&output.stderr).trim().into(),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if text.trim().is_empty() {
        return Ok(false);
    }
    // A connected LAN can already cover the exact exclusion. Adding a
    // lower metric via the gateway would divert traffic off that link.
    if text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.any(|word| word == "dev") && fields.next() == Some(route.interface.as_str())
    }) {
        return Ok(true);
    }
    Err(NetStackError::RoutingError(format!(
        "Conflicting physical route to {}",
        route.network
    )))
}

#[cfg(target_os = "macos")]
fn darwin_still_owned(route: &Route) -> Result<bool> {
    // Darwin can delete by prefix alone. A route replaced by another service
    // after setup must survive our teardown.
    let output = Command::new("/sbin/route")
        .env("LC_ALL", "C")
        .args(darwin_route_args(route, "get"))
        .output()?;
    let error = String::from_utf8_lossy(&output.stderr);
    if error.contains("not in table") || error.contains("No such process") {
        return Ok(false);
    }
    if !output.status.success() || !error.trim().is_empty() {
        return Err(NetStackError::RoutingError(format!(
            "Checking route to {}: {error}",
            route.network
        )));
    }
    let current = darwin_default(&String::from_utf8_lossy(&output.stdout))?;
    Ok(current.interface == route.interface && current.gateway == route.gateway)
}

fn change(device: Option<&fastun::Tun>, route: &Route, add: bool) -> Result<bool> {
    #[cfg(target_os = "linux")]
    if add && !route.capture && existing_bypass(route)? {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    if !add && !darwin_still_owned(route)? {
        return Ok(false);
    }
    if route.capture
        && let Some(device) = device
    {
        let result = if add {
            device.add_route(route.network, None)
        } else {
            device.remove_route(route.network, None)
        };
        if let Err(error) = result
            && (add || !matches!(error.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)))
        {
            return Err(NetStackError::RoutingError(format!(
                "{} on {}: {error}",
                route.network, route.interface
            )));
        }
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let v6 = route.network.addr().is_ipv6();
        let mut cmd = ip_command()?;
        cmd.args([
            if v6 { "-6" } else { "-4" },
            "route",
            if add { "add" } else { "del" },
        ])
        .arg(route.network.to_string());
        if let Some(gateway) = &route.gateway {
            cmd.arg("via").arg(gateway);
        }
        cmd.args(["dev", &route.interface, "metric", "1", "proto", "static"]);
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut cmd = Command::new("/sbin/route");
        cmd.args(darwin_route_args(route, if add { "add" } else { "delete" }));
        cmd
    };
    let output = cmd.env("LC_ALL", "C").output()?;
    let message = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() || (cfg!(target_os = "macos") && !message.trim().is_empty()) {
        if (add && !route.capture && message.contains("File exists"))
            || (!add
                && (message.contains("No such process")
                    || message.contains("not in table")
                    || message.contains("Cannot find device")))
        {
            return Ok(false);
        }
        return Err(NetStackError::RoutingError(format!(
            "{} on {}: {}",
            route.network,
            route.interface,
            message.trim()
        )));
    }
    Ok(true)
}

impl RouteManager {
    pub(crate) fn attach(&mut self, device: &fastun::Tun) -> Result<()> {
        if self.desktop.active() {
            return Err(NetStackError::RoutingError(
                "Cannot replace an active TUN".into(),
            ));
        }
        self.set_tun_interface_name(device.name()?);
        self.desktop.tun = Some(device.clone());
        Ok(())
    }

    pub fn setup_routes(&mut self, _tun_gateway: std::net::Ipv4Addr) -> Result<()> {
        self.setup_desktop_routes(&DesktopRouteOptions::default())
    }

    /// Protect outbound sockets before installing any automatic routes.
    /// Call `restore_routes` on shutdown, including after a failed rollback.
    pub fn setup_desktop_routes(&mut self, options: &DesktopRouteOptions) -> Result<()> {
        if self.desktop.active() {
            return Err(NetStackError::RoutingError(
                "Routes already installed".into(),
            ));
        }
        let name = self
            .tun_interface_name
            .as_deref()
            .ok_or_else(|| NetStackError::RoutingError("Missing TUN interface".into()))?;
        let requested = options.requested_interface(name)?;
        let defaults = [
            default_route(false, requested)?,
            default_route(true, requested)?,
        ];
        let routes = plan(name, &defaults, &self.excluded_addresses, options)?;
        let device = self.desktop.tun.as_ref();
        if let Some(device) = device {
            if device.name()? != name || !device.is_up()? {
                return Err(NetStackError::RoutingError(
                    "TUN interface changed or down".into(),
                ));
            }
            if defaults[1].is_some() && device.mtu()? < 1280 {
                return Err(NetStackError::InvalidConfig(
                    "IPv6 capture requires an MTU of at least 1280".into(),
                ));
            }
        }
        socket::install_egress(
            defaults
                .each_ref()
                .map(|r| r.as_ref().map(|d| d.interface.as_str())),
            crate::dns::trusted::capture_desktop,
        )?;
        self.desktop.pinned = true;
        let result = (|| {
            if defaults[1].is_some()
                && let Some(device) = device
            {
                let net = "fdfe:dcba:9876::1/128".parse().expect("TUN IPv6 address");
                #[cfg(target_os = "macos")]
                device.add_peer_address(net, "fdfe:dcba:9876::2".parse()?)?;
                #[cfg(target_os = "linux")]
                device.add_address(net)?;
                self.desktop.ipv6_address = Some(net);
            }
            self.desktop.journal.install(
                routes,
                |route, add| change(device, route, add),
                |added| verify_routes(added, &defaults, lookup),
            )
        })();
        if let Err(error) = result {
            if let Err(cleanup) = self.desktop.release_if_empty() {
                return Err(NetStackError::RoutingError(format!(
                    "{error}, rollback failed: {cleanup}"
                )));
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn restore_routes(&mut self) -> Result<()> {
        let device = self.desktop.tun.as_ref();
        let result = self
            .desktop
            .journal
            .restore(|route, add| change(device, route, add));
        self.desktop.release_if_empty()?;
        result
    }
}
