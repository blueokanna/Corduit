//! Native desktop capture and host-owned mobile VPN descriptors share one packet runtime.
use super::{
    CorduitError, Result, TunStatus, client_dns_policy, tun_proxy_addr, tun_proxy_credentials,
    with_instance,
};
#[cfg(any(target_os = "android", target_os = "linux"))]
use crate::netstack::ebpf::{SocketMarkRoutes, UidSelection};
use crate::netstack::{RouteManager, TunConfig, TunDevice, TunPacketProcessor};
use parking_lot::Mutex;
use std::sync::{Arc, LazyLock};
use std::thread::JoinHandle;

#[derive(Default)]
pub(crate) struct Runtime {
    pub(crate) device: Option<TunDevice>,
    pub(crate) processor: Option<Arc<TunPacketProcessor>>,
    pub(crate) task: Option<JoinHandle<()>>,
    pub(crate) routes: Option<RouteManager>,
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    packet_filter: Option<super::apple_pf::Anchor>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    allow_uid_policy: bool,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    uid_policy: Option<SocketMarkRoutes>,
    previous_mode: Option<i32>,
    error: Option<String>,
}

pub(crate) static RUNTIME: LazyLock<Mutex<Runtime>> = LazyLock::new(Mutex::default);

fn network_error(error: impl std::fmt::Display) -> CorduitError {
    CorduitError::Network(error.to_string())
}

impl Runtime {
    fn healthy(&self) -> bool {
        self.device.as_ref().is_some_and(TunDevice::is_running)
            && self.processor.as_ref().is_some_and(|p| p.is_running())
            && self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    fn restore_routes(&mut self) -> Result<()> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        if let Some(anchor) = &mut self.packet_filter {
            anchor
                .remove()
                .map_err(|e| CorduitError::Routing(e.to_string()))?;
            self.packet_filter = None;
        }
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(policy) = &mut self.uid_policy {
            policy
                .stop()
                .map_err(|e| CorduitError::Routing(e.to_string()))?;
            self.uid_policy = None;
        }
        if let Some(routes) = &mut self.routes {
            routes
                .restore_routes()
                .map_err(|e| CorduitError::Routing(e.to_string()))?;
            self.routes = None;
        }
        Ok(())
    }

    fn shutdown(mut self) -> Result<()> {
        if let Some(previous) = self.previous_mode.take() {
            crate::engine::set_runtime_proxy_mode(previous);
        }
        if let Some(processor) = &self.processor {
            processor.stop();
        }
        let stopped = self.device.as_mut().map(TunDevice::stop).transpose();
        if let Some(task) = self.task.take()
            && task.join().is_err()
        {
            return Err(CorduitError::Internal("TUN packet worker panicked".into()));
        }
        stopped.map_err(network_error)?;
        Ok(())
    }
}

/// Attach an explicit cgroup v2 UID policy to the running native TUN created
/// with `auto-route: false` on Linux or privileged Android/HarmonyOS. Call from the TUN's network namespace. Reserve
/// the mark bit, table and rule priority before use. Normal shutdown and
/// packet worker failure remove the policy before releasing the adapter.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn attach_tun_uid_policy(
    cgroup: &std::fs::File,
    table: u32,
    priority: u32,
    bit: u32,
    users: UidSelection<'_>,
) -> Result<()> {
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    let mut state = RUNTIME.lock();
    if !state.allow_uid_policy || !state.healthy() || state.error.is_some() {
        return Err(CorduitError::Routing(
            "UID policy requires a running TUN with auto-route disabled".into(),
        ));
    }
    if state.uid_policy.is_some() {
        return Err(CorduitError::Routing(
            "TUN UID policy already installed".into(),
        ));
    }
    with_instance(|engine| super::validate_fake_ip_routes(engine.config()))?;
    let tun = &state.device.as_ref().expect("healthy device").config().name;
    let policy = SocketMarkRoutes::attach(cgroup, tun, table, priority, bit, users)
        .map_err(|e| CorduitError::Routing(e.to_string()))?;
    state.uid_policy = Some(policy);
    Ok(())
}

/// Stop marking new sockets. The policy routes stay active for existing
/// marked sockets until TUN shutdown. Repeated detaches are harmless.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn detach_tun_uid_policy() {
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    if let Some(policy) = &mut RUNTIME.lock().uid_policy {
        policy.detach();
    }
}

pub(super) fn status() -> TunStatus {
    let state = RUNTIME.lock();
    let config = state.device.as_ref().map(TunDevice::config);
    let enabled = state.healthy();
    TunStatus {
        enabled,
        interface_name: config
            .filter(|c| !c.name.is_empty())
            .map(|c| c.name.clone()),
        mtu: config.map(|c| u32::from(c.mtu)),
        error: state
            .error
            .clone()
            .or_else(|| (config.is_some() && !enabled).then(|| "TUN worker stopped".into())),
    }
}

/// The caller serializes transitions with TUN_LIFECYCLE_LOCK. On a route
/// failure leave the live packet path and the journal available for retry.
pub(super) fn stop(clear_fd: bool) -> Result<()> {
    let runtime = {
        let mut state = RUNTIME.lock();
        if let Err(error) = state.restore_routes() {
            state.error = Some(format!("Route cleanup requires retry: {error}"));
            return Err(error);
        }
        std::mem::take(&mut *state)
    };
    let result = runtime.shutdown();
    if clear_fd {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        crate::netstack::clear_ios_vpn_fd();
        #[cfg(target_env = "ohos")]
        crate::netstack::clear_ohos_vpn_fd();
    }
    result
}

pub(super) fn default_config() -> TunConfig {
    #[cfg(any(
        target_os = "android",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    let name = "corduit0";
    #[cfg(any(target_env = "ohos", target_os = "ios", target_os = "macos"))]
    let name = "";
    TunConfig {
        name: name.into(),
        ..TunConfig::default()
    }
}

#[cfg(not(target_os = "android"))]
pub(super) fn start(mode: i32, mut config: TunConfig) -> Result<()> {
    let settings = with_instance(|engine| Ok(engine.config().general.tun.clone()))?;
    if let Some(mtu) = settings.mtu {
        config.mtu = mtu;
    }
    #[cfg(target_env = "ohos")]
    settings.validate_host(config.mtu)?;
    if let Some(name) = settings.device {
        if config.name != default_config().name && config.name != name {
            return Err(CorduitError::Config(
                "TUN device conflicts with profile".into(),
            ));
        }
        config.name = name;
    }
    #[cfg(target_os = "ios")]
    if crate::netstack::get_ios_vpn_fd() < 0 {
        return Err(CorduitError::Config(
            "Register the packet tunnel descriptor before enabling TUN".into(),
        ));
    }
    #[cfg(target_env = "ohos")]
    {
        if crate::netstack::get_ohos_vpn_fd() < 0 {
            return Err(CorduitError::Config(
                "Missing HarmonyOS VPN descriptor".into(),
            ));
        }
        if !crate::netstack::is_ohos_process_protected() && !crate::netstack::has_protect_callback()
        {
            return Err(CorduitError::Config(
                "HarmonyOS requires outbound socket or process protection".into(),
            ));
        }
    }
    launch(
        mode,
        config,
        TunDevice::prepare_start().map_err(network_error)?,
    )
}

/// Create an exclusive kernel TUN on rooted Android or a privileged HarmonyOS
/// system image. After startup, attach the policy with `attach_tun_uid_policy`.
/// The same process API owns the proxy and packet workers. Call
/// `disable_tun_mode` to remove policy routes before closing the device.
#[cfg(any(target_os = "android", target_env = "ohos"))]
pub fn start_privileged_mobile_tun(mode: &str, ipv6: ipnet::Ipv6Net) -> Result<TunStatus> {
    #[cfg(target_os = "android")]
    // SAFETY: Both calls take no arguments and return the current credentials.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err(network_error("Rooted Android TUN requires UID 0"));
    }
    let ip = ipv6.addr();
    if ipv6.prefix_len() == 0
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unicast_link_local()
        || ip.to_ipv4_mapped().is_some()
    {
        return Err(CorduitError::Config(
            "Invalid IPv6 address for the native TUN".into(),
        ));
    }
    let mode = super::parse_proxy_mode(mode)?;
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    #[cfg(target_os = "android")]
    let registered = crate::netstack::get_android_vpn_fd() >= 0;
    #[cfg(target_env = "ohos")]
    let registered =
        crate::netstack::get_ohos_vpn_fd() >= 0 || crate::netstack::is_ohos_process_protected();
    if super::tun_attached() || registered || crate::netstack::has_protect_callback() {
        return Err(network_error(
            "Stop the current tunnel and clear host VPN registration first",
        ));
    }
    let settings = with_instance(|engine| Ok(engine.config().general.tun.clone()))?;
    if settings.enable || settings.auto_route || settings.interface.is_some() {
        return Err(CorduitError::Config(
            "Native mobile TUN requires explicit activation, auto-route disabled and OS-managed egress".into(),
        ));
    }
    let mut config = default_config();
    config.name = settings.device.unwrap_or_else(|| "corduit0".into());
    if let Some(mtu) = settings.mtu {
        config.mtu = mtu;
    }
    launch(mode, config, |device| device.start_rooted(ipv6))?;
    Ok(status())
}

/// Adopt a real, configured utun control socket lent by a privileged host.
/// The host owns addresses, routes and the original descriptor. Packet Tunnel
/// extensions use the public packet flow ABI instead of obtaining private FDs.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn start_apple_utun(mode: &str, fd: std::os::fd::BorrowedFd<'_>) -> Result<TunStatus> {
    let mode = super::parse_proxy_mode(mode)?;
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    if super::tun_attached() || crate::netstack::get_ios_vpn_fd() >= 0 {
        return Err(network_error("Clear the previous Apple VPN session first"));
    }
    let owned = fd.try_clone_to_owned().map_err(network_error)?;
    launch(mode, default_config(), |device| device.start_utun(owned))?;
    Ok(status())
}

/// Enforce a per-user egress policy on an active native Apple utun. Requires
/// an enabled PF ruleset with a host-provisioned `org.corduit/*` filter anchor.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn set_apple_tun_uid_guard(users: &[u32]) -> Result<()> {
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    let mut state = RUNTIME.lock();
    if users.is_empty() {
        if let Some(anchor) = &mut state.packet_filter {
            anchor
                .remove()
                .map_err(|e| CorduitError::Routing(e.to_string()))?;
            state.packet_filter = None;
        }
        return Ok(());
    }
    if !state.healthy() || state.error.is_some() || state.packet_filter.is_some() {
        return Err(CorduitError::Routing(
            "Expected an active utun without a PF policy".into(),
        ));
    }
    let name = &state.device.as_ref().expect("healthy device").config().name;
    state.packet_filter = Some(
        super::apple_pf::Anchor::install(name, users)
            .map_err(|e| CorduitError::Routing(e.to_string()))?,
    );
    Ok(())
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) fn start_packet_flow(mode: i32, mtu: u16) -> Result<u64> {
    if !(0..=3).contains(&mode) || mtu < 1280 {
        return Err(CorduitError::Config(
            "Invalid packet tunnel mode or dual-stack MTU".into(),
        ));
    }
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    let config = TunConfig {
        mtu,
        ..default_config()
    };
    let mut id = 0;
    launch(mode, config, |device| {
        id = device.start_packet_flow();
        Ok(())
    })?;
    Ok(id)
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) fn packet_flow(id: u64) -> Option<Arc<crate::netstack::tun::packet_flow::PacketFlow>> {
    RUNTIME.lock().device.as_ref()?.packet_flow(id)
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) fn stop_packet_flow(id: u64) -> Result<()> {
    let _guard = super::TUN_LIFECYCLE_LOCK.lock();
    if packet_flow(id).is_none() {
        return Err(CorduitError::Network(
            "Unknown packet tunnel session".into(),
        ));
    }
    stop(false)
}

fn launch(
    mode: i32,
    config: TunConfig,
    open: impl FnOnce(&mut TunDevice) -> crate::netstack::Result<()>,
) -> Result<()> {
    let (proxy, credentials, (dns, filter), settings) = with_instance(|engine| {
        if !engine.is_running()? {
            return Err(CorduitError::Network("Proxy service is stopped".into()));
        }
        let config = engine.config();
        if mode == crate::engine::proxy_mode::GLOBAL
            && !config.outbounds.iter().any(|o| {
                (o.tag == "GLOBAL" && o.outbound_type != crate::engine::OutboundType::Rematch)
                    || !matches!(
                        o.outbound_type,
                        crate::engine::OutboundType::Direct
                            | crate::engine::OutboundType::Reject
                            | crate::engine::OutboundType::Rematch
                    )
            })
        {
            return Err(CorduitError::Config(
                "Global mode has no selectable outbound".into(),
            ));
        }
        Ok((
            tun_proxy_addr(config)?,
            tun_proxy_credentials(config),
            client_dns_policy(engine)?,
            config.general.tun.clone(),
        ))
    })?;
    crate::netstack::solidtcp::stack::verify_socks_inbound(proxy, credentials.as_ref())
        .map_err(network_error)?;
    #[cfg(target_os = "ios")]
    settings.validate_host(config.mtu)?;
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    let options = crate::netstack::route::DesktopRouteOptions {
        auto_route: settings.auto_route,
        strict_route: settings.strict_route,
        auto_detect_interface: settings.auto_detect_interface,
        interface: settings.interface.clone(),
        route_exclude_address: settings.exclusions()?,
    };
    let mut device = TunDevice::with_config(config).map_err(network_error)?;
    stop(false)?;
    open(&mut device).map_err(network_error)?;
    #[cfg(target_os = "ios")]
    settings.validate_host(device.config().mtu)?;
    let tx = device
        .get_sender()
        .ok_or_else(|| network_error("Missing TUN sender"))?;
    let mut rx = device
        .take_receiver()
        .ok_or_else(|| network_error("Missing TUN receiver"))?;
    let processor = Arc::new(
        TunPacketProcessor::try_new_with_dns_filter(
            proxy,
            device.config().mtu,
            tx,
            dns,
            credentials,
            filter,
            device.config().broadcast(),
        )
        .map_err(network_error)?,
    );
    #[cfg(any(target_os = "android", target_os = "ios", target_env = "ohos"))]
    let routes = None;
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    let routes = if let Some(native) = &device.native {
        let mut manager = RouteManager::new();
        manager.attach(native).map_err(network_error)?;
        Some(manager)
    } else {
        #[cfg(target_os = "macos")]
        settings.validate_host(device.config().mtu)?;
        None
    };

    let worker = Arc::clone(&processor);
    let mut state = RUNTIME.lock();
    let task = std::thread::Builder::new()
        .name("corduit-tun-packet".into())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                while let Ok(packet) = rx.recv() {
                    if !worker.is_running() {
                        break;
                    }
                    if let Err(error) = worker.process_owned(packet) {
                        tracing::debug!("TUN packet rejected: {error}");
                    }
                }
            }));
            drop(rx);
            worker.stop();
            let mut state = RUNTIME.lock();
            if state
                .processor
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &worker))
            {
                let cause = if outcome.is_err() {
                    "TUN packet worker panicked"
                } else {
                    "TUN device disconnected"
                };
                match state.restore_routes() {
                    Ok(()) => {
                        if let Some(previous) = state.previous_mode.take() {
                            crate::engine::set_runtime_proxy_mode(previous);
                        }
                        if let Some(device) = &mut state.device {
                            let _ = device.stop();
                        }
                        state.error = Some(cause.into());
                    }
                    Err(error) => {
                        state.error =
                            Some(format!("{cause}, route cleanup requires retry: {error}"))
                    }
                }
                tracing::error!("{cause}");
            }
        })
        .map_err(network_error)?;
    *state = Runtime {
        device: Some(device),
        processor: Some(processor),
        task: Some(task),
        routes,
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        packet_filter: None,
        #[cfg(any(target_os = "android", target_os = "linux"))]
        allow_uid_policy: !settings.auto_route,
        #[cfg(any(target_os = "android", target_os = "linux"))]
        uid_policy: None,
        previous_mode: Some(crate::engine::get_runtime_proxy_mode()),
        error: None,
    };
    crate::engine::set_runtime_proxy_mode(mode);
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    let installed = state.routes.as_mut().map_or(Ok(()), |manager| {
        manager
            .setup_desktop_routes(&options)
            .map_err(network_error)
    });
    #[cfg(any(target_os = "android", target_os = "ios", target_env = "ohos"))]
    let installed: Result<()> = Ok(());
    let result = installed.and_then(|()| {
        if state.healthy() {
            Ok(())
        } else {
            Err(network_error("TUN worker exited during startup"))
        }
    });
    if let Err(error) = result {
        if let Err(rollback) = state.restore_routes() {
            let cause = format!("{error}, route cleanup requires retry: {rollback}");
            state.error = Some(cause.clone());
            return Err(CorduitError::Routing(cause));
        }
        let failed = std::mem::take(&mut *state);
        drop(state);
        failed.shutdown()?;
        return Err(error);
    }
    Ok(())
}
