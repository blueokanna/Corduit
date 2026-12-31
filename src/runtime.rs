use crate::engine::Config;
use crate::engine::proxy_provider::ProxyProviderConfig;
use crate::engine::rule_provider::RuleProviderConfig;
use crate::error::{CorduitError, Result};
use crate::logging::BridgeLogLayer;
use crate::types::*;
mod handles;
use handles::get_corduit_instance;
#[cfg(any(
    windows,
    target_os = "android",
    target_os = "linux",
    target_env = "ohos"
))]
pub use handles::*;
pub(crate) use handles::{CORDUIT_INSTANCE, TUN_LIFECYCLE_LOCK};
#[cfg(any(target_os = "macos", target_os = "ios", test))]
mod apple_pf;
mod traffic;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
pub use traffic::*;

#[cfg(any(target_os = "ios", all(test, target_os = "macos")))]
mod apple_metrics;
#[cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "ios"
))]
pub(crate) mod unix_tun;
#[cfg(target_os = "android")]
pub use unix_tun::start_privileged_mobile_tun as start_rooted_android_tun;
#[cfg(target_env = "ohos")]
pub use unix_tun::start_privileged_mobile_tun as start_system_ohos_tun;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub use unix_tun::{attach_tun_uid_policy, detach_tun_uid_policy};
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub use unix_tun::{set_apple_tun_uid_guard, start_apple_utun};
#[cfg(windows)]
mod system_proxy;
#[cfg(windows)]
mod windows_metrics;
#[cfg(windows)]
mod windows_redirect;
#[cfg(windows)]
pub use windows_redirect::set_windows_tcp_redirect;

/// Temporarily select a running loopback HTTP or mixed listener for the
/// current Windows user's default WinINet connection. This is host opt-in.
pub fn enable_system_proxy(port: u16) -> Result<()> {
    #[cfg(windows)]
    {
        let _lifecycle = TUN_LIFECYCLE_LOCK.lock();
        with_instance(|engine| {
            if !engine.is_running()? {
                return Err(CorduitError::Config("Start the proxy engine first".into()));
            }
            system_proxy::enable(engine.config(), port)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        Err(CorduitError::Config(
            "System proxy capture requires a Windows desktop host".into(),
        ))
    }
}

/// Restore the saved settings only while this process still owns the selection.
pub fn disable_system_proxy() -> Result<()> {
    #[cfg(windows)]
    {
        let _lifecycle = TUN_LIFECYCLE_LOCK.lock();
        system_proxy::restore()
    }
    #[cfg(not(windows))]
    Ok(())
}

/// True only when the current user still has this instance's proxy selected.
pub fn is_system_proxy_enabled() -> Result<bool> {
    #[cfg(windows)]
    {
        system_proxy::active()
    }
    #[cfg(not(windows))]
    Ok(false)
}

static TRACING_INITIALIZED: AtomicBool = AtomicBool::new(false);

pub fn init_app() {
    if TRACING_INITIALIZED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        let _ = init_tracing_safe();
    }
}

fn init_tracing_safe() -> std::result::Result<(), ()> {
    use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("debug,corduit=debug"));

    let bridge_log_layer = BridgeLogLayer;
    #[cfg(target_os = "android")]
    {
        let android_layer = tracing_android::layer("Corduit").map_err(|error| {
            crate::engine::logging::add_log(format!(
                "[WARN] Android tracing layer is unavailable: {error}"
            ));
        })?;

        let result = tracing_subscriber::registry()
            .with(filter)
            .with(android_layer)
            .with(bridge_log_layer)
            .try_init();

        if result.is_ok() {
            tracing::info!(
                "Corduit FFI bridge initialized (Android) - logs visible in logcat and Flutter UI"
            );
        }
        result.map_err(|error| {
            crate::engine::logging::add_log(format!(
                "[INFO] Tracing subscriber was not installed: {error}"
            ));
        })
    }

    #[cfg(not(target_os = "android"))]
    {
        use tracing_subscriber::fmt;

        let result = tracing_subscriber::registry()
            .with(filter)
            .with(
                fmt::layer()
                    .with_target(true)
                    .with_file(true)
                    .with_line_number(true)
                    .with_thread_ids(true),
            )
            .with(bridge_log_layer)
            .try_init();

        if result.is_ok() {
            tracing::info!("Corduit FFI bridge initialized");
        }
        result.map_err(|_| ())
    }
}

// ---------------------------------------------------------------------------
// Engine instance access
// ---------------------------------------------------------------------------

/// Run `f` with a read-locked engine instance.
///
/// Every entry point here needs the same three things: reach the process-wide
/// instance, take the read lock, and decide what "no engine is running" means.
/// Only the last differs between callers, so it is the parameter — which also
/// stops the answer a caller sees from depending on which function happened to
/// be written first.
pub(crate) fn with_instance<T>(f: impl FnOnce(&crate::engine::Corduit) -> Result<T>) -> Result<T> {
    let instance = get_corduit_instance()
        .map_err(|e| CorduitError::Internal(format!("Failed to get instance: {e}")))?;
    let guard = instance.read();
    let corduit = guard
        .as_ref()
        .ok_or_else(|| CorduitError::Internal("Corduit not initialized".to_string()))?;
    f(corduit)
}

/// Run `f` with a read-locked engine instance, or answer `absent` when none is
/// running.
///
/// A read-only call can have a legitimate answer for "nothing is running" —
/// `false`, `None`, `0` — and inventing a failure for it would make a polled
/// question look like an error. Only the absence is answered with `absent`; a
/// failure inside `f` still fails.
pub(crate) fn with_instance_or<T>(
    absent: T,
    f: impl FnOnce(&crate::engine::Corduit) -> Result<T>,
) -> Result<T> {
    let instance = get_corduit_instance()
        .map_err(|e| CorduitError::Internal(format!("Failed to get instance: {e}")))?;
    let guard = instance.read();
    match guard.as_ref() {
        Some(corduit) => f(corduit),
        None => Ok(absent),
    }
}

/// Snapshot the TCP-capable proxy tags, including provider entries and chains.
/// Group availability is checked again at dial time, after any selection change.
pub fn speed_proxy_tags() -> std::result::Result<Vec<String>, String> {
    with_instance_legacy(|engine| {
        let manager = engine.proxy_manager();
        let outbounds = manager.outbound_manager();
        let mut tags = outbounds.get_all_tags();
        tags.retain(|tag| {
            outbounds.get_proxy(tag).is_some_and(|proxy| {
                proxy.as_direct().is_none()
                    && !proxy.is_reject()
                    && (proxy.as_group().is_some() || proxy.tcp_dialer().is_some())
            })
        });
        Ok(tags)
    })
}

/// Measure the direct path (`None`) or a named TCP proxy. Only the dial
/// context or the selected outbound survives the instance read lock.
pub fn measure_speed(
    tag: Option<&str>,
    cancel: &crate::common::CancellationToken,
) -> std::result::Result<crate::engine::speed::Measurement, String> {
    use crate::engine::speed::Path;
    let path = match tag {
        None => with_instance_or(Path::system(), |engine| Ok(Path::direct(engine)))
            .map_err(|e| e.to_string())?,
        Some(tag) if !tag.trim().is_empty() => {
            with_instance(|engine| Ok(Path::proxy(engine, tag))).map_err(|e| e.to_string())??
        }
        Some(_) => return Err("empty speed test proxy tag".into()),
    };
    path.measure_cancellable(cancel)
}

/// Run `f` with a write-locked engine instance, for the calls that reconfigure
/// or restart it.
fn with_instance_mut<T>(f: impl FnOnce(&mut crate::engine::Corduit) -> Result<T>) -> Result<T> {
    let instance = get_corduit_instance()
        .map_err(|e| CorduitError::Internal(format!("Failed to get instance: {e}")))?;
    let mut guard = instance.write();
    let corduit = guard
        .as_mut()
        .ok_or_else(|| CorduitError::Internal("Corduit not initialized".to_string()))?;
    f(corduit)
}

/// The same lock, in the string-error vocabulary the C ABI and the JSON-RPC
/// table use.
///
/// Two error types exist for two consumers, and each gets one acquisition path
/// rather than one per function.
pub(crate) fn with_instance_legacy<T>(
    f: impl FnOnce(&crate::engine::Corduit) -> std::result::Result<T, String>,
) -> std::result::Result<T, String> {
    let instance = get_corduit_instance().map_err(|e| format!("Failed to get instance: {e}"))?;
    let guard = instance.read();
    match guard.as_ref() {
        Some(corduit) => f(corduit),
        None => Err("Proxy not initialized".to_string()),
    }
}

/// Install `core_config` as the live engine, replacing whatever was running.
///
/// `initialize_corduit` and `start_proxy_from_yaml` do exactly this; they differ
/// only in the shape of the JSON they were handed, so the replacement itself
/// lives here. The previous instance releases its listeners before publication.
pub(crate) fn install_instance_locked(
    core_config: Config,
    providers: ProfileProviders,
    stop_replaced_controller: impl FnOnce(),
    dashboard_reload: crate::engine::proxy::DashboardReload,
) -> Result<()> {
    if tun_attached() {
        return Err(CorduitError::Config(
            "Stop TUN before replacing the engine or use configuration reload".into(),
        ));
    }
    let mut instance = CORDUIT_INSTANCE.write();
    let corduit = crate::engine::Corduit::prepare_with_providers(
        core_config,
        providers.rule_providers,
        providers.proxy_providers,
    )?;
    corduit.proxy_manager().router().validate_resources()?;
    if let Some(running) = instance.as_ref() {
        #[cfg(windows)]
        system_proxy::restore()?;
        #[cfg(windows)]
        windows_redirect::stop();
        tracing::info!("Stopping the running engine before re-initialization");
        stop_replaced_controller();
        if let Err(error) = running.stop() {
            tracing::warn!("error while stopping the previous instance: {error}");
        }
    }
    // A failed Geo resource check must leave the running resolver and its writers intact.
    corduit
        .proxy_manager()
        .set_dashboard_reload(dashboard_reload);
    corduit.apply_network_settings();
    *instance = Some(corduit);
    Ok(())
}

/// Replace the running engine's configuration.
///
/// The two reload entry points differ only in how they obtain a core config,
/// so the reload itself is here.
pub(crate) fn reload_with(
    core_config: Config,
    reload: impl FnOnce(&mut crate::engine::Corduit, Config) -> Result<()>,
) -> Result<()> {
    let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
    let attached = tun_attached();
    with_instance_mut(|corduit| {
        validate_tun_transition(corduit.config(), &core_config, attached)?;
        reload(corduit, core_config)
    })
}

/// REST servers can also be embedded with an independent manager. Only the
/// process engine owns the active TUN, resolver and DNS listener.
pub(crate) fn reload_dashboard_for(
    installed: &parking_lot::RwLock<Option<crate::engine::Corduit>>,
    attached: impl FnOnce() -> bool,
    manager: &std::sync::Arc<crate::engine::proxy::ProxyManager>,
    config: Config,
    reload: impl FnOnce(&mut crate::engine::Corduit, Config) -> Result<()>,
) -> Result<()> {
    let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
    let mut instance = installed.write();
    if let Some(engine) = instance.as_mut()
        && std::sync::Arc::ptr_eq(manager, &engine.proxy_manager())
    {
        validate_tun_transition(engine.config(), &config, attached())?;
        return reload(engine, config);
    }
    drop(instance);
    drop(_lifecycle);
    manager.reload(config).map_err(CorduitError::from)
}

/// Select a proxy inside a group.
///
/// Both spellings — the string-error one and the `bool` one — land here, so
/// "that group does not exist" cannot mean an error in one and `false` in the
/// other.
fn set_selector(group_tag: &str, proxy_tag: &str) -> Result<bool> {
    with_instance(|corduit| {
        let proxy_manager = corduit.proxy_manager();
        let outbound_manager = proxy_manager.outbound_manager();
        if outbound_manager.get_proxy(group_tag).is_none() {
            return Ok(false);
        }
        outbound_manager
            .set_selector_proxy(group_tag, proxy_tag)
            .map_err(CorduitError::from)?;
        tracing::info!("Proxy selection updated: {group_tag} -> {proxy_tag}");
        Ok(true)
    })
}

// ============== Proxy Management API (Design Document Compliant) ==============
pub fn get_proxies() -> std::result::Result<Vec<ProxyInfoDto>, String> {
    with_instance_legacy(|corduit| {
        let config = corduit.config();
        let proxy_manager = corduit.proxy_manager();
        let outbound_manager = proxy_manager.outbound_manager();

        let mut result = Vec::new();
        for outbound_config in &config.outbounds {
            let tag = &outbound_config.tag;
            let protocol_type = outbound_config.outbound_type.as_str().to_string();
            let (server, port) = if let Some(proxy) = outbound_manager.get_proxy(tag) {
                proxy
                    .server_addr()
                    .map(|(s, p)| (Some(s), Some(p)))
                    .unwrap_or((outbound_config.server.clone(), outbound_config.port))
            } else {
                (outbound_config.server.clone(), outbound_config.port)
            };

            result.push(ProxyInfoDto {
                tag: tag.clone(),
                icon: outbound_config.icon().map(str::to_owned),
                protocol_type,
                server,
                port,
                latency_ms: None,
                alive: true,
            });
        }

        Ok(result)
    })
}

pub fn get_proxy_groups() -> std::result::Result<Vec<ProxyGroupDto>, String> {
    with_instance_legacy(|corduit| {
        let config = corduit.config();
        let proxy_manager = corduit.proxy_manager();
        let outbound_manager = proxy_manager.outbound_manager();
        let mut groups = Vec::new();

        for outbound in &config.outbounds {
            if !outbound.outbound_type.is_group() {
                continue;
            }
            let group_type = outbound.outbound_type.as_str();

            let group = outbound_manager
                .get_proxy(&outbound.tag)
                .ok_or_else(|| "Proxy group is unavailable".to_owned())?;
            let proxies = group
                .group_members()
                .ok_or_else(|| "Expected a proxy group".to_owned())?
                .to_vec();
            let selected = if outbound.outbound_type == crate::engine::OutboundType::Relay {
                String::new()
            } else {
                outbound_manager
                    .get_selector_proxy(&outbound.tag)
                    .filter(|tag| proxies.contains(tag))
                    .unwrap_or_else(|| proxies.first().cloned().unwrap_or_default())
            };

            groups.push(ProxyGroupDto {
                tag: outbound.tag.clone(),
                icon: outbound.icon().map(str::to_owned),
                group_type: group_type.to_string(),
                proxies,
                selected,
            });
        }

        Ok(groups)
    })
}

pub fn select_proxy(group_tag: String, proxy_tag: String) -> std::result::Result<(), String> {
    tracing::info!("Selecting proxy: group='{group_tag}', proxy='{proxy_tag}'");

    match set_selector(&group_tag, &proxy_tag) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("Proxy group '{group_tag}' not found")),
        Err(error) => Err(error.to_string()),
    }
}

pub fn test_proxy_latency_dto(
    tag: String,
    test_url: String,
    timeout_ms: u64,
) -> std::result::Result<u64, String> {
    use std::time::Duration;

    with_instance_legacy(|corduit| {
        let proxy_manager = corduit.proxy_manager();
        if let Some(proxy) = proxy_manager.outbound_manager().get_proxy(&tag) {
            let timeout = Duration::from_millis(timeout_ms);
            match proxy.test_http_latency(&test_url, timeout) {
                Ok(duration) => Ok(duration.as_millis() as u64),
                Err(e) => Err(format!("Latency test failed: {}", e)),
            }
        } else {
            Err(format!("Proxy '{}' not found", tag))
        }
    })
}

pub fn test_all_proxies_latency(
    test_url: String,
    timeout_ms: u64,
) -> std::result::Result<Vec<ProxyLatencyDto>, String> {
    use std::time::Duration;

    with_instance_legacy(|corduit| {
        let proxy_manager = corduit.proxy_manager();
        let outbound_manager = proxy_manager.outbound_manager();
        let tags = outbound_manager.get_all_tags();
        let timeout = Duration::from_millis(timeout_ms);

        let mut results = Vec::new();
        for tag in tags {
            if let Some(proxy) = outbound_manager.get_proxy(&tag) {
                match proxy.test_http_latency(&test_url, timeout) {
                    Ok(duration) => results.push(ProxyLatencyDto {
                        tag,
                        latency_ms: Some(duration.as_millis() as u64),
                        error: None,
                    }),
                    Err(e) => results.push(ProxyLatencyDto {
                        tag,
                        latency_ms: None,
                        error: Some(e.to_string()),
                    }),
                }
            }
        }

        Ok(results)
    })
}

// ============== Configuration Query API (Design Document Compliant) ==============
pub fn get_rules() -> std::result::Result<Vec<RuleDto>, String> {
    with_instance_legacy(|corduit| {
        let config = corduit.config();
        let hits = corduit.proxy_manager().router().rule_hits();
        let rules: Vec<RuleDto> = config
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| RuleDto {
                rule_type: rule.rule_type.as_str().to_string(),
                payload: rule.payload.clone(),
                outbound: rule.outbound.clone(),
                matched_count: hits.get(index).copied().unwrap_or(0),
            })
            .collect();

        Ok(rules)
    })
}

pub fn get_dns_config() -> std::result::Result<DnsConfigDto, String> {
    with_instance_legacy(|corduit| {
        let config = corduit.config();
        Ok(DnsConfigDto::from_dns_config(&config.dns))
    })
}

/// Publish the physical DNS snapshot in the same transition that retires
/// in-flight dials. A malformed snapshot must also retire the old route.
pub(crate) fn notify_network_change(
    system_dns: Option<&nextjson::Value>,
) -> std::result::Result<(), &'static str> {
    use crate::dns::physical;
    match system_dns.map(physical::parse).transpose() {
        Ok(servers) => {
            physical::change(servers);
            Ok(())
        }
        Err(reason) => {
            physical::change(Some(Vec::new()));
            Err(reason)
        }
    }
}

/// Flush initialized engine resolver caches without starting a lookup.
pub fn persist_dns_cache() -> std::result::Result<usize, String> {
    let engine = crate::dns::engine_resolver::resolver().ok_or("DNS resolver is not configured")?;
    engine.persist_cache().map_err(|e| e.to_string())
}

/// Snapshot the live engine resolver without initiating a lookup.
pub fn get_dns_stats() -> DnsStatsDto {
    use crate::common::socket::DnsRole;
    let engine = crate::dns::engine_resolver::resolver();
    let stats = engine.as_ref().and_then(|r| r.stats());
    DnsStatsDto {
        configured: engine.is_some(),
        primary: stats.map(|(p, _)| p.into()),
        fallback: stats.and_then(|(_, f)| f.map(Into::into)),
        live_groups: engine
            .iter()
            .flat_map(|r| r.live_policy_stats())
            .map(|(role, group, stats)| DnsPolicyStatsDto {
                role: match role {
                    DnsRole::General => "general",
                    DnsRole::Direct => "direct",
                    DnsRole::ProxyServer => "proxy-server",
                }
                .into(),
                group,
                stats: stats.into(),
            })
            .collect(),
    }
}

/// Resolve client DNS policy from the same profile as the SOCKS5 endpoint.
#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "ios",
    target_os = "macos"
))]
fn client_dns_settings(config: &Config) -> Result<crate::netstack::solidtcp::ClientDnsSettings> {
    use crate::engine::config::DnsMode;
    use crate::netstack::solidtcp::{ClientDnsMode, ClientDnsSettings};
    use std::net::IpAddr;

    let dns = &config.dns;
    let mode = match &dns.enhanced_mode {
        DnsMode::FakeIp => ClientDnsMode::FakeIp,
        DnsMode::Normal => ClientDnsMode::Normal,
    };

    let hosts: Vec<(String, Vec<IpAddr>)> = dns
        .active_hosts()
        .map(|(name, addresses)| (name.to_owned(), addresses))
        .collect();

    let mut literals = Vec::with_capacity(dns.fake_ip_filter.len());
    for entry in &dns.fake_ip_filter {
        if crate::common::domain::DomainSelector::parse(entry)
            .map_err(|error| CorduitError::Config(format!("dns.fake-ip-filter: {error}")))?
            .is_none()
        {
            literals.push(entry.as_str());
        }
    }
    let mut settings = ClientDnsSettings::from_filter_entries(
        mode,
        &dns.fake_ip_range,
        literals.into_iter(),
        &hosts,
    )
    .map_err(CorduitError::Config)?;
    let aliases = crate::dns::Aliases::compile(&dns.aliases)
        .map_err(|reason| CorduitError::Config(reason.into()))?;
    settings.aliases.extend(aliases.sources().cloned());
    settings.filter_mode = dns.fake_ip_filter_mode;
    settings.always_real_ip.clone_from(&dns.always_real_ip);
    let tun = &config.general.tun;
    settings
        .with_ipv6(config.general.ipv6 && dns.ipv6)
        .with_fake_ip_ttl(dns.fake_ip_ttl)
        .with_interception(&tun.dns_mode, &tun.dns_hijack)
        .map_err(CorduitError::Config)
}

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "ios",
    target_os = "macos"
))]
fn client_dns_policy(
    engine: &crate::engine::Corduit,
) -> Result<(
    crate::netstack::solidtcp::ClientDnsSettings,
    Option<crate::tun_config::FakeIpMatcher>,
)> {
    let config = engine.config();
    let mut settings = client_dns_settings(config)?;
    let router = engine.proxy_manager().router();
    let weak = std::sync::Arc::downgrade(&router);
    settings.pre_match = Some(weak);
    #[cfg(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    if config.general.tun.auto_route {
        validate_fake_ip_routes(config)?;
    }
    let matcher = if settings.mode == crate::netstack::solidtcp::ClientDnsMode::FakeIp
        && !settings.interception.native()
    {
        router.fake_ip_matcher(&config.dns.fake_ip_filter)?
    } else {
        None
    };
    Ok((settings, matcher))
}

#[cfg(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "linux"
))]
fn validate_fake_ip_routes(config: &Config) -> Result<()> {
    use crate::engine::config::DnsMode;
    let tun = &config.general.tun;
    let mode = tun.dns_mode.trim();
    if config.dns.enhanced_mode != DnsMode::FakeIp
        || mode.eq_ignore_ascii_case("native")
        || mode.eq_ignore_ascii_case("disabled")
    {
        return Ok(());
    }
    let pool: ipnet::IpNet = config
        .dns
        .fake_ip_range
        .trim()
        .parse()
        .map_err(|error| CorduitError::Config(format!("Invalid TUN Fake-IP range: {error}")))?;
    let pool = pool.trunc();
    let exclusions = tun.exclusions()?;
    if let Some(prefix) = crate::tun_config::system_bypass()
        .iter()
        .chain(&exclusions)
        .find(|prefix| prefix.contains(&pool) || pool.contains(*prefix))
    {
        return Err(CorduitError::Config(format!(
            "TUN Fake-IP range {pool} overlaps excluded route {prefix}"
        )));
    }
    Ok(())
}

/// The credentials the TUN stack must present to the engine's own SOCKS5
/// inbound when the profile configures `general.authentication`.
///
/// Without them the negotiation can only offer NO-AUTH, the inbound answers
/// `0xFF`, and every TUN flow fails — TUN mode must mirror the profile it
/// runs under.
#[cfg(any(
    target_os = "windows",
    target_os = "linux",
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    target_env = "ohos"
))]
fn tun_proxy_credentials(config: &Config) -> Option<(String, String)> {
    let first = config.general.authentication.as_ref()?.first()?;
    Some((first.username.clone(), first.password.clone()))
}

pub fn set_proxy_mode(mode: i32) -> std::result::Result<(), String> {
    if !(0..=3).contains(&mode) {
        return Err(format!("Unsupported routing mode: {mode}"));
    }
    crate::engine::set_runtime_proxy_mode(mode);

    #[cfg(target_os = "android")]
    {
        crate::netstack::set_android_proxy_mode(mode);
    }

    #[cfg(windows)]
    {
        crate::netstack::set_windows_proxy_mode(mode);
    }

    let mode_str = match mode {
        1 => "global",
        2 => "direct",
        3 => "rule",
        _ => "config",
    };
    tracing::info!("Proxy mode set to {} ({})", mode_str, mode);
    Ok(())
}

pub fn get_proxy_mode() -> std::result::Result<i32, String> {
    Ok(crate::engine::get_runtime_proxy_mode())
}

// ============== Platform-Specific API (Design Document Compliant) ==============
pub fn set_vpn_fd(fd: i32) {
    #[cfg(target_os = "android")]
    crate::netstack::set_android_vpn_fd(fd);
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::netstack::set_ios_vpn_fd(fd);
    #[cfg(target_env = "ohos")]
    crate::netstack::set_ohos_vpn_fd(fd);
    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "macos",
        target_env = "ohos"
    )))]
    let _ = fd;
}

pub fn clear_vpn_fd() {
    #[cfg(target_os = "android")]
    crate::netstack::clear_android_vpn_fd();
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::netstack::clear_ios_vpn_fd();
    #[cfg(target_env = "ohos")]
    crate::netstack::clear_ohos_vpn_fd();
}

pub fn set_protect_socket_callback_enabled(enabled: bool) {
    #[cfg(target_os = "android")]
    {
        if enabled {
            tracing::info!("Socket protect callback enabled");
        } else {
            crate::netstack::clear_protect_callback();
            tracing::info!("Socket protect callback disabled");
        }
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = enabled;
        tracing::warn!("set_protect_socket_callback called on non-Android platform");
    }
}

pub fn start_tun_mode(
    tun_name: String,
    tun_address: String,
    tun_netmask: String,
) -> std::result::Result<(), String> {
    #[cfg(windows)]
    {
        use crate::netstack::{TunConfig, TunDevice};
        let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
        if tun_attached() {
            return Err("A TUN device is already attached".into());
        }
        tracing::info!(
            "Starting TUN mode: name={}, address={}, netmask={}",
            tun_name,
            tun_address,
            tun_netmask
        );

        let address: std::net::Ipv4Addr = tun_address
            .parse()
            .map_err(|e| format!("Invalid TUN address: {}", e))?;
        let netmask: std::net::Ipv4Addr = tun_netmask
            .parse()
            .map_err(|e| format!("Invalid TUN netmask: {}", e))?;

        let resolver = std::net::Ipv4Addr::new(198, 18, 0, 2);
        let (mtu, assign_dns) = with_instance_or((None, true), |engine| {
            let config = engine.config();
            let settings = &config.general.tun;
            if settings
                .device
                .as_ref()
                .is_some_and(|name| name != &tun_name)
            {
                return Err(CorduitError::Config(
                    "TUN device conflicts with profile".into(),
                ));
            }
            Ok((
                settings.mtu,
                settings.auto_route
                    && client_dns_settings(config)?.intercepts_udp((resolver, 53).into()),
            ))
        })
        .map_err(|e| e.to_string())?;
        crate::netstack::ensure_wintun()
            .map_err(|e| format!("Windows TUN backend unavailable: {}", e))?;
        let config = TunConfig {
            name: tun_name,
            address,
            netmask,
            mtu: mtu.unwrap_or(crate::netstack::tun::DEFAULT_TUN_MTU),
            gateway: Some(address),
            dns: if assign_dns {
                vec![resolver]
            } else {
                Vec::new()
            },
        };

        let mut tun = TunDevice::with_config(config)
            .map_err(|e| format!("Failed to create TUN device: {}", e))?;

        tun.start()
            .map_err(|e| format!("Failed to start TUN device: {}", e))?;

        handles::set_windows_tun_device(tun);
        tracing::info!("TUN mode started successfully");
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    {
        let _guard = handles::TUN_LIFECYCLE_LOCK.lock();
        let config = crate::netstack::TunConfig {
            name: tun_name,
            address: tun_address
                .parse()
                .map_err(|e| format!("Invalid TUN address: {e}"))?,
            netmask: tun_netmask
                .parse()
                .map_err(|e| format!("Invalid TUN netmask: {e}"))?,
            ..Default::default()
        };
        unix_tun::start(crate::engine::get_runtime_proxy_mode(), config).map_err(|e| e.to_string())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos", target_os = "ios")))]
    {
        let _ = (tun_name, tun_address, tun_netmask);
        Err("Use the platform VPN API on this target".into())
    }
}

pub fn stop_tun_mode() -> std::result::Result<(), String> {
    #[cfg(windows)]
    {
        let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
        let errors = stop_windows_tun_runtime();
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let status = disable_tun_mode().map_err(|e| e.to_string())?;
        status.error.map_or(Ok(()), Err)
    }
}

/// Start the engine-side transparent TCP listener used by the Android root
/// backend. Firewall installation remains outside Corduit so command parsing
/// and privilege boundaries stay in the platform layer.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn start_root_transparent_proxy() -> Result<u16> {
    let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
    with_instance(|corduit| {
        corduit
            .start_root_transparent(0)
            .map_err(CorduitError::from)
    })
}

/// Start the engine-side TPROXY TCP listener. The platform host remains
/// responsible for policy routing, packet marks and netfilter rules.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn start_root_tproxy_proxy() -> Result<u16> {
    let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
    with_instance(|corduit| corduit.start_root_tproxy(0).map_err(CorduitError::from))
}

/// Stop the engine-side transparent TCP listener. This does not stop the
/// configured proxy engine or change firewall state.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn stop_root_transparent_proxy() -> Result<()> {
    let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
    with_instance_or((), |corduit| {
        corduit.stop_root_transparent().map_err(CorduitError::from)
    })
}

pub(crate) fn stop_engine_locked() -> Result<()> {
    #[cfg(windows)]
    windows_redirect::stop();
    #[cfg(windows)]
    system_proxy::restore()?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    unix_tun::stop(true)?;
    #[cfg(windows)]
    {
        let errors = stop_windows_tun_runtime();
        if !errors.is_empty() {
            return Err(CorduitError::Routing(errors.join(", ")));
        }
    }
    #[cfg(target_os = "android")]
    if tun_attached() {
        detach_android_vpn()?;
    }

    // Close listener-owned client sockets before cancelling tracked origins.
    // Otherwise an in-flight HTTP exchange can send a synthetic 502 on stop.
    let stopped = with_instance_or(false, |corduit| {
        corduit.stop().map_err(CorduitError::from)?;
        Ok(true)
    });
    // Always release remaining relays, even if a service failed to stop.
    crate::engine::connection_tracker::global_tracker().reset();
    tracing::info!("Connection tracker reset");
    if !stopped? {
        tracing::warn!("Corduit was not initialized, nothing to stop");
        return Ok(());
    }

    *CORDUIT_INSTANCE.write() = None;

    tracing::info!("Corduit proxy server stopped successfully");
    Ok(())
}

pub fn get_corduit_status() -> Result<ProxyStatus> {
    with_instance_or(stopped_status(), running_status_of)
}

/// The status of an engine that is not running.
///
/// "Is it up?" is polled, so absence is an answer rather than a failure.
fn stopped_status() -> ProxyStatus {
    ProxyStatus {
        running: false,
        inbound_count: 0,
        outbound_count: 0,
        connection_count: 0,
        memory_usage: 0,
        uptime: 0,
    }
}

/// The status of a running engine.
fn running_status_of(corduit: &crate::engine::Corduit) -> Result<ProxyStatus> {
    #[cfg(not(any(windows, target_os = "ios")))]
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};

    let tracker = crate::engine::connection_tracker::global_tracker();
    let config = corduit.config();

    #[cfg(target_os = "ios")]
    let memory_usage = apple_metrics::resident_memory()?;
    #[cfg(windows)]
    let memory_usage = windows_metrics::resident_memory()?;
    #[cfg(not(any(windows, target_os = "ios")))]
    let memory_usage = {
        // sysinfo reports why it could not start a System; a status readout must
        // not fail because one metric is unavailable, so an error reads as
        // "unknown" (zero) and the rest of the snapshot is still returned.
        let mut sys = System::new_with_specifics(RefreshKind::nothing())
            .map_err(|error| CorduitError::Internal(format!("sysinfo: {error}")))?;
        let pid = Pid::from_u32(std::process::id());
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing().with_memory().without_tasks(),
        );
        sys.process(pid).map(|p| p.memory()).unwrap_or(0)
    };

    let uptime = corduit.uptime_secs();
    // TUN flows include idle UDP mappings and half-open TCP handshakes. The
    // public count describes the same live relays as get_active_connections.
    let connection_count = tracker.active_count() as u32;

    Ok(ProxyStatus {
        running: corduit.is_running().unwrap_or(false),
        inbound_count: config.inbounds.len() as u32,
        outbound_count: config.outbounds.len() as u32,
        connection_count,
        memory_usage,
        uptime,
    })
}

pub fn test_config(config_json: String) -> Result<bool> {
    let (core_config, providers) = parse_ffi_profile(&config_json)?;
    Ok(
        crate::engine::config::validator::ConfigValidator::validate_with_providers(
            &core_config,
            &providers.proxy_providers,
        )
        .is_ok()
            && crate::engine::ProxyManager::new_with_providers(
                core_config,
                providers.rule_providers,
                providers.proxy_providers,
            )
            .is_ok(),
    )
}

pub fn get_logs(lines: Option<u32>) -> Result<Vec<String>> {
    let max_lines = lines.unwrap_or(100) as usize;
    let logs = crate::engine::logging::get_recent_logs(max_lines);
    if logs.is_empty() {
        Ok(vec![
            "[INFO] Corduit log buffer initialized. Logs will appear here.".to_string(),
        ])
    } else {
        Ok(logs)
    }
}

/// Clear the process-owned log ring. New events can arrive after this call.
pub fn clear_logs() -> Result<()> {
    crate::engine::logging::clear_logs();
    Ok(())
}

/// Change the console log level of the running engine.
///
/// The string is parsed with the same vocabulary the configuration uses, and
/// the filter is then actually swapped. A level that cannot be applied —
/// logging installed by someone else, or `silent` at startup, where no
/// subscriber exists to retarget — is an error rather than a silent success: a
/// caller who believed the level had changed would be debugging a level that
/// was never in effect.
pub fn set_log_level(level: String) -> Result<()> {
    let parsed = crate::engine::config::LogLevel::parse(level.trim().to_ascii_lowercase().as_str())
        .ok_or_else(|| CorduitError::Parse(format!("Invalid log level: {level}")))?;

    crate::engine::logging::set_log_level(parsed)?;
    tracing::info!("Console log level changed to {}", parsed.as_str());
    Ok(())
}

#[cfg(not(any(windows, target_os = "ios")))]
pub fn get_system_info() -> Result<SystemInfo> {
    use sysinfo::{
        CpuRefreshKind, MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind,
        System,
    };

    // Keep CPU samples between calls; never scan other processes or enumerate
    // per-thread /proc entries merely to display this application's RSS.
    // The sampler is one per process, and creating it can fail; the failure is
    // kept as the value so the endpoint can say *why* instead of inventing zeroes.
    static MONITOR: std::sync::LazyLock<std::result::Result<parking_lot::Mutex<System>, String>> =
        std::sync::LazyLock::new(|| {
            System::new_with_specifics(
                RefreshKind::nothing().with_cpu(CpuRefreshKind::nothing().with_usage()),
            )
            .map(parking_lot::Mutex::new)
            .map_err(|error| error.to_string())
        });
    static PHYSICAL_CORES: std::sync::LazyLock<Option<usize>> =
        std::sync::LazyLock::new(|| System::physical_core_count().ok());

    let platform = if cfg!(target_env = "ohos") {
        "HarmonyOS".to_string()
    } else if cfg!(target_os = "linux") {
        "Linux".to_string()
    } else if cfg!(target_os = "macos") {
        "macOS".to_string()
    } else if cfg!(target_os = "ios") {
        "iOS".to_string()
    } else if cfg!(target_os = "android") {
        "Android".to_string()
    } else {
        "Unknown".to_string()
    };

    let version = env!("CARGO_PKG_VERSION").to_string();

    let monitor = MONITOR
        .as_ref()
        .map_err(|error| CorduitError::Internal(format!("sysinfo: {error}")))?;
    let mut sys = monitor.lock();
    sys.refresh_cpu_usage();
    sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
    if let Ok(pid) = sysinfo::get_current_pid() {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing().with_memory().without_tasks(),
        );
    }

    let memory_total = sys.total_memory();
    let memory_used = sysinfo::get_current_pid()
        .ok()
        .and_then(|pid| sys.process(pid))
        .map(|process| process.memory())
        .unwrap_or_default();
    let cpu_threads = sys.cpus().len() as u32;
    let cpu_cores = (*PHYSICAL_CORES).map(|c| c as u32).unwrap_or(cpu_threads);

    let cpu_name = get_cpu_name(&sys);
    let cpu_usage = if sys.cpus().is_empty() {
        0.0
    } else {
        sys.cpus().iter().map(|cpu| cpu.usage() as f64).sum::<f64>() / sys.cpus().len() as f64
    };

    Ok(SystemInfo {
        platform,
        version,
        memory_total,
        memory_used,
        cpu_cores,
        cpu_threads,
        cpu_name,
        cpu_usage,
    })
}

#[cfg(not(any(windows, target_os = "ios")))]
fn get_cpu_name(sys: &sysinfo::System) -> String {
    let sysinfo_name = sys
        .cpus()
        .first()
        .map(|cpu| cpu.brand().to_string())
        .unwrap_or_default();

    if !sysinfo_name.is_empty() && sysinfo_name != "Unknown" && !sysinfo_name.contains("Unknown") {
        return sysinfo_name;
    }

    #[cfg(target_os = "android")]
    {
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            for line in cpuinfo.lines() {
                if line.starts_with("Hardware")
                    && let Some(value) = line.split(':').nth(1)
                {
                    let name = value.trim();
                    if !name.is_empty() {
                        return name.to_string();
                    }
                }
            }
            for line in cpuinfo.lines() {
                if line.starts_with("model name")
                    && let Some(value) = line.split(':').nth(1)
                {
                    let name = value.trim();
                    if !name.is_empty() {
                        return name.to_string();
                    }
                }
            }
            for line in cpuinfo.lines() {
                if line.starts_with("Processor")
                    && !line.starts_with("Processors")
                    && let Some(value) = line.split(':').nth(1)
                {
                    let name = value.trim();
                    if !name.is_empty() {
                        return name.to_string();
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            for line in cpuinfo.lines() {
                if line.starts_with("model name")
                    && let Some(value) = line.split(':').nth(1)
                {
                    let name = value.trim();
                    if !name.is_empty() {
                        return name.to_string();
                    }
                }
            }
        }
    }
    if !sysinfo_name.is_empty() {
        sysinfo_name
    } else {
        "Unknown CPU".to_string()
    }
}

#[cfg(windows)]
pub fn get_system_info() -> Result<SystemInfo> {
    windows_metrics::system_info()
}

#[cfg(target_os = "ios")]
pub fn get_system_info() -> Result<SystemInfo> {
    Ok(apple_metrics::system_info()?)
}

pub fn get_version() -> String {
    format!("Corduit v{}", env!("CARGO_PKG_VERSION"))
}

/// The general settings the controller's `/configs` route reports.
///
/// A plain struct rather than a DTO: it is read inside the process by the
/// controller, which reshapes it into the payload that route serves.
#[derive(Debug, Clone)]
pub struct GeneralSnapshot {
    /// The configured mode, spelled `rule` / `global` / `direct`.
    pub mode: String,
    /// The runtime override: `1` global, `2` direct, `3` rule, `0` none.
    pub runtime_mode: i32,
    /// The configured log level.
    pub log_level: String,
    /// Whether the inbound listeners accept remote clients.
    pub allow_lan: bool,
    /// The address the inbounds bind to.
    pub bind_address: String,
    /// Whether IPv6 is enabled for outbound dialling.
    pub ipv6: bool,
    /// Whether host-name resolution races its candidate addresses.
    pub tcp_concurrent: bool,
    /// The SOCKS inbound port, when one is configured.
    pub socks_port: Option<u16>,
    /// The mixed inbound port, when one is configured.
    pub mixed_port: Option<u16>,
}

/// Read the live general settings, straight from the running engine so that a
/// reload is visible immediately.
pub fn get_general_snapshot() -> std::result::Result<GeneralSnapshot, String> {
    with_instance_legacy(general_snapshot_of)
}

/// The general settings of one engine instance.
///
/// Split out so the public function above does nothing but acquire the engine.
fn general_snapshot_of(
    corduit: &crate::engine::Corduit,
) -> std::result::Result<GeneralSnapshot, String> {
    let config = corduit.config();
    let general = &config.general;

    Ok(GeneralSnapshot {
        mode: general.mode.as_str().to_string(),
        // The runtime mode is process-global rather than part of the loaded
        // configuration, so it is read from the engine.
        runtime_mode: crate::engine::get_runtime_proxy_mode(),
        log_level: general.log_level.as_str().to_string(),
        allow_lan: general.allow_lan,
        bind_address: general.bind_address.clone(),
        ipv6: general.ipv6,
        tcp_concurrent: general.tcp_concurrent,
        socks_port: general.socks_port,
        mixed_port: general.mixed_port,
    })
}

/// Get build information
pub fn get_build_info() -> String {
    let target = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_env = "ohos") {
        "harmonyos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "unknown"
    };
    format!(
        "Corduit v{}\nBuilt with Rust\nTarget: {}",
        env!("CARGO_PKG_VERSION"),
        target
    )
}

pub(crate) struct ProfileProviders {
    pub(crate) rule_providers: Vec<RuleProviderConfig>,
    pub(crate) proxy_providers: Vec<ProxyProviderConfig>,
}

pub(crate) fn parse_ffi_profile(input: &str) -> Result<(Config, ProfileProviders)> {
    let (value, proxy_providers, rule_providers) = crate::engine::config::split_ffi_profile(input)
        .map_err(|e| CorduitError::Parse(e.to_string()))?;
    let config = nextjson::from_value(value).map_err(|error| {
        CorduitError::Parse(format!("Invalid JSON engine configuration: {error}"))
    })?;
    Ok((
        convert_ffi_config_to_core(config)?,
        ProfileProviders {
            proxy_providers,
            rule_providers,
        },
    ))
}

fn convert_ffi_config_to_core(ffi_config: CorduitConfig) -> Result<Config> {
    use crate::engine::config::*;
    let general = GeneralConfig {
        sniffer: ffi_config.general.sniffer,
        tun: ffi_config.general.tun,
        socks_port: ffi_config.general.socks_port,
        mixed_port: ffi_config.general.mixed_port,
        authentication: ffi_config.general.authentication.map(|auths| {
            auths
                .into_iter()
                .map(|auth| AuthenticationConfig {
                    username: auth.username,
                    password: auth.password,
                })
                .collect()
        }),
        allow_lan: ffi_config.general.allow_lan,
        bind_address: ffi_config.general.bind_address,
        mode: Mode::parse(&ffi_config.general.mode)
            .ok_or_else(|| CorduitError::Config("Invalid general.mode".into()))?,
        log_level: LogLevel::parse(&ffi_config.general.log_level)
            .ok_or_else(|| CorduitError::Config("Invalid general.log_level".into()))?,
        ipv6: ffi_config.general.ipv6,
        tcp_concurrent: ffi_config.general.tcp_concurrent,
        tcp_idle_timeout_secs: ffi_config.general.tcp_idle_timeout_secs,
        udp_idle_timeout_secs: ffi_config.general.udp_idle_timeout_secs,
        external_controller: ffi_config.general.external_controller,
        external_ui: ffi_config.general.external_ui,
        secret: ffi_config.general.secret,
    };

    // Start from the engine defaults and override only what the caller sent, so
    // a field the caller does not know about keeps its default instead of being
    // flattened to the zero value.
    let mut dns = DnsConfig::default();
    dns.enable = ffi_config.dns.enable;
    dns.ipv6 = ffi_config.dns.ipv6.unwrap_or(true);
    dns.listen = ffi_config.dns.listen;
    dns.nameservers = ffi_config.dns.nameservers;
    dns.fallback = ffi_config.dns.fallback;
    dns.enhanced_mode = DnsMode::parse(&ffi_config.dns.enhanced_mode)
        .ok_or_else(|| CorduitError::Config("Invalid dns.enhanced_mode".into()))?;
    dns.nameserver_policy = ffi_config.dns.nameserver_policy;
    dns.default_nameserver = ffi_config.dns.default_nameserver;
    dns.proxy_server_nameserver = ffi_config.dns.proxy_server_nameserver;
    dns.proxy_server_nameserver_policy = ffi_config.dns.proxy_server_nameserver_policy;
    dns.proxy_server_hosts = ffi_config.dns.proxy_server_hosts;
    dns.direct_nameserver = ffi_config.dns.direct_nameserver;
    dns.direct_nameserver_follow_policy = ffi_config.dns.direct_nameserver_follow_policy;
    dns.use_local_host_item_for_proxy = ffi_config.dns.use_local_host_item_for_proxy;
    dns.encrypted_dns_follow_outbound_mode = ffi_config.dns.encrypted_dns_follow_outbound_mode;
    dns.concurrent_encrypted_dns = ffi_config.dns.concurrent_encrypted_dns;
    dns.fake_ip_filter = ffi_config.dns.fake_ip_filter;
    dns.fake_ip_filter_mode = ffi_config.dns.fake_ip_filter_mode;
    dns.always_real_ip = ffi_config.dns.always_real_ip;
    dns.hosts = ffi_config.dns.hosts;
    dns.aliases = ffi_config.dns.aliases;
    if let Some(filter) = ffi_config.dns.fallback_filter {
        if let Some(geoip) = filter.geoip {
            dns.fallback_filter.geoip = geoip;
        }
        if let Some(code) = filter.geoip_code {
            dns.fallback_filter.geoip_code = code;
        }
        dns.fallback_filter.ipcidr = filter.ipcidr;
        dns.fallback_filter.domain = filter.domain;
    }
    if let Some(range) = ffi_config.dns.fake_ip_range {
        dns.fake_ip_range = range;
    }
    if let Some(use_hosts) = ffi_config.dns.use_hosts {
        dns.use_hosts = use_hosts;
    }
    if let Some(cache_size) = ffi_config.dns.cache_size {
        dns.cache_size = cache_size;
    }
    if let Some(value) = ffi_config.dns.query_budget_ms {
        dns.query_budget_ms = value;
    }
    if let Some(value) = ffi_config.dns.max_ttl_cap {
        dns.max_ttl_cap = value;
    }
    if let Some(value) = ffi_config.dns.negative_ttl_cap {
        dns.negative_ttl_cap = value;
    }
    if let Some(value) = ffi_config.dns.stale_window_secs {
        dns.stale_window_secs = value;
    }
    dns.dnssec = ffi_config.dns.dnssec;
    dns.dnssec_trust_anchors = ffi_config.dns.dnssec_trust_anchors;
    dns.persist = ffi_config.dns.persist;
    if let Some(fake_ip_ttl) = ffi_config.dns.fake_ip_ttl {
        dns.fake_ip_ttl = fake_ip_ttl;
    }

    let inbounds = ffi_config
        .inbounds
        .into_iter()
        .map(|inbound| -> Result<InboundConfig> {
            let opts = decode_options("inbound", &inbound.tag, &inbound.options)?;
            let inbound_type = parse_inbound_type(&inbound.inbound_type, &inbound.tag)?;

            Ok(InboundConfig {
                inbound_type,
                tag: inbound.tag,
                listen: inbound.listen,
                port: inbound.port,
                options: opts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let outbounds = ffi_config
        .outbounds
        .into_iter()
        .map(|outbound| -> Result<OutboundConfig> {
            let mut opts = decode_options("outbound", &outbound.tag, &outbound.options)?;
            let outbound_type =
                parse_outbound_type(&outbound.outbound_type, &outbound.tag, &mut opts)?;

            Ok(OutboundConfig {
                outbound_type,
                tag: outbound.tag,
                server: outbound.server,
                port: outbound.port,
                options: opts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let convert = |rule: crate::types::RuleConfig| -> Result<RuleConfig> {
        let normalized = rule.rule_type.replace('_', "-").to_lowercase();
        let rule_type = parse_rule_type(&normalized)?;
        Ok(RuleConfig {
            rule_type,
            payload: rule.payload,
            outbound: rule.outbound,
            process_name: rule.process_name,
            no_resolve: rule.no_resolve,
            extended_matching: rule.extended_matching,
            pre_matching: rule.pre_matching,
            reject_tinygif: rule.reject_tinygif,
            reject_drop: rule.reject_drop,
            rules: rule.rules,
        })
    };
    let rules = ffi_config
        .rules
        .into_iter()
        .map(convert)
        .collect::<Result<_>>()?;
    let sub_rules = ffi_config
        .sub_rules
        .into_iter()
        .map(|(name, rules)| {
            Ok((
                name,
                rules.into_iter().map(convert).collect::<Result<Vec<_>>>()?,
            ))
        })
        .collect::<Result<_>>()?;
    Ok(Config {
        general,
        dns,
        inbounds,
        outbounds,
        rules,
        sub_rules,
        wasm_scripts: ffi_config.wasm_scripts,
    })
}

fn local_proxy_addr(config: &Config, port: u16) -> Result<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let listen = config
        .inbounds
        .iter()
        .find(|inbound| inbound.port == port)
        .map(|inbound| inbound.listen.as_str())
        .unwrap_or(config.general.bind_address.as_str())
        .trim();
    let host = listen
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(listen);
    let bind_ip = host.parse::<IpAddr>().map_err(|error| {
        CorduitError::Config(format!(
            "Invalid local proxy listen address '{listen}': {error}"
        ))
    })?;
    let loopback = match bind_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    Ok(SocketAddr::new(loopback, port))
}

pub(crate) fn tun_attached() -> bool {
    #[cfg(windows)]
    {
        handles::WINDOWS_TUN_DEVICE.read().is_some()
            || handles::get_windows_route_manager().is_some()
    }
    #[cfg(target_os = "android")]
    {
        unix_tun::RUNTIME.lock().device.is_some() || handles::get_android_vpn_processor().is_some()
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    {
        unix_tun::RUNTIME.lock().device.is_some()
    }
    #[cfg(not(any(
        windows,
        target_os = "android",
        target_os = "linux",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        false
    }
}

#[cfg(windows)]
fn windows_route_hosts(config: &Config) -> std::collections::BTreeSet<&str> {
    config
        .outbounds
        .iter()
        .filter(|o| o.port.is_some())
        .filter_map(|o| o.server.as_deref())
        .collect()
}

fn validate_tun_transition(current: &Config, new: &Config, attached: bool) -> Result<()> {
    #[cfg(windows)]
    system_proxy::validate_reload(new)?;
    if current.general.tun.enable != new.general.tun.enable {
        return Err(CorduitError::Config(
            "Changing tun.enable requires a restart".into(),
        ));
    }
    if attached {
        validate_tun_reload(current, new)?;
    }
    Ok(())
}

fn validate_tun_reload(current: &Config, new: &Config) -> Result<()> {
    #[cfg(windows)]
    {
        if windows_route_hosts(current) != windows_route_hosts(new) {
            return Err(CorduitError::Config(
                "Stop TUN before changing Windows route exclusions".into(),
            ));
        }
        if crate::dns::trusted::servers().is_empty()
            && crate::dns::engine_resolver::resolver().is_some()
            && crate::dns::engine_resolver::EngineResolver::from_settings(
                new.dns.resolver_settings(),
            )
            .is_none()
        {
            return Err(CorduitError::Config(
                "Windows TUN requires an independent DNS resolver".into(),
            ));
        }
    }
    fn credentials(config: &Config) -> Option<(&str, &str)> {
        let user = config.general.authentication.as_ref()?.first()?;
        Some((&user.username, &user.password))
    }
    if tun_proxy_addr(current)? != tun_proxy_addr(new)?
        || credentials(current) != credentials(new)
        || current.general.tun != new.general.tun
        || current.general.ipv6 != new.general.ipv6
        || current.dns.ipv6 != new.dns.ipv6
        || current.dns.enhanced_mode != new.dns.enhanced_mode
        || current.dns.fake_ip_range != new.dns.fake_ip_range
        || current.dns.fake_ip_filter != new.dns.fake_ip_filter
        || current.dns.fake_ip_filter_mode != new.dns.fake_ip_filter_mode
        || current.dns.always_real_ip != new.dns.always_real_ip
        || current.dns.fake_ip_ttl != new.dns.fake_ip_ttl
        || current.dns.use_hosts != new.dns.use_hosts
        || current.dns.hosts != new.dns.hosts
        || current.dns.aliases != new.dns.aliases
    {
        return Err(CorduitError::Config(
            "Stop TUN before changing its device, routes, SOCKS5 endpoint, credentials or client DNS settings"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn tun_proxy_addr(config: &Config) -> Result<std::net::SocketAddr> {
    use crate::engine::InboundType;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    config
        .inbounds
        .iter()
        .filter_map(|inbound| {
            if !matches!(
                inbound.inbound_type,
                InboundType::Socks5 | InboundType::Mixed
            ) || inbound.port == 0
            {
                return None;
            }
            let listen = inbound.listen.trim();
            let ip = listen
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(listen)
                .parse::<IpAddr>()
                .ok()?;
            let ip = match ip {
                ip if ip.is_loopback() => ip,
                IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
                IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
                _ => return None,
            };
            Some(SocketAddr::new(ip, inbound.port))
        })
        .min_by_key(|addr| {
            if Some(addr.port()) == config.general.mixed_port {
                0
            } else if Some(addr.port()) == config.general.socks_port {
                1
            } else {
                2
            }
        })
        .ok_or_else(|| {
            CorduitError::Config("TUN needs a loopback-accessible SOCKS5 or mixed inbound".into())
        })
}

fn parse_proxy_mode(value: &str) -> Result<i32> {
    match value.trim().to_ascii_lowercase().as_str() {
        "global" => Ok(1),
        "direct" => Ok(2),
        "rule" => Ok(3),
        unsupported => Err(CorduitError::Config(format!(
            "Unsupported proxy mode '{unsupported}'"
        ))),
    }
}

fn parse_inbound_type(value: &str, tag: &str) -> Result<crate::engine::InboundType> {
    use crate::engine::InboundType;

    InboundType::parse(&value.to_ascii_lowercase()).ok_or_else(|| {
        CorduitError::Config(format!(
            "Unsupported inbound protocol '{value}' for '{tag}'"
        ))
    })
}

fn parse_outbound_type(
    value: &str,
    tag: &str,
    options: &mut HashMap<String, nextjson::Value>,
) -> Result<crate::engine::OutboundType> {
    use crate::engine::OutboundType;

    // Older control clients use a distinct spelling for the multi-hop group.
    if value.eq_ignore_ascii_case("relay-chain") {
        return Ok(OutboundType::Relay);
    }
    crate::engine::OutboundConfig::decode_type(&value.to_ascii_lowercase(), options)
        .map_err(|err| CorduitError::Config(format!("Invalid outbound '{tag}' ({value}): {err}")))
}

fn parse_rule_type(value: &str) -> Result<crate::engine::RuleType> {
    crate::engine::RuleType::parse(value)
        .ok_or_else(|| CorduitError::Config(format!("Unsupported routing rule type '{value}'")))
}

fn decode_options(kind: &str, tag: &str, raw: &str) -> Result<HashMap<String, nextjson::Value>> {
    if raw.trim().is_empty() {
        return Ok(HashMap::new());
    }

    let options = nextjson::from_str::<crate::common::json_map::CheckedValue>(raw)
        .and_then(|value| value.into_object())
        .map_err(|error| {
            CorduitError::Config(format!("Invalid {kind} options for '{tag}': {error}"))
        })?;
    let reserved = match kind {
        "inbound" => crate::engine::InboundConfig::RESERVED_FIELDS,
        "outbound" => crate::engine::OutboundConfig::RESERVED_FIELDS,
        _ => return Err(CorduitError::Config("Unknown options type".into())),
    };
    if let Some(key) = reserved.into_iter().find(|key| options.contains_key(key)) {
        return Err(CorduitError::Config(format!(
            "Invalid {kind} options for '{tag}': reserved field '{key}'"
        )));
    }
    Ok(options.into_iter().collect())
}

// ============== Latency Testing ==============
pub fn test_proxy_latency(server: String, port: u16, timeout_ms: u32) -> Result<LatencyTestResult> {
    use std::time::{Duration, Instant};

    let proxy_name = format!("{}:{}", server, port);
    let timeout_duration = Duration::from_millis(timeout_ms as u64);

    let proxy_addr = with_instance_or(
        std::net::SocketAddr::from(([127, 0, 0, 1], 7890)),
        |corduit| {
            let config = corduit.config();
            let mut port = 7890u16;
            for inbound in &config.inbounds {
                if matches!(
                    inbound.inbound_type,
                    crate::engine::InboundType::Mixed | crate::engine::InboundType::Http
                ) {
                    port = inbound.port;
                    break;
                }
            }
            local_proxy_addr(config, port)
        },
    )?;

    let test_url = "http://www.gstatic.com/generate_204";
    let start = Instant::now();
    let result =
        test_via_http_proxy(test_url, proxy_addr, timeout_duration).map(|()| start.elapsed());
    Ok(probe_result(proxy_name, result))
}

pub fn test_outbound_latency(outbound_name: String, timeout_ms: u32) -> Result<LatencyTestResult> {
    use std::time::Duration;

    let timeout_duration = Duration::from_millis(timeout_ms as u64);
    let test_url = "http://www.gstatic.com/generate_204";

    let proxy = with_instance_or(None, |corduit| {
        let proxy_manager = corduit.proxy_manager();
        Ok(proxy_manager.outbound_manager().get_proxy(&outbound_name))
    })?;

    let result = proxy
        .ok_or_else(|| "Outbound not found".to_owned())
        .and_then(|proxy| {
            proxy
                .test_http_latency(test_url, timeout_duration)
                .map_err(|error| error.to_string())
        });
    Ok(probe_result(outbound_name, result))
}

fn probe_host(server: &str) -> &str {
    server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
        .unwrap_or(server)
}

fn probe_result(
    proxy_name: String,
    result: std::result::Result<std::time::Duration, String>,
) -> LatencyTestResult {
    LatencyTestResult {
        proxy_name,
        latency_ms: result
            .as_ref()
            .ok()
            .map(|elapsed| elapsed.as_millis().min(u32::MAX as u128) as u32),
        success: result.is_ok(),
        error: result.err(),
    }
}

pub fn test_tcp_connectivity(
    server: String,
    port: u16,
    timeout_ms: u32,
) -> Result<LatencyTestResult> {
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_millis(timeout_ms.into());
    let result = crate::common::socket::connect_host(probe_host(&server), port, timeout)
        .map(|_| start.elapsed())
        .map_err(|e| format!("Connection failed: {e}"));
    Ok(probe_result(format!("{server}:{port}"), result))
}

pub fn test_shadowsocks_latency(
    server: String,
    port: u16,
    password: String,
    cipher: String,
    timeout_ms: u32,
) -> Result<LatencyTestResult> {
    use crate::engine::outbound::{OutboundProxy, ShadowsocksOutbound};

    let timeout = std::time::Duration::from_millis(timeout_ms.into());
    let result = ShadowsocksOutbound::new(crate::engine::OutboundConfig {
        tag: "ss-probe".into(),
        outbound_type: crate::engine::OutboundType::Shadowsocks,
        server: Some(probe_host(&server).to_owned()),
        port: Some(port),
        options: HashMap::from([
            ("password".into(), password.into()),
            ("cipher".into(), cipher.into()),
            ("udp".into(), false.into()),
        ]),
    })
    .and_then(|proxy| proxy.test_http_latency("http://www.gstatic.com/generate_204", timeout))
    .map_err(|error| error.to_string());
    Ok(probe_result(format!("{server}:{port}"), result))
}

fn test_via_http_proxy(
    url: &str,
    proxy_addr: std::net::SocketAddr,
    timeout: std::time::Duration,
) -> std::result::Result<(), String> {
    let client = crate::common::HttpClient::new()
        .with_proxy(proxy_addr)
        .with_timeout(timeout);

    match client.get(url) {
        Ok(response) => {
            if response.is_success() || response.status() == 204 {
                Ok(())
            } else {
                Err(format!("HTTP {}", response.status()))
            }
        }
        Err(e) => Err(format!("{}", e)),
    }
}

pub fn test_proxies_latency(
    proxies: Vec<(String, u16)>,
    timeout_ms: u32,
) -> Result<Vec<LatencyTestResult>> {
    let mut results = Vec::new();
    for (server, port) in proxies {
        if let Ok(r) = test_proxy_latency(server, port, timeout_ms) {
            results.push(r);
        }
    }
    Ok(results)
}

// ============== Proxy Group Selection ==============
pub fn select_proxy_in_group(group_name: String, proxy_name: String) -> Result<bool> {
    tracing::info!("Selecting proxy in group: group='{group_name}', proxy='{proxy_name}'");
    set_selector(&group_name, &proxy_name)
}

pub fn get_selected_proxy_in_group(group_name: String) -> Result<Option<String>> {
    with_instance_or(None, |corduit| {
        let proxy_manager = corduit.proxy_manager();
        Ok(proxy_manager
            .outbound_manager()
            .get_selector_proxy(&group_name))
    })
}

// ============== TUN Mode ==============
pub fn is_wintun_available() -> bool {
    crate::netstack::check_wintun_available()
}

/// Whether this process holds an elevated (administrator) token.
///
/// Creating a Wintun adapter requires it, and the app needs the answer before
/// it even tries: a TUN switch that fails with a bare OS error is a support
/// ticket, while "restart as administrator" is an instruction. Always `false`
/// off Windows, where the concept does not exist.
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token = windows::Win32::Foundation::HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0u32;
            let queried = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
            .is_ok();
            let _ = CloseHandle(token);
            queried && elevation.TokenIsElevated != 0
        }
    }

    #[cfg(not(windows))]
    {
        false
    }
}

pub fn enable_tun_mode() -> Result<TunStatus> {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    let mode = "global";
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    let mode = "rule";

    enable_tun_mode_with_mode(mode.to_string())
}

#[cfg(windows)]
/// Restrict new non-loopback connections from the selected PIDs to the active
/// Wintun adapter. Call after enabling capture. Pass `&[]` to remove the policy.
pub fn set_windows_tun_process_guard(pids: &[u32]) -> Result<()> {
    let _lifecycle = handles::TUN_LIFECYCLE_LOCK.lock();
    let Some(mut routes) = handles::get_windows_route_manager_mut() else {
        return if pids.is_empty() {
            Ok(())
        } else {
            Err(CorduitError::Routing("Windows TUN is inactive".into()))
        };
    };
    routes
        .set_process_guard(pids)
        .map_err(CorduitError::Routing)
}

#[cfg(windows)]
fn stop_windows_tun_runtime() -> Vec<String> {
    if let Some(mut routes) = handles::take_windows_route_manager()
        && let Err(error) = routes.disable_global_mode()
    {
        handles::set_windows_route_manager(routes);
        return vec![format!("failed to restore routes: {error}")];
    }

    crate::dns::trusted::clear();
    if let Some(processor) = handles::take_windows_vpn_processor() {
        processor.stop();
        processor.reset();
    }
    if let Some(mut device) = handles::take_windows_tun_device()
        && let Err(error) = device.stop()
    {
        handles::set_windows_tun_device(device);
        return vec![format!("failed to stop TUN device: {error}")];
    }
    // Local HTTP and SOCKS listeners continue using the selected routing mode.
    Vec::new()
}

pub fn enable_tun_mode_with_mode(mode: String) -> Result<TunStatus> {
    let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
    enable_tun_mode_locked(mode)
}

pub(crate) fn enable_tun_mode_locked(mode: String) -> Result<TunStatus> {
    let mode_int = parse_proxy_mode(&mode)?;

    #[cfg(target_os = "windows")]
    {
        use crate::netstack::{TunConfig, TunDevice, WindowsRouteManager, WindowsVpnProcessor};
        tracing::info!(%mode, "Enabling Windows TUN");
        let (proxy_addr, proxy_servers, credentials, (dns, filter), settings) =
            match with_instance(|engine| {
                if !engine.is_running()? {
                    return Err(CorduitError::Network("Proxy service is stopped".into()));
                }
                let config = engine.config();
                let hosts = windows_route_hosts(config)
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                Ok((
                    tun_proxy_addr(config)?,
                    hosts,
                    tun_proxy_credentials(config),
                    client_dns_policy(engine)?,
                    config.general.tun.clone(),
                ))
            }) {
                Ok(settings) => settings,
                Err(error) => return tun_status_with_error(error.to_string()),
            };
        if let Err(error) = crate::netstack::ensure_wintun() {
            return tun_status_with_error(format!("Windows TUN backend unavailable: {error}"));
        }
        if let Err(error) =
            crate::netstack::solidtcp::stack::verify_socks_inbound(proxy_addr, credentials.as_ref())
        {
            return tun_status_with_error(format!("Local SOCKS inbound is unavailable: {error}"));
        }
        if proxy_servers.is_empty() && mode_int == crate::engine::proxy_mode::GLOBAL {
            return tun_status_with_error("TUN capture has no configured proxy server".into());
        }
        let name = settings.device.as_deref().unwrap_or("Corduit");
        let prefixes = settings.exclusions()?;
        let mut network = match crate::netstack::windows_route::Network::snapshot_for(
            name,
            settings.interface.as_deref(),
        ) {
            Ok(network) => network,
            Err(error) => return tun_status_with_error(error),
        };
        if settings.strict_route && !network.dual_stack() {
            return tun_status_with_error(
                "Strict routing requires IPv4 and IPv6 physical default routes".into(),
            );
        }
        if settings.auto_route && network.has_ipv6() && settings.mtu.is_some_and(|mtu| mtu < 1280) {
            return tun_status_with_error("IPv6 capture requires an MTU of at least 1280".into());
        }
        let mut excluded_addresses = std::collections::BTreeSet::new();
        let mut has_proxy = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        for server in proxy_servers {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return tun_status_with_error("Windows proxy route lookup timed out".into());
            };
            let addresses = match crate::common::socket::resolve_host_all(
                &server,
                remaining.min(std::time::Duration::from_secs(5)),
            ) {
                Ok(addresses) if !addresses.is_empty() => addresses,
                Ok(_) => return tun_status_with_error(format!("No proxy address for {server}")),
                Err(error) => {
                    return tun_status_with_error(format!(
                        "Failed to resolve proxy server {server}: {error}"
                    ));
                }
            };
            // IPv6 egress uses IPV6_UNICAST_IF. The route journal only needs IPv4 host routes.
            for address in addresses.into_iter().filter(|ip| network.supports(*ip)) {
                has_proxy = true;
                if let std::net::IpAddr::V4(ip) = address
                    && !ip.is_loopback()
                {
                    excluded_addresses.insert(ip);
                }
            }
        }

        if !has_proxy && mode_int == crate::engine::proxy_mode::GLOBAL {
            return tun_status_with_error(
                "No proxy address matches an active Windows egress".into(),
            );
        }
        if network.dns.is_empty() && crate::dns::engine_resolver::resolver().is_none() {
            return tun_status_with_error(
                "No physical or profile DNS resolver available for Windows TUN".into(),
            );
        }
        let cleanup_errors = stop_windows_tun_runtime();
        if !cleanup_errors.is_empty() {
            return tun_status_with_error(cleanup_errors.join(", "));
        }
        crate::dns::trusted::capture(std::mem::take(&mut network.dns));

        let tun_address = std::net::Ipv4Addr::new(198, 18, 0, 1);
        let resolver = std::net::Ipv4Addr::new(198, 18, 0, 2);
        let assign_dns = settings.auto_route && dns.intercepts_udp((resolver, 53).into());
        let config = TunConfig {
            name: name.to_string(),
            address: tun_address,
            netmask: std::net::Ipv4Addr::new(255, 255, 0, 0),
            mtu: settings.mtu.unwrap_or(crate::netstack::DEFAULT_TUN_MTU),
            gateway: Some(tun_address),
            dns: if assign_dns {
                vec![resolver]
            } else {
                Vec::new()
            },
        };

        let mut tun = match TunDevice::with_config(config.clone()) {
            Ok(t) => t,
            Err(e) => {
                crate::dns::trusted::clear();
                return Ok(TunStatus {
                    enabled: false,
                    interface_name: None,
                    mtu: None,
                    error: Some(format!("Failed to create TUN device: {}", e)),
                });
            }
        };

        if let Err(e) = tun.start() {
            crate::dns::trusted::clear();
            if tun.windows_luid().is_some() {
                handles::set_windows_tun_device(tun);
            }
            return Ok(TunStatus {
                enabled: false,
                interface_name: None,
                mtu: None,
                error: Some(format!(
                    "Failed to start TUN device: {}. Please run as administrator.",
                    e
                )),
            });
        }

        tracing::info!("TUN device started successfully");

        let tun_tx = match tun.get_sender() {
            Some(tx) => tx,
            None => {
                let _ = tun.stop();
                crate::dns::trusted::clear();
                return Ok(TunStatus {
                    enabled: false,
                    interface_name: None,
                    mtu: None,
                    error: Some("Failed to get TUN sender channel".to_string()),
                });
            }
        };

        let mut tun_rx = match tun.take_receiver() {
            Some(rx) => rx,
            None => {
                let _ = tun.stop();
                crate::dns::trusted::clear();
                return Ok(TunStatus {
                    enabled: false,
                    interface_name: None,
                    mtu: None,
                    error: Some("Failed to get TUN receiver channel".to_string()),
                });
            }
        };

        let processor = std::sync::Arc::new(
            WindowsVpnProcessor::try_new_with_dns_filter(
                proxy_addr,
                config.mtu,
                tun_tx,
                dns,
                credentials,
                filter,
                config.broadcast(),
            )
            .map_err(|e| {
                crate::dns::trusted::clear();
                CorduitError::Network(e.to_string())
            })?,
        );

        let processor_clone = processor.clone();
        let packet_worker = std::thread::Builder::new()
            .name("corduit-tun-packet".to_string())
            .spawn(move || {
                while let Ok(packet) = tun_rx.recv() {
                    if !processor_clone.is_running() {
                        break;
                    }
                    if let Err(e) = processor_clone.process_owned(packet) {
                        tracing::debug!("Packet processing error: {}", e);
                    }
                }
                processor_clone.stop();
            })
            .map_err(|error| {
                crate::dns::trusted::clear();
                CorduitError::Internal(format!(
                    "Failed to start the Windows TUN packet thread: {error}"
                ))
            })?;
        tun.retain_packet_worker(packet_worker);

        let id = tun
            .windows_luid()
            .ok_or_else(|| CorduitError::Internal("Missing Wintun adapter identity".into()))?;
        let mut route_manager = WindowsRouteManager::for_adapter(&config.name, tun_address, id);

        let excluded_addresses = excluded_addresses.into_iter().collect::<Vec<_>>();
        let setup = route_manager
            .enable_with_network(
                &excluded_addresses,
                &network,
                settings.auto_route,
                &prefixes,
            )
            .map_err(|e| format!("Failed to install the capture routes: {e}"))
            .and_then(|()| {
                if tun.is_running() && processor.is_running() {
                    Ok(())
                } else {
                    Err("TUN packet path stopped during startup".into())
                }
            });
        if let Err(error) = setup {
            if let Err(rollback) = route_manager.disable_global_mode() {
                handles::set_windows_vpn_processor(processor);
                handles::set_windows_route_manager(route_manager);
                handles::set_windows_tun_device(tun);
                return tun_status_with_error(format!("{error}. Retry route cleanup: {rollback}"));
            }
            processor.stop();
            processor.reset();
            crate::dns::trusted::clear();
            if let Err(cleanup) = tun.stop() {
                handles::set_windows_tun_device(tun);
                return tun_status_with_error(format!("{error}. Retry adapter cleanup: {cleanup}"));
            }
            return tun_status_with_error(error);
        }

        if let Err(e) = crate::netstack::flush_dns_cache() {
            tracing::warn!("Failed to flush DNS cache: {}", e);
        }

        handles::set_windows_vpn_processor(processor);
        handles::set_windows_route_manager(route_manager);
        handles::set_windows_tun_device(tun);
        crate::engine::set_runtime_proxy_mode(mode_int);
        crate::netstack::set_windows_proxy_mode(mode_int);
        tracing::info!("Proxy mode set to {} ({})", mode, mode_int);

        tracing::info!("=== Windows TUN mode enabled successfully ===");
        Ok(TunStatus {
            enabled: true,
            interface_name: Some(config.name),
            mtu: Some(config.mtu as u32),
            error: None,
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    {
        let result = unix_tun::start(mode_int, unix_tun::default_config());
        let mut status = unix_tun::status();
        if let Err(error) = result {
            status.error = Some(error.to_string());
        }
        Ok(status)
    }

    #[cfg(target_os = "android")]
    {
        if !start_android_vpn_inner()? {
            return tun_status_with_error("Android VPN runtime failed to start".into());
        }
        crate::engine::set_runtime_proxy_mode(mode_int);
        crate::netstack::set_android_proxy_mode(mode_int);
        get_tun_status()
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "ios",
        target_os = "android",
        target_os = "linux"
    )))]
    {
        let _ = (mode, mode_int);
        Ok(TunStatus {
            enabled: false,
            interface_name: None,
            mtu: None,
            error: Some("TUN mode is not supported on this platform.".to_string()),
        })
    }
}

pub fn disable_tun_mode() -> Result<TunStatus> {
    let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
    tracing::info!("=== Disabling TUN mode ===");

    #[cfg(target_os = "windows")]
    {
        let cleanup_errors = stop_windows_tun_runtime();
        if !cleanup_errors.is_empty() {
            return tun_status_with_error(cleanup_errors.join(", "));
        }
    }

    #[cfg(target_os = "android")]
    {
        let rooted = unix_tun::RUNTIME.lock().device.is_some();
        stop_android_vpn_inner()?;
        if !rooted {
            crate::engine::set_runtime_proxy_mode(0);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    if let Err(error) = unix_tun::stop(true) {
        let mut status = unix_tun::status();
        status.error = Some(error.to_string());
        return Ok(status);
    }

    Ok(TunStatus {
        enabled: false,
        interface_name: None,
        mtu: None,
        error: None,
    })
}

#[cfg(any(windows, target_os = "android"))]
fn tun_status_with_error(error: String) -> Result<TunStatus> {
    let mut status = get_tun_status()?;
    status.error = Some(error);
    Ok(status)
}

pub fn get_tun_status() -> Result<TunStatus> {
    #[cfg(target_os = "windows")]
    {
        let device = handles::WINDOWS_TUN_DEVICE.read();
        if let Some(device) = device.as_ref() {
            let enabled = device.is_running()
                && handles::get_windows_vpn_processor().is_some_and(|p| p.is_running());
            return Ok(TunStatus {
                enabled,
                interface_name: Some(device.config().name.clone()),
                mtu: Some(u32::from(device.config().mtu)),
                error: (!enabled).then(|| "TUN packet path is inactive".into()),
            });
        }
    }

    #[cfg(target_os = "android")]
    {
        if unix_tun::RUNTIME.lock().device.is_some() {
            return Ok(unix_tun::status());
        }
        let device = handles::ANDROID_TUN_DEVICE.lock();
        if let Some(device) = device.as_ref() {
            let enabled = device.is_running()
                && handles::get_android_vpn_processor().is_some_and(|p| p.is_running())
                && handles::ANDROID_PACKET_TASK
                    .lock()
                    .as_ref()
                    .is_some_and(|task| !task.is_finished());
            return Ok(TunStatus {
                enabled,
                interface_name: Some(device.config().name.clone()),
                mtu: Some(u32::from(device.config().mtu)),
                error: (!enabled).then(|| "Android VPN packet path is inactive".into()),
            });
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    {
        Ok(unix_tun::status())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
    Ok(TunStatus {
        enabled: false,
        interface_name: None,
        mtu: None,
        error: None,
    })
}

/// Routing mode does not own the adapter routes. Keep capture installed until
/// the tunnel is stopped; otherwise switching to rules bypasses the router.
pub fn set_windows_proxy_mode(mode: String) -> Result<bool> {
    let mode_int = parse_proxy_mode(&mode)?;
    set_proxy_mode(mode_int).map_err(CorduitError::Internal)?;
    Ok(true)
}

pub fn get_windows_proxy_mode_str() -> String {
    match crate::engine::get_runtime_proxy_mode() {
        1 => "global".to_string(),
        2 => "direct".to_string(),
        3 => "rule".to_string(),
        _ => "rule".to_string(),
    }
}

pub fn get_windows_tun_stats() -> Result<(u64, u64, u64, u64, usize, usize)> {
    #[cfg(target_os = "windows")]
    {
        if let Some(processor) = handles::get_windows_vpn_processor() {
            let stats = processor.get_traffic_stats();
            return Ok((
                stats.packets_received,
                stats.packets_sent,
                stats.bytes_received,
                stats.bytes_sent,
                stats.tcp_connections,
                stats.udp_sessions,
            ));
        }
    }

    Ok((0, 0, 0, 0, 0, 0))
}

/// Latest completed Wintun I/O interval for the active adapter.
#[cfg(windows)]
pub fn get_windows_tun_io_stats() -> Option<crate::netstack::tun::WindowsTunIoSample> {
    handles::WINDOWS_TUN_DEVICE
        .read()
        .as_ref()?
        .windows_io_sample()
}

// ============== UWP Loopback ==============

/// Whether `value` is a package family name (`<name>_<13-char hash>`).
///
/// A family name is `<identity name>_<publisher hash>`, where the identity
/// name is alphanumerics, dots and dashes and the hash is thirteen lower-case
/// alphanumerics. Accepting only that shape is what keeps the value out of the
/// command line's shoes (CWE-78): there is no room in it for whitespace,
/// quotes, `=`, a path separator or a newline, so `-n=<family>` cannot grow a
/// second argument or another option.
#[cfg(target_os = "windows")]
fn is_package_family_name(value: &str) -> bool {
    let Some((name, hash)) = value.rsplit_once('_') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && hash.len() == 13
        && hash
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// The families `CheckNetIsolation.exe LoopbackExempt -s` reports as exempt.
///
/// The tool prints numbered blocks whose `Name:` line carries the package
/// family name; the `SID:` line beside it is ignored. Values are compared
/// case-folded because the tool renders the stored name in lower case.
#[cfg(target_os = "windows")]
fn parse_loopback_exemptions(output: &str) -> std::collections::HashSet<String> {
    let mut exempt = std::collections::HashSet::new();
    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("name:") {
            let value = rest.trim();
            if is_package_family_name(value) {
                exempt.insert(value.to_string());
            }
        }
    }
    exempt
}

/// Installed, non-framework AppContainer packages as `name|family` pairs.
///
/// The pipe separator cannot occur in either field, so a line that does not
/// split into exactly two valid fields is skipped rather than guessed at.
#[cfg(target_os = "windows")]
fn parse_installed_packages(output: &str) -> Vec<(String, String)> {
    let mut packages = Vec::new();
    for line in output.lines() {
        let Some((name, family)) = line.trim().split_once('|') else {
            continue;
        };
        let name = name.trim();
        let family = family.trim().to_ascii_lowercase();
        if name.is_empty() || !is_package_family_name(&family) {
            continue;
        }
        packages.push((name.to_string(), family));
    }
    packages
}

/// List the AppContainer packages and whether each one holds a loopback
/// exemption.
///
/// `Get-AppxPackage` is the authority on what is installed; the exemption
/// state comes from `CheckNetIsolation`, which stores package family names.
/// The two are joined here so a caller renders one switch per package without
/// running either query itself — and because the state can only be changed by
/// `CheckNetIsolation`, that is the side that decides the reported value.
pub fn list_uwp_loopback() -> Result<Vec<UwpLoopbackEntry>> {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;

        let packages = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "Get-AppxPackage | Where-Object { -not $_.IsFramework } | \
                 Sort-Object -Property Name | \
                 ForEach-Object { $_.Name + '|' + $_.PackageFamilyName }",
            ])
            .output()
            .map_err(|e| CorduitError::Io(format!("failed to run Get-AppxPackage: {e}")))?;
        if !packages.status.success() {
            return Err(CorduitError::Io(format!(
                "Get-AppxPackage failed: {}",
                String::from_utf8_lossy(&packages.stderr).trim()
            )));
        }

        let exemptions = Command::new("CheckNetIsolation.exe")
            .args(["LoopbackExempt", "-s"])
            .output()
            .map_err(|e| CorduitError::Io(format!("failed to run CheckNetIsolation: {e}")))?;
        // Reading the list does not need elevation, but a policy can still
        // refuse it; treating that as "nothing is exempt" would mis-render
        // every switch, so it is reported instead.
        if !exemptions.status.success() {
            return Err(CorduitError::Io(format!(
                "CheckNetIsolation LoopbackExempt -s failed: {}",
                String::from_utf8_lossy(&exemptions.stderr).trim()
            )));
        }
        let exempt = parse_loopback_exemptions(&String::from_utf8_lossy(&exemptions.stdout));

        Ok(
            parse_installed_packages(&String::from_utf8_lossy(&packages.stdout))
                .into_iter()
                .map(|(name, family)| UwpLoopbackEntry {
                    exempt: exempt.contains(&family),
                    name,
                    family,
                })
                .collect(),
        )
    }

    #[cfg(not(target_os = "windows"))]
    {
        Ok(Vec::new())
    }
}

/// Add or remove one package's loopback exemption.
///
/// The family name is validated before it reaches the command line, and the
/// toggle itself needs an elevated token — `CheckNetIsolation` says so on
/// stderr, and that text is returned rather than replaced with a code.
pub fn set_uwp_loopback(family: &str, exempt: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;

        let family = family.trim().to_ascii_lowercase();
        if !is_package_family_name(&family) {
            return Err(CorduitError::Config(format!(
                "'{family}' is not a package family name; expected \
                 <name>_<13-character publisher hash>"
            )));
        }

        let flag = if exempt { "-a" } else { "-d" };
        let output = Command::new("CheckNetIsolation.exe")
            .args(["LoopbackExempt", flag, &format!("-n={family}")])
            .output()
            .map_err(|e| CorduitError::Io(format!("failed to run CheckNetIsolation: {e}")))?;
        if output.status.success() {
            tracing::info!(family, exempt, "UWP loopback exemption updated");
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout
        } else {
            stderr
        };
        Err(CorduitError::Io(format!(
            "CheckNetIsolation LoopbackExempt {flag} -n={family} failed: {}",
            detail.trim()
        )))
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (family, exempt);
        Err(CorduitError::Config(
            "UWP loopback exemptions exist on Windows only".to_string(),
        ))
    }
}

#[cfg(all(test, target_os = "windows"))]
mod uwp_loopback_tests {
    use super::*;

    #[test]
    fn package_family_name_shape_is_enforced() {
        assert!(is_package_family_name(
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe"
        ));
        assert!(is_package_family_name(
            "Microsoft.MicrosoftEdge_8wekyb3d8bbwe"
        ));
        assert!(!is_package_family_name(""));
        assert!(!is_package_family_name("no_underscore"));
        assert!(!is_package_family_name("Name_short"));
        assert!(!is_package_family_name("Name_8wekyb3d8bbwe extra"));
        assert!(!is_package_family_name("Name_8wekyb3d8bbwe\n-d"));
        assert!(!is_package_family_name("Na me_8wekyb3d8bbwe"));
        assert!(!is_package_family_name("Name_8WEKYB3D8BBWE"));
        assert!(!is_package_family_name("Name_8wekyb3d8bbweX"));
        assert!(!is_package_family_name("Name_8wekyb3d8bbw="));
    }

    #[test]
    fn exemption_list_parses_names_only() {
        let output = "List Loopback Exempted AppContainers\n\n\
            [1] -----------------------------------------------------------------\n\
                Name: microsoft.microsoftedge_8wekyb3d8bbwe\n\
                SID:  S-1-15-2-3624059985-2099910731-1520657006-2479315451\n\
            [2] -----------------------------------------------------------------\n\
                Name: microsoft.windowscommunicationsapps_8wekyb3d8bbwe\n\
                SID:  S-1-15-2-1771268158-1831592203-2114631840-1274560784\n";
        let exempt = parse_loopback_exemptions(output);
        assert_eq!(exempt.len(), 2);
        assert!(exempt.contains("microsoft.microsoftedge_8wekyb3d8bbwe"));
        assert!(exempt.contains("microsoft.windowscommunicationsapps_8wekyb3d8bbwe"));
        assert!(!exempt.contains("not-a-package"));
    }

    #[test]
    fn installed_packages_parse_and_reject_broken_lines() {
        let output = "Microsoft.WindowsCalculator|Microsoft.WindowsCalculator_8wekyb3d8bbwe\n\
            Microsoft.Edge|Microsoft.MicrosoftEdge_8wekyb3d8bbwe\n\
            broken line without separator\n\
            Something|not-a-family\n";
        let packages = parse_installed_packages(output);
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].0, "Microsoft.WindowsCalculator");
        assert_eq!(packages[0].1, "microsoft.windowscalculator_8wekyb3d8bbwe");
        assert_eq!(packages[1].1, "microsoft.microsoftedge_8wekyb3d8bbwe");
    }
}

// ============== Android VPN Support ==============
pub fn set_android_vpn_fd(fd: i32) {
    #[cfg(target_os = "android")]
    {
        crate::netstack::set_android_vpn_fd(fd);
        tracing::info!("Android VPN fd set to {}", fd);
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = fd;
        tracing::warn!("set_android_vpn_fd called on non-Android platform");
    }
}

pub fn get_android_vpn_fd() -> i32 {
    #[cfg(target_os = "android")]
    {
        crate::netstack::get_android_vpn_fd()
    }

    #[cfg(not(target_os = "android"))]
    {
        -1
    }
}

pub fn clear_android_vpn_fd() {
    #[cfg(target_os = "android")]
    {
        crate::netstack::clear_android_vpn_fd();
        tracing::info!("Android VPN fd cleared");
    }

    #[cfg(not(target_os = "android"))]
    {
        tracing::warn!("clear_android_vpn_fd called on non-Android platform");
    }
}

pub fn set_android_proxy_mode(mode: String) {
    let mode_int = match mode.to_lowercase().as_str() {
        "global" => 1,
        "direct" => 2,
        "rule" => 3,
        _ => 0,
    };

    crate::engine::set_runtime_proxy_mode(mode_int);
    tracing::info!("Runtime proxy mode set to {} ({})", mode, mode_int);

    #[cfg(target_os = "android")]
    {
        crate::netstack::set_android_proxy_mode(mode_int);
        tracing::info!("Android proxy mode set to {} ({})", mode, mode_int);
    }

    #[cfg(not(target_os = "android"))]
    {
        tracing::debug!("set_android_proxy_mode: mode={} applied to routing", mode);
    }
}

pub fn get_android_proxy_mode() -> String {
    match crate::engine::get_runtime_proxy_mode() {
        1 => "global".to_string(),
        2 => "direct".to_string(),
        3 => "rule".to_string(),
        _ => "rule".to_string(),
    }
}

// Apple Network Extension descriptors.
pub fn set_ios_vpn_fd(fd: i32) {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::netstack::set_ios_vpn_fd(fd);
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    let _ = fd;
}

pub fn get_ios_vpn_fd() -> i32 {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        crate::netstack::get_ios_vpn_fd()
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    {
        -1
    }
}

pub fn clear_ios_vpn_fd() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::netstack::clear_ios_vpn_fd();
}

// ============== OHOS VPN Support ==============
pub fn set_ohos_vpn_fd(fd: i32) {
    #[cfg(target_env = "ohos")]
    {
        crate::netstack::set_ohos_vpn_fd(fd);
        tracing::info!("OHOS VPN fd set to {}", fd);
    }

    #[cfg(not(target_env = "ohos"))]
    {
        let _ = fd;
        tracing::warn!("set_ohos_vpn_fd called on non-OHOS platform");
    }
}

pub fn get_ohos_vpn_fd() -> i32 {
    #[cfg(target_env = "ohos")]
    {
        crate::netstack::get_ohos_vpn_fd()
    }

    #[cfg(not(target_env = "ohos"))]
    {
        -1
    }
}

pub fn clear_ohos_vpn_fd() {
    #[cfg(target_env = "ohos")]
    {
        crate::netstack::clear_ohos_vpn_fd();
        tracing::info!("OHOS VPN fd cleared");
    }

    #[cfg(not(target_env = "ohos"))]
    {
        tracing::warn!("clear_ohos_vpn_fd called on non-OHOS platform");
    }
}

/// Record that the VpnExtensionAbility exempted the whole engine process from
/// its own tunnel (`protectProcessNet`, API 22+). When false, a per-fd
/// `protect` callback must be registered instead.
pub fn set_ohos_process_protected(protected: bool) {
    #[cfg(target_env = "ohos")]
    {
        crate::netstack::set_ohos_process_protected(protected);
    }

    #[cfg(not(target_env = "ohos"))]
    {
        let _ = protected;
    }
}

/// Start the OHOS packet path over the fd set by [`set_ohos_vpn_fd`].
///
/// Mirrors the Android path: the engine must already be running and its local
/// inbound reachable, and the sockets it dials must be exempt from the tunnel —
/// either by the process-wide exemption or by the registered protect callback.
/// Without one of the two a dial to the proxy server would re-enter the tunnel
/// and loop, so this fails instead of degrading quietly.
pub fn start_ohos_vpn() -> Result<bool> {
    let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
    start_ohos_vpn_inner()
}

fn start_ohos_vpn_inner() -> Result<bool> {
    #[cfg(target_env = "ohos")]
    {
        match unix_tun::start(
            crate::engine::get_runtime_proxy_mode(),
            unix_tun::default_config(),
        ) {
            Ok(()) => Ok(true),
            Err(error) => {
                tracing::error!("HarmonyOS VPN startup failed: {error}");
                Ok(false)
            }
        }
    }

    #[cfg(not(target_env = "ohos"))]
    {
        tracing::warn!("start_ohos_vpn called on non-OHOS platform");
        Ok(false)
    }
}

pub fn stop_ohos_vpn() -> Result<bool> {
    let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
    stop_ohos_vpn_inner()
}

fn stop_ohos_vpn_inner() -> Result<bool> {
    #[cfg(target_env = "ohos")]
    {
        unix_tun::stop(true)?;
        crate::engine::connection_tracker::global_tracker().reset();
        Ok(true)
    }

    #[cfg(not(target_env = "ohos"))]
    {
        tracing::warn!("stop_ohos_vpn called on non-OHOS platform");
        Ok(false)
    }
}

pub fn start_android_vpn() -> Result<bool> {
    let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
    start_android_vpn_inner()
}

fn start_android_vpn_inner() -> Result<bool> {
    #[cfg(target_os = "android")]
    {
        use crate::netstack::{TunConfig, TunDevice};

        if unix_tun::RUNTIME.lock().device.is_some() {
            return Err(CorduitError::Network(
                "Rooted Android tunnel is active".into(),
            ));
        }
        let fd = crate::netstack::get_android_vpn_fd();
        if fd < 0 {
            tracing::error!("Android VPN fd not set");
            return Ok(false);
        }

        tracing::info!("=== Starting Android VPN packet processing ===");
        tracing::info!("VPN fd={}", fd);

        let jni_status = crate::android_jni::get_jni_status();
        tracing::info!("JNI Status: {}", jni_status);

        if !crate::android_jni::is_jni_initialized() {
            tracing::error!("JNI bridge not initialized! Socket protection will not work.");
            return Ok(false);
        }

        if crate::netstack::has_protect_callback() {
            tracing::info!("Socket protect callback is SET");
        } else {
            tracing::error!("Socket protect callback is NOT SET! This will cause routing loops.");
            return Ok(false);
        }

        let (proxy_addr, credentials, (dns, filter), mtu) = {
            let instance = get_corduit_instance()?;
            let corduit_guard = instance.read();
            if let Some(ref corduit) = *corduit_guard {
                let is_running = corduit.is_running().unwrap_or(false);
                if !is_running {
                    tracing::error!("Corduit proxy service is NOT running! VPN will not work.");
                    tracing::error!(
                        "Please start Corduit proxy service first before enabling VPN."
                    );
                    return Ok(false);
                }
                tracing::info!("Corduit proxy service is running");

                let config = corduit.config();
                let mtu = config
                    .general
                    .tun
                    .mtu
                    .unwrap_or(crate::netstack::DEFAULT_TUN_MTU);
                config.general.tun.validate_host(mtu)?;
                (
                    tun_proxy_addr(config)?,
                    tun_proxy_credentials(config),
                    client_dns_policy(corduit)?,
                    mtu,
                )
            } else {
                tracing::error!("Corduit instance not initialized! VPN will not work.");
                return Ok(false);
            }
        };

        let proxy_port = proxy_addr.port();
        tracing::info!("Using proxy endpoint {} for Android VPN", proxy_addr);
        match crate::netstack::solidtcp::stack::verify_socks_inbound(
            proxy_addr,
            credentials.as_ref(),
        ) {
            Ok(_) => {
                tracing::info!(
                    "Proxy port {} is listening and accepting connections",
                    proxy_port
                );
            }
            Err(e) => {
                tracing::error!("Proxy port {} is NOT listening: {}", proxy_port, e);
                tracing::error!("Corduit proxy may not have started correctly");
                return Ok(false);
            }
        }

        let config = TunConfig {
            name: "tun0".to_string(),
            address: std::net::Ipv4Addr::new(198, 18, 0, 1),
            netmask: std::net::Ipv4Addr::new(255, 255, 0, 0),
            mtu,
            gateway: None,
            dns: vec![std::net::Ipv4Addr::new(198, 18, 0, 2)],
        };
        let mut device = TunDevice::with_config(config.clone())
            .map_err(|error| CorduitError::Internal(error.to_string()))?;
        let open = TunDevice::prepare_start().map_err(|e| CorduitError::Network(e.to_string()))?;
        stop_android_packet_path();
        if let Err(error) = open(&mut device) {
            tracing::error!("Failed to start Android TUN device: {}", error);
            return Ok(false);
        }

        let Some(tun_tx) = device.get_sender() else {
            let _ = device.stop();
            return Ok(false);
        };
        let Some(mut tun_rx) = device.take_receiver() else {
            let _ = device.stop();
            return Ok(false);
        };

        let processor = std::sync::Arc::new(
            crate::netstack::AndroidVpnProcessor::try_new_with_dns_filter(
                proxy_addr,
                config.mtu,
                tun_tx,
                dns,
                credentials,
                filter,
                config.broadcast(),
            )
            .map_err(|e| CorduitError::Network(e.to_string()))?,
        );
        let packet_processor = std::sync::Arc::clone(&processor);
        let packet_task = std::thread::Builder::new()
            .name("corduit-tun-packet".to_string())
            .spawn(move || {
                while let Ok(packet) = tun_rx.recv() {
                    if !packet_processor.is_running() {
                        break;
                    }
                    if let Err(error) = packet_processor.process_owned(packet) {
                        tracing::debug!("Android TUN packet processing failed: {}", error);
                    }
                }
                packet_processor.stop();
            })
            .map_err(|error| {
                CorduitError::Internal(format!(
                    "failed to spawn Android TUN packet thread: {error}"
                ))
            })?;

        handles::set_android_vpn_processor(processor);
        handles::set_android_tun_device(device);
        handles::set_android_packet_task(packet_task);

        tracing::info!("=== Android VPN packet processing started successfully ===");
        Ok(true)
    }

    #[cfg(not(target_os = "android"))]
    {
        tracing::warn!("start_android_vpn called on non-Android platform");
        Ok(false)
    }
}

pub fn stop_android_vpn() -> Result<bool> {
    let _lifecycle_guard = handles::TUN_LIFECYCLE_LOCK.lock();
    stop_android_vpn_inner()
}

#[cfg(target_os = "android")]
fn stop_android_packet_path() {
    if let Some(processor) = handles::get_android_vpn_processor() {
        processor.stop();
        processor.reset();
    }
    if let Some(mut device) = handles::take_android_tun_device()
        && let Err(error) = device.stop()
    {
        tracing::warn!("Failed to stop Android TUN device: {error}");
    }
    if let Some(task) = handles::take_android_packet_task()
        && task.join().is_err()
    {
        tracing::error!("Android packet worker panicked");
    }
    handles::clear_android_vpn_processor();
}

#[cfg(target_os = "android")]
fn detach_android_vpn() -> Result<()> {
    if unix_tun::RUNTIME.lock().device.is_some() {
        unix_tun::stop(false)?;
    }
    stop_android_packet_path();
    crate::netstack::clear_android_vpn_fd();
    tracing::info!("VPN fd cleared");
    Ok(())
}

fn stop_android_vpn_inner() -> Result<bool> {
    #[cfg(target_os = "android")]
    {
        detach_android_vpn()?;
        let tracker = crate::engine::connection_tracker::global_tracker();
        tracker.reset();
        tracing::info!("Connection tracker reset");

        tracing::info!("=== Android VPN packet processing stopped completely ===");
        Ok(true)
    }

    #[cfg(not(target_os = "android"))]
    {
        tracing::warn!("stop_android_vpn called on non-Android platform");
        Ok(false)
    }
}

#[cfg(test)]
mod config_conversion_tests {
    use super::*;

    fn parse_providers(input: &str) -> crate::engine::error::Result<ProfileProviders> {
        let (_, proxy_providers, rule_providers) = crate::engine::config::split_ffi_profile(input)?;
        Ok(ProfileProviders {
            proxy_providers,
            rule_providers,
        })
    }

    #[test]
    fn tcp_probe_accepts_both_ipv6_literal_forms() {
        let listener = match std::net::TcpListener::bind("[::1]:0") {
            Ok(listener) => listener,
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return,
            Err(e) => panic!("IPv6 loopback: {e}"),
        };
        let port = listener.local_addr().unwrap().port();
        for host in ["::1", "[::1]"] {
            let result = test_tcp_connectivity(host.into(), port, 2000).unwrap();
            assert!(result.success, "{:?}", result.error);
            assert!(listener.accept().unwrap().1.is_ipv6());
        }
    }

    #[test]
    fn rule_provider_urls_must_use_https() {
        let insecure = r#"{
            "rule_providers": [{
                "name": "proxy",
                "type": "http",
                "behavior": "domain",
                "url": "http://example.com/proxy.txt",
                "interval": 86400
            }]
        }"#;
        assert!(parse_providers(insecure).is_err());

        let secure = r#"{
            "rule_providers": [{
                "name": "proxy",
                "type": "http",
                "behavior": "domain",
                "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/proxy.txt",
                "interval": 86400
            }]
        }"#;
        assert!(parse_providers(secure).is_ok());
    }

    #[test]
    fn proxy_provider_urls_must_use_https() {
        let insecure = r#"{
            "proxy_providers": [{
                "name": "subscription",
                "type": "http",
                "url": "http://example.com/sub.txt",
                "interval": 3600
            }]
        }"#;
        assert!(parse_providers(insecure).is_err());

        let secure = r#"{
            "proxy_providers": [{
                "name": "subscription",
                "type": "http",
                "url": "https://example.com/sub.txt",
                "interval": 3600
            }]
        }"#;
        assert!(parse_providers(secure).is_ok());
    }

    #[test]
    fn proxy_provider_interval_must_be_at_least_60s() {
        let too_fast = r#"{
            "proxy_providers": [{
                "name": "subscription",
                "type": "file",
                "path": "providers/sub.txt",
                "interval": 30
            }]
        }"#;
        assert!(parse_providers(too_fast).is_err());

        let ok = r#"{
            "proxy_providers": [{
                "name": "subscription",
                "type": "file",
                "path": "providers/sub.txt",
                "interval": 60
            }]
        }"#;
        assert!(parse_providers(ok).is_ok());
    }

    #[test]
    fn file_proxy_provider_requires_path() {
        let missing_path = r#"{
            "proxy_providers": [{
                "name": "subscription",
                "type": "file",
                "interval": 3600
            }]
        }"#;
        assert!(parse_providers(missing_path).is_err());
    }

    #[test]
    fn provider_sections_require_arrays_and_unique_keys() {
        for input in [
            r#"{"rule_providers":null}"#,
            r#"{"proxy_providers":{}}"#,
            r#"{"rule_providers":[],"rule_providers":[]}"#,
            r#"{"dns":{"enable":true,"en\u0061ble":false}}"#,
            r#"{"proxy_providers":[{"name":"p","type":"file","path":"nodes","unknown":1}]}"#,
        ] {
            assert!(
                parse_providers(input).is_err(),
                "expected an error for {input}"
            );
        }
    }

    #[test]
    fn json_provider_scan_validates_escapes_in_skipped_sections() {
        let valid = r#"{"metadata":{"\u006b":["\ud83d\ude00"]},"proxy_providers":[{"name":"\u4e2d","type":"file","path":"nodes.json"}]}"#;
        assert_eq!(
            parse_providers(valid).unwrap().proxy_providers[0].name,
            "中"
        );
        for invalid in [
            r#"{"metadata":{"\ud800":true}}"#,
            r#"{"metadata":{"a":["\uDC00"]}}"#,
            r#"{"metadata":[{"a":"\q"}]}"#,
        ] {
            assert!(parse_providers(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn json_ffi_settings_use_the_engine_vocabulary() {
        let raw = r#"{
            "general":{"allow_lan":false,"bind_address":"127.0.0.1","mode":"global","log_level":"warn","ipv6":false,"tcp_concurrent":false},
            "dns":{"enable":false,"listen":"127.0.0.1:53","nameservers":[],"fallback":[],"enhanced_mode":"fake_ip","query_budget_ms":900,"max_ttl_cap":180,"negative_ttl_cap":30,"stale_window_secs":120},
            "inbounds":[],"outbounds":[],"rules":[
                {"rule_type":"IN_PORT","payload":"7890","outbound":"DIRECT"},
                {"rule_type":"in-type","payload":"socks5","outbound":"DIRECT"},
                {"rule_type":"IN-USER","payload":"alice","outbound":"DIRECT"},
                {"rule_type":"in_name","payload":"local","outbound":"DIRECT"}
            ]
        }"#;
        let (config, _) = parse_ffi_profile(raw).unwrap();
        assert!(config.dns.ipv6);
        assert_eq!(config.general.tcp_idle_timeout_secs, 90);
        assert_eq!(config.general.udp_idle_timeout_secs, 90);
        let with_timeouts = raw.replace(
            r#""general":{"#,
            r#""general":{"tcp_idle_timeout_secs":45,"udp-idle-timeout-secs":120,"#,
        );
        let timeouts = parse_ffi_profile(&with_timeouts).unwrap().0.general;
        assert_eq!(
            (
                timeouts.tcp_idle_timeout_secs,
                timeouts.udp_idle_timeout_secs
            ),
            (45, 120)
        );
        let unknown = with_timeouts.replace("udp-idle-timeout-secs", "udp-idle-timeout-sec");
        assert!(parse_ffi_profile(&unknown).is_err());
        let aliases = raw.replace(
            r#""enhanced_mode":"fake_ip""#,
            r#""enhanced-mode":"fake-ip","fake-ip-ttl":23,"fake-ip-filter":["edge.test"],
                "fake-ip-filter-mode":"whitelist","always-real-ip":["private.edge.test"],
                "fake-ip-range":"198.19.0.0/16""#,
        );
        let parsed = parse_ffi_profile(&aliases).unwrap().0;
        let dto = DnsConfigDto::from_dns_config(&parsed.dns);
        assert_eq!(dto.fake_ip_filter_mode.as_str(), "whitelist");
        assert_eq!(dto.fake_ip_filter, ["edge.test"]);
        assert_eq!(dto.always_real_ip, ["private.edge.test"]);
        assert_eq!(dto.fake_ip_range, "198.19.0.0/16");
        assert_eq!(dto.fake_ip_ttl, 23);
        assert!(
            parse_ffi_profile(
                &aliases.replace("\"fake-ip-ttl\"", "\"fake_ip_ttl\":8,\"fake-ip-ttl\"")
            )
            .is_err()
        );
        let routed = raw.replace(r#""nameservers":[]"#, r#""nameservers":["https://192.0.2.53/dns-query","https://192.0.2.54/dns-query"],"concurrent-encrypted-dns":true,"encrypted_dns_follow_outbound_mode":true,"use-local-host-item-for-proxy":true"#);
        let (routed, _) = parse_ffi_profile(&routed).unwrap();
        assert!(routed.dns.use_local_host_item_for_proxy);
        assert!(routed.dns.encrypted_dns_follow_outbound_mode);
        assert!(routed.dns.concurrent_encrypted_dns);
        let updated=raw.replace(r#""dns":{"enable":false"#,r#""dns":{"ipv6":false,"enable":false"#).replace(r#""general":{"#,r#""general":{"sniffer":{"strategy":"on","sniff":{"QUIC":{"ports":[443,"8000-8010"],"override-destination":true}}},"#);
        let (next, _) = parse_ffi_profile(&updated).unwrap();
        assert!(!next.dns.ipv6);
        let policy = next.general.sniffer.unwrap().compile().unwrap();
        assert_eq!(policy.select(443, None, false, false).quic, Some(true));
        assert_eq!(policy.select(8000, None, false, false).quic, Some(true));
        assert!(!policy.select(443, None, false, true).tcp());
        assert!(parse_ffi_profile(&updated.replace("8000-8010", "65536")).is_err());
        let dto = DnsConfigDto::from_dns_config(&config.dns);
        assert_eq!(
            (
                dto.query_budget_ms,
                dto.max_ttl_cap,
                dto.negative_ttl_cap,
                dto.stale_window_secs
            ),
            (900, 180, 30, 120)
        );
        use crate::engine::RuleType;
        assert_eq!(
            config
                .rules
                .iter()
                .map(|rule| rule.rule_type)
                .collect::<Vec<_>>(),
            [
                RuleType::InPort,
                RuleType::InType,
                RuleType::InUser,
                RuleType::InName
            ]
        );
        assert_eq!(
            config.general.log_level,
            crate::engine::config::LogLevel::Warning
        );
        assert_eq!(config.general.mode, crate::engine::config::Mode::Global);
        assert_eq!(
            config.dns.enhanced_mode,
            crate::engine::config::DnsMode::FakeIp
        );
        for setting in ["global", "warn", "fake_ip"] {
            let invalid = raw.replace(setting, "typo");
            let invalid = nextjson::from_str(&invalid).unwrap();
            assert!(convert_ffi_config_to_core(invalid).is_err(), "{setting}");
        }
    }

    #[test]
    fn json_ffi_options_protect_reserved_fields_and_keep_quoted_keys() {
        for (kind, raw) in [
            ("inbound", r#"{"listen":"0.0.0.0"}"#),
            ("outbound", r#"{"s\u0065rver":"other.test"}"#),
            ("outbound", r#"{"tag":"other"}"#),
            ("outbound", r#"{"tls":true,"tls":false}"#),
        ] {
            assert!(decode_options(kind, "node", raw).is_err(), "{raw}");
        }
        let options = decode_options("outbound", "node", r#"{"\"tag\"":"literal"}"#).unwrap();
        assert_eq!(options["\"tag\""].as_str(), Some("literal"));
    }

    #[test]
    fn supported_aliases_are_explicit() {
        let mut options = HashMap::new();
        assert_eq!(
            parse_outbound_type("socks", "proxy", &mut options).unwrap(),
            crate::engine::OutboundType::Socks5
        );
        assert_eq!(
            parse_outbound_type("tuic", "proxy", &mut options).unwrap(),
            crate::engine::OutboundType::Tuic
        );
        assert_eq!(
            parse_outbound_type("hysteria2", "proxy", &mut options).unwrap(),
            crate::engine::OutboundType::Hysteria2
        );
        assert_eq!(
            parse_outbound_type("hy2", "proxy", &mut options).unwrap(),
            crate::engine::OutboundType::Hysteria2
        );
        assert!(options.is_empty());
        assert_eq!(
            parse_outbound_type("Naive+QUIC", "proxy", &mut options).unwrap(),
            crate::engine::OutboundType::Naive
        );
        assert_eq!(options["quic"].as_bool(), Some(true));
        options.insert("quic".into(), false.into());
        assert!(parse_outbound_type("naive+quic", "proxy", &mut options).is_err());
        assert_eq!(options["quic"].as_bool(), Some(false));
    }

    #[test]
    fn proxy_modes_are_strict() {
        assert_eq!(parse_proxy_mode("global").unwrap(), 1);
        assert_eq!(parse_proxy_mode("DIRECT").unwrap(), 2);
        assert_eq!(parse_proxy_mode(" rule ").unwrap(), 3);
        assert!(parse_proxy_mode("automatic").is_err());
    }

    #[test]
    fn unsupported_protocols_fail_closed() {
        for protocol in ["hysteria3", "naive+udp", "typo"] {
            let error = parse_outbound_type(protocol, "proxy", &mut HashMap::new()).unwrap_err();
            assert!(matches!(error, CorduitError::Config(_)));
            assert!(error.to_string().contains(protocol));
        }
    }

    #[test]
    fn malformed_options_are_rejected() {
        let error = decode_options("outbound", "proxy", "{not-json}").unwrap_err();
        assert!(matches!(error, CorduitError::Config(_)));
    }

    #[test]
    fn dashboard_reload_updates_only_the_owning_engine_and_preserves_active_tun() {
        let _guard = crate::engine::routing::tests::MODE_LOCK.lock();
        crate::engine::proxy_provider::set_runtime_proxy_providers(Vec::new());
        crate::engine::set_runtime_rule_providers(Vec::new());
        let profile: Config = nextjson::from_str(
            r#"{
            "inbounds":[{"type":"mixed","tag":"local","listen":"127.0.0.1","port":7890}],
            "outbounds":[{"type":"direct","tag":"DIRECT"}]
        }"#,
        )
        .unwrap();
        let engine = crate::engine::Corduit::new(profile.clone()).unwrap();
        let manager = engine.proxy_manager();
        let installed = parking_lot::RwLock::new(Some(engine));
        let other = crate::engine::Corduit::new(profile.clone()).unwrap();
        let independent = other.proxy_manager();
        let mut changed = profile.clone();
        changed.dns.fake_ip_ttl += 1;
        let reload = |engine: &mut crate::engine::Corduit, config| {
            engine.reload(config).map_err(CorduitError::from)
        };
        assert!(
            reload_dashboard_for(&installed, || true, &manager, changed.clone(), reload).is_err()
        );
        assert_eq!(
            manager.get_config().dns.fake_ip_ttl,
            profile.dns.fake_ip_ttl
        );
        reload_dashboard_for(
            &installed,
            || panic!("independent manager checked TUN"),
            &independent,
            changed.clone(),
            reload,
        )
        .unwrap();
        assert_eq!(
            independent.get_config().dns.fake_ip_ttl,
            changed.dns.fake_ip_ttl
        );
        assert_eq!(
            installed.read().as_ref().unwrap().config().dns.fake_ip_ttl,
            profile.dns.fake_ip_ttl
        );
        reload_dashboard_for(&installed, || false, &manager, changed.clone(), reload).unwrap();
        assert_eq!(
            installed.read().as_ref().unwrap().config().dns.fake_ip_ttl,
            changed.dns.fake_ip_ttl
        );
        assert_eq!(
            manager.get_config().dns.fake_ip_ttl,
            changed.dns.fake_ip_ttl
        );
    }

    #[test]
    fn active_tun_reload_preserves_the_processor_settings() {
        let profile: Config = nextjson::from_str(
            r#"{
            "inbounds":[{"type":"socks5","tag":"local","listen":"127.0.0.1","port":7890}]
        }"#,
        )
        .unwrap();
        let mut changed = profile.clone();
        changed.general.tcp_concurrent = !profile.general.tcp_concurrent;
        changed.general.sniffer = Some(Default::default());
        validate_tun_reload(&profile, &changed).unwrap();
        changed.dns.ipv6 = !profile.dns.ipv6;
        assert!(validate_tun_reload(&profile, &changed).is_err());
        changed.dns.ipv6 = profile.dns.ipv6;
        changed.general.tun.mtu = Some(1500);
        assert!(validate_tun_reload(&profile, &changed).is_err());
        changed.general.tun = profile.general.tun.clone();
        changed.dns.fake_ip_ttl += 1;
        assert!(validate_tun_reload(&profile, &changed).is_err());
        changed = profile.clone();
        changed.dns.fake_ip_filter_mode = crate::engine::config::FakeIpFilterMode::Whitelist;
        assert!(validate_tun_reload(&profile, &changed).is_err());
        changed = profile.clone();
        changed.dns.always_real_ip.push("*.internal.test".into());
        assert!(validate_tun_reload(&profile, &changed).is_err());
        changed = profile.clone();
        changed.inbounds[0].port += 1;
        assert!(validate_tun_reload(&profile, &changed).is_err());
        changed = profile.clone();
        changed.general.authentication = Some(vec![crate::engine::config::AuthenticationConfig {
            username: "local".into(),
            password: "test".into(),
        }]);
        assert!(validate_tun_reload(&profile, &changed).is_err());
    }

    #[cfg(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "android",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    #[test]
    fn synthetic_dns_pool_must_stay_reachable_through_automatic_capture() {
        use crate::engine::config::DnsMode;
        let mut config = Config::default();
        config.dns.enhanced_mode = DnsMode::FakeIp;
        validate_fake_ip_routes(&config).unwrap();
        config.dns.fake_ip_range = "192.168.20.8/24".into();
        assert!(
            validate_fake_ip_routes(&config)
                .unwrap_err()
                .to_string()
                .contains("192.168.0.0/16")
        );
        for mode in ["native", "disabled"] {
            config.general.tun.dns_mode = mode.into();
            validate_fake_ip_routes(&config).unwrap();
        }
        config.general.tun.dns_mode = "hijack".into();
        config.dns.fake_ip_range = "198.18.0.0/16".into();
        config.general.tun.route_exclude_address = vec!["198.18.10.0/24".into()];
        assert!(validate_fake_ip_routes(&config).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_tun_reload_guards_only_hosts_in_the_route_journal() {
        let profile: Config = nextjson::from_str(
            r#"{
            "inbounds":[{"type":"mixed","tag":"local","listen":"127.0.0.1","port":7890}],
            "outbounds":[{"type":"socks5","tag":"upstream","server":"192.0.2.1","port":8080}]
        }"#,
        )
        .unwrap();
        let mut changed = profile.clone();
        changed.outbounds[0].port = Some(8081);
        validate_tun_reload(&profile, &changed).unwrap();
        changed.outbounds[0].server = Some("192.0.2.2".into());
        assert!(validate_tun_reload(&profile, &changed).is_err());
    }

    #[test]
    fn local_proxy_endpoint_follows_inbound_address_family() {
        use crate::engine::{InboundConfig, InboundType};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        let mut config = Config::default();
        config.inbounds.push(InboundConfig {
            inbound_type: InboundType::Mixed,
            tag: "mixed-in".to_string(),
            listen: "::1".to_string(),
            port: 7897,
            options: Default::default(),
        });

        assert_eq!(
            local_proxy_addr(&config, 7897).unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7897)
        );

        config.general.mixed_port = Some(8080);
        assert_eq!(
            tun_proxy_addr(&config).unwrap(),
            "[::1]:7897".parse().unwrap()
        );
        config.inbounds[0].inbound_type = InboundType::Http;
        assert!(tun_proxy_addr(&config).is_err());
        config.inbounds[0].inbound_type = InboundType::Socks5;
        config.inbounds[0].listen = "192.0.2.10".into();
        assert!(tun_proxy_addr(&config).is_err());
        config.inbounds[0].listen = "0.0.0.0".to_string();
        assert_eq!(
            tun_proxy_addr(&config).unwrap(),
            "127.0.0.1:7897".parse().unwrap()
        );
        assert_eq!(
            local_proxy_addr(&config, 7897).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7897)
        );
    }
}
