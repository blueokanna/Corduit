//! Coordinate the process engine, TUN capture and its optional control servers.
use crate::engine::Config;
use crate::error::{CorduitError, Result};
#[cfg(any(target_os = "macos", target_os = "ios"))]
use crate::runtime::{CORDUIT_INSTANCE, tun_proxy_addr};
use crate::runtime::{
    ProfileProviders, enable_tun_mode_locked, install_instance_locked, reload_with, with_instance,
    with_instance_legacy, with_instance_or,
};
use crate::types::RpcServerStatus;

// ============== Proxy Control API (Design Document Compliant) ==============
fn apply_profile(
    profile: crate::engine::error::Result<crate::engine::config::ImportedConfig>,
    reload: bool,
) -> std::result::Result<(), String> {
    let profile = profile.map_err(|e| e.to_string())?;
    let providers = ProfileProviders {
        rule_providers: profile.rule_providers,
        proxy_providers: profile.proxy_providers,
    };
    if reload {
        reload_with(profile.config, providers)
    } else {
        let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
        install_instance_locked(profile.config, providers).and_then(|()| start_corduit_locked())
    }
    .map_err(|e| e.to_string())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn start_packet_flow_proxy(text: &str) -> Result<()> {
    let mut profile = Config::import_text(text)?;
    profile.config.general.tun.enable = false;
    tun_proxy_addr(&profile.config)?;
    let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
    if CORDUIT_INSTANCE.read().is_some() {
        return Err(CorduitError::Config("Proxy already initialized".into()));
    }
    install_instance_locked(
        profile.config,
        ProfileProviders {
            rule_providers: profile.rule_providers,
            proxy_providers: profile.proxy_providers,
        },
    )?;
    start_corduit_locked()
}

/// Validate a native or Clash-shaped JSON or YAML profile before startup.
pub fn start_proxy_from_yaml(yaml_config: String) -> std::result::Result<(), String> {
    apply_profile(Config::import_text(&yaml_config), false)
}

pub fn start_proxy_from_toml(toml_config: String) -> std::result::Result<(), String> {
    apply_profile(Config::import_toml(&toml_config), false)
}

pub fn start_proxy_from_file(config_path: String) -> std::result::Result<(), String> {
    apply_profile(Config::import_file(config_path), false)
}

/// Stop the engine. Idempotent.
///
/// Stops the external controller the engine started as well — it is part of
/// "the proxy is off" — and drops the instance, so a later
/// [`is_proxy_running`] answers `false` instead of reading a stale engine.
pub fn stop_proxy() -> std::result::Result<(), String> {
    stop_corduit().map_err(|e| e.to_string())
}

/// Whether a running engine instance is serving.
pub fn is_running() -> Result<bool> {
    with_instance_or(false, |corduit| {
        corduit.is_running().map_err(CorduitError::from)
    })
}

pub fn is_proxy_running() -> std::result::Result<bool, String> {
    is_running().map_err(|e| e.to_string())
}

pub fn reload_config_from_yaml(yaml_config: String) -> std::result::Result<(), String> {
    apply_profile(Config::import_text(&yaml_config), true)
}

pub fn reload_config_from_toml(toml_config: String) -> std::result::Result<(), String> {
    apply_profile(Config::import_toml(&toml_config), true)
}

pub fn reload_config_from_file(config_path: String) -> std::result::Result<(), String> {
    apply_profile(Config::import_file(config_path), true)
}

pub fn start_corduit() -> Result<()> {
    let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
    start_corduit_locked()
}

fn start_corduit_locked() -> Result<()> {
    let capture = with_instance(|corduit| {
        if corduit.is_running()? {
            return Err(CorduitError::Config(
                "Proxy service is already running".into(),
            ));
        }
        let general = &corduit.config().general;
        if general.tun.enable
            && !cfg!(any(
                windows,
                target_os = "macos",
                all(target_os = "linux", not(target_env = "ohos"))
            ))
        {
            return Err(CorduitError::Config(
                "tun.enable requires native desktop routing. Use the host VPN API on mobile".into(),
            ));
        }
        Ok(general.tun.enable.then(|| general.mode.as_str().to_owned()))
    })?;
    // Release the instance guard before TUN and the controller read the profile again.
    let startup = || -> Result<()> {
        with_instance(|corduit| corduit.start().map_err(CorduitError::from))?;
        if let Some(mode) = capture {
            let status = enable_tun_mode_locked(mode)?;
            if !status.enabled || status.error.is_some() {
                return Err(CorduitError::Routing(
                    status.error.unwrap_or_else(|| "TUN startup failed".into()),
                ));
            }
        }
        start_external_controller_from_config().map_err(CorduitError::Internal)
    };
    if let Err(error) = startup() {
        if let Err(rollback) = stop_corduit_locked() {
            return Err(CorduitError::Routing(format!(
                "{error}, rollback failed: {rollback}"
            )));
        }
        return Err(error);
    }
    Ok(())
}

pub fn stop_corduit() -> Result<()> {
    let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
    stop_corduit_locked()
}

fn stop_corduit_locked() -> Result<()> {
    let _ = stop_external_controller();
    crate::runtime::stop_engine_locked()
}

// ============== Local RPC server control (web dashboards) ==============

/// Handle of the running localhost JSON-RPC server, if any.
static RPC_SERVER: std::sync::LazyLock<parking_lot::Mutex<Option<super::server::RpcServerHandle>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(None));

/// Generate a fresh 256-bit random bearer token (hex-encoded).
fn generate_rpc_token() -> String {
    let bytes = crate::engine::random::bytes::<32>();
    crate::crypto::codec::hex_encode(&bytes)
}

/// Start the localhost JSON-RPC server (web dashboards).
///
/// Binds to `127.0.0.1` only. When `token` is omitted a fresh random token is
/// generated; the caller is responsible for delivering it to the frontend.
pub fn start_rpc_server(port: u16, token: Option<String>) -> std::result::Result<(), String> {
    let mut guard = RPC_SERVER.lock();
    if let Some(handle) = guard.as_ref()
        && handle.is_running()
    {
        return Err("RPC server is already running".to_string());
    }

    let token = token
        .filter(|t| !t.is_empty())
        .unwrap_or_else(generate_rpc_token);
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let server = super::server::RpcServer::bind(addr, token)
        .map_err(|e| format!("Failed to bind RPC server on {addr}: {e}"))?;
    let bound = server.addr();
    let handle = server.spawn();

    tracing::info!("RPC server listening on {bound} (token required)");
    *guard = Some(handle);
    Ok(())
}

/// Stop the localhost JSON-RPC server if it is running.
pub fn stop_rpc_server() -> std::result::Result<(), String> {
    let mut guard = RPC_SERVER.lock();
    if let Some(handle) = guard.take() {
        handle.stop();
        tracing::info!("RPC server stopped");
    } else {
        tracing::debug!("RPC server was not running");
    }
    Ok(())
}

/// Report whether the localhost JSON-RPC server is running and its address.
pub fn get_rpc_server_status() -> std::result::Result<RpcServerStatus, String> {
    let guard = RPC_SERVER.lock();
    match guard.as_ref() {
        Some(handle) if handle.is_running() => Ok(RpcServerStatus {
            running: true,
            addr: Some(handle.addr().to_string()),
            token_set: handle.token_set(),
        }),
        _ => Ok(RpcServerStatus {
            running: false,
            addr: None,
            token_set: false,
        }),
    }
}

// ==================== External controller (REST API) ====================

/// Handle of the running external controller, if any.
static EXTERNAL_CONTROLLER: std::sync::LazyLock<
    parking_lot::Mutex<Option<super::controller::ExternalControllerHandle>>,
> = std::sync::LazyLock::new(|| parking_lot::Mutex::new(None));

/// Start the external controller.
///
/// `external_controller` is a `host:port` address (see
/// [`crate::engine::config::ExternalControllerConfig::parse`]). A non-loopback
/// address requires a non-empty `secret`: the controller can select outbounds,
/// switch the proxy mode and drop connections, so an unauthenticated public
/// listener is refused rather than warned about.
pub fn start_external_controller(
    external_controller: &str,
    secret: Option<String>,
) -> std::result::Result<(), String> {
    let mut guard = EXTERNAL_CONTROLLER.lock();
    if let Some(handle) = guard.as_ref()
        && handle.is_running()
    {
        return Err("external controller is already running".to_string());
    }

    let config = crate::engine::config::ExternalControllerConfig::parse(
        external_controller,
        secret.as_deref(),
    )?;
    let controller = super::controller::ExternalController::bind(config).map_err(|e| {
        format!(
            "Failed to bind the external controller on {}: {e}",
            external_controller.trim()
        )
    })?;

    let bound = controller.addr();
    let handle = controller.spawn();
    if handle.secret_required() {
        tracing::info!("external controller listening on {bound} (secret required)");
    } else {
        tracing::info!("external controller listening on {bound} (loopback, no secret)");
    }
    *guard = Some(handle);
    Ok(())
}

/// Start the external controller if, and only if, the running configuration
/// asks for one.
///
/// This is the automatic path: `external-controller` in the config is a
/// request to serve the dashboard API, so the engine honours it when it starts
/// and says so when it cannot.
pub fn start_external_controller_from_config() -> std::result::Result<(), String> {
    let (requested, secret) = with_instance_legacy(|corduit| {
        let config = corduit.config();
        let general = &config.general;
        Ok((general.external_controller.clone(), general.secret.clone()))
    })?;

    let Some(requested) = requested.filter(|value| !value.trim().is_empty()) else {
        tracing::debug!("external-controller is not configured; the controller stays off");
        return Ok(());
    };

    match start_external_controller(&requested, secret) {
        Ok(()) => Ok(()),
        Err(error) => {
            tracing::warn!("external controller not started: {error}");
            Ok(())
        }
    }
}

/// Stop the external controller if it is running. Idempotent.
pub fn stop_external_controller() -> std::result::Result<(), String> {
    let mut guard = EXTERNAL_CONTROLLER.lock();
    if let Some(handle) = guard.take() {
        handle.stop();
        tracing::info!("external controller stopped");
    } else {
        tracing::debug!("external controller was not running");
    }
    Ok(())
}

/// Report whether the external controller is running and where.
pub fn get_external_controller_status()
-> std::result::Result<crate::types::ExternalControllerStatus, String> {
    let guard = EXTERNAL_CONTROLLER.lock();
    Ok(match guard.as_ref() {
        Some(handle) if handle.is_running() => crate::types::ExternalControllerStatus {
            running: true,
            addr: Some(handle.addr().to_string()),
            secret_required: handle.secret_required(),
        },
        _ => crate::types::ExternalControllerStatus {
            running: false,
            addr: None,
            secret_required: false,
        },
    })
}
