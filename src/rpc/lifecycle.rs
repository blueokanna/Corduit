//! Coordinate the process engine, TUN capture and its optional control servers.
use crate::engine::{Config, Corduit, proxy::ProxyManager};
use crate::error::{CorduitError, Result};
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_env = "ohos"
))]
use crate::runtime::tun_proxy_addr;
use crate::runtime::{
    self, CORDUIT_INSTANCE, ProfileProviders, enable_tun_mode_locked, with_instance,
    with_instance_legacy, with_instance_or,
};
use crate::types::RpcServerStatus;
use std::net::SocketAddr;
use std::sync::Arc;

use super::controller::{ExternalController, ExternalControllerConfig, ExternalControllerHandle};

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
        reload_profile(profile.config, providers)
    } else {
        let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
        install_profile_locked(profile.config, providers).and_then(|()| start_corduit_locked())
    }
    .map_err(|e| e.to_string())
}

fn install_profile_locked(config: Config, providers: ProfileProviders) -> Result<()> {
    runtime::install_instance_locked(config, providers, stop_profile_controller, reload_dashboard)
}

fn reload_with_controller(
    engine: &mut Corduit,
    config: Config,
    reload: impl FnOnce(&mut Corduit, Config) -> Result<()>,
) -> Result<()> {
    let controller = engine
        .is_running()?
        .then(|| PreparedController::for_profile(&config.general))
        .transpose()?;
    reload(engine, config)?;
    if let Some(controller) = controller {
        controller.commit();
    }
    Ok(())
}

fn reload_profile(config: Config, providers: ProfileProviders) -> Result<()> {
    runtime::reload_with(config, |engine, config| {
        reload_with_controller(engine, config, |engine, config| {
            engine
                .reload_with_providers(config, providers.rule_providers, providers.proxy_providers)
                .map_err(CorduitError::from)
        })
    })
}

fn reload_dashboard(manager: &Arc<ProxyManager>, config: Config) -> crate::engine::Result<()> {
    runtime::reload_dashboard_for(
        &CORDUIT_INSTANCE,
        runtime::tun_attached,
        manager,
        config,
        |engine, config| {
            reload_with_controller(engine, config, |engine, config| {
                engine.reload(config).map_err(CorduitError::from)
            })
        },
    )
    .map_err(|error| crate::engine::Error::config(error.to_string()))
}

pub fn initialize_corduit(config_json: String) -> Result<()> {
    tracing::info!("Initializing corduit...");
    let (config, providers) = runtime::parse_ffi_profile(&config_json)?;
    let _lifecycle = runtime::TUN_LIFECYCLE_LOCK.lock();
    install_profile_locked(config, providers)?;
    tracing::info!("Corduit initialized successfully");
    Ok(())
}

pub fn reload_corduit(config_json: String) -> Result<()> {
    let (config, providers) = runtime::parse_ffi_profile(&config_json)?;
    reload_profile(config, providers)
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_env = "ohos"
))]
pub(crate) fn start_packet_flow_proxy(text: &str) -> Result<()> {
    let mut profile = Config::import_text(text)?;
    profile.config.general.tun.enable = false;

    #[cfg(any(target_os = "android", target_env = "ohos"))]
    profile.config.general.tun.validate_host(1400)?;
    tun_proxy_addr(&profile.config)?;
    let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
    if CORDUIT_INSTANCE.read().is_some() {
        return Err(CorduitError::Config("Proxy already initialized".into()));
    }
    install_profile_locked(
        profile.config,
        ProfileProviders {
            rule_providers: profile.rule_providers,
            proxy_providers: profile.proxy_providers,
        },
    )?;
    if let Err(error) = start_corduit_locked() {
        if CORDUIT_INSTANCE.read().is_some() {
            stop_corduit_locked()?;
        }
        return Err(error);
    }
    Ok(())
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
    let (capture, controller) = with_instance(|corduit| {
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
        Ok((
            general.tun.enable.then(|| general.mode.as_str().to_owned()),
            ExternalControllerConfig::from_general(general).map_err(CorduitError::Config)?,
        ))
    })?;

    let startup = || -> Result<()> {
        let controller = PreparedController::new(EXTERNAL_CONTROLLER.lock(), controller)?;
        with_instance(|corduit| corduit.start().map_err(CorduitError::from))?;
        if let Some(mode) = capture {
            let status = enable_tun_mode_locked(mode)?;
            if !status.enabled || status.error.is_some() {
                return Err(CorduitError::Routing(
                    status.error.unwrap_or_else(|| "TUN startup failed".into()),
                ));
            }
        }
        controller.commit();
        Ok(())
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
    let handle = server
        .spawn()
        .map_err(|e| format!("Failed to start RPC server on {bound}: {e}"))?;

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
struct RunningController {
    requested: SocketAddr,
    from_profile: bool,
    handle: ExternalControllerHandle,
}

static EXTERNAL_CONTROLLER: parking_lot::Mutex<Option<RunningController>> =
    parking_lot::Mutex::new(None);

enum ControllerChange {
    Keep,
    Disable,
    Update(SocketAddr, Arc<str>),
    Replace(RunningController, Arc<str>),
}

/// A replacement listener accepts no authenticated requests until commit.
/// Dropping the transaction after a failed start or reload releases its port.
struct PreparedController<'a> {
    current: parking_lot::MutexGuard<'a, Option<RunningController>>,
    change: ControllerChange,
}

impl<'a> PreparedController<'a> {
    fn new(
        current: parking_lot::MutexGuard<'a, Option<RunningController>>,
        config: Option<ExternalControllerConfig>,
    ) -> Result<Self> {
        let change = match config {
            None if current.as_ref().is_some_and(|state| state.from_profile) => {
                ControllerChange::Disable
            }
            None => ControllerChange::Keep,
            Some(config) => {
                let requested = config.addr;
                let secret = Arc::from(config.secret.as_str());
                if current.as_ref().is_some_and(|state| {
                    state.handle.is_running()
                        && (state.requested == requested || state.handle.addr() == requested)
                }) {
                    ControllerChange::Update(requested, secret)
                } else {
                    let handle = ExternalController::bind(config)
                        .and_then(ExternalController::spawn_paused)
                        .map_err(|error| {
                            CorduitError::Config(format!(
                                "Failed to start external controller on {requested}: {error}"
                            ))
                        })?;
                    ControllerChange::Replace(
                        RunningController {
                            requested,
                            from_profile: true,
                            handle,
                        },
                        secret,
                    )
                }
            }
        };
        Ok(Self { current, change })
    }

    fn for_profile(general: &crate::engine::config::GeneralConfig) -> Result<Self> {
        let config =
            ExternalControllerConfig::from_general(general).map_err(CorduitError::Config)?;
        Self::new(EXTERNAL_CONTROLLER.lock(), config)
    }

    fn commit(mut self) {
        match self.change {
            ControllerChange::Keep => (),
            ControllerChange::Disable => {
                self.current.take();
            }
            ControllerChange::Update(requested, secret) => {
                if let Some(active) = self.current.as_mut() {
                    active.handle.set_secret(secret);
                    active.requested = requested;
                    active.from_profile = true;
                }
            }
            ControllerChange::Replace(replacement, secret) => {
                drop(self.current.take());
                replacement.handle.set_secret(secret);
                tracing::info!(addr = %replacement.handle.addr(), "external controller listening");
                *self.current = Some(replacement);
            }
        }
    }
}

/// Start the external controller.
///
/// Every address requires an explicit secret. See [`ExternalControllerConfig::parse`].
pub fn start_external_controller(
    external_controller: &str,
    secret: Option<String>,
) -> std::result::Result<(), String> {
    let mut guard = EXTERNAL_CONTROLLER.lock();
    if let Some(handle) = guard.as_ref()
        && handle.handle.is_running()
    {
        return Err("external controller is already running".to_string());
    }

    let config = ExternalControllerConfig::parse(external_controller, secret.as_deref())?;
    let requested = config.addr;
    let handle = ExternalController::bind(config)
        .and_then(ExternalController::spawn)
        .map_err(|e| format!("Failed to start external controller on {requested}: {e}"))?;
    tracing::info!(addr = %handle.addr(), "external controller listening");
    *guard = Some(RunningController {
        requested,
        from_profile: false,
        handle,
    });
    Ok(())
}

/// Start the external controller if, and only if, the running configuration
/// asks for one.
///
/// This is the automatic path: `external-controller` in the config is a
/// request to serve the dashboard API, so the engine honours it when it starts
/// and says so when it cannot.
pub fn start_external_controller_from_config() -> std::result::Result<(), String> {
    let _lifecycle = crate::runtime::TUN_LIFECYCLE_LOCK.lock();
    with_instance_legacy(|corduit| {
        PreparedController::for_profile(&corduit.config().general)
            .map(|controller| controller.commit())
            .map_err(|error| error.to_string())
    })
}

/// Stop the external controller if it is running. Idempotent.
pub fn stop_external_controller() -> std::result::Result<(), String> {
    if let Some(controller) = EXTERNAL_CONTROLLER.lock().take() {
        controller.handle.stop();
        tracing::info!("external controller stopped");
    } else {
        tracing::debug!("external controller was not running");
    }
    Ok(())
}

fn stop_profile_controller() {
    let mut controller = EXTERNAL_CONTROLLER.lock();
    if controller.as_ref().is_some_and(|state| state.from_profile) {
        controller.take();
    }
}

/// Report whether the external controller is running and where.
pub fn get_external_controller_status()
-> std::result::Result<crate::types::ExternalControllerStatus, String> {
    let guard = EXTERNAL_CONTROLLER.lock();
    Ok(match guard.as_ref().map(|state| &state.handle) {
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
