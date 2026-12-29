//! # Corduit Core
//!
//! The unified engine behind **Corduit** — a single, non-composite network proxy
//! engine written in Rust. This module owns configuration modelling & validation,
//! the typed rule-routing pipeline, inbound/outbound orchestration, proxy
//! groups, health checks, provider updates and per-connection traffic
//! accounting.
//!
//! ## Highlights
//!
//! * **One validated [`Config`] model** mapped from YAML — no ad-hoc dialects.
//! * **Typed rule pipeline** ([`routing`]) with rule / global / direct modes.
//! * **Dependency-inverted GeoIP** via [`geoip::CountryMatcher`] — swap the
//!   database without touching the engine.
//! * **Inbound listeners** ([`inbound`]): HTTP, SOCKS5, mixed and Linux/Android
//!   TCP REDIRECT/TPROXY.
//! * **Outbound protocols & groups** ([`outbound`]): Shadowsocks, VMess, VLESS,
//!   Trojan, HTTP(S), SOCKS5, Direct, Reject — plus selector / url-test /
//!   fallback / load-balance / relay groups. WireGuard (feature `wireguard`),
//!   TUIC v5 (feature `tuic`) and Hysteria2 (feature `hysteria2`) are
//!   feature-gated; the two QUIC-based ones are off by default.
//! * **Hot reload** ([`Corduit::reload`]) with atomic config swaps.
//! * **Observability**: `tracing`-based structured logging and span helpers.
//!
//! ## Quick start
//!
//! ```rust,no_run
//! use corduit::engine::{
//!     Config, Corduit, GeneralConfig, InboundConfig, InboundType, OutboundConfig, OutboundType,
//! };
//!
//! fn main() -> corduit::engine::Result<()> {
//!     // `Config::default()` alone fails validation (no inbound), so build a
//!     // real one: one mixed inbound + a DIRECT outbound.
//!     let config = Config {
//!         general: GeneralConfig {
//!             mixed_port: Some(17890),
//!             ..GeneralConfig::default()
//!         },
//!         inbounds: vec![InboundConfig {
//!             inbound_type: InboundType::Mixed,
//!             tag: "mixed-in".to_string(),
//!             listen: "127.0.0.1".to_string(),
//!             port: 17890,
//!             options: Default::default(),
//!         }],
//!         outbounds: vec![OutboundConfig {
//!             outbound_type: OutboundType::Direct,
//!             tag: "DIRECT".to_string(),
//!             server: None,
//!             port: None,
//!             options: Default::default(),
//!         }],
//!         ..Config::default()
//!     };
//!
//!     let engine = Corduit::new(config)?;
//!     engine.start()?;
//!     // ... run the proxy ...
//!     engine.stop()
//! }
//! ```

#[macro_use]
pub mod macros;
pub mod api;
pub mod config;
pub mod connection_tracker;
pub use crate::common::error;
pub use crate::geodata::{geo, geoip, mmdb};
pub mod health_check;
pub mod http_module;
pub mod inbound;
pub mod logging;
pub mod module_tasks;
pub(crate) mod network;
pub mod outbound;
mod predicate;
mod private_file;
pub mod process;
pub mod provider_updater;
pub mod proxy;
pub mod proxy_provider;
pub mod random;
pub mod resources;
pub mod routing;
pub mod rule_provider;
pub mod ruleset;
pub mod script;
mod socks5_udp;
pub mod speed;
mod ssh_wire;
mod target;
pub mod tls;
pub mod traffic_stats;
mod wasm_vm;
pub mod webdav;

#[cfg(test)]
mod tests;

pub use crate::dns;
pub use config::*;
pub use connection_tracker::ConnectionHandle;
pub use connection_tracker::ConnectionTracker;
pub use connection_tracker::TrackedConnection;
pub use connection_tracker::global_tracker;
pub use error::*;
pub use health_check::*;
pub use proxy::*;
pub use routing::proxy_mode;
pub use routing::{get_runtime_proxy_mode, set_runtime_proxy_mode, set_runtime_rule_providers};
pub use traffic_stats::TrafficStats;
pub use traffic_stats::TrafficStatsManager;
pub use traffic_stats::TrafficSummary;

use network::{InstanceNetwork, NetworkLease};
use std::time::Instant;

/// The main Corduit proxy server
pub struct Corduit {
    config: Config,
    tasks: std::sync::Arc<module_tasks::TaskRegistry>,
    proxy_manager: std::sync::Arc<ProxyManager>,
    traffic_stats: std::sync::Arc<TrafficStatsManager>,
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
    start_time: std::sync::Arc<std::sync::RwLock<Option<Instant>>>,
    dns_listener: parking_lot::Mutex<Option<crate::dns::server::ManagedServer>>,
    network: InstanceNetwork,
    network_lease: parking_lot::Mutex<Option<NetworkLease>>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    root_transparent: parking_lot::Mutex<Option<inbound::TransparentInbound>>,
}

impl Corduit {
    /// Local, explicitly bound WASM programs for non-HTTP module actions.
    pub fn module_tasks(&self) -> &std::sync::Arc<module_tasks::TaskRegistry> {
        &self.tasks
    }

    /// Create an embedded engine with its own resolver, routing state and connections.
    pub fn new(config: Config) -> Result<Self> {
        Self::from_profile(ImportedConfig {
            config,
            rule_providers: Vec::new(),
            proxy_providers: Vec::new(),
        })
    }

    /// Build an isolated engine from a profile including its provider declarations.
    pub fn from_profile(profile: ImportedConfig) -> Result<Self> {
        let engine = Self::prepare(profile, true)?;
        engine.apply_network_settings();
        Ok(engine)
    }

    /// Publish this profile to legacy process-wide socket, routing and tracker APIs.
    /// Only one engine should own those APIs at a time.
    pub fn new_process_default(config: Config) -> Result<Self> {
        let engine = Self::prepare_with_providers(
            config,
            routing::runtime_rule_providers(),
            proxy_provider::runtime_proxy_providers(),
        )?;
        engine.apply_network_settings();
        Ok(engine)
    }

    pub(crate) fn apply_network_settings(&self) {
        *self.network_lease.lock() = Some(self.activate_network());
    }

    fn activate_network(&self) -> NetworkLease {
        self.network.activate(
            &self.config,
            self.proxy_manager.router().dns_lookup(&self.config, None),
            network::dns_dial(
                &self.proxy_manager.outbound_manager_arc(),
                &self.proxy_manager.router(),
            ),
        )
    }

    /// Capture this engine's current resolver, including a cold resolver.
    pub fn dns_resolver(
        &self,
    ) -> Option<std::sync::Arc<crate::dns::engine_resolver::EngineResolver>> {
        self.network.resolver()
    }

    /// Dial through this engine's DNS and TCP policy, following successful reloads.
    pub fn dial_context(&self) -> crate::common::socket::DialContext {
        self.network.dial_context()
    }

    /// Connections and byte counters belonging to this engine.
    pub fn connection_tracker(&self) -> std::sync::Arc<ConnectionTracker> {
        self.proxy_manager.connection_tracker()
    }

    pub(crate) fn prepare_with_providers(
        config: Config,
        rule_providers: Vec<rule_provider::RuleProviderConfig>,
        proxy_providers: Vec<proxy_provider::ProxyProviderConfig>,
    ) -> Result<Self> {
        Self::prepare(
            ImportedConfig {
                config,
                rule_providers,
                proxy_providers,
            },
            false,
        )
    }

    fn prepare(profile: ImportedConfig, isolated: bool) -> Result<Self> {
        let ImportedConfig {
            config,
            rule_providers,
            proxy_providers,
        } = profile;
        config::validator::ConfigValidator::validate_with_providers(&config, &proxy_providers)?;
        if let Some(cache) = &config.dns.persist {
            cache
                .prepare()
                .map_err(|e| Error::config(format!("dns.persist.path: {e}")))?;
        }
        let (network, proxy_manager) = if isolated {
            let network = InstanceNetwork::isolated(&config);
            let manager = ProxyManager::new_isolated(
                config.clone(),
                rule_providers,
                proxy_providers,
                network.clone(),
            )?;
            (network, manager)
        } else {
            let manager =
                ProxyManager::new_with_providers(config.clone(), rule_providers, proxy_providers)?;
            (InstanceNetwork::default(), manager)
        };
        logging::init_logging(config.general.log_level)?;

        let traffic_stats = TrafficStatsManager::new();

        logging::log_success("Corduit instance created", None);

        Ok(Self {
            config,
            tasks: std::sync::Arc::default(),
            proxy_manager: std::sync::Arc::new(proxy_manager),
            traffic_stats: std::sync::Arc::new(traffic_stats),
            running: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            start_time: std::sync::Arc::new(std::sync::RwLock::new(None)),
            dns_listener: parking_lot::Mutex::new(None),
            network,
            network_lease: parking_lot::Mutex::new(None),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            root_transparent: parking_lot::Mutex::new(None),
        })
    }

    /// Bind the client-facing DNS listener, if the profile asked for one.
    ///
    /// Not fatal. A listener that cannot bind its port is a real problem, but it
    /// is not a reason to refuse to run a proxy: the operator asked for two
    /// things and losing one must not take the other with it. The warning names
    /// the address, so the reason is one line away.
    fn start_dns_listener(&self) {
        let dns = &self.config.dns;
        if !dns.enable {
            return;
        }

        let listen = match dns.listen.trim().parse::<std::net::SocketAddr>() {
            Ok(address) => address,
            Err(error) => {
                tracing::warn!(
                    "dns.listen '{}' is not an address ({error}); no DNS listener started",
                    dns.listen
                );
                return;
            }
        };

        if cfg!(target_os = "android") && listen.port() < 1024 && listen.port() != 0 {
            tracing::info!(
                "Android VPN handles DNS in the netstack; skipping privileged listener {listen}"
            );
            return;
        }

        if dns.enhanced_mode == DnsMode::FakeIp {
            tracing::info!(
                "dns.enhanced-mode is fake-ip, but the DNS listener answers with real addresses: \
                 a synthesized address is only useful to something that can map it back, and only \
                 the netstack's responder owns that pool"
            );
        }

        let started = self
            .dns_resolver()
            .ok_or_else(|| std::io::Error::other("no DNS resolver configured"))
            .and_then(|resolver| {
                crate::dns::server::ManagedServer::start(
                    &resolver,
                    listen,
                    self.config.general.allow_lan,
                )
            });
        match started {
            Ok(server) => *self.dns_listener.lock() = Some(server),
            Err(error) => tracing::warn!("DNS listener could not start on {listen}: {error}"),
        }
    }

    /// Actual UDP and TCP address of the running DNS listener. A profile using
    /// port zero can receive a different port after each successful reload.
    /// Returns `None` when disabled, stopped or unable to bind.
    pub fn dns_listener_addr(&self) -> Option<std::net::SocketAddr> {
        self.dns_listener.lock().as_ref()?.addr()
    }

    /// Stop the listener, if one is running.
    fn stop_dns_listener(&self) {
        if let Some(server) = self.dns_listener.lock().take() {
            server.stop();
        }
    }

    /// Start the proxy server
    pub fn start(&self) -> Result<()> {
        let _perf = logging::time_operation("Corduit startup");
        let mut registration = self.network_lease.lock();
        if self.is_running()? {
            return Ok(());
        }
        self.proxy_manager.start(|| {
            registration.get_or_insert_with(|| self.activate_network());
        })?;

        // Start the client-facing DNS listener, if `dns.enable` asked for one
        self.start_dns_listener();

        // Mark as running and record start time
        self.running
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut start_time) = self.start_time.write() {
            *start_time = Some(Instant::now());
        }

        logging::log_success("Corduit proxy server started", None);
        Ok(())
    }

    /// Stop the proxy server
    pub fn stop(&self) -> Result<()> {
        let _perf = logging::time_operation("Corduit shutdown");
        let mut registration = self.network_lease.lock();
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(root) = self.root_transparent.lock().take() {
            let _ = inbound::InboundListener::stop(&root);
        }
        self.stop_dns_listener();
        let result = self.proxy_manager.stop();
        self.running
            .store(false, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut start_time) = self.start_time.write() {
            *start_time = None;
        }
        match &result {
            Ok(()) => {
                registration.take();
                logging::log_success("Corduit proxy server stopped", None);
            }
            Err(e) => logging::log_error(e, Some("Failed to stop proxy server")),
        }
        result
    }

    /// Check if the proxy server is running
    pub fn is_running(&self) -> Result<bool> {
        Ok(self.running.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Get uptime in seconds
    pub fn uptime_secs(&self) -> u64 {
        if let Ok(start_time) = self.start_time.read()
            && let Some(start) = *start_time
        {
            return start.elapsed().as_secs();
        }
        0
    }

    /// Start the Android/Linux root REDIRECT TCP listener.
    ///
    /// The caller owns the firewall transaction. This method binds the
    /// listener and starts the engine-side relay. Port zero requests an
    /// ephemeral loopback port.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub fn start_root_transparent(&self, port: u16) -> Result<u16> {
        self.start_root_transparent_mode(
            port,
            inbound::transparent::TransparentMode::Redirect,
            InboundType::Redir,
            "127.0.0.1",
        )
    }

    /// Start the Android/Linux TPROXY TCP listener.
    ///
    /// TPROXY requires a wildcard or locally valid bind address and the
    /// caller must install the matching policy-routing and firewall rules.
    /// The method only owns the engine listener and never mutates netfilter.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub fn start_root_tproxy(&self, port: u16) -> Result<u16> {
        self.start_root_transparent_mode(
            port,
            inbound::transparent::TransparentMode::Tproxy,
            InboundType::Tproxy,
            "0.0.0.0",
        )
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn start_root_transparent_mode(
        &self,
        port: u16,
        mode: inbound::transparent::TransparentMode,
        inbound_type: InboundType,
        listen: &str,
    ) -> Result<u16> {
        if !self.is_running()? {
            return Err(Error::config(
                "Corduit must be running before root capture starts",
            ));
        }
        let mut slot = self.root_transparent.lock();
        if let Some(root) = slot.as_ref() {
            if root.mode() != mode {
                return Err(Error::config(
                    "A different root transparent listener is already running",
                ));
            }
            return root
                .bound_port()
                .ok_or_else(|| Error::network("Root transparent listener lost its bound port"));
        }

        let ready = std::sync::Arc::new(parking_lot::RwLock::new(true));
        let root = inbound::TransparentInbound::new(
            InboundConfig {
                inbound_type,
                tag: "root-transparent".to_string(),
                listen: listen.to_string(),
                port,
                options: Default::default(),
            },
            self.proxy_manager.router(),
            self.proxy_manager.outbound_manager_arc(),
            ready,
            mode,
        );
        inbound::InboundListener::start(&root)?;
        let bound = root
            .bound_port()
            .ok_or_else(|| Error::network("Root transparent listener did not report a port"))?;
        *slot = Some(root);
        Ok(bound)
    }

    /// Stop the Android/Linux root transparent TCP listener.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub fn stop_root_transparent(&self) -> Result<()> {
        if let Some(root) = self.root_transparent.lock().take() {
            inbound::InboundListener::stop(&root)?;
        }
        Ok(())
    }

    /// Reload settings while retaining this engine's provider declarations.
    pub fn reload(&mut self, config: Config) -> Result<()> {
        let (rules, proxies) = self.proxy_manager.installed_provider_configs();
        self.reload_with_providers(config, rules, proxies)
    }

    /// Replace settings and provider declarations as one profile.
    pub fn reload_profile(&mut self, profile: ImportedConfig) -> Result<()> {
        self.reload_with_providers(
            profile.config,
            profile.rule_providers,
            profile.proxy_providers,
        )
    }

    pub(crate) fn reload_with_providers(
        &mut self,
        config: Config,
        rule_providers: Vec<rule_provider::RuleProviderConfig>,
        proxy_providers: Vec<proxy_provider::ProxyProviderConfig>,
    ) -> Result<()> {
        tracing::info!("Reloading Corduit configuration");
        config::validator::ConfigValidator::validate_with_providers(&config, &proxy_providers)?;
        if let Some(cache) = &config.dns.persist {
            cache
                .prepare()
                .map_err(|e| Error::config(format!("dns.persist.path: {e}")))?;
        }
        self.proxy_manager.reload_with_providers(
            config.clone(),
            rule_providers,
            proxy_providers,
        )?;
        self.config = config;
        if !self.proxy_manager.router().is_isolated() {
            self.apply_network_settings();
        }
        self.stop_dns_listener();
        if self.running.load(std::sync::atomic::Ordering::Relaxed) {
            self.start_dns_listener();
        }

        tracing::info!("Corduit configuration reloaded");
        Ok(())
    }

    /// Get a reference to the proxy manager
    pub fn proxy_manager(&self) -> std::sync::Arc<ProxyManager> {
        std::sync::Arc::clone(&self.proxy_manager)
    }

    /// Get a reference to the traffic stats manager
    pub fn traffic_stats(&self) -> std::sync::Arc<TrafficStatsManager> {
        std::sync::Arc::clone(&self.traffic_stats)
    }

    /// Get current configuration
    pub fn config(&self) -> &Config {
        &self.config
    }
}
