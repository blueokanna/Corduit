use crate::common::cancel::CancellationToken;
use crate::engine::error::Result;
use crate::engine::proxy_provider::ProxyProviderManager;
use crate::engine::rule_provider::RuleProviderManager;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;

/// Initial loads use the candidate profile. Periodic refreshes use the active
/// resolver. Nothing is installed globally until the entire profile succeeds.
#[derive(Default)]
pub(super) struct ProviderClient<'a> {
    candidate: Option<(&'a super::config::DnsConfig, bool)>,
    policy: Option<crate::dns::engine_resolver::PolicyLookup>,
    dial: std::cell::OnceCell<crate::common::socket::DialContext>,
}

impl<'a> ProviderClient<'a> {
    pub(super) fn staged(dns: &'a super::config::DnsConfig, tcp_concurrent: bool) -> Self {
        Self {
            candidate: Some((dns, tcp_concurrent)),
            ..Self::default()
        }
    }

    pub(super) fn with_policy(
        mut self,
        lookup: Option<crate::dns::engine_resolver::PolicyLookup>,
    ) -> Self {
        self.policy = lookup;
        self
    }

    pub(super) fn download(
        &self,
        url: &str,
        limit: usize,
    ) -> std::result::Result<crate::common::HttpResponse, crate::common::HttpError> {
        use crate::common::socket::{DialContext, HostResolver};
        use crate::dns::engine_resolver::EngineResolver;
        let dial = self.dial.get_or_init(|| match self.candidate {
            Some((dns, tcp_concurrent)) => {
                // A candidate profile must never replace a live resolver's snapshot.
                let mut settings = dns.resolver_settings();
                settings.persist = None;
                let resolver = EngineResolver::from_settings(settings).map(|resolver| {
                    if let Some(lookup) = &self.policy {
                        resolver.bind_policy(lookup.clone());
                    }
                    Arc::new(resolver) as Arc<dyn HostResolver>
                });
                DialContext::new(resolver, tcp_concurrent)
            }
            None => DialContext::current(),
        });
        crate::common::HttpClient::download(url, limit, Duration::from_secs(30), dial)
    }
}

/// Readers must see either the previous subscription or the full validated download.
pub(super) fn cache_download(path: &std::path::Path, content: &[u8]) {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    let save = || -> std::io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("missing cache directory"))?;
        fs::create_dir_all(parent)?;
        let nonce = getrandom::u64().map_err(std::io::Error::other)?;
        let temp = parent.join(format!(".corduit-{nonce}.tmp"));
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.write(true).create_new(true).open(&temp)?;
        let written = file.write_all(content);
        drop(file);
        if let Err(error) = written.and_then(|()| fs::rename(&temp, path)) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        Ok(())
    };
    if let Err(error) = save() {
        tracing::warn!("Could not cache subscription: {error}");
    }
}

/// Hook invoked after proxy providers are refreshed in the background, so the
/// component that owns the live proxy registry can re-sync provider proxies.
/// The refresh itself is owned by `ProxyProviderManager`; this hook closes the
/// loop back to the registry (e.g. `OutboundManager`) without coupling the two.
pub trait ProviderRegistrySync: Send + Sync {
    fn sync_providers(&self) -> Result<()>;
}

pub struct ProviderUpdaterConfig {
    pub check_interval: Duration,
    pub enable_proxy_provider_update: bool,
    pub enable_rule_provider_update: bool,
    pub enable_health_check: bool,
}

impl Default for ProviderUpdaterConfig {
    fn default() -> Self {
        Self {
            check_interval: Duration::from_secs(60),
            enable_proxy_provider_update: true,
            enable_rule_provider_update: true,
            enable_health_check: true,
        }
    }
}

pub struct ProviderUpdater {
    config: ProviderUpdaterConfig,
    network: super::network::InstanceNetwork,
    proxy_provider_manager: Option<Arc<ProxyProviderManager>>,
    rule_provider_manager: Option<Arc<RuleProviderManager>>,
    /// Re-syncs the live proxy registry after provider refreshes so refreshed
    /// nodes are actually reachable without a full reload.
    proxy_registry_sync: Option<Arc<dyn ProviderRegistrySync>>,
    worker: Mutex<Option<UpdateWorker>>,
}

struct UpdateWorker {
    cancel: CancellationToken,
    handle: std::thread::JoinHandle<()>,
}

impl Drop for UpdateWorker {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ProviderUpdater {
    pub fn new(config: ProviderUpdaterConfig) -> Self {
        Self {
            config,
            network: Default::default(),
            proxy_provider_manager: None,
            rule_provider_manager: None,
            proxy_registry_sync: None,
            worker: Mutex::new(None),
        }
    }

    pub(super) fn with_network(mut self, network: super::network::InstanceNetwork) -> Self {
        self.network = network;
        self
    }

    pub fn with_proxy_provider_manager(mut self, manager: Arc<ProxyProviderManager>) -> Self {
        self.proxy_provider_manager = Some(manager);
        self
    }

    pub fn with_rule_provider_manager(mut self, manager: Arc<RuleProviderManager>) -> Self {
        self.rule_provider_manager = Some(manager);
        self
    }

    pub fn with_proxy_registry_sync(mut self, sync: Arc<dyn ProviderRegistrySync>) -> Self {
        self.proxy_registry_sync = Some(sync);
        self
    }

    pub fn start(&self) -> Result<()> {
        let mut worker = self.worker.lock();
        if worker.as_ref().is_some_and(|w| !w.handle.is_finished()) {
            return Ok(());
        }
        if self.config.check_interval.is_zero() {
            return Err(crate::engine::error::Error::config(
                "Provider check interval must be positive",
            ));
        }
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let config = self.config.clone();
        let proxy_manager = self.proxy_provider_manager.clone();
        let rule_manager = self.rule_provider_manager.clone();
        let proxy_registry_sync = self.proxy_registry_sync.clone();
        let dial = self.network.dial_context();
        let handle = std::thread::Builder::new()
            .name("provider-updater".to_string())
            .spawn(move || {
                Self::update_loop(
                    config,
                    dial,
                    proxy_manager,
                    rule_manager,
                    proxy_registry_sync,
                    token,
                );
            })
            .map_err(|e| {
                crate::engine::error::Error::config(format!(
                    "Failed to spawn provider updater thread: {e}"
                ))
            })?;

        *worker = Some(UpdateWorker { cancel, handle });
        drop(worker);
        tracing::info!(
            "Provider updater started with check interval: {:?}",
            self.config.check_interval
        );

        Ok(())
    }

    fn update_loop(
        config: ProviderUpdaterConfig,
        dial: crate::common::socket::DialContext,
        proxy_manager: Option<Arc<ProxyProviderManager>>,
        rule_manager: Option<Arc<RuleProviderManager>>,
        proxy_registry_sync: Option<Arc<dyn ProviderRegistrySync>>,
        cancel: CancellationToken,
    ) {
        while !cancel.wait(config.check_interval) {
            if config.enable_proxy_provider_update
                && let Some(ref manager) = proxy_manager
                && dial.scope(|| Self::update_proxy_providers(manager))
                && let Some(ref sync) = proxy_registry_sync
                && let Err(error) = sync.sync_providers()
            {
                tracing::warn!("Failed to update live proxy registry: {error}");
            }

            if !cancel.is_cancelled()
                && config.enable_rule_provider_update
                && let Some(ref manager) = rule_manager
            {
                dial.scope(|| Self::update_rule_providers(manager));
            }

            if !cancel.is_cancelled()
                && config.enable_health_check
                && let Some(ref manager) = proxy_manager
            {
                dial.scope(|| Self::health_check_proxies(manager));
            }
        }

        tracing::info!("Provider updater stopped");
    }

    fn update_proxy_providers(manager: &ProxyProviderManager) -> bool {
        let results = manager.update_all();
        let mut updated_count = 0;
        let mut error_count = 0;

        for result in results {
            match result {
                Ok(true) => updated_count += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!("Failed to update proxy provider: {}", e);
                    error_count += 1;
                }
            }
        }

        if updated_count > 0 || error_count > 0 {
            tracing::debug!(
                "Proxy provider update: {} updated, {} errors",
                updated_count,
                error_count
            );
        }
        updated_count > 0
    }

    fn update_rule_providers(manager: &RuleProviderManager) {
        let results = manager.update_all();
        let mut updated_count = 0;
        let mut error_count = 0;

        for result in results {
            match result {
                Ok(true) => updated_count += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!("Failed to update rule provider: {}", e);
                    error_count += 1;
                }
            }
        }

        if updated_count > 0 || error_count > 0 {
            tracing::debug!(
                "Rule provider update: {} updated, {} errors",
                updated_count,
                error_count
            );
        }
    }

    fn health_check_proxies(manager: &ProxyProviderManager) {
        let results = manager.health_check_all();
        let mut checked_count = 0;
        let mut error_count = 0;

        for result in results {
            match result {
                Ok(true) => checked_count += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!("Failed to health check proxy provider: {}", e);
                    error_count += 1;
                }
            }
        }

        if checked_count > 0 || error_count > 0 {
            tracing::debug!(
                "Proxy health check: {} checked, {} errors",
                checked_count,
                error_count
            );
        }
    }

    pub fn stop(&self) -> Result<()> {
        // A previous generation may still be finishing I/O. Its token cannot
        // cancel a worker started by a subsequent reload.
        self.worker.lock().take();
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        self.worker
            .lock()
            .as_ref()
            .is_some_and(|w| !w.handle.is_finished())
    }

    pub fn force_update_all(&self) -> Result<()> {
        self.network
            .dial_context()
            .scope(|| self.refresh_providers())
    }

    fn refresh_providers(&self) -> Result<()> {
        let mut failure = None;
        if let Some(ref manager) = self.proxy_provider_manager {
            for provider in manager.get_all_providers() {
                if let Err(e) = provider.update() {
                    tracing::warn!(
                        "Failed to force update proxy provider '{}': {}",
                        provider.name(),
                        e
                    );
                    failure.get_or_insert(e);
                }
            }
            if let Some(sync) = &self.proxy_registry_sync
                && let Err(error) = sync.sync_providers()
            {
                failure.get_or_insert(error);
            }
        }

        if let Some(ref manager) = self.rule_provider_manager {
            for provider in manager.get_all_providers() {
                if let Err(e) = provider.update() {
                    tracing::warn!(
                        "Failed to force update rule provider '{}': {}",
                        provider.name(),
                        e
                    );
                    failure.get_or_insert(e);
                }
            }
        }

        failure.map_or(Ok(()), Err)
    }

    pub fn force_health_check_all(&self) -> Result<()> {
        self.network
            .dial_context()
            .scope(|| self.check_provider_health())
    }

    fn check_provider_health(&self) -> Result<()> {
        if let Some(ref manager) = self.proxy_provider_manager {
            for provider in manager.get_all_providers() {
                if let Err(e) = provider.health_check() {
                    tracing::warn!(
                        "Failed to health check proxy provider '{}': {}",
                        provider.name(),
                        e
                    );
                }
            }
        }

        Ok(())
    }
}

impl Clone for ProviderUpdaterConfig {
    fn clone(&self) -> Self {
        Self {
            check_interval: self.check_interval,
            enable_proxy_provider_update: self.enable_proxy_provider_update,
            enable_rule_provider_update: self.enable_rule_provider_update,
            enable_health_check: self.enable_health_check,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_updater_config_default() {
        let config = ProviderUpdaterConfig::default();
        assert_eq!(config.check_interval, Duration::from_secs(60));
        assert!(config.enable_proxy_provider_update);
        assert!(config.enable_rule_provider_update);
        assert!(config.enable_health_check);
    }

    #[test]
    fn test_provider_updater_new() {
        let config = ProviderUpdaterConfig {
            check_interval: Duration::from_secs(120),
            enable_proxy_provider_update: true,
            enable_rule_provider_update: false,
            enable_health_check: true,
        };

        let updater = ProviderUpdater::new(config);
        assert!(updater.proxy_provider_manager.is_none());
        assert!(updater.rule_provider_manager.is_none());
    }

    #[test]
    fn test_provider_updater_is_running_initial() {
        let config = ProviderUpdaterConfig::default();
        let updater = ProviderUpdater::new(config);
        assert!(!updater.is_running());
    }

    #[test]
    fn test_provider_updater_start_stop() {
        let config = ProviderUpdaterConfig {
            check_interval: Duration::from_millis(100),
            enable_proxy_provider_update: false,
            enable_rule_provider_update: false,
            enable_health_check: false,
        };

        let updater = ProviderUpdater::new(config);

        updater.start().unwrap();
        assert!(updater.is_running());

        let old_token = updater.worker.lock().as_ref().unwrap().cancel.clone();
        updater.stop().unwrap();
        updater.start().unwrap();
        assert!(old_token.is_cancelled());
        assert!(
            !updater
                .worker
                .lock()
                .as_ref()
                .unwrap()
                .cancel
                .is_cancelled()
        );
        assert!(updater.is_running());
        updater.stop().unwrap();
        assert!(!updater.is_running());
    }

    #[test]
    fn test_provider_updater_with_managers() {
        let config = ProviderUpdaterConfig::default();
        let proxy_manager = Arc::new(ProxyProviderManager::new());
        let rule_manager = Arc::new(RuleProviderManager::new());

        let updater = ProviderUpdater::new(config)
            .with_proxy_provider_manager(proxy_manager.clone())
            .with_rule_provider_manager(rule_manager.clone());

        assert!(updater.proxy_provider_manager.is_some());
        assert!(updater.rule_provider_manager.is_some());
    }
}
