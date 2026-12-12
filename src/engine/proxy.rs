use crate::engine::config::Config;
use crate::engine::error::Result;
use crate::engine::inbound::InboundManager;
use crate::engine::outbound::OutboundManager;
use crate::engine::provider_updater::{
    ProviderRegistrySync, ProviderUpdater, ProviderUpdaterConfig,
};
use crate::engine::proxy_provider::{ProxyProviderConfig, runtime_proxy_providers};
use crate::engine::routing::{Router, runtime_rule_providers};
use crate::engine::rule_provider::RuleProviderConfig;
use parking_lot::RwLock;
use std::sync::Arc;

/// Proxy manager that coordinates inbound and outbound connections
pub struct ProxyManager {
    config: Arc<RwLock<Config>>,
    reload_lock: parking_lot::Mutex<()>,
    inbound_manager: InboundManager,
    outbound_manager: Arc<OutboundManager>,
    router: Arc<Router>,
    /// Background worker that refreshes proxy/rule providers and runs health
    /// checks on their configured intervals.
    provider_updater: ProviderUpdater,
}

impl ProxyManager {
    /// Create a new proxy manager
    pub fn new(config: Config) -> Result<Self> {
        Self::new_with_providers(config, runtime_rule_providers(), runtime_proxy_providers())
    }

    pub(crate) fn new_with_providers(
        config: Config,
        rule_providers: Vec<RuleProviderConfig>,
        proxy_providers: Vec<ProxyProviderConfig>,
    ) -> Result<Self> {
        let config_arc = Arc::new(RwLock::new(config));

        // Router first: it loads rule providers and validates that every
        // RULE-SET rule references a configured provider.
        let router = Arc::new(Router::new_with_providers(
            config_arc.clone(),
            rule_providers,
        )?);

        // Outbound manager next: it loads proxy providers into the shared
        // registry so proxy groups can reference provider proxies.
        let outbound_manager = Arc::new(OutboundManager::new_with_providers(
            config_arc.clone(),
            proxy_providers,
        )?);

        // Provider updater shares the live managers so interval refreshes
        // affect the same proxies/rules traffic is using; the registry sync
        // hook makes refreshed provider nodes reachable without a reload.
        let provider_updater = ProviderUpdater::new(ProviderUpdaterConfig::default())
            .with_proxy_provider_manager(outbound_manager.proxy_provider_manager())
            .with_rule_provider_manager(router.rule_provider_manager_arc())
            .with_proxy_registry_sync(
                Arc::clone(&outbound_manager) as Arc<dyn ProviderRegistrySync>
            );

        // Create inbound manager with reference to outbound manager
        let inbound_manager = InboundManager::new(
            config_arc.clone(),
            router.clone(),
            Arc::clone(&outbound_manager),
        )?;

        Ok(Self {
            config: config_arc,
            reload_lock: parking_lot::Mutex::new(()),
            inbound_manager,
            outbound_manager,
            router,
            provider_updater,
        })
    }

    /// Start all inbound listeners
    pub fn start_inbounds(&self) -> Result<()> {
        self.inbound_manager.start()
    }

    /// Start the outbound manager (dialing is lazy; this registers the set).
    pub fn start_outbounds(&self) -> Result<()> {
        self.outbound_manager.start()
    }

    /// Start the background provider updater (interval refresh + health check).
    pub fn start_providers(&self) -> Result<()> {
        self.provider_updater.start()
    }

    /// Stop the background provider updater.
    pub fn stop_providers(&self) -> Result<()> {
        self.provider_updater.stop()
    }

    /// Stop all proxy services
    pub fn stop(&self) -> Result<()> {
        self.stop_providers()?;
        self.inbound_manager.stop()?;
        self.outbound_manager.stop()?;
        Ok(())
    }

    /// Reload configuration.
    ///
    /// Prepare subscriptions and routes before touching active listeners.
    /// Publish the new profile only after all required listeners start.
    pub fn reload(&self, new_config: Config) -> Result<()> {
        self.reload_with_providers(
            new_config,
            runtime_rule_providers(),
            runtime_proxy_providers(),
        )
    }

    pub(crate) fn reload_with_providers(
        &self,
        new_config: Config,
        rule_providers: Vec<RuleProviderConfig>,
        proxy_providers: Vec<ProxyProviderConfig>,
    ) -> Result<()> {
        let _reload = self.reload_lock.lock();
        let built = self
            .outbound_manager
            .build_outbounds(&new_config, proxy_providers)?;
        let routes = self.router.prepare_reload(&new_config, rule_providers)?;
        let listeners = self.inbound_manager.prepare_reload(&new_config);
        self.inbound_manager.install_listeners(listeners, || {
            self.outbound_manager.install_outbounds(built);
            self.router.install_rules(routes);
            *self.config.write() = new_config;
        })
    }

    /// Get current configuration
    pub fn get_config(&self) -> Config {
        self.config.read().clone()
    }

    /// Get router reference
    pub fn router(&self) -> Arc<Router> {
        self.router.clone()
    }

    /// Get inbound manager reference
    pub fn inbound_manager(&self) -> &InboundManager {
        &self.inbound_manager
    }

    /// Get outbound manager reference
    pub fn outbound_manager(&self) -> &OutboundManager {
        &self.outbound_manager
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn json_reload_rejects_missing_providers_inside_logical_rules() {
        let config: Config = nextjson::from_str(
            r#"{
            "outbounds":[{"type":"direct","tag":"old"}],
            "rules":[{"type":"geosite","payload":"cn","outbound":"old"}]
        }"#,
        )
        .unwrap();
        let manager = ProxyManager::new_with_providers(config, vec![], vec![]).unwrap();
        let candidate = nextjson::from_str(
            r#"{
            "outbounds":[{"type":"direct","tag":"new"}],
            "rules":[{"type":"not","outbound":"new","rules":[
                {"type":"rule-set","payload":"missing","outbound":"new"}
            ]}]
        }"#,
        )
        .unwrap();
        let err = manager
            .reload_with_providers(candidate, vec![], vec![])
            .unwrap_err();
        assert!(err.to_string().contains("missing provider 'missing'"));
        assert_eq!(manager.get_config().outbounds[0].tag, "old");
    }

    #[test]
    fn failed_listener_reload_restores_the_previous_profile() {
        use std::net::{TcpListener, TcpStream};
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut config: Config = nextjson::from_str(
            r#"{
            "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","port":1}],
            "outbounds":[{"type":"direct","tag":"old"}]
        }"#,
        )
        .unwrap();
        config.inbounds[0].port = address.port();
        let manager = ProxyManager::new_with_providers(config.clone(), vec![], vec![]).unwrap();
        manager
            .reload_with_providers(config.clone(), vec![], vec![])
            .unwrap();
        drop(
            TcpListener::bind(address).expect("a stopped engine must not open the port on reload"),
        );
        manager.start_inbounds().unwrap();
        config.outbounds[0].tag = "new".into();
        let mut invalid = config.inbounds[0].clone();
        invalid.tag = "second".into();
        invalid.listen = "invalid-address".into();
        config.inbounds.push(invalid);
        let result = manager.reload_with_providers(config, vec![], vec![]);
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        stream.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        std::io::Read::read_exact(&mut stream, &mut greeting).unwrap();
        drop(stream);
        manager.stop().unwrap();
        assert!(result.is_err());
        assert_eq!(manager.get_config().outbounds[0].tag, "old");
        assert_eq!(manager.outbound_manager().get_all_tags(), ["old"]);
        assert_eq!(greeting, [5, 0]);
    }

    #[test]
    fn rejected_json_subscriptions_keep_the_live_config_and_rule_provider() {
        let path = std::env::temp_dir().join(format!("corduit-{}.json", getrandom::u64().unwrap()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(br#"{"payload":["example.org"]}"#).unwrap();
        drop(file);
        let mut rules: RuleProviderConfig =
            nextjson::from_str(r#"{"name":"domains","type":"file","behavior":"domain"}"#).unwrap();
        rules.path = Some(path.to_str().unwrap().to_owned());
        let mut nodes: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"nodes","type":"file"}"#).unwrap();
        nodes.path = rules.path.clone();
        let config: Config =
            nextjson::from_str(r#"{"outbounds":[{"type":"direct","tag":"old"}]}"#).unwrap();
        let manager =
            ProxyManager::new_with_providers(config.clone(), vec![rules.clone()], vec![]).unwrap();
        let router = manager.router();
        let active = || {
            router
                .rule_provider_manager()
                .get_provider("domains")
                .unwrap()
        };
        let original = active();
        let mut candidate = config;
        candidate.outbounds[0].tag = "new".into();
        rules.interval += 1;
        std::fs::write(&path, r#"{"payload":["a.test"],"payload":["b.test"]}"#).unwrap();
        let rule_result = manager.reload_with_providers(candidate.clone(), vec![rules], vec![]);
        let retained = router.rule_provider_manager().get_provider("domains");
        std::fs::write(&path, r#"[{"type":"direct","tag":"x","tag":"y"}]"#).unwrap();
        let proxy_result = manager.reload_with_providers(candidate.clone(), vec![], vec![nodes]);
        std::fs::remove_file(path).unwrap();

        assert!(rule_result.is_err() && proxy_result.is_err());
        assert!(retained.is_some_and(|p| Arc::ptr_eq(&original, &p)));
        assert!(Arc::ptr_eq(&original, &active()));
        assert_eq!(manager.get_config().outbounds[0].tag, "old");
        assert_eq!(manager.outbound_manager().get_all_tags(), ["old"]);

        manager
            .reload_with_providers(candidate, vec![original.config().clone()], vec![])
            .unwrap();
        assert!(Arc::ptr_eq(&original, &active()));
        assert_eq!(manager.outbound_manager().get_all_tags(), ["new"]);
    }
}
