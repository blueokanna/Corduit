use crate::engine::config::Config;
use crate::engine::connection_tracker::ConnectionTracker;
use crate::engine::error::Result;
use crate::engine::inbound::InboundManager;
use crate::engine::network::InstanceNetwork;
use crate::engine::outbound::OutboundManager;
use crate::engine::provider_updater::{
    ProviderRegistrySync, ProviderUpdater, ProviderUpdaterConfig,
};
use crate::engine::proxy_provider::{ProxyProviderConfig, runtime_proxy_providers};
use crate::engine::routing::{Router, runtime_rule_providers};
use crate::engine::rule_provider::RuleProviderConfig;
use parking_lot::RwLock;
use std::sync::Arc;

pub(crate) type DashboardReload = fn(&Arc<ProxyManager>, Config) -> Result<()>;

/// Proxy manager that coordinates inbound and outbound connections
pub struct ProxyManager {
    dashboard_reload: std::sync::OnceLock<DashboardReload>,
    config: Arc<RwLock<Config>>,
    network: InstanceNetwork,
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
        Self::build(config, rule_providers, proxy_providers, None)
    }

    pub(crate) fn new_isolated(
        config: Config,
        rule_providers: Vec<RuleProviderConfig>,
        proxy_providers: Vec<ProxyProviderConfig>,
        network: InstanceNetwork,
    ) -> Result<Self> {
        Self::build(config, rule_providers, proxy_providers, Some(network))
    }

    fn build(
        config: Config,
        rule_providers: Vec<RuleProviderConfig>,
        proxy_providers: Vec<ProxyProviderConfig>,
        network: Option<InstanceNetwork>,
    ) -> Result<Self> {
        let config_arc = Arc::new(RwLock::new(config));
        let router = Arc::new(if let Some(network) = &network {
            Router::new_isolated(config_arc.clone(), rule_providers, network.clone())?
        } else {
            Router::new_with_providers(config_arc.clone(), rule_providers)?
        });
        let lookup = router.dns_lookup(&config_arc.read(), None);
        if let Some(resolver) = network.as_ref().and_then(InstanceNetwork::resolver)
            && let Some(lookup) = &lookup
        {
            resolver.bind_policy(lookup.clone());
        }
        let local = network
            .as_ref()
            .map(|n| (Arc::new(ConnectionTracker::new()), n.dial_context()));
        let outbound_manager = Arc::new(OutboundManager::for_profile(
            config_arc.clone(),
            proxy_providers,
            local,
            lookup,
        )?);

        // Provider updater shares the live managers so interval refreshes
        // affect the same proxies/rules traffic is using; the registry sync
        // hook makes refreshed provider nodes reachable without a reload.
        let network = network.unwrap_or_default();
        let provider_updater = ProviderUpdater::new(ProviderUpdaterConfig::default())
            .with_network(network.clone())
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
            dashboard_reload: std::sync::OnceLock::new(),
            config: config_arc,
            network,
            reload_lock: parking_lot::Mutex::new(()),
            inbound_manager,
            outbound_manager,
            router,
            provider_updater,
        })
    }

    pub(crate) fn set_dashboard_reload(&self, reload: DashboardReload) {
        self.dashboard_reload.get_or_init(|| reload);
    }

    pub(super) fn reload_from_dashboard(self: &Arc<Self>, config: Config) -> Result<()> {
        match self.dashboard_reload.get() {
            Some(reload) => reload(self, config),
            None => self.reload(config),
        }
    }

    pub(super) fn start(&self, activate_network: impl FnOnce()) -> Result<()> {
        let _reload = self.reload_lock.lock();
        self.router.validate_resources()?;
        self.inbound_manager.start_with(|| {
            self.start_providers()?;
            if let Err(error) = self.outbound_manager.start_with(activate_network) {
                self.stop_providers()?;
                return Err(error);
            }
            Ok(())
        })
    }

    /// Start all inbound listeners
    pub fn start_inbounds(&self) -> Result<()> {
        self.router.validate_resources()?;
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
        let providers = self.stop_providers();
        let inbounds = self.inbound_manager.stop();
        if self.router.is_isolated() {
            self.connection_tracker().close_all();
        }
        let outbounds = self.outbound_manager.stop();
        let mut errors = [providers, inbounds, outbounds]
            .into_iter()
            .filter_map(Result::err);
        let first = errors.next();
        for error in errors {
            tracing::warn!(%error, "additional proxy shutdown failure");
        }
        first.map_or(Ok(()), Err)
    }

    /// Reload configuration.
    ///
    /// Prepare subscriptions and routes before touching active listeners.
    /// Publish the new profile only after all required listeners start.
    pub fn reload(&self, new_config: Config) -> Result<()> {
        let _reload = self.reload_lock.lock();
        let (rules, proxies) = if self.router.is_isolated() {
            self.installed_provider_configs()
        } else {
            (runtime_rule_providers(), runtime_proxy_providers())
        };
        self.install_config(new_config, rules, proxies)
    }

    pub(crate) fn reload_with_providers(
        &self,
        new_config: Config,
        rule_providers: Vec<RuleProviderConfig>,
        proxy_providers: Vec<ProxyProviderConfig>,
    ) -> Result<()> {
        let _reload = self.reload_lock.lock();
        self.install_config(new_config, rule_providers, proxy_providers)
    }

    fn install_config(
        &self,
        new_config: Config,
        rule_providers: Vec<RuleProviderConfig>,
        proxy_providers: Vec<ProxyProviderConfig>,
    ) -> Result<()> {
        // Subscriptions may themselves require the candidate's domain rules.
        let routes = self.router.prepare_reload(&new_config, rule_providers)?;
        let lookup = self.router.dns_lookup(&new_config, Some(&routes));
        let built =
            self.outbound_manager
                .build_outbounds(&new_config, proxy_providers, lookup.clone())?;
        let network = self.network.prepare_reload(
            &new_config,
            lookup,
            super::network::dns_dial(&self.outbound_manager, &self.router),
        );
        let listeners = self.inbound_manager.prepare_reload(&new_config);
        self.inbound_manager.install_listeners(listeners, || {
            self.outbound_manager.install_outbounds(built, || {
                self.router.install_rules(routes);
                self.connection_tracker()
                    .set_relay_timeouts(&new_config.general);
                *self.config.write() = new_config;
                network();
            })
        })
    }

    pub(super) fn installed_provider_configs(
        &self,
    ) -> (Vec<RuleProviderConfig>, Vec<ProxyProviderConfig>) {
        (
            self.router.installed_provider_configs(),
            self.outbound_manager.installed_provider_configs(),
        )
    }

    /// Active connections and traffic totals for this manager.
    pub fn connection_tracker(&self) -> Arc<ConnectionTracker> {
        self.outbound_manager.connection_tracker()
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

    /// Shared outbound manager handle for platform-owned listeners.
    pub fn outbound_manager_arc(&self) -> Arc<OutboundManager> {
        Arc::clone(&self.outbound_manager)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn isolated_modes_survive_reload_and_ignore_singleton_changes() {
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};

        let _mode = ModeGuard::pin(proxy_mode::DIRECT);
        let config: Config = nextjson::from_str(
            r#"{
            "general":{"mode":"rule"},
            "outbounds":[{"type":"direct","tag":"local"},{"type":"reject","tag":"denied"}],
            "rules":[{"type":"match","outbound":"denied"}]
        }"#,
        )
        .unwrap();
        let isolated = || {
            ProxyManager::new_isolated(
                config.clone(),
                vec![],
                vec![],
                InstanceNetwork::isolated(&config),
            )
            .unwrap()
        };
        let first = isolated();
        let second = isolated();
        let legacy = ProxyManager::new_with_providers(config.clone(), vec![], vec![]).unwrap();
        let route = |manager: &ProxyManager| {
            manager
                .router()
                .match_outbound(Some("example.org"), None, Some(443), None)
        };
        assert_eq!(route(&legacy), "local");
        assert_eq!(route(&first), "denied");
        first.router().set_runtime_proxy_mode(proxy_mode::DIRECT);
        legacy.router().set_runtime_proxy_mode(proxy_mode::GLOBAL);
        first.reload(config.clone()).unwrap();
        assert_eq!(route(&first), "local");
        assert_eq!(route(&second), "denied");
        assert_eq!(route(&legacy), "REJECT");
        first.router().set_runtime_proxy_mode(-1);
        assert_eq!(route(&first), "denied");
        assert_eq!(crate::engine::get_runtime_proxy_mode(), proxy_mode::GLOBAL);
    }

    #[test]
    fn ip_rules_use_the_owning_network_and_follow_only_committed_reloads() {
        let profile = |ip: &str| {
            let mut config: Config = nextjson::from_str(
                r#"{
                "outbounds":[{"type":"direct","tag":"local"},{"type":"reject","tag":"denied"}],
                "rules":[{"type":"ip-cidr","payload":"192.0.2.0/24","outbound":"denied"},
                         {"type":"match","outbound":"local"}]
            }"#,
            )
            .unwrap();
            config.dns.nameservers.clear();
            config.dns.hosts.insert("same.invalid".into(), ip.into());
            config
        };
        let new = |config: Config| {
            let network = InstanceNetwork::isolated(&config);
            ProxyManager::new_isolated(config, vec![], vec![], network).unwrap()
        };
        let a = new(profile("192.0.2.1"));
        let b = new(profile("198.51.100.1"));
        let route = |manager: &ProxyManager| {
            manager
                .router()
                .match_outbound(Some("same.invalid"), None, Some(443), None)
        };
        assert_eq!(route(&a), "denied");
        assert_eq!(route(&b), "local");
        let mut invalid = profile("198.51.100.1");
        invalid.rules[0].payload = "invalid-cidr".into();
        assert!(a.reload(invalid).is_err());
        assert_eq!(route(&a), "denied");
        b.reload(profile("192.0.2.2")).unwrap();
        assert_eq!(route(&b), "denied");
        a.reload(profile("198.51.100.2")).unwrap();
        assert_eq!(route(&a), "local");
        assert_eq!(route(&b), "denied");
    }

    #[test]
    fn stopping_an_isolated_manager_cancels_only_its_own_relays() {
        use crate::engine::connection_tracker::{TrackedConnection, global_tracker};

        let config = Config::default();
        let manager = || {
            ProxyManager::new_isolated(
                config.clone(),
                vec![],
                vec![],
                InstanceNetwork::isolated(&config),
            )
            .unwrap()
        };
        let first = manager();
        let second = manager();
        let track = |manager: &ProxyManager| {
            manager.connection_tracker().track(TrackedConnection::new(
                "mixed".into(),
                "DIRECT".into(),
                "example.org".into(),
                443,
                "HTTPS".into(),
                "tcp".into(),
                "MATCH".into(),
                String::new(),
            ))
        };
        let a = track(&first);
        let b = track(&second);
        a.tracker().add_direct_upload(5);
        b.tracker().add_global_download(17);
        assert!(!first.connection_tracker().close_connection(&b.id));
        assert!(global_tracker().get(&a.id).is_none());
        first.stop().unwrap();
        assert!(a.cancellation_token().is_cancelled());
        assert_eq!(first.connection_tracker().active_count(), 0);
        assert_eq!(first.connection_tracker().route_totals(), (5, 0, 0, 0));
        assert!(!b.cancellation_token().is_cancelled());
        assert_eq!(second.connection_tracker().active_count(), 1);
        assert_eq!(second.connection_tracker().route_totals(), (0, 0, 0, 17));
        second.stop().unwrap();
        assert!(b.cancellation_token().is_cancelled());
    }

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
    fn failed_provider_start_releases_bound_listeners_before_publication() {
        use std::net::TcpListener;
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        let mut config: Config = nextjson::from_str(
            r#"{
            "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","port":1}],
            "outbounds":[{"type":"direct","tag":"local"}]
        }"#,
        )
        .unwrap();
        config.inbounds[0].port = address.port();
        let mut manager = ProxyManager::new_with_providers(config, vec![], vec![]).unwrap();
        manager.provider_updater = ProviderUpdater::new(ProviderUpdaterConfig {
            check_interval: std::time::Duration::ZERO,
            ..Default::default()
        });
        drop(reserved);
        let error = manager
            .start(|| panic!("published a failed startup"))
            .unwrap_err();
        assert!(error.to_string().contains("Provider check interval"));
        TcpListener::bind(address).expect("startup rollback must release the listener");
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
    fn refreshed_subscriptions_change_live_group_members_without_shadowing_other_nodes() {
        let root = std::env::temp_dir().join(format!("corduit-{}", getrandom::u64().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let write = |feed: &str, tag: &str| {
            std::fs::write(
                root.join(feed),
                format!("proxies: [{{name: {tag}, type: socks5, server: '::1', port: 1080}}]"),
            )
            .unwrap();
        };
        write("a", "first");
        write("b", "second");
        let feeds = ["a", "b"].map(|name| {
            let mut feed: ProxyProviderConfig =
                nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap();
            feed.name = name.into();
            feed.path = Some(root.join(name).to_string_lossy().into_owned());
            feed
        });
        let config = nextjson::from_str(r#"{"outbounds":[{"type":"direct","tag":"local"},{"type":"selector","tag":"feed-group","use":["a","b"]}]}"#).unwrap();
        let network = InstanceNetwork::isolated(&config);
        let manager = ProxyManager::new_isolated(config, vec![], feeds.into(), network).unwrap();
        let out = manager.outbound_manager();
        manager.reload(manager.get_config()).unwrap();
        out.reload().unwrap();
        let group = || out.get_proxy("feed-group").unwrap();
        let original = group();
        assert_eq!(original.group_members().unwrap(), ["first", "second"]);
        for conflict in ["local", "feed-group", "second"] {
            write("a", conflict);
            assert!(manager.provider_updater.force_update_all().is_err());
            assert!(Arc::ptr_eq(&original, &group()));
            assert!(out.get_proxy("local").unwrap().as_direct().is_some());
        }
        write("a", "replacement");
        manager.provider_updater.force_update_all().unwrap();
        std::fs::remove_file(root.join("a")).unwrap();
        std::fs::remove_file(root.join("b")).unwrap();
        std::fs::remove_dir(root).unwrap();
        assert_eq!(group().group_members().unwrap(), ["replacement", "second"]);
        assert!(out.get_proxy("first").is_none());
        assert!(out.set_selector_proxy("feed-group", "first").is_err());
        assert_eq!(
            out.get_all_tags(),
            ["local", "replacement", "second", "feed-group"]
        );
    }

    #[test]
    fn pinned_subscription_members_survive_rejected_refreshes() {
        let path = std::env::temp_dir().join(format!("corduit-{}.toml", getrandom::u64().unwrap()));
        let write = |name: &str| {
            std::fs::write(
                &path,
                format!(
                    "[[proxies]]\nname = '{name}'\ntype = 'http'\nserver = '::1'\nport = 8080\n"
                ),
            )
            .unwrap()
        };
        let mut feed: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"nodes","type":"file"}"#).unwrap();
        feed.path = Some(path.to_string_lossy().into_owned());
        let config = || {
            nextjson::from_str(
                r#"{"outbounds":[{"type":"selector","tag":"group","outbounds":["pinned"]}]}"#,
            )
            .unwrap()
        };
        write("other");
        assert!(ProxyManager::new_with_providers(config(), vec![], vec![feed.clone()]).is_err());
        write("pinned");
        let manager = ProxyManager::new_with_providers(config(), vec![], vec![feed]).unwrap();
        let out = manager.outbound_manager();
        let provider = out.proxy_provider_manager().get_provider("nodes").unwrap();
        let previous = out.get_proxy("pinned").unwrap();
        write("other");
        assert!(manager.provider_updater.force_update_all().is_err());
        std::fs::remove_file(path).unwrap();
        assert!(Arc::ptr_eq(
            &previous,
            &provider.get_proxy("pinned").unwrap()
        ));
        assert!(Arc::ptr_eq(&previous, &out.get_proxy("pinned").unwrap()));
        assert!(provider.get_proxy("other").is_none());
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
        let manager = ProxyManager::new_isolated(
            config.clone(),
            vec![rules.clone()],
            vec![],
            InstanceNetwork::isolated(&config),
        )
        .unwrap();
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

        manager.reload(candidate).unwrap();
        router.reload().unwrap();
        assert!(Arc::ptr_eq(&original, &active()));
        assert_eq!(manager.outbound_manager().get_all_tags(), ["new"]);
    }
}
