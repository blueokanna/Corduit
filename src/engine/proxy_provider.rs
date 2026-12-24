use super::provider_updater::ProviderClient;
use crate::common::socket::DialContext;
pub use crate::engine::config::subscriptions::{
    HealthCheckConfig, ProxyProviderConfig, ProxyProviderType,
};
use crate::engine::config::{Config, OutboundConfig, OutboundType, codec, provider_nodes};
use crate::engine::connection_tracker::ConnectionTracker;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{
    OutboundProxy, build_outbound_proxy, build_outbound_proxy_with_context,
};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
use std::time::{Duration, Instant};

/// Compatibility defaults for the process singleton and standalone managers.
static RUNTIME_PROXY_PROVIDERS: std::sync::LazyLock<StdRwLock<Vec<ProxyProviderConfig>>> =
    std::sync::LazyLock::new(|| StdRwLock::new(Vec::new()));

/// Replace the runtime proxy provider configuration.
pub fn set_runtime_proxy_providers(providers: Vec<ProxyProviderConfig>) {
    match RUNTIME_PROXY_PROVIDERS.write() {
        Ok(mut guard) => *guard = providers,
        Err(poisoned) => *poisoned.into_inner() = providers,
    }
}

/// Snapshot of the currently configured proxy providers.
pub fn runtime_proxy_providers() -> Vec<ProxyProviderConfig> {
    match RUNTIME_PROXY_PROVIDERS.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

#[derive(Debug, Clone)]
pub struct ProxyInfo {
    pub tag: String,
    pub proxy_type: OutboundType,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub latency_ms: Option<u64>,
    pub alive: bool,
}

// Each candidate profile owns a separate namespace. Static outbounds and
// groups reserve slot zero. Downloaded nodes can only replace their own tags.
#[derive(Clone)]
pub(super) struct ProviderNamespace {
    owners: Arc<parking_lot::Mutex<HashMap<String, usize>>>,
    required: Arc<HashSet<String>>,
}

impl ProviderNamespace {
    pub(super) fn for_config(config: &Config) -> Result<Self> {
        let tags = config
            .outbounds
            .iter()
            .map(|node| (node.tag.clone(), 0))
            .collect();
        // Typed profiles can pin a provider tag as an explicit member. Tags
        // obtained through `use` are deliberately free to change on refresh.
        let mut required = HashSet::new();
        for group in config
            .outbounds
            .iter()
            .filter(|o| o.outbound_type.is_group())
        {
            required.extend(group.group_list("outbounds")?);
        }
        Ok(Self {
            owners: Arc::new(parking_lot::Mutex::new(tags)),
            required: Arc::new(required),
        })
    }

    pub(super) fn validate_members(&self) -> Result<()> {
        let owners = self.owners.lock();
        if self.required.iter().any(|tag| !owners.contains_key(tag)) {
            return Err(Error::config(
                "Proxy group has an unresolved explicit member",
            ));
        }
        Ok(())
    }
}

pub(super) type ProviderNodes = Arc<[Arc<dyn OutboundProxy>]>;
pub(super) type ProviderSnapshot = std::collections::BTreeMap<String, ProviderNodes>;

#[derive(Clone)]
struct ProviderContext {
    tracker: Arc<ConnectionTracker>,
    dial: DialContext,
}

pub struct ProxyProvider {
    context: Option<ProviderContext>,
    namespace: Option<(ProviderNamespace, usize)>,
    config: ProxyProviderConfig,
    refresh: parking_lot::Mutex<()>,
    state: RwLock<ProviderState>,
}

#[derive(Default)]
struct ProviderState {
    proxies: ProviderNodes,
    configs: Vec<OutboundConfig>,
    last_update: Option<Instant>,
    last_health_check: Option<Instant>,
    health: HashMap<String, ProxyHealthResult>,
}

struct PreparedSubscription {
    state: ProviderState,
    reused: Vec<bool>,
}

impl PreparedSubscription {
    // The refresh lock keeps the node identities stable while prepare runs.
    // Move the latest probe results only after all publication checks passed.
    fn install(mut self, current: &mut ProviderState) -> ProviderState {
        if self.reused.iter().all(|&same| same) {
            self.state.last_health_check = current.last_health_check;
        }
        if !current.health.is_empty() {
            for (node, reused) in self.state.proxies.iter().zip(self.reused) {
                if reused && let Some((tag, result)) = current.health.remove_entry(node.tag()) {
                    self.state.health.insert(tag, result);
                }
            }
        }
        std::mem::replace(current, self.state)
    }
}

#[derive(Debug, Clone)]
pub struct ProxyHealthResult {
    pub alive: bool,
    pub latency_ms: Option<u64>,
    pub last_check: Instant,
    pub error: Option<String>,
}

impl ProxyProvider {
    pub fn new(config: ProxyProviderConfig) -> Self {
        Self {
            config,
            context: None,
            namespace: None,
            refresh: parking_lot::Mutex::new(()),
            state: RwLock::default(),
        }
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub fn provider_type(&self) -> ProxyProviderType {
        self.config.provider_type
    }

    pub fn load(&self) -> Result<()> {
        self.load_with(&ProviderClient::default())
    }

    fn load_with(&self, client: &ProviderClient<'_>) -> Result<()> {
        let _guard = self.refresh.lock();
        match &self.context {
            Some(context) => context.dial.scope(|| self.refresh_with(client)),
            None => self.refresh_with(client),
        }
    }

    fn refresh_with(&self, client: &ProviderClient<'_>) -> Result<()> {
        let cache = self.config.path.as_deref().map(Path::new);
        let mut download = None;
        let state = match self.config.provider_type {
            ProxyProviderType::File => {
                let path =
                    cache.ok_or_else(|| Error::config("File proxy provider requires a path"))?;
                self.prepare(&codec::read_bounded(path)?)?
            }
            ProxyProviderType::Http => {
                let url = self
                    .config
                    .url
                    .as_deref()
                    .ok_or_else(|| Error::config("Missing proxy provider URL"))?;
                match client.download(url, Config::MAX_PROFILE_BYTES) {
                    Ok(response) if response.is_success() => {
                        let state = self.prepare(response.bytes())?;
                        if cache.is_some() {
                            download = Some(response.into_bytes());
                        }
                        state
                    }
                    _ => {
                        let Some(path) = cache.filter(|_| self.state.read().last_update.is_none())
                        else {
                            return Err(Error::network("Failed to fetch proxy provider"));
                        };
                        let state = self.prepare(&codec::read_bounded(path)?)?;
                        tracing::warn!("Proxy provider unavailable, loading validated disk cache");
                        state
                    }
                }
            }
        };
        if let Some(state) = state {
            self.publish(state)?;
        } else {
            // Refreshes are serialized. In-flight health checks on an unchanged
            // subscription still refer to the live node slice.
            self.state.write().last_update = Some(Instant::now());
        }
        if let (Some(path), Some(data)) = (cache, download) {
            super::provider_updater::cache_download(path, &data);
        }
        Ok(())
    }

    fn publish(&self, prepared: PreparedSubscription) -> Result<()> {
        let state = &prepared.state;
        let count = state.proxies.len();
        let old = if let Some((namespace, owner)) = &self.namespace {
            // Serialize tag transfers only. No network or disk I/O under either lock.
            let mut owners = namespace.owners.lock();
            if state
                .proxies
                .iter()
                .any(|p| owners.get(p.tag()).is_some_and(|id| id != owner))
            {
                return Err(Error::config(
                    "Subscription name conflicts with another outbound",
                ));
            }
            let mut current = self.state.write();
            if !namespace.required.is_empty() && current.last_update.is_some() {
                let next: HashSet<_> = state.proxies.iter().map(|node| node.tag()).collect();
                if current.proxies.iter().any(|node| {
                    namespace.required.contains(node.tag()) && !next.contains(node.tag())
                }) {
                    return Err(Error::config(
                        "Subscription removed an explicit group member",
                    ));
                }
            }
            for node in current.proxies.iter() {
                owners.remove(node.tag());
            }
            for node in state.proxies.iter() {
                owners.insert(node.tag().to_owned(), *owner);
            }
            prepared.install(&mut current)
        } else {
            prepared.install(&mut self.state.write())
        };
        drop(old);
        tracing::info!(count, "Published proxy subscription");
        Ok(())
    }

    fn prepare(&self, bytes: &[u8]) -> Result<Option<PreparedSubscription>> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::parse("Expected UTF-8 proxy subscription"))?;
        let configs = crate::engine::config::provider_candidates(text)?;
        // Compare the complete parsed config, including credentials and nested
        // transport options. Never hold the state lock across a constructor.
        let reusable = {
            let current = self.state.read();
            if current.configs == configs {
                return Ok(None);
            }
            let by_tag: HashMap<_, _> = current
                .configs
                .iter()
                .zip(current.proxies.iter())
                .map(|(config, proxy)| (config.tag.as_str(), (config, proxy)))
                .collect();
            configs
                .iter()
                .map(|node| {
                    let &(before, proxy) = by_tag.get(node.tag.as_str())?;
                    (before == node).then(|| proxy.clone())
                })
                .collect::<Vec<_>>()
        };
        let reused = reusable.iter().map(Option::is_some).collect();
        let proxies = tracing::dispatcher::with_default(&tracing::Dispatch::none(), || {
            configs
                .iter()
                .zip(reusable)
                .enumerate()
                .map(|(i, (node, existing))| {
                    if let Some(proxy) = existing {
                        return Ok(proxy);
                    }
                    let proxy = match &self.context {
                        Some(context) => build_outbound_proxy_with_context(
                            node,
                            context.tracker.clone(),
                            context.dial.clone(),
                        ),
                        None => build_outbound_proxy(node),
                    };
                    proxy.ok().flatten().ok_or_else(|| {
                        Error::config(format!(
                            "proxies[{i}]: unsupported proxy or invalid settings"
                        ))
                    })
                })
                .collect::<Result<Vec<_>>>()
        })?;
        Ok(Some(PreparedSubscription {
            state: ProviderState {
                proxies: proxies.into(),
                configs,
                last_update: Some(Instant::now()),
                ..Default::default()
            },
            reused,
        }))
    }

    /// Parse and validate all nodes without publishing a new subscription.
    pub fn parse_proxies(&self, content: &str) -> Result<Vec<OutboundConfig>> {
        provider_nodes(content)
    }

    pub fn update(&self) -> Result<()> {
        self.load()
    }

    pub fn needs_update(&self) -> bool {
        self.state
            .read()
            .last_update
            .is_none_or(|time| time.elapsed() > Duration::from_secs(self.config.interval))
    }

    pub fn update_if_needed(&self) -> Result<bool> {
        if self.needs_update() {
            self.update()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn health_check(&self) -> Result<()> {
        if !self.config.health_check.enable {
            return Ok(());
        }

        let proxies = Arc::clone(&self.state.read().proxies);
        let url = &self.config.health_check.url;
        let timeout = Duration::from_millis(self.config.health_check.timeout);

        let mut results = HashMap::new();

        for proxy in proxies.iter() {
            if !proxy.supports_http_probe() {
                continue;
            }
            let tag = proxy.tag().to_string();
            let result = match proxy.test_http_latency(url, timeout) {
                Ok(latency) => ProxyHealthResult {
                    alive: true,
                    latency_ms: Some(latency.as_millis() as u64),
                    last_check: Instant::now(),
                    error: None,
                },
                Err(e) => ProxyHealthResult {
                    alive: false,
                    latency_ms: None,
                    last_check: Instant::now(),
                    error: Some(e.to_string()),
                },
            };

            tracing::debug!(
                "Health check for '{}': alive={}, latency={:?}ms",
                tag,
                result.alive,
                result.latency_ms
            );

            results.insert(tag, result);
        }

        let mut state = self.state.write();
        if Arc::ptr_eq(&state.proxies, &proxies) {
            state.health = results;
            state.last_health_check = Some(Instant::now());
        }
        Ok(())
    }

    pub fn needs_health_check(&self) -> bool {
        if !self.config.health_check.enable {
            return false;
        }

        match self.state.read().last_health_check {
            Some(time) => time.elapsed() > Duration::from_secs(self.config.health_check.interval),
            None => !self.config.health_check.lazy,
        }
    }

    pub fn health_check_if_needed(&self) -> Result<bool> {
        if self.needs_health_check() {
            self.health_check()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn get_proxies(&self) -> Vec<Arc<dyn OutboundProxy>> {
        self.state.read().proxies.to_vec()
    }

    pub fn get_proxy(&self, tag: &str) -> Option<Arc<dyn OutboundProxy>> {
        self.state
            .read()
            .proxies
            .iter()
            .find(|p| p.tag() == tag)
            .cloned()
    }

    pub fn get_proxy_info(&self) -> Vec<ProxyInfo> {
        let state = self.state.read();
        let mut info_list = Vec::with_capacity(state.configs.len());
        for config in &state.configs {
            let health = state.health.get(&config.tag);
            info_list.push(ProxyInfo {
                tag: config.tag.clone(),
                proxy_type: config.outbound_type,
                server: config.server.clone(),
                port: config.port,
                latency_ms: health.and_then(|h| h.latency_ms),
                alive: health.map(|h| h.alive).unwrap_or(true),
            });
        }

        info_list
    }

    pub fn get_alive_proxies(&self) -> Vec<Arc<dyn OutboundProxy>> {
        let state = self.state.read();
        state
            .proxies
            .iter()
            .filter(|p| state.health.get(p.tag()).map(|h| h.alive).unwrap_or(true))
            .cloned()
            .collect()
    }

    pub fn proxy_count(&self) -> usize {
        self.state.read().proxies.len()
    }
}

#[derive(Clone)]
pub struct ProxyProviderManager {
    context: Option<ProviderContext>,
    providers: Arc<RwLock<HashMap<String, Arc<ProxyProvider>>>>,
}

impl ProxyProviderManager {
    pub fn new() -> Self {
        Self {
            context: None,
            providers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub(super) fn new_isolated(tracker: Arc<ConnectionTracker>, dial: DialContext) -> Self {
        Self {
            context: Some(ProviderContext { tracker, dial }),
            ..Self::new()
        }
    }

    pub(crate) fn replace_from(&self, prepared: Self) {
        *self.providers.write() = std::mem::take(&mut *prepared.providers.write());
    }

    pub fn add_provider(&self, config: ProxyProviderConfig) -> Result<()> {
        self.add_with(config, &ProviderClient::default(), None)
    }

    pub(super) fn add_with(
        &self,
        config: ProxyProviderConfig,
        client: &ProviderClient<'_>,
        namespace: Option<(ProviderNamespace, usize)>,
    ) -> Result<()> {
        let name = config.name.clone();
        let mut provider = ProxyProvider::new(config);
        provider.context = self.context.clone();
        provider.namespace = namespace;
        let provider = Arc::new(provider);
        provider.load_with(client)?;

        let mut providers = self.providers.write();
        providers.insert(name, provider);

        Ok(())
    }

    pub fn remove_provider(&self, name: &str) {
        let mut providers = self.providers.write();
        providers.remove(name);
    }

    pub fn get_provider(&self, name: &str) -> Option<Arc<ProxyProvider>> {
        let providers = self.providers.read();
        providers.get(name).cloned()
    }

    pub fn get_all_providers(&self) -> Vec<Arc<ProxyProvider>> {
        let providers = self.providers.read();
        providers.values().cloned().collect()
    }

    pub fn get_proxy(
        &self,
        provider_name: &str,
        proxy_tag: &str,
    ) -> Option<Arc<dyn OutboundProxy>> {
        let providers = self.providers.read();
        if let Some(provider) = providers.get(provider_name) {
            provider.get_proxy(proxy_tag)
        } else {
            None
        }
    }

    pub(super) fn snapshot(&self) -> ProviderSnapshot {
        let providers = self.providers.read();
        let states: Vec<_> = providers
            .iter()
            .map(|(name, p)| (name, p.state.read()))
            .collect();
        states
            .into_iter()
            .map(|(name, state)| (name.clone(), state.proxies.clone()))
            .collect()
    }

    pub fn get_all_proxies(&self) -> Vec<Arc<dyn OutboundProxy>> {
        let providers = self.providers.read();
        let mut all_proxies = Vec::new();

        for provider in providers.values() {
            let proxies = provider.get_proxies();
            all_proxies.extend(proxies);
        }

        all_proxies
    }

    pub fn update_all(&self) -> Vec<Result<bool>> {
        self.get_all_providers()
            .iter()
            .map(|p| p.update_if_needed())
            .collect()
    }

    pub fn health_check_all(&self) -> Vec<Result<bool>> {
        self.get_all_providers()
            .iter()
            .map(|p| p.health_check_if_needed())
            .collect()
    }

    pub fn reload_provider(&self, name: &str) -> Result<()> {
        self.get_provider(name)
            .ok_or_else(|| Error::config(format!("Proxy provider '{name}' not found")))?
            .update()
    }

    /// Remove every provider. Used on reload so outbound rebuilds start from a
    /// clean slate instead of accumulating stale providers.
    pub fn clear(&self) {
        self.providers.write().clear();
    }

    pub fn provider_count(&self) -> usize {
        self.providers.read().len()
    }
}

impl Default for ProxyProviderManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_provider_config_defaults() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("test.yaml".to_string()),
            interval: 3600,
            health_check: HealthCheckConfig::default(),
        };

        assert_eq!(config.name, "test");
        assert_eq!(config.provider_type, ProxyProviderType::File);
        assert_eq!(config.interval, 3600);
        assert!(config.health_check.enable);
    }

    #[test]
    fn test_health_check_config_defaults() {
        let config = HealthCheckConfig::default();
        assert!(config.enable);
        assert_eq!(config.url, "http://www.gstatic.com/generate_204");
        assert_eq!(config.interval, 300);
        assert_eq!(config.timeout, 5000);
        assert!(!config.lazy);
    }

    #[test]
    fn test_proxy_provider_new() {
        let config = ProxyProviderConfig {
            name: "test-provider".to_string(),
            provider_type: ProxyProviderType::Http,
            url: Some("https://example.com/proxies.yaml".to_string()),
            path: Some("/tmp/proxies.yaml".to_string()),
            interval: 7200,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);
        assert_eq!(provider.name(), "test-provider");
        assert_eq!(provider.provider_type(), ProxyProviderType::Http);
    }

    #[test]
    fn test_parse_proxies_yaml() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("test.json".to_string()),
            interval: 3600,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);

        let yaml = r#"
proxies:
  - &base {type: socks5, name: proxy1, server: '::1', port: 1080}
  - {<<: *base, name: proxy2, port: 8080}
"#;
        let result = provider.parse_proxies(yaml);
        assert!(result.is_ok());
        let proxies = result.unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0].tag, "proxy1");
        assert_eq!(proxies[1].tag, "proxy2");
    }

    #[test]
    fn test_parse_proxies_json() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("test.json".to_string()),
            interval: 3600,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);

        let json_content = r#"[
            {"type": "socks5", "tag": "proxy1", "server": "127.0.0.1", "port": 1080},
            {"type": "http", "tag": "proxy2", "server": "127.0.0.1", "port": 8080}
        ]"#;

        let result = provider.parse_proxies(json_content);
        assert!(result.is_ok());
        let proxies = result.unwrap();
        assert_eq!(proxies.len(), 2);
    }

    #[test]
    fn staged_dns_and_refresh_keep_the_last_valid_subscription() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        const FIRST: &str = "proxies: [{name: first, type: socks5, server: '::1', port: 1080}]";
        const NEW: &str = "proxies: [{name: new, type: socks5, server: '::1', port: 1080}]";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for content in ["", FIRST, "proxies: [", NEW] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let headers = BufReader::new(&stream)
                    .lines()
                    .map(|s| s.unwrap())
                    .take_while(|s| !s.is_empty())
                    .collect::<Vec<_>>();
                let redirected = content == FIRST;
                let host = if redirected {
                    "cdn.invalid"
                } else {
                    "feed.invalid"
                };
                assert!(
                    headers
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&format!("host: {host}:{port}")))
                );
                if content.is_empty() {
                    write!(stream, "HTTP/1.1 302 Found\r\nLocation: //cdn.invalid:{port}/mirror?x=1\r\nContent-Length: 0\r\n\r\n").unwrap();
                    continue;
                }
                if redirected {
                    assert_eq!(headers[0], "GET /mirror?x=1 HTTP/1.1");
                }
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",
                    content.len()
                )
                .unwrap();
            }
        });
        let dns = crate::engine::config::DnsConfig {
            nameservers: vec![],
            hosts: [
                ("feed.invalid".into(), "127.0.0.1".into()),
                ("cdn.invalid".into(), "127.0.0.1".into()),
            ]
            .into(),
            use_hosts: true,
            ..Default::default()
        };
        let client = ProviderClient::staged(&dns, false);
        let path = std::env::temp_dir().join(format!("corduit-{}.yaml", getrandom::u64().unwrap()));
        std::fs::write(&path, NEW).unwrap();
        let mut config: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"nodes","type":"http"}"#).unwrap();
        config.path = Some(path.to_string_lossy().into_owned());
        config.url = Some(format!("http://feed.invalid:{port}/nodes"));
        let provider = ProxyProvider::new(config);
        provider.load_with(&client).unwrap();
        let previous = provider.get_proxy("first").unwrap();
        assert!(provider.load_with(&client).is_err());
        assert!(Arc::ptr_eq(
            &previous,
            &provider.get_proxy("first").unwrap()
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), FIRST);
        provider.load_with(&client).unwrap();
        server.join().unwrap();
        assert!(provider.get_proxy("first").is_none());
        assert!(provider.get_proxy("new").is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), NEW);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn partial_refresh_moves_only_reused_health_and_keeps_reorder_schedule() {
        let provider =
            ProxyProvider::new(nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap());
        let prepare =
            |order: &[(&str, u16)]| {
                let entries = order.iter().map(|(tag, port)| {
                format!(r#"{{"type":"socks5","tag":"{tag}","server":"localhost","port":{port}}}"#)
            }).collect::<Vec<_>>().join(",");
                provider
                    .prepare(format!("[{entries}]").as_bytes())
                    .unwrap()
                    .unwrap()
            };
        provider
            .publish(prepare(&[("A", 1001), ("B", 1002), ("C", 1003)]))
            .unwrap();
        let reordered = prepare(&[("B", 1002), ("A", 1001)]);
        // Simulate a probe completing between construction and publication.
        let measured = Instant::now();
        {
            let mut current = provider.state.write();
            current.last_health_check = Some(measured);
            for tag in ["A", "B", "C"] {
                current.health.insert(
                    tag.into(),
                    ProxyHealthResult {
                        alive: tag == "B",
                        latency_ms: (tag == "B").then_some(23),
                        last_check: measured,
                        error: (tag != "B").then(|| "timeout".into()),
                    },
                );
            }
        }
        provider.publish(reordered).unwrap();
        assert_eq!(provider.state.read().last_health_check, Some(measured));
        assert_eq!(provider.state.read().health.len(), 2);
        assert!(!provider.get_proxy_info()[1].alive);
        assert_eq!(provider.get_alive_proxies().len(), 1);
        provider
            .publish(prepare(&[("A", 2001), ("B", 1002), ("C", 1003)]))
            .unwrap();
        let info = provider.get_proxy_info();
        assert!(info.iter().all(|node| node.alive));
        assert_eq!(info[1].latency_ms, Some(23));
        assert_eq!(provider.state.read().health.len(), 1);
        assert!(provider.needs_health_check());
    }

    #[test]
    fn shadowsocks_2022_refresh_checks_keys_before_replacing_live_nodes() {
        let provider =
            ProxyProvider::new(nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap());
        let key = "AAECAwQFBgcICQoLDA0ODw==";
        let feed = |cipher: &str, secret: &str| {
            format!(
                r#"{{"proxies":[
            {{"name":"stable","type":"http","server":"example.org","port":80}},
            {{"name":"edge","type":"ss","server":"example.org","port":443,"cipher":"{cipher}","password":"{secret}"}}
        ]}}"#
            )
        };
        let aes = "2022-blake3-aes-128-gcm";
        let initial = feed(aes, key);
        provider
            .publish(provider.prepare(initial.as_bytes()).unwrap().unwrap())
            .unwrap();
        let stable = provider.get_proxy("stable").unwrap();
        let original = provider.get_proxy("edge").unwrap();
        for doc in [
            feed(aes, "sensitive"),
            feed(aes, &format!("sensitive:{key}")),
            feed("2022-blake3-aes-256-gcm", key),
            feed("2022-blake3-chacha8-poly1305", key),
        ] {
            let parse = provider.parse_proxies(&doc).unwrap_err();
            let refresh = provider
                .prepare(doc.as_bytes())
                .err()
                .expect("rejected refresh");
            for error in [parse, refresh] {
                assert!(error.to_string().contains("proxies[1]"), "{error}");
                for secret in [key, "sensitive"] {
                    assert!(!format!("{error:?} {error}").contains(secret));
                }
            }
            assert!(Arc::ptr_eq(&original, &provider.get_proxy("edge").unwrap()));
        }
        assert!(provider.prepare(initial.as_bytes()).unwrap().is_none());
        let new = feed(aes, &format!("{key}:AQEBAQEBAQEBAQEBAQEBAQ=="));
        provider.parse_proxies(&new).unwrap();
        provider
            .publish(provider.prepare(new.as_bytes()).unwrap().unwrap())
            .unwrap();
        assert!(!Arc::ptr_eq(
            &original,
            &provider.get_proxy("edge").unwrap()
        ));
        assert!(Arc::ptr_eq(&stable, &provider.get_proxy("stable").unwrap()));
    }

    #[test]
    fn failed_refresh_keeps_previous_snapshot_and_does_not_expose_secrets() {
        let path = std::env::temp_dir().join(format!("corduit-{}.toml", getrandom::u64().unwrap()));
        let mut config: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"test","type":"file"}"#).unwrap();
        config.path = Some(path.to_string_lossy().into_owned());
        let provider = ProxyProvider::new(config);
        std::fs::write(
            &path,
            "[[proxies]]\nname='old'\ntype='http'\nserver='::1'\nport=80",
        )
        .unwrap();
        provider.load().unwrap();
        let previous = provider.get_proxy("old").unwrap();
        for bad in [
            "{name: new, type: http, server: localhost, port: 80}",
            "{name: bad, type: vless, server: localhost, port: 80, uuid: sensitive}",
            "{name: bad, type: socks5, server: localhost, port: 80, port: 81}",
            "{name: bad, type: socks5, server: localhost, port: 80, unknown: sensitive}",
            "{tag: bad, type: direct}",
        ] {
            std::fs::write(&path, format!("proxies:\n  - {{name: new, type: http, server: localhost, port: 80}}\n  - {bad}")).unwrap();
            assert!(
                !provider
                    .update()
                    .unwrap_err()
                    .to_string()
                    .contains("sensitive")
            );
            assert!(Arc::ptr_eq(&previous, &provider.get_proxy("old").unwrap()));
            assert_eq!(provider.get_proxy_info()[0].tag, "old");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn proxy_refresh_uses_the_owning_manager_dns_on_a_different_worker() {
        use crate::common::socket::HostResolver;
        use std::io::{BufRead, BufReader, Write};
        use std::net::{SocketAddr, TcpListener};

        struct FeedResolver;
        impl HostResolver for FeedResolver {
            fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
                assert_eq!(host, "feed.invalid");
                Ok(vec![([127, 0, 0, 1], port).into()])
            }
        }

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let responder = std::thread::spawn(move || {
            for tag in ["original", "updated"] {
                let (mut stream, _) = server.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                for line in BufReader::new(&stream).lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                let payload =
                    format!("proxies: [{{name: {tag}, type: socks5, server: '::1', port: 1080}}]");
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
                .unwrap();
            }
        });
        let manager = ProxyProviderManager::new_isolated(
            Arc::new(ConnectionTracker::new()),
            DialContext::new(Some(Arc::new(FeedResolver)), false),
        );
        let mut config: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"nodes","type":"http"}"#).unwrap();
        config.url = Some(format!("http://feed.invalid:{port}/nodes"));
        manager.add_provider(config).unwrap();
        assert!(manager.get_proxy("nodes", "original").is_some());
        let worker = manager.clone();
        std::thread::spawn(move || worker.reload_provider("nodes"))
            .join()
            .unwrap()
            .unwrap();
        responder.join().unwrap();
        assert!(manager.get_proxy("nodes", "original").is_none());
        assert!(manager.get_proxy("nodes", "updated").is_some());
    }

    #[test]
    fn test_proxy_provider_manager_new() {
        let manager = ProxyProviderManager::new();
        assert_eq!(manager.provider_count(), 0);
    }

    #[test]
    fn test_needs_update_initial() {
        let config = ProxyProviderConfig {
            name: "test".to_string(),
            provider_type: ProxyProviderType::File,
            url: None,
            path: Some("test.yaml".to_string()),
            interval: 3600,
            health_check: HealthCheckConfig::default(),
        };

        let provider = ProxyProvider::new(config);
        assert!(provider.needs_update());
    }
}
