use super::provider_updater::ProviderClient;
use crate::engine::config::{Config, OutboundConfig, OutboundType, codec, provider_nodes};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, build_outbound_proxy};
use nextjson::{NsonDeserialize, NsonSerialize};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
use std::time::{Duration, Instant};

/// Default provider configuration for the typed constructors and reload methods.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProviderType {
    Http,
    File,
}

crate::impl_config_enum!(ProxyProviderType {
    Http => "http",
    File => "file",
});

#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct ProxyProviderConfig {
    pub name: String,
    #[njson(rename = "type")]
    pub provider_type: ProxyProviderType,
    pub url: Option<String>,
    pub path: Option<String>,
    #[njson(default = "default_interval")]
    pub interval: u64,
    #[njson(default)]
    pub health_check: HealthCheckConfig,
}

#[derive(Debug, Clone, NsonSerialize, NsonDeserialize)]
pub struct HealthCheckConfig {
    #[njson(default = "default_health_check_enabled")]
    pub enable: bool,
    #[njson(default = "default_health_check_url")]
    pub url: String,
    #[njson(default = "default_health_check_interval")]
    pub interval: u64,
    #[njson(default = "default_health_check_timeout")]
    pub timeout: u64,
    #[njson(default)]
    pub lazy: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enable: default_health_check_enabled(),
            url: default_health_check_url(),
            interval: default_health_check_interval(),
            timeout: default_health_check_timeout(),
            lazy: false,
        }
    }
}

fn default_interval() -> u64 {
    3600
}

fn default_health_check_enabled() -> bool {
    true
}

fn default_health_check_url() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}

fn default_health_check_interval() -> u64 {
    300
}

fn default_health_check_timeout() -> u64 {
    5000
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

pub struct ProxyProvider {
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
            std::mem::replace(&mut *current, state)
        } else {
            std::mem::replace(&mut *self.state.write(), state)
        };
        drop(old);
        if let (Some(path), Some(data)) = (cache, download) {
            super::provider_updater::cache_download(path, &data);
        }
        tracing::info!(count, "Published proxy subscription");
        Ok(())
    }

    fn prepare(&self, bytes: &[u8]) -> Result<ProviderState> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::parse("Expected UTF-8 proxy subscription"))?;
        let configs = self.parse_proxies(text)?;
        let proxies = tracing::dispatcher::with_default(&tracing::Dispatch::none(), || {
            configs
                .iter()
                .enumerate()
                .map(|(i, node)| {
                    build_outbound_proxy(node).ok().flatten().ok_or_else(|| {
                        Error::config(format!(
                            "proxies[{i}]: unsupported proxy or invalid settings"
                        ))
                    })
                })
                .collect::<Result<Vec<_>>>()
        })?;
        Ok(ProviderState {
            proxies: proxies.into(),
            configs,
            last_update: Some(Instant::now()),
            ..Default::default()
        })
    }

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

pub struct ProxyProviderManager {
    providers: Arc<RwLock<HashMap<String, Arc<ProxyProvider>>>>,
}

impl ProxyProviderManager {
    pub fn new() -> Self {
        Self {
            providers: Arc::new(RwLock::new(HashMap::new())),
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

impl Clone for ProxyProviderManager {
    fn clone(&self) -> Self {
        Self {
            providers: Arc::clone(&self.providers),
        }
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
        let client = ProviderClient::staged(&dns);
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
