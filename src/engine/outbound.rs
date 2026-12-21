//! Outbound proxies and the shared outbound manager.
//!
//! The [`OutboundProxy`] trait is the synchronous contract every outbound
//! protocol implements: `relay_tcp` accepts a client
//! [`crate::common::stream::BoxStream`] and a target, establishes
//! the upstream connection, and returns once the relay finishes.
//!
//! The public relay methods block until completion. Inbound handlers can
//! transfer a DIRECT tunnel and its admission permit to a shared TCP worker.
//!
//! WireGuard, TUIC v5 and Hysteria2 sit behind the `wireguard`, `tuic` and
//! `hysteria2` cargo features: with a feature off the corresponding outbound is
//! not compiled and `build_outbound_proxy` rejects any config naming it, so a
//! disabled protocol can never fall back to a direct connection.

use crate::common::stream::BoxStream;
use crate::engine::config::{Config, OutboundConfig, OutboundType};
use crate::engine::error::{Error, Result};
use crate::engine::proxy_provider::{
    ProviderNamespace, ProviderSnapshot, ProxyProviderConfig, ProxyProviderManager,
    runtime_proxy_providers,
};
use parking_lot::RwLock as ParkingRwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::OnceLock;

mod chain;
mod direct;
#[cfg(feature = "easytier")]
mod easytier;
mod group;
#[cfg(feature = "quic")]
mod h3;
mod http;
#[cfg(feature = "hysteria")]
mod hysteria;
#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "ikev2")]
mod ikev2;
#[cfg(feature = "ip-tunnel")]
mod ip_stack;
mod masque;
mod metered;
mod naive;
#[cfg(all(test, feature = "quic"))]
mod quic_interop;
#[cfg(any(feature = "hysteria2", feature = "tuic"))]
mod quic_relay;
mod reject;
mod shadowsocks;
#[cfg(feature = "shadowtls")]
mod shadowtls;
mod sip003;
mod snell;
mod socks4;
mod socks5;
mod ssr;
#[cfg(feature = "sstp")]
mod sstp;
#[cfg(feature = "tailscale")]
mod tailscale;
mod transport;
mod trojan;
#[cfg(feature = "tuic")]
mod tuic;
mod udp_sessions;
mod v2ray_mux;
mod vless;
mod vmess;
#[cfg(feature = "wireguard")]
mod wireguard;

pub use chain::TcpHop;
pub(crate) use chain::validate_chains;
pub use direct::DirectOutbound;
pub use direct::relay_bidirectional_with_connection;
pub(crate) use direct::relay_inbound;
#[cfg(feature = "easytier")]
pub use easytier::EasytierOutbound;
pub use group::{GroupOutbound, GroupStrategy};
pub use http::HttpOutbound;
#[cfg(feature = "ip-tunnel")]
pub use masque::ConnectIpOutbound;
pub use masque::MasqueOutbound;
#[cfg(test)]
mod test_tls {
    use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor, TlsVersion};
    pub const CERT: &[u8] = include_bytes!("../protocol/tls13/testdata/ec_cert.der");

    pub fn write_fixture(dir: &std::path::Path) {
        let key = include_bytes!("../protocol/tls13/testdata/ec_key.der");
        for (file, label, data) in [
            ("cert.pem", "CERTIFICATE", CERT),
            ("key.pem", "PRIVATE KEY", key.as_slice()),
        ] {
            let b64 = courierust::courierust_crypto::base64::encode(data);
            std::fs::write(
                dir.join(file),
                format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n"),
            )
            .unwrap();
        }
    }

    pub fn acceptor(alpn: &[u8]) -> TlsAcceptor {
        let key = include_bytes!("../protocol/tls13/testdata/ec_key.der");
        TlsAcceptor::new(ServerConfig {
            identity: Identity::from_der(vec![CERT.to_vec()], key.to_vec()).unwrap(),
            alpn: if alpn.is_empty() {
                vec![]
            } else {
                vec![alpn.to_vec()]
            },
            min_version: TlsVersion::Tls13,
            max_version: TlsVersion::Tls13,
            session_ticket_key: None,
            client_auth: None,
        })
    }
}
#[cfg(feature = "hysteria")]
pub use hysteria::HysteriaOutbound;
#[cfg(feature = "hysteria2")]
pub use hysteria2::Hysteria2Outbound;
#[cfg(feature = "ikev2")]
pub use ikev2::Ikev2Outbound;
pub use naive::NaiveOutbound;
pub use reject::RejectOutbound;
pub use shadowsocks::ShadowsocksOutbound;
#[cfg(feature = "shadowtls")]
pub use shadowtls::ShadowTlsOutbound;
pub use snell::SnellOutbound;
pub use socks4::Socks4Outbound;
pub use socks5::Socks5Outbound;
pub use ssr::SsrOutbound;
#[cfg(feature = "sstp")]
pub use sstp::SstpOutbound;
#[cfg(feature = "tailscale")]
pub use tailscale::TailscaleOutbound;
pub use trojan::TrojanOutbound;
#[cfg(feature = "tuic")]
pub use tuic::TuicOutbound;
pub use vless::VlessOutbound;
pub use vmess::VmessOutbound;
#[cfg(feature = "wireguard")]
pub use wireguard::WireguardOutbound;

static GLOBAL_SELECTOR_SELECTIONS: OnceLock<ParkingRwLock<HashMap<String, String>>> =
    OnceLock::new();

pub fn get_global_selector_selections() -> &'static ParkingRwLock<HashMap<String, String>> {
    GLOBAL_SELECTOR_SELECTIONS.get_or_init(|| ParkingRwLock::new(HashMap::new()))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Domain(String, u16),
    Ip(std::net::SocketAddr),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Domain(domain, port) => write!(f, "{}:{}", domain, port),
            TargetAddr::Ip(addr) => write!(f, "{}", addr),
        }
    }
}

impl TargetAddr {
    pub fn new_domain(domain: String, port: u16) -> Self {
        TargetAddr::Domain(domain, port)
    }

    pub fn new_ip(addr: std::net::SocketAddr) -> Self {
        TargetAddr::Ip(addr)
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Domain(_, port) => *port,
            TargetAddr::Ip(addr) => addr.port(),
        }
    }

    pub fn host(&self) -> String {
        match self {
            TargetAddr::Domain(domain, _) => domain.clone(),
            TargetAddr::Ip(addr) => addr.ip().to_string(),
        }
    }
}

impl From<TargetAddr> for crate::protocol::Address {
    fn from(target: TargetAddr) -> Self {
        match target {
            TargetAddr::Domain(domain, port) => crate::protocol::Address::Domain(domain, port),
            TargetAddr::Ip(addr) => crate::protocol::Address::from_socket_addr(addr),
        }
    }
}

impl From<&TargetAddr> for crate::protocol::Address {
    fn from(target: &TargetAddr) -> Self {
        match target {
            TargetAddr::Domain(domain, port) => {
                crate::protocol::Address::Domain(domain.clone(), *port)
            }
            TargetAddr::Ip(addr) => crate::protocol::Address::from_socket_addr(*addr),
        }
    }
}

impl From<crate::protocol::Address> for TargetAddr {
    fn from(addr: crate::protocol::Address) -> Self {
        match addr {
            crate::protocol::Address::Domain(domain, port) => TargetAddr::Domain(domain, port),
            crate::protocol::Address::Ipv4(ip, port) => TargetAddr::Ip(std::net::SocketAddr::V4(
                std::net::SocketAddrV4::new(ip, port),
            )),
            crate::protocol::Address::Ipv6(ip, port) => TargetAddr::Ip(std::net::SocketAddr::V6(
                std::net::SocketAddrV6::new(ip, port, 0, 0),
            )),
        }
    }
}

pub type ProxyRegistry = Arc<ParkingRwLock<HashMap<String, Arc<dyn OutboundProxy>>>>;

/// Where asynchronous UDP replies are delivered.
///
/// UDP is not a request/response protocol: an upstream may answer once, never,
/// or many times, and it may answer long after the datagram was submitted. A
/// relay that waits for a reply per datagram therefore stalls everything
/// behind a segment the peer had no reason to answer — QUIC is full of them —
/// so the submission path and the reply path are split. Submitters hand the
/// datagram over, and every reply reaches this sink, possibly from a
/// background thread and possibly much later.
///
/// The sink is held behind an `Arc` so per-target sessions can register it,
/// and sessions keep only `Weak` handles: when the client flow that owns the
/// sink ends, the sink dies with it and the session stops caring.
/// The delivery half of a [`UdpReplySink`].
///
/// Named rather than spelled inline: the trait-object type is long enough that
/// clippy wants a definition, and one name for it is easier to read anyway.
pub type UdpReplyFn = dyn Fn(&TargetAddr, &[u8]) + Send + Sync + 'static;

pub struct UdpReplySink {
    deliver: Arc<UdpReplyFn>,
}

impl UdpReplySink {
    pub fn new<F>(deliver: F) -> Arc<Self>
    where
        F: Fn(&TargetAddr, &[u8]) + Send + Sync + 'static,
    {
        Arc::new(Self {
            deliver: Arc::new(deliver),
        })
    }

    pub fn deliver(&self, target: &TargetAddr, payload: &[u8]) {
        crate::engine::connection_tracker::global_tracker()
            .add_global_download(payload.len() as u64);
        (self.deliver)(target, payload);
    }

    pub fn deliver_direct(&self, target: &TargetAddr, payload: &[u8]) {
        crate::engine::connection_tracker::global_tracker()
            .add_direct_download(payload.len() as u64);
        (self.deliver)(target, payload);
    }
}

/// Probes must wait until all subscriptions have decoded and the new registry is live.
pub(super) struct BuiltOutbounds {
    registry: HashMap<String, Arc<dyn OutboundProxy>>,
    groups: Vec<Arc<GroupOutbound>>,
    proxy_list: Vec<Arc<dyn OutboundProxy>>,
    bindings: ProviderBindings,
    providers: ProxyProviderManager,
}

#[derive(Default)]
struct ProviderBindings {
    tags: std::collections::HashSet<String>,
    // Keep the unexpanded configuration from the same generation as the registry.
    groups: Vec<OutboundConfig>,
}

pub struct OutboundManager {
    config: Arc<ParkingRwLock<Config>>,
    proxies: ProxyRegistry,
    /// Lifecycle list (start/stop/tags); replaced atomically on reload.
    proxy_list: parking_lot::RwLock<Vec<Arc<dyn OutboundProxy>>>,
    /// Loaded `proxy-providers`; their proxies are registered in `proxies`
    /// and can be referenced by proxy groups (`use:` / provider tags).
    proxy_providers: Arc<ProxyProviderManager>,
    provider_update: parking_lot::Mutex<ProviderBindings>,
}

/// The synchronous outbound contract. Every method blocks the calling
/// worker; the caller is expected to run on a pool worker or a relay thread.
pub trait OutboundProxy: Send + Sync {
    /// Establish (or warm) the upstream connection.
    fn connect(&self) -> Result<()>;

    /// Tear down the upstream connection.
    fn disconnect(&self) -> Result<()>;

    /// The outbound's configured tag.
    fn tag(&self) -> &str;

    /// The upstream server address, if any.
    fn server_addr(&self) -> Option<(String, u16)> {
        None
    }

    /// Expanded membership of the group currently serving traffic.
    fn group_members(&self) -> Option<&[String]> {
        None
    }

    /// Only manual selectors accept a persisted member selection.
    fn is_selector(&self) -> bool {
        false
    }

    /// A stream handshake that can run on an existing connection. Unsupported
    /// leaves and policy groups cannot accidentally bypass a preceding hop.
    fn tcp_hop(&self) -> Option<TcpHop<'_>> {
        None
    }

    /// Only an unwrapped DIRECT leaf may bypass the blocking protocol relay.
    fn as_direct(&self) -> Option<&DirectOutbound> {
        None
    }

    /// Whether this outbound can relay UDP.
    fn supports_udp(&self) -> bool {
        false
    }

    /// Relay `inbound` to `target` over this outbound. Blocks until the
    /// relay finishes (EOF both ways, error or cancellation).
    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()>;

    /// Relay with connection tracking (for the traffic dashboard).
    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<std::sync::Arc<crate::engine::connection_tracker::TrackedConnection>>,
    ) -> Result<()> {
        let _ = connection;
        self.relay_tcp(inbound, target)
    }

    /// Relay a single UDP packet and return the reply.
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let _ = (target, data);
        Err(Error::protocol(format!(
            "UDP relay not supported by outbound '{}'",
            self.tag()
        )))
    }

    /// Submit one datagram to `target`; every reply reaches `sink`.
    ///
    /// The default implementation performs the blocking one-shot relay and
    /// delivers its single reply, so it must be called from a worker rather
    /// than a packet loop. Outbounds that keep a per-target session override
    /// this and return as soon as the datagram is on its way out; their
    /// replies arrive later, from the session's reader thread.
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let response = self.relay_udp_packet(target, data)?;
        if !response.is_empty() {
            sink.deliver(target, &response);
        }
        Ok(())
    }

    /// Health checks skip transports without an end-to-end HTTP probe.
    fn supports_http_probe(&self) -> bool {
        true
    }

    /// Measure HTTP latency through this outbound.
    fn test_http_latency(
        &self,
        test_url: &str,
        timeout: std::time::Duration,
    ) -> Result<std::time::Duration>;
}

/// Single source of truth for constructing an outbound proxy from a config.
///
/// Every outbound construction in the engine funnels through this factory so
/// adding a protocol touches exactly one place. Returns `Ok(None)` for group
/// types (Selector/Urltest/Fallback/Loadbalance/Relay), which need the shared
/// proxy registry and are resolved by the caller in a second pass. Errors on
/// unimplemented types so no caller can silently fall back to a direct
/// connection.
pub(crate) fn build_outbound_proxy(
    config: &OutboundConfig,
) -> Result<Option<Arc<dyn OutboundProxy>>> {
    let proxy: Option<Arc<dyn OutboundProxy>> = match config.outbound_type {
        OutboundType::Direct => Some(Arc::new(DirectOutbound::new(config.clone()))),
        OutboundType::Reject => Some(Arc::new(RejectOutbound::new(config.clone()))),
        OutboundType::Socks5 => Some(Arc::new(Socks5Outbound::new(config.clone())?)),
        OutboundType::Socks4 => Some(Arc::new(Socks4Outbound::new(config.clone())?)),
        OutboundType::Http => Some(Arc::new(HttpOutbound::new(config.clone())?)),
        OutboundType::Shadowsocks => Some(Arc::new(ShadowsocksOutbound::new(config.clone())?)),
        OutboundType::ShadowsocksR => Some(Arc::new(SsrOutbound::new(config.clone())?)),
        OutboundType::Snell => Some(Arc::new(SnellOutbound::new(config.clone())?)),
        OutboundType::Vmess => Some(Arc::new(VmessOutbound::new(config.clone())?)),
        OutboundType::Vless => Some(Arc::new(VlessOutbound::new(config.clone())?)),
        OutboundType::Trojan => Some(Arc::new(TrojanOutbound::new(config.clone())?)),
        #[cfg(feature = "wireguard")]
        OutboundType::Wireguard => Some(Arc::new(WireguardOutbound::new(config.clone())?)),
        #[cfg(not(feature = "wireguard"))]
        OutboundType::Wireguard => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "wireguard",
            ));
        }
        #[cfg(feature = "ikev2")]
        OutboundType::Ikev2 => Some(Arc::new(Ikev2Outbound::new(config.clone())?)),
        #[cfg(not(feature = "ikev2"))]
        OutboundType::Ikev2 => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "ikev2",
            ));
        }
        #[cfg(feature = "sstp")]
        OutboundType::Sstp => Some(Arc::new(SstpOutbound::new(config.clone())?)),
        #[cfg(not(feature = "sstp"))]
        OutboundType::Sstp => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "sstp",
            ));
        }
        #[cfg(feature = "tailscale")]
        OutboundType::Tailscale => Some(Arc::new(TailscaleOutbound::new(config.clone())?)),
        #[cfg(not(feature = "tailscale"))]
        OutboundType::Tailscale => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "tailscale",
            ));
        }
        #[cfg(feature = "easytier")]
        OutboundType::Easytier => Some(Arc::new(EasytierOutbound::new(config.clone())?)),
        #[cfg(not(feature = "easytier"))]
        OutboundType::Easytier => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "easytier",
            ));
        }
        #[cfg(feature = "tuic")]
        OutboundType::Tuic => Some(Arc::new(TuicOutbound::new(config.clone())?)),
        #[cfg(not(feature = "tuic"))]
        OutboundType::Tuic => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "tuic",
            ));
        }
        #[cfg(feature = "hysteria")]
        OutboundType::Hysteria => Some(Arc::new(HysteriaOutbound::new(config.clone())?)),
        #[cfg(not(feature = "hysteria"))]
        OutboundType::Hysteria => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "hysteria",
            ));
        }
        #[cfg(feature = "hysteria2")]
        OutboundType::Hysteria2 => Some(Arc::new(Hysteria2Outbound::new(config.clone())?)),
        #[cfg(not(feature = "hysteria2"))]
        OutboundType::Hysteria2 => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "hysteria2",
            ));
        }
        #[cfg(feature = "shadowtls")]
        OutboundType::ShadowTls => Some(Arc::new(ShadowTlsOutbound::new(config.clone())?)),
        #[cfg(not(feature = "shadowtls"))]
        OutboundType::ShadowTls => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "shadowtls",
            ));
        }
        OutboundType::Naive => Some(Arc::new(NaiveOutbound::new(config.clone())?)),
        OutboundType::Masque => Some(Arc::new(MasqueOutbound::new(config.clone())?)),
        #[cfg(feature = "ip-tunnel")]
        OutboundType::ConnectIp => Some(Arc::new(masque::ConnectIpOutbound::new(config.clone())?)),
        #[cfg(not(feature = "ip-tunnel"))]
        OutboundType::ConnectIp => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "ip-tunnel",
            ));
        }
        OutboundType::Selector
        | OutboundType::Urltest
        | OutboundType::Fallback
        | OutboundType::Loadbalance
        | OutboundType::Relay => None,
    };
    Ok(proxy.map(|inner| {
        Arc::new(metered::MeteredOutbound::new(
            inner,
            config.outbound_type == OutboundType::Direct,
        )) as Arc<dyn OutboundProxy>
    }))
}

impl OutboundManager {
    pub fn new(config: Arc<ParkingRwLock<Config>>) -> Result<Self> {
        Self::new_with_providers(config, runtime_proxy_providers())
    }

    pub(crate) fn new_with_providers(
        config: Arc<ParkingRwLock<Config>>,
        provider_configs: Vec<ProxyProviderConfig>,
    ) -> Result<Self> {
        let manager = Self {
            config,
            proxies: Arc::default(),
            proxy_list: Default::default(),
            proxy_providers: Arc::new(ProxyProviderManager::new()),
            provider_update: Default::default(),
        };
        let built = manager.build_outbounds(&manager.config.read(), provider_configs)?;
        manager.install_outbounds(built);
        Ok(manager)
    }

    /// Shared handle to the proxy provider manager (used by the background
    /// provider updater for interval refreshes and health checks).
    pub fn proxy_provider_manager(&self) -> Arc<ProxyProviderManager> {
        Arc::clone(&self.proxy_providers)
    }

    /// Build the outbound registry and lifecycle list from a configuration.
    /// Pass order matters: leaf proxies first, then proxy-provider proxies
    /// (so groups can reference provider tags), then groups themselves.
    pub(super) fn build_outbounds(
        &self,
        config: &Config,
        provider_configs: Vec<ProxyProviderConfig>,
    ) -> Result<BuiltOutbounds> {
        validate_chains(&config.outbounds)?;
        let provider_manager = ProxyProviderManager::new();
        let mut proxy_list: Vec<Arc<dyn OutboundProxy>> = Vec::new();
        let mut proxy_group_configs: Vec<OutboundConfig> = Vec::new();
        let mut outbounds = HashMap::new();
        let mut bindings = ProviderBindings::default();

        for outbound_config in &config.outbounds {
            let proxy: Option<Arc<dyn OutboundProxy>> = build_outbound_proxy(outbound_config)?;

            if let Some(p) = proxy {
                let tag = p.tag().to_string();
                proxy_list.push(p.clone());
                outbounds.insert(tag, p);
            } else {
                proxy_group_configs.push(outbound_config.clone());
            }
        }

        let client = super::provider_updater::ProviderClient::staged(&config.dns);
        if !provider_configs.is_empty() {
            let namespace = ProviderNamespace::for_config(config)?;
            for (index, provider) in provider_configs.into_iter().enumerate() {
                if provider_manager.get_provider(&provider.name).is_some() {
                    return Err(Error::config("Duplicate proxy provider name"));
                }
                provider_manager.add_with(
                    provider,
                    &client,
                    Some((namespace.clone(), index + 1)),
                )?;
            }
            namespace.validate_members()?;
        }
        let snapshot = provider_manager.snapshot();
        for proxy in snapshot.values().flat_map(|nodes| nodes.iter()) {
            let tag = proxy.tag().to_owned();
            bindings.tags.insert(tag.clone());
            proxy_list.push(proxy.clone());
            outbounds.insert(tag, proxy.clone());
        }

        // Pass 3: proxy groups with access to the registry. A group's
        // `use: [provider]` option is expanded into explicit member tags
        // before construction, so the group itself never has to know that
        // providers exist: it resolves members by tag and nothing else.
        let mut groups = Vec::with_capacity(proxy_group_configs.len());
        for mut group_config in proxy_group_configs {
            if group_config.options.contains_key("use") {
                bindings.groups.push(group_config.clone());
            }
            Self::expand_provider_use(&mut group_config, &snapshot)?;
            let group = Arc::new(GroupOutbound::new(group_config, self.proxies.clone())?);
            let proxy: Arc<dyn OutboundProxy> = group.clone();
            let tag = proxy.tag().to_string();
            proxy_list.push(proxy.clone());
            outbounds.insert(tag, proxy);
            groups.push(group);
        }

        Ok(BuiltOutbounds {
            registry: outbounds,
            groups,
            proxy_list,
            bindings,
            providers: provider_manager,
        })
    }

    pub(super) fn install_outbounds(&self, built: BuiltOutbounds) {
        let mut bindings = self.provider_update.lock();
        *self.proxies.write() = built.registry;
        self.proxy_providers.replace_from(built.providers);
        *self.proxy_list.write() = built.proxy_list;
        *bindings = built.bindings;
        for group in built.groups {
            group.ensure_prober();
        }
    }

    /// Stage one consistent registry and group membership list before publishing.
    pub fn sync_provider_proxies(&self) -> Result<()> {
        let mut bindings = self.provider_update.lock();
        let snapshot = self.proxy_providers.snapshot();
        let mut next = self.proxies.read().clone();
        next.retain(|tag, _| !bindings.tags.contains(tag));
        let mut tags = std::collections::HashSet::new();
        let mut list: Vec<_> = self
            .proxy_list
            .read()
            .iter()
            .filter(|proxy| !bindings.tags.contains(proxy.tag()) && proxy.group_members().is_none())
            .cloned()
            .collect();
        for proxy in snapshot.values().flat_map(|nodes| nodes.iter()) {
            let tag = proxy.tag().to_owned();
            if next.insert(tag.clone(), proxy.clone()).is_some() {
                return Err(Error::config("Duplicate proxy provider tag"));
            }
            tags.insert(tag);
            list.push(proxy.clone());
        }
        let mut groups = Vec::new();
        for template in &bindings.groups {
            let mut config = template.clone();
            Self::expand_provider_use(&mut config, &snapshot)?;
            let members = GroupOutbound::configured_members(&config)?;
            if next.get(&config.tag).and_then(|p| p.group_members()) == Some(&members) {
                continue;
            }
            let group = Arc::new(GroupOutbound::new(config, self.proxies.clone())?);
            next.insert(group.tag().to_owned(), group.clone());
            groups.push(group);
        }
        for proxy in self
            .proxy_list
            .read()
            .iter()
            .filter(|p| p.group_members().is_some())
        {
            let group = next
                .get(proxy.tag())
                .ok_or_else(|| Error::config("Missing proxy group"))?;
            if group
                .group_members()
                .is_some_and(|members| members.iter().any(|m| !next.contains_key(m)))
            {
                return Err(Error::config(
                    "Subscription update removed a referenced group member",
                ));
            }
            list.push(group.clone());
        }
        *self.proxies.write() = next;
        *self.proxy_list.write() = list;
        bindings.tags = tags;
        for group in groups {
            group.ensure_prober();
        }
        Ok(())
    }

    /// Expand a proxy group's `use: [provider, …]` option into explicit
    /// `outbounds` members resolved from the loaded providers.
    /// Explicitly listed `outbounds` are kept and provider members appended.
    fn expand_provider_use(
        group_config: &mut OutboundConfig,
        providers: &ProviderSnapshot,
    ) -> Result<()> {
        let use_names = group_config.group_list("use")?;
        if use_names.is_empty() {
            return Ok(());
        }

        let mut members = group_config.group_list("outbounds")?;

        let mut seen: std::collections::HashSet<String> = members.iter().cloned().collect();
        for use_name in &use_names {
            let provider = providers.get(use_name).ok_or_else(|| {
                Error::config(format!(
                    "Proxy group '{}' references unknown proxy provider '{}'",
                    group_config.tag, use_name
                ))
            })?;
            for proxy in provider.iter() {
                if seen.insert(proxy.tag().to_owned()) {
                    members.push(proxy.tag().to_owned());
                }
            }
        }

        if members.is_empty() {
            return Err(Error::config(format!(
                "Proxy group '{}' has no outbounds after expanding 'use'",
                group_config.tag
            )));
        }

        group_config.options.insert(
            "outbounds".to_string(),
            nextjson::Value::Array(members.into_iter().map(nextjson::Value::String).collect()),
        );
        Ok(())
    }

    pub fn start(&self) -> Result<()> {
        tracing::info!(
            "OutboundManager started with {} proxies (lazy connection mode)",
            self.proxy_list.read().len()
        );
        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        let proxies: Vec<_> = self.proxy_list.read().iter().cloned().collect();
        for proxy in proxies {
            proxy.disconnect()?;
        }
        Ok(())
    }

    /// Rebuild the proxy pool from the current configuration. Removed
    /// outbounds are dropped; the registry is replaced atomically.
    pub fn reload(&self) -> Result<()> {
        let built = self.build_outbounds(&self.config.read(), runtime_proxy_providers())?;
        self.install_outbounds(built);
        tracing::info!(
            "OutboundManager reloaded {} proxies",
            self.proxy_list.read().len()
        );
        Ok(())
    }

    /// Get a proxy by tag.
    pub fn get_proxy(&self, tag: &str) -> Option<Arc<dyn OutboundProxy>> {
        self.proxies.read().get(tag).cloned()
    }

    /// Get all proxy tags.
    pub fn get_all_tags(&self) -> Vec<String> {
        self.proxy_list
            .read()
            .iter()
            .map(|p| p.tag().to_string())
            .collect()
    }

    /// Get config.
    pub fn config(&self) -> Arc<ParkingRwLock<Config>> {
        self.config.clone()
    }

    /// Get proxy registry (for proxy groups).
    pub fn registry(&self) -> ProxyRegistry {
        self.proxies.clone()
    }

    /// Set the selected proxy in a selector group.
    pub fn set_selector_proxy(&self, group_tag: &str, proxy_tag: &str) -> Result<()> {
        let proxies = self.proxies.read();

        if proxies
            .get(group_tag)
            .filter(|proxy| proxy.is_selector())
            .and_then(|p| p.group_members())
            .is_some_and(|members| members.iter().any(|name| name == proxy_tag))
        {
            // Use the shared global selections map
            let selections = get_global_selector_selections();
            selections
                .write()
                .insert(group_tag.to_string(), proxy_tag.to_string());

            tracing::info!("Selector '{}' selection set to '{}'", group_tag, proxy_tag);
            Ok(())
        } else {
            Err(Error::config(format!(
                "Proxy group '{group_tag}' does not contain the requested node"
            )))
        }
    }

    /// Get the selected proxy in a selector group.
    pub fn get_selector_proxy(&self, group_tag: &str) -> Option<String> {
        let group = self
            .get_proxy(group_tag)
            .filter(|proxy| proxy.is_selector())?;
        let members = group.group_members()?;
        let selections = get_global_selector_selections();
        selections
            .read()
            .get(group_tag)
            .filter(|name| members.contains(name))
            .cloned()
    }
}

impl Drop for OutboundManager {
    fn drop(&mut self) {
        // Groups own a registry handle. Removing the registry's group references
        // releases that cycle when the manager is retired.
        self.proxies.write().clear();
    }
}

/// Bridge between the background provider updater and this manager's shared
/// proxy registry: after providers are refreshed, replace the provider-owned
/// registry entries so new nodes are immediately reachable by groups.
impl crate::engine::provider_updater::ProviderRegistrySync for OutboundManager {
    fn sync_providers(&self) -> Result<()> {
        self.sync_provider_proxies()
    }
}
