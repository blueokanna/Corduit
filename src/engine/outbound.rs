//! Outbound proxies and the shared outbound manager.
//!
//! Stream outbounds expose a [`TcpDialer`] that negotiates the upstream
//! without access to the client. The [`OutboundProxy`] relay adapters then
//! forward application bytes once, with cancellation and traffic accounting.
//! Protocols with specialized flow control can still own their relay.
//!
//! The public relay methods block until completion. Inbound handlers can
//! transfer a DIRECT tunnel and its admission permit to a shared TCP worker.
//!
//! WireGuard, TUIC v5 and Hysteria2 sit behind the `wireguard`, `tuic` and
//! `hysteria2` cargo features: with a feature off the corresponding outbound is
//! not compiled and `build_outbound_proxy` rejects any config naming it, so a
//! disabled protocol can never fall back to a direct connection.

use crate::common::CancellationToken;
use crate::common::socket::DialContext;
use crate::common::stream::BoxStream;
use crate::engine::config::{Config, OutboundConfig, OutboundType};
use crate::engine::connection_tracker::{ConnectionTracker, TrackedConnection, global_tracker};
use crate::engine::error::{Error, Result};
use crate::engine::proxy_provider::{
    ProviderNamespace, ProviderSnapshot, ProxyProviderConfig, ProxyProviderManager,
    runtime_proxy_providers,
};
use parking_lot::RwLock as ParkingRwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::OnceLock;

mod anytls;
mod direct;
#[cfg(feature = "easytier")]
mod easytier;
mod gost;
mod group;
#[cfg(feature = "quic")]
mod h3;
#[cfg(feature = "quic")]
pub(crate) use h3::dns_post;
mod http;
#[cfg(feature = "hysteria")]
mod hysteria;
#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "ikev2")]
mod ikev2;
#[cfg(feature = "ip-tunnel")]
mod ip_stack;
mod mapped;
mod masque;
mod metered;
mod mieru;
mod naive;
#[cfg(feature = "ip-tunnel")]
mod openvpn;
mod packet_encoding;
mod provider_groups;
#[cfg(all(test, feature = "quic"))]
mod quic_interop;
#[cfg(any(feature = "hysteria", feature = "hysteria2", feature = "tuic"))]
mod quic_relay;
#[cfg(feature = "quic")]
mod quic_session;
mod reject;
#[cfg(test)]
mod service_tests;
#[cfg(feature = "quic")]
mod shadowquic;
mod shadowsocks;
#[cfg(feature = "shadowtls")]
mod shadowtls;
mod sip003;
mod snell;
mod socks4;
mod socks5;
mod ssh;
#[cfg(feature = "ip-tunnel")]
mod ssl_vpn;
mod ssr;
#[cfg(feature = "sstp")]
mod sstp;
mod stream_udp;
mod sudoku;
#[cfg(feature = "tailscale")]
mod tailscale;
mod tcp;
mod transport;
mod trojan;
#[cfg(feature = "ip-tunnel")]
mod tsubasa;
#[cfg(feature = "tuic")]
mod tuic;
mod udp_sessions;
mod uot;
mod v2ray_mux;
mod vless;
mod vmess;
#[cfg(feature = "wireguard")]
mod wireguard;

use super::config::chain_options::validate_chains;
pub use anytls::AnyTlsOutbound;
pub use direct::DirectOutbound;
#[cfg(feature = "easytier")]
pub use easytier::EasytierOutbound;
pub use gost::GostRelayOutbound;
pub(super) use group::UdpEligibility;
#[cfg(test)]
use group::chain;
pub use group::{GroupOutbound, GroupStrategy};
pub use http::HttpOutbound;
#[cfg(feature = "ip-tunnel")]
pub use masque::ConnectIpOutbound;
pub use masque::MasqueOutbound;
pub use mieru::MieruOutbound;
#[cfg(feature = "ip-tunnel")]
pub use openvpn::OpenVpnOutbound;
#[cfg(feature = "quic")]
pub use shadowquic::ShadowQuicOutbound;
pub use ssh::SshOutbound;
#[cfg(feature = "ip-tunnel")]
pub use ssl_vpn::SslVpnOutbound;
pub use sudoku::SudokuOutbound;
pub(crate) use tcp::relay_inbound;
pub use tcp::{RelayEntry, StreamHandshake, TcpDialer, relay_bidirectional_with_connection};
#[cfg(test)]
pub(super) mod test_peer;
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
pub use socks5::{Socks5Failure, Socks5Outbound};
pub use ssr::SsrOutbound;
#[cfg(feature = "sstp")]
pub use sstp::SstpOutbound;
#[cfg(feature = "tailscale")]
pub use tailscale::{MeshStatus, TailscaleOutbound};
pub use trojan::TrojanOutbound;
#[cfg(feature = "tuic")]
pub use tuic::TuicOutbound;
pub use vless::VlessOutbound;
pub use vmess::VmessOutbound;
#[cfg(feature = "wireguard")]
pub use wireguard::WireguardOutbound;

/// Entry transports and handshakes available on an established TCP stream.
#[non_exhaustive]
pub enum TcpHop<'a> {
    Entry(&'a dyn RelayEntry),
    Stream(&'a dyn StreamHandshake),
    Http(&'a HttpOutbound, bool),
    Socks5(&'a Socks5Outbound),
    Socks4a(&'a Socks4Outbound),
    Shadowsocks(&'a ShadowsocksOutbound),
    Naive(&'a NaiveOutbound),
    SudokuTls(&'a SudokuOutbound),
    #[cfg(feature = "ip-tunnel")]
    ConnectIp(&'a ConnectIpOutbound),
    #[cfg(feature = "wireguard")]
    Wireguard(&'a WireguardOutbound),
    #[cfg(feature = "ikev2")]
    Ikev2(&'a Ikev2Outbound),
}

// Keep the public protocol variants compatible with existing OutboundProxy implementations.
impl<'a> TcpHop<'a> {
    fn handshake(self) -> tcp::RelayHandshake<'a> {
        use tcp::RelayHandshake::{Entry, Socket, Stream};
        match self {
            Self::Entry(hop) => Entry(hop),
            Self::Stream(hop) => Stream(hop),
            Self::Http(hop, true) => Socket(hop),
            Self::Http(hop, false) => Stream(hop),
            Self::Socks5(hop) => Stream(hop),
            Self::Socks4a(hop) => Stream(hop),
            Self::Shadowsocks(hop) => Stream(hop),
            Self::Naive(hop) => Socket(hop),
            Self::SudokuTls(hop) => Socket(hop),
            #[cfg(feature = "ip-tunnel")]
            Self::ConnectIp(hop) => Entry(hop),
            #[cfg(feature = "wireguard")]
            Self::Wireguard(hop) => Entry(hop),
            #[cfg(feature = "ikev2")]
            Self::Ikev2(hop) => Entry(hop),
        }
    }
}

type SelectorSelections = Arc<ParkingRwLock<HashMap<String, String>>>;

fn global_selections() -> &'static SelectorSelections {
    static SELECTIONS: OnceLock<SelectorSelections> = OnceLock::new();
    SELECTIONS.get_or_init(Default::default)
}

pub fn get_global_selector_selections() -> &'static ParkingRwLock<HashMap<String, String>> {
    global_selections()
}

pub use super::target::TargetAddr;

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
    mapped: std::sync::OnceLock<Box<mapped::Associations>>,
    tracker: Arc<ConnectionTracker>,
    address: ReplyAddress,
    cancel: Option<CancellationToken>,
    #[cfg(any(unix, windows))]
    nonblocking: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyAddress {
    Original,
    PreferIp,
    RequireIp,
}

impl UdpReplySink {
    /// Only the transport destination changes. Downstream peers still see the
    /// original address, with exactly one accounting event per reply.
    pub(crate) fn observe_replies(
        self: &Arc<Self>,
        original: Option<TargetAddr>,
        observe: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
    ) -> Arc<Self> {
        let owner = Arc::downgrade(self);
        let address = if original.is_some() {
            ReplyAddress::Original
        } else {
            self.address
        };
        Arc::new(Self {
            deliver: Arc::new(move |source, data| {
                if let Some(sink) = owner.upgrade()
                    && observe(data)
                {
                    (sink.deliver)(original.as_ref().unwrap_or(source), data);
                }
            }),
            tracker: self.tracker.clone(),
            mapped: Default::default(),
            address,
            cancel: self.cancel.clone(),
            #[cfg(any(unix, windows))]
            nonblocking: self.nonblocking,
        })
    }
    pub fn new<F>(deliver: F) -> Arc<Self>
    where
        F: Fn(&TargetAddr, &[u8]) + Send + Sync + 'static,
    {
        Self::with_tracker(global_tracker(), deliver)
    }

    /// Keep replies on the originating association's tracker across worker threads.
    pub fn with_tracker<F>(tracker: Arc<ConnectionTracker>, deliver: F) -> Arc<Self>
    where
        F: Fn(&TargetAddr, &[u8]) + Send + Sync + 'static,
    {
        Self::with_source_preference(tracker, ReplyAddress::Original, deliver)
    }

    /// Only internal, nonblocking delivery callbacks may share a reply worker.
    pub(crate) fn nonblocking<F>(
        tracker: Arc<ConnectionTracker>,
        cancel: Option<CancellationToken>,
        deliver: F,
    ) -> Arc<Self>
    where
        F: Fn(&TargetAddr, &[u8]) + Send + Sync + 'static,
    {
        Arc::new(Self {
            deliver: Arc::new(deliver),
            mapped: Default::default(),
            tracker,
            address: ReplyAddress::Original,
            cancel,
            #[cfg(any(unix, windows))]
            nonblocking: true,
        })
    }

    /// Some inbound wire formats can carry only a literal reply address.
    pub(crate) fn with_source_preference<F>(
        tracker: Arc<ConnectionTracker>,
        address: ReplyAddress,
        deliver: F,
    ) -> Arc<Self>
    where
        F: Fn(&TargetAddr, &[u8]) + Send + Sync + 'static,
    {
        Arc::new(Self {
            deliver: Arc::new(deliver),
            mapped: Default::default(),
            tracker,
            address,
            cancel: None,
            #[cfg(any(unix, windows))]
            nonblocking: false,
        })
    }

    /// The transport has already checked the encapsulated address against the association.
    fn reply_source<'a>(&self, target: &'a TargetAddr, source: &'a TargetAddr) -> &'a TargetAddr {
        if self.prefers_ip_reply(target) && matches!(source, TargetAddr::Ip(_)) {
            source
        } else {
            target
        }
    }

    fn prefers_ip_reply(&self, target: &TargetAddr) -> bool {
        self.address != ReplyAddress::Original && matches!(target, TargetAddr::Domain(..))
    }

    /// The original name cannot be encoded by the downstream UDP protocol.
    pub fn needs_ip_reply(&self, target: &TargetAddr) -> bool {
        self.address == ReplyAddress::RequireIp && matches!(target, TargetAddr::Domain(..))
    }

    fn check_unaddressed(&self, target: &TargetAddr) -> Result<()> {
        if self.needs_ip_reply(target) {
            return Err(Error::protocol(
                "UDP transport cannot report a resolved source IP",
            ));
        }
        Ok(())
    }

    pub fn deliver(&self, target: &TargetAddr, payload: &[u8]) {
        if self.needs_ip_reply(target) {
            return;
        }
        self.tracker.add_global_download(payload.len() as u64);
        (self.deliver)(target, payload);
    }

    /// Shared readers must retire a failed callback without losing their other clients.
    #[cfg(feature = "quic")]
    #[must_use]
    fn deliver_shared(&self, target: &TargetAddr, payload: &[u8]) -> bool {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.deliver(target, payload)
        }))
        .map_err(|_| tracing::error!("UDP reply callback panicked, retiring association"))
        .is_ok()
    }

    pub fn deliver_direct(&self, target: &TargetAddr, payload: &[u8]) {
        if self.needs_ip_reply(target) {
            return;
        }
        self.tracker.add_direct_download(payload.len() as u64);
        (self.deliver)(target, payload);
    }
}

/// Probes must wait until all subscriptions have decoded and the new registry is live.
pub(super) struct BuiltOutbounds {
    registry: HashMap<String, Arc<dyn OutboundProxy>>,
    proxy_list: Vec<Arc<dyn OutboundProxy>>,
    bindings: RegistryState,
    providers: ProxyProviderManager,
}

// Only the registry can start a listener. Retained proxy handles cannot
// reactivate a retired service or substitute a different dial context.
trait ManagedService: OutboundProxy {
    fn prepare_service(
        &self,
        dial: DialContext,
        ready: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<()>;
}

#[derive(Default)]
struct RegistryState {
    configs: Vec<ProxyProviderConfig>,
    policy: Option<crate::dns::engine_resolver::PolicyLookup>,
    // The lifecycle list is ordered as static nodes, provider nodes, groups.
    static_count: usize,
    published: ProviderSnapshot,
    // Keep the unexpanded configuration from the same generation as the registry.
    templates: Vec<OutboundConfig>,
    groups: HashMap<String, Arc<GroupOutbound>>,
    services: Vec<Arc<dyn ManagedService>>,
    activation: Option<Arc<std::sync::atomic::AtomicBool>>,
    running: bool,
}

impl RegistryState {
    fn prepare_services(&mut self, dial: &DialContext) -> Result<()> {
        if self.activation.is_some() || self.services.is_empty() {
            return Ok(());
        }
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        for (i, service) in self.services.iter().enumerate() {
            if let Err(error) = service.prepare_service(dial.clone(), ready.clone()) {
                for prepared in self.services[..=i].iter().rev() {
                    let _ = prepared.disconnect();
                }
                return Err(error);
            }
        }
        self.activation = Some(ready);
        Ok(())
    }

    fn activate(&mut self) {
        self.running = true;
        if let Some(gate) = &self.activation {
            gate.store(true, std::sync::atomic::Ordering::Release);
        }
        for group in self.groups.values() {
            group.ensure_prober();
        }
    }

    fn deactivate(&mut self) {
        self.running = false;
        if let Some(gate) = self.activation.take() {
            gate.store(false, std::sync::atomic::Ordering::Release);
        }
        for group in self.groups.values() {
            group.shutdown();
        }
    }

    fn retire(&mut self) {
        let prepared = self.activation.is_some();
        self.deactivate();
        if prepared {
            for service in &self.services {
                if let Err(error) = service.disconnect() {
                    tracing::warn!(%error, tag = service.tag(), "Failed to retire outbound service");
                }
            }
        }
    }
}

pub struct OutboundManager {
    config: Arc<ParkingRwLock<Config>>,
    tracker: Arc<ConnectionTracker>,
    dial: DialContext,
    selections: SelectorSelections,
    isolated: bool,
    proxies: ProxyRegistry,
    /// Lifecycle list (start/stop/tags); replaced atomically on reload.
    proxy_list: parking_lot::RwLock<Vec<Arc<dyn OutboundProxy>>>,
    /// Loaded `proxy-providers`; their proxies are registered in `proxies`
    /// and can be referenced by proxy groups (`use:` / provider tags).
    proxy_providers: Arc<ProxyProviderManager>,
    registry_state: parking_lot::Mutex<RegistryState>,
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

    /// A terminal refusal needs no relay, dial or upstream handshake.
    fn is_reject(&self) -> bool {
        false
    }

    /// Expose nested policies for a single bounded capability walk.
    fn as_group(&self) -> Option<&GroupOutbound> {
        None
    }

    #[cfg(feature = "tailscale")]
    fn as_tailscale(&self) -> Option<&TailscaleOutbound> {
        None
    }

    /// Whether this outbound can relay UDP.
    fn supports_udp(&self) -> bool {
        false
    }

    /// True for a UDP relay or a terminal policy decision such as REJECT.
    /// A TCP-only proxy lets the router continue to the next matching rule.
    fn accepts_udp_route(&self) -> bool {
        self.supports_udp()
    }

    /// Can this member handle a domain destination, including any downstream
    /// requirement for a numeric source? The one-shot adapter has no source
    /// metadata. A relay that supplies it through `udp_submit` must opt in.
    fn accepts_udp_domain(&self, require_ip_reply: bool) -> bool {
        !require_ip_reply && self.accepts_udp_route()
    }

    /// Opt in to the shared stream relay. A missing capability keeps the
    /// existing protocol-owned relay contract, including for external proxies.
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        None
    }

    /// Relay `inbound` to `target` until EOF, error or cancellation.
    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        let dialer = self.tcp_dialer().ok_or_else(|| {
            Error::protocol(format!(
                "TCP relay not supported by outbound '{}'",
                self.tag()
            ))
        })?;
        tcp::relay(
            dialer,
            inbound,
            &target,
            None,
            global_tracker,
            self.as_direct().is_some(),
        )
    }

    /// Relay with connection tracking (for the traffic dashboard).
    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
    ) -> Result<()> {
        let Some(dialer) = self.tcp_dialer() else {
            return self.relay_tcp(inbound, target);
        };
        tcp::relay(
            dialer,
            inbound,
            &target,
            connection,
            global_tracker,
            self.as_direct().is_some(),
        )
    }

    /// Relay a single UDP packet and return the reply.
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let _ = (target, data);
        Err(Error::protocol(format!(
            "UDP relay not supported by outbound '{}'",
            self.tag()
        )))
    }

    /// Try an existing mapping without dialing, resolving or waiting for socket I/O.
    /// `Ok(false)` guarantees no submission and permits dispatch to a worker.
    /// Both `Ok(true)` and `Err` are terminal for this datagram.
    fn try_udp_submit(
        &self,
        _target: &TargetAddr,
        _data: &[u8],
        _sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Submit one datagram to `target`; every reply reaches `sink`.
    ///
    /// The default implementation performs the blocking one-shot relay and
    /// delivers its single reply, so it must be called from a worker rather
    /// than a packet loop. Outbounds that keep a per-target session override
    /// this and return as soon as the datagram is on its way out; their
    /// replies arrive later, from the session's reader thread. The legacy
    /// one-shot adapter uses an empty vector to indicate no reply. Implement
    /// this method directly to convey zero-length datagrams.
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        if self.supports_udp() {
            sink.check_unaddressed(target)?;
        }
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
    build_outbound_proxy_with_context(config, global_tracker(), DialContext::current())
}

pub(crate) fn build_outbound_proxy_with_context(
    config: &OutboundConfig,
    tracker: Arc<ConnectionTracker>,
    dial: DialContext,
) -> Result<Option<Arc<dyn OutboundProxy>>> {
    build_registered_proxy(config, tracker, dial, None)
}

fn build_registered_proxy(
    config: &OutboundConfig,
    tracker: Arc<ConnectionTracker>,
    dial: DialContext,
    registry: Option<&mut RegistryState>,
) -> Result<Option<Arc<dyn OutboundProxy>>> {
    use crate::common::socket::DnsRole;
    let dial = dial.for_role(if config.outbound_type == OutboundType::Direct {
        DnsRole::Direct
    } else {
        DnsRole::ProxyServer
    });
    let proxy = build_leaf(config, &dial, registry)?;
    Ok(proxy.map(|inner| {
        Arc::new(metered::MeteredOutbound::new(
            inner,
            config.outbound_type == OutboundType::Direct,
            tracker,
            dial,
        )) as Arc<dyn OutboundProxy>
    }))
}

fn build_leaf(
    config: &OutboundConfig,
    dial: &DialContext,
    #[cfg_attr(not(feature = "tailscale"), allow(unused_variables))] registry: Option<
        &mut RegistryState,
    >,
) -> Result<Option<Arc<dyn OutboundProxy>>> {
    let proxy: Option<Arc<dyn OutboundProxy>> = match config.outbound_type {
        OutboundType::Direct => Some(Arc::new(DirectOutbound::with_dial(
            config.clone(),
            dial.clone(),
        ))),
        OutboundType::Reject => Some(Arc::new(RejectOutbound::new(config.clone()))),
        OutboundType::Rematch => return Err(Error::config("Rematch has no standalone transport")),
        OutboundType::Socks5 => Some(Arc::new(Socks5Outbound::new(config.clone())?)),
        OutboundType::Socks4 => Some(Arc::new(Socks4Outbound::new(config.clone())?)),
        OutboundType::Http => Some(Arc::new(HttpOutbound::new(config.clone())?)),
        OutboundType::Shadowsocks => Some(Arc::new(ShadowsocksOutbound::new(config.clone())?)),
        OutboundType::ShadowsocksR => Some(Arc::new(SsrOutbound::new(config.clone())?)),
        OutboundType::Snell => Some(Arc::new(SnellOutbound::new(config.clone())?)),
        OutboundType::Vmess => Some(Arc::new(VmessOutbound::new(config.clone())?)),
        OutboundType::Vless => Some(Arc::new(VlessOutbound::new(config.clone())?)),
        OutboundType::Trojan => Some(Arc::new(TrojanOutbound::new(config.clone())?)),
        #[cfg(feature = "ip-tunnel")]
        OutboundType::AnyConnect | OutboundType::GlobalProtect => {
            Some(Arc::new(SslVpnOutbound::new(config.clone())?))
        }
        #[cfg(not(feature = "ip-tunnel"))]
        OutboundType::AnyConnect | OutboundType::GlobalProtect => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "ip-tunnel",
            ));
        }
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
        OutboundType::Tailscale => {
            let node = Arc::new(TailscaleOutbound::new(config.clone())?);
            if let Some(registry) = registry
                && config.options.contains_key("mesh-inbound")
            {
                registry.services.push(node.clone());
            }
            Some(node)
        }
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
        OutboundType::GostRelay => Some(Arc::new(GostRelayOutbound::new(config.clone())?)),
        OutboundType::AnyTls => Some(Arc::new(AnyTlsOutbound::new(config.clone())?)),
        OutboundType::Ssh => Some(Arc::new(SshOutbound::new(config.clone())?)),
        OutboundType::Mieru => Some(Arc::new(MieruOutbound::new(config.clone())?)),
        OutboundType::Sudoku => Some(Arc::new(SudokuOutbound::new(config.clone())?)),
        #[cfg(feature = "quic")]
        OutboundType::ShadowQuic => Some(Arc::new(ShadowQuicOutbound::new(config.clone())?)),
        #[cfg(not(feature = "quic"))]
        OutboundType::ShadowQuic => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "quic",
            ));
        }
        #[cfg(feature = "ip-tunnel")]
        OutboundType::OpenVpn => Some(Arc::new(OpenVpnOutbound::new(config.clone())?)),
        #[cfg(feature = "ip-tunnel")]
        OutboundType::Tsubasa => Some(Arc::new(tsubasa::Outbound::new(config)?)),
        #[cfg(not(feature = "ip-tunnel"))]
        OutboundType::OpenVpn | OutboundType::Tsubasa => {
            return Err(crate::engine::config::disabled_protocol_error(
                &config.tag,
                "ip-tunnel",
            ));
        }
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
    Ok(proxy)
}

impl OutboundManager {
    pub fn new(config: Arc<ParkingRwLock<Config>>) -> Result<Self> {
        let manager = Self::new_with_providers(config, runtime_proxy_providers())?;
        manager.start()?;
        Ok(manager)
    }

    pub(crate) fn new_with_providers(
        config: Arc<ParkingRwLock<Config>>,
        provider_configs: Vec<ProxyProviderConfig>,
    ) -> Result<Self> {
        Self::for_profile(config, provider_configs, None, None)
    }

    #[cfg(test)]
    pub(crate) fn new_isolated(
        config: Arc<ParkingRwLock<Config>>,
        provider_configs: Vec<ProxyProviderConfig>,
        tracker: Arc<ConnectionTracker>,
        dial: DialContext,
    ) -> Result<Self> {
        Self::for_profile(config, provider_configs, Some((tracker, dial)), None)
    }

    pub(super) fn for_profile(
        config: Arc<ParkingRwLock<Config>>,
        provider_configs: Vec<ProxyProviderConfig>,
        local: Option<(Arc<ConnectionTracker>, DialContext)>,
        policy: Option<crate::dns::engine_resolver::PolicyLookup>,
    ) -> Result<Self> {
        let isolated = local.is_some();
        let (tracker, dial) = local.unwrap_or_else(|| {
            (
                Arc::new(global_tracker().with_profile_timeouts()),
                DialContext::process_default(),
            )
        });
        tracker.set_relay_timeouts(&config.read().general);
        let manager = Self {
            config,
            proxy_providers: Arc::new(ProxyProviderManager::new_isolated(
                tracker.clone(),
                dial.clone(),
            )),
            tracker,
            dial,
            selections: if isolated {
                Default::default()
            } else {
                global_selections().clone()
            },
            isolated,
            proxies: Arc::default(),
            proxy_list: Default::default(),
            registry_state: Default::default(),
        };
        let built = manager.build_outbounds(&manager.config.read(), provider_configs, policy)?;
        manager.install_outbounds(built, || {})?;
        Ok(manager)
    }

    pub fn connection_tracker(&self) -> Arc<ConnectionTracker> {
        self.tracker.clone()
    }

    pub(super) fn installed_provider_configs(&self) -> Vec<ProxyProviderConfig> {
        self.registry_state.lock().configs.clone()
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
        policy: Option<crate::dns::engine_resolver::PolicyLookup>,
    ) -> Result<BuiltOutbounds> {
        validate_chains(&config.outbounds)?;
        let provider_manager =
            ProxyProviderManager::new_isolated(self.tracker.clone(), self.dial.clone());
        let mut proxy_list: Vec<Arc<dyn OutboundProxy>> = Vec::new();
        let mut proxy_group_configs: Vec<OutboundConfig> = Vec::new();
        let mut outbounds = HashMap::new();
        let mut bindings = RegistryState {
            configs: provider_configs.clone(),
            policy,
            ..Default::default()
        };

        for outbound_config in &config.outbounds {
            if outbound_config.outbound_type == OutboundType::Rematch {
                outbound_config.rematch_targets()?;
                continue;
            }
            let proxy = build_registered_proxy(
                outbound_config,
                self.tracker.clone(),
                self.dial.clone(),
                Some(&mut bindings),
            )?;

            if let Some(p) = proxy {
                let tag = p.tag().to_string();
                proxy_list.push(p.clone());
                outbounds.insert(tag, p);
            } else {
                proxy_group_configs.push(outbound_config.clone());
            }
        }

        let client = super::provider_updater::ProviderClient::staged(
            &config.dns,
            config.general.tcp_concurrent,
        )
        .with_policy(bindings.policy.clone());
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
        bindings.static_count = proxy_list.len();
        let snapshot = provider_manager.snapshot();
        for proxy in snapshot.values().flat_map(|nodes| nodes.iter()) {
            proxy_list.push(proxy.clone());
            outbounds.insert(proxy.tag().to_owned(), proxy.clone());
        }

        // Pass 3: proxy groups with access to the registry. A group's
        // `use: [provider]` option is expanded into explicit member tags
        // before construction, so the group itself never has to know that
        // providers exist: it resolves members by tag and nothing else.
        for mut group_config in proxy_group_configs {
            if group_config.options.contains_key("use") {
                bindings.templates.push(group_config.clone());
            }
            Self::expand_provider_use(&mut group_config, &snapshot)?;
            let group = self.build_group(group_config)?;
            let proxy: Arc<dyn OutboundProxy> = group.clone();
            let tag = proxy.tag().to_string();
            proxy_list.push(proxy.clone());
            bindings.groups.insert(tag.clone(), group);
            outbounds.insert(tag, proxy);
        }

        bindings.published = snapshot;
        Ok(BuiltOutbounds {
            registry: outbounds,
            proxy_list,
            bindings,
            providers: provider_manager,
        })
    }

    fn build_group(&self, config: OutboundConfig) -> Result<Arc<GroupOutbound>> {
        Ok(Arc::new(GroupOutbound::with_context(
            config,
            self.proxies.clone(),
            self.selections.clone(),
            self.tracker.clone(),
            self.dial.clone(),
        )?))
    }

    pub(super) fn install_outbounds(
        &self,
        mut built: BuiltOutbounds,
        publish: impl FnOnce(),
    ) -> Result<()> {
        let mut bindings = self.registry_state.lock();
        let running = bindings.running;
        if running {
            built.bindings.prepare_services(&self.dial)?;
        }
        bindings.retire();
        *self.proxies.write() = built.registry;
        self.proxy_providers.replace_from(built.providers);
        *self.proxy_list.write() = built.proxy_list;
        *bindings = built.bindings;
        publish();
        if running {
            bindings.activate();
        }
        Ok(())
    }

    /// Stage one consistent registry and group membership list before publishing.
    pub fn sync_provider_proxies(&self) -> Result<()> {
        let mut bindings = self.registry_state.lock();
        let snapshot = self.proxy_providers.snapshot();
        if bindings.matches_snapshot(&snapshot, &self.proxies.read(), &self.proxy_list.read()) {
            return Ok(());
        }
        let mut next = self.proxies.read().clone();
        let groups = self.refresh_groups(&bindings, &snapshot, &next)?;
        for nodes in bindings.published.values() {
            for node in nodes.iter() {
                next.remove(node.tag());
            }
        }
        let count: usize = snapshot.values().map(|nodes| nodes.len()).sum();
        let mut list = Vec::with_capacity(bindings.static_count + count + bindings.groups.len());
        list.extend_from_slice(&self.proxy_list.read()[..bindings.static_count]);
        for proxy in snapshot.values().flat_map(|nodes| nodes.iter()) {
            if next.insert(proxy.tag().to_owned(), proxy.clone()).is_some() {
                return Err(Error::config("Duplicate proxy provider tag"));
            }
            list.push(proxy.clone());
        }
        for group in &groups {
            next.insert(group.tag().to_owned(), group.clone());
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
        bindings.published = snapshot;
        for group in groups {
            if let Some(retired) = bindings
                .groups
                .insert(group.tag().to_owned(), group.clone())
            {
                retired.shutdown();
            }
            if bindings.running {
                group.ensure_prober();
            }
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
        self.start_with(|| {})
    }

    pub(super) fn start_with(&self, activate_network: impl FnOnce()) -> Result<()> {
        let mut bindings = self.registry_state.lock();
        bindings.prepare_services(&self.dial)?;
        activate_network();
        bindings.activate();
        tracing::info!(
            "OutboundManager started with {} proxies (lazy connection mode)",
            self.proxy_list.read().len()
        );
        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        let mut state = self.registry_state.lock();
        state.deactivate();
        let proxies = self.proxy_list.read().clone();
        let mut result = Ok(());
        for proxy in proxies {
            result = result.and(proxy.disconnect());
        }
        result
    }

    /// Rebuild the proxy pool from the current configuration. Removed
    /// outbounds are dropped; the registry is replaced atomically.
    pub fn reload(&self) -> Result<()> {
        let (providers, policy) = {
            let state = self.registry_state.lock();
            let providers = if self.isolated {
                state.configs.clone()
            } else {
                runtime_proxy_providers()
            };
            (providers, state.policy.clone())
        };
        let built = self.build_outbounds(&self.config.read(), providers, policy)?;
        self.install_outbounds(built, || {})?;
        tracing::info!(
            "OutboundManager reloaded {} proxies",
            self.proxy_list.read().len()
        );
        Ok(())
    }

    pub(super) fn has_proxy_mapping(&self, host: &str) -> bool {
        self.dial.with_proxy_addresses(host, |_| ()).is_some()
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
            self.selections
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
        self.selections
            .read()
            .get(group_tag)
            .filter(|name| members.contains(name))
            .cloned()
    }
}

impl Drop for OutboundManager {
    fn drop(&mut self) {
        self.registry_state.get_mut().retire();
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
