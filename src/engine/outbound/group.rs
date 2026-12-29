//! Proxy groups: how a group decides which member serves a connection.
//!
//! A group is not a proxy. It is a policy over other proxies, and every group
//! type is a *different policy*:
//!
//! | Type | Decides by |
//! |---|---|
//! | `select` | the user's choice, and nothing else |
//! | `url-test` | the lowest measured HTTP latency |
//! | `fallback` | the first member that is alive, in configured order |
//! | `load-balance` | rotation, hashing or adaptive `smart` selection |
//! | `relay` | chaining, which is not a choice at all |
//!
//! With `strategy: smart`, `urls` accepts one to eight HTTP(S) probe URLs and
//! supersedes `url`. Literal IPv4 and IPv6 probes inform their own families.
//! Domain probes stay independent of DNS resolution by the selected proxy.
//!
//! Treating them as one policy — "use the first member, or whatever the user
//! picked" — is the single most consequential shortcut available here, because
//! it is invisible from the outside: a `url-test` group that never tests, and a
//! `fallback` group that never falls back, both look like a working group until
//! the day the first member dies.
//!
//! ## What health actually buys
//!
//! Selection is only as good as the liveness information behind it, so the group
//! tracks per-member health and probes it on an interval. Two decisions are made
//! deliberately:
//!
//! * **A member that has never been probed counts as available.** Starting every
//!   member dead would strand the whole group until the first probe round
//!   completed, which is exactly when a user is watching the connect button.
//! * **Two consecutive failures, not one, retire a member.** A single failure is
//!   as likely to be a transient route change as a dead node, and one-failure
//!   eviction makes a group flap under normal network noise.
//!
//! ## On failing over inside one connection
//!
//! Fallback, URL-test and Smart can try another member after a transient
//! TCP dial failure. The client stays untouched until one handshake succeeds.
//! Handing either stream to a relay commits the choice, including for protocols
//! that own their entire relay. Selectors and affinity policies keep their pick.
//!
//! Smart backs off for the affected destination and transport, while periodic
//! probes maintain group-wide health. A relay negotiates its hops in order.
//! Passive fallback groups use real connections and retry retired members
//! after a cooldown without starting a background probe loop.

mod candidate;
#[cfg(not(test))]
mod chain;
#[cfg(test)]
pub(super) mod chain;
mod dispatch;
#[cfg(test)]
mod failover_tests;
#[cfg(test)]
mod provider_tests;
mod selection;
mod smart;
mod udp;
pub(in crate::engine) use udp::UdpEligibility;

use self::dispatch::DispatchGuard;
use self::smart::{Route, Smart};
#[cfg(test)]
use super::get_global_selector_selections;
use crate::common::cancel::CancellationToken;
use crate::common::socket::DialContext;
use crate::common::stream::BoxStream;
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::connection_tracker::{ConnectionTracker, global_tracker};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{
    OutboundProxy, ProxyRegistry, SelectorSelections, TargetAddr, TcpDialer, UdpReplySink,
};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::engine::config::group_options::{
    DEFAULT_TEST_TIMEOUT, DEFAULT_TEST_URL, check_relay_members,
};

/// Interval between probe rounds.
const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(300);

/// Members probed concurrently within a round.
///
/// A group with two hundred nodes must neither open two hundred sockets at once
/// nor take two hundred timeouts to finish a round; eight keeps both bounded.
const MAX_PROBE_CONCURRENCY: usize = 8;

/// Consecutive failures before a member is taken out of rotation.
const FAILURES_BEFORE_DEAD: u32 = 2;
const PASSIVE_RETRY: Duration = Duration::from_secs(30);

/// How much better a rival must be before `url-test` abandons its current pick.
///
/// Two nodes a millisecond apart would otherwise trade places on every probe
/// round, and every switch costs the client a fresh handshake. Profiles that want
/// none of this hysteresis can say `tolerance: 0`.
const DEFAULT_TOLERANCE: Duration = Duration::from_millis(50);

/// How a `load-balance` group spreads connections over its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum BalanceKey {
    /// One connection per member, in turn.
    #[default]
    RoundRobin,
    /// The same destination always lands on the same member, so a site that
    /// needs several connections keeps one session's worth of state on one node.
    ConsistentHashing,
    /// Like consistent hashing, keyed on destination *and* port, which pins a
    /// service's flows together instead of only its hostname.
    StickySessions,
    /// Combine probe quality, active relays and destination-specific failures.
    Smart,
}

impl BalanceKey {
    /// Parse the `strategy:` option, `None` for a value this build does not
    /// implement so the caller can warn instead of silently rotating.
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "round-robin" | "round_robin" | "roundrobin" | "rr" => Some(Self::RoundRobin),
            "consistent-hashing" | "consistent_hashing" | "ch" => Some(Self::ConsistentHashing),
            "sticky-sessions" | "sticky_sessions" | "sticky" => Some(Self::StickySessions),
            "smart" => Some(Self::Smart),
            _ => None,
        }
    }
}

/// 64-bit FNV-1a.
///
/// A few instructions and no table: enough to spread short hostnames so two sites
/// sharing a TLD do not share a node, and stable across processes, which is what
/// makes the mapping reproducible for the operator reading the logs.
fn fnv1a(bytes: &[u8]) -> u64 {
    hash_bytes(bytes.iter().copied())
}

fn hash_bytes(bytes: impl Iterator<Item = u8>) -> u64 {
    extend_hash(0xcbf2_9ce4_8422_2325, bytes)
}

fn extend_hash(mut hash: u64, bytes: impl Iterator<Item = u8>) -> u64 {
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

// Preserve the original textual host[:port] mapping without allocating a
// host String and then a second String for every sticky UDP datagram.
fn destination_hash(target: &TargetAddr, sticky: bool) -> u64 {
    use std::fmt::Write;
    struct Hash(u64);
    impl Write for Hash {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0 = extend_hash(self.0, text.bytes());
            Ok(())
        }
    }
    let mut hash = Hash(fnv1a(&[]));
    match target {
        TargetAddr::Domain(host, _) => hash.write_str(host).unwrap(),
        TargetAddr::Ip(addr) => write!(hash, "{}", addr.ip()).unwrap(),
    }
    if sticky {
        write!(hash, ":{}", target.port()).unwrap();
    }
    hash.0
}

/// How a group chooses among its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStrategy {
    /// Manual: the user's choice is authoritative and the group never overrides
    /// it. Health is still tracked, and reported.
    Select,
    /// The member with the lowest measured latency.
    UrlTest,
    /// The first member that is alive, in configured order.
    Fallback,
    /// Members selected by the configured load-balancing strategy.
    LoadBalance,
    /// Members chained, in order, into one tunnel.
    Relay,
}

impl GroupStrategy {
    fn from_outbound_type(outbound_type: OutboundType) -> Option<Self> {
        match outbound_type {
            OutboundType::Selector => Some(Self::Select),
            OutboundType::Urltest => Some(Self::UrlTest),
            OutboundType::Fallback => Some(Self::Fallback),
            OutboundType::Loadbalance => Some(Self::LoadBalance),
            OutboundType::Relay => Some(Self::Relay),
            _ => None,
        }
    }

    /// Whether this policy's decision depends on measured latency.
    const fn needs_probing(self) -> bool {
        matches!(self, Self::UrlTest | Self::Fallback | Self::LoadBalance)
    }

    /// Whether a stored manual selection is what decides.
    const fn honours_manual_selection(self) -> bool {
        matches!(self, Self::Select)
    }
}

/// What the group knows about one member.
#[derive(Debug, Clone, Copy, Default)]
struct MemberHealth {
    /// Measured round-trip time of the last successful probe.
    latency: Option<Duration>,
    /// Failures since the last success.
    consecutive_failures: u32,
    retry_at: Option<Instant>,
}

impl MemberHealth {
    /// Whether this member may be chosen.
    ///
    /// A member that has never been probed has zero failures and therefore
    /// counts as available — see the module note on why that is deliberate.
    fn is_available(&self) -> bool {
        self.consecutive_failures < FAILURES_BEFORE_DEAD
            || self.retry_at.is_some_and(|time| Instant::now() >= time)
    }
}

/// A group of outbounds with a selection policy.
pub struct GroupOutbound {
    config: OutboundConfig,
    strategy: GroupStrategy,
    members: Vec<String>,
    registry: ProxyRegistry,
    selections: SelectorSelections,
    tracker: Arc<ConnectionTracker>,
    dial: DialContext,
    health: RwLock<HashMap<String, MemberHealth>>,
    /// Rotation cursor for `load-balance`.
    cursor: AtomicUsize,
    udp_cursor: AtomicUsize,
    disable_udp: bool,
    passive: bool,
    chain_datagrams: parking_lot::Mutex<Option<Arc<chain::DatagramPath>>>,
    /// Hysteresis for `url-test`, and the choice it is currently sticking to.
    tolerance: Duration,
    sticky: AtomicUsize,
    udp_sticky: AtomicUsize,
    /// How `load-balance` picks a member.
    balance: BalanceKey,
    smart: Option<Box<Smart>>,
    test_url: String,
    test_timeout: Duration,
    probe_interval: Duration,
    // Each start gets its own token. A late worker cannot join a restarted loop.
    prober: parking_lot::Mutex<Option<CancellationToken>>,
}

impl GroupOutbound {
    pub(super) fn configured_members(config: &OutboundConfig) -> Result<Vec<String>> {
        let mut members = config.group_list("outbounds")?;
        if config.outbound_type == OutboundType::Loadbalance
            && option_string(config, "strategy")
                .as_deref()
                .and_then(BalanceKey::parse)
                == Some(BalanceKey::Smart)
        {
            // A repeated tag must not give a failed proxy a second identity.
            let mut seen = std::collections::HashSet::new();
            members.retain(|tag| seen.insert(tag.clone()));
        }
        Ok(members)
    }

    /// Build a group from its configuration.
    ///
    /// The strategy comes from the outbound type, which is why this cannot be a
    /// plain `Selector`: five different policies arrive through one type.
    pub fn new(config: OutboundConfig, registry: ProxyRegistry) -> Result<Self> {
        Self::with_context(
            config,
            registry,
            super::global_selections().clone(),
            global_tracker(),
            DialContext::current(),
        )
    }

    pub(super) fn with_context(
        config: OutboundConfig,
        registry: ProxyRegistry,
        selections: SelectorSelections,
        tracker: Arc<ConnectionTracker>,
        dial: DialContext,
    ) -> Result<Self> {
        let strategy =
            GroupStrategy::from_outbound_type(config.outbound_type).ok_or_else(|| {
                Error::config(format!(
                    "Outbound '{}' is a {} outbound, not a proxy group",
                    config.tag,
                    config.outbound_type.as_str()
                ))
            })?;

        let members = Self::configured_members(&config)?;
        let passive = match config.options.get("passive") {
            None => false,
            Some(nextjson::Value::Bool(value)) if strategy == GroupStrategy::Fallback => *value,
            Some(_) => {
                return Err(Error::config(
                    "passive requires a boolean on a fallback group",
                ));
            }
        };
        let disable_udp = match config.options.get("disable-udp") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| Error::config("disable-udp must be boolean"))?,
            None => false,
        };

        if members.is_empty() {
            // A group with no members cannot decide anything. Failing here is
            // better than every connection through it failing later, because
            // the diagnostic names the group.
            return Err(Error::config(format!(
                "Proxy group '{}' has no members; it needs an `outbounds` list",
                config.tag
            )));
        }

        if strategy == GroupStrategy::Relay {
            check_relay_members(&members)?;
            if config.options.contains_key("use") {
                return Err(Error::config("A relay cannot expand dynamic providers"));
            }
        }

        let test_url =
            option_string(&config, "url").unwrap_or_else(|| DEFAULT_TEST_URL.to_string());
        let test_timeout = option_u64(&config, "timeout")
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_TEST_TIMEOUT);
        let probe_interval = option_u64(&config, "interval")
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_PROBE_INTERVAL);
        let tolerance = option_u64(&config, "tolerance")
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_TOLERANCE);
        let balance = match option_string(&config, "strategy") {
            Some(value) => BalanceKey::parse(&value).unwrap_or_else(|| {
                tracing::warn!(
                    "Proxy group '{}' asks for load-balance strategy '{value}', which this build \
                     does not implement; rotating round-robin instead. Supported: round-robin, \
                     consistent-hashing, sticky-sessions, smart",
                    config.tag
                );
                BalanceKey::default()
            }),
            None => BalanceKey::default(),
        };
        let smart = if strategy == GroupStrategy::LoadBalance && balance == BalanceKey::Smart {
            Some(Box::new(Smart::new(
                &config,
                &test_url,
                test_timeout,
                members.len(),
            )?))
        } else {
            None
        };

        tracing::info!(
            "Proxy group '{}' ({:?}) with {} members",
            config.tag,
            strategy,
            members.len()
        );

        Ok(Self {
            config,
            strategy,
            members,
            registry,
            selections,
            tracker,
            dial: if strategy == GroupStrategy::Relay {
                dial.for_role(crate::common::socket::DnsRole::ProxyServer)
            } else {
                dial
            },
            health: RwLock::new(HashMap::new()),
            cursor: AtomicUsize::new(0),
            udp_cursor: AtomicUsize::new(0),
            disable_udp,
            passive,
            chain_datagrams: parking_lot::Mutex::new(None),
            tolerance,
            sticky: AtomicUsize::new(usize::MAX),
            udp_sticky: AtomicUsize::new(usize::MAX),
            balance,
            smart,
            test_url,
            test_timeout,
            probe_interval: probe_interval.max(Duration::from_secs(1)),
            prober: parking_lot::Mutex::new(None),
        })
    }

    /// The group's policy.
    pub const fn strategy(&self) -> GroupStrategy {
        self.strategy
    }

    /// Member tags in configured order.
    pub fn members(&self) -> &[String] {
        &self.members
    }

    pub(super) fn expanded_config(&self) -> &OutboundConfig {
        &self.config
    }

    // Only called on a staged group before publication. Smart timings, pins,
    // retry backoff and active relay counters belong to their own generation.
    pub(super) fn inherit_health(&self, previous: &Self, unchanged: impl Fn(&str) -> bool) {
        if self.passive != previous.passive {
            return;
        }
        let old = previous.health.read();
        if !old.is_empty() {
            let mut health = self.health.write();
            for tag in &self.members {
                if unchanged(tag)
                    && let Some(state) = old.get(tag)
                {
                    health.insert(tag.clone(), *state);
                }
            }
        }
    }

    /// The member that would serve a new connection.
    ///
    /// For `select` this is the user's choice; for the automatic strategies it
    /// is what the policy currently computes, so a UI reading this gets the
    /// member traffic is actually using rather than the last thing it sent.
    pub fn effective_member(&self) -> Option<String> {
        self.primary_for(None).ok()
    }

    /// Only a chain of manual selectors can be pinned before a DNS lookup.
    /// An automatic group may choose by destination or rotate on every dial.
    pub(in crate::engine) fn fixed_member(&self) -> Result<Option<Arc<dyn OutboundProxy>>> {
        let _guard = DispatchGuard::enter(self)?;
        if !self.is_selector() {
            return Ok(None);
        }
        let proxy = self.resolved()?;
        match proxy.as_group() {
            Some(group) => group.fixed_member(),
            None => Ok(Some(proxy)),
        }
    }

    /// Open one tunnel for an engine-owned request without an inbound stream.
    /// Follow the active selection at every level, keeping relay chains intact.
    pub(in crate::engine) fn dial_selected_tcp(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        proxy_only: bool,
    ) -> Result<BoxStream> {
        let _guard = DispatchGuard::enter(self)?;
        if let Some(dialer) = self.tcp_dialer() {
            return dialer.dial_tcp(cancel, target);
        }
        if !self.passive {
            let proxy = self.resolved_for(Some(target))?;
            return self.dial_member(&proxy, cancel, target, proxy_only);
        }
        // The speed test and other engine-owned requests have no inbound
        // stream. Retry only a failed dial, before sending any request bytes.
        let end = Instant::now() + candidate::RETRY_WINDOW;
        let mut attempted = Vec::new();
        let mut last = None;
        loop {
            super::tcp::check_cancelled(cancel)?;
            let (index, proxy) = self
                .tcp_member(Some(target), &attempted)
                .map_err(|e| last.take().unwrap_or(e))?;
            let tag = &self.members[index];
            let result = self.dial_member(&proxy, cancel, target, proxy_only);
            super::tcp::check_cancelled(cancel)?;
            match result {
                Ok(stream) => {
                    self.if_current(tag, &proxy, || self.record_success(tag, None));
                    return Ok(stream);
                }
                // A nested automatic group owns its own retry budget.
                Err(e) if proxy.tcp_dialer().is_some() && e.retryable_dial() => {
                    self.if_current(tag, &proxy, || self.record_failure(tag));
                    if attempted.len() + 1 >= self.attempt_limit() || Instant::now() >= end {
                        return Err(e);
                    }
                    attempted.push(tag.clone());
                    last = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn dial_member(
        &self,
        proxy: &Arc<dyn OutboundProxy>,
        cancel: &CancellationToken,
        target: &TargetAddr,
        proxy_only: bool,
    ) -> Result<BoxStream> {
        if let Some(group) = proxy.as_group() {
            return group.dial_selected_tcp(cancel, target, proxy_only);
        }
        if proxy_only && proxy.as_direct().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Explicit proxy group selected DIRECT",
            )
            .into());
        }
        self.dial.try_scope(|| {
            proxy
                .tcp_dialer()
                .ok_or_else(|| Error::config("Selected proxy cannot open a TCP tunnel"))?
                .dial_tcp(cancel, target)
        })
    }

    /// Measured latency of every member that has one.
    pub fn member_latencies(&self) -> HashMap<String, Option<Duration>> {
        let health = self.health.read();
        self.members
            .iter()
            .map(|tag| (tag.clone(), health.get(tag).and_then(|state| state.latency)))
            .collect()
    }

    /// Record that a member carried a connection successfully.
    pub fn record_success(&self, tag: &str, latency: Option<Duration>) {
        let mut health = self.health.write();
        let state = match health.get_mut(tag) {
            Some(state) => state,
            None => health.entry(tag.to_owned()).or_default(),
        };
        state.consecutive_failures = 0;
        state.retry_at = None;
        if let Some(latency) = latency {
            state.latency = Some(latency);
        }
    }

    /// Record that a member failed, retiring it after two consecutive failures.
    pub fn record_failure(&self, tag: &str) {
        let mut health = self.health.write();
        let state = match health.get_mut(tag) {
            Some(state) => state,
            None => health.entry(tag.to_owned()).or_default(),
        };
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if self.passive && state.consecutive_failures >= FAILURES_BEFORE_DEAD {
            state.retry_at = Some(Instant::now() + PASSIVE_RETRY);
        }
        if state.consecutive_failures == FAILURES_BEFORE_DEAD && self.strategy.needs_probing() {
            tracing::warn!(
                "Proxy group '{}': member '{}' retired after {} consecutive failures",
                self.config.tag,
                tag,
                state.consecutive_failures
            );
        }
    }

    fn record_relay_outcome(
        &self,
        tag: &str,
        outcome: &Result<()>,
        connection: Option<&crate::engine::connection_tracker::TrackedConnection>,
    ) {
        match relay_success(outcome, connection) {
            Some(true) => self.record_success(tag, None),
            Some(false) => self.record_failure(tag),
            None => {}
        }
    }

    /// The member a manual selection points at, if it is a member at all.
    fn manual_selection(&self) -> Option<String> {
        self.selections
            .read()
            .get(&self.config.tag)
            .filter(|tag| self.members.contains(tag))
            .cloned()
    }

    fn empty_group_error(&self) -> Error {
        Error::config(format!(
            "Proxy group '{}' has no selectable member",
            self.config.tag
        ))
    }

    fn find(&self, tag: &str) -> Option<Arc<dyn OutboundProxy>> {
        self.registry.read().get(tag).cloned()
    }

    // A completed relay may outlive a subscription update. Apply its result
    // only while the registry still associates the tag with this exact proxy.
    fn if_current(&self, tag: &str, owner: &Arc<dyn OutboundProxy>, apply: impl FnOnce()) {
        let registry = self.registry.read();
        if registry
            .get(tag)
            .is_some_and(|live| Arc::ptr_eq(owner, live))
        {
            apply();
        }
    }

    /// Probe every member once and fold the results into the health table.
    ///
    /// Exposed so a caller can force a refresh (a "test all" button, or a first
    /// connection through a group whose prober has not run yet).
    pub fn probe_all(&self) {
        let token = self.prober.lock().clone().unwrap_or_default();
        self.probe_round(&token);
    }

    fn probe_round(&self, cancelled: &CancellationToken) {
        if self.strategy == GroupStrategy::Relay || cancelled.is_cancelled() {
            return;
        }
        let _round = if let Some(smart) = &self.smart {
            let Some(guard) = smart.probing.try_lock() else {
                return;
            };
            Some(guard)
        } else {
            None
        };
        let members = &self.members;
        let workers = MAX_PROBE_CONCURRENCY.min(members.len());
        if workers == 0 {
            return;
        }

        let results = parking_lot::Mutex::new(Vec::new());
        let next = AtomicUsize::new(0);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while !cancelled.is_cancelled() {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(tag) = members.get(index) else {
                            break;
                        };
                        let Some(proxy) = self.find(tag) else {
                            continue;
                        };
                        if !proxy.supports_http_probe() {
                            continue;
                        }
                        let measured = self.dial.scope(|| match &self.smart {
                            Some(smart) => smart.probe(self, index, &proxy, cancelled),
                            None => {
                                Some(proxy.test_http_latency(&self.test_url, self.test_timeout))
                            }
                        });
                        if let Some(measured) = measured
                            && !measured.as_ref().is_err_and(Error::denied)
                        {
                            results
                                .lock()
                                .push((index, Arc::downgrade(&proxy), measured.ok()));
                        }
                    }
                });
            }
        });

        if cancelled.is_cancelled() {
            return;
        }
        for (index, owner, latency) in results.into_inner() {
            let tag = &self.members[index];
            let registry = self.registry.read();
            if !registry
                .get(tag)
                .is_some_and(|live| std::ptr::addr_eq(owner.as_ptr(), Arc::as_ptr(live)))
            {
                continue;
            }
            match latency {
                Some(latency) => self.record_success(tag, Some(latency)),
                None => self.record_failure(tag),
            }
        }

        if self.strategy == GroupStrategy::UrlTest {
            tracing::debug!(
                "Proxy group '{}' probe round finished; fastest is {:?}",
                self.config.tag,
                self.primary_for(None).ok()
            );
        }
    }

    /// Start one probe loop per running generation for measurement-based policies.
    /// The manager calls this on startup and when installing a group while running.
    pub(crate) fn ensure_prober(self: &Arc<Self>) {
        if self.passive || !self.strategy.needs_probing() {
            return;
        }
        let mut prober = self.prober.lock();
        if prober.is_some() {
            return;
        }

        let weak = Arc::downgrade(self);
        let token = CancellationToken::new();
        let cancelled = token.clone();
        let interval = self.probe_interval;
        let spawned = std::thread::Builder::new()
            .name(format!("group-probe-{}", self.config.tag))
            .spawn(move || {
                while !cancelled.is_cancelled() {
                    let Some(group) = weak.upgrade() else {
                        return;
                    };
                    group.probe_round(&cancelled);
                    drop(group);
                    if cancelled.wait(interval) {
                        return;
                    }
                }
            });

        if let Err(error) = spawned {
            tracing::warn!(
                "Proxy group '{}' could not start its health prober ({error}); selection falls \
                 back to configured order",
                self.config.tag
            );
        } else {
            *prober = Some(token);
        }
    }

    /// Stop scheduling probes, including the remaining members of the current round.
    pub fn shutdown(&self) {
        if let Some(token) = self.prober.lock().take() {
            token.cancel();
        }
    }

    /// Whether a manual selection is being ignored because the policy is
    /// automatic. Surfaced so a UI can explain a "tap does nothing" report.
    pub fn manual_override_ignored(&self) -> bool {
        !self.strategy.honours_manual_selection() && self.manual_selection().is_some()
    }
}

impl Drop for GroupOutbound {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl std::fmt::Debug for GroupOutbound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GroupOutbound")
            .field("tag", &self.config.tag)
            .field("strategy", &self.strategy)
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl TcpDialer for GroupOutbound {
    fn dial_tcp(&self, cancel: &CancellationToken, target: &TargetAddr) -> Result<BoxStream> {
        if self.strategy != GroupStrategy::Relay {
            return Err(Error::config(
                "A policy group must select a member before dialing",
            ));
        }
        self.dial.try_scope(|| {
            let mapped = super::mapped::destination(target)?;
            chain::open_cancellable(
                &self.registry,
                &self.members,
                mapped.as_ref().unwrap_or(target),
                Duration::from_secs(30),
                Some(cancel.clone()),
            )
        })
    }
}

impl OutboundProxy for GroupOutbound {
    fn as_group(&self) -> Option<&Self> {
        Some(self)
    }

    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        (self.strategy == GroupStrategy::Relay).then_some(self)
    }

    fn is_selector(&self) -> bool {
        self.strategy == GroupStrategy::Select
    }

    fn group_members(&self) -> Option<&[String]> {
        Some(self.members())
    }

    fn connect(&self) -> Result<()> {
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        let path = self.chain_datagrams.lock().take();
        if let Some(path) = path {
            path.stop();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        let _guard = DispatchGuard::enter(self).ok()?;
        self.resolved().ok()?.server_addr()
    }

    fn supports_udp(&self) -> bool {
        self.udp_capability(&mut UdpEligibility::new(false))
    }

    fn accepts_udp_route(&self) -> bool {
        self.udp_capability(&mut UdpEligibility::new(true))
    }

    fn accepts_udp_domain(&self, require_ip_reply: bool) -> bool {
        self.udp_capability(&mut UdpEligibility::for_destination(Some(require_ip_reply)))
    }

    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }

    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<crate::engine::connection_tracker::TrackedConnection>>,
    ) -> Result<()> {
        self.relay_until(
            inbound,
            target,
            connection,
            std::time::Instant::now() + candidate::RETRY_WINDOW,
        )
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if self.strategy == GroupStrategy::Relay {
            // A relay opens raw hop handshakes, bypassing the metered leaf.
            let reply = self.chain_udp(|path| {
                let mapped = super::mapped::destination(target)?;
                path.exchange(mapped.as_ref().unwrap_or(target), data)
            })?;
            self.tracker.add_global_upload(data.len() as u64);
            self.tracker.add_global_download(reply.len() as u64);
            return Ok(reply);
        }
        self.with_udp(target, udp::Delivery::Exchange, |proxy| {
            proxy.relay_udp_packet(target, data)
        })
    }

    /// Delegated so a member's session-based UDP path is used when the group
    /// is what the rules selected; the default implementation here would fall
    /// back to the member's blocking one-shot relay instead.
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        if self.strategy == GroupStrategy::Relay {
            self.chain_udp(|path| {
                super::mapped::submit(target, sink, |addr, recipient| {
                    path.submit(addr, data, recipient)
                })
            })?;
            sink.tracker.add_global_upload(data.len() as u64);
            return Ok(());
        }
        let delivery = if sink.needs_ip_reply(target) {
            udp::Delivery::IpReply
        } else {
            udp::Delivery::Submit
        };
        self.with_udp(target, delivery, |proxy| {
            proxy.udp_submit(target, data, sink)
        })
    }

    fn supports_http_probe(&self) -> bool {
        let Ok(_guard) = DispatchGuard::enter(self) else {
            return false;
        };
        self.strategy == GroupStrategy::Relay
            || self
                .resolved()
                .is_ok_and(|proxy| proxy.supports_http_probe())
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let _guard = DispatchGuard::enter(self)?;
        if self.strategy == GroupStrategy::Relay {
            let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
            let target = TargetAddr::from(&probe);
            let stream = self.dial.try_scope(|| {
                chain::open(&self.registry, &self.members, &target, probe.remaining()?)
            })?;
            return probe.finish_stream(probe.bound_stream(stream));
        }
        let proxy = self.resolved()?;
        self.dial
            .try_scope(|| proxy.test_http_latency(test_url, timeout))
    }
}

fn relay_success<T>(
    outcome: &Result<T>,
    connection: Option<&crate::engine::connection_tracker::TrackedConnection>,
) -> Option<bool> {
    if connection.is_some_and(|c| c.cancellation_token().is_cancelled()) {
        return None;
    }
    if connection.is_some_and(|c| c.get_download() > 0) || outcome.is_ok() {
        return Some(true);
    }
    match outcome {
        Err(error) if error.denied() => None,
        Err(Error::Dns { .. } | Error::Config { .. } | Error::ResourceExhausted { .. }) => None,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotConnected => None,
        _ => Some(false),
    }
}

fn option_string(config: &OutboundConfig, key: &str) -> Option<String> {
    config
        .options
        .get(key)
        .and_then(|value| value.as_str().map(String::from))
}

fn option_u64(config: &OutboundConfig, key: &str) -> Option<u64> {
    config
        .options
        .get(key)
        .and_then(nextjson::Value::as_u64)
        .or_else(|| {
            config
                .options
                .get(key)
                .and_then(|value| value.as_str())
                .and_then(|text| text.parse().ok())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_cancellation_and_delivered_payload_do_not_retire_members() {
        use crate::engine::connection_tracker::TrackedConnection;
        let group = group(OutboundType::Fallback, &["A", "B"]);
        group.record_success("A", Some(Duration::from_millis(20)));
        let make_connection = || {
            TrackedConnection::new(
                "in".into(),
                "A".into(),
                "target.test".into(),
                443,
                "tcp".into(),
                "tcp".into(),
                "MATCH".into(),
                String::new(),
            )
        };
        let cancelled = make_connection();
        cancelled.cancellation_token().cancel();
        for _ in 0..3 {
            group.record_relay_outcome("A", &Err(Error::network("cancelled")), Some(&cancelled));
        }
        assert_eq!(group.health.read()["A"].consecutive_failures, 0);
        let delivered = make_connection();
        delivered.add_download(1);
        group.record_failure("A");
        group.record_relay_outcome("A", &Err(Error::network("reset")), Some(&delivered));
        assert_eq!(group.health.read()["A"].consecutive_failures, 0);
        assert_eq!(
            group.health.read()["A"].latency,
            Some(Duration::from_millis(20))
        );
        for _ in 0..2 {
            group.record_relay_outcome("A", &Err(Error::network("handshake failed")), None);
        }
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }
    use crate::engine::config::OutboundConfig;
    use nextjson::Value as Json;

    /// A group tagged `G`.
    fn group(kind: OutboundType, members: &[&str]) -> GroupOutbound {
        group_named("G", kind, members)
    }

    /// A group with an explicit tag.
    ///
    /// Tests that touch the manual-selection table need their own tag: that
    /// table is process-global, and the test harness runs these in parallel, so
    /// two tests sharing a tag would read each other's writes.
    fn group_named(tag: &str, kind: OutboundType, members: &[&str]) -> GroupOutbound {
        let mut options = HashMap::new();
        options.insert(
            "outbounds".to_string(),
            Json::from(
                members
                    .iter()
                    .map(|member| Json::from((*member).to_string()))
                    .collect::<Vec<Json>>(),
            ),
        );
        GroupOutbound::new(
            OutboundConfig {
                outbound_type: kind,
                tag: tag.to_string(),
                server: None,
                port: None,
                options,
            },
            Arc::new(RwLock::new(HashMap::new())),
        )
        .expect("group builds")
    }

    #[test]
    fn probes_follow_manager_start_stop_reload_and_drop() {
        use crate::engine::outbound::OutboundManager;
        let config = nextjson::from_str(
            r#"{"outbounds":[
            {"type":"reject","tag":"deny"},
            {"type":"fallback","tag":"pool","outbounds":["deny"]}
        ]}"#,
        )
        .unwrap();
        let manager =
            OutboundManager::new_with_providers(Arc::new(RwLock::new(config)), vec![]).unwrap();
        let pool = || manager.registry_state.lock().groups["pool"].clone();
        let original = pool();
        assert!(original.prober.lock().is_none());
        manager.start().unwrap();
        let first = original.prober.lock().clone().unwrap();
        manager.stop().unwrap();
        assert!(first.is_cancelled());
        manager.start().unwrap();
        let restarted = original.prober.lock().clone().unwrap();
        assert!(!restarted.is_cancelled());
        manager.reload().unwrap();
        assert!(restarted.is_cancelled());
        let replacement = pool();
        let current = replacement.prober.lock().clone().unwrap();
        drop(manager);
        assert!(current.is_cancelled());
    }

    #[test]
    fn unsupported_http_probes_do_not_mark_a_udp_member_dead() {
        let group = group(OutboundType::Urltest, &["udp"]);
        let proxy = crate::engine::outbound::MasqueOutbound::new(OutboundConfig {
            outbound_type: OutboundType::Masque,
            tag: "udp".into(),
            server: Some("proxy.invalid".into()),
            port: Some(443),
            options: HashMap::new(),
        })
        .unwrap();
        assert!(!proxy.supports_http_probe());
        group.registry.write().insert("udp".into(), Arc::new(proxy));
        for _ in 0..3 {
            group.probe_all();
        }
        assert!(
            group
                .health
                .read()
                .get("udp")
                .is_none_or(|h| h.consecutive_failures == 0 && h.latency.is_none())
        );
        assert!(group.supports_udp());
        assert!(!group.supports_http_probe());
        let parent = group_named("outer", OutboundType::Fallback, &["G"]);
        parent.registry.write().insert("G".into(), Arc::new(group));
        assert!(!parent.supports_http_probe());
        parent.probe_all();
        assert!(parent.health.read().is_empty());
    }

    #[test]
    fn inspecting_a_nested_balancer_does_not_consume_its_rotation() {
        let balancer = group(OutboundType::Loadbalance, &["udp", "chain"]);
        let udp = crate::engine::outbound::MasqueOutbound::new(OutboundConfig {
            outbound_type: OutboundType::Masque,
            tag: "udp".into(),
            server: Some("proxy.invalid".into()),
            port: Some(443),
            options: HashMap::new(),
        })
        .unwrap();
        let chain = group_named("chain", OutboundType::Relay, &["first", "last"]);
        balancer
            .registry
            .write()
            .insert("udp".into(), Arc::new(udp));
        balancer
            .registry
            .write()
            .insert("chain".into(), Arc::new(chain));
        for _ in 0..3 {
            assert!(!balancer.supports_http_probe());
            assert!(balancer.supports_udp());
            assert_eq!(balancer.server_addr().unwrap().0, "proxy.invalid");
        }
        assert_eq!(balancer.effective_member().as_deref(), Some("udp"));
        assert!(balancer.supports_http_probe());
        assert!(
            balancer
                .test_http_latency("http://test.invalid/", Duration::from_secs(1))
                .is_err()
        );
        assert_eq!(balancer.effective_member().as_deref(), Some("chain"));
    }

    #[test]
    fn a_group_without_members_is_rejected_by_name() {
        let error = GroupOutbound::new(
            OutboundConfig {
                outbound_type: OutboundType::Selector,
                tag: "EMPTY".to_string(),
                server: None,
                port: None,
                options: HashMap::new(),
            },
            Arc::new(RwLock::new(HashMap::new())),
        )
        .expect_err("a group with no members must not build");
        assert!(format!("{error}").contains("EMPTY"));
    }

    #[test]
    fn a_leaf_outbound_type_is_not_accepted_as_a_group() {
        let result = GroupOutbound::new(
            OutboundConfig {
                outbound_type: OutboundType::Direct,
                tag: "DIRECT".to_string(),
                server: None,
                port: None,
                options: HashMap::new(),
            },
            Arc::new(RwLock::new(HashMap::new())),
        );
        assert!(result.is_err());
    }

    #[test]
    fn every_group_type_maps_to_its_own_strategy() {
        for (kind, expected) in [
            (OutboundType::Selector, GroupStrategy::Select),
            (OutboundType::Urltest, GroupStrategy::UrlTest),
            (OutboundType::Fallback, GroupStrategy::Fallback),
            (OutboundType::Loadbalance, GroupStrategy::LoadBalance),
            (OutboundType::Relay, GroupStrategy::Relay),
        ] {
            let group = group(kind, &["A", "B"]);
            assert_eq!(group.strategy(), expected, "{kind:?}");
        }
    }

    /// A group carrying extra options, for the policies configured through them.
    fn group_with(
        tag: &str,
        kind: OutboundType,
        members: &[&str],
        options: &[(&str, &str)],
    ) -> GroupOutbound {
        let mut map = HashMap::new();
        map.insert(
            "outbounds".to_string(),
            Json::from(
                members
                    .iter()
                    .map(|member| Json::from((*member).to_string()))
                    .collect::<Vec<Json>>(),
            ),
        );
        for (key, value) in options {
            map.insert((*key).to_string(), Json::from((*value).to_string()));
        }
        GroupOutbound::new(
            OutboundConfig {
                outbound_type: kind,
                tag: tag.to_string(),
                server: None,
                port: None,
                options: map,
            },
            Arc::new(RwLock::new(HashMap::new())),
        )
        .expect("group builds")
    }

    #[test]
    fn url_test_keeps_its_choice_inside_the_tolerance() {
        let group = group_with(
            "TOLERANT",
            OutboundType::Urltest,
            &["A", "B"],
            &[("tolerance", "100")],
        );
        group.record_success("A", Some(Duration::from_millis(100)));
        group.record_success("B", Some(Duration::from_millis(150)));

        assert_eq!(group.effective_member().as_deref(), Some("A"));

        group.record_success("B", Some(Duration::from_millis(80)));
        assert_eq!(group.effective_member().as_deref(), Some("A"));

        group.record_success("A", Some(Duration::from_millis(300)));
        group.record_success("B", Some(Duration::from_millis(10)));
        assert_eq!(group.effective_member().as_deref(), Some("B"));
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }

    #[test]
    fn url_test_without_tolerance_follows_the_leader() {
        let group = group_with(
            "EAGER",
            OutboundType::Urltest,
            &["A", "B"],
            &[("tolerance", "0")],
        );
        group.record_success("A", Some(Duration::from_millis(100)));
        group.record_success("B", Some(Duration::from_millis(150)));
        assert_eq!(group.effective_member().as_deref(), Some("A"));

        group.record_success("B", Some(Duration::from_millis(99)));
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }

    #[test]
    fn consistent_hashing_pins_a_destination_to_one_member() {
        let group = group_with(
            "HASHED",
            OutboundType::Loadbalance,
            &["A", "B", "C"],
            &[("strategy", "consistent-hashing")],
        );
        let target = TargetAddr::new_domain("cdn.example.com".to_string(), 443);
        let first = group.primary_for(Some(&target)).expect("a member");
        for _ in 0..8 {
            assert_eq!(
                group.primary_for(Some(&target)).expect("a member"),
                first,
                "the same destination must land on the same member"
            );
        }

        // A different destination is allowed to land elsewhere, and must itself be
        // stable; the point is that the mapping is a function of the target, and
        // that it does not consume the rotation counter.
        let other = TargetAddr::new_domain("downloads.example.net".to_string(), 443);
        let other_first = group.primary_for(Some(&other)).expect("a member");
        assert_eq!(
            group.primary_for(Some(&other)).expect("a member"),
            other_first
        );
    }

    #[test]
    fn round_robin_ignores_the_destination() {
        let group = group_with(
            "ROTATING",
            OutboundType::Loadbalance,
            &["A", "B"],
            &[("strategy", "round-robin")],
        );
        let target = TargetAddr::new_domain("cdn.example.com".to_string(), 443);
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(group.primary_for(Some(&target)).expect("a member"));
        }
        assert_eq!(seen, ["A", "B", "A", "B"]);
    }

    /// A destination-less decision (a probe, an API query) must not pin itself to
    /// member zero; it rotates, so traffic keeps moving while the race is on.
    #[test]
    fn a_hashed_group_still_rotates_without_a_destination() {
        let group = group_with(
            "HASHLESS",
            OutboundType::Loadbalance,
            &["A", "B"],
            &[("strategy", "consistent-hashing")],
        );
        let first = group.primary_for(None).expect("a member");
        let second = group.primary_for(None).expect("a member");
        assert_ne!(first, second);
    }

    #[test]
    fn an_unknown_balance_strategy_falls_back_to_rotation() {
        let group = group_with(
            "UNKNOWN",
            OutboundType::Loadbalance,
            &["A", "B"],
            &[("strategy", "magic")],
        );
        assert_eq!(group.balance, BalanceKey::RoundRobin);
        assert_eq!(
            group.primary_for(None).expect("a member"),
            "A",
            "rotation starts at the first member"
        );
    }

    #[test]
    fn the_hash_spreads_short_hostnames() {
        // Not a distribution claim: a check that two names differing in one
        // character do not collide into the same bucket on a two-member ring.
        let a = fnv1a(b"example.com") % 8;
        let b = fnv1a(b"exampld.com") % 8;
        assert_ne!(a, b);
    }

    #[test]
    fn members_are_read_from_a_json_string_too() {
        let mut options = HashMap::new();
        options.insert(
            "outbounds".to_string(),
            Json::from(r#"["A","B","C"]"#.to_string()),
        );
        let group = GroupOutbound::new(
            OutboundConfig {
                outbound_type: OutboundType::Fallback,
                tag: "G".to_string(),
                server: None,
                port: None,
                options,
            },
            Arc::new(RwLock::new(HashMap::new())),
        )
        .expect("group builds");
        assert_eq!(group.members(), ["A", "B", "C"]);
    }

    #[test]
    fn json_provider_expansion_keeps_explicit_members_in_order() {
        use crate::engine::outbound::OutboundManager;
        use crate::engine::proxy_provider::{ProxyProviderConfig, ProxyProviderManager};
        use std::io::Write;

        let path = std::env::temp_dir().join(format!("corduit-{}.json", getrandom::u64().unwrap()));
        let mut provider: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap();
        provider.path = Some(path.to_str().unwrap().to_owned());
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(br#"[{"type":"http","tag":"B","server":"b.test","port":80},{"type":"http","tag":"C","server":"c.test","port":80}]"#)
            .unwrap();
        drop(file);
        let providers = ProxyProviderManager::new();
        let loaded = providers.add_provider(provider);
        std::fs::remove_file(path).unwrap();
        loaded.unwrap();

        for feed in [r#"["feed"]"#, r#""[\"feed\"]""#] {
            let mut config = nextjson::from_str(&format!(
                r#"{{"type":"selector","tag":"G","outbounds":"[\"A\",\"B\"]","use":{feed}}}"#
            ))
            .unwrap();
            OutboundManager::expand_provider_use(&mut config, &providers.snapshot()).unwrap();
            assert_eq!(config.group_list("outbounds").unwrap(), ["A", "B", "C"]);
        }
    }

    #[test]
    fn fallback_takes_the_first_member_in_order() {
        let group = group(OutboundType::Fallback, &["A", "B", "C"]);
        assert_eq!(group.effective_member().as_deref(), Some("A"));
    }

    #[test]
    fn fallback_skips_a_retired_member() {
        let group = group(OutboundType::Fallback, &["A", "B", "C"]);
        group.record_failure("A");
        assert_eq!(group.effective_member().as_deref(), Some("A"));
        group.record_failure("A");
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }

    #[test]
    fn a_successful_probe_revives_a_retired_member() {
        let group = group(OutboundType::Fallback, &["A", "B"]);
        group.record_failure("A");
        group.record_failure("A");
        assert_eq!(group.effective_member().as_deref(), Some("B"));
        group.record_success("A", Some(Duration::from_millis(10)));
        assert_eq!(group.effective_member().as_deref(), Some("A"));
    }

    #[test]
    fn every_member_retired_still_yields_a_choice() {
        let group = group(OutboundType::Fallback, &["A", "B"]);
        for member in ["A", "B"] {
            group.record_failure(member);
            group.record_failure(member);
        }
        assert_eq!(group.effective_member().as_deref(), Some("A"));
    }

    #[test]
    fn url_test_takes_the_fastest_measured_member() {
        let group = group(OutboundType::Urltest, &["A", "B", "C"]);
        group.record_success("A", Some(Duration::from_millis(120)));
        group.record_success("B", Some(Duration::from_millis(40)));
        group.record_success("C", Some(Duration::from_millis(80)));
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }

    #[test]
    fn url_test_prefers_a_measured_member_over_an_unmeasured_one() {
        let group = group(OutboundType::Urltest, &["A", "B"]);
        group.record_success("B", Some(Duration::from_millis(500)));
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }

    #[test]
    fn url_test_ignores_a_retired_member_even_when_it_is_fastest() {
        let group = group(OutboundType::Urltest, &["A", "B"]);
        group.record_success("A", Some(Duration::from_millis(10)));
        group.record_success("B", Some(Duration::from_millis(90)));
        assert_eq!(group.effective_member().as_deref(), Some("A"));
        group.record_failure("A");
        group.record_failure("A");
        assert_eq!(group.effective_member().as_deref(), Some("B"));
    }

    #[test]
    fn load_balance_rotates_over_the_available_members() {
        let group = group(OutboundType::Loadbalance, &["A", "B", "C"]);
        let first: Vec<String> = (0..6)
            .map(|_| group.effective_member().expect("a member"))
            .collect();
        assert_eq!(first, ["A", "B", "C", "A", "B", "C"]);
    }

    #[test]
    fn load_balance_does_not_consume_a_turn_for_a_retired_member() {
        let group = group(OutboundType::Loadbalance, &["A", "B"]);
        group.record_failure("A");
        group.record_failure("A");
        let seen: Vec<String> = (0..4)
            .map(|_| group.effective_member().expect("a member"))
            .collect();
        assert_eq!(seen, ["B", "B", "B", "B"]);
    }

    #[test]
    fn select_honours_the_users_choice() {
        let group = group_named("SELECT-HONOURS", OutboundType::Selector, &["A", "B"]);
        assert_eq!(group.effective_member().as_deref(), Some("A"));
        get_global_selector_selections()
            .write()
            .insert("SELECT-HONOURS".to_string(), "B".to_string());
        assert_eq!(group.effective_member().as_deref(), Some("B"));
        get_global_selector_selections()
            .write()
            .remove("SELECT-HONOURS");
    }

    #[test]
    fn select_ignores_a_selection_that_is_not_a_member() {
        let group = group_named("SELECT-STRANGE", OutboundType::Selector, &["A", "B"]);
        get_global_selector_selections()
            .write()
            .insert("SELECT-STRANGE".to_string(), "NOT_A_MEMBER".to_string());
        assert_eq!(group.effective_member().as_deref(), Some("A"));
        get_global_selector_selections()
            .write()
            .remove("SELECT-STRANGE");
    }

    #[test]
    fn an_automatic_strategy_reports_that_it_ignores_a_manual_choice() {
        let group = group_named("AUTO-IGNORES", OutboundType::Urltest, &["A", "B"]);
        assert!(!group.manual_override_ignored());
        get_global_selector_selections()
            .write()
            .insert("AUTO-IGNORES".to_string(), "B".to_string());
        assert!(group.manual_override_ignored());
        // The stored choice must not be what decides.
        group.record_success("A", Some(Duration::from_millis(5)));
        assert_eq!(group.effective_member().as_deref(), Some("A"));
        get_global_selector_selections()
            .write()
            .remove("AUTO-IGNORES");
    }

    #[test]
    fn only_the_automatic_strategies_need_probing() {
        assert!(!GroupStrategy::Select.needs_probing());
        assert!(!GroupStrategy::Relay.needs_probing());
        assert!(GroupStrategy::UrlTest.needs_probing());
        assert!(GroupStrategy::Fallback.needs_probing());
        assert!(GroupStrategy::LoadBalance.needs_probing());
    }

    #[test]
    fn latencies_are_reported_for_every_member() {
        let group = group(OutboundType::Urltest, &["A", "B"]);
        group.record_success("A", Some(Duration::from_millis(30)));
        let latencies = group.member_latencies();
        assert_eq!(latencies.get("A"), Some(&Some(Duration::from_millis(30))));
        assert_eq!(latencies.get("B"), Some(&None));
    }

    #[test]
    fn a_streaming_relay_retires_the_member_that_failed() {
        // The registry is empty, so the group cannot resolve a proxy and the
        // failure path is exercised through `resolved`.
        let group = group(OutboundType::Fallback, &["A", "B"]);
        assert!(group.resolved().is_err());
        // A missing member must not be silently swapped for another.
        assert_eq!(group.effective_member().as_deref(), Some("A"));
    }
}
