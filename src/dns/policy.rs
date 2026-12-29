//! Explicit child overrides and live sources select a cache and upstream
//! together, before either family can start or join an in-flight query.
use super::{EngineResolver, NameserverPolicy, Route};
use crate::common::domain::{DomainSelector, host_matches};
use crate::common::socket::DnsRole;
use courierust::courierust_net::outbound::generation;
use parking_lot::{Mutex, RwLock};
use recurse_x::policy::{PolicyEngine, RateLimiter};
use recurse_x::resolver::{DnsPolicy, ResolverConfig, UpstreamGroups};
use recurse_x::time::{Clock, SystemClock};
use recurse_x::{Message, Name, Rcode, Resolver};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Missing resources are errors. Only a definitive miss may try the next rule.
pub(crate) type PolicyLookup = Arc<dyn Fn(DomainSelector<'_>, &str) -> Option<bool> + Send + Sync>;

#[derive(PartialEq, Eq, Clone, Copy)]
pub(super) enum Selection {
    Default,
    Static,
    Group(usize),
}

#[derive(Clone)]
struct Source {
    provider: bool,
    name: String,
    group: usize,
}

impl Source {
    fn selector(&self) -> DomainSelector<'_> {
        if self.provider {
            DomainSelector::RuleSet(&self.name)
        } else {
            DomainSelector::GeoSite(&self.name)
        }
    }
}

pub(super) type GroupCaches = OnceLock<BTreeMap<usize, OnceLock<Arc<Resolver>>>>;

/// Exact and suffix lookups need at most one hash lookup per label. Only
/// patterns with internal wildcards need to scan the whole name.
#[derive(Default, Clone)]
struct Ordered {
    exact: HashMap<String, (u16, usize)>,
    suffix: HashMap<String, (u16, usize)>,
    patterns: Vec<(u16, String, usize)>,
}

impl Ordered {
    fn select(&self, host: &str) -> Option<usize> {
        // A dot inside an escaped wire label is not a domain separator.
        if host.contains('\\') || host == "." {
            return None;
        }
        let mut best = self.exact.get(host).copied();
        if !self.suffix.is_empty() {
            for (i, _) in host.match_indices('.') {
                if let Some(&candidate) = self.suffix.get(&host[i + 1..])
                    && best.is_none_or(|current| candidate.0 < current.0)
                {
                    best = Some(candidate);
                }
            }
        }
        for (index, pattern, group) in &self.patterns {
            if best.is_some_and(|current| *index >= current.0) {
                break;
            }
            if host_matches(pattern, host) {
                return Some(*group);
            }
        }
        best.map(|(_, group)| group)
    }
}

#[derive(Clone, Default)]
pub(crate) struct Dispatch {
    pub(super) proxied: Option<Arc<super::proxied::ProxiedDns>>,
    pub(super) empty_answers: BTreeSet<usize>,
    exact: HashMap<Name, usize>,
    ordered: Option<Box<Ordered>>,
    sources: Vec<Source>,
    lookup: OnceLock<PolicyLookup>,
    groups: BTreeSet<usize>,
}

impl Dispatch {
    pub(super) fn new(entries: BTreeMap<DomainSelector<'_>, usize>) -> Self {
        let mut dispatch = Self::default();
        for (selector, group) in entries {
            let (provider, name) = match selector {
                DomainSelector::RuleSet(name) => (true, name),
                DomainSelector::GeoSite(name) => (false, name),
            };
            dispatch.sources.push(Source {
                provider,
                name: name.to_owned(),
                group,
            });
            dispatch.groups.insert(group);
        }
        dispatch
    }

    pub(super) fn bind(&self, lookup: PolicyLookup) {
        let _ = self.lookup.set(lookup);
    }

    pub(super) fn pin_exact(&mut self, name: Name, group: usize) {
        self.exact.insert(name, group);
        self.groups.insert(group);
    }

    /// Called in ascending ordinal order by the policy compiler.
    pub(super) fn add_ordered(&mut self, index: u16, pattern: String, group: usize) {
        let rules = self.ordered.get_or_insert_default();
        if !pattern.contains(['*', '?']) {
            rules.exact.insert(pattern, (index, group));
        } else if let Some(base) = pattern.strip_prefix("*.")
            && !base.contains(['*', '?'])
        {
            rules.suffix.insert(base.to_owned(), (index, group));
        } else {
            rules.patterns.push((index, pattern, group));
        }
        self.groups.insert(group);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.proxied.is_none()
            && self.exact.is_empty()
            && self.ordered.is_none()
            && self.sources.is_empty()
    }

    pub(super) fn is_empty_answer(&self, selection: Selection) -> bool {
        matches!(selection, Selection::Group(id) if self.empty_answers.contains(&id))
    }

    /// Live selectors are evaluated against the current provider on each query.
    pub(crate) fn overlaps_alias(
        &self,
        routes: &NameserverPolicy,
        aliases: &crate::dns::Aliases,
    ) -> bool {
        aliases.sources().any(|source| {
            self.exact.contains_key(source)
                || matches!(routes.route(source), Route::Group(_))
                || self
                    .ordered
                    .as_ref()
                    .is_some_and(|rules| rules.select(&source.to_ascii()).is_some())
        })
    }

    pub(super) fn select(&self, name: &Name, routes: &NameserverPolicy) -> io::Result<Selection> {
        if let Some(&group) = self.exact.get(name) {
            return Ok(Selection::Group(group));
        }
        if let Route::Group(group) = routes.route(name) {
            if self
                .proxied
                .as_ref()
                .is_some_and(|dns| dns.range(Selection::Group(group)).is_some())
            {
                return Ok(Selection::Group(group));
            }
            return Ok(Selection::Static);
        }
        if self.ordered.is_none() && self.sources.is_empty() {
            return Ok(Selection::Default);
        }
        let host = name.to_ascii();
        if let Some(group) = self.ordered.as_ref().and_then(|rules| rules.select(&host)) {
            return Ok(Selection::Group(group));
        }
        if self.sources.is_empty() {
            return Ok(Selection::Default);
        }
        let missing = || io::Error::other("DNS policy source unavailable");
        let lookup = self.lookup.get().ok_or_else(missing)?;
        for source in &self.sources {
            if lookup(source.selector(), host.trim_end_matches('.')).ok_or_else(missing)? {
                return Ok(Selection::Group(source.group));
            }
        }
        Ok(Selection::Default)
    }

    pub(super) fn resolver(
        &self,
        choice: Selection,
        primary: &Arc<Resolver>,
        caches: &GroupCaches,
    ) -> io::Result<Arc<Resolver>> {
        let Selection::Group(group) = choice else {
            return Ok(Arc::clone(primary));
        };
        let config = primary.config();
        let servers = config
            .dns
            .upstreams
            .get(group)
            .filter(|servers| !servers.is_empty())
            .ok_or_else(|| io::Error::other("DNS policy upstream unavailable"))?;
        let slot = caches
            .get_or_init(|| {
                self.groups
                    .iter()
                    .map(|&id| (id, OnceLock::new()))
                    .collect()
            })
            .get(&group)
            .ok_or_else(|| io::Error::other("unknown DNS policy group"))?;
        Ok(Arc::clone(slot.get_or_init(|| {
            // Live memberships are absent from persistent cache fingerprints.
            // Keep these partitions in memory, without a worker per selector.
            let mut cache = config.cache;
            let share = |n: usize| (n / self.groups.len()).max(1);
            cache.warm_capacity = share(cache.warm_capacity);
            cache.hot_capacity = share(cache.hot_capacity);
            cache.cold_capacity = share(cache.cold_capacity);
            cache.nx_capacity = share(cache.nx_capacity);
            Arc::new(Resolver::new(ResolverConfig {
                cache,
                engine: config.engine.clone(),
                dns: DnsPolicy {
                    upstreams: UpstreamGroups {
                        default: servers.to_vec(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                max_inflight: share(config.max_inflight),
                // RecurseX otherwise creates a refresh pool per partition.
                max_concurrent_refreshes: 0,
                max_prefetch_per_tick: 0,
                ..Default::default()
            }))
        })))
    }
}

pub(crate) struct ClientPolicy {
    plan: Arc<super::Plan>,
    current: RwLock<ClientState>,
    pub(crate) udp_size: u16,
    admission: PolicyEngine,
    // Budgets belong to the listening socket, across all upstream networks.
    pub(super) limiter: Mutex<RateLimiter>,
    dispatch: Dispatch,
}

struct ClientState {
    network: u64,
    snapshot: Option<super::SnapshotWriter>,
    retry: Instant,
    cache: Option<Arc<ClientCache>>,
    worker: Option<std::thread::JoinHandle<()>>,
    managed: bool,
}

struct ClientCache {
    primary: Arc<Resolver>,
    groups: GroupCaches,
    proxied: super::proxied::Caches,
}

impl ClientCache {
    fn new(primary: Arc<Resolver>, dispatch: &Dispatch) -> Arc<Self> {
        Arc::new(Self {
            primary,
            groups: Default::default(),
            proxied: dispatch
                .proxied
                .as_ref()
                .map(|dns| dns.caches())
                .unwrap_or_default(),
        })
    }
}

impl ClientState {
    fn stop(&mut self) {
        let cache = self.cache.take();
        if let Some(cache) = &cache {
            cache.primary.shutdown();
        }
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            tracing::warn!("DNS listener maintenance worker panicked during shutdown");
        }
        self.snapshot = None;
    }
}

impl Drop for ClientState {
    fn drop(&mut self) {
        self.stop();
    }
}

impl EngineResolver {
    /// Counters for separately dispatched policy groups, separate from `stats()`.
    /// Each role numbers its sorted policy keys from 2. Shared selectors are
    /// reported once. Reading this iterator never builds a cache or dials DNS.
    pub fn live_policy_stats(
        &self,
    ) -> impl Iterator<Item = (DnsRole, usize, recurse_x::stats::StatsSnapshot)> + '_ {
        std::iter::once(self)
            .chain(self.proxy.as_deref())
            .flat_map(|engine| {
                let Some(live) = engine.live.try_read() else {
                    return Vec::new();
                };
                live.groups
                    .get()
                    .into_iter()
                    .flatten()
                    .filter_map(|(&id, slot)| {
                        Some((engine.plan.role, id, slot.get()?.stats_snapshot()))
                    })
                    .collect::<Vec<_>>()
            })
    }

    pub(crate) fn client_policy(&self) -> Option<ClientPolicy> {
        if !self.dispatch.sources.is_empty() && self.dispatch.lookup.get().is_none() {
            return None;
        }
        let network = generation();
        let (primary, snapshot) = self.client_primary(network)?;
        let limits = &primary.config().rate_limit;
        Some(ClientPolicy {
            plan: self.plan.clone(),
            limiter: Mutex::new(RateLimiter::new(
                limits.client_capacity,
                limits.client_refill_per_sec,
                limits.max_client_buckets,
            )),
            admission: PolicyEngine::new(primary.config().policy.clone()),
            udp_size: primary.config().engine.edns_udp_size,
            current: RwLock::new(ClientState {
                network,
                snapshot,
                retry: Instant::now(),
                cache: Some(ClientCache::new(primary, &self.dispatch)),
                worker: None,
                managed: false,
            }),
            dispatch: self.dispatch.clone(),
        })
    }

    pub(crate) fn needs_client_dispatch(&self) -> bool {
        self.plan.physical
            || !self.plan.ipv6
            || !self.dispatch.is_empty()
            || !self.plan.aliases.is_empty()
    }
}

impl ClientPolicy {
    pub(crate) fn start_maintenance(&self) {
        let mut state = self.current.write();
        if !state.managed {
            state.managed = true;
            state.worker = state
                .cache
                .as_ref()
                .map(|cache| cache.primary.spawn_maintenance());
        }
    }

    #[cfg(test)]
    pub(super) fn primary(&self) -> Arc<Resolver> {
        self.current.read().cache.as_ref().unwrap().primary.clone()
    }

    // Swap the whole group set. A pending request keeps only the old Arc,
    // never a lock that would block a handover or the next listener query.
    fn cache(&self, network: u64) -> Option<Arc<ClientCache>> {
        {
            let current = self.current.read();
            if current.network == network
                && (current.cache.is_some() || Instant::now() < current.retry)
            {
                return current.cache.clone();
            }
        }
        let mut state = self.current.write();
        if generation() != network {
            return None;
        }
        if state.network == network && (state.cache.is_some() || Instant::now() < state.retry) {
            return state.cache.clone();
        }
        state.stop();
        state.network = network;
        let bootstrap =
            super::Bootstrap::build(&self.plan.bootstrap, &self.plan.validation, self.plan.ipv6);
        let Some((primary, snapshot)) = self.plan.build_client(Some(&bootstrap), network) else {
            state.retry = Instant::now() + super::BUILD_RETRY;
            return None;
        };
        state.snapshot = snapshot;
        if state.managed {
            state.worker = Some(primary.spawn_maintenance());
        }
        state.cache = Some(ClientCache::new(primary, &self.dispatch));
        state.cache.clone()
    }

    pub(crate) fn answer(&self, query: &Message, ip: IpAddr) -> Message {
        // A client has one budget across all groups and both transports.
        // Reject invalid and excess traffic before consulting live indexes.
        if self.admission.validate_query(query).is_err() {
            return query.error_response(Rcode::FORMERR);
        }
        if !self
            .admission
            .client_allowed(&mut self.limiter.lock(), &ip, SystemClock.now())
        {
            return query.error_response(Rcode::REFUSED);
        }
        if query.edns.as_ref().is_some_and(|opt| opt.version != 0) {
            return query.error_response(Rcode::BADVERS);
        }
        let network = generation();
        let Some(cache) = self.cache(network).filter(|_| generation() == network) else {
            return query.error_response(Rcode::SERVFAIL);
        };
        if !self.plan.ipv6
            && query
                .question()
                .is_some_and(|q| q.qtype == recurse_x::RrType::AAAA)
        {
            return query.error_response(Rcode::NOERROR);
        }
        let answer = self.plan.aliases.answer(
            query,
            |source| {
                matches!(
                    self.dispatch
                        .select(source, &cache.primary.config().dns.policy),
                    Ok(Selection::Default)
                )
            },
            |question| self.answer_with(question, &cache),
        );
        if generation() != network {
            return query.error_response(Rcode::SERVFAIL);
        }
        answer
    }

    fn answer_with(&self, query: &Message, cache: &ClientCache) -> Message {
        let Some(question) = query.question() else {
            return query.error_response(Rcode::FORMERR);
        };
        let name = &question.qname;
        let dns = &cache.primary.config().dns;
        if dns.hosts.lookup(name).is_some() {
            return cache.primary.handle_query(query, None);
        }
        let Ok(choice) = self.dispatch.select(name, &dns.policy) else {
            return query.error_response(Rcode::SERVFAIL);
        };
        if self.dispatch.is_empty_answer(choice) {
            return query.error_response(Rcode::NOERROR);
        }
        if let Some(dns) = &self.dispatch.proxied
            && let Some(range) = dns.range(choice)
        {
            return dns.answer(query, &cache.primary, &cache.proxied, range, None);
        }
        if choice == Selection::Default
            && dns.upstreams.default.is_empty()
            && !(dns.upstreams.has_fallback() && dns.fallback.forces_fallback(name))
        {
            return query.error_response(Rcode::SERVFAIL);
        }
        match self
            .dispatch
            .resolver(choice, &cache.primary, &cache.groups)
        {
            Ok(resolver) => resolver.handle_query(query, None),
            Err(_) => query.error_response(Rcode::SERVFAIL),
        }
    }
}
