//! Static patterns keep RecurseX precedence. Live sources select a cache and
//! upstream together, before either family can start or join an in-flight query.
use super::{EngineResolver, NameserverPolicy, Route};
use crate::common::domain::DomainSelector;
use crate::common::socket::DnsRole;
use recurse_x::policy::PolicyEngine;
use recurse_x::resolver::{DnsPolicy, ResolverConfig, UpstreamGroups};
use recurse_x::time::{Clock, SystemClock};
use recurse_x::{Message, Name, Rcode, Resolver};
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

/// Missing resources are errors. Only a definitive miss may try the next rule.
pub(crate) type PolicyLookup = Arc<dyn Fn(DomainSelector<'_>, &str) -> Option<bool> + Send + Sync>;

#[derive(PartialEq, Eq, Clone, Copy)]
pub(super) enum Selection {
    Default,
    Static,
    Live(usize),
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

#[derive(Default)]
pub(crate) struct Dispatch {
    sources: Vec<Source>,
    lookup: OnceLock<PolicyLookup>,
    groups: BTreeMap<usize, OnceLock<Arc<Resolver>>>,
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
            dispatch.groups.entry(group).or_default();
        }
        dispatch
    }

    pub(super) fn bind(&self, lookup: PolicyLookup) {
        let _ = self.lookup.set(lookup);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub(super) fn select(&self, name: &Name, routes: &NameserverPolicy) -> io::Result<Selection> {
        if routes.route(name) != Route::Default {
            return Ok(Selection::Static);
        }
        if self.is_empty() {
            return Ok(Selection::Default);
        }
        let missing = || io::Error::other("DNS policy source unavailable");
        let lookup = self.lookup.get().ok_or_else(missing)?;
        let host = name.to_ascii();
        for source in &self.sources {
            if lookup(source.selector(), host.trim_end_matches('.')).ok_or_else(missing)? {
                return Ok(Selection::Live(source.group));
            }
        }
        Ok(Selection::Default)
    }

    pub(super) fn resolver(
        &self,
        choice: Selection,
        primary: &Arc<Resolver>,
    ) -> io::Result<Arc<Resolver>> {
        let Selection::Live(group) = choice else {
            return Ok(Arc::clone(primary));
        };
        let config = primary.config();
        let servers = config
            .dns
            .upstreams
            .get(group)
            .filter(|servers| !servers.is_empty())
            .ok_or_else(|| io::Error::other("DNS policy upstream unavailable"))?;
        let slot = self
            .groups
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
    pub(crate) primary: Arc<Resolver>,
    admission: PolicyEngine,
    dispatch: Dispatch,
}

impl EngineResolver {
    /// Counters for initialized live policy groups, separate from `stats()`.
    /// Each role numbers its sorted policy keys from 2. Shared selectors are
    /// reported once. Reading this iterator never builds a cache or dials DNS.
    pub fn live_policy_stats(
        &self,
    ) -> impl Iterator<Item = (DnsRole, usize, recurse_x::stats::StatsSnapshot)> + '_ {
        std::iter::once(self)
            .chain(self.proxy.as_deref())
            .flat_map(|engine| {
                engine
                    .dispatch
                    .groups
                    .iter()
                    .filter_map(move |(&id, slot)| {
                        Some((engine.plan.role, id, slot.get()?.stats_snapshot()))
                    })
            })
    }

    pub(crate) fn client_policy(&self) -> Option<ClientPolicy> {
        let dispatch = Dispatch {
            sources: self.dispatch.sources.clone(),
            lookup: OnceLock::from(self.dispatch.lookup.get()?.clone()),
            groups: self
                .dispatch
                .groups
                .keys()
                .map(|&g| (g, OnceLock::new()))
                .collect(),
        };
        let primary = self.client_primary()?;
        Some(ClientPolicy {
            admission: PolicyEngine::new(primary.config().policy.clone()),
            primary,
            dispatch,
        })
    }

    pub(crate) fn has_live_policy(&self) -> bool {
        !self.dispatch.is_empty()
    }
}

impl ClientPolicy {
    pub(crate) fn answer(&self, query: &Message, ip: IpAddr) -> Message {
        // A client has one budget across all groups and both transports.
        // Reject invalid and excess traffic before consulting live indexes.
        if self.admission.validate_query(query).is_err() {
            return query.error_response(Rcode::FORMERR);
        }
        if !self.admission.client_allowed(
            &mut self.primary.shared().client_limiter.lock(),
            &ip,
            SystemClock.now(),
        ) {
            return query.error_response(Rcode::REFUSED);
        }
        if query.edns.as_ref().is_some_and(|opt| opt.version != 0) {
            return query.error_response(Rcode::BADVERS);
        }
        let Some(question) = query.question() else {
            return query.error_response(Rcode::FORMERR);
        };
        let name = &question.qname;
        let dns = &self.primary.config().dns;
        if dns.hosts.lookup(name).is_some() {
            return self.primary.handle_query(query, None);
        }
        let selected = self.dispatch.select(name, &dns.policy).and_then(|choice| {
            if choice == Selection::Default
                && dns.upstreams.default.is_empty()
                && !(dns.upstreams.has_fallback() && dns.fallback.forces_fallback(name))
            {
                return Err(io::Error::other("no default DNS upstream"));
            }
            self.dispatch.resolver(choice, &self.primary)
        });
        match selected {
            Ok(resolver) => resolver.handle_query(query, None),
            Err(_) => query.error_response(Rcode::SERVFAIL),
        }
    }
}
