//! Passive TCP setup timings. Only a pair of TLS hello headers supplies a
//! response sample. Stream lifetime and application throughput never enter it.
use super::{OutboundProxy, Route, Smart};
use crate::common::{CancellationToken, lru::LruCache, stream::PrefixObserver};
use crate::engine::outbound::ProxyRegistry;
use courierust::courierust_net::outbound::generation;
use parking_lot::{RwLock, RwLockReadGuard};
use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const SITE_LIMIT: usize = 2048;
const SITE_TTL: Duration = Duration::from_secs(3600);
const SHARED_WINDOW: Duration = Duration::from_secs(60);
const SLOW: Duration = Duration::from_millis(250);
const CAP: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Stage {
    Dial,
    Hello,
}

#[derive(Clone, Copy)]
struct SlowSite {
    at: Instant,
    extra: Duration,
}

struct History {
    network: u64,
    sites: LruCache<(usize, Route, Stage), SlowSite>,
    // Only members with a slow sample need a cross-site history. Keep route
    // keys here so evicting a sample also ends its influence on other hosts.
    recent: LruCache<(usize, Stage), [Option<Route>; 2]>,
}

impl History {
    fn record(
        &mut self,
        index: usize,
        route: Route,
        stage: Stage,
        elapsed: Duration,
        now: Instant,
    ) {
        let key = (index, route, stage);
        let member = (index, stage);
        let extra = elapsed.saturating_sub(SLOW).min(CAP);
        if extra.is_zero() {
            if self.sites.pop(&key).is_some()
                && let Some(pair) = self.recent.get_mut(&member)
            {
                for slot in pair.iter_mut() {
                    if *slot == Some(route) {
                        *slot = None;
                    }
                }
                if *pair == [None; 2] {
                    self.recent.pop(&member);
                }
            }
            return;
        }
        self.sites.put(key, SlowSite { at: now, extra });
        // Repeated samples and alternate ports on a single host do not
        // implicate unrelated sites. Keep the last two distinct hosts.
        let other = self.recent.peek(&member).and_then(|pair| {
            pair.iter()
                .flatten()
                .find(|s| s.host != route.host)
                .copied()
        });
        self.recent.put(member, [Some(route), other]);
    }

    fn shared(&self, index: usize, stage: Stage, now: Instant) -> Option<Duration> {
        let [Some(first), Some(second)] = *self.recent.peek(&(index, stage))? else {
            return None;
        };
        let a = self.sites.peek(&(index, first, stage))?;
        let b = self.sites.peek(&(index, second, stage))?;
        (now.duration_since(a.at.min(b.at)) < SHARED_WINDOW).then(|| a.extra.min(b.extra) / 2)
    }
}

pub(super) struct Timings(RwLock<History>);

impl Timings {
    pub(super) fn new() -> Self {
        Self(RwLock::new(History {
            network: generation(),
            sites: LruCache::new(NonZeroUsize::new(SITE_LIMIT).unwrap()),
            recent: LruCache::new(NonZeroUsize::new(SITE_LIMIT).unwrap()),
        }))
    }

    pub(super) fn for_route(&self, route: Route, now: Instant) -> Estimate<'_> {
        Estimate {
            history: self.0.read(),
            network: generation(),
            route,
            now,
        }
    }
}

pub(super) struct Estimate<'a> {
    history: RwLockReadGuard<'a, History>,
    network: u64,
    route: Route,
    now: Instant,
}

impl Estimate<'_> {
    pub(super) fn penalty(&self, index: usize) -> Duration {
        if self.history.network != self.network || self.route.udp || self.history.sites.is_empty() {
            return Duration::ZERO;
        }
        let mut penalty = Duration::ZERO;
        for stage in [Stage::Dial, Stage::Hello] {
            let exact = self
                .history
                .sites
                .peek(&(index, self.route, stage))
                .filter(|s| self.now.duration_since(s.at) < SITE_TTL)
                .map_or(Duration::ZERO, |s| s.extra);
            let shared = self
                .history
                .shared(index, stage, self.now)
                .unwrap_or_default();
            penalty += exact.max(shared);
        }
        penalty
    }
}

pub(in super::super) struct Dial {
    timings: Arc<Timings>,
    registry: ProxyRegistry,
    owner: Arc<dyn OutboundProxy>,
    index: usize,
    route: Route,
    network: u64,
    start: Instant,
}

impl Smart {
    pub(in super::super) fn start_dial(
        &self,
        registry: &ProxyRegistry,
        owner: &Arc<dyn OutboundProxy>,
        index: usize,
        route: Route,
    ) -> Dial {
        Dial {
            timings: self.timings.clone(),
            registry: registry.clone(),
            owner: owner.clone(),
            index,
            route,
            network: crate::common::socket::transport::begin_dial(),
            start: Instant::now(),
        }
    }
}

impl Dial {
    fn sample(&self, stage: Stage, start: Instant) {
        // Both handshakes may finish after a same-tag replacement. Hold the
        // registry through the write, in the same lock order as ranking.
        let tag = self.owner.tag();
        let Some(registry) = self.registry.try_read() else {
            return;
        };
        if !registry
            .get(tag)
            .is_some_and(|live| Arc::ptr_eq(live, &self.owner))
        {
            return;
        }
        // Drop contended samples instead of stalling the data path.
        let Some(mut data) = self.timings.0.try_write() else {
            return;
        };
        if self.network != generation() {
            return;
        }
        if data.network != self.network {
            data.network = self.network;
            data.sites.clear();
            data.recent.clear();
        }
        let now = Instant::now();
        data.record(
            self.index,
            self.route,
            stage,
            now.duration_since(start),
            now,
        );
    }

    pub(in super::super) fn connected(self, cancel: &CancellationToken) -> [PrefixObserver; 2] {
        self.sample(Stage::Dial, self.start);
        let start = Arc::new(OnceLock::new());
        let sent = start.clone();
        let cancel = cancel.clone();
        [
            PrefixObserver::new(move |header: &[u8; 6]| {
                if hello(header, 1) {
                    let _ = sent.set(Instant::now());
                }
            }),
            PrefixObserver::new(move |header: &[u8; 6]| {
                if hello(header, 2)
                    && !cancel.is_cancelled()
                    && let Some(&at) = start.get()
                {
                    self.sample(Stage::Hello, at);
                }
            }),
        ]
    }
}

fn hello(header: &[u8; 6], kind: u8) -> bool {
    matches!(header, [22, 3, 1..=3, _, _, ty] if *ty == kind)
        && (4..=16384).contains(&u16::from_be_bytes([header[3], header[4]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::outbound::TargetAddr;

    #[test]
    fn late_dial_and_hello_samples_follow_the_original_owner() {
        use crate::engine::outbound::{GroupOutbound, build_outbound_proxy};
        let group = GroupOutbound::new(
            nextjson::from_str(
                r#"{"type":"load-balance","tag":"pool","outbounds":["node"],"strategy":"smart"}"#,
            )
            .unwrap(),
            Default::default(),
        )
        .unwrap();
        let proxy = || {
            build_outbound_proxy(&nextjson::from_str(r#"{"type":"direct","tag":"node"}"#).unwrap())
                .unwrap()
                .unwrap()
        };
        let old = proxy();
        let current = proxy();
        let route = Route::new(&TargetAddr::Domain("site.test".into(), 443), false);
        let smart = group.smart.as_ref().unwrap();
        group.registry.write().insert("node".into(), old.clone());
        let retired = smart.start_dial(&group.registry, &old, 0, route);
        let start = Instant::now() - Duration::from_secs(1);
        let mut registry = group.registry.write();
        retired.sample(Stage::Dial, start);
        assert!(smart.timings.0.read().sites.is_empty());
        registry.insert("node".into(), current.clone());
        drop(registry);
        let live = smart.start_dial(&group.registry, &current, 0, route);
        for stage in [Stage::Dial, Stage::Hello] {
            retired.sample(stage, start);
            assert!(!smart.timings.0.read().sites.contains(&(0, route, stage)));
            live.sample(stage, start);
            // A fast stale sample cannot erase the new owner's penalty either.
            retired.sample(stage, Instant::now());
            assert!(smart.timings.0.read().sites.contains(&(0, route, stage)));
        }
    }

    #[test]
    fn evicted_samples_cannot_keep_a_cross_site_penalty_alive() {
        let now = Instant::now();
        let timings = Timings::new();
        let mut history = timings.0.write();
        let first = Route::new(&TargetAddr::Domain("first.test".into(), 443), false);
        let second = Route::new(&TargetAddr::Domain("second.test".into(), 443), false);
        let slow = Duration::from_secs(1);
        assert!(history.recent.is_empty());
        history.record(0, first, Stage::Dial, slow, now);
        history.record(0, second, Stage::Dial, slow, now);
        assert!(history.shared(0, Stage::Dial, now).is_some());
        for index in 1..SITE_LIMIT {
            history.record(index, first, Stage::Dial, slow, now);
        }
        assert_eq!(history.sites.len(), SITE_LIMIT);
        assert_eq!(history.recent.len(), SITE_LIMIT);
        assert!(history.shared(0, Stage::Dial, now).is_none());
        history.record(SITE_LIMIT, second, Stage::Hello, slow, now);
        assert_eq!(history.recent.len(), SITE_LIMIT);
        assert!(!history.recent.contains(&(0, Stage::Dial)));
    }

    #[test]
    fn timing_penalties_require_independent_sites_and_expire_with_the_network() {
        let now = Instant::now();
        let route = |name: &str, port| Route::new(&TargetAddr::Domain(name.into(), port), false);
        let first = route("first.test", 443);
        let second = route("second.test", 443);
        let other = route("other.test", 443);
        let timings = Timings::new();
        let slow = Duration::from_secs(1);
        let record = |site, stage, delay| timings.0.write().record(0, site, stage, delay, now);
        let penalty = |site, age| {
            let mut estimate = timings.for_route(site, now + age);
            estimate.network = estimate.history.network;
            assert_eq!(estimate.penalty(1), Duration::ZERO);
            estimate.penalty(0)
        };
        record(first, Stage::Dial, slow);
        record(route("FIRST.test.", 8443), Stage::Dial, slow);
        record(second, Stage::Hello, slow);
        assert_eq!(penalty(other, Duration::ZERO), Duration::ZERO);
        record(second, Stage::Dial, slow);
        assert!(penalty(other, Duration::ZERO) > Duration::ZERO);
        assert_eq!(
            penalty(Route { udp: true, ..first }, Duration::ZERO),
            Duration::ZERO
        );
        assert_eq!(penalty(other, SHARED_WINDOW), Duration::ZERO);
        assert!(penalty(first, SHARED_WINDOW) > Duration::ZERO);
        assert_eq!(penalty(first, SITE_TTL), Duration::ZERO);
        record(second, Stage::Dial, Duration::from_millis(10));
        assert_eq!(penalty(other, Duration::ZERO), Duration::ZERO);
        assert!(penalty(second, Duration::ZERO) > Duration::ZERO);
        let mut estimate = timings.for_route(second, now);
        estimate.network = estimate.history.network.wrapping_add(1);
        assert_eq!(estimate.penalty(0), Duration::ZERO);
    }
}
