//! Smart keeps HTTP probe time separate from relay outcomes. A TCP relay
//! lasts until EOF and an asynchronous UDP submission can finish before any
//! reply. Neither duration measures the path's latency.

use super::{Error, GroupOutbound, OutboundConfig, OutboundProxy, Result, TargetAddr, fnv1a};
use crate::common::lru::LruCache;
#[cfg(test)]
use crate::engine::config::group_options::MAX_URLS;
use crate::engine::config::group_options::probe_targets;
use parking_lot::{Mutex, RwLock};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;
mod timing;
use timing::Timings;

const MAX_FAILURES: usize = 2048;
const MAX_UDP_PINS: usize = 1024;
const UDP_IDLE: Duration = Duration::from_secs(60);
const FAMILY_WINDOW: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Family {
    Name,
    V4,
    V6,
}

/// Keep fixed-size keys even for names supplied by a client. No local DNS
/// lookup is needed to classify a literal, including a mapped IPv4 address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Route {
    family: Family,
    host: u64,
    port: u16,
    udp: bool,
    domain_requires_ip: Option<bool>,
}

impl Route {
    pub(super) fn udp(target: &TargetAddr, require_ip_reply: bool) -> Self {
        let mut route = Self::new(target, true);
        if let Some(required) = &mut route.domain_requires_ip {
            *required = require_ip_reply;
        }
        route
    }

    pub(super) fn new(target: &TargetAddr, udp: bool) -> Self {
        let (family, host) = match target {
            TargetAddr::Ip(addr) => Self::ip(addr.ip()),
            TargetAddr::Domain(name, _) => {
                let name = name.trim_end_matches('.');
                match name.trim_matches(['[', ']']).parse() {
                    Ok(ip) => Self::ip(ip),
                    Err(_) => (
                        Family::Name,
                        super::hash_bytes(name.bytes().map(|b| b.to_ascii_lowercase())),
                    ),
                }
            }
        };
        Self {
            family,
            host,
            port: target.port(),
            udp,
            domain_requires_ip: (udp && matches!(target, TargetAddr::Domain(..))).then_some(false),
        }
    }

    fn ip(ip: IpAddr) -> (Family, u64) {
        match ip.to_canonical() {
            IpAddr::V4(ip) => (Family::V4, fnv1a(&ip.octets())),
            IpAddr::V6(ip) => (Family::V6, fnv1a(&ip.octets())),
        }
    }
}

struct Probe {
    url: String,
    route: Route,
}

#[derive(Clone, Copy, Default)]
struct Sample {
    latency: Option<Duration>,
    jitter: Duration,
    failed: bool,
}

impl Sample {
    fn update(&mut self, measured: Option<Duration>) {
        self.failed = measured.is_none();
        if let Some(delay) = measured {
            let prev = self.latency.unwrap_or(delay);
            self.jitter = self.jitter / 4 * 3 + prev.abs_diff(delay) / 4;
            self.latency = Some(prev / 4 * 3 + delay / 4);
        }
    }
}

#[derive(Clone, Copy)]
struct Failure {
    at: Instant,
    backoff: Duration,
}

#[derive(Clone, Copy)]
struct FamilyFailure {
    host: u64,
    at: Instant,
    multiple: bool,
}

#[derive(Default)]
struct Member {
    measured_at: Option<Instant>,
    samples: Box<[Sample]>,
}

impl Member {
    fn stale(&self, now: Instant, interval: Duration) -> bool {
        self.measured_at.is_some_and(|at| {
            now.duration_since(at) > interval.saturating_mul(3).max(FAMILY_WINDOW)
        })
    }
}

struct State {
    members: Vec<Member>,
    failures: LruCache<(usize, Route), Failure>,
    // Allocate family history only for members with a failed literal address.
    recent: LruCache<(usize, Family, bool), FamilyFailure>,
    udp_pins: LruCache<Route, (usize, Instant)>,
}

impl State {
    fn degraded(&self, index: usize, route: Route, now: Instant) -> bool {
        route.family != Family::Name
            && self
                .recent
                .peek(&(index, route.family, route.udp))
                .is_some_and(|last| last.multiple && now.duration_since(last.at) < FAMILY_WINDOW)
    }
}

pub(super) struct Smart {
    probes: Vec<Probe>,
    pub(super) probing: Mutex<()>,
    state: RwLock<State>,
    active: Vec<AtomicUsize>,
    timings: Arc<Timings>,
}

impl Smart {
    pub(super) fn new(
        config: &OutboundConfig,
        url: &str,
        timeout: Duration,
        members: usize,
    ) -> Result<Self> {
        let probes = probe_targets(config, url, timeout)?
            .into_iter()
            .map(|target| Probe {
                url: target.url,
                route: Route::new(&TargetAddr::Domain(target.host, target.port), false),
            })
            .collect();
        Ok(Self {
            probes,
            probing: Mutex::new(()),
            state: RwLock::new(State {
                members: (0..members).map(|_| Member::default()).collect(),
                failures: LruCache::new(NonZeroUsize::new(MAX_FAILURES).unwrap()),
                recent: LruCache::new(NonZeroUsize::new(MAX_FAILURES).unwrap()),
                udp_pins: LruCache::new(NonZeroUsize::new(MAX_UDP_PINS).unwrap()),
            }),
            active: (0..members).map(|_| AtomicUsize::new(0)).collect(),
            timings: Arc::new(Timings::new()),
        })
    }

    /// Existing workers own a member for the round. URLs run sequentially so
    /// additional targets never multiply the number of concurrent sockets.
    pub(super) fn probe(
        &self,
        group: &GroupOutbound,
        index: usize,
        proxy: &Arc<dyn OutboundProxy>,
        cancelled: &crate::common::CancellationToken,
    ) -> Option<Result<Duration>> {
        let mut results = Vec::with_capacity(self.probes.len());
        for probe in &self.probes {
            if cancelled.is_cancelled() {
                return None;
            }
            let measured = proxy.test_http_latency(&probe.url, group.test_timeout);
            if measured.as_ref().is_err_and(Error::denied) {
                return None;
            }
            results.push(measured.ok());
        }
        let registry = group.registry.read();
        if cancelled.is_cancelled()
            || !registry
                .get(&group.members[index])
                .is_some_and(|current| Arc::ptr_eq(current, proxy))
        {
            return None;
        }
        let mut state = self.state.write();
        let member = &mut state.members[index];
        let now = Instant::now();
        if member.samples.is_empty() {
            member.samples = vec![Sample::default(); results.len()].into_boxed_slice();
        } else if member.stale(now, group.probe_interval) {
            member.samples.fill(Sample::default());
        }
        member.measured_at = Some(now);
        let samples = &mut member.samples;
        let mut sum = Duration::ZERO;
        let mut count = 0;
        for (sample, result) in samples.iter_mut().zip(results) {
            sample.update(result);
            if let Some(delay) = sample.latency.filter(|_| !sample.failed) {
                sum = sum.saturating_add(delay);
                count += 1;
            }
        }
        Some(
            sum.checked_div(count)
                .ok_or_else(|| Error::network("All Smart probe targets failed")),
        )
    }

    // Match an exact service first, then probes of its family. Without any
    // family-specific evidence use the complete set as a cold-start estimate.
    fn relevant(&self, route: Option<Route>) -> u8 {
        let Some(route) = route else { return u8::MAX };
        let mut family = 0;
        let mut exact = 0;
        for (i, probe) in self.probes.iter().enumerate() {
            if probe.route.family == route.family {
                family |= 1 << i;
                if probe.route.host == route.host && probe.route.port == route.port {
                    exact |= 1 << i;
                }
            }
        }
        if exact != 0 {
            exact
        } else if family != 0 {
            family
        } else {
            u8::MAX
        }
    }

    pub(super) fn choose(
        &self,
        group: &GroupOutbound,
        route: Option<Route>,
        now: Instant,
    ) -> Result<(usize, Arc<dyn OutboundProxy>)> {
        self.choose_excluding(group, route, now, &[])
    }

    pub(super) fn choose_excluding(
        &self,
        group: &GroupOutbound,
        route: Option<Route>,
        now: Instant,
        attempted: &[String],
    ) -> Result<(usize, Arc<dyn OutboundProxy>)> {
        let udp = route.is_some_and(|r| r.udp);
        let mut walk =
            super::UdpEligibility::for_destination(route.and_then(|r| r.domain_requires_ip));
        // A busy UDP flow should not scan or clone the entire group per packet.
        if let Some(route) = route.filter(|r| r.udp && attempted.is_empty()) {
            let pin = {
                let state = self.state.read();
                state.udp_pins.peek(&route).copied().filter(|(index, _)| {
                    !state.degraded(*index, route, now)
                        && !state.members[*index].stale(now, group.probe_interval)
                        && !state
                            .failures
                            .peek(&(*index, route))
                            .is_some_and(|failure| now.duration_since(failure.at) < failure.backoff)
                })
            };
            if let Some((index, at)) = pin
                && now.duration_since(at) < UDP_IDLE
                && {
                    let health = group.health.read();
                    health
                        .get(&group.members[index])
                        .is_none_or(|h| h.is_available())
                }
                && let Some(proxy) = group.find(&group.members[index])
                && walk.accepts(&proxy)
            {
                return Ok((index, proxy));
            }
        }
        if udp {
            return group.with_udp_candidates(&mut walk, |proxies| {
                self.rank(group, route, now, attempted, |i| proxies[i].take())
            });
        }
        let registry = group.registry.read();
        self.rank(group, route, now, attempted, |i| {
            registry.get(&group.members[i]).cloned()
        })
    }

    fn rank(
        &self,
        group: &GroupOutbound,
        route: Option<Route>,
        now: Instant,
        attempted: &[String],
        mut candidate: impl FnMut(usize) -> Option<Arc<dyn OutboundProxy>>,
    ) -> Result<(usize, Arc<dyn OutboundProxy>)> {
        let udp = route.is_some_and(|r| r.udp);
        let mask = self.relevant(route);
        let timings = route
            .filter(|r| !r.udp)
            .map(|r| self.timings.for_route(r, now));
        let state = self.state.read();
        let health = group.health.read();
        let mut best = None;
        for (i, tag) in group.members.iter().enumerate() {
            if attempted.contains(tag) {
                continue;
            }
            let member = &state.members[i];
            if route.is_some_and(|r| {
                state
                    .failures
                    .peek(&(i, r))
                    .is_some_and(|f| now.duration_since(f.at) < f.backoff)
            }) {
                continue;
            }
            let stale = member.stale(now, group.probe_interval);
            let status = health
                .get(tag)
                .copied()
                .filter(|_| !stale)
                .unwrap_or_default();
            let mut failed = 0;
            let mut total = Duration::ZERO;
            let mut count = 0;
            let samples = if stale { &[][..] } else { &member.samples };
            for (j, sample) in samples.iter().enumerate() {
                if mask & (1 << j) == 0 {
                    continue;
                }
                if sample.failed {
                    failed += 1;
                } else if let Some(delay) = sample.latency {
                    total = total.saturating_add(delay).saturating_add(sample.jitter);
                    count += 1;
                }
            }
            let delay = total.checked_div(count).or(status.latency);
            let load = if udp {
                0
            } else {
                self.active[i].load(Ordering::Relaxed) as u128
            };
            let penalty = timings.as_ref().map_or(Duration::ZERO, |t| t.penalty(i));
            let cost = delay
                .unwrap_or_default()
                .saturating_add(penalty)
                .as_micros()
                .max(1_000)
                .saturating_mul(4 + load);
            let rank = (
                !status.is_available(),
                route.is_some_and(|r| state.degraded(i, r, now)),
                failed > 0 && count == 0,
                failed + status.consecutive_failures.min(2),
                delay.is_none(),
                cost,
                route.map_or(0, |r| fnv1a(tag.as_bytes()).wrapping_mul(r.host | 1)),
            );
            if best.as_ref().is_some_and(|(prior, _, _)| *prior <= rank) {
                continue;
            }
            if let Some(proxy) = candidate(i) {
                best = Some((rank, i, proxy));
            }
        }
        best.map(|(_, index, proxy)| (index, proxy)).ok_or_else(|| {
            Error::network(format!(
                "Smart group '{}' has no eligible member for this destination",
                group.config.tag
            ))
        })
    }

    /// Queuing a datagram establishes affinity, but supplies no evidence of
    /// delivery. In particular it must not reset a family outage or backoff.
    pub(super) fn submitted(&self, index: usize, route: Route, now: Instant) {
        let mut state = self.state.write();
        if !state
            .failures
            .peek(&(index, route))
            .is_some_and(|f| now.duration_since(f.at) < f.backoff)
        {
            state.udp_pins.put(route, (index, now));
        }
    }

    pub(super) fn report(&self, index: usize, route: Route, success: bool, now: Instant) {
        let mut state = self.state.write();
        let key = (index, route);
        if success {
            state.failures.pop(&key);
            if route.udp {
                state.udp_pins.put(route, (index, now));
            }
        } else {
            let backoff = state
                .failures
                .peek(&key)
                .filter(|last| now.duration_since(last.at) < Duration::from_secs(300))
                .map_or(Duration::from_secs(5), |last| {
                    (last.backoff * 2).min(Duration::from_secs(60))
                });
            state.failures.put(key, Failure { at: now, backoff });
            if route.udp
                && state
                    .udp_pins
                    .peek(&route)
                    .is_some_and(|(i, _)| *i == index)
            {
                state.udp_pins.pop(&route);
            }
        }
        if route.family == Family::Name {
            return;
        }
        let family = (index, route.family, route.udp);
        if success {
            state.recent.pop(&family);
        } else {
            let multiple = state.recent.peek(&family).is_some_and(|prev| {
                now.duration_since(prev.at) < FAMILY_WINDOW
                    && (prev.multiple || prev.host != route.host)
            });
            state.recent.put(
                family,
                FamilyFailure {
                    host: route.host,
                    at: now,
                    multiple,
                },
            );
        }
    }

    pub(super) fn start_relay(&self, index: usize) -> ActiveRelay<'_> {
        self.active[index].fetch_add(1, Ordering::Relaxed);
        ActiveRelay(&self.active[index])
    }
}

pub(super) struct ActiveRelay<'a>(&'a AtomicUsize);

impl Drop for ActiveRelay<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
