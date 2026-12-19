//! Smart keeps HTTP probe time separate from relay outcomes. A TCP relay
//! lasts until EOF and an asynchronous UDP submission can finish before any
//! reply. Neither duration measures the path's latency.

use super::{Error, GroupOutbound, OutboundConfig, OutboundProxy, Result, TargetAddr, fnv1a};
use crate::common::http_probe::HttpProbe;
use crate::common::lru::LruCache;
use parking_lot::{Mutex, RwLock};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

const MAX_URLS: usize = 8;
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
}

impl Route {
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
    samples: Vec<Sample>,
    // Only failures across distinct literal addresses implicate a family.
    recent: [[Option<FamilyFailure>; 2]; 2],
}

impl Member {
    fn stale(&self, now: Instant, interval: Duration) -> bool {
        self.measured_at.is_some_and(|at| {
            now.duration_since(at) > interval.saturating_mul(3).max(FAMILY_WINDOW)
        })
    }

    fn recent(&mut self, route: Route) -> Option<&mut Option<FamilyFailure>> {
        if route.family == Family::Name {
            return None;
        }
        Some(&mut self.recent[route.udp as usize][(route.family == Family::V6) as usize])
    }

    fn degraded(&self, route: Route, now: Instant) -> bool {
        route.family != Family::Name
            && self.recent[route.udp as usize][(route.family == Family::V6) as usize]
                .is_some_and(|last| last.multiple && now.duration_since(last.at) < FAMILY_WINDOW)
    }
}

struct State {
    members: Vec<Member>,
    failures: LruCache<(usize, Route), Failure>,
    udp_pins: LruCache<Route, (usize, Instant)>,
}

pub(super) struct Smart {
    probes: Vec<Probe>,
    pub(super) probing: Mutex<()>,
    state: RwLock<State>,
    active: Vec<AtomicUsize>,
}

impl Smart {
    pub(super) fn new(
        config: &OutboundConfig,
        url: &str,
        timeout: Duration,
        members: usize,
    ) -> Result<Self> {
        let urls = if config.options.contains_key("urls") {
            config.group_list("urls")?
        } else {
            if config
                .options
                .get("url")
                .is_some_and(|v| v.as_str().is_none())
            {
                return Err(Error::config(
                    "Smart requires a string 'url' or an array 'urls'",
                ));
            }
            vec![url.to_owned()]
        };
        if !(1..=MAX_URLS).contains(&urls.len()) {
            return Err(Error::config(format!(
                "Smart group '{}' requires 1..={MAX_URLS} probe URLs",
                config.tag
            )));
        }
        let mut probes: Vec<Probe> = Vec::new();
        for url in urls {
            if probes.iter().any(|probe| probe.url == url) {
                continue;
            }
            let parsed = HttpProbe::new(&url, timeout)?.url;
            if !matches!(parsed.scheme.as_str(), "http" | "https") {
                return Err(Error::config("Smart probes require HTTP or HTTPS"));
            }
            let route = Route::new(&TargetAddr::Domain(parsed.host, parsed.port), false);
            probes.push(Probe { url, route });
        }
        Ok(Self {
            probes,
            probing: Mutex::new(()),
            state: RwLock::new(State {
                members: (0..members).map(|_| Member::default()).collect(),
                failures: LruCache::new(NonZeroUsize::new(MAX_FAILURES).unwrap()),
                udp_pins: LruCache::new(NonZeroUsize::new(MAX_UDP_PINS).unwrap()),
            }),
            active: (0..members).map(|_| AtomicUsize::new(0)).collect(),
        })
    }

    /// Existing workers own a member for the round. URLs run sequentially so
    /// additional targets never multiply the number of concurrent sockets.
    pub(super) fn probe(
        &self,
        group: &GroupOutbound,
        index: usize,
        proxy: &dyn OutboundProxy,
    ) -> Option<Result<Duration>> {
        let mut results = Vec::with_capacity(self.probes.len());
        for probe in &self.probes {
            if group.cancelled.is_cancelled() {
                return None;
            }
            results.push(proxy.test_http_latency(&probe.url, group.test_timeout).ok());
        }
        if group.cancelled.is_cancelled() {
            return None;
        }
        let mut state = self.state.write();
        let member = &mut state.members[index];
        let now = Instant::now();
        if member.stale(now, group.probe_interval) {
            member.samples.clear();
        }
        member.measured_at = Some(now);
        let samples = &mut member.samples;
        samples.resize(results.len(), Sample::default());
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
        let udp = route.is_some_and(|r| r.udp);
        // A busy UDP flow should not scan or clone the entire group per packet.
        if let Some(route) = route.filter(|r| r.udp) {
            let pin = {
                let state = self.state.read();
                state.udp_pins.peek(&route).copied().filter(|(index, _)| {
                    !state.members[*index].degraded(route, now)
                        && !state.members[*index].stale(now, group.probe_interval)
                        && !state
                            .failures
                            .peek(&(*index, route))
                            .is_some_and(|failure| now.duration_since(failure.at) < failure.backoff)
                })
            };
            if let Some((index, at)) = pin
                && now.duration_since(at) < UDP_IDLE
                && group
                    .health
                    .read()
                    .get(&group.members[index])
                    .is_none_or(|h| h.is_available())
                && let Some(proxy) = group.find(&group.members[index])
                && proxy.supports_udp()
            {
                return Ok((index, proxy));
            }
        }
        // Do not call another group's capability checks while holding the
        // shared registry lock. A nested group can consult the same registry.
        let eligible = udp.then(|| {
            group
                .members
                .iter()
                .map(|tag| group.find(tag).filter(|proxy| proxy.supports_udp()))
                .collect::<Vec<_>>()
        });
        let mask = self.relevant(route);
        let state = self.state.read();
        let health = group.health.read();
        let mut best = None;
        for (i, tag) in group.members.iter().enumerate() {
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
            let cost = delay
                .unwrap_or_default()
                .as_micros()
                .max(1_000)
                .saturating_mul(4 + load);
            let rank = (
                !status.is_available(),
                route.is_some_and(|r| member.degraded(r, now)),
                failed > 0 && count == 0,
                failed + status.consecutive_failures.min(2),
                delay.is_none(),
                cost,
                route.map_or(0, |r| fnv1a(tag.as_bytes()).wrapping_mul(r.host | 1)),
            );
            if best.as_ref().is_some_and(|(prior, _, _)| *prior <= rank) {
                continue;
            }
            let proxy = match &eligible {
                Some(proxies) => proxies[i].clone(),
                None => group.find(tag),
            };
            if let Some(proxy) = proxy {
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
        if let Some(slot) = state.members[index].recent(route) {
            *slot = (!success).then(|| FamilyFailure {
                host: route.host,
                at: now,
                multiple: slot.is_some_and(|prev| {
                    now.duration_since(prev.at) < FAMILY_WINDOW
                        && (prev.multiple || prev.host != route.host)
                }),
            });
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
