//! One capability walk per decision. Shared subgroups are visited once and
//! no registry or health lock is held while inspecting another group.
use super::{
    DispatchGuard, Error, GroupOutbound, GroupStrategy, OutboundProxy, Result, Route, TargetAddr,
    relay_success,
};
use crate::engine::config::group_options::MAX_GROUP_DEPTH;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

const INLINE: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    Exchange,
    Submit,
    IpReply,
}

#[cfg(test)]
mod tests;

struct CachedGroup {
    // Keep its address unique even across a concurrent provider replacement.
    _owner: Arc<dyn OutboundProxy>,
    result: Option<bool>,
}

pub(in crate::engine) struct UdpEligibility {
    include_denials: bool,
    domain_requires_ip: Option<bool>,
    depth: usize,
    groups: HashMap<*const GroupOutbound, CachedGroup>,
}

impl UdpEligibility {
    pub(in crate::engine) fn new(include_denials: bool) -> Self {
        Self {
            include_denials,
            domain_requires_ip: None,
            depth: 0,
            groups: HashMap::new(),
        }
    }

    pub(in crate::engine) fn for_destination(domain_requires_ip: Option<bool>) -> Self {
        Self {
            domain_requires_ip,
            ..Self::new(true)
        }
    }

    pub(in crate::engine) fn accepts(&mut self, proxy: &Arc<dyn OutboundProxy>) -> bool {
        let Some(group) = proxy.as_group() else {
            return if let Some(require_ip_reply) = self.domain_requires_ip {
                proxy.accepts_udp_domain(require_ip_reply)
            } else if self.include_denials {
                proxy.accepts_udp_route()
            } else {
                proxy.supports_udp()
            };
        };
        let key = std::ptr::from_ref(group);
        if let Some(cached) = self.groups.get(&key) {
            return cached.result.unwrap_or(self.include_denials);
        }

        self.groups.insert(
            key,
            CachedGroup {
                _owner: proxy.clone(),
                result: None,
            },
        );
        let result = group.udp_capability(self);
        self.groups.get_mut(&key).unwrap().result = Some(result);
        result
    }
}

impl GroupOutbound {
    // The first live node usually decides the path. Batch the rest without
    // allocating a subscription-sized vector or holding locks across callbacks.
    fn scan_udp<T>(
        &self,
        mut visit: impl FnMut(usize, Option<Arc<dyn OutboundProxy>>) -> Option<T>,
    ) -> Option<T> {
        let (first, rest) = self.members.split_first()?;
        if let Some(value) = visit(0, self.find(first)) {
            return Some(value);
        }
        let mut batch = [const { None }; INLINE];
        for (chunk, tags) in rest.chunks(INLINE).enumerate() {
            {
                let registry = self.registry.read();
                for (slot, tag) in batch.iter_mut().zip(tags) {
                    *slot = registry.get(tag).cloned();
                }
            }
            for (offset, slot) in batch[..tags.len()].iter_mut().enumerate() {
                if let Some(value) = visit(1 + chunk * INLINE + offset, slot.take()) {
                    return Some(value);
                }
            }
        }
        None
    }

    fn checked_udp_member(
        &self,
        index: usize,
        proxy: Arc<dyn OutboundProxy>,
    ) -> Result<Arc<dyn OutboundProxy>> {
        if self
            .registry
            .read()
            .get(&self.members[index])
            .is_some_and(|live| Arc::ptr_eq(live, &proxy))
        {
            Ok(proxy)
        } else {
            Err(Error::network("UDP member changed during selection"))
        }
    }

    pub(super) fn udp_capability(&self, walk: &mut UdpEligibility) -> bool {
        if self.disable_udp {
            return false;
        }
        if self.strategy == GroupStrategy::Relay {
            return self.chain_supports_udp();
        }
        if walk.depth >= MAX_GROUP_DEPTH {
            return walk.include_denials;
        }
        walk.depth += 1;
        let result = if self.strategy == GroupStrategy::Select {
            self.resolved()
                .map_or(walk.include_denials, |proxy| walk.accepts(&proxy))
        } else {
            self.scan_udp(|_, proxy| {
                proxy
                    .map_or(walk.include_denials, |proxy| walk.accepts(&proxy))
                    .then_some(())
            })
            .is_some()
        };
        walk.depth -= 1;
        result
    }

    fn udp_domain(&self, target: &TargetAddr, delivery: Delivery) -> Option<bool> {
        let TargetAddr::Domain(host, _) = target else {
            return None;
        };
        self.dial
            .with_proxy_addresses(host, |_| ())
            .is_none()
            .then_some(delivery == Delivery::IpReply)
    }

    fn udp_member(
        &self,
        target: &TargetAddr,
        delivery: Delivery,
    ) -> Result<Arc<dyn OutboundProxy>> {
        let mut walk = UdpEligibility::for_destination(self.udp_domain(target, delivery));
        if self.strategy == GroupStrategy::Select {
            let proxy = self.resolved_for(Some(target))?;
            if !walk.accepts(&proxy) {
                return Err(Error::protocol(
                    "Selected member cannot serve this UDP destination",
                ));
            }
            let current = self.resolved_for(Some(target))?;
            if !Arc::ptr_eq(&proxy, &current) {
                return Err(Error::network("UDP member changed during selection"));
            }
            return Ok(proxy);
        }
        if self.strategy == GroupStrategy::Fallback {
            let mut retired = None;
            let first = self.scan_udp(|index, proxy| {
                let proxy = proxy.filter(|proxy| walk.accepts(proxy))?;
                if self
                    .health
                    .read()
                    .get(&self.members[index])
                    .is_none_or(|h| h.is_available())
                {
                    return Some((index, proxy));
                }
                retired.get_or_insert((index, proxy));
                None
            });
            let (index, proxy) = first.or(retired).ok_or_else(|| self.empty_group_error())?;
            return self.checked_udp_member(index, proxy);
        }
        self.with_udp_candidates(&mut walk, |proxies| {
            let index =
                self.automatic_index(Some(target), true, true, &[], |i| proxies[i].is_some())?;
            let proxy = proxies[index]
                .take()
                .ok_or_else(|| self.empty_group_error())?;
            self.checked_udp_member(index, proxy)
        })
    }

    /// Snapshot the handles together, then release the registry before any
    /// capability callback. Small groups need no heap storage for candidates.
    pub(super) fn with_udp_candidates<T>(
        &self,
        walk: &mut UdpEligibility,
        choose: impl FnOnce(&mut [Option<Arc<dyn OutboundProxy>>]) -> Result<T>,
    ) -> Result<T> {
        let mut inline = [const { None }; INLINE];
        let mut large;
        let count = self.members.len();
        let proxies = if count <= INLINE {
            &mut inline[..count]
        } else {
            large = vec![None; count];
            large.as_mut_slice()
        };
        {
            let registry = self.registry.read();
            for (slot, tag) in proxies.iter_mut().zip(&self.members) {
                *slot = registry.get(tag).cloned();
            }
        }
        for slot in proxies.iter_mut() {
            if slot.as_ref().is_some_and(|proxy| !walk.accepts(proxy)) {
                *slot = None;
            }
        }
        choose(proxies)
    }

    /// A QUIC connection must keep the same UDP path for every packet.
    /// Resolve each nested group once, including its UDP eligibility checks.
    #[cfg(feature = "quic")]
    pub(in crate::engine) fn udp_leaf(
        &self,
        target: &TargetAddr,
    ) -> Result<Arc<dyn OutboundProxy>> {
        if self.disable_udp || self.strategy == GroupStrategy::Relay {
            return Err(Error::protocol("UDP disabled for this group"));
        }
        let _guard = DispatchGuard::enter(self)?;
        let proxy = if let Some(smart) = &self.smart {
            let route = Route::udp(target, self.udp_domain(target, Delivery::Submit));
            let (index, proxy) = smart.choose(self, Some(route), Instant::now())?;
            self.checked_udp_member(index, proxy)?
        } else {
            self.udp_member(target, Delivery::Submit)?
        };
        match proxy.as_group() {
            Some(group) => group.udp_leaf(target),
            None => Ok(proxy),
        }
    }

    pub(super) fn with_udp<T>(
        &self,
        target: &TargetAddr,
        delivery: Delivery,
        send: impl FnOnce(&dyn OutboundProxy) -> Result<T>,
    ) -> Result<T> {
        if self.disable_udp || self.strategy == GroupStrategy::Relay {
            return Err(Error::protocol("UDP disabled for this group"));
        }
        let _guard = DispatchGuard::enter(self)?;
        let send = |proxy: &dyn OutboundProxy| self.dial.try_scope(|| send(proxy));
        let Some(smart) = &self.smart else {
            return send(self.udp_member(target, delivery)?.as_ref());
        };
        let route = Route::udp(target, self.udp_domain(target, delivery));
        let (index, proxy) = smart.choose(self, Some(route), Instant::now())?;
        let proxy = self.checked_udp_member(index, proxy)?;
        let outcome = send(proxy.as_ref());
        if let Some(success) = relay_success(&outcome, None) {
            let now = Instant::now();
            self.if_current(&self.members[index], &proxy, || {
                if success && delivery != Delivery::Exchange {
                    smart.submitted(index, route, now);
                } else {
                    smart.report(index, route, success, now);
                }
            });
        }
        outcome
    }
}
