//! Choose among immutable member indices. The registry and health snapshot
//! are released before calling a proxy, including a nested group.
use super::{
    BalanceKey, Error, GroupOutbound, GroupStrategy, OutboundProxy, Result, Route, TargetAddr,
    destination_hash,
};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

impl GroupOutbound {
    fn selected_tag(&self) -> Result<String> {
        self.manual_selection()
            .or_else(|| self.members.first().cloned())
            .ok_or_else(|| self.empty_group_error())
    }

    /// Allow a configured group to preview its policy before the registry is
    /// populated. Dispatch always requires an actual proxy from the registry.
    pub(super) fn primary_for(&self, target: Option<&TargetAddr>) -> Result<String> {
        if self.strategy == GroupStrategy::Select {
            return self.selected_tag();
        }
        let index = if let Some(smart) = &self.smart {
            smart
                .choose(self, target.map(|t| Route::new(t, false)), Instant::now())?
                .0
        } else {
            let registry = self.registry.read();
            self.automatic_index(target, false, true, &[], |i| {
                registry.is_empty() || registry.contains_key(&self.members[i])
            })?
        };
        Ok(self.members[index].clone())
    }

    pub(super) fn resolved(&self) -> Result<Arc<dyn OutboundProxy>> {
        self.resolved_for(None)
    }

    pub(super) fn resolved_for(
        &self,
        target: Option<&TargetAddr>,
    ) -> Result<Arc<dyn OutboundProxy>> {
        if self.strategy == GroupStrategy::Select {
            let tag = self.selected_tag()?;
            return self.find(&tag).ok_or_else(|| {
                Error::config(format!(
                    "Proxy group '{}' selected '{tag}', which is not in the registry",
                    self.config.tag
                ))
            });
        }
        if let Some(smart) = &self.smart {
            return smart
                .choose(self, target.map(|t| Route::new(t, false)), Instant::now())
                .map(|(_, proxy)| proxy);
        }
        self.tcp_member(target, &[]).map(|(_, proxy)| proxy)
    }

    pub(super) fn tcp_member(
        &self,
        target: Option<&TargetAddr>,
        attempted: &[String],
    ) -> Result<(usize, Arc<dyn OutboundProxy>)> {
        let registry = self.registry.read();
        // Probes and endpoint inspection must not consume a rotation turn.
        let index = self.automatic_index(target, false, target.is_some(), attempted, |i| {
            registry.contains_key(&self.members[i])
        })?;
        Ok((index, registry[&self.members[index]].clone()))
    }

    pub(super) fn automatic_index(
        &self,
        target: Option<&TargetAddr>,
        udp: bool,
        advance: bool,
        attempted: &[String],
        eligible: impl Fn(usize) -> bool,
    ) -> Result<usize> {
        let health = self.health.read();
        let state = |i: usize| health.get(&self.members[i]).copied().unwrap_or_default();
        let candidates = (0..self.members.len()).filter(|&i| eligible(i));
        // All eligible members may look down after a failed probe round. Only
        // recover that set if no eligible healthy member existed before retries.
        let healthy = candidates.clone().any(|i| state(i).is_available());
        let mut available = candidates.filter(|&i| {
            (!healthy || state(i).is_available()) && !attempted.contains(&self.members[i])
        });
        match self.strategy {
            GroupStrategy::Fallback => available.next().ok_or_else(|| self.empty_group_error()),
            GroupStrategy::UrlTest => {
                let sticky = if udp { &self.udp_sticky } else { &self.sticky };
                let current = sticky.load(Relaxed);
                let mut incumbent = None;
                let best = available
                    .map(|i| {
                        let delay = state(i).latency;
                        if current == i {
                            incumbent = Some(delay);
                        }
                        (i, delay)
                    })
                    .min_by_key(|(_, delay)| (delay.is_none(), *delay))
                    .ok_or_else(|| self.empty_group_error())?;
                // A one-off retry must not override the normal tolerance choice.
                if attempted.is_empty() {
                    if let Some(delay) = incumbent
                        && best.1.is_none_or(|fastest| {
                            delay.is_some_and(|d| d <= fastest.saturating_add(self.tolerance))
                        })
                    {
                        return Ok(current);
                    }
                    sticky.store(best.0, Relaxed);
                }
                Ok(best.0)
            }
            GroupStrategy::LoadBalance => {
                let count = available.clone().count();
                if count == 0 {
                    return Err(self.empty_group_error());
                }
                let turn = if let Some(target) =
                    target.filter(|_| self.balance != BalanceKey::RoundRobin)
                {
                    let hash = destination_hash(target, self.balance == BalanceKey::StickySessions);
                    (hash % count as u64) as usize
                } else {
                    let cursor = if udp { &self.udp_cursor } else { &self.cursor };
                    let n = if advance {
                        cursor.fetch_add(1, Relaxed)
                    } else {
                        cursor.load(Relaxed)
                    };
                    n % count
                };
                available.nth(turn).ok_or_else(|| self.empty_group_error())
            }
            _ => Err(Error::config("Expected an automatic proxy group")),
        }
    }
}
