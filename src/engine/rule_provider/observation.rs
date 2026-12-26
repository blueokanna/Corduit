//! Observation requirements of the providers referenced by a routing table.
//! Recompute on publication or refresh, never scan providers per datagram.
use super::{HeadlessRule, RuleProviderManager};
use crate::engine::ruleset::Transport;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, Default, Debug)]
pub(in crate::engine) struct Observations(usize);

impl Observations {
    const DOMAIN: usize = 1;
    const WEB: usize = 2;
    const DATAGRAM: usize = 4;
    const PROCESS: usize = 8;
    const MASK: usize = Self::DOMAIN | Self::WEB | Self::DATAGRAM | Self::PROCESS;

    pub(super) fn domain(&mut self) {
        self.0 |= Self::DOMAIN;
    }

    pub(super) fn include(&mut self, rule: &HeadlessRule) {
        if rule.domains.is_some()
            || !rule.domain_keywords.is_empty()
            || !rule.domain_regexes.is_empty()
        {
            self.domain();
        }
        if let Some(network) = rule.traffic.and_then(|c| c.observation()) {
            self.0 |= match network {
                Transport::Tcp => Self::WEB,
                Transport::Udp => Self::DATAGRAM,
            };
        }
        if let Some((_, children)) = &rule.logical {
            for child in children {
                self.include(child);
            }
        }
    }

    pub(in crate::engine) fn sniff_ip(self) -> bool {
        self.0 & (Self::DOMAIN | Self::WEB) != 0
    }

    pub(in crate::engine) fn sniff_name(self) -> bool {
        self.0 & Self::WEB != 0
    }

    pub(in crate::engine) fn datagrams(self) -> bool {
        self.0 & Self::DATAGRAM != 0
    }

    pub(in crate::engine) fn process(self) -> bool {
        self.0 & Self::PROCESS != 0
    }
}

#[derive(Default)]
pub(in crate::engine) struct ProviderUsage {
    pub names: HashSet<Box<str>>,
    cached: AtomicUsize,
}

#[derive(Default)]
pub(super) struct Revision(AtomicUsize);

impl Revision {
    pub(super) fn changed(&self) {
        self.0.fetch_add(Observations::MASK + 1, Ordering::Release);
    }
}

impl ProviderUsage {
    pub(in crate::engine) fn observations(&self, manager: &RuleProviderManager) -> Observations {
        if self.names.is_empty() {
            return Observations::default();
        }
        let revision = manager.revision.0.load(Ordering::Acquire);
        let cached = self.cached.load(Ordering::Relaxed);
        if cached & !Observations::MASK == revision {
            return Observations(cached & Observations::MASK);
        }
        let providers = manager.providers.read();
        let mut flags = 0;
        for name in &self.names {
            if let Some(provider) = providers.entries.get(name.as_ref()) {
                let set = provider.set.read();
                flags |= set.index.observations.0;
                if set.index.wants_process || set.rules.wants_process {
                    flags |= Observations::PROCESS;
                }
                if flags == Observations::MASK {
                    break;
                }
            }
        }
        // A concurrent refresh advances the revision. A late store can only
        // cause a second scan, never mark an earlier result as current.
        self.cached.store(revision | flags, Ordering::Relaxed);
        Observations(flags)
    }
}
