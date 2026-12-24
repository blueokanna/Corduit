//! Network policy shared by one manager, its routes and outbound workers.

use super::Config;
use crate::common::socket::{DialContext, DialSettings, HostResolver};
use crate::dns::engine_resolver::{self, EngineResolver, PolicyLookup, ResolverRegistration};
use parking_lot::RwLock;
use std::sync::Arc;

pub(super) struct Profile {
    resolver: Option<Arc<EngineResolver>>,
    concurrent: bool,
}

impl Profile {
    fn build(config: &Config) -> Self {
        Self {
            resolver: EngineResolver::from_settings(config.dns.resolver_settings()).map(Arc::new),
            concurrent: config.general.tcp_concurrent,
        }
    }

    fn settings(&self) -> DialSettings {
        DialSettings {
            resolver: self.resolver.clone().map(|r| r as Arc<dyn HostResolver>),
            tcp_concurrent: self.concurrent,
        }
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Some(resolver) = &self.resolver {
            resolver.retire_writers();
        }
    }
}

/// Only the process API uses the default variant. An empty local slot means
/// the owner stopped, so retained proxies cannot fall through to another DNS.
#[derive(Clone, Default)]
pub(crate) struct InstanceNetwork {
    local: Option<Arc<RwLock<Option<Profile>>>>,
}

impl InstanceNetwork {
    pub(super) fn isolated(config: &Config) -> Self {
        Self {
            local: Some(Arc::new(RwLock::new(Some(Profile::build(config))))),
        }
    }

    pub(super) fn dial_context(&self) -> DialContext {
        let Some(slot) = self.local.clone() else {
            return DialContext::process_default();
        };
        DialContext::live(move || slot.read().as_ref().map(Profile::settings))
    }

    pub(super) fn resolver(&self) -> Option<Arc<EngineResolver>> {
        match &self.local {
            Some(slot) => slot.read().as_ref()?.resolver.clone(),
            None => engine_resolver::resolver(),
        }
    }

    /// Build the candidate before the listener transaction. A failed bind drops
    /// the unused candidate without touching the active resolver or its cache.
    pub(super) fn prepare_reload(
        &self,
        config: &Config,
        lookup: Option<PolicyLookup>,
    ) -> impl FnOnce() + use<> {
        let candidate = self.local.clone().map(|slot| {
            let profile = Profile::build(config);
            if let (Some(resolver), Some(lookup)) = (&profile.resolver, lookup) {
                resolver.bind_policy(lookup);
            }
            (slot, profile)
        });
        move || {
            if let Some((slot, profile)) = candidate {
                let mut current = slot.write();
                if current.is_some() {
                    // Flush the old writer before the replacement can read its snapshot.
                    *current = Some(profile);
                }
            }
        }
    }

    pub(super) fn activate(&self, config: &Config, lookup: Option<PolicyLookup>) -> NetworkLease {
        if let Some(slot) = &self.local {
            let mut current = slot.write();
            let profile = current.get_or_insert_with(|| Profile::build(config));
            if let (Some(resolver), Some(lookup)) = (&profile.resolver, lookup) {
                resolver.bind_policy(lookup);
            }
            NetworkLease::Local(slot.clone())
        } else {
            let registration =
                ResolverRegistration::install(config.dns.resolver_settings(), lookup);
            crate::common::socket::set_tcp_concurrent(config.general.tcp_concurrent);
            NetworkLease::Process {
                _registration: registration,
            }
        }
    }
}

pub(super) enum NetworkLease {
    Local(Arc<RwLock<Option<Profile>>>),
    Process { _registration: ResolverRegistration },
}

impl Drop for NetworkLease {
    fn drop(&mut self) {
        if let Self::Local(slot) = self {
            let previous = slot.write().take();
            drop(previous);
        }
    }
}
