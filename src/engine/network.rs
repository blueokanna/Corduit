//! Network policy shared by one manager, its routes and outbound workers.

use super::Config;
use crate::common::socket::{DialContext, DialSettings, HostResolver};
use crate::dns::engine_resolver::{self, EngineResolver, PolicyLookup, ResolverRegistration};
use parking_lot::RwLock;
use std::sync::Arc;

#[cfg(feature = "quic")]
mod quic;

pub(super) fn dns_dial(
    manager: &Arc<super::outbound::OutboundManager>,
    router: &Arc<super::routing::Router>,
) -> engine_resolver::proxied::DnsDial {
    use super::outbound::OutboundProxy;
    use engine_resolver::proxied::{Channel, Connector, DnsRoute};
    use std::collections::HashMap;
    use std::io;
    use std::sync::Weak;

    // Reuse the connector identity only while the selected leaf is the same
    // object. Provider replacements can keep the tag and change the endpoint.
    // Weak ownership avoids a cycle through the leaf's live DialContext.
    struct Binding {
        address: std::net::SocketAddr,
        proxy: Weak<dyn OutboundProxy>,
        dial: Connector,
    }
    let selected = parking_lot::Mutex::new(HashMap::<usize, Binding>::new());
    let manager = Arc::downgrade(manager);
    let router = Arc::downgrade(router);
    Arc::new(move |destination| {
        let manager = manager
            .upgrade()
            .ok_or_else(|| io::Error::other("DNS outbound manager retired"))?;
        let index = destination.index;
        let address = destination.address;
        let proxy_only = destination.group.is_some();
        let proxy = match destination.group {
            Some(group) => manager.get_proxy(group),
            None if destination.direct => manager
                .get_proxy("DIRECT")
                .filter(|p| p.as_direct().is_some()),
            None => {
                let tag = router
                    .upgrade()
                    .ok_or_else(|| io::Error::other("DNS router retired"))?
                    .route_dns(address, destination.domain, destination.protocol)?;
                manager.get_proxy(&tag)
            }
        };
        let proxy = proxy.ok_or_else(|| io::Error::other("DNS outbound unavailable"))?;
        #[cfg(feature = "quic")]
        let udp = matches!(
            destination.protocol,
            crate::dns::UpstreamProtocol::Quic | crate::dns::UpstreamProtocol::Http3
        );
        let leaf = match proxy.as_group() {
            #[cfg(feature = "quic")]
            Some(group) if udp => Some(
                group
                    .udp_leaf(&super::target::TargetAddr::Ip(address))
                    .map_err(io::Error::other)?,
            ),
            Some(group) => group.fixed_member().map_err(io::Error::other)?,
            None if destination.group.is_none() => Some(proxy.clone()),
            None => return Err(io::Error::other("DNS proxy group required")),
        };
        if leaf.as_ref().is_some_and(|leaf| leaf.is_reject()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if proxy_only && leaf.as_ref().is_some_and(|leaf| leaf.as_direct().is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Explicit DNS proxy group selected DIRECT",
            ));
        }
        let node = Arc::downgrade(leaf.as_ref().unwrap_or(&proxy));
        let mut current = selected.lock();
        if leaf.is_some()
            && let Some(old) = current.get(&index)
            && old.address == address
            && old.proxy.ptr_eq(&node)
        {
            return Ok(DnsRoute::Pinned(old.dial.clone()));
        }
        let weak = node.clone();
        #[cfg(feature = "quic")]
        let tracker = manager.connection_tracker();
        let dial: Connector = Arc::new(move |address, cancel| {
            let proxy = weak
                .upgrade()
                .ok_or_else(|| io::Error::other("DNS proxy retired"))?;
            let target = super::target::TargetAddr::Ip(address);
            #[cfg(feature = "quic")]
            if udp {
                if !proxy.supports_udp() {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                let cancel = cancel.clone();
                let tunnel = crate::protocol::quic::Tunnel::new(|receive| {
                    let sink = super::outbound::UdpReplySink::with_tracker(
                        tracker.clone(),
                        move |source, packet| {
                            if matches!(source, super::target::TargetAddr::Ip(addr) if *addr == address)
                            {
                                receive(packet);
                            }
                        },
                    );
                    move |data| {
                        if cancel.is_cancelled() {
                            return Err(io::ErrorKind::Interrupted.into());
                        }
                        proxy
                            .udp_submit(&target, data, &sink)
                            .map_err(io::Error::other)
                    }
                });
                return Ok(Channel::Datagram(Box::new(move |request| {
                    quic::exchange(address, tunnel, request)
                })));
            }
            if let Some(group) = proxy.as_group() {
                group.dial_selected_tcp(cancel, &target, proxy_only)
            } else {
                proxy
                    .tcp_dialer()
                    .ok_or_else(|| io::Error::other("Selected DNS proxy has no TCP tunnel"))?
                    .dial_tcp(cancel, &target)
            }
            .map(Channel::Stream)
            .map_err(io::Error::other)
        });
        if leaf.is_some() {
            current.insert(
                index,
                Binding {
                    address,
                    proxy: node,
                    dial: dial.clone(),
                },
            );
            Ok(DnsRoute::Pinned(dial))
        } else {
            current.remove(&index);
            Ok(DnsRoute::PerDial(dial))
        }
    })
}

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
        dial: engine_resolver::proxied::DnsDial,
    ) -> impl FnOnce() + use<> {
        let candidate = self.local.clone().map(|slot| {
            let profile = Profile::build(config);
            if let Some(resolver) = &profile.resolver {
                resolver.bind_dns_dial(dial);
            }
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

    pub(super) fn activate(
        &self,
        config: &Config,
        lookup: Option<PolicyLookup>,
        dial: engine_resolver::proxied::DnsDial,
    ) -> NetworkLease {
        if let Some(slot) = &self.local {
            let mut current = slot.write();
            let profile = current.get_or_insert_with(|| Profile::build(config));
            if let Some(resolver) = &profile.resolver {
                resolver.bind_dns_dial(dial);
            }
            if let (Some(resolver), Some(lookup)) = (&profile.resolver, lookup) {
                resolver.bind_policy(lookup);
            }
            NetworkLease::Local(slot.clone())
        } else {
            let registration =
                ResolverRegistration::install(config.dns.resolver_settings(), lookup, dial);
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
