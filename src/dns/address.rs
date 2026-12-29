//! Select one route for an address lookup and keep it across both families.

use super::{AddressAnswer, EngineResolver, Plan, Selection, query, retryable_dns_error};
use crate::common::socket::dispatch_lookup;
use courierust::courierust_net::outbound::generation;
use recurse_x::{Name, Resolver, RrType};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, mpsc};
use std::time::Instant;

#[derive(Clone)]
pub(super) struct RoutedQuery {
    network: u64,
    name: Name,
    pub(super) resolver: Arc<Resolver>,
    // A dedicated direct or proxy resolver does not own the general alias
    // table. Carry its owner through the lookup only when a name was changed.
    alias_owner: Option<Arc<Plan>>,
    filter: AddressFilter,
}

#[derive(Clone)]
enum AddressFilter {
    None,
    Proxied(
        Arc<super::proxied::ProxiedDns>,
        super::proxied::Caches,
        std::ops::Range<usize>,
    ),
    Final(Arc<Plan>),
    Country {
        plan: Arc<Plan>,
        retry: Option<Arc<Resolver>>,
    },
}

impl EngineResolver {
    pub(super) fn routed_query(&self, name: Name) -> io::Result<RoutedQuery> {
        let selection = self.select(&name)?;
        self.selected_query(name, selection)
    }

    pub(super) fn selected_query(
        &self,
        name: Name,
        selection: Selection,
    ) -> io::Result<RoutedQuery> {
        let network = generation();
        if let Some(dns) = &self.dispatch.proxied
            && let Some(range) = dns.range(selection)
        {
            let (resolver, cache) = self
                .with_live(|live, primary| {
                    (
                        primary.clone(),
                        live.proxied.get_or_init(|| dns.caches()).clone(),
                    )
                })
                .ok_or_else(|| self.no_resolver(&name))?;
            return Ok(RoutedQuery {
                alias_owner: None,
                network,
                name,
                resolver,
                filter: AddressFilter::Proxied(dns.clone(), cache, range),
            });
        }
        if selection != Selection::Default {
            if self.dispatch.is_empty_answer(selection) {
                return Err(super::NegativeDnsAnswer::NoData.into_error());
            }
            let resolver = self
                .with_live(|live, primary| self.dispatch.resolver(selection, primary, &live.groups))
                .ok_or_else(|| self.no_resolver(&name))??;
            return Ok(RoutedQuery::direct(name, resolver, network));
        }
        let (primary, separate) = self.live().ok_or_else(|| self.no_resolver(&name))?;
        let dns = &primary.config().dns;
        let (resolver, filter) =
            if !self.plan.fallback.is_empty() && dns.fallback.forces_fallback(&name) {
                let resolver = match separate {
                    Some(resolver) => resolver,
                    None if dns.upstreams.has_fallback() => primary,
                    None => return Err(unavailable(&name)),
                };
                (resolver, AddressFilter::Final(Arc::clone(&self.plan)))
            } else if dns.upstreams.default.is_empty() {
                // An empty default would switch RecurseX to root recursion.
                return Err(self.no_resolver(&name));
            } else if self.plan.fallback.is_empty() {
                return Ok(RoutedQuery::direct(name, primary, network));
            } else if self.plan.country.is_some() {
                (
                    primary,
                    AddressFilter::Country {
                        plan: Arc::clone(&self.plan),
                        retry: separate,
                    },
                )
            } else {
                (primary, AddressFilter::Final(Arc::clone(&self.plan)))
            };
        Ok(RoutedQuery {
            alias_owner: None,
            network,
            name,
            resolver,
            filter,
        })
    }
}

impl RoutedQuery {
    pub(super) fn direct(name: Name, resolver: Arc<Resolver>, network: u64) -> Self {
        Self {
            alias_owner: None,
            network,
            name,
            resolver,
            filter: AddressFilter::None,
        }
    }

    pub(super) fn with_alias_owner(mut self, owner: Option<Arc<Plan>>) -> Self {
        self.alias_owner = owner;
        self
    }

    pub(super) fn answer(
        &self,
        request: &recurse_x::Message,
        deadline: Option<Instant>,
    ) -> recurse_x::Message {
        if self
            .check_network()
            .and_then(|()| check_deadline(deadline))
            .is_err()
        {
            return request.error_response(recurse_x::Rcode::SERVFAIL);
        }
        match &self.filter {
            AddressFilter::Proxied(dns, cache, range) => {
                dns.answer(request, &self.resolver, cache, range.clone(), deadline)
            }
            _ => self.resolver.handle_query(request, None),
        }
    }

    pub(super) fn family(&self, rr_type: RrType) -> io::Result<AddressAnswer> {
        self.family_before(rr_type, None)
    }

    pub(super) fn family_before(
        &self,
        rr_type: RrType,
        deadline: Option<Instant>,
    ) -> io::Result<AddressAnswer> {
        // An A lookup may still be waiting for a worker when the AAAA leg
        // finishes. Never start that work on a retired route.
        self.check_network()?;
        check_deadline(deadline)?;
        let result = self.lookup(rr_type, deadline);
        self.check_network()?;
        check_deadline(deadline)?;
        result
    }

    fn check_network(&self) -> io::Result<()> {
        if generation() != self.network {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DNS route retired",
            ));
        }
        Ok(())
    }

    fn lookup(&self, rr_type: RrType, deadline: Option<Instant>) -> io::Result<AddressAnswer> {
        let aliases = self.alias_owner.as_ref().map(|plan| &plan.aliases);
        if let AddressFilter::Proxied(dns, cache, range) = &self.filter {
            let request = recurse_x::Message::query(0, self.name.clone(), rr_type, true);
            let reply =
                dns.resolve_before(&request, &self.resolver, cache, range.clone(), deadline)?;
            let mut result = super::address_result(&self.name, &reply.data, aliases)?;
            result.ttl = result.ttl.min(reply.ttl);
            return Ok(result);
        }
        let first = query(&self.resolver, &self.name, rr_type, aliases);
        let (policy, answer) = match &self.filter {
            AddressFilter::None | AddressFilter::Proxied(..) => return first,
            AddressFilter::Final(plan) => (&plan.suspect, first?),
            AddressFilter::Country { plan, retry } => {
                match first {
                    Ok(answer)
                        if !plan
                            .suspect
                            .rejects_primary(&answer.addresses, plan.country.as_ref()) =>
                    {
                        return Ok(answer);
                    }
                    Err(error) if retry.is_none() || !retryable_dns_error(&error) => {
                        return Err(error);
                    }
                    _ => {}
                }
                let fallback = retry.as_ref().ok_or_else(|| unavailable(&self.name))?;
                self.check_network()?;
                check_deadline(deadline)?;
                (
                    &plan.suspect,
                    query(fallback, &self.name, rr_type, aliases)?,
                )
            }
        };
        // RecurseX filters primary answers. Final answers still have to pass
        // the address exclusions, including when served from cache.
        if policy.rejects_addresses(&answer.addresses) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rejected DNS addresses for '{}'", self.name),
            ));
        }
        Ok(answer)
    }

    pub(super) fn addresses(self, ipv6: bool) -> io::Result<(Vec<IpAddr>, Vec<IpAddr>)> {
        if !ipv6 {
            return Ok((self.family(RrType::A)?.addresses, Vec::new()));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let a = self.clone();
        let (v4, v6) = if dispatch_lookup(move || {
            let _ = tx.send(a.family(RrType::A));
        })
        .is_ok()
        {
            let v6 = self.family(RrType::AAAA);
            let v4 = rx
                .recv()
                .unwrap_or_else(|_| Err(io::Error::other("A lookup thread panicked")));
            (v4, v6)
        } else {
            (self.family(RrType::A), self.family(RrType::AAAA))
        };
        match (v4, v6) {
            (Ok(a), Ok(aaaa)) => Ok((a.addresses, aaaa.addresses)),
            (Ok(a), Err(_)) => Ok((a.addresses, Vec::new())),
            (Err(_), Ok(aaaa)) => Ok((Vec::new(), aaaa.addresses)),
            (Err(error), Err(_)) => Err(error),
        }
    }
}

fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn unavailable(name: &Name) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("fallback is unavailable for '{name}'"),
    )
}
