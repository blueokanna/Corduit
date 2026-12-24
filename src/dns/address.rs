//! Select one route for an address lookup and keep it across both families.

use super::{AddressAnswer, EngineResolver, Plan, Selection, query, retryable_dns_error};
use crate::common::socket::dispatch_lookup;
use recurse_x::{Name, Resolver, RrType};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, mpsc};

#[derive(Clone)]
pub(super) struct RoutedQuery {
    name: Name,
    pub(super) resolver: Arc<Resolver>,
    filter: AddressFilter,
}

#[derive(Clone)]
enum AddressFilter {
    None,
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
        let (primary, separate) = self.live().ok_or_else(|| self.no_resolver(&name))?;
        let dns = &primary.config().dns;
        if selection != Selection::Default {
            let resolver = self.dispatch.resolver(selection, &primary)?;
            return Ok(RoutedQuery::direct(name, resolver));
        }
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
                return Ok(RoutedQuery::direct(name, primary));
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
            name,
            resolver,
            filter,
        })
    }
}

impl RoutedQuery {
    pub(super) fn direct(name: Name, resolver: Arc<Resolver>) -> Self {
        Self {
            name,
            resolver,
            filter: AddressFilter::None,
        }
    }

    pub(super) fn family(&self, rr_type: RrType) -> io::Result<AddressAnswer> {
        let first = query(&self.resolver, &self.name, rr_type);
        let (policy, answer) = match &self.filter {
            AddressFilter::None => return first,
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
                (&plan.suspect, query(fallback, &self.name, rr_type)?)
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

    pub(super) fn both(self) -> io::Result<(Vec<IpAddr>, Vec<IpAddr>)> {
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

fn unavailable(name: &Name) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("fallback is unavailable for '{name}'"),
    )
}
