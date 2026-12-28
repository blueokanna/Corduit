//! Ordered lookups for destination CIDR rules that cannot initiate DNS.

use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::BitAnd;

pub(super) struct PrefixIndex {
    v4: Vec<Prefix<u32>>,
    v6: Vec<Prefix<u128>>,
}

struct Prefix<T> {
    mask: T,
    entries: Vec<(T, usize)>,
}

impl FromIterator<(IpNet, usize)> for PrefixIndex {
    fn from_iter<I: IntoIterator<Item = (IpNet, usize)>>(networks: I) -> Self {
        let mut v4: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut v6: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (network, position) in networks {
            match network {
                IpNet::V4(network) => v4
                    .entry(network.netmask().to_bits())
                    .or_default()
                    .push((network.network().to_bits(), position)),
                IpNet::V6(network) => v6
                    .entry(network.netmask().to_bits())
                    .or_default()
                    .push((network.network().to_bits(), position)),
            }
        }
        Self {
            v4: sorted_prefixes(v4),
            v6: sorted_prefixes(v6),
        }
    }
}

fn sorted_prefixes<T: Ord>(groups: BTreeMap<T, Vec<(T, usize)>>) -> Vec<Prefix<T>> {
    groups
        .into_iter()
        .map(|(mask, mut entries)| {
            entries.sort_unstable();
            Prefix { mask, entries }
        })
        .collect()
}

impl PrefixIndex {
    pub(super) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub(super) fn first(&self, address: IpAddr, start: usize) -> Option<usize> {
        match address {
            IpAddr::V4(address) => first(&self.v4, address.to_bits(), start),
            IpAddr::V6(address) => first(&self.v6, address.to_bits(), start),
        }
    }
}

fn first<T: Copy + Ord + BitAnd<Output = T>>(
    prefixes: &[Prefix<T>],
    address: T,
    start: usize,
) -> Option<usize> {
    let mut best = None;
    for prefix in prefixes {
        let network = address & prefix.mask;
        let slot = prefix
            .entries
            .partition_point(|entry| *entry < (network, start));
        if let Some(&(key, position)) = prefix.entries.get(slot)
            && key == network
        {
            if position == start {
                return Some(position);
            }
            best = Some(best.map_or(position, |best: usize| best.min(position)));
        }
    }
    best
}
