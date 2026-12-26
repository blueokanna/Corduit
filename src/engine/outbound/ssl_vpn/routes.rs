//! Compile the gateway's split-tunnel policy once per authenticated link.
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Default, Debug)]
pub(super) struct Routes {
    include: Vec<IpNet>,
    exclude: Vec<IpNet>,
}

impl Routes {
    pub fn insert(&mut self, net: IpNet, exclude: bool) -> Option<()> {
        let list = if exclude {
            &mut self.exclude
        } else {
            &mut self.include
        };
        if list.len() >= 1024 {
            return None;
        }
        list.push(net.trunc());
        Some(())
    }

    pub fn compile(&mut self) {
        for list in [&mut self.include, &mut self.exclude] {
            if list.len() > 1 {
                *list = IpNet::aggregate(list);
                list.sort_unstable_by_key(IpNet::addr);
            }
        }
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        // Aggregation makes ranges disjoint. Only the last prefix starting
        // at or below this address can contain it, even with a default route.
        let contains = |nets: &[IpNet]| {
            let end = nets.partition_point(|net| net.addr() <= ip);
            end != 0 && nets[end - 1].contains(&ip)
        };
        !contains(&self.exclude) && (self.include.is_empty() || contains(&self.include))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_mixed_family_prefixes_keep_exclusions_and_boundaries() {
        let mut routes = Routes::default();
        for net in [
            "fd21::/64",
            "10.1.0.1/32",
            "10.1.0.0/24",
            "10.1.1.0/24",
            "fd21::2/128",
        ] {
            routes.insert(net.parse().unwrap(), false).unwrap();
        }
        for net in ["10.1.0.16/28", "fd21::1/128", "10.1.0.19/32"] {
            routes.insert(net.parse().unwrap(), true).unwrap();
        }
        routes.compile();
        for (ip, allowed) in [
            ("10.1.0.15", true),
            ("10.1.0.16", false),
            ("10.1.0.31", false),
            ("10.1.0.32", true),
            ("10.1.1.255", true),
            ("10.1.2.0", false),
            ("fd21::1", false),
            ("fd21::2", true),
            ("fd21::3", true),
            ("fd22::1", false),
        ] {
            assert_eq!(routes.allows(ip.parse().unwrap()), allowed, "{ip}");
        }
    }
}
