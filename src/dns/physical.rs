//! Physical DNS selected explicitly by a profile. Never change the process
//! resolver or consult the VPN's own system resolver to fill a missing snapshot.
use super::{Upstream, UpstreamProtocol};
use parking_lot::RwLock;
use std::net::{IpAddr, SocketAddr};

// None uses the desktop route capture. An explicitly empty mobile snapshot
// keeps the route closed until the host has identified the next physical link.
static SERVERS: RwLock<Option<Vec<SocketAddr>>> = RwLock::new(None);

pub(crate) fn parse(values: &nextjson::Value) -> Result<Vec<SocketAddr>, &'static str> {
    let entries = values
        .as_array()
        .filter(|list| list.len() <= 16)
        .ok_or("system_dns must contain at most 16 IP literals")?;
    let mut result = Vec::with_capacity(entries.len());
    for item in entries {
        let ip = item
            .as_str()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .ok_or("expected a physical DNS IP literal")?
            .to_canonical();
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
        {
            return Err("unusable physical DNS address");
        }
        let addr = SocketAddr::new(ip, 53);
        if !result.contains(&addr) {
            result.push(addr);
        }
    }
    Ok(result)
}

pub(crate) fn change(servers: Option<Vec<SocketAddr>>) {
    super::transport::NETWORK_CHANGES.rotate(|| {
        let mut current = SERVERS.write();
        *current = servers;
        courierust::courierust_net::outbound::network_changed();
    });
}

pub(super) fn servers() -> Vec<SocketAddr> {
    SERVERS.read().clone().unwrap_or_else(|| {
        super::trusted::servers()
            .into_iter()
            .filter(|s| !s.ip().to_canonical().is_loopback() && super::trusted::reachable_scope(s))
            .collect()
    })
}

pub(super) fn selected(group: &[Upstream]) -> bool {
    group
        .iter()
        .any(|s| s.protocol() == UpstreamProtocol::Physical)
}

/// Only the ordinary default group can combine explicit DNS with the
/// physical snapshot. A split route owns its complete set of addresses.
pub(crate) fn validate(group: &[String], default: bool) -> Result<(), &'static str> {
    if group.len() > 16
        || (!default && group.len() != 1)
        || group
            .iter()
            .filter(|s| s.trim() == Upstream::PHYSICAL)
            .count()
            != 1
        || group.iter().any(|s| {
            s.trim() != Upstream::PHYSICAL
                && !Upstream::parse(s)
                    .is_ok_and(|u| u.protocol() == UpstreamProtocol::Udp && u.is_literal())
        })
    {
        return Err("physical DNS requires an isolated policy or a literal UDP default group");
    }
    Ok(())
}
