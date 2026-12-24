//! Configuration shared by offline validation and the TLS debugging listener.
use super::InboundConfig;
use crate::engine::error::{Error, Result};
use std::collections::HashSet;
use std::net::IpAddr;

pub(crate) fn canonical_host(host: &str) -> Option<String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

pub(crate) fn allowed_hosts(inbound: &InboundConfig) -> Result<Option<HashSet<String>>> {
    let Some(value) = inbound.options.get("allowed-hosts") else {
        return Ok(None);
    };
    let entries = value
        .as_array()
        .filter(|a| (1..=1024).contains(&a.len()))
        .ok_or_else(|| {
            Error::config("MITM allowed-hosts requires 1..=1024 exact host names or IPs")
        })?;
    let mut hosts = HashSet::with_capacity(entries.len());
    for entry in entries {
        let host = entry
            .as_str()
            .and_then(canonical_host)
            .ok_or_else(|| Error::config("Invalid MITM allowed-hosts entry"))?;
        if !hosts.insert(host) {
            return Err(Error::config("Duplicate MITM allowed-hosts entry"));
        }
    }
    Ok(Some(hosts))
}
