//! Configuration shared by offline validation and the TLS debugging listener.
use super::{AuthenticationConfig, InboundConfig, InboundType};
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

/// Some legacy HTTP origins have embedded underscores in their leftmost
/// label. Keep this exception local to explicitly bound HTTPS origins. DNS
/// service names, wildcard selectors and system proxy rules stay separate.
pub(crate) fn tls_host(host: &str) -> Option<String> {
    if !host.contains('_') {
        return canonical_host(host);
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let (label, suffix) = host.split_once('.')?;
    if host.len() > 253
        || label.len() > 63
        || !label.contains('_')
        || !label.split('_').all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || suffix.ends_with('.')
        || suffix.contains(':')
        || !suffix
            .rsplit('.')
            .next()?
            .bytes()
            .any(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    canonical_host(suffix)?;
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
            .and_then(if inbound.inbound_type == InboundType::Mitm {
                tls_host
            } else {
                canonical_host
            })
            .ok_or_else(|| Error::config("Invalid MITM allowed-hosts entry"))?;
        if !hosts.insert(host) {
            return Err(Error::config("Duplicate MITM allowed-hosts entry"));
        }
    }
    Ok(Some(hosts))
}

/// A bridge can borrow the authority of a named inspection listener only
/// inside this listener set. Neither the SOCKS wire nor a module picks a CA.
pub(crate) fn validate_tun_links(inbounds: &[InboundConfig]) -> Result<()> {
    for inbound in inbounds {
        let Some(tag) = inbound.options.get("tun-mitm") else {
            continue;
        };
        if !cfg!(feature = "tls-mitm")
            || !matches!(
                inbound.inbound_type,
                InboundType::Mixed | InboundType::Socks5
            )
            || !inbounds.iter().any(|candidate| {
                candidate.inbound_type == InboundType::Mitm
                    && Some(candidate.tag.as_str()) == tag.as_str()
            })
        {
            return Err(Error::config(
                "tun-mitm requires a SOCKS5 or mixed bridge and an existing MITM listener tag",
            ));
        }
    }
    Ok(())
}

/// Ordinary proxy listeners may relay without inspection. Apply the same
/// access requirements as the inspection listener before enabling a binding.
pub(crate) fn inspection_hosts(
    inbound: &InboundConfig,
    authentication: Option<&[AuthenticationConfig]>,
) -> Result<Option<HashSet<String>>> {
    let hosts = allowed_hosts(inbound)?;
    if !inbound
        .listen
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        && (hosts.is_none()
            || authentication.is_none_or(|auth| {
                auth.is_empty()
                    || auth
                        .iter()
                        .any(|cred| cred.username.trim().is_empty() || cred.password.is_empty())
            }))
    {
        return Err(Error::config(
            "Non-loopback MITM requires authentication and allowed-hosts",
        ));
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_tls_authority_never_accepts_service_labels_or_wildcards() {
        assert_eq!(
            tls_host("API_DQ.Example.org.").as_deref(),
            Some("api_dq.example.org")
        );
        assert!(canonical_host("api_dq.example.org").is_none());
        for name in [
            "_service.example.org",
            "a_.example.org",
            "a__b.example.org",
            "a.b_c.example.org",
            "a_b.example..",
            "a_b.0.0.1",
            "a_b.[::1]",
            "a_b.*.org",
            "a_b.example:443",
            "a_b.example.org@other.test",
            "a_b",
            "a_b.example.org\n",
        ] {
            assert!(tls_host(name).is_none(), "{name}");
        }
    }

    #[test]
    fn ordinary_listener_inspection_requires_both_controls_outside_loopback() {
        let user = AuthenticationConfig {
            username: "test".into(),
            password: "secret".into(),
        };
        for inbound_type in [InboundType::Http, InboundType::Mixed, InboundType::Socks5] {
            for address in ["0.0.0.0", "::", "192.0.2.1", "localhost"] {
                let mut listener = InboundConfig {
                    inbound_type,
                    tag: "test".into(),
                    listen: address.into(),
                    port: 12345,
                    options: Default::default(),
                };
                let credentials = Some(std::slice::from_ref(&user));
                assert!(inspection_hosts(&listener, credentials).is_err());
                listener
                    .options
                    .insert("allowed-hosts".into(), nextjson::json!(["EXAMPLE.org."]));
                assert!(inspection_hosts(&listener, None).is_err());
                assert!(inspection_hosts(&listener, Some(&[])).is_err());
                let empty = AuthenticationConfig {
                    password: String::new(),
                    ..user.clone()
                };
                assert!(inspection_hosts(&listener, Some(&[user.clone(), empty])).is_err());
                let allowed = inspection_hosts(&listener, credentials).unwrap().unwrap();
                assert_eq!(allowed, HashSet::from(["example.org".to_owned()]));
            }
        }
    }
}
