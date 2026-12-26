//! System proxy exceptions select how the host captures a request. They must
//! never become DIRECT rules or remove destinations from the tunnel routes.
use super::{NsonSerialize, Result, invalid};
use crate::common::domain::{host_glob, host_matches};
use crate::engine::config::inspection::canonical_host;
use ipnet::IpNet;
use std::net::IpAddr;

const LIMIT: usize = 256;

#[derive(Default, Debug, NsonSerialize)]
pub struct SystemProxyEdits {
    pub prepend: Vec<String>,
    pub append: Vec<String>,
}

/// Compiled first-match policy. Evaluate the host from the original URL,
/// without resolving it or passing in a DNS result.
pub struct SystemProxyExceptions {
    entries: Vec<String>,
    selectors: Vec<Selector>,
}

enum Selector {
    Network(IpNet),
    Address(IpAddr),
    Ip,
    V4,
    V6,
    Simple,
    Glob(String),
}

impl Selector {
    fn parse(raw: &str) -> Option<Self> {
        let value = raw.strip_prefix('-').unwrap_or(raw);
        if value.len() > 254 {
            return None;
        }
        Some(match value {
            "<ip-address>" => Self::Ip,
            "<ipv4-address>" => Self::V4,
            "<ipv6-address>" => Self::V6,
            "<simple-hostname>" => Self::Simple,
            _ if value.contains('/') => Self::Network(value.parse().ok()?),
            _ => match value.parse() {
                Ok(ip) => Self::Address(ip),
                Err(_) => Self::Glob(host_glob(value).ok()?),
            },
        })
    }

    fn matches(&self, host: &str, ip: Option<IpAddr>) -> bool {
        match self {
            Self::Network(net) => ip.is_some_and(|addr| net.contains(&addr)),
            Self::Address(addr) => ip == Some(*addr),
            Self::Ip => ip.is_some(),
            Self::V4 => matches!(ip, Some(IpAddr::V4(_))),
            Self::V6 => matches!(ip, Some(IpAddr::V6(_))),
            Self::Simple => ip.is_none() && !host.contains('.'),
            Self::Glob(pattern) => host_matches(pattern, host),
        }
    }
}

impl SystemProxyEdits {
    pub const MAX_ENTRIES: usize = LIMIT;

    pub(super) fn push(&mut self, value: &str, path: &str) -> Result<()> {
        let entries = value
            .strip_prefix("%INSERT%")
            .or_else(|| value.strip_prefix("%APPEND%"))
            .ok_or_else(|| invalid(path, "skip-proxy requires %APPEND% or %INSERT%"))?;
        let mut batch = Vec::new();
        for raw in entries.split(',').map(str::trim) {
            if self.prepend.len() + self.append.len() + batch.len() >= LIMIT
                || Selector::parse(raw).is_none()
            {
                return Err(invalid(
                    path,
                    "invalid or excessive system proxy exceptions",
                ));
            }
            batch.push(raw.to_owned());
        }
        if value.starts_with("%INSERT%") {
            self.prepend.splice(..0, batch);
        } else {
            self.append.extend(batch);
        }
        Ok(())
    }

    pub fn compile(&self, base: &[String]) -> Result<SystemProxyExceptions> {
        let mut entries = Vec::new();
        let mut selectors = Vec::new();
        for raw in self.prepend.iter().chain(base).chain(&self.append) {
            if entries.len() >= LIMIT {
                return Err(invalid("skip-proxy", "too many system proxy exceptions"));
            }
            let selector = Selector::parse(raw)
                .ok_or_else(|| invalid("skip-proxy", "invalid system proxy exception"))?;
            entries.push(raw.clone());
            selectors.push(selector);
        }
        Ok(SystemProxyExceptions { entries, selectors })
    }
}

impl SystemProxyExceptions {
    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    pub fn bypass(&self, host: &str) -> Result<bool> {
        let host = canonical_host(host)
            .ok_or_else(|| invalid("skip-proxy", "expected a hostname or IP without a port"))?;
        let ip = host.parse().ok();
        Ok(self
            .selectors
            .iter()
            .zip(&self.entries)
            .find(|(s, _)| s.matches(&host, ip))
            .is_some_and(|(_, entry)| !entry.starts_with('-')))
    }
}
