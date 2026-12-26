//! Compile subscription port and domain selectors once, alongside the rules.
use crate::common::domain::{host_glob, host_matches, is_local_hostname};
use crate::engine::error::{Error, Result};
use ipnet::IpNet;
use nextjson::{NsonDeserialize, NsonSerialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, NsonSerialize, NsonDeserialize)]
#[njson(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SnifferSettings {
    pub enable: Option<bool>,
    pub strategy: Option<String>,
    #[njson(default, alias = "force_dns_mapping")]
    pub force_dns_mapping: bool,
    #[njson(default, alias = "override_destination")]
    pub override_destination: bool,
    #[njson(alias = "parse_pure_ip")]
    pub parse_pure_ip: Option<bool>,
    #[njson(default, alias = "skip_domain")]
    pub skip_domain: Vec<String>,
    #[njson(default, alias = "skip_src_address")]
    pub skip_src_address: Vec<String>,
    #[njson(default, alias = "skip_dst_address")]
    pub skip_dst_address: Vec<String>,
    #[njson(default, alias = "force_domain")]
    pub force_domain: Vec<String>,
    pub sniff: Option<SniffProtocols>,
}

#[derive(Debug, Clone, Default, NsonSerialize, NsonDeserialize)]
#[njson(deny_unknown_fields)]
pub struct SniffProtocols {
    #[njson(rename = "HTTP", alias = "http")]
    pub http: Option<SniffProtocol>,
    #[njson(rename = "TLS", alias = "tls")]
    pub tls: Option<SniffProtocol>,
    #[njson(rename = "QUIC", alias = "quic")]
    pub quic: Option<SniffProtocol>,
}

#[derive(Debug, Clone, Default, NsonSerialize, NsonDeserialize)]
#[njson(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SniffProtocol {
    pub ports: Option<Vec<String>>,
    #[njson(alias = "override_destination")]
    pub override_destination: Option<bool>,
}

#[derive(Default)]
struct Ports {
    ranges: Vec<(u16, u16)>,
    replace: bool,
}

impl Ports {
    fn new(config: Option<&SniffProtocol>, defaults: &[(u16, u16)], replace: bool) -> Result<Self> {
        let Some(config) = config else {
            return Ok(Self::default());
        };
        let ranges = if let Some(values) = &config.ports {
            if values.len() > 256
                || values.iter().any(|s| {
                    s.len() > 64
                        || !s
                            .bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b',' | b' '))
                })
            {
                return Err(Error::config("invalid sniffer port list"));
            }
            let list = crate::engine::ruleset::parse_port_ranges(values)?;
            if list.len() > 256 || list.iter().any(|&(lo, hi)| lo == 0 || lo > hi) {
                return Err(Error::config("invalid sniffer port range"));
            }
            list
        } else {
            defaults.to_vec()
        };
        Ok(Self {
            ranges,
            replace: config.override_destination.unwrap_or(replace),
        })
    }
    fn at(&self, port: u16) -> Option<bool> {
        self.ranges
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&port))
            .then_some(self.replace)
    }
}

#[derive(Default)]
pub(crate) struct Policy {
    enabled: Option<bool>,
    http: Ports,
    tls: Ports,
    quic: Ports,
    force_mapping: bool,
    pure: bool,
    skip: Vec<String>,
    force: Vec<String>,
    sources: Vec<IpNet>,
    destinations: Vec<IpNet>,
}

fn networks(entries: &[String], field: &str) -> Result<Vec<IpNet>> {
    if entries.len() > 256 {
        return Err(Error::config(format!(
            "too many entries in sniffer.{field}"
        )));
    }
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let raw = entry.trim();
            raw.parse::<IpNet>()
                .or_else(|_| raw.parse::<IpAddr>().map(IpNet::from))
                .map(|net| net.trunc())
                .map_err(|_| Error::config(format!("sniffer.{field}[{i}] requires an IP or CIDR")))
        })
        .collect()
}

fn patterns(names: &[String]) -> Result<Vec<String>> {
    if names.len() > 256 {
        return Err(Error::config("too many sniffer domains"));
    }
    let mut compiled = Vec::new();
    for name in names {
        if let Some(suffix) = name.strip_prefix("+.").or_else(|| name.strip_prefix('.')) {
            compiled.push(host_glob(suffix).map_err(Error::config)?);
            compiled.push(host_glob(&format!("*.{suffix}")).map_err(Error::config)?);
        } else {
            compiled.push(host_glob(name).map_err(Error::config)?);
        }
    }
    Ok(compiled)
}

impl SnifferSettings {
    pub(crate) fn compile(&self) -> Result<Policy> {
        let enabled = match self.strategy.as_deref() {
            None => Some(self.enable.unwrap_or(true)),
            Some(_) if self.enable.is_some() => {
                return Err(Error::config("choose sniffer.strategy or enable"));
            }
            Some("auto") => None,
            Some("on" | "enabled") => Some(true),
            Some("off" | "disabled") => Some(false),
            _ => return Err(Error::config("invalid sniffer.strategy")),
        };
        let default = SniffProtocol::default();
        let all = SniffProtocols {
            http: Some(default.clone()),
            tls: Some(default.clone()),
            quic: Some(default),
        };
        let p = self.sniff.as_ref().unwrap_or(&all);
        let replace = self.override_destination;
        Ok(Policy {
            enabled,
            http: Ports::new(p.http.as_ref(), &[(80, 80), (8080, 8880)], replace)?,
            tls: Ports::new(p.tls.as_ref(), &[(443, 443), (8443, 8443)], replace)?,
            quic: Ports::new(p.quic.as_ref(), &[(443, 443), (8443, 8443)], replace)?,
            force_mapping: self.force_dns_mapping,
            pure: self.parse_pure_ip.unwrap_or(true),
            skip: patterns(&self.skip_domain)?,
            force: patterns(&self.force_domain)?,
            sources: networks(&self.skip_src_address, "skip-src-address")?,
            destinations: networks(&self.skip_dst_address, "skip-dst-address")?,
        })
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Selection {
    pub http: Option<bool>,
    pub tls: Option<bool>,
    pub quic: Option<bool>,
}

impl Selection {
    pub fn tcp(self) -> bool {
        self.http.is_some() || self.tls.is_some()
    }
    pub fn intersect(self, current: Self) -> Self {
        let both = |old: Option<bool>, new| old.zip(new).map(|(a, b)| a && b);
        Self {
            http: both(self.http, current.http),
            tls: both(self.tls, current.tls),
            quic: both(self.quic, current.quic),
        }
    }
}

impl Policy {
    pub(crate) fn allows_recovery(&self, port: u16, observed: Option<(&str, bool)>) -> bool {
        let enabled = self.select(port, None, true, true);
        match observed {
            None => enabled.tcp(),
            Some((name, tls)) => {
                !self.skip(name)
                    && if tls {
                        enabled.tls.is_some()
                    } else {
                        enabled.http.is_some()
                    }
            }
        }
    }

    pub fn excludes(&self, source: IpAddr, destination: Option<IpAddr>) -> bool {
        let matches = |nets: &[IpNet], ip: IpAddr| {
            let canonical = ip.to_canonical();
            nets.iter()
                .any(|net| net.contains(&canonical) || (canonical != ip && net.contains(&ip)))
        };
        matches(&self.sources, source)
            || destination.is_some_and(|ip| matches(&self.destinations, ip))
    }

    pub fn skip(&self, host: &str) -> bool {
        is_local_hostname(host)
            || (!self.skip.is_empty() && {
                let name = host.trim_end_matches('.').to_ascii_lowercase();
                self.skip.iter().any(|p| host_matches(p, &name))
            })
    }
    pub fn select(
        &self,
        port: u16,
        host: Option<&str>,
        mapped: bool,
        automatic: bool,
    ) -> Selection {
        if self.enabled == Some(false) || host.is_some_and(|s| self.skip(s)) {
            return Selection::default();
        }
        let forced = host.is_some_and(|name| {
            !self.force.is_empty() && {
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                self.force.iter().any(|p| host_matches(p, &name))
            }
        });
        if !(forced || mapped && self.force_mapping || self.enabled.unwrap_or(automatic))
            || (host.is_none() && !mapped && !self.pure)
        {
            return Selection::default();
        }
        if host.is_some() && !forced && !(mapped && self.force_mapping) && !automatic {
            return Selection::default();
        }
        let replace = host.is_none() || forced || mapped && self.force_mapping;
        let at = |p: &Ports| p.at(port).map(|yes| yes && replace);
        Selection {
            http: at(&self.http),
            tls: at(&self.tls),
            quic: at(&self.quic),
        }
    }
    pub fn udp(&self) -> bool {
        self.enabled != Some(false) && !self.quic.ranges.is_empty()
    }
}
