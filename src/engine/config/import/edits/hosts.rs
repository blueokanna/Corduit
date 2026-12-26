//! Translate ordered Surge Host entries without making the apex of a wildcard
//! domain eligible. Keep static answers and resolver choices distinct.
use super::{DnsConfig, HashMap, ImportReport, Result, invalid, valid_domain};
use crate::common::domain::{
    HOST_GLOB, MAX_HOST_GLOBS, MAX_ORDERED_DNS, dns_glob, dns_policy_key, dns_policy_pattern,
    host_key, host_matches, ordered_dns_selector,
};
use crate::dns::{Upstream, UpstreamProtocol};
use recurse_x::pattern::DomainPattern;
use std::net::{IpAddr, SocketAddr};

struct Policy {
    position: usize,
    pattern: String,
    servers: Vec<String>,
}

/// A static response precedes all upstream selection. A new `*.base` pin
/// covers strict descendants only. Compare the fixed tail of the older glob
/// against `.base` from the right: a star can absorb any remaining prefix.
fn shadows_glob(pin: &str, pattern: &str) -> bool {
    let Some(suffix) = pin.strip_prefix("*.*") else {
        return host_matches(pattern, pin);
    };
    let mut tail = pattern.bytes().rev();
    for c in suffix.bytes().rev() {
        match tail.next() {
            Some(b'*') => return true,
            Some(b'?') if c != b'.' => (),
            Some(literal) if literal == c => (),
            _ => return false,
        }
    }
    tail.next().is_some()
}

/// Native DNS patterns match complete labels. Only the leading star may
/// consume multiple labels, and that star also matches the suffix itself.
fn shadows_native(pin: &str, pattern: &str) -> bool {
    let descendants = pin.strip_prefix("*.*.");
    let mut suffix = descendants.unwrap_or(pin).rsplit('.');
    let mut labels = pattern.rsplit('.').peekable();
    while let Some(label) = labels.next() {
        if label == "*" && labels.peek().is_none() {
            return true;
        }
        let Some(c) = suffix.next() else {
            return descendants.is_some();
        };
        if label != "*" && label != c {
            return false;
        }
    }
    descendants.is_none() && suffix.next().is_none()
}

/// Existing resolver tables can contain thousands of wildcard selectors.
/// Sort borrowed keys by DNS label from the root once, then visit only the
/// subtree below each fixed suffix and any strict ancestors pinned by `*.`.
struct PinIndex<'a> {
    pins: &'a HashMap<String, String>,
    sorted: Option<Vec<&'a str>>,
}

impl PinIndex<'_> {
    fn overlaps(&mut self, pattern: &str, check: fn(&str, &str) -> bool) -> bool {
        let suffix = match pattern.rsplit_once(['*', '?']) {
            None => pattern,
            Some((_, tail)) => tail.split_once('.').map_or("", |(_, rest)| rest),
        };
        if suffix.is_empty() || self.pins.len() < 64 {
            return self.pins.keys().any(|pin| check(pin, pattern));
        }
        // A wildcard above the fixed suffix can cover the entire subtree
        // even when its key is outside the sorted interval.
        for (i, _) in suffix.match_indices('.') {
            let ancestor = format!("*.*.{}", &suffix[i + 1..]);
            if self.pins.contains_key(&ancestor) && check(&ancestor, pattern) {
                return true;
            }
        }
        let keys = self.sorted.get_or_insert_with(|| {
            let mut keys: Vec<_> = self.pins.keys().map(String::as_str).collect();
            keys.sort_unstable_by(|a, b| a.rsplit('.').cmp(b.rsplit('.')));
            keys
        });
        let start = keys.partition_point(|key| key.rsplit('.').cmp(suffix.rsplit('.')).is_lt());
        keys[start..]
            .iter()
            .take_while(|key| {
                key.strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
            })
            .any(|key| check(key, pattern))
    }
}

#[derive(Default)]
pub(super) struct Mappings {
    pins: HashMap<String, String>,
    aliases: HashMap<String, String>,
    policies: HashMap<String, Policy>,
    ordered: bool,
    has_complex_policy: bool,
    system_dns: Vec<SocketAddr>,
    pub(super) physical_dns: bool,
    proxy_targets: Option<bool>,
    follow_outbound: Option<bool>,
    encrypted_servers: Option<Vec<String>>,
    plain_servers: Option<Vec<String>>,
    no_ipv6: bool,
    qx: QxDefaults,
    real_ip: Vec<String>,
}

#[derive(Default)]
struct QxDefaults {
    no_system: bool,
    plain: Vec<(usize, SocketAddr)>,
    encrypted: Vec<String>,
    doh: bool,
    doq: bool,
}

impl QxDefaults {
    fn push(&mut self, op: &str, value: &str, path: &str, line: usize) -> Result<()> {
        let bad = || invalid(path, "invalid Quantumult X default DNS server");
        if op.eq_ignore_ascii_case("server") {
            let server = Upstream::parse(value).map_err(|_| bad())?;
            if !server.is_literal()
                || server.protocol() != UpstreamProtocol::Udp
                || value.contains("://")
                || value.contains(['#', ',', '@', '\\'])
            {
                return Err(bad());
            }
            let endpoint = SocketAddr::new(
                server
                    .host()
                    .parse::<IpAddr>()
                    .map_err(|_| bad())?
                    .to_canonical(),
                server.port(),
            );
            if self.plain.len() >= 16
                || self.plain.iter().any(|(_, s)| s == &endpoint)
                || endpoint.ip().is_multicast()
                || endpoint.ip().is_unspecified()
                || matches!(endpoint.ip(), IpAddr::V4(v) if v.is_broadcast())
            {
                return Err(bad());
            }
            self.plain.push((line, endpoint));
            return Ok(());
        }
        let (seen, protocol) = if op.eq_ignore_ascii_case("doh-server") {
            (&mut self.doh, UpstreamProtocol::Https)
        } else if op.eq_ignore_ascii_case("doq-server") {
            (&mut self.doq, UpstreamProtocol::Quic)
        } else {
            return Err(bad());
        };
        if std::mem::replace(seen, true) {
            return Err(invalid(
                path,
                "place concurrent servers of each type on one line",
            ));
        }
        for url in resolvers(value, path)? {
            if self.encrypted.len() >= 16
                || self.encrypted.contains(&url)
                || url.contains('\\')
                || Upstream::parse(&url).map_err(|_| bad())?.protocol() != protocol
            {
                return Err(bad());
            }
            self.encrypted.push(url);
        }
        Ok(())
    }
}

impl Mappings {
    pub(super) fn len(&self) -> usize {
        self.pins.len()
            + self.aliases.len()
            + self.policies.len()
            + self.real_ip.len()
            + usize::from(self.proxy_targets.is_some())
            + usize::from(self.follow_outbound.is_some())
            + usize::from(self.encrypted_servers.is_some())
            + usize::from(self.plain_servers.is_some())
            + usize::from(self.no_ipv6)
            + self.qx.plain.len()
            + self.qx.encrypted.len()
            + usize::from(self.qx.no_system)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn general(&mut self, line: &str, path: &str) -> Result<()> {
        let Some((key, value)) = line.split_once('=') else {
            return Err(invalid(path, "expected a global setting"));
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("encrypted-dns-server")
            || key.eq_ignore_ascii_case("dns-server")
        {
            let encrypted = key.eq_ignore_ascii_case("encrypted-dns-server");
            let servers = resolvers(value, path)?;
            let mut secure = None;
            for server in &servers {
                let protocol = Upstream::parse(server)
                    .map_err(|_| invalid(path, "invalid DNS server"))?
                    .protocol();
                if (protocol == UpstreamProtocol::Udp) == encrypted
                    || secure
                        .replace(protocol.is_encrypted())
                        .is_some_and(|old| old != protocol.is_encrypted())
                {
                    return Err(invalid(path, "incompatible DNS server transport"));
                }
            }
            let slot = if encrypted {
                &mut self.encrypted_servers
            } else {
                &mut self.plain_servers
            };
            if slot.replace(servers).is_some() {
                return Err(invalid(path, "repeated DNS server list"));
            }
            return Ok(());
        }
        if key.eq_ignore_ascii_case("use-local-host-item-for-proxy")
            || key.eq_ignore_ascii_case("encrypted-dns-follow-outbound-mode")
        {
            let enabled = value
                .to_ascii_lowercase()
                .parse::<bool>()
                .map_err(|_| invalid(path, "expected true or false"))?;
            let setting = if key.eq_ignore_ascii_case("use-local-host-item-for-proxy") {
                &mut self.proxy_targets
            } else {
                &mut self.follow_outbound
            };
            if setting.replace(enabled).is_some() {
                return Err(invalid(path, "repeated global DNS setting"));
            }
            return Ok(());
        }
        if key.eq_ignore_ascii_case("dns_exclusion_list") {
            // QX excludes these names from placeholder IP assignment. A
            // profile copy preserves exclusions already selected by the host.
            return self.add_fake_ip_exclusions(value, false, path);
        }
        if !key.eq_ignore_ascii_case("always-real-ip") {
            return Err(invalid(path, "unsupported global setting"));
        }
        // Only additive positive lists commute with existing exclusions.
        // Replacing the filter or flattening a negative entry changes scope.
        let entries = value
            .strip_prefix("%APPEND%")
            .or_else(|| value.strip_prefix("%INSERT%"))
            .ok_or_else(|| invalid(path, "always-real-ip requires %APPEND% or %INSERT%"))?;
        self.add_fake_ip_exclusions(entries, value.starts_with("%INSERT%"), path)
    }

    fn add_fake_ip_exclusions(&mut self, entries: &str, prepend: bool, path: &str) -> Result<()> {
        let mut added = Vec::new();
        for entry in entries.split(',') {
            if self.real_ip.len() + added.len() >= MAX_HOST_GLOBS {
                return Err(invalid(path, "too many fake IP exclusions"));
            }
            let pattern = dns_glob(entry.trim()).map_err(|reason| invalid(path, reason))?;
            added.push(format!("{HOST_GLOB}{pattern}"));
        }
        if prepend {
            self.real_ip.splice(..0, added);
        } else {
            self.real_ip.extend(added);
        }
        Ok(())
    }

    pub(super) fn has_system_dns(&self) -> bool {
        self.physical_dns || !self.system_dns.is_empty()
    }

    pub(super) fn set_system_dns(&mut self, servers: &[SocketAddr]) -> Result<()> {
        if servers.len() > 16 {
            return Err(invalid("system_dns", "too many system DNS servers"));
        }
        for &server in servers {
            let ip = server.ip().to_canonical();
            let addr = SocketAddr::new(ip, server.port());
            if addr.port() == 0
                || ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                || matches!(server, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0 || v6.ip().is_unicast_link_local())
                || self.system_dns.contains(&addr)
            {
                return Err(invalid(
                    "system_dns",
                    "expected distinct unicast DNS endpoints",
                ));
            }
            self.system_dns.push(addr);
        }
        Ok(())
    }

    /// Return whether this source line used the host's system DNS selection.
    pub(super) fn insert(&mut self, line: &str, path: &str) -> Result<bool> {
        let Some((name, value)) = line.split_once('=') else {
            return Err(invalid(path, "expected host = IP or server:resolver"));
        };
        self.insert_mapping(name.trim(), value.trim(), path)
    }

    /// Quantumult X scoped DNS selectors share the ordered host table. A
    /// second slash separates the selector, leaving the entire DoH URI intact.
    pub(super) fn qx_dns(&mut self, line: &str, path: &str, number: usize) -> Result<bool> {
        if line.eq_ignore_ascii_case("no-system") {
            if std::mem::replace(&mut self.qx.no_system, true) {
                return Err(invalid(path, "repeated no-system"));
            }
            return Ok(false);
        }
        if line.eq_ignore_ascii_case("no-ipv6") {
            if std::mem::replace(&mut self.no_ipv6, true) {
                return Err(invalid(path, "repeated no-ipv6"));
            }
            return Ok(false);
        }
        let bad = || invalid(path, "expected a scoped Quantumult X DNS entry");
        let (op, value) = line.split_once('=').ok_or_else(bad)?;
        if !value.trim().starts_with('/') {
            self.qx.push(op.trim(), value.trim(), path, number)?;
            return Ok(false);
        }
        let (name, endpoint) = value
            .trim()
            .strip_prefix('/')
            .and_then(|s| s.split_once('/'))
            .ok_or_else(bad)?;
        let domain = name.strip_prefix("*.").unwrap_or(name);
        if !valid_domain(domain.strip_suffix('.').unwrap_or(domain))
            || endpoint.is_empty()
            || endpoint.len() > 2048
            || endpoint.contains([',', '#', '@', '\\'])
            || endpoint.contains(|c: char| c.is_control() || c.is_whitespace())
        {
            return Err(bad());
        }
        let op = op.trim();
        if op.eq_ignore_ascii_case("alias") {
            let source = host_key(name);
            let target = host_key(endpoint);
            if name.starts_with("*.")
                || !valid_domain(endpoint.strip_suffix('.').unwrap_or(endpoint))
                || self.pins.contains_key(&source)
                || self.policies.contains_key(&source)
                || self.aliases.len() >= 256
                || self.aliases.insert(source, target).is_some()
            {
                return Err(invalid(path, "invalid or repeated DNS alias"));
            }
            return Ok(false);
        }
        if op.eq_ignore_ascii_case("address") {
            let ip =
                if let Some(inner) = endpoint.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    IpAddr::V6(inner.parse().map_err(|_| bad())?)
                } else {
                    endpoint.parse::<IpAddr>().map_err(|_| bad())?
                };
            if ip.to_canonical() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
                return Err(invalid(
                    path,
                    "Quantumult X forbids mapping a domain to 127.0.0.1",
                ));
            }
            return self.insert_mapping(name, &ip.to_string(), path);
        }
        if !(op.eq_ignore_ascii_case("server") && endpoint == "system") {
            let server = Upstream::parse(endpoint).map_err(|_| bad())?;
            let valid = match server.protocol() {
                UpstreamProtocol::Udp => {
                    op.eq_ignore_ascii_case("server")
                        && server.is_literal()
                        && !endpoint.contains("://")
                }
                UpstreamProtocol::Https => op.eq_ignore_ascii_case("doh-server"),
                UpstreamProtocol::Quic => op.eq_ignore_ascii_case("doq-server"),
                _ => false,
            };
            if !valid {
                return Err(bad());
            }
        }
        self.insert_mapping(name, &format!("server:{endpoint}"), path)
    }

    // Resolve defaults after reading the complete section. A later encrypted
    // group suppresses regular DNS, regardless of the order in the source.
    pub(super) fn finish_qx(&mut self, report: &mut ImportReport) -> Result<()> {
        crate::dns::Aliases::compile(&self.aliases)
            .map_err(|reason| invalid("dns.aliases", reason))?;
        let qx = &mut self.qx;
        if qx.no_system && !report.system_dns_lines.is_empty() {
            return Err(invalid(
                "dns",
                "no-system conflicts with a system DNS selector",
            ));
        }
        if qx.plain.is_empty() && qx.encrypted.is_empty() {
            if qx.no_system {
                return Err(invalid("dns", "no-system requires a default server"));
            }
            return Ok(());
        }
        if self.plain_servers.is_some() || self.encrypted_servers.is_some() {
            return Err(invalid("dns", "conflicting default DNS settings"));
        }
        if qx.encrypted.is_empty() && !qx.no_system {
            if self.system_dns.is_empty() && !self.physical_dns {
                return Err(invalid(
                    "system_dns",
                    "regular Quantumult X servers require system_dns or no-system",
                ));
            }
            report
                .system_dns_lines
                .extend(qx.plain.iter().map(|(line, _)| *line));
            report.system_dns_lines.sort_unstable();
            for &addr in &self.system_dns {
                if !qx.plain.iter().any(|(_, s)| *s == addr) {
                    qx.plain.push((0, addr));
                }
            }
            if qx.plain.len() + usize::from(self.physical_dns) > 16 {
                return Err(invalid("dns", "too many default DNS servers"));
            }
        }
        Ok(())
    }

    fn insert_mapping(&mut self, name: &str, value: &str, path: &str) -> Result<bool> {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let servers = value.strip_prefix("server:");
        let domain = name.strip_prefix("*.").unwrap_or(&name);
        let complex = domain.contains(['*', '?']);
        if complex && servers.is_some() {
            if name.ends_with('.') {
                return Err(invalid(path, "invalid DNS pattern"));
            }
            dns_policy_pattern(&name).map_err(|reason| invalid(path, reason))?;
        } else if !valid_domain(domain) || domain.parse::<IpAddr>().is_ok() {
            return Err(invalid(
                path,
                "expected a hostname or a leading *. wildcard",
            ));
        }
        let selector = dns_policy_key(&name);
        if self.pins.contains_key(&selector)
            || self.policies.contains_key(&selector)
            || self.aliases.contains_key(&selector)
        {
            return Err(invalid(path, "repeated host"));
        }
        let mut system = false;
        // Earlier, less specific mappings must not be displaced by a later
        // entry under longest-suffix matching. Static responses also outrank
        // resolver selection, independently of pattern specificity.
        for (i, _) in domain.match_indices('.') {
            let parent = format!("*.*.{}", &domain[i + 1..]);
            if self.pins.contains_key(&parent)
                || servers.is_none() && self.policies.contains_key(&parent)
            {
                return Err(invalid(path, "conflicting ordered host mappings"));
            }
        }
        if let Some(list) = servers {
            if self.policies.len() >= MAX_ORDERED_DNS {
                return Err(invalid(path, "too many DNS policies"));
            }
            let group = if matches!(list.trim(), "system" | "syslib") {
                if !self.has_system_dns() {
                    return Err(invalid(path, "host system_dns selection required"));
                }
                system = true;
                if self.physical_dns {
                    vec![Upstream::PHYSICAL.to_owned()]
                } else {
                    self.system_dns.iter().map(ToString::to_string).collect()
                }
            } else {
                resolvers(list, path)?
            };
            for (i, _) in domain.match_indices('.') {
                if self
                    .policies
                    .get(&format!("*.*.{}", &domain[i + 1..]))
                    .is_some_and(|earlier| earlier.servers != group)
                {
                    // A broader rule precedes this child. The ordinary DNS
                    // table would pick the child, so preserve source order.
                    self.ordered = true;
                    break;
                }
            }
            self.ordered |= complex || self.policies.len() >= 128;
            self.has_complex_policy |= complex;
            self.policies.insert(
                selector,
                Policy {
                    position: self.policies.len() + 1,
                    pattern: name,
                    servers: group,
                },
            );
        } else {
            let ips = DnsConfig::host_addresses(value)
                .ok_or_else(|| invalid(path, "expected 1 to 128 IP literals"))?;
            // Exact pins have already checked their own key and every
            // parent wildcard. Only embedded globs need a further scan.
            if (self.has_complex_policy || name.starts_with("*."))
                && self
                    .policies
                    .values()
                    .any(|policy| shadows_glob(&selector, &policy.pattern))
            {
                return Err(invalid(
                    path,
                    "static host would shadow an earlier DNS policy",
                ));
            }
            self.pins.insert(
                selector,
                ips.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        Ok(system)
    }

    pub(super) fn apply(self, dns: &mut DnsConfig, report: &mut ImportReport) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        if self.qx.no_system
            && dns
                .nameserver_policy
                .values()
                .flatten()
                .any(|entry| entry.trim() == Upstream::PHYSICAL)
        {
            return Err(invalid(
                "dns",
                "no-system conflicts with a profile system DNS selector",
            ));
        }
        if dns.enable
            && let Ok(listen) = dns.listen.trim().parse::<SocketAddr>()
            && self.system_dns.iter().any(|addr| {
                addr.port() == listen.port()
                    && (listen.ip().to_canonical() == addr.ip()
                        || listen.ip().is_unspecified() && addr.ip().is_loopback())
            })
        {
            return Err(invalid(
                "system_dns",
                "system DNS points to the DNS listener",
            ));
        }
        let conflicts = |key: &str| self.pins.contains_key(key) || self.policies.contains_key(key);
        let mut last = 0;
        let mut ordered = self.ordered;
        if !dns.use_hosts && (!self.pins.is_empty() || !self.aliases.is_empty()) {
            return Err(invalid(
                "hosts",
                "module conflicts with profile DNS settings",
            ));
        }
        if !self.pins.is_empty() || !self.policies.is_empty() {
            for entry in dns.hosts.keys() {
                // The three leading subtree markers have the same DNS meaning.
                // In particular, +.*.example is the module key *.*.example.
                let key = DomainPattern::parse(entry)
                    .map_err(|_| invalid("hosts", "invalid profile host mapping"))?;
                if conflicts(&key.to_string()) {
                    return Err(invalid(
                        "hosts",
                        "module conflicts with profile host mapping",
                    ));
                }
            }
        }
        let mut pins = PinIndex {
            pins: &self.pins,
            sorted: None,
        };
        for entry in dns.nameserver_policy.keys().flat_map(|key| key.split(',')) {
            let key = match ordered_dns_selector(entry).map_err(|e| invalid("hosts", e))? {
                Some((position, pattern)) => {
                    last = last.max(usize::from(position));
                    if pins.overlaps(&pattern, shadows_glob) {
                        return Err(invalid(
                            "hosts",
                            "static host would shadow a profile DNS policy",
                        ));
                    }
                    dns_policy_key(&pattern)
                }
                None if entry.contains(':') => continue, // Live rule-set or geosite selector.
                None => {
                    let pattern = DomainPattern::parse(entry)
                        .map_err(|_| invalid("hosts", "invalid profile DNS policy"))?;
                    let key = pattern.to_string();
                    if pattern.is_wildcard() {
                        // Preserve the existing policy's precedence over later
                        // exact names and narrower subdomains from this batch.
                        ordered = true;
                        if pins.overlaps(&key, shadows_native) {
                            return Err(invalid(
                                "hosts",
                                "static host would shadow a profile DNS policy",
                            ));
                        }
                    } else if key
                        .match_indices('.')
                        .any(|(i, _)| self.pins.contains_key(&format!("*.*.{}", &key[i + 1..])))
                    {
                        return Err(invalid(
                            "hosts",
                            "static host would shadow a profile DNS policy",
                        ));
                    }
                    key
                }
            };
            if conflicts(&key) {
                return Err(invalid("hosts", "module conflicts with profile DNS policy"));
            }
        }
        drop(pins);
        report.hosts = self.pins.len();
        report.dns_aliases = self.aliases.len();
        if !self.aliases.is_empty()
            && dns
                .aliases
                .keys()
                .any(|key| self.aliases.contains_key(&host_key(key)))
        {
            return Err(invalid("dns.aliases", "alias already exists"));
        }
        dns.aliases.extend(self.aliases);
        report.dns_policies = self.policies.len();
        if self.no_ipv6 {
            dns.ipv6 = false;
            report.dns_ipv6 = Some(false);
        }
        if let Some(enabled) = self.proxy_targets {
            dns.use_local_host_item_for_proxy = enabled;
        }
        report.use_local_host_item_for_proxy = self.proxy_targets;
        report.encrypted_dns_follow_outbound_mode = self.follow_outbound;
        if let Some(enabled) = self.follow_outbound {
            dns.encrypted_dns_follow_outbound_mode = enabled;
        }
        // Keep the original URL host for DOMAIN and HOSTNAME-TYPE rules.
        // Routed transports apply static addresses at dial time.
        let pins = if dns.encrypted_dns_follow_outbound_mode {
            None
        } else {
            Some(&self.pins)
        };
        if !self.qx.encrypted.is_empty() || !self.qx.plain.is_empty() {
            if !dns.fallback.is_empty() || dns.nameservers.iter().any(|url| url.contains("#proxy="))
            {
                return Err(invalid(
                    "dns",
                    "Quantumult X DNS conflicts with explicit fallback or proxy selection",
                ));
            }
            if self.qx.encrypted.is_empty() {
                if dns
                    .nameservers
                    .iter()
                    .any(|url| Upstream::parse(url).is_ok_and(|s| s.protocol().is_encrypted()))
                {
                    return Err(invalid(
                        "dns",
                        "refusing to replace encrypted DNS with regular servers",
                    ));
                }
                dns.nameservers = self
                    .qx
                    .plain
                    .iter()
                    .map(|(_, addr)| addr.to_string())
                    .collect();
                if self.physical_dns {
                    dns.nameservers.push(Upstream::PHYSICAL.to_owned());
                }
                dns.concurrent_encrypted_dns = false;
            } else {
                dns.concurrent_encrypted_dns = self.qx.encrypted.len() > 1;
                // Direct forwarders do not consult the profile hosts table
                // during bootstrap. Pin exact active entries before publishing
                // the URL, including an existing mapping from the base profile.
                let names: std::collections::HashSet<_> = self
                    .qx
                    .encrypted
                    .iter()
                    .filter_map(|url| Upstream::parse(url).ok())
                    .filter(Upstream::needs_bootstrap)
                    .map(|s| host_key(s.host()))
                    .collect();
                let mut mapped = HashMap::new();
                if dns.use_hosts && !names.is_empty() {
                    for (name, value) in &dns.hosts {
                        let key = host_key(name);
                        if names.contains(&key) && mapped.insert(key, value.clone()).is_some() {
                            return Err(invalid("dns", "ambiguous DNS bootstrap address"));
                        }
                    }
                }
                for name in names {
                    if let Some(entry) = self.pins.get(&name) {
                        mapped.insert(name, entry.clone());
                    } else if !mapped.contains_key(&name) && dns.default_nameserver.is_empty() {
                        return Err(invalid(
                            "dns",
                            "named Quantumult X resolvers need a static address or default-nameserver",
                        ));
                    }
                }
                dns.nameservers = pinned_servers(self.qx.encrypted, pins.map(|_| &mapped))?;
            }
        }
        if self.encrypted_servers.is_some() || self.plain_servers.is_some() {
            if dns.nameservers.iter().any(|url| url.contains("#proxy=")) {
                return Err(invalid(
                    "dns",
                    "cannot replace an explicit DNS proxy selection",
                ));
            }
            if let Some(servers) = self.encrypted_servers {
                if self.plain_servers.is_none() && dns.default_nameserver.is_empty() {
                    dns.default_nameserver = dns
                        .nameservers
                        .iter()
                        .filter(|server| {
                            Upstream::parse(server).is_ok_and(|s| {
                                s.is_literal() && s.protocol() == UpstreamProtocol::Udp
                            })
                        })
                        .cloned()
                        .collect();
                }
                dns.nameservers = pinned_servers(servers, pins)?;
                dns.concurrent_encrypted_dns = false;
            }
            if let Some(servers) = self.plain_servers {
                if dns.nameservers.iter().all(|s| {
                    Upstream::parse(s).is_ok_and(|s| s.protocol() == UpstreamProtocol::Udp)
                }) {
                    dns.nameservers.clone_from(&servers);
                }
                dns.default_nameserver = servers;
            }
        }
        if !self.real_ip.is_empty() {
            let whitelist =
                dns.fake_ip_filter_mode == crate::engine::config::FakeIpFilterMode::Whitelist;
            let mut seen: std::collections::HashSet<_> = dns
                .fake_ip_filter
                .iter()
                .filter(|_| !whitelist)
                .filter_map(|s| s.trim().strip_prefix(HOST_GLOB))
                .chain(dns.always_real_ip.iter().map(String::as_str))
                .map(host_key)
                .collect();
            for entry in self.real_ip {
                let pattern = &entry[HOST_GLOB.len()..];
                if seen.insert(pattern.to_owned()) {
                    if whitelist {
                        dns.always_real_ip.push(pattern.to_owned());
                    } else {
                        dns.fake_ip_filter.push(entry);
                    }
                    report.real_ip_hosts += 1;
                }
            }
        }
        if ordered || last != 0 {
            if self.policies.len() > usize::from(u16::MAX) - last {
                return Err(invalid("hosts", "no space after existing DNS ordinals"));
            }
            // One upstream group per distinct server list, even if its rules
            // are interleaved. Ordinals survive map sorting and serialization.
            let mut groups = HashMap::<Vec<String>, Vec<String>>::new();
            let mut policies: Vec<_> = self.policies.into_values().collect();
            policies.sort_unstable_by_key(|policy| policy.position);
            for policy in policies {
                groups.entry(policy.servers).or_default().push(format!(
                    "{HOST_GLOB}{}:{}",
                    last + policy.position,
                    policy.pattern
                ));
            }
            if groups.len() > 128 {
                return Err(invalid("hosts", "too many DNS resolver groups"));
            }
            for (servers, names) in groups {
                if dns
                    .nameserver_policy
                    .insert(names.join(","), pinned_servers(servers, pins)?)
                    .is_some()
                {
                    return Err(invalid("hosts", "ordered DNS policy already exists"));
                }
            }
        } else {
            for (selector, policy) in self.policies {
                dns.nameserver_policy
                    .insert(selector, pinned_servers(policy.servers, pins)?);
            }
        }
        dns.hosts.extend(self.pins);
        Ok(())
    }
}

/// An exact static mapping supplies a resolver's bootstrap IPs. Keep the
/// original verification name, port and HTTP path.
fn pinned_servers(
    servers: Vec<String>,
    pins: Option<&HashMap<String, String>>,
) -> Result<Vec<String>> {
    let Some(pins) = pins.filter(|pins| !pins.is_empty()) else {
        return Ok(servers);
    };
    let mut result = Vec::with_capacity(servers.len());
    for server in servers {
        let upstream =
            Upstream::parse(&server).map_err(|_| invalid("hosts", "invalid DNS server"))?;
        if upstream.needs_bootstrap()
            && let Some(addresses) = pins.get(&host_key(upstream.host()))
        {
            let ips = DnsConfig::host_addresses(addresses)
                .ok_or_else(|| invalid("hosts", "invalid DNS bootstrap address"))?;
            result.extend(ips.into_iter().map(|ip| upstream.render(Some(ip))));
        } else {
            result.push(server);
        }
        if result.len() > 16 {
            return Err(invalid(
                "hosts",
                "too many DNS endpoints after applying address mappings",
            ));
        }
    }
    Ok(result)
}

fn resolvers(list: &str, path: &str) -> Result<Vec<String>> {
    let mut group = Vec::new();
    for server in list.split(',').map(str::trim) {
        if group.len() >= 16
            || server.len() > 2048
            || server.contains(['#', '@'])
            || server.contains(char::is_whitespace)
        {
            return Err(invalid(path, "invalid DNS server list"));
        }
        let upstream = Upstream::parse(server).map_err(|_| invalid(path, "invalid DNS server"))?;
        match upstream.protocol() {
            UpstreamProtocol::Udp if upstream.is_literal() => (),
            UpstreamProtocol::Tcp
            | UpstreamProtocol::Tls
            | UpstreamProtocol::Https
            | UpstreamProtocol::Http3
            | UpstreamProtocol::Quic => (),
            _ => {
                return Err(invalid(
                    path,
                    "expected a DNS IP or TCP, DoT, DoH, DoH3 or DoQ URL",
                ));
            }
        }
        group.push(server.to_owned());
    }
    Ok(group)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_pin_overlap_agrees_with_exhaustive_dns_matching() {
        let mut pins: HashMap<_, _> = (0..512)
            .map(|i| (format!("item{i}.zone{i}.test"), String::new()))
            .collect();
        for name in [
            "*.*.cdn.test",
            "*.*.test.net",
            "*.*.photos.edge.org",
            "media.site",
            "*.*.photos.example",
        ] {
            pins.insert(name.into(), String::new());
        }
        let mut index = PinIndex {
            pins: &pins,
            sorted: None,
        };
        let mut compare = |pattern: &str, check: fn(&str, &str) -> bool| {
            assert_eq!(
                index.overlaps(pattern, check),
                pins.keys().any(|key| check(key, pattern)),
                "{pattern}"
            );
        };
        for pattern in [
            "*.zone0.test",
            "*.zone511.test",
            "*.zone512.test",
            "*.media.site",
            "*.*.media.site",
            "*.a.b.cdn.test",
            "api.*.edge.org",
            "*.photos.edge.org",
            "x.*.unknown.test",
            "*.*.example",
            "cdn.test",
            "a.b.test.net",
            "*.net",
            "stun.*.*",
        ] {
            compare(pattern, shadows_native);
            compare(pattern, shadows_glob);
        }
        for pattern in [
            "item?.zone7.test",
            "item*.zone391.test",
            "stun?.a.b.cdn.test",
            "img?.edge.org",
            "cache*.photos.edge.org",
            "photos.edge.org",
            "*.example.*",
            "item511.zone511.test",
            "item5?1.zone51?.test",
            "?edia.site",
            "*zone0.test",
            "*.othernet",
        ] {
            compare(pattern, shadows_glob);
        }
        assert_eq!(index.sorted.unwrap().len(), pins.len());
    }
}
