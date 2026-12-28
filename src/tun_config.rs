//! Shared TUN network policy and DNS configuration.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;

/// Keep LAN discovery, on-link traffic and Tailnet routes outside native capture.
#[cfg(any(
    test,
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(crate) fn system_bypass() -> &'static [IpNet] {
    static PREFIXES: std::sync::LazyLock<[IpNet; 11]> = std::sync::LazyLock::new(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/3",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
        .map(|text| text.parse().expect("system CIDR"))
    });
    &*PREFIXES
}

/// Remove host-managed networks from one prefix by splitting only the branches
/// that intersect them. The output is disjoint and retains network addresses.
#[cfg(any(
    test,
    windows,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(crate) fn outside_system_bypass(network: IpNet) -> Vec<IpNet> {
    fn cover(network: IpNet, result: &mut Vec<IpNet>) {
        if system_bypass()
            .iter()
            .any(|prefix| prefix.contains(&network))
        {
            return;
        }
        if system_bypass()
            .iter()
            .any(|prefix| network.contains(prefix))
        {
            for subnet in network
                .subnets(network.prefix_len() + 1)
                .expect("strict subprefix")
            {
                cover(subnet, result);
            }
        } else {
            result.push(network);
        }
    }
    let mut result = Vec::new();
    cover(network.trunc(), &mut result);
    result
}

#[cfg(any(
    test,
    windows,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(crate) fn capture_prefixes(exclusions: &[IpNet]) -> impl Iterator<Item = IpNet> + '_ {
    ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]
        .into_iter()
        .flat_map(|text| outside_system_bypass(text.parse().expect("split default")))
        .filter(|prefix| {
            !exclusions
                .iter()
                .any(|exclusion| exclusion.contains(prefix))
        })
}

/// Whether matching DNS names bypass or opt into synthetic answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FakeIpFilterMode {
    #[default]
    Blacklist,
    Whitelist,
}

/// Fake-IP configuration
#[derive(Debug, Clone)]
pub struct FakeIpConfig {
    pub range_start: Ipv4Addr,
    pub pool_size: u32,
    pub ttl: Duration,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            range_start: Ipv4Addr::new(198, 18, 0, 0),
            pool_size: 65536,
            ttl: Duration::from_secs(600),
        }
    }
}

impl FakeIpConfig {
    /// Build a pool from a CIDR such as `198.18.0.0/16`.
    pub fn from_cidr(cidr: &str) -> Result<Self, String> {
        let network = cidr
            .trim()
            .parse::<IpNet>()
            .map_err(|error| format!("invalid fake-ip-range '{cidr}': {error}"))?;
        let IpNet::V4(network) = network else {
            return Err(format!(
                "fake-ip-range '{cidr}' is IPv6; the client pool hands out IPv4 \
                 addresses and holds no IPv6 range"
            ));
        };
        let prefix = network.prefix_len();
        if !(16..=24).contains(&prefix) {
            return Err(format!(
                "fake-ip-range '{cidr}' uses a /{prefix}; the supported sizes are \
                 /16 through /24"
            ));
        }
        let range_start = network.network();
        let pool_size = 1u32 << (32 - u32::from(prefix));
        if u64::from(u32::from(range_start)) + u64::from(pool_size) > u64::from(u32::MAX) + 1 {
            return Err(format!(
                "fake-ip-range '{cidr}' runs past 255.255.255.255 and cannot be addressed"
            ));
        }
        Ok(Self {
            range_start,
            pool_size,
            ttl: Self::default().ttl,
        })
    }
}

pub(crate) const DEFAULT_DNS_PORT: u16 = 53;

pub(crate) type FakeIpMatcher = Box<dyn Fn(&str) -> bool + Send + Sync>;

pub(crate) const REJECT_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 244);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreRejection {
    Reject,
    Drop,
    NoDrop,
}

/// Synchronous decisions made before TUN allocates an address or TCP state.
/// Implementations must use local information only. A synthetic destination
/// has no known IP address and DNS questions have no connection ports.
pub trait PreMatcher: Send + Sync {
    /// Check the original TUN tuple and the observed name against one policy.
    fn allows_recovery_flow(
        &self,
        _source: IpAddr,
        destination: SocketAddr,
        observed: Option<(&str, bool)>,
    ) -> bool {
        self.allows_recovery(destination.port(), observed)
    }

    /// Check before buffering, then recheck the recovered name and protocol.
    fn allows_recovery(&self, _port: u16, _observed: Option<(&str, bool)>) -> bool {
        true
    }
    fn reject_dns(&self, domain: &str) -> Option<PreRejection>;
    fn reject_syn(
        &self,
        source: SocketAddr,
        domain: Option<&str>,
        destination: Option<IpAddr>,
        port: u16,
    ) -> Option<PreRejection>;
    fn reserves_reject_address(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Auto,
    Disabled,
    Native,
    Hijack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Selector {
    transport: Transport,
    port: u16,
    ip: Option<IpAddr>,
}

/// A validated TUN interception policy. Use `ClientDnsSettings::with_interception`
/// to select a mode and destinations. Automatic Fake-IP capture includes TCP and UDP port 53.
#[derive(Clone, Debug, Default)]
pub struct DnsInterception {
    mode: Mode,
    selectors: Vec<Selector>,
}

/// Validate `tun.dns-mode` and `tun.dns-hijack` with the packet plane's parser.
pub fn validate_interception(mode: &str, selectors: &[String]) -> Result<(), String> {
    DnsInterception::parse(mode, selectors).map(drop)
}

impl DnsInterception {
    pub(crate) fn parse(mode: &str, selectors: &[String]) -> Result<Self, String> {
        let mode = match mode.trim().to_ascii_lowercase().as_str() {
            "auto" => Mode::Auto,
            "disabled" => Mode::Disabled,
            "native" => Mode::Native,
            "hijack" => Mode::Hijack,
            _ => {
                return Err(format!(
                    "invalid tun.dns-mode '{mode}': expected auto, disabled, native or hijack"
                ));
            }
        };
        let mut entries = Vec::new();
        for value in selectors {
            let invalid = || {
                format!(
                    "invalid tun.dns-hijack selector '{value}': expected [udp://|tcp://]any:port, IPv4:port or [IPv6]:port with port 1..65535"
                )
            };
            let (transports, target): (&[Transport], _) = match value.trim().split_once("://") {
                Some((s, target)) if s.eq_ignore_ascii_case("udp") => (&[Transport::Udp], target),
                Some((s, target)) if s.eq_ignore_ascii_case("tcp") => (&[Transport::Tcp], target),
                Some(_) => return Err(invalid()),
                None => (&[Transport::Udp, Transport::Tcp], value.trim()),
            };
            let (host, port) = target.rsplit_once(':').ok_or_else(invalid)?;
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|&n| n != 0 && !port.starts_with('+'))
                .ok_or_else(invalid)?;
            let ip = if host.eq_ignore_ascii_case("any") {
                None
            } else {
                // A TUN IP packet cannot identify an IPv6 scope ID.
                if host.contains('%') {
                    return Err(invalid());
                }
                Some(target.parse::<SocketAddr>().map_err(|_| invalid())?.ip())
            };
            for &transport in transports {
                entries.push(Selector {
                    transport,
                    port,
                    ip,
                });
            }
        }
        entries.sort_unstable();
        entries.dedup();
        Ok(Self {
            mode,
            selectors: entries,
        })
    }

    pub(crate) fn automatic(&self) -> bool {
        self.mode == Mode::Auto && self.selectors.is_empty()
    }

    pub(crate) fn for_fake_ip(mut self) -> Self {
        if self.automatic() {
            self.mode = Mode::Hijack;
        }
        self
    }

    pub(crate) fn native(&self) -> bool {
        self.mode == Mode::Native
    }

    pub(crate) fn matches(&self, transport: Transport, dst: SocketAddr) -> bool {
        if self.mode == Mode::Disabled {
            return false;
        }
        if self.selectors.is_empty() {
            return dst.port() == DEFAULT_DNS_PORT
                && (transport == Transport::Udp || self.mode != Mode::Auto);
        }
        [None, Some(dst.ip())].into_iter().any(|ip| {
            self.selectors
                .binary_search(&Selector {
                    transport,
                    port: dst.port(),
                    ip,
                })
                .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Transport::{Tcp, Udp};

    #[test]
    fn fake_ip_ranges_use_the_network_address_and_require_supported_ipv4_prefixes() {
        for (cidr, network, size) in [
            (" 198.18.10.1/16 ", [198, 18, 0, 0], 65536),
            ("255.255.255.255/24", [255, 255, 255, 0], 256),
        ] {
            let config = FakeIpConfig::from_cidr(cidr).unwrap();
            assert_eq!(config.range_start.octets(), network);
            assert_eq!(config.pool_size, size);
        }
        for cidr in ["invalid", "2001:db8::/24", "198.18.0.0/15", "198.18.0.0/25"] {
            assert!(FakeIpConfig::from_cidr(cidr).is_err(), "{cidr}");
        }
    }

    #[test]
    fn empty_modes_and_explicit_transport_have_distinct_destinations() {
        let v4 = "192.0.2.4:53".parse().unwrap();
        let v6 = "[2001:db8::4]:53".parse().unwrap();
        for (mode, enabled, tcp_by_default) in [
            ("auto", true, false),
            ("disabled", false, false),
            ("native", true, true),
            ("hijack", true, true),
        ] {
            let policy = DnsInterception::parse(mode, &[]).unwrap();
            for dst in [v4, v6] {
                assert_eq!(policy.matches(Udp, dst), enabled, "{mode}");
                assert_eq!(policy.matches(Tcp, dst), tcp_by_default, "{mode}");
            }
            let policy = DnsInterception::parse(
                mode,
                &[
                    " TCP://[2001:db8::4]:53 ".into(),
                    "udp://192.0.2.4:53".into(),
                    "any:5353".into(),
                ],
            )
            .unwrap();
            assert!(!policy.matches(Tcp, v4));
            assert!(!policy.matches(Udp, v6));
            assert_eq!(policy.matches(Udp, v4), enabled);
            assert_eq!(policy.matches(Tcp, v6), enabled);
            for protocol in [Udp, Tcp] {
                for dst in [v4, v6] {
                    assert_eq!(
                        policy.matches(protocol, SocketAddr::new(dst.ip(), 5353)),
                        enabled
                    );
                }
                assert!(!policy.matches(protocol, "192.0.2.5:53".parse().unwrap()));
                assert!(!policy.matches(protocol, "[2001:db8::5]:53".parse().unwrap()));
            }
        }
    }

    #[test]
    fn validation_rejects_invalid_selectors_even_beside_valid_entries() {
        for mode in ["", "fake-ip", "unknown"] {
            assert!(validate_interception(mode, &[]).is_err());
        }
        for bad in [
            "",
            "any",
            "any:0",
            "any:+53",
            "any:65536",
            ":53",
            "*.test:53",
            "domain:53",
            "udp://any:53/",
            "tls://any:53",
            "::1:53",
            "[::1]",
            "[::1%1]:53",
            "1.2.3.4:-1",
            "tcp://udp://any:53",
        ] {
            let selectors = ["any:53".into(), bad.into()];
            assert!(
                validate_interception("hijack", &selectors).is_err(),
                "{bad:?}"
            );
            assert!(
                validate_interception("disabled", &selectors).is_err(),
                "{bad:?}"
            );
        }
        validate_interception("auto", &["[::1]:1".into(), "192.0.2.1:65535".into()]).unwrap();
    }
}
