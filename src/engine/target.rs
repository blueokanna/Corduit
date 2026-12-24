//! Destination values shared by configuration checks and live traffic.
use crate::common::http_probe::HttpProbe;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Domain(String, u16),
    Ip(std::net::SocketAddr),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Domain(domain, port) => write!(f, "{}:{}", domain, port),
            TargetAddr::Ip(addr) => write!(f, "{}", addr),
        }
    }
}

impl TargetAddr {
    pub fn new_domain(domain: String, port: u16) -> Self {
        TargetAddr::Domain(domain, port)
    }

    pub fn new_ip(addr: std::net::SocketAddr) -> Self {
        TargetAddr::Ip(addr)
    }

    pub(crate) fn udp_payload_limit(&self) -> usize {
        use crate::common::datagram;
        match self {
            Self::Ip(addr) => datagram::payload_limit(addr.ip()),
            // A remote resolver may select IPv6. A local socket checks its
            // actual peer after resolution and any protocol encapsulation.
            Self::Domain(..) => datagram::MAX_PAYLOAD,
        }
    }

    pub(super) fn valid_udp_destination(&self) -> bool {
        self.port() != 0
            && !matches!(self, Self::Domain(name, _) if name.is_empty()
            || name.len() > 255 || crate::common::text::has_line_breaking_byte(name))
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Domain(_, port) => *port,
            TargetAddr::Ip(addr) => addr.port(),
        }
    }

    pub fn host(&self) -> String {
        match self {
            TargetAddr::Domain(domain, _) => domain.clone(),
            TargetAddr::Ip(addr) => addr.ip().to_string(),
        }
    }
}

impl From<TargetAddr> for crate::protocol::Address {
    fn from(target: TargetAddr) -> Self {
        match target {
            TargetAddr::Domain(domain, port) => crate::protocol::Address::Domain(domain, port),
            TargetAddr::Ip(addr) => crate::protocol::Address::from_socket_addr(addr),
        }
    }
}

impl From<&HttpProbe> for TargetAddr {
    fn from(probe: &HttpProbe) -> Self {
        let url = &probe.url;
        match url.host.parse() {
            Ok(ip) => Self::Ip(std::net::SocketAddr::new(ip, url.port)),
            Err(_) => Self::Domain(url.host.clone(), url.port),
        }
    }
}

impl<'a> From<&'a TargetAddr> for crate::protocol::address::AddressRef<'a> {
    fn from(target: &'a TargetAddr) -> Self {
        match target {
            TargetAddr::Domain(name, port) => Self::Domain(name, *port),
            TargetAddr::Ip(std::net::SocketAddr::V4(addr)) => Self::Ipv4(*addr.ip(), addr.port()),
            TargetAddr::Ip(std::net::SocketAddr::V6(addr)) => Self::Ipv6(*addr.ip(), addr.port()),
        }
    }
}

impl From<&TargetAddr> for crate::protocol::Address {
    fn from(target: &TargetAddr) -> Self {
        match target {
            TargetAddr::Domain(domain, port) => {
                crate::protocol::Address::Domain(domain.clone(), *port)
            }
            TargetAddr::Ip(addr) => crate::protocol::Address::from_socket_addr(*addr),
        }
    }
}

impl From<crate::protocol::Address> for TargetAddr {
    fn from(addr: crate::protocol::Address) -> Self {
        match addr {
            crate::protocol::Address::Domain(domain, port) => TargetAddr::Domain(domain, port),
            crate::protocol::Address::Ipv4(ip, port) => TargetAddr::Ip(std::net::SocketAddr::V4(
                std::net::SocketAddrV4::new(ip, port),
            )),
            crate::protocol::Address::Ipv6(ip, port) => TargetAddr::Ip(std::net::SocketAddr::V6(
                std::net::SocketAddrV6::new(ip, port, 0, 0),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn probe_preserves_ip_literals_and_remote_names() {
        for (url, expected) in [
            (
                "http://127.0.0.1:8080/",
                TargetAddr::Ip("127.0.0.1:8080".parse().unwrap()),
            ),
            (
                "https://[2001:db8::1]:8443/",
                TargetAddr::Ip("[2001:db8::1]:8443".parse().unwrap()),
            ),
            (
                "https://peer.invalid/",
                TargetAddr::Domain("peer.invalid".into(), 443),
            ),
        ] {
            let probe = HttpProbe::new(url, Duration::from_secs(1)).unwrap();
            assert_eq!(TargetAddr::from(&probe), expected);
        }
    }
}
