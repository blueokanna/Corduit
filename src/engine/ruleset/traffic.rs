//! Classification shared by the main table and classical provider leaves.
//! A domain used for extended matching may differ from the original target.
use super::Transport;
use crate::flow::ObservedProtocol;
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(in crate::engine) struct Traffic<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub network: Transport,
    pub protocol: Option<ObservedProtocol>,
}

/// An exact Surge HOSTNAME-TYPE or PROTOCOL operand.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TrafficCondition {
    /// Literal IPv4 destination.
    Ipv4,
    /// Literal IPv6 destination, including a mapped IPv4 address.
    Ipv6,
    /// A name containing more than one label.
    Domain,
    /// A single-label name.
    Simple,
    /// The transport itself.
    Network(Transport),
    /// An observed application protocol.
    Application(ObservedProtocol),
}

impl TrafficCondition {
    pub(in crate::engine) fn hostname(value: &str) -> Option<Self> {
        Some(match value {
            "IPv4" => Self::Ipv4,
            "IPv6" => Self::Ipv6,
            "DOMAIN" => Self::Domain,
            "SIMPLE" => Self::Simple,
            _ => return None,
        })
    }

    pub(in crate::engine) fn protocol(value: &str) -> Option<Self> {
        use ObservedProtocol::*;
        Some(match value {
            "TCP" => Self::Network(Transport::Tcp),
            "UDP" => Self::Network(Transport::Udp),
            "HTTP" => Self::Application(Http),
            "HTTPS" => Self::Application(Https),
            "QUIC" => Self::Application(Quic),
            "STUN" => Self::Application(Stun),
            "DNS" => Self::Application(DnsTcp),
            "DOT" => Self::Application(Dot),
            "DOH" => Self::Application(Doh),
            #[cfg(feature = "quic")]
            "DOQ" => Self::Application(Doq),
            #[cfg(feature = "quic")]
            "DOH3" => Self::Application(Doh3),
            _ => return None,
        })
    }

    pub(in crate::engine) fn observation(self) -> Option<Transport> {
        use ObservedProtocol::*;
        match self {
            Self::Application(Http | Https) => Some(Transport::Tcp),
            Self::Application(Quic | Stun) => Some(Transport::Udp),
            _ => None,
        }
    }

    pub(in crate::engine) fn evaluate(self, input: Traffic<'_>) -> Option<bool> {
        match self {
            Self::Network(network) => Some(input.network == network),
            Self::Application(expected) if expected.is_dns() => {
                Some(input.protocol == Some(expected))
            }
            Self::Application(expected) => {
                if self.observation() != Some(input.network) {
                    return Some(false);
                }
                Some(input.protocol? == expected)
            }
            _ => Some(self == input.hostname_type()?),
        }
    }
}

impl Traffic<'_> {
    fn hostname_type(self) -> Option<TrafficCondition> {
        use TrafficCondition::*;
        let ip = if let Some(name) = self.domain {
            let name = name.strip_suffix('.').unwrap_or(name);
            if let Some(literal) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                return literal.parse::<std::net::Ipv6Addr>().ok().map(|_| Ipv6);
            }
            match name.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) if crate::common::domain::is_hostname(name) => {
                    return Some(if name.contains('.') { Domain } else { Simple });
                }
                Err(_) => return None,
            }
        } else {
            self.ip?
        };
        Some(if ip.is_ipv4() { Ipv4 } else { Ipv6 })
    }
}
