//! TCP name inspection and loopback observations shared by both ends of a SOCKS bridge.

pub(crate) mod sniff;
pub(crate) mod tun_bridge;

/// Application protocol identified from visible connection metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservedProtocol {
    /// Plain HTTP.
    Http,
    /// HTTP over TLS.
    Https,
    /// QUIC v1 or v2.
    Quic,
    /// A STUN message.
    Stun,
    /// Engine-originated DNS upstreams. These are never set by sniffing.
    DnsTcp,
    /// DNS over TLS.
    Dot,
    /// DNS over HTTPS.
    Doh,
    /// DNS over QUIC.
    Doq,
    /// DNS over HTTP/3.
    Doh3,
}

impl ObservedProtocol {
    pub(crate) fn is_dns(self) -> bool {
        matches!(
            self,
            Self::DnsTcp | Self::Dot | Self::Doh | Self::Doq | Self::Doh3
        )
    }
}
