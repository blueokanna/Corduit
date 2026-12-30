//! Static VPN settings and credentials shared by profile validation and tunnel setup.
use super::{OutboundConfig, OutboundType, disabled_protocol_error};
use crate::engine::error::{Error, Result};

#[cfg(feature = "ikev2")]
pub(in crate::engine) mod ikev2;
#[cfg(feature = "ip-tunnel")]
pub(in crate::engine) mod openvpn;
#[cfg(feature = "ip-tunnel")]
pub(in crate::engine) mod ssl_vpn;
#[cfg(feature = "sstp")]
pub(in crate::engine) mod sstp;
#[cfg(feature = "ip-tunnel")]
pub(in crate::engine) mod tsubasa;
#[cfg(feature = "wireguard")]
pub(in crate::engine) mod wireguard;

pub(in crate::engine) fn validate(config: &OutboundConfig) -> Result<()> {
    if let Some(feature) = config.outbound_type.disabled_feature() {
        return Err(disabled_protocol_error(&config.tag, feature));
    }
    match config.outbound_type {
        #[cfg(feature = "ip-tunnel")]
        OutboundType::AnyConnect | OutboundType::GlobalProtect => {
            ssl_vpn::Options::parse(config).map(drop)
        }
        #[cfg(feature = "ikev2")]
        OutboundType::Ikev2 => ikev2::Options::parse(config).map(drop),
        #[cfg(feature = "ip-tunnel")]
        OutboundType::OpenVpn => openvpn::Options::parse(config).map(drop),
        #[cfg(feature = "ip-tunnel")]
        OutboundType::Tsubasa => tsubasa::Options::parse(config).map(drop),
        #[cfg(feature = "sstp")]
        OutboundType::Sstp => sstp::Options::parse(config).map(drop),
        #[cfg(feature = "wireguard")]
        OutboundType::Wireguard => wireguard::Options::parse(config).map(drop),
        _ => Err(Error::config("Expected a VPN outbound")),
    }
}

#[cfg(any(feature = "ikev2", feature = "sstp"))]
const CA_NAMES: &[&str] = &[
    "ca-cert",
    "ca",
    "server-ca",
    "server-cert",
    "root-ca",
    "ca-certificate",
];

#[cfg(any(feature = "ikev2", feature = "sstp", feature = "wireguard"))]
fn option<'a>(config: &'a OutboundConfig, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(nextjson::Value::as_str)
}
