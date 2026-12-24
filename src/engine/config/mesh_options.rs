//! Mesh node settings shared by offline validation and runtime construction.

#[cfg(feature = "easytier")]
pub(in crate::engine) mod easytier;
#[cfg(feature = "tailscale")]
pub(in crate::engine) mod tailscale;

use super::{OutboundConfig, OutboundType, disabled_protocol_error};
use crate::engine::error::{Error, Result};
use nextjson::Value;

pub(in crate::engine) fn validate(config: &OutboundConfig) -> Result<()> {
    if let Some(feature) = config.outbound_type.disabled_feature() {
        return Err(disabled_protocol_error(&config.tag, feature));
    }
    match config.outbound_type {
        #[cfg(feature = "tailscale")]
        OutboundType::Tailscale => match tailscale::TailscaleOptions::parse(config)? {
            tailscale::TailscaleOptions::Static(peer) => super::vpn_options::validate(&peer),
            tailscale::TailscaleOptions::Control(_) => Ok(()),
        },
        #[cfg(feature = "easytier")]
        OutboundType::Easytier => easytier::EasytierOptions::parse(config).map(drop),
        _ => Err(Error::config("Expected a Tailscale or EasyTier outbound")),
    }
}

fn value<'a>(config: &'a OutboundConfig, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| config.options.get(*name))
}

fn option<'a>(config: &'a OutboundConfig, names: &[&str]) -> Option<&'a str> {
    value(config, names).and_then(Value::as_str)
}

fn option_bool(config: &OutboundConfig, names: &[&str]) -> bool {
    value(config, names)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn hostname(config: &OutboundConfig, names: &[&str]) -> String {
    option(config, names)
        .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
        .map(str::to_owned)
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "corduit".to_string())
}
