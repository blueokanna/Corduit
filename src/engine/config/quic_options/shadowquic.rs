use super::{OutboundConfig, OutboundType, validate_node_options};
use crate::engine::error::{Error, Result};
use nextjson::Value;

pub(in crate::engine) struct ShadowQuicOptions {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub sni: String,
    pub udp: bool,
}

impl ShadowQuicOptions {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        if config.outbound_type != OutboundType::ShadowQuic {
            return Err(Error::config("Expected a ShadowQUIC outbound"));
        }
        validate_node_options(config, &config.tag)?;
        let required = |name: &str| {
            config
                .options
                .get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                .map(str::to_owned)
                .ok_or_else(|| Error::config(format!("ShadowQUIC requires a nonempty {name}")))
        };
        let username = required("username")?;
        let password = required("password")?;
        let sni = if config.options.contains_key("sni") {
            if config.options.contains_key("server-name") {
                return Err(Error::config("conflicting ShadowQUIC server names"));
            }
            required("sni")?
        } else {
            required("server-name")?
        };
        if !crate::common::domain::is_hostname(&sni) || sni.parse::<std::net::IpAddr>().is_ok() {
            return Err(Error::config("ShadowQUIC requires a DNS server name"));
        }
        let udp = match config.options.get("udp").map(Value::as_bool) {
            None => true,
            Some(Some(enabled)) => enabled,
            Some(None) => return Err(Error::config("ShadowQUIC udp must be a boolean")),
        };
        let server = config
            .server
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Error::config("Missing ShadowQUIC server"))?
            .clone();
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Missing ShadowQUIC port"))?;
        Ok(Self {
            server,
            port,
            username,
            password,
            sni,
            udp,
        })
    }
}
