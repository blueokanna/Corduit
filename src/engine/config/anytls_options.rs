//! AnyTLS connection and idle-session policy. No pools are created during import.
use super::OutboundConfig;
use super::proxy_options::{UotVersion, flag};
use super::transport::{self, server_name, tls_settings};
use crate::engine::error::{Error, Result};
use crate::engine::tls::AdvancedTlsOptions;
use std::time::Duration;

pub(in crate::engine) const MAX_IDLE: usize = 32;

pub(in crate::engine) struct IdlePolicy {
    pub interval: Duration,
    pub timeout: Duration,
    pub retain: usize,
}

pub(in crate::engine) struct AnyTlsOptions<'a> {
    pub server: String,
    pub port: u16,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub advanced: AdvancedTlsOptions,
    pub sni: String,
    pub password: &'a str,
    pub udp: Option<UotVersion>,
    pub idle: IdlePolicy,
}

impl<'a> AnyTlsOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let server = server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing AnyTLS server"))?,
        )?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid AnyTLS port"))?;
        let password = config
            .options
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::config("AnyTLS requires a nonempty password"))?;
        let (sni, skip_cert_verify, reality) = tls_settings(config, true)?;
        let sni = sni.unwrap_or_else(|| server.clone());
        if reality
            || !flag(config, "tls", true)?
            || !matches!(
                transport::Transport::parse(config, &sni, false)?,
                transport::Transport::Tcp
            )
        {
            return Err(Error::config("AnyTLS requires TLS over TCP"));
        }
        let advanced = AdvancedTlsOptions::from_options(&config.options, &sni)?;
        let alpn = transport::Transport::Tcp.alpn(config)?;
        if alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 4096 {
            return Err(Error::config("AnyTLS ALPN offer too large"));
        }
        let number = |name: &str, default, min, max| {
            config.options.get(name).map_or(Ok(default), |v| {
                crate::common::json_map::exact_u64(v)
                    .filter(|n| (min..=max).contains(n))
                    .ok_or_else(|| Error::config(format!("AnyTLS {name} must be in {min}..={max}")))
            })
        };
        let idle = IdlePolicy {
            interval: Duration::from_secs(number("idle-session-check-interval", 30, 1, 86400)?),
            timeout: Duration::from_secs(number("idle-session-timeout", 60, 1, 86400)?),
            retain: number("min-idle-session", 0, 0, MAX_IDLE as u64)? as usize,
        };
        let udp = UotVersion::parse(config, true)?;
        Ok(Self {
            server,
            port,
            skip_cert_verify,
            alpn,
            advanced,
            sni,
            password,
            udp,
            idle,
        })
    }
}
