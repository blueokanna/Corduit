//! QUIC profile parsing shared by validation and the protocol constructors.

#[cfg(feature = "hysteria")]
pub(in crate::engine) mod hysteria;
#[cfg(feature = "hysteria2")]
pub(in crate::engine) mod hysteria2;
#[cfg(feature = "quic")]
pub(in crate::engine) mod shadowquic;
#[cfg(feature = "tuic")]
pub(in crate::engine) mod tuic;

use super::{OutboundConfig, OutboundType, disabled_protocol_error, validate_node_options};
use crate::engine::error::{Error, Result};

pub(in crate::engine) fn validate(config: &OutboundConfig) -> Result<()> {
    if let Some(feature) = config.outbound_type.disabled_feature() {
        return Err(disabled_protocol_error(&config.tag, feature));
    }
    match config.outbound_type {
        #[cfg(feature = "hysteria")]
        OutboundType::Hysteria => hysteria::HysteriaConfig::parse(config).map(drop),
        #[cfg(feature = "hysteria2")]
        OutboundType::Hysteria2 => hysteria2::Hysteria2Config::parse(config).map(drop),
        #[cfg(feature = "tuic")]
        OutboundType::Tuic => tuic::TuicConfig::parse(config).map(drop),
        #[cfg(feature = "quic")]
        OutboundType::ShadowQuic => shadowquic::ShadowQuicOptions::parse(config).map(drop),
        _ => Err(Error::config("Expected a QUIC outbound")),
    }
}

#[cfg(any(feature = "hysteria", feature = "hysteria2", feature = "tuic"))]
fn endpoint(config: &OutboundConfig) -> Result<(String, u16)> {
    validate_node_options(config, &config.tag)?;
    let (host, port) = config.server_endpoint(&config.tag)?;
    Ok((host.to_owned(), port))
}

#[cfg(any(feature = "hysteria2", feature = "tuic"))]
fn alpn(config: &OutboundConfig) -> Vec<String> {
    config
        .options
        .get("alpn")
        .and_then(nextjson::Value::as_array)
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_else(|| vec!["h3".to_string()])
}

#[test]
fn validates_protocol_constraints_or_names_the_missing_feature() {
    fn check(kind: OutboundType, options: &[(&str, &str)], key: &str, invalid: &str) {
        let mut config = OutboundConfig {
            outbound_type: kind,
            tag: "test".into(),
            server: Some("proxy.example".into()),
            port: Some(443),
            options: options
                .iter()
                .map(|&(k, v)| (k.to_owned(), nextjson::Value::from(v)))
                .collect(),
        };
        if let Some(feature) = kind.disabled_feature() {
            let error = validate(&config).unwrap_err().to_string();
            assert!(error.contains(&format!("--features {feature}")), "{error}");
            return;
        }
        validate(&config).unwrap();
        config
            .options
            .insert(key.to_owned(), nextjson::Value::from(invalid));
        assert!(
            validate(&config).is_err(),
            "{kind:?} accepted invalid {key}"
        );
    }

    check(
        OutboundType::Hysteria,
        &[("auth-str", "pass")],
        "obfs",
        "FakeTCP",
    );
    check(
        OutboundType::Hysteria2,
        &[
            ("auth", "pass"),
            ("obfs", "salamander"),
            ("obfs-password", "abcd"),
        ],
        "obfs-password",
        "abc",
    );
    check(
        OutboundType::Tuic,
        &[("token", "pass")],
        "password",
        "conflict",
    );
    check(
        OutboundType::ShadowQuic,
        &[
            ("username", "user"),
            ("password", "pass"),
            ("server-name", "proxy.example"),
        ],
        "server-name",
        "192.0.2.1",
    );
}
