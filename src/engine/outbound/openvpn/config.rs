//! Build the TLS client at connection time using the current clock and trust store.
use crate::common::roots::system_root_store;
pub(super) use crate::engine::config::vpn_options::openvpn::{MAX_MTU, MIN_MTU, Options, Proto};
use crate::engine::error::{Error, Result};
use courierust::courierust_tls::{ClientConfig, TlsConnector, TlsVersion};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn connector(options: &Options) -> Result<TlsConnector> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::network("Invalid system clock for OpenVPN TLS"))?
        .as_secs() as i64;
    let roots = options
        .roots
        .clone()
        .unwrap_or_else(|| system_root_store().clone());
    if roots.is_empty() {
        return Err(Error::config("OpenVPN requires a trusted CA"));
    }
    Ok(TlsConnector::new(ClientConfig {
        roots,
        verify: true,
        alpn: Vec::new(),
        now,
        min_version: TlsVersion::Tls12,
        max_version: TlsVersion::Tls13,
        identity: options.identity.clone(),
        profile: None,
    }))
}
