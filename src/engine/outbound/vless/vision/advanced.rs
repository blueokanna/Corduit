//! Construct the existing TLS 1.3 client's hooks here because Vision must
//! retain the record-bounded reader throughout the authenticated handshake.
use super::VlessOutbound;
use crate::engine::error::{Error, Result};
use crate::protocol::tls13::{Tls13ClientConfig, fingerprint::Fingerprint};

pub(super) fn config(node: &VlessOutbound, now: i64) -> Result<Tls13ClientConfig> {
    #[cfg(feature = "reality")]
    if let Some(options) = &node.advanced.reality {
        return Ok(options.tls_config(node.alpn.clone(), now));
    }
    let name = node
        .advanced
        .fingerprint
        .as_deref()
        .ok_or_else(|| Error::config("Missing Vision TLS fingerprint"))?;
    let fingerprint = Fingerprint::parse(name).map_err(|e| Error::config(e.to_string()))?;
    Ok(Tls13ClientConfig {
        server_name: node.sni.clone(),
        alpn: node.alpn.clone(),
        compatibility_ccs: !matches!(fingerprint, Fingerprint::Off),
        fingerprint,
        now,
        roots: (!node.skip_cert_verify).then(|| crate::common::roots::system_root_store().clone()),
        verify: !node.skip_cert_verify,
        ..Default::default()
    })
}
