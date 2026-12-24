//! Build the TLS client at connection time using the current clock and trust store.
use crate::common::roots::system_root_store;
pub(super) use crate::engine::config::vpn_options::openvpn::{MAX_MTU, MIN_MTU, Options, Proto};
use crate::engine::error::{Error, Result};
use courierust::courierust_fingerprint::TlsProfile;
use courierust::courierust_tls::{ClientConfig, TlsConnector, TlsVersion, crypto::ecdsa::Curve};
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
    let identity = options.identity.as_ref();
    // Courierust's TLS 1.2 client does not implement CertificateRequest.
    let min_version = if identity.is_some() {
        TlsVersion::Tls13
    } else {
        TlsVersion::Tls12
    };
    Ok(TlsConnector::new(ClientConfig {
        roots,
        verify: true,
        alpn: Vec::new(),
        now,
        min_version,
        max_version: TlsVersion::Tls13,
        identity: identity.map(|id| id.certificate.clone()),
        profile: identity.and_then(|id| client_profile(id.curve)),
    }))
}

fn client_profile(curve: Option<Curve>) -> Option<TlsProfile> {
    // Courierust 1.1.3 selects the TLS 1.3 ECDSA signing scheme from the
    // suite hash. Offer only TLS 1.3 suites that can use this identity.
    let ciphers = match curve {
        Some(Curve::P256) => vec![0x1301, 0x1303], // SHA-256
        Some(Curve::P384) => vec![0x1302],         // SHA-384
        _ => return None,
    };
    Some(TlsProfile {
        supported_versions: vec![0x0304],
        ciphers,
        extensions: vec![0, 10, 13, 43, 51],
        signature_algorithms: vec![
            0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0807,
        ],
        groups: vec![29, 23], // X25519 and secp256r1
        ..TlsProfile::default()
    })
}
