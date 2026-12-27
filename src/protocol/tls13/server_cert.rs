use courierust::courierust_tls::{TlsError, TlsResult, x509};

#[cfg(test)]
pub(crate) const CLIENT_AUTH_FIXTURE_TIME: i64 = 1_893_456_000; // 2030-01-01 UTC

/// The X.509 server policy shared by the TCP TLS 1.3 and QUIC handshakes.
pub(crate) fn verify(
    roots: &x509::RootStore,
    name: &str,
    now: i64,
    leaf: &x509::Certificate,
    chain: &[Vec<u8>],
) -> TlsResult<()> {
    x509::validate_chain(roots, chain, now)?;
    check_usage(leaf)?;
    if !x509::hostname_matches(name, &leaf.dns_names, &leaf.ip_names) {
        return Err(TlsError::Certificate(format!(
            "server name '{name}' does not match the certificate"
        )));
    }
    Ok(())
}

fn check_usage(leaf: &x509::Certificate) -> TlsResult<()> {
    // Courierust's decoded defaults also describe extensions with no usable bits
    // or OIDs. Check presence in the signed certificate before accepting defaults.
    let (key_usage, extended_key_usage) = crate::protocol::cert::usage_extensions(&leaf.tbs)
        .ok_or_else(|| {
            TlsError::Certificate("invalid server certificate usage extensions".into())
        })?;
    if (extended_key_usage && leaf.eku.is_empty()) || !x509::has_server_auth_eku(leaf) {
        return Err(TlsError::Certificate(
            "extended key usage forbids TLS server authentication".into(),
        ));
    }

    if key_usage && !leaf.key_usage.digital_signature {
        return Err(TlsError::Certificate(
            "TLS 1.3 server certificate key usage lacks digitalSignature".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_usage_policy_distinguishes_client_auth_and_key_encipherment() {
        let mut leaf =
            x509::parse_certificate(include_bytes!("testdata/client_auth_cert.der")).unwrap();
        assert!(check_usage(&leaf).is_err());

        leaf.eku = vec![vec![0x2b, 6, 1, 5, 5, 7, 3, 1]]; // serverAuth
        leaf.key_usage = x509::KeyUsage {
            key_encipherment: true,
            ..Default::default()
        };
        assert!(check_usage(&leaf).is_err());
        leaf.key_usage = x509::KeyUsage::default();
        assert!(check_usage(&leaf).is_err());
        leaf.key_usage.digital_signature = true;
        assert!(check_usage(&leaf).is_ok());
        leaf.eku.clear();
        assert!(check_usage(&leaf).is_err());
        let no_usage = x509::parse_certificate(include_bytes!("testdata/rsa_cert.der")).unwrap();
        assert!(check_usage(&no_usage).is_ok());
    }
}
