//! Construct the existing TLS 1.3 client's hooks here because Vision must
//! retain the record-bounded reader throughout the authenticated handshake.
use super::VlessOutbound;
use crate::engine::error::{Error, Result};
use crate::protocol::tls13::{Tls13ClientConfig, fingerprint::Fingerprint};

pub(super) fn config(node: &VlessOutbound, now: i64) -> Result<Tls13ClientConfig> {
    #[cfg(feature = "reality")]
    if let Some(options) = &node.advanced.reality {
        let proof = reality::Proof::default();
        let hello = reality::Hello {
            options: options.clone(),
            proof: proof.clone(),
            now: now as u32,
        };
        return Ok(Tls13ClientConfig {
            server_name: options.server_name.clone(),
            alpn: node.alpn.clone(),
            fingerprint: options.fingerprint.clone(),
            now,
            // The custom verifier requires the REALITY certificate proof.
            verify: false,
            auth: Some(Box::new(proof)),
            hello_hook: Some(Box::new(hello)),
            ..Default::default()
        });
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

#[cfg(feature = "reality")]
mod reality {
    use crate::protocol::reality::{RealityClientOptions, client_version, wire};
    use crate::protocol::tls13::{
        ClientHelloDraft, ClientHelloHook, Result, ServerAuth, Tls13Error,
    };
    use courierust::courierust_tls::x509::Certificate;
    use std::sync::{Arc, OnceLock};

    #[derive(Clone, Default)]
    pub(super) struct Proof(Arc<OnceLock<[u8; 32]>>);

    pub(super) struct Hello {
        pub options: RealityClientOptions,
        pub proof: Proof,
        pub now: u32,
    }

    impl ClientHelloHook for Hello {
        fn on_client_hello(&mut self, draft: &mut ClientHelloDraft<'_>) -> Result<()> {
            let shared =
                wire::client_shared_secret(draft.key_share_private, &self.options.public_key);
            if shared == [0; 32] {
                return Err(Tls13Error::InvalidConfig(
                    "Invalid REALITY public key".into(),
                ));
            }
            let key = wire::derive_auth_key(&shared, draft.random);
            let meta = wire::SessionMeta {
                version: client_version(),
                timestamp: self.now,
                short_id_len: self.options.short_id.len() as u8,
            };
            wire::seal_session_id(&key, draft.random, draft.raw, &meta, &self.options.short_id)?;
            self.proof
                .0
                .set(key)
                .map_err(|_| Tls13Error::Protocol("Repeated REALITY ClientHello".into()))
        }
    }

    impl ServerAuth for Proof {
        fn verify_certificate(
            &mut self,
            _: &[u8],
            leaf: &Certificate,
            _: &[Vec<u8>],
        ) -> Result<()> {
            if self.0.get().is_some_and(|key| {
                wire::verify_ephemeral_certificate(key, &leaf.spki.key, &leaf.signature)
            }) {
                Ok(())
            } else {
                Err(Tls13Error::Certificate(
                    "Vision REALITY authentication failed".into(),
                ))
            }
        }
    }
}
