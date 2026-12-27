//! X.509 certificate building and signing helpers for authenticated protocol
//! identities (ECDSA P-256/P-384, Ed25519, RSA-PKCS#1).

use std::net::IpAddr;

use crate::crypto::digest::Digest;
use crate::crypto::hash::Sha1;
use crate::protocol::error::{ProtocolError, Result};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, KeyPair as _,
};

/// Signature/key algorithm of a signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    Ed25519,
    RsaPkcs1Sha256,
}

impl KeyAlgorithm {
    pub fn oid(self) -> &'static [u8] {
        match self {
            Self::EcdsaP256Sha256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
            Self::EcdsaP384Sha384 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
            Self::Ed25519 => &[0x2b, 0x65, 0x70],
            Self::RsaPkcs1Sha256 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
        }
    }

    pub fn sig_alg_identifier(self) -> Vec<u8> {
        let oid = der_tlv(0x06, self.oid());
        if matches!(self, Self::RsaPkcs1Sha256) {
            der_tlv(0x30, &[oid, der_tlv(0x05, &[])].concat())
        } else {
            der_tlv(0x30, &oid)
        }
    }

    pub fn ikev2_auth_method(self) -> u8 {
        match self {
            // IANA IKEv2 Authentication Method registry: 1 = RSA Digital
            // Signature, 9 = ECDSA-256 (RFC 4754), 10 = ECDSA-384,
            // 14 = Digital Signature (RFC 7427, used for Ed25519).
            Self::EcdsaP256Sha256 => 9,
            Self::EcdsaP384Sha384 => 10,
            Self::Ed25519 => 14,
            Self::RsaPkcs1Sha256 => 1,
        }
    }

    /// Pick a hash algorithm for RFC 7427 Digital Signature (method 14)
    /// that both this key and the peer's SIGNATURE_HASH_ALGORITHMS notify
    /// support. Hash identifiers: 2 = SHA-256, 3 = SHA-384, 4 = SHA-512.
    pub fn preferred_rfc7427_hash(self, peer_hashes: &[u16]) -> Option<u16> {
        let supported: &[u16] = match self {
            Self::RsaPkcs1Sha256 => &[2, 3, 4],
            Self::EcdsaP256Sha256 => &[2],
            Self::EcdsaP384Sha384 => &[3],
            Self::Ed25519 => &[2, 3, 4],
        };
        supported
            .iter()
            .copied()
            .find(|hash| peer_hashes.contains(hash))
    }
}

/// DER AlgorithmIdentifiers used by RFC 7427 (Appendix A) signature
/// authentication. Each value is prefixed by its one-byte ASN.1 length in
/// the IKEv2 AUTH payload.
mod rfc7427_alg {
    pub const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    pub const ECDSA_SHA256: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    pub const ECDSA_SHA384: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
    ];
    pub const RSA_SHA256: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    pub const RSA_SHA384: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
    ];
    pub const RSA_SHA512: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00,
    ];
}

enum InnerKey {
    EcdsaP256(EcdsaKeyPair),
    EcdsaP384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(ring::signature::RsaKeyPair),
}

/// A signing key with its public key info, used to sign certificates and
/// IKEv2 AUTH payloads.
pub struct SigningKey {
    key: InnerKey,
    algorithm: KeyAlgorithm,
    public_key: Vec<u8>,
}

impl SigningKey {
    fn from_ec(alg: KeyAlgorithm, key: EcdsaKeyPair, public: Vec<u8>) -> Self {
        Self {
            key: if alg == KeyAlgorithm::EcdsaP256Sha256 {
                InnerKey::EcdsaP256(key)
            } else {
                InnerKey::EcdsaP384(key)
            },
            algorithm: alg,
            public_key: public,
        }
    }

    /// Generate a fresh signing key and its PKCS#8 DER encoding.
    pub fn generate(algorithm: KeyAlgorithm) -> Result<(Self, Vec<u8>)> {
        let rng = SystemRandom::new();
        match algorithm {
            KeyAlgorithm::EcdsaP256Sha256 => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                    .map_err(|_| {
                        ProtocolError::Crypto("ECDSA P-256 key generation failed".into())
                    })?;
                let der = doc.as_ref().to_vec();
                let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
                    .map_err(|_| {
                        ProtocolError::Crypto("invalid generated ECDSA P-256 key".into())
                    })?;
                let public = key.public_key().as_ref().to_vec();
                Ok((Self::from_ec(algorithm, key, public), der))
            }
            KeyAlgorithm::EcdsaP384Sha384 => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                    .map_err(|_| {
                        ProtocolError::Crypto("ECDSA P-384 key generation failed".into())
                    })?;
                let der = doc.as_ref().to_vec();
                let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &der, &rng)
                    .map_err(|_| {
                        ProtocolError::Crypto("invalid generated ECDSA P-384 key".into())
                    })?;
                let public = key.public_key().as_ref().to_vec();
                Ok((Self::from_ec(algorithm, key, public), der))
            }
            KeyAlgorithm::Ed25519 => {
                let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| ProtocolError::Crypto("Ed25519 key generation failed".into()))?;
                let der = doc.as_ref().to_vec();
                let key = Ed25519KeyPair::from_pkcs8(&der)
                    .map_err(|_| ProtocolError::Crypto("invalid generated Ed25519 key".into()))?;
                let public = key.public_key().as_ref().to_vec();
                Ok((
                    Self {
                        key: InnerKey::Ed25519(key),
                        algorithm,
                        public_key: public,
                    },
                    der,
                ))
            }
            KeyAlgorithm::RsaPkcs1Sha256 => Err(ProtocolError::InvalidConfig(
                "RSA key generation is not supported; import an existing RSA key".into(),
            )),
        }
    }

    /// Parse an unencrypted private key from DER (PKCS#8, PKCS#1 RSA or SEC1
    /// ECDSA). SEC1 EC keys are wrapped into PKCS#8 first.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let rng = SystemRandom::new();
        if let Ok(key) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng) {
            let public = key.public_key().as_ref().to_vec();
            return Ok(Self::from_ec(KeyAlgorithm::EcdsaP256Sha256, key, public));
        }
        if let Ok(key) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, der, &rng) {
            let public = key.public_key().as_ref().to_vec();
            return Ok(Self::from_ec(KeyAlgorithm::EcdsaP384Sha384, key, public));
        }
        if let Ok(key) = Ed25519KeyPair::from_pkcs8(der) {
            let public = key.public_key().as_ref().to_vec();
            return Ok(Self {
                key: InnerKey::Ed25519(key),
                algorithm: KeyAlgorithm::Ed25519,
                public_key: public,
            });
        }
        if let Ok(key) = ring::signature::RsaKeyPair::from_pkcs8(der) {
            let public = key.public().as_ref().to_vec();
            return Ok(Self {
                key: InnerKey::Rsa(key),
                algorithm: KeyAlgorithm::RsaPkcs1Sha256,
                public_key: public,
            });
        }
        if let Ok(key) = ring::signature::RsaKeyPair::from_der(der) {
            let public = key.public().as_ref().to_vec();
            return Ok(Self {
                key: InnerKey::Rsa(key),
                algorithm: KeyAlgorithm::RsaPkcs1Sha256,
                public_key: public,
            });
        }
        // SEC1 ECPrivateKey: wrap into PKCS#8.
        if let Some(pkcs8) = wrap_sec1_p256(der)
            && let Ok(key) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng)
        {
            let public = key.public_key().as_ref().to_vec();
            return Ok(Self::from_ec(KeyAlgorithm::EcdsaP256Sha256, key, public));
        }
        Err(ProtocolError::Crypto(
            "unsupported or malformed private key".into(),
        ))
    }

    /// Parse a PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub fn from_pem(pem: &str) -> Result<Self> {
        let blocks = pem_blocks(pem)?;
        let block = blocks
            .into_iter()
            .find(|(label, _)| label.contains("PRIVATE KEY"))
            .ok_or_else(|| ProtocolError::Crypto("PEM contains no private key".into()))?;
        Self::from_der(&block.1)
    }

    /// Parse a private key from PEM or raw DER.
    pub fn from_pem_or_der(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| ProtocolError::Crypto("PEM key is not UTF-8".into()))?;
            Self::from_pem(text)
        } else {
            Self::from_der(bytes)
        }
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    /// DER SubjectPublicKeyInfo for this key.
    pub fn spki_der(&self) -> Vec<u8> {
        let bit_string = der_tlv(0x03, &[&[0u8], self.public_key.as_slice()].concat());
        match self.algorithm {
            KeyAlgorithm::EcdsaP256Sha256 => {
                let alg = der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                        der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
                    ]
                    .concat(),
                );
                der_tlv(0x30, &[alg, bit_string].concat())
            }
            KeyAlgorithm::EcdsaP384Sha384 => {
                let alg = der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                        der_tlv(0x06, &[0x2b, 0x81, 0x04, 0x00, 0x22]),
                    ]
                    .concat(),
                );
                der_tlv(0x30, &[alg, bit_string].concat())
            }
            KeyAlgorithm::Ed25519 => {
                let alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
                der_tlv(0x30, &[alg, bit_string].concat())
            }
            KeyAlgorithm::RsaPkcs1Sha256 => {
                let alg = der_tlv(
                    0x30,
                    &[
                        der_tlv(
                            0x06,
                            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                        ),
                        der_tlv(0x05, &[]),
                    ]
                    .concat(),
                );
                der_tlv(0x30, &[alg, bit_string].concat())
            }
        }
    }

    /// Sign `message` with this key's default scheme.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        match &self.key {
            InnerKey::EcdsaP256(key) => key
                .sign(&rng, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| ProtocolError::Crypto("ECDSA P-256 signing failed".into())),
            InnerKey::EcdsaP384(key) => key
                .sign(&rng, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| ProtocolError::Crypto("ECDSA P-384 signing failed".into())),
            InnerKey::Ed25519(key) => Ok(key.sign(message).as_ref().to_vec()),
            InnerKey::Rsa(key) => {
                let mut signature = vec![0u8; key.public().modulus_len()];
                key.sign(&signature::RSA_PKCS1_SHA256, &rng, message, &mut signature)
                    .map_err(|_| ProtocolError::Crypto("RSA signing failed".into()))?;
                Ok(signature)
            }
        }
    }

    /// Sign an IKEv2 AUTH payload using the legacy (non-RFC-7427) scheme.
    /// RFC 4754 ECDSA methods 9/10 concatenate fixed-width r || s.
    pub fn sign_ikev2(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self.algorithm {
            KeyAlgorithm::EcdsaP256Sha256 => {
                let der = self.sign(message)?;
                ecdsa_der_to_fixed(&der, 32)
            }
            KeyAlgorithm::EcdsaP384Sha384 => {
                let der = self.sign(message)?;
                ecdsa_der_to_fixed(&der, 48)
            }
            KeyAlgorithm::Ed25519 => self.sign_ikev2_rfc7427(message, 2),
            KeyAlgorithm::RsaPkcs1Sha256 => Err(ProtocolError::Crypto(
                "RSA IKEv2 authentication requires RFC 7427 signature negotiation".into(),
            )),
        }
    }

    /// Sign an IKEv2 AUTH payload using RFC 7427 Digital Signature method 14:
    /// one-byte ASN.1 length, AlgorithmIdentifier DER, then signature value.
    pub fn sign_ikev2_rfc7427(&self, message: &[u8], hash_id: u16) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let (alg, signature) = match (self.algorithm, &self.key, hash_id) {
            (KeyAlgorithm::Ed25519, _, _) => (rfc7427_alg::ED25519, self.sign(message)?),
            (KeyAlgorithm::EcdsaP256Sha256, _, 2) => {
                (rfc7427_alg::ECDSA_SHA256, self.sign(message)?)
            }
            (KeyAlgorithm::EcdsaP384Sha384, _, 3) => {
                (rfc7427_alg::ECDSA_SHA384, self.sign(message)?)
            }
            (KeyAlgorithm::RsaPkcs1Sha256, InnerKey::Rsa(key), id @ 2..=4) => {
                let (encoding, alg) = match id {
                    2 => (&signature::RSA_PKCS1_SHA256, rfc7427_alg::RSA_SHA256),
                    3 => (&signature::RSA_PKCS1_SHA384, rfc7427_alg::RSA_SHA384),
                    _ => (&signature::RSA_PKCS1_SHA512, rfc7427_alg::RSA_SHA512),
                };
                let mut signature = vec![0u8; key.public().modulus_len()];
                // The `encoding` values are `&dyn RsaEncoding`; coerce explicitly.
                let encoding: &dyn signature::RsaEncoding = encoding;
                key.sign(encoding, &rng, message, &mut signature)
                    .map_err(|_| ProtocolError::Crypto("RSA signing failed".into()))?;
                (alg, signature)
            }
            _ => {
                return Err(ProtocolError::Crypto(
                    "unsupported RFC 7427 signature algorithm or hash".into(),
                ));
            }
        };
        if signature.is_empty() || alg.len() > 255 {
            return Err(ProtocolError::Crypto(
                "invalid RFC 7427 signature encoding".into(),
            ));
        }
        let mut out = Vec::with_capacity(1 + alg.len() + signature.len());
        out.push(alg.len() as u8);
        out.extend_from_slice(alg);
        out.extend_from_slice(&signature);
        Ok(out)
    }
}

/// Convert a DER-encoded ECDSA-Sig-Value into the fixed-width r || s form
/// required by RFC 4754 for IKEv2 ECDSA authentication.
fn ecdsa_der_to_fixed(der: &[u8], scalar_len: usize) -> Result<Vec<u8>> {
    let (tag, body) = read_tlv(der)
        .ok_or_else(|| ProtocolError::Crypto("malformed ECDSA signature DER".into()))?;
    if tag != 0x30 {
        return Err(ProtocolError::Crypto(
            "ECDSA signature is not a DER sequence".into(),
        ));
    }
    let mut pos = 0usize;
    let (r_tag, r) = read_tlv_at(body, &mut pos)
        .ok_or_else(|| ProtocolError::Crypto("truncated ECDSA signature r".into()))?;
    let (s_tag, s) = read_tlv_at(body, &mut pos)
        .ok_or_else(|| ProtocolError::Crypto("truncated ECDSA signature s".into()))?;
    if r_tag != 0x02 || s_tag != 0x02 || pos != body.len() {
        return Err(ProtocolError::Crypto(
            "invalid ECDSA signature DER structure".into(),
        ));
    }
    let fixed_int = |value: &[u8]| -> Result<Vec<u8>> {
        let first = value.iter().position(|&b| b != 0).unwrap_or(value.len());
        let significant = &value[first..];
        if significant.len() > scalar_len {
            return Err(ProtocolError::Crypto(
                "ECDSA signature component out of range".into(),
            ));
        }
        let mut out = vec![0u8; scalar_len];
        out[scalar_len - significant.len()..].copy_from_slice(significant);
        Ok(out)
    };
    let mut out = fixed_int(r)?;
    out.extend_from_slice(&fixed_int(s)?);
    Ok(out)
}

/// Wrap a SEC1 P-256 ECPrivateKey into PKCS#8 (ring only accepts PKCS#8).
fn wrap_sec1_p256(der: &[u8]) -> Option<Vec<u8>> {
    let (tag, body) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    // Check the optional [0] parameters OID identifies prime256v1.
    let mut pos = 0usize;
    let (_vtag, _version) = read_tlv_at(body, &mut pos)?;
    let (d_tag, _d) = read_tlv_at(body, &mut pos)?;
    if d_tag != 0x04 {
        return None;
    }
    let mut saw_curve = false;
    while pos < body.len() {
        let (tag, content) = read_tlv_at(body, &mut pos)?;
        if tag == 0xa0 {
            let mut p = 0;
            let (otag, oid) = read_tlv_at(content, &mut p)?;
            if otag == 0x06 {
                if oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] {
                    saw_curve = true;
                } else {
                    return None;
                }
            }
        }
    }
    if !saw_curve {
        // SEC1 without [0] parameters: try wrapping without params; ring's
        // template includes the curve name, so we assume P-256.
    }
    let alg = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    let key_octets = der_tlv(0x04, der);
    Some(der_tlv(
        0x30,
        &[der_tlv(0x02, &[0]), alg, key_octets].concat(),
    ))
}

/// Self-signed or CA-signed certificate issuer.
pub struct CertificateAuthority {
    key: SigningKey,
    key_der: Vec<u8>,
    certificate_der: Vec<u8>,
    common_name: String,
    key_identifier: Vec<u8>,
}

/// An issued end-entity certificate and its private key.
pub struct IssuedCertificate {
    pub certificate_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
    pub identity: courierust::courierust_tls::Identity,
}

impl CertificateAuthority {
    /// Generate a fresh P-256 CA valid for ten years.
    pub fn generate(common_name: &str) -> Result<Self> {
        Self::generate_with_key(common_name).map(|(ca, _)| ca)
    }

    /// Load a CA certificate and key from PEM or DER files.
    pub fn from_files(cert_path: &std::path::Path, key_path: &std::path::Path) -> Result<Self> {
        let cert_bytes = std::fs::read(cert_path)
            .map_err(|e| ProtocolError::Io(format!("{}: {e}", cert_path.display())))?;
        let key_bytes = std::fs::read(key_path)
            .map_err(|e| ProtocolError::Io(format!("{}: {e}", key_path.display())))?;
        Self::from_pem_or_der(&cert_bytes, &key_bytes)
    }

    /// Load a CA certificate and private key (PEM or DER).
    pub fn from_pem_or_der(cert_bytes: &[u8], key_bytes: &[u8]) -> Result<Self> {
        let cert = if cert_bytes.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(cert_bytes)
                .map_err(|_| ProtocolError::Crypto("PEM certificate is not UTF-8".into()))?;
            pem_blocks(text)?
                .into_iter()
                .find(|(label, _)| label.contains("CERTIFICATE"))
                .map(|(_, der)| der)
                .ok_or_else(|| ProtocolError::Crypto("PEM contains no certificate".into()))?
        } else {
            cert_bytes.to_vec()
        };
        let key_der = if key_bytes.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(key_bytes)
                .map_err(|_| ProtocolError::Crypto("PEM key is not UTF-8".into()))?;
            pem_blocks(text)?
                .into_iter()
                .find(|(label, _)| label.contains("PRIVATE KEY"))
                .map(|(_, der)| der)
                .ok_or_else(|| ProtocolError::Crypto("PEM contains no private key".into()))?
        } else {
            key_bytes.to_vec()
        };
        let key = SigningKey::from_der(&key_der)?;
        let parsed = courierust::courierust_tls::x509::parse_certificate(&cert)
            .map_err(|e| ProtocolError::Crypto(format!("invalid CA certificate: {e}")))?;
        if parsed.is_ca != Some(true) {
            return Err(ProtocolError::Crypto(
                "certificate is not a CA (basicConstraints cA not set)".into(),
            ));
        }
        let cn = "Corduit CA".to_string();
        Ok(Self {
            key_identifier: key_identifier(&key.public_key),
            key,
            key_der,
            certificate_der: cert,
            common_name: cn,
        })
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    pub fn certificate_pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.certificate_der)
    }

    pub fn key_pem(&self) -> String {
        pkcs8_pem(&self.key_der)
    }

    /// Generate a CA and return `(authority, key_pkcs8_der)`.
    pub fn generate_with_key(common_name: &str) -> Result<(Self, Vec<u8>)> {
        let (key, key_der) = SigningKey::generate(KeyAlgorithm::EcdsaP256Sha256)?;
        let now = unix_now();
        let cert = build_self_signed_ca(&key, common_name, now - 86_400, now + 10 * 365 * 86_400)?;
        let key_identifier = key_identifier(&key.public_key);
        Ok((
            Self {
                key,
                key_der: key_der.clone(),
                certificate_der: cert,
                common_name: common_name.to_string(),
                key_identifier,
            },
            key_der,
        ))
    }

    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    /// Issue a TLS server certificate for a hostname or IP address.
    pub fn issue_server(
        &self,
        common_name: &str,
        dns_names: &[String],
        ip_addresses: &[IpAddr],
    ) -> Result<IssuedCertificate> {
        issue_server_certificate(self, common_name, dns_names, ip_addresses)
    }
}

fn key_identifier(public_key: &[u8]) -> Vec<u8> {
    let mut sha = Sha1::new();
    sha.update(public_key);
    sha.finalize().to_vec()
}

fn build_self_signed_ca(
    key: &SigningKey,
    common_name: &str,
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>> {
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let sig_alg = key.algorithm().sig_alg_identifier();
    let name = der_name(common_name);
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, format_utc_time(not_before)?.as_bytes()),
            der_tlv(0x17, format_utc_time(not_after)?.as_bytes()),
        ]
        .concat(),
    );
    let id = key_identifier(&key.public_key);
    let extensions = [
        extension(
            &[0x55, 0x1d, 0x13],
            true,
            &der_tlv(0x30, &der_tlv(0x01, &[0xff])),
        ),
        extension(&[0x55, 0x1d, 0x0f], true, &der_tlv(0x03, &[0x01, 0x06])),
        extension(&[0x55, 0x1d, 0x0e], false, &der_tlv(0x04, &id)),
    ]
    .concat();
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let tbs = der_tlv(
        0x30,
        &[
            version,
            der_tlv(0x02, &serial),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            key.spki_der(),
            der_tlv(0xa3, &der_tlv(0x30, &extensions)),
        ]
        .concat(),
    );
    let signature = key.sign(&tbs)?;
    let bit_string = der_tlv(0x03, &[&[0u8], signature.as_slice()].concat());
    Ok(der_tlv(0x30, &[tbs, sig_alg, bit_string].concat()))
}

// A CA-aware certificate builder implemented as an inherent extension on
// `CertificateAuthority` so the issuer's exact subject DER is reused.
impl CertificateAuthority {
    fn issue_with(
        &self,
        subject_key: &SigningKey,
        common_name: &str,
        dns_names: &[String],
        ip_addresses: &[IpAddr],
        not_before: i64,
        not_after: i64,
    ) -> Result<Vec<u8>> {
        let ca = courierust::courierust_tls::x509::parse_certificate(&self.certificate_der)
            .map_err(|e| ProtocolError::Crypto(format!("CA certificate invalid: {e}")))?;
        let mut serial = [0u8; 16];
        getrandom::fill(&mut serial).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        serial[0] &= 0x7f;
        serial[0] |= 0x01;
        let sig_alg = self.key.algorithm().sig_alg_identifier();
        let name = der_name(common_name);
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, format_utc_time(not_before)?.as_bytes()),
                der_tlv(0x17, format_utc_time(not_after)?.as_bytes()),
            ]
            .concat(),
        );
        let mut extensions = Vec::new();
        extensions.push(extension(&[0x55, 0x1d, 0x13], true, &der_tlv(0x30, &[])));
        let usage_bits: &[u8] = if matches!(subject_key.algorithm(), KeyAlgorithm::RsaPkcs1Sha256) {
            &[0xa0]
        } else {
            &[0x80]
        };
        let unused_bits = if matches!(subject_key.algorithm(), KeyAlgorithm::RsaPkcs1Sha256) {
            5u8
        } else {
            7u8
        };
        extensions.push(extension(
            &[0x55, 0x1d, 0x0f],
            true,
            &der_tlv(0x03, &[unused_bits, usage_bits[0]]),
        ));
        extensions.push(extension(
            &[0x55, 0x1d, 0x25],
            false,
            &der_tlv(
                0x30,
                &der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
            ),
        ));
        if !dns_names.is_empty() || !ip_addresses.is_empty() {
            let mut names = Vec::new();
            for name in dns_names {
                names.extend_from_slice(&der_tlv(0x82, name.as_bytes()));
            }
            for ip in ip_addresses {
                match ip {
                    IpAddr::V4(ip) => names.extend_from_slice(&der_tlv(0x87, &ip.octets())),
                    IpAddr::V6(ip) => names.extend_from_slice(&der_tlv(0x87, &ip.octets())),
                }
            }
            extensions.push(extension(
                &[0x55, 0x1d, 0x11],
                false,
                &der_tlv(0x30, &names),
            ));
        }
        extensions.push(extension(
            &[0x55, 0x1d, 0x0e],
            false,
            &der_tlv(0x04, &key_identifier(&subject_key.public_key)),
        ));
        extensions.push(extension(
            &[0x55, 0x1d, 0x23],
            false,
            &der_tlv(0x30, &der_tlv(0x80, &self.key_identifier)),
        ));
        let extensions_der = der_tlv(0x30, &extensions.concat());
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let tbs = der_tlv(
            0x30,
            &[
                version,
                der_tlv(0x02, &serial),
                sig_alg.clone(),
                der_tlv(0x30, &ca.subject_der),
                validity,
                name,
                subject_key.spki_der(),
                der_tlv(0xa3, &extensions_der),
            ]
            .concat(),
        );
        let signature = self.key.sign(&tbs)?;
        let bit_string = der_tlv(0x03, &[&[0u8], signature.as_slice()].concat());
        Ok(der_tlv(0x30, &[tbs, sig_alg, bit_string].concat()))
    }
}

/// Issue a server certificate using the CA's exact subject DN.
pub fn issue_server_certificate(
    ca: &CertificateAuthority,
    common_name: &str,
    dns_names: &[String],
    ip_addresses: &[IpAddr],
) -> Result<IssuedCertificate> {
    let (key, key_pkcs8_der) = SigningKey::generate(KeyAlgorithm::EcdsaP256Sha256)?;
    let now = unix_now();
    let cert = ca.issue_with(
        &key,
        common_name,
        dns_names,
        ip_addresses,
        now - 86_400,
        now + 365 * 86_400,
    )?;
    let identity = courierust::courierust_tls::Identity::from_der(
        vec![cert.clone(), ca.certificate_der.clone()],
        key_pkcs8_der.clone(),
    )
    .map_err(|e| ProtocolError::Crypto(format!("issued identity rejected: {e}")))?;
    Ok(IssuedCertificate {
        certificate_der: cert,
        key_pkcs8_der,
        identity,
    })
}

/// Verify a certificate chain against roots at `now`, returning the parsed
/// leaf certificate.
pub fn verify_certificate_chain(roots: &[Vec<u8>], chain: &[Vec<u8>], now: i64) -> Result<Vec<u8>> {
    if chain.is_empty() {
        return Err(ProtocolError::Crypto("empty certificate chain".into()));
    }
    let mut store = courierust::courierust_tls::RootStore::new();
    for root in roots {
        store.add_der(root.clone());
    }
    let mut full = chain.to_vec();
    if full.len() == 1
        && let Ok(leaf) = courierust::courierust_tls::x509::parse_certificate(&chain[0])
    {
        for root in roots {
            if let Ok(root_cert) = courierust::courierust_tls::x509::parse_certificate(root)
                && root_cert.subject_der == leaf.issuer_der
            {
                full.push(root.clone());
                break;
            }
        }
    }
    courierust::courierust_tls::x509::validate_chain(&store, &full, now)
        .map_err(|e| ProtocolError::Crypto(format!("certificate chain invalid: {e}")))?;
    Ok(full.remove(0))
}

/// Verify an IKEv2 AUTH signature against a leaf certificate's public key.
pub fn verify_ikev2_signature(
    cert_der: &[u8],
    auth_method: u8,
    signed_octets: &[u8],
    signature: &[u8],
) -> Result<()> {
    let cert = courierust::courierust_tls::x509::parse_certificate(cert_der)
        .map_err(|e| ProtocolError::Crypto(format!("invalid peer certificate: {e}")))?;
    let spki = &cert.spki;
    match auth_method {
        1 => {
            // RFC 7296 §3.8: classic RSA Digital Signature uses
            // RSASSA-PKCS1-v1_5 with SHA-1 by default. Accept the SHA-2
            // family too for peers that use a different classic hash.
            for algorithm in [
                &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                &signature::RSA_PKCS1_2048_8192_SHA256,
                &signature::RSA_PKCS1_2048_8192_SHA384,
                &signature::RSA_PKCS1_2048_8192_SHA512,
            ] {
                if signature::UnparsedPublicKey::new(algorithm, &spki.key)
                    .verify(signed_octets, signature)
                    .is_ok()
                {
                    return Ok(());
                }
            }
            Err(ProtocolError::AuthFailed)
        }
        9 => signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &spki.key)
            .verify(signed_octets, signature)
            .map_err(|_| ProtocolError::AuthFailed),
        10 => signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, &spki.key)
            .verify(signed_octets, signature)
            .map_err(|_| ProtocolError::AuthFailed),
        14 => verify_rfc7427_signature(&spki.key, signed_octets, signature),
        _ => Err(ProtocolError::Protocol(format!(
            "unsupported IKEv2 certificate signature method {auth_method}"
        ))),
    }
}

/// Borrow the complete SubjectPublicKeyInfo TLV from the original certificate.
/// Hashing just the key bits would omit the algorithm and its parameters.
fn spki_der(cert_der: &[u8]) -> Result<&[u8]> {
    let (tag, cert_body) = read_tlv(cert_der)
        .ok_or_else(|| ProtocolError::Crypto("malformed X.509 certificate".into()))?;
    if tag != 0x30 {
        return Err(ProtocolError::Crypto(
            "X.509 certificate is not a DER sequence".into(),
        ));
    }
    let mut pos = 0usize;
    let (tbs_tag, tbs_body) = read_tlv_at(cert_body, &mut pos)
        .ok_or_else(|| ProtocolError::Crypto("X.509 certificate lacks TBS".into()))?;
    if tbs_tag != 0x30 {
        return Err(ProtocolError::Crypto(
            "X.509 TBSCertificate is not a sequence".into(),
        ));
    }
    let mut p = 0usize;
    let (first_tag, _) = read_tlv_at(tbs_body, &mut p)
        .ok_or_else(|| ProtocolError::Crypto("truncated X.509 TBSCertificate".into()))?;
    if first_tag != 0xa0 {
        p = 0;
    }
    for _ in 0..5 {
        read_tlv_at(tbs_body, &mut p)
            .ok_or_else(|| ProtocolError::Crypto("truncated X.509 TBSCertificate".into()))?;
    }
    let start = p;
    let (spki_tag, _) = read_tlv_at(tbs_body, &mut p)
        .ok_or_else(|| ProtocolError::Crypto("X.509 certificate lacks SPKI".into()))?;
    if spki_tag != 0x30 {
        return Err(ProtocolError::Crypto(
            "X.509 SubjectPublicKeyInfo is not a sequence".into(),
        ));
    }
    Ok(&tbs_body[start..p])
}

/// Additional constraint on a leaf which has already passed TLS verification.
pub(crate) fn matches_spki(leaf: Option<&[u8]>, pins: &[[u8; 32]]) -> bool {
    pins.is_empty()
        || leaf
            .and_then(|der| spki_der(der).ok())
            .is_some_and(|spki| pins.contains(&crate::crypto::hash::Sha256::digest(spki)))
}

/// SHA-1 hash of a certificate's SubjectPublicKeyInfo, used as the
/// Certification Authority indicator in an IKEv2 CERTREQ payload.
pub fn spki_sha1(cert_der: &[u8]) -> Result<[u8; 20]> {
    Ok(Sha1::digest(spki_der(cert_der)?))
}

/// Build an IKEv2 CERTREQ payload body for X.509 trust anchors.
pub fn certificate_request_body(roots: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + roots.len() * 20);
    out.push(4);
    for root in roots {
        out.extend_from_slice(&spki_sha1(root)?);
    }
    Ok(out)
}

/// Verify an RFC 7427 Digital Signature (method 14): the payload starts with
/// a one-byte length, the DER AlgorithmIdentifier, then the signature value.
fn verify_rfc7427_signature(public_key: &[u8], signed_octets: &[u8], data: &[u8]) -> Result<()> {
    let (&alg_len, rest) = data.split_first().ok_or(ProtocolError::AuthFailed)?;
    let alg_len = usize::from(alg_len);
    if alg_len == 0 || alg_len > rest.len() {
        return Err(ProtocolError::AuthFailed);
    }
    let (alg, signature) = rest.split_at(alg_len);
    if signature.is_empty() {
        return Err(ProtocolError::AuthFailed);
    }
    let mut pos = 0usize;
    let (seq_tag, seq_body) = read_tlv_at(alg, &mut pos).ok_or(ProtocolError::AuthFailed)?;
    if seq_tag != 0x30 || pos != alg.len() {
        return Err(ProtocolError::AuthFailed);
    }
    let mut oid_pos = 0usize;
    let (oid_tag, oid) = read_tlv_at(seq_body, &mut oid_pos).ok_or(ProtocolError::AuthFailed)?;
    if oid_tag != 0x06 {
        return Err(ProtocolError::AuthFailed);
    }
    let verify = |algorithm: &'static dyn signature::VerificationAlgorithm| -> Result<()> {
        signature::UnparsedPublicKey::new(algorithm, public_key)
            .verify(signed_octets, signature)
            .map_err(|_| ProtocolError::AuthFailed)
    };
    if oid == [0x2b, 0x65, 0x70] {
        return verify(&signature::ED25519);
    }
    if oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] {
        return verify(&signature::ECDSA_P256_SHA256_ASN1);
    }
    if oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] {
        return verify(&signature::ECDSA_P384_SHA384_ASN1);
    }
    if oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] {
        return verify(&signature::RSA_PKCS1_2048_8192_SHA256);
    }
    if oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] {
        return verify(&signature::RSA_PKCS1_2048_8192_SHA384);
    }
    if oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] {
        return verify(&signature::RSA_PKCS1_2048_8192_SHA512);
    }
    Err(ProtocolError::AuthFailed)
}

/// Verify an Ed25519 / generic signature with raw SPKI bytes when needed.
pub fn verify_with_algorithm(
    algorithm: &'static dyn signature::VerificationAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    signature::UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature)
        .map_err(|_| ProtocolError::AuthFailed)
}

/// Verify that `public_key` matches the leaf certificate's SPKI.
pub fn key_matches_certificate(cert_der: &[u8], key: &SigningKey) -> bool {
    courierust::courierust_tls::x509::parse_certificate(cert_der)
        .map(|cert| cert.spki.key == key.public_key)
        .unwrap_or(false)
}

/// PEM-encode `label` + DER bytes.
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = courierust::courierust_crypto::base64::encode(der);
    let mut out = String::new();
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Encode a PKCS#8 key directly as PEM.
pub fn pkcs8_pem(der: &[u8]) -> String {
    pem_encode("PRIVATE KEY", der)
}

fn pem_blocks(text: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut blocks = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let label = rest
                .strip_suffix("-----")
                .ok_or_else(|| ProtocolError::Crypto("malformed PEM header".into()))?;
            current = Some((label.to_string(), String::new()));
        } else if line.starts_with("-----END ") {
            let Some((label, body)) = current.take() else {
                return Err(ProtocolError::Crypto("unexpected PEM footer".into()));
            };
            let der = crate::crypto::codec::base64_decode(&body)
                .ok_or_else(|| ProtocolError::Crypto("invalid PEM base64".into()))?;
            blocks.push((label, der));
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
        }
    }
    if current.is_some() {
        return Err(ProtocolError::Crypto("unterminated PEM block".into()));
    }
    Ok(blocks)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8])> {
    let mut pos = 0;
    let (tag, content) = read_tlv_at(input, &mut pos)?;
    (pos == input.len()).then_some((tag, content))
}

fn read_tlv_at<'a>(input: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *input.get(*pos)?;
    *pos += 1;
    let first = *input.get(*pos)?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > size_of::<usize>() {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | *input.get(*pos)? as usize;
            *pos += 1;
        }
        len
    };
    let end = pos.checked_add(len)?;
    let content = input.get(*pos..end)?;
    *pos = end;
    Some((tag, content))
}

/// Report Key Usage and Extended Key Usage presence in a signed TBSCertificate.
#[cfg(any(feature = "tls13", feature = "quic"))]
pub(super) fn usage_extensions(tbs: &[u8]) -> Option<(bool, bool)> {
    let (0x30, fields) = read_tlv(tbs)? else {
        return None;
    };
    let mut pos = 0;
    while pos < fields.len() {
        let (tag, content) = read_tlv_at(fields, &mut pos)?;
        if tag != 0xa3 {
            continue;
        }
        let (0x30, extensions) = read_tlv(content)? else {
            return None;
        };
        if pos != fields.len() {
            return None;
        }
        let mut extended_key_usage = false;
        let mut key_usage = false;
        let mut offset = 0;
        while offset < extensions.len() {
            let (0x30, extension) = read_tlv_at(extensions, &mut offset)? else {
                return None;
            };
            let (0x06, oid) = read_tlv_at(extension, &mut 0)? else {
                return None;
            };
            let present = match oid {
                [0x55, 0x1d, 0x0f] => &mut key_usage,
                [0x55, 0x1d, 0x25] => &mut extended_key_usage,
                _ => continue,
            };
            if std::mem::replace(present, true) {
                return None;
            }
        }
        return Some((key_usage, extended_key_usage));
    }
    Some((false, false))
}

fn der_name(common_name: &str) -> Vec<u8> {
    let atv = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0c, common_name.as_bytes()),
        ]
        .concat(),
    );
    let rdn = der_tlv(0x31, &atv);
    der_tlv(0x30, &rdn)
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_tlv(0x06, oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, value));
    der_tlv(0x30, &parts.concat())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format Unix time as DER UTCTime (`YYMMDDHHMMSSZ`).
fn format_utc_time(secs: i64) -> Result<String> {
    if secs < 0 {
        return Err(ProtocolError::Crypto("negative certificate time".into()));
    }
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    if !(1950..=2049).contains(&year) {
        return Err(ProtocolError::Crypto(
            "certificate time outside UTCTime".into(),
        ));
    }
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    Ok(format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year % 100,
        month,
        day,
        hour,
        minute,
        second
    ))
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_pins_match_der_spki_for_ec_and_rsa() {
        // Node.js X509Certificate.publicKey.export({type:'spki',format:'der'}).
        let ec = include_bytes!("tls13/testdata/ec_cert.der");
        let rsa = include_bytes!("tls13/testdata/rsa_cert.der");
        let pins = [
            "pK3VvQ9VQrKyQDqf/93GtV166XsYtcRbkNk9WYkyFRw=",
            "WuWokEW3B1lEZcAZHeo62RD8SBCz889rKtq66+TfE58=",
        ]
        .map(|s| {
            crate::crypto::codec::base64_decode(s)
                .unwrap()
                .try_into()
                .unwrap()
        });
        assert!(matches_spki(Some(ec), &pins[..1]));
        assert!(matches_spki(Some(rsa), &pins));
        assert!(!matches_spki(Some(ec), &pins[1..]));
        assert!(!matches_spki(Some(rsa), &pins[..1]));
        assert!(!matches_spki(None, &pins));
        assert!(!matches_spki(Some(&ec[..ec.len() - 1]), &pins));
        assert!(matches_spki(None, &[]));
    }

    #[test]
    fn ca_and_leaf_certificates_validate_with_courierust() {
        let (ca, _) = CertificateAuthority::generate_with_key("Corduit Test CA").unwrap();
        let leaf = issue_server_certificate(
            &ca,
            "example.com",
            &["example.com".into(), "*.example.com".into()],
            &["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let roots = vec![ca.certificate_der().to_vec()];
        let chain = vec![leaf.certificate_der.clone(), ca.certificate_der().to_vec()];
        let verified = verify_certificate_chain(&roots, &chain, unix_now()).unwrap();
        assert_eq!(verified, leaf.certificate_der);
        let parsed =
            courierust::courierust_tls::x509::parse_certificate(&leaf.certificate_der).unwrap();
        assert!(parsed.dns_names.iter().any(|n| n == "example.com"));
        assert!(parsed.dns_names.iter().any(|n| n == "*.example.com"));
        assert_eq!(parsed.ip_names, vec![vec![127, 0, 0, 1]]);
        assert!(!parsed.unknown_critical);
        assert!(parsed.is_ca != Some(true));

        let other = CertificateAuthority::generate("Other CA").unwrap();
        assert!(
            verify_certificate_chain(&[other.certificate_der().to_vec()], &chain, unix_now())
                .is_err()
        );
    }

    #[test]
    fn signing_key_round_trips_pkcs8_for_supported_algorithms() {
        for alg in [
            KeyAlgorithm::EcdsaP256Sha256,
            KeyAlgorithm::EcdsaP384Sha384,
            KeyAlgorithm::Ed25519,
        ] {
            let (key, pkcs8) = SigningKey::generate(alg).unwrap();
            let loaded = SigningKey::from_der(&pkcs8).unwrap();
            assert_eq!(loaded.algorithm(), alg);
            assert_eq!(loaded.public_key_bytes(), key.public_key_bytes());
            let sig = loaded.sign(b"hello").unwrap();
            assert!(!sig.is_empty());
        }
    }

    #[test]
    fn signing_key_parses_test_fixture_pkcs8() {
        let ec = include_bytes!("tls13/testdata/ec_key.der");
        let key = SigningKey::from_der(ec).unwrap();
        assert!(matches!(
            key.algorithm(),
            KeyAlgorithm::Ed25519 | KeyAlgorithm::EcdsaP256Sha256
        ));
        let rsa = include_bytes!("tls13/testdata/rsa_key.der");
        let _ = SigningKey::from_der(rsa);
    }
}
