//! IKEv2 cryptographic transform negotiation, PRFs, integrity algorithms,
//! and key derivation.

use alloc::vec::Vec;

use crate::crypto::aead::{Aead, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use crate::crypto::hash::{Sha256, Sha384, Sha512};
use crate::crypto::mac::Hmac;
use crate::crypto::stream::{Cbc, Ctr};
use crate::protocol::error::{ProtocolError, Result};

use super::{Attribute, Proposal, Transform, transform};

/// Encryption transform identifiers (IANA IKEv2 Transform Type 1).
pub mod encryption_id {
    pub const AES_CBC: u16 = 12;
    pub const AES_GCM_16: u16 = 20;
    pub const CHACHA20_POLY1305: u16 = 28;
}

/// PRF transform identifiers (IANA IKEv2 Transform Type 2).
pub mod prf_id {
    pub const HMAC_SHA2_256: u16 = 5;
    pub const HMAC_SHA2_384: u16 = 6;
    pub const HMAC_SHA2_512: u16 = 7;
}

/// Integrity transform identifiers (IANA IKEv2 Transform Type 3).
pub mod integrity_id {
    pub const HMAC_SHA2_256_128: u16 = 12;
    pub const HMAC_SHA2_384_192: u16 = 13;
    pub const HMAC_SHA2_512_256: u16 = 14;
}

/// Key Length attribute in a transform (IANA IKEv2 Transform Attribute Type).
pub const ATTR_KEY_LENGTH: u16 = 14;

/// A negotiated encryption algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    AesCbc128,
    AesCbc256,
    AesGcm128,
    AesGcm256,
    ChaCha20Poly1305,
}

impl Encryption {
    pub fn transform_id(self) -> u16 {
        match self {
            Self::AesCbc128 | Self::AesCbc256 => encryption_id::AES_CBC,
            Self::AesGcm128 | Self::AesGcm256 => encryption_id::AES_GCM_16,
            Self::ChaCha20Poly1305 => encryption_id::CHACHA20_POLY1305,
        }
    }

    pub fn key_length_bits(self) -> u16 {
        match self {
            Self::AesCbc128 | Self::AesGcm128 => 128,
            Self::AesCbc256 | Self::AesGcm256 | Self::ChaCha20Poly1305 => 256,
        }
    }

    /// Raw cipher key bytes.
    pub fn key_len(self) -> usize {
        self.key_length_bits() as usize / 8
    }

    /// Implicit salt bytes appended to the key material for AEAD modes.
    pub fn salt_len(self) -> usize {
        match self {
            Self::AesCbc128 | Self::AesCbc256 => 0,
            Self::AesGcm128 | Self::AesGcm256 => 4,
            Self::ChaCha20Poly1305 => 4,
        }
    }

    /// Size of the per-message IV carried in the encrypted payload.
    pub fn iv_len(self) -> usize {
        match self {
            Self::AesCbc128 | Self::AesCbc256 => 16,
            Self::AesGcm128 | Self::AesGcm256 | Self::ChaCha20Poly1305 => 8,
        }
    }

    /// Cipher block size (1 for stream-like AEAD modes).
    pub fn block_size(self) -> usize {
        match self {
            Self::AesCbc128 | Self::AesCbc256 => 16,
            _ => 1,
        }
    }

    pub fn is_aead(self) -> bool {
        !matches!(self, Self::AesCbc128 | Self::AesCbc256)
    }

    pub fn tag_len(self) -> usize {
        if self.is_aead() { 16 } else { 0 }
    }

    /// Bytes of encrypting key material (including AEAD salt) taken from
    /// the derived key stream for each direction.
    pub fn key_material_len(self) -> usize {
        self.key_len() + self.salt_len()
    }

    pub fn from_id(id: u16, key_bits: u16) -> Option<Self> {
        match (id, key_bits) {
            (encryption_id::AES_CBC, 128) => Some(Self::AesCbc128),
            (encryption_id::AES_CBC, 256) => Some(Self::AesCbc256),
            (encryption_id::AES_GCM_16, 128) => Some(Self::AesGcm128),
            (encryption_id::AES_GCM_16, 256) => Some(Self::AesGcm256),
            (encryption_id::CHACHA20_POLY1305, 256) => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    fn transform(self) -> Transform {
        Transform {
            type_id: transform::ENCRYPTION,
            transform_id: self.transform_id(),
            attributes: vec![Attribute {
                type_id: ATTR_KEY_LENGTH,
                value: self.key_length_bits().to_be_bytes().to_vec(),
            }],
        }
    }
}

/// A negotiated pseudorandom function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl Prf {
    pub fn transform_id(self) -> u16 {
        match self {
            Self::HmacSha256 => prf_id::HMAC_SHA2_256,
            Self::HmacSha384 => prf_id::HMAC_SHA2_384,
            Self::HmacSha512 => prf_id::HMAC_SHA2_512,
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            prf_id::HMAC_SHA2_256 => Some(Self::HmacSha256),
            prf_id::HMAC_SHA2_384 => Some(Self::HmacSha384),
            prf_id::HMAC_SHA2_512 => Some(Self::HmacSha512),
            _ => None,
        }
    }

    pub fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::HmacSha256 => {
                let mut out = [0u8; 32];
                Hmac::<Sha256>::mac_into(key, data, &mut out);
                out.to_vec()
            }
            Self::HmacSha384 => {
                let mut out = [0u8; 48];
                Hmac::<Sha384>::mac_into(key, data, &mut out);
                out.to_vec()
            }
            Self::HmacSha512 => {
                let mut out = [0u8; 64];
                Hmac::<Sha512>::mac_into(key, data, &mut out);
                out.to_vec()
            }
        }
    }

    /// RFC 7296 §2.13 PRF+ expansion.
    pub fn prf_plus(self, key: &[u8], seed: &[u8], length: usize) -> Result<Vec<u8>> {
        if length > 8192 {
            return Err(ProtocolError::Protocol(
                "IKEv2 PRF+ output exceeds bound".into(),
            ));
        }
        let mut out = Vec::with_capacity(length);
        let mut previous = Vec::new();
        let mut counter = 1u8;
        while out.len() < length {
            let mut input = Vec::with_capacity(previous.len() + seed.len() + 1);
            input.extend_from_slice(&previous);
            input.extend_from_slice(seed);
            input.push(counter);
            previous = self.mac(key, &input);
            out.extend_from_slice(&previous);
            counter = counter
                .checked_add(1)
                .ok_or_else(|| ProtocolError::Protocol("IKEv2 PRF+ counter overflow".into()))?;
        }
        out.truncate(length);
        Ok(out)
    }

    fn transform(self) -> Transform {
        Transform {
            type_id: transform::PSEUDO_RANDOM_FUNCTION,
            transform_id: self.transform_id(),
            attributes: Vec::new(),
        }
    }
}

/// A negotiated integrity algorithm (used only with non-AEAD ciphers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    HmacSha256_128,
    HmacSha384_192,
    HmacSha512_256,
}

impl Integrity {
    pub fn transform_id(self) -> u16 {
        match self {
            Self::HmacSha256_128 => integrity_id::HMAC_SHA2_256_128,
            Self::HmacSha384_192 => integrity_id::HMAC_SHA2_384_192,
            Self::HmacSha512_256 => integrity_id::HMAC_SHA2_512_256,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::HmacSha256_128 => 32,
            Self::HmacSha384_192 => 48,
            Self::HmacSha512_256 => 64,
        }
    }

    pub fn mac_len(self) -> usize {
        match self {
            Self::HmacSha256_128 => 16,
            Self::HmacSha384_192 => 24,
            Self::HmacSha512_256 => 32,
        }
    }

    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            integrity_id::HMAC_SHA2_256_128 => Some(Self::HmacSha256_128),
            integrity_id::HMAC_SHA2_384_192 => Some(Self::HmacSha384_192),
            integrity_id::HMAC_SHA2_512_256 => Some(Self::HmacSha512_256),
            _ => None,
        }
    }

    pub fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut full = match self {
            Self::HmacSha256_128 => {
                let mut out = [0u8; 32];
                Hmac::<Sha256>::mac_into(key, data, &mut out);
                out.to_vec()
            }
            Self::HmacSha384_192 => {
                let mut out = [0u8; 48];
                Hmac::<Sha384>::mac_into(key, data, &mut out);
                out.to_vec()
            }
            Self::HmacSha512_256 => {
                let mut out = [0u8; 64];
                Hmac::<Sha512>::mac_into(key, data, &mut out);
                out.to_vec()
            }
        };
        full.truncate(self.mac_len());
        full
    }

    fn transform(self) -> Transform {
        Transform {
            type_id: transform::INTEGRITY,
            transform_id: self.transform_id(),
            attributes: Vec::new(),
        }
    }
}

/// One complete cryptographic proposal for IKE or ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    pub encryption: Encryption,
    pub prf: Prf,
    pub integrity: Option<Integrity>,
    pub dh_group: Option<u16>,
}

impl Suite {
    /// Default production preference: AEAD first, then CBC + HMAC.
    pub fn defaults() -> Vec<Self> {
        let mut suites = Vec::new();
        // AES-256-GCM / AES-128-GCM with SHA-256..512 PRFs over Curve25519
        // and MODP-2048.
        for prf in [Prf::HmacSha256, Prf::HmacSha384, Prf::HmacSha512] {
            for group in [31u16, 14] {
                suites.push(Self {
                    encryption: Encryption::AesGcm256,
                    prf,
                    integrity: None,
                    dh_group: Some(group),
                });
                suites.push(Self {
                    encryption: Encryption::AesGcm128,
                    prf,
                    integrity: None,
                    dh_group: Some(group),
                });
            }
        }
        for prf in [Prf::HmacSha256, Prf::HmacSha384, Prf::HmacSha512] {
            for group in [31u16, 14] {
                suites.push(Self {
                    encryption: Encryption::ChaCha20Poly1305,
                    prf,
                    integrity: None,
                    dh_group: Some(group),
                });
            }
        }
        for (enc, integ) in [
            (Encryption::AesCbc256, Integrity::HmacSha256_128),
            (Encryption::AesCbc128, Integrity::HmacSha256_128),
            (Encryption::AesCbc256, Integrity::HmacSha384_192),
            (Encryption::AesCbc128, Integrity::HmacSha384_192),
            (Encryption::AesCbc256, Integrity::HmacSha512_256),
        ] {
            for prf in [Prf::HmacSha256, Prf::HmacSha384, Prf::HmacSha512] {
                for group in [31u16, 14] {
                    suites.push(Self {
                        encryption: enc,
                        prf,
                        integrity: Some(integ),
                        dh_group: Some(group),
                    });
                }
            }
        }
        suites
    }

    /// Build the SA proposal for an IKE SA offer.
    pub fn ike_proposal(&self, number: u8) -> Proposal {
        let mut transforms = vec![self.encryption.transform(), self.prf.transform()];
        if let Some(integrity) = self.integrity {
            transforms.push(integrity.transform());
        }
        if let Some(group) = self.dh_group {
            transforms.push(Transform {
                type_id: transform::DIFFIE_HELLMAN,
                transform_id: group,
                attributes: Vec::new(),
            });
        }
        Proposal {
            number,
            protocol_id: 1,
            spi: Vec::new(),
            transforms,
        }
    }

    /// Build the SA proposal for an ESP Child SA offer.
    pub fn esp_proposal(&self, number: u8, spi: u32) -> Proposal {
        let mut transforms = vec![self.encryption.transform()];
        if let Some(integrity) = self.integrity {
            transforms.push(integrity.transform());
        }
        if let Some(group) = self.dh_group {
            transforms.push(Transform {
                type_id: transform::DIFFIE_HELLMAN,
                transform_id: group,
                attributes: Vec::new(),
            });
        }
        // We only implement 32-bit sequence numbers. Several responders
        // (including strongSwan) require the explicit NO_EXT_SEQ transform
        // instead of treating an omitted ESN transform as "no".
        transforms.push(Transform {
            type_id: transform::EXTENDED_SEQUENCE_NUMBERS,
            transform_id: 0,
            attributes: Vec::new(),
        });
        Proposal {
            number,
            protocol_id: 3,
            spi: spi.to_be_bytes().to_vec(),
            transforms,
        }
    }

    /// Parse the selected proposal returned by a responder. `allow_dh`
    /// controls whether a DH transform is mandatory (IKESA_INIT / CREATE_CHILD_SA)
    /// or ignored (IKE_AUTH / first Child SA).
    pub fn from_proposal(proposal: &Proposal, protocol_id: u8, allow_dh: bool) -> Result<Self> {
        if proposal.protocol_id != protocol_id {
            return Err(ProtocolError::Protocol(
                "IKEv2 responder selected wrong protocol".into(),
            ));
        }
        let mut encryption = None;
        let mut prf = None;
        let mut integrity = None;
        let mut dh_group = None;
        for transform in &proposal.transforms {
            match transform.type_id {
                transform::ENCRYPTION => {
                    let key_bits = transform
                        .attributes
                        .iter()
                        .find(|a| a.type_id == ATTR_KEY_LENGTH)
                        .and_then(|a| {
                            (a.value.len() == 2)
                                .then(|| u16::from_be_bytes([a.value[0], a.value[1]]))
                        })
                        .unwrap_or(128);
                    encryption = Some(
                        Encryption::from_id(transform.transform_id, key_bits).ok_or_else(|| {
                            ProtocolError::Protocol("unsupported IKEv2 encryption transform".into())
                        })?,
                    );
                }
                transform::PSEUDO_RANDOM_FUNCTION => {
                    prf =
                        Some(Prf::from_id(transform.transform_id).ok_or_else(|| {
                            ProtocolError::Protocol("unsupported IKEv2 PRF".into())
                        })?);
                }
                transform::INTEGRITY => {
                    integrity =
                        Some(Integrity::from_id(transform.transform_id).ok_or_else(|| {
                            ProtocolError::Protocol("unsupported IKEv2 integrity transform".into())
                        })?);
                }
                transform::DIFFIE_HELLMAN if allow_dh => {
                    dh_group = Some(transform.transform_id);
                }
                transform::EXTENDED_SEQUENCE_NUMBERS => {
                    if transform.transform_id != 0 {
                        return Err(ProtocolError::Protocol(
                            "IKEv2 extended sequence numbers are not supported".into(),
                        ));
                    }
                }
                _ => {
                    if allow_dh {
                        return Err(ProtocolError::Protocol("unexpected IKEv2 transform".into()));
                    }
                }
            }
        }
        let encryption = encryption
            .ok_or_else(|| ProtocolError::Protocol("IKEv2 SA lacks encryption".into()))?;
        // ESP proposals do not carry a PRF transform. Child-SA KEYMAT uses
        // the PRF negotiated by the parent IKE SA, which the session layer
        // replaces after parsing this proposal. IKE proposals must carry PRF.
        let prf = match prf {
            Some(prf) => prf,
            None if protocol_id == 3 => Prf::HmacSha256,
            None => return Err(ProtocolError::Protocol("IKEv2 SA lacks PRF".into())),
        };
        if encryption.is_aead() && integrity.is_some() {
            return Err(ProtocolError::Protocol(
                "AEAD IKEv2 suite must not include an integrity transform".into(),
            ));
        }
        if !encryption.is_aead() && integrity.is_none() {
            return Err(ProtocolError::Protocol(
                "CBC IKEv2 suite requires an integrity transform".into(),
            ));
        }
        if allow_dh && dh_group.is_none() {
            return Err(ProtocolError::Protocol("IKEv2 SA lacks a DH group".into()));
        }
        if let Some(group) = dh_group
            && !super::dh::supports_group(group)
        {
            return Err(ProtocolError::Protocol(format!(
                "unsupported IKEv2 DH group {group}"
            )));
        }
        Ok(Self {
            encryption,
            prf,
            integrity,
            dh_group,
        })
    }
}

/// Derived IKE SA keys. `sk_ei` / `sk_er` include the implicit 4-byte AEAD
/// salt when the negotiated cipher is AEAD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IkeKeys {
    pub sk_d: Vec<u8>,
    pub sk_ai: Vec<u8>,
    pub sk_ar: Vec<u8>,
    pub sk_ei: Vec<u8>,
    pub sk_er: Vec<u8>,
    pub sk_pi: Vec<u8>,
    pub sk_pr: Vec<u8>,
}

fn validate_ike_key_material(nonce_i: &[u8], nonce_r: &[u8], dh_shared: &[u8]) -> Result<Vec<u8>> {
    if nonce_i.len() < 16 || nonce_i.len() > 256 || nonce_r.len() < 16 || nonce_r.len() > 256 {
        return Err(ProtocolError::Protocol("invalid IKEv2 nonce length".into()));
    }
    if dh_shared.is_empty() {
        return Err(ProtocolError::Protocol("empty DH shared secret".into()));
    }
    let mut nonces = Vec::with_capacity(nonce_i.len() + nonce_r.len());
    nonces.extend_from_slice(nonce_i);
    nonces.extend_from_slice(nonce_r);
    Ok(nonces)
}

fn expand_ike_keys(
    suite: &Suite,
    nonces: &[u8],
    skeyseed: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> Result<IkeKeys> {
    let mut seed = Vec::with_capacity(nonces.len() + 16);
    seed.extend_from_slice(nonces);
    seed.extend_from_slice(&spi_i.to_be_bytes());
    seed.extend_from_slice(&spi_r.to_be_bytes());

    let prf_len = suite.prf.output_len();
    let integ_len = suite.integrity.map_or(0, |i| i.key_len());
    let enc_len = suite.encryption.key_material_len();
    let total = prf_len + 2 * integ_len + 2 * enc_len + 2 * prf_len;
    let material = suite.prf.prf_plus(skeyseed, &seed, total)?;
    let mut offset = 0;
    let mut take = |len: usize| {
        let slice = material[offset..offset + len].to_vec();
        offset += len;
        slice
    };
    Ok(IkeKeys {
        sk_d: take(prf_len),
        sk_ai: take(integ_len),
        sk_ar: take(integ_len),
        sk_ei: take(enc_len),
        sk_er: take(enc_len),
        sk_pi: take(prf_len),
        sk_pr: take(prf_len),
    })
}

/// RFC 7296 §2.14 key derivation for an IKE SA.
pub fn derive_ike_keys(
    suite: &Suite,
    nonce_i: &[u8],
    nonce_r: &[u8],
    dh_shared: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> Result<IkeKeys> {
    let nonces = validate_ike_key_material(nonce_i, nonce_r, dh_shared)?;
    let skeyseed = suite.prf.mac(&nonces, dh_shared);
    expand_ike_keys(suite, &nonces, &skeyseed, spi_i, spi_r)
}

/// RFC 7296 §2.18 key derivation for an IKE SA rekeyed through
/// CREATE_CHILD_SA. SKEYSEED is keyed with the old IKE SA's SK_d using the
/// old IKE SA's PRF; PRF+ expansion uses the new IKE SA's PRF and algorithms.
#[allow(clippy::too_many_arguments)]
pub fn derive_ike_keys_rekey(
    old_prf: Prf,
    new_suite: &Suite,
    old_sk_d: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    dh_shared: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> Result<IkeKeys> {
    if old_sk_d.is_empty() {
        return Err(ProtocolError::Protocol("empty old IKE SK_d".into()));
    }
    let nonces = validate_ike_key_material(nonce_i, nonce_r, dh_shared)?;
    let mut skeyseed_input = Vec::with_capacity(dh_shared.len() + nonces.len());
    skeyseed_input.extend_from_slice(dh_shared);
    skeyseed_input.extend_from_slice(&nonces);
    let skeyseed = old_prf.mac(old_sk_d, &skeyseed_input);
    expand_ike_keys(new_suite, &nonces, &skeyseed, spi_i, spi_r)
}

/// Derived Child SA (ESP) keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildKeys {
    pub ei: Vec<u8>,
    pub er: Vec<u8>,
    pub ai: Vec<u8>,
    pub ar: Vec<u8>,
}

/// RFC 7296 §2.17 KEYMAT derivation for a Child SA.
pub fn derive_child_keys(
    suite: &Suite,
    sk_d: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    dh_shared: Option<&[u8]>,
) -> Result<ChildKeys> {
    let mut seed = Vec::new();
    if let Some(dh) = dh_shared {
        seed.extend_from_slice(dh);
    }
    seed.extend_from_slice(nonce_i);
    seed.extend_from_slice(nonce_r);
    let enc_len = suite.encryption.key_material_len();
    let integ_len = suite.integrity.map_or(0, |i| i.key_len());
    let material = suite
        .prf
        .prf_plus(sk_d, &seed, 2 * enc_len + 2 * integ_len)?;
    let mut offset = 0;
    let mut take = |len: usize| {
        let slice = material[offset..offset + len].to_vec();
        offset += len;
        slice
    };
    // RFC 7296 §2.17: initiator->responder keys (encryption then integrity)
    // precede responder->initiator keys.
    Ok(ChildKeys {
        ei: take(enc_len),
        ai: take(integ_len),
        er: take(enc_len),
        ar: take(integ_len),
    })
}

/// Encrypt/decrypt one AEAD payload with a derived key block (key || salt).
pub(crate) fn aead_seal(
    encryption: Encryption,
    key_material: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let key_len = encryption.key_len();
    let salt_len = encryption.salt_len();
    if key_material.len() < key_len + salt_len || iv.len() != 8 {
        return Err(ProtocolError::Crypto(
            "invalid IKEv2 AEAD key material".into(),
        ));
    }
    let key = &key_material[..key_len];
    let mut nonce = [0u8; 12];
    nonce[..salt_len].copy_from_slice(&key_material[key_len..key_len + salt_len]);
    nonce[salt_len..].copy_from_slice(iv);
    let sealed = match encryption {
        Encryption::AesGcm128 => {
            let key: &[u8; 16] = key
                .try_into()
                .map_err(|_| ProtocolError::Crypto("invalid AES key".into()))?;
            Aes128Gcm::new(key).encrypt(&nonce, plaintext, aad)
        }
        Encryption::AesGcm256 => {
            let key: &[u8; 32] = key
                .try_into()
                .map_err(|_| ProtocolError::Crypto("invalid AES key".into()))?;
            Aes256Gcm::new(key).encrypt(&nonce, plaintext, aad)
        }
        Encryption::ChaCha20Poly1305 => {
            let key: &[u8; 32] = key
                .try_into()
                .map_err(|_| ProtocolError::Crypto("invalid ChaCha key".into()))?;
            ChaCha20Poly1305::new(key).encrypt(&nonce, plaintext, aad)
        }
        _ => {
            return Err(ProtocolError::Crypto(
                "aead_seal called for a non-AEAD cipher".into(),
            ));
        }
    }
    .map_err(|e| ProtocolError::Crypto(format!("IKEv2 AEAD encryption failed: {e}")))?;
    Ok(sealed)
}

pub(crate) fn aead_open(
    encryption: Encryption,
    key_material: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let key_len = encryption.key_len();
    let salt_len = encryption.salt_len();
    if key_material.len() < key_len + salt_len || iv.len() != 8 {
        return Err(ProtocolError::Crypto(
            "invalid IKEv2 AEAD key material".into(),
        ));
    }
    let key = &key_material[..key_len];
    let mut nonce = [0u8; 12];
    nonce[..salt_len].copy_from_slice(&key_material[key_len..key_len + salt_len]);
    nonce[salt_len..].copy_from_slice(iv);
    match encryption {
        Encryption::AesGcm128 => {
            let key: &[u8; 16] = key
                .try_into()
                .map_err(|_| ProtocolError::Crypto("invalid AES key".into()))?;
            Aes128Gcm::new(key).decrypt(&nonce, ciphertext, aad)
        }
        Encryption::AesGcm256 => {
            let key: &[u8; 32] = key
                .try_into()
                .map_err(|_| ProtocolError::Crypto("invalid AES key".into()))?;
            Aes256Gcm::new(key).decrypt(&nonce, ciphertext, aad)
        }
        Encryption::ChaCha20Poly1305 => {
            let key: &[u8; 32] = key
                .try_into()
                .map_err(|_| ProtocolError::Crypto("invalid ChaCha key".into()))?;
            ChaCha20Poly1305::new(key).decrypt(&nonce, ciphertext, aad)
        }
        _ => {
            return Err(ProtocolError::Crypto(
                "aead_open called for a non-AEAD cipher".into(),
            ));
        }
    }
    .map_err(|e| ProtocolError::Crypto(format!("IKEv2 AEAD decryption failed: {e}")))
}

/// CBC encryption without padding handling (caller supplies aligned blocks).
pub(crate) fn cbc_encrypt(
    encryption: Encryption,
    key: &[u8],
    iv: &[u8; 16],
    data: &mut [u8],
) -> Result<()> {
    if !matches!(encryption, Encryption::AesCbc128 | Encryption::AesCbc256) {
        return Err(ProtocolError::Crypto("not an AES-CBC cipher".into()));
    }
    Cbc::new(key)
        .map_err(|_| ProtocolError::Crypto("invalid AES-CBC key".into()))?
        .encrypt(iv, data)
        .map_err(|_| ProtocolError::Crypto("CBC input is not block aligned".into()))
}

pub(crate) fn cbc_decrypt(
    encryption: Encryption,
    key: &[u8],
    iv: &[u8; 16],
    data: &mut [u8],
) -> Result<()> {
    if !matches!(encryption, Encryption::AesCbc128 | Encryption::AesCbc256) {
        return Err(ProtocolError::Crypto("not an AES-CBC cipher".into()));
    }
    Cbc::new(key)
        .map_err(|_| ProtocolError::Crypto("invalid AES-CBC key".into()))?
        .decrypt(iv, data)
        .map_err(|_| ProtocolError::Crypto("CBC input is not block aligned".into()))
}

/// AES-CTR helper used by some ESP implementations (RFC 5930); kept private
/// to the crate for future transform profiles.
#[allow(dead_code)]
pub(crate) fn ctr_apply(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    let mut ctr = Ctr::new(key, iv).map_err(|_| ProtocolError::Crypto("invalid CTR key".into()))?;
    ctr.apply_keystream(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposal_round_trip_and_parse() {
        let suite = Suite {
            encryption: Encryption::AesGcm256,
            prf: Prf::HmacSha256,
            integrity: None,
            dh_group: Some(31),
        };
        let encoded = super::super::encode_sa(&[suite.ike_proposal(1)]).unwrap();
        let parsed = super::super::decode_sa(&encoded).unwrap();
        assert_eq!(Suite::from_proposal(&parsed[0], 1, true).unwrap(), suite);
        let cbc = Suite {
            encryption: Encryption::AesCbc128,
            prf: Prf::HmacSha256,
            integrity: Some(Integrity::HmacSha384_192),
            dh_group: Some(14),
        };
        let encoded = super::super::encode_sa(&[cbc.esp_proposal(1, 0x11223344)]).unwrap();
        let parsed = super::super::decode_sa(&encoded).unwrap();
        assert_eq!(parsed[0].spi, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(Suite::from_proposal(&parsed[0], 3, true).unwrap(), cbc);
    }

    #[test]
    fn prf_plus_lengths_and_aead_round_trip() {
        for prf in [Prf::HmacSha256, Prf::HmacSha384, Prf::HmacSha512] {
            assert_eq!(prf.mac(b"k", b"d").len(), prf.output_len());
            assert_eq!(prf.prf_plus(b"k", b"s", 100).unwrap().len(), 100);
        }
        for enc in [
            Encryption::AesGcm128,
            Encryption::AesGcm256,
            Encryption::ChaCha20Poly1305,
        ] {
            let material = vec![7u8; enc.key_material_len()];
            let iv = [9u8; 8];
            let sealed = aead_seal(enc, &material, &iv, b"payload", b"aad").unwrap();
            assert_eq!(
                aead_open(enc, &material, &iv, &sealed, b"aad").unwrap(),
                b"payload"
            );
            assert!(aead_open(enc, &material, &iv, &sealed, b"other").is_err());
        }
    }

    #[test]
    fn ike_and_child_key_derivation_shapes() {
        let suite = Suite {
            encryption: Encryption::AesGcm128,
            prf: Prf::HmacSha256,
            integrity: None,
            dh_group: Some(31),
        };
        let keys = derive_ike_keys(&suite, &[1; 32], &[2; 32], &[3; 32], 1, 2).unwrap();
        assert_eq!(keys.sk_d.len(), 32);
        assert!(keys.sk_ai.is_empty());
        assert_eq!(keys.sk_ei.len(), 20);
        assert_eq!(keys.sk_pi.len(), 32);
        let child = derive_child_keys(&suite, &keys.sk_d, &[1; 32], &[2; 32], None).unwrap();
        assert_eq!(child.ei.len(), 20);
        assert!(child.ai.is_empty());
        let cbc = Suite {
            encryption: Encryption::AesCbc128,
            prf: Prf::HmacSha256,
            integrity: Some(Integrity::HmacSha256_128),
            dh_group: None,
        };
        let keys = derive_ike_keys(&cbc, &[1; 32], &[2; 32], &[3; 32], 1, 2).unwrap();
        assert_eq!(keys.sk_ai.len(), 32);
        assert_eq!(keys.sk_ei.len(), 16);
        let child =
            derive_child_keys(&cbc, &keys.sk_d, &[1; 32], &[2; 32], Some(&[4; 32])).unwrap();
        assert_eq!(child.ei.len(), 16);
        assert_eq!(child.ai.len(), 32);
        assert_eq!(child.er.len(), 16);
        assert_eq!(child.ar.len(), 32);
        // Verify the RFC 7296 §2.17 order: ei | ai | er | ar.
        let mut seed = vec![4u8; 32];
        seed.extend_from_slice(&[1u8; 32]);
        seed.extend_from_slice(&[2u8; 32]);
        let material = cbc
            .prf
            .prf_plus(&keys.sk_d, &seed, 2 * 16 + 2 * 32)
            .unwrap();
        assert_eq!(child.ei, material[0..16]);
        assert_eq!(child.ai, material[16..48]);
        assert_eq!(child.er, material[48..64]);
        assert_eq!(child.ar, material[64..96]);
    }

    #[test]
    fn ike_rekey_derivation_binds_old_skd_and_new_dh_secret() {
        let suite = Suite {
            encryption: Encryption::AesGcm128,
            prf: Prf::HmacSha256,
            integrity: None,
            dh_group: Some(31),
        };
        let old_skd = [9u8; 32];
        let nonce_i = [1u8; 32];
        let nonce_r = [2u8; 32];
        let shared = [3u8; 32];
        let spi_i = 0x1122_3344_5566_7788u64;
        let spi_r = 0x99aa_bbcc_ddee_ff00u64;
        let keys = derive_ike_keys_rekey(
            Prf::HmacSha256,
            &suite,
            &old_skd,
            &nonce_i,
            &nonce_r,
            &shared,
            spi_i,
            spi_r,
        )
        .unwrap();
        let mut nonces = nonce_i.to_vec();
        nonces.extend_from_slice(&nonce_r);
        let mut skeyseed_input = shared.to_vec();
        skeyseed_input.extend_from_slice(&nonces);
        let skeyseed = Prf::HmacSha256.mac(&old_skd, &skeyseed_input);
        let mut seed = nonces;
        seed.extend_from_slice(&spi_i.to_be_bytes());
        seed.extend_from_slice(&spi_r.to_be_bytes());
        let material = suite
            .prf
            .prf_plus(&skeyseed, &seed, 32 + 2 * 20 + 2 * 32)
            .unwrap();
        assert_eq!(keys.sk_d, material[0..32]);
        assert_eq!(keys.sk_ei, material[32..52]);
        assert_eq!(keys.sk_er, material[52..72]);
        let other_shared = derive_ike_keys_rekey(
            Prf::HmacSha256,
            &suite,
            &old_skd,
            &nonce_i,
            &nonce_r,
            &[4u8; 32],
            spi_i,
            spi_r,
        )
        .unwrap();
        assert_ne!(keys, other_shared);
    }
}
