//! EasyTier network-secret key derivation and packet payload encryption.
//!
//! EasyTier derives its AES-128-GCM key, 256-bit key and the 32-byte network
//! secret digest with SipHash-1-3 (the algorithm behind Rust's
//! `DefaultHasher::new()`), keyed with zero keys. The SipHash implementation
//! here is self-contained so the wire format does not depend on an
//! unspecified standard-library hash algorithm across releases.

use alloc::vec::Vec;

use crate::crypto::aead::{AeadInPlace, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use crate::protocol::ProtocolError;

/// Size of the standard AEAD trailer (`tag || nonce`).
pub const AEAD_TAIL_SIZE: usize = 16 + 12;

/// SipHash-1-3 with zero keys, matching Rust's `DefaultHasher::new()`.
#[derive(Clone)]
pub struct SipHasher13 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
    ntail: usize,
    length: usize,
}

impl Default for SipHasher13 {
    fn default() -> Self {
        Self::new()
    }
}

impl SipHasher13 {
    pub fn new() -> Self {
        let k0 = 0u64;
        let k1 = 0u64;
        Self {
            v0: k0 ^ 0x736f_6d65_7073_6575,
            v1: k1 ^ 0x646f_7261_6e64_6f6d,
            v2: k0 ^ 0x6c79_6765_6e65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            tail: 0,
            ntail: 0,
            length: 0,
        }
    }

    #[inline]
    fn round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        Self::round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        self.v0 ^= m;
    }

    pub fn write(&mut self, bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len());
        let mut data = bytes;
        if self.ntail > 0 {
            let want = 8 - self.ntail;
            let take = want.min(data.len());
            for (i, byte) in data[..take].iter().enumerate() {
                self.tail |= (*byte as u64) << ((self.ntail + i) * 8);
            }
            self.ntail += take;
            data = &data[take..];
            if self.ntail == 8 {
                let m = self.tail;
                self.tail = 0;
                self.ntail = 0;
                self.compress(m);
            }
        }
        while data.len() >= 8 {
            let m = u64::from_le_bytes(data[..8].try_into().unwrap());
            self.compress(m);
            data = &data[8..];
        }
        if !data.is_empty() {
            for (i, byte) in data.iter().enumerate() {
                self.tail |= (*byte as u64) << (i * 8);
            }
            self.ntail = data.len();
        }
    }

    pub fn finish(&self) -> u64 {
        let mut v0 = self.v0;
        let mut v1 = self.v1;
        let mut v2 = self.v2;
        let mut v3 = self.v3;
        let b = self.tail | ((self.length as u64) << 56);
        v3 ^= b;
        Self::round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= b;
        v2 ^= 0xff;
        for _ in 0..3 {
            Self::round(&mut v0, &mut v1, &mut v2, &mut v3);
        }
        v0 ^ v1 ^ v2 ^ v3
    }
}

/// Derive the 16-byte EasyTier network key (`derive_key_128`).
pub fn derive_key_128(secret: &str) -> [u8; 16] {
    let mut hasher = SipHasher13::new();
    hasher.write(secret.as_bytes());
    let mut key = [0u8; 16];
    key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key[0..8]);
    key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
    key
}

/// Derive the 32-byte EasyTier network key (`derive_key_256`).
pub fn derive_key_256(secret: &str) -> [u8; 32] {
    let mut hasher = SipHasher13::new();
    hasher.write(secret.as_bytes());
    hasher.write(b"easytier-256bit-key");
    let mut key = [0u8; 32];
    for i in 0..4 {
        let start = i * 8;
        let end = start + 8;
        hasher.write(&key[0..start]);
        hasher.write(&[i as u8]);
        key[start..end].copy_from_slice(&hasher.finish().to_be_bytes());
    }
    key
}

/// Derive the 32-byte network secret digest from `(network_name, secret)`.
pub fn network_secret_digest(network_name: &str, secret: &str) -> [u8; 32] {
    let mut hasher = SipHasher13::new();
    hasher.write(network_name.as_bytes());
    hasher.write(secret.as_bytes());
    let mut digest = [0u8; 32];
    for i in 0..4 {
        let start = i * 8;
        let end = start + 8;
        digest[start..end].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&digest[..end]);
    }
    digest
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionAlgorithm {
    AesGcm,
    Aes256Gcm,
    ChaCha20,
    Xor,
}

impl EncryptionAlgorithm {
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-gcm" | "aes128-gcm" | "aes-128-gcm" => Some(Self::AesGcm),
            "aes-256-gcm" | "aes256-gcm" => Some(Self::Aes256Gcm),
            "chacha20" | "chacha20-poly1305" | "chacha20poly1305" => Some(Self::ChaCha20),
            "xor" => Some(Self::Xor),
            _ => None,
        }
    }
}

/// Network packet cipher used by EasyTier when secure mode is off (default).
#[derive(Clone)]
pub struct PacketCipher {
    algorithm: EncryptionAlgorithm,
    key_128: [u8; 16],
    key_256: [u8; 32],
    enabled: bool,
}

impl PacketCipher {
    pub fn new(secret: &str, algorithm: EncryptionAlgorithm, enabled: bool) -> Self {
        Self {
            algorithm,
            key_128: derive_key_128(secret),
            key_256: derive_key_256(secret),
            enabled,
        }
    }

    /// Build a cipher from a 32-byte traffic key derived by secure mode
    /// (the first 16 bytes are used for AES-128-GCM).
    pub fn from_traffic_key(algorithm: EncryptionAlgorithm, key: [u8; 32]) -> Self {
        let mut key_128 = [0u8; 16];
        key_128.copy_from_slice(&key[..16]);
        Self {
            algorithm,
            key_128,
            key_256: key,
            enabled: true,
        }
    }

    fn xor(&self, data: &mut [u8]) {
        for (index, byte) in data.iter_mut().enumerate() {
            *byte ^= self.key_128[index % self.key_128.len()];
        }
    }

    /// Encrypt the payload in place when encryption is enabled and the packet
    /// is not already marked encrypted. Sets the ENCRYPTED header flag.
    pub fn encrypt(&self, flags: &mut u8, payload: &mut Vec<u8>) -> Result<(), ProtocolError> {
        if !self.enabled || *flags & super::proto::FLAG_ENCRYPTED != 0 {
            return Ok(());
        }
        match self.algorithm {
            EncryptionAlgorithm::Xor => {
                self.xor(payload);
            }
            _ => {
                let mut nonce = [0u8; 12];
                crate::protocol::random::fill(&mut nonce)?;
                let mut tag = [0u8; 16];
                let result = match self.algorithm {
                    EncryptionAlgorithm::AesGcm => Aes128Gcm::new(&self.key_128)
                        .encrypt_in_place_detached(&nonce, &[], payload, &mut tag),
                    EncryptionAlgorithm::Aes256Gcm => Aes256Gcm::new(&self.key_256)
                        .encrypt_in_place_detached(&nonce, &[], payload, &mut tag),
                    EncryptionAlgorithm::ChaCha20 => ChaCha20Poly1305::new(&self.key_256)
                        .encrypt_in_place_detached(&nonce, &[], payload, &mut tag),
                    EncryptionAlgorithm::Xor => {
                        return Err(ProtocolError::Protocol(
                            "EasyTier XOR branch reached in AEAD path".into(),
                        ));
                    }
                };
                result.map_err(|_| ProtocolError::Crypto("EasyTier encryption failed".into()))?;
                payload.extend_from_slice(&tag);
                payload.extend_from_slice(&nonce);
            }
        }
        *flags |= super::proto::FLAG_ENCRYPTED;
        Ok(())
    }

    /// Decrypt the payload in place when the ENCRYPTED flag is set.
    pub fn decrypt(&self, flags: &mut u8, payload: &mut Vec<u8>) -> Result<(), ProtocolError> {
        if *flags & super::proto::FLAG_ENCRYPTED == 0 {
            return Ok(());
        }
        if !self.enabled {
            return Err(ProtocolError::Crypto(
                "EasyTier packet is encrypted but encryption is disabled".into(),
            ));
        }
        match self.algorithm {
            EncryptionAlgorithm::Xor => {
                self.xor(payload);
            }
            _ => {
                if payload.len() < AEAD_TAIL_SIZE {
                    return Err(ProtocolError::Crypto(
                        "EasyTier encrypted payload is too short".into(),
                    ));
                }
                let tail = payload.len() - AEAD_TAIL_SIZE;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&payload[tail..tail + 16]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&payload[tail + 16..]);
                let body = &mut payload[..tail];
                let result = match self.algorithm {
                    EncryptionAlgorithm::AesGcm => Aes128Gcm::new(&self.key_128)
                        .decrypt_in_place_detached(&nonce, &[], body, &tag),
                    EncryptionAlgorithm::Aes256Gcm => Aes256Gcm::new(&self.key_256)
                        .decrypt_in_place_detached(&nonce, &[], body, &tag),
                    EncryptionAlgorithm::ChaCha20 => ChaCha20Poly1305::new(&self.key_256)
                        .decrypt_in_place_detached(&nonce, &[], body, &tag),
                    EncryptionAlgorithm::Xor => {
                        return Err(ProtocolError::Protocol(
                            "EasyTier XOR branch reached in AEAD path".into(),
                        ));
                    }
                };
                result.map_err(|_| ProtocolError::Crypto("EasyTier decryption failed".into()))?;
                payload.truncate(tail);
            }
        }
        *flags &= !super::proto::FLAG_ENCRYPTED;
        Ok(())
    }

    pub fn encrypt_with_nonce(
        &self,
        flags: &mut u8,
        payload: &mut Vec<u8>,
        nonce: [u8; 12],
    ) -> Result<(), ProtocolError> {
        if !self.enabled || *flags & super::proto::FLAG_ENCRYPTED != 0 {
            return Ok(());
        }
        if self.algorithm == EncryptionAlgorithm::Xor {
            return self.encrypt(flags, payload);
        }
        let mut tag = [0u8; 16];
        let result =
            match self.algorithm {
                EncryptionAlgorithm::AesGcm => Aes128Gcm::new(&self.key_128)
                    .encrypt_in_place_detached(&nonce, &[], payload, &mut tag),
                EncryptionAlgorithm::Aes256Gcm => Aes256Gcm::new(&self.key_256)
                    .encrypt_in_place_detached(&nonce, &[], payload, &mut tag),
                EncryptionAlgorithm::ChaCha20 => ChaCha20Poly1305::new(&self.key_256)
                    .encrypt_in_place_detached(&nonce, &[], payload, &mut tag),
                EncryptionAlgorithm::Xor => unreachable!(),
            };
        result.map_err(|_| ProtocolError::Crypto("EasyTier encryption failed".into()))?;
        payload.extend_from_slice(&tag);
        payload.extend_from_slice(&nonce);
        *flags |= super::proto::FLAG_ENCRYPTED;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    use std::hash::Hasher;

    #[cfg(feature = "std")]
    fn std_key_128(secret: &str) -> [u8; 16] {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        hasher.write(secret.as_bytes());
        let mut key = [0u8; 16];
        key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&key[0..8]);
        key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
        key
    }

    #[cfg(feature = "std")]
    #[test]
    fn siphash_and_key_derivation_match_std_default_hasher() {
        for secret in ["", "secret", "a longer network secret 123"] {
            assert_eq!(derive_key_128(secret), std_key_128(secret));
            let mut ours = SipHasher13::new();
            let mut std_hasher = std::collections::hash_map::DefaultHasher::new();
            for chunk in [secret.as_bytes(), b"tail", b"x"] {
                ours.write(chunk);
                std_hasher.write(chunk);
            }
            assert_eq!(ours.finish(), std_hasher.finish());
        }
        // Digest derived manually from std hasher.
        let mut std_hasher = std::collections::hash_map::DefaultHasher::new();
        std_hasher.write(b"mesh");
        std_hasher.write(b"pw");
        let mut digest = [0u8; 32];
        for i in 0..4 {
            let start = i * 8;
            let end = start + 8;
            digest[start..end].copy_from_slice(&std_hasher.finish().to_be_bytes());
            std_hasher.write(&digest[..end]);
        }
        assert_eq!(network_secret_digest("mesh", "pw"), digest);
    }

    #[test]
    fn aes_gcm_matches_reference_vector() {
        let mut cipher = PacketCipher::new("", EncryptionAlgorithm::AesGcm, true);
        cipher.key_128 = [0u8; 16];
        let mut flags = 0u8;
        let mut payload = vec![0u8; 16];
        cipher
            .encrypt_with_nonce(&mut flags, &mut payload, [0u8; 12])
            .unwrap();
        assert_eq!(flags, super::super::proto::FLAG_ENCRYPTED);
        assert_eq!(
            payload,
            vec![
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78, 0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2,
                0x12, 0x57, 0xbd, 0xdf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        cipher.decrypt(&mut flags, &mut payload).unwrap();
        assert_eq!(flags, 0);
        assert_eq!(payload, vec![0u8; 16]);
    }

    #[test]
    fn roundtrip_all_algorithms() {
        for algorithm in [
            EncryptionAlgorithm::AesGcm,
            EncryptionAlgorithm::Aes256Gcm,
            EncryptionAlgorithm::ChaCha20,
            EncryptionAlgorithm::Xor,
        ] {
            let cipher = PacketCipher::new("secret", algorithm, true);
            let message = b"easy tier payload";
            let mut flags = 0u8;
            let mut encrypted = message.to_vec();
            cipher.encrypt(&mut flags, &mut encrypted).unwrap();
            if algorithm == EncryptionAlgorithm::Xor {
                assert_eq!(flags, 1);
                assert_ne!(encrypted, message);
            } else {
                assert_eq!(flags, 1);
                assert_eq!(encrypted.len(), message.len() + AEAD_TAIL_SIZE);
            }
            cipher.decrypt(&mut flags, &mut encrypted).unwrap();
            assert_eq!(encrypted, message);
            assert_eq!(flags, 0);
        }
    }
}
