//! Noise XX client handshake for EasyTier secure mode:
//! `Noise_XX_25519_ChaChaPoly_SHA256` with prologue
//! `"easytier-peerconn-noise"`.
//!
//! Only the initiator side is needed by the outbound; the Noise transport
//! keys are not used because EasyTier derives datagram traffic keys from the
//! root key delivered in the encrypted message 2 payload.

use alloc::vec::Vec;

use crate::crypto::aead::{Aead, ChaCha20Poly1305};
use crate::crypto::dh::{public_key, x25519};
use crate::crypto::hash::Sha256;
use crate::crypto::kdf::Hkdf;
use crate::protocol::ProtocolError;
use crate::protocol::random::EntropySource;

const PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_ChaChaPoly_SHA256";

fn hash(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

fn dh(private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
    let shared = x25519(private, public);
    if shared.iter().all(|&b| b == 0) {
        return Err(ProtocolError::Crypto(
            "EasyTier Noise X25519 low-order public key".into(),
        ));
    }
    Ok(shared)
}

fn nonce_for(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Initiator state for the Noise XX handshake.
pub struct NoiseXxInitiator {
    h: [u8; 32],
    ck: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
    static_private: [u8; 32],
    static_public: [u8; 32],
    ephemeral_private: [u8; 32],
    ephemeral_public: [u8; 32],
    remote_ephemeral: [u8; 32],
    remote_static: [u8; 32],
}

impl NoiseXxInitiator {
    pub fn new(static_private: [u8; 32], prologue: &[u8]) -> Self {
        // Noise initializes h with the protocol name padded with zeros when
        // it is at most HASHLEN bytes, and hashed otherwise.
        let h = if PROTOCOL_NAME.len() <= 32 {
            let mut padded = [0u8; 32];
            padded[..PROTOCOL_NAME.len()].copy_from_slice(PROTOCOL_NAME);
            padded
        } else {
            hash(PROTOCOL_NAME)
        };
        let mut state = Self {
            h,
            ck: h,
            k: None,
            n: 0,
            static_public: public_key(&static_private),
            static_private,
            ephemeral_private: [0u8; 32],
            ephemeral_public: [0u8; 32],
            remote_ephemeral: [0u8; 32],
            remote_static: [0u8; 32],
        };
        state.mix_hash(prologue);
        state
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.h
    }

    pub fn remote_static(&self) -> [u8; 32] {
        self.remote_static
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = hash(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8]) -> Result<(), ProtocolError> {
        let mut out = [0u8; 64];
        Hkdf::<Sha256>::derive(Some(&self.ck), ikm, &[], &mut out)
            .map_err(|_| ProtocolError::Crypto("EasyTier Noise HKDF failed".into()))?;
        self.ck.copy_from_slice(&out[..32]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&out[32..]);
        self.k = Some(key);
        self.n = 0;
        Ok(())
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let Some(key) = self.k else {
            self.mix_hash(plaintext);
            return Ok(plaintext.to_vec());
        };
        let nonce = nonce_for(self.n);
        let ciphertext = ChaCha20Poly1305::new(&key)
            .encrypt(&nonce, plaintext, &self.h)
            .map_err(|_| ProtocolError::Crypto("EasyTier Noise encryption failed".into()))?;
        self.n += 1;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let Some(key) = self.k else {
            return Err(ProtocolError::Protocol(
                "EasyTier Noise received ciphertext without a key".into(),
            ));
        };
        let nonce = nonce_for(self.n);
        let plaintext = ChaCha20Poly1305::new(&key)
            .decrypt(&nonce, ciphertext, &self.h)
            .map_err(|_| ProtocolError::Crypto("EasyTier Noise decryption failed".into()))?;
        self.n += 1;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    /// Write handshake message 1 (`-> e` + payload).
    pub fn write_message1(&mut self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.write_message1_with_fill(payload, &mut |bytes| crate::protocol::random::fill(bytes))
    }

    /// Write handshake message 1 with caller-provided board entropy.
    pub fn write_message1_with_rng<R: EntropySource>(
        &mut self,
        payload: &[u8],
        random: &mut R,
    ) -> Result<Vec<u8>, ProtocolError> {
        self.write_message1_with_fill(payload, &mut |bytes| random.fill_bytes(bytes))
    }

    fn write_message1_with_fill(
        &mut self,
        payload: &[u8],
        fill: &mut impl FnMut(&mut [u8]) -> Result<(), ProtocolError>,
    ) -> Result<Vec<u8>, ProtocolError> {
        let mut ephemeral_private = [0u8; 32];
        fill(&mut ephemeral_private)?;
        let ephemeral_public = public_key(&ephemeral_private);
        self.ephemeral_private = ephemeral_private;
        self.ephemeral_public = ephemeral_public;
        let mut out = Vec::with_capacity(32 + payload.len() + 16);
        out.extend_from_slice(&ephemeral_public);
        self.mix_hash(&ephemeral_public);
        out.extend_from_slice(&self.encrypt_and_hash(payload)?);
        Ok(out)
    }

    /// Process handshake message 2 (`<- e, ee, s, es` + payload).
    pub fn read_message2(&mut self, message: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if message.len() < 32 + 32 + 16 + 16 {
            return Err(ProtocolError::Protocol(
                "EasyTier Noise message 2 is too short".into(),
            ));
        }
        let mut offset = 0;
        let mut remote_ephemeral = [0u8; 32];
        remote_ephemeral.copy_from_slice(&message[offset..offset + 32]);
        self.remote_ephemeral = remote_ephemeral;
        offset += 32;
        self.mix_hash(&remote_ephemeral);
        // ee
        let shared = dh(&self.ephemeral_private, &self.remote_ephemeral)?;
        self.mix_key(&shared)?;
        // s (encrypted static key, 32 + 16 tag)
        if message.len() < offset + 48 {
            return Err(ProtocolError::Protocol(
                "EasyTier Noise message 2 lacks responder static key".into(),
            ));
        }
        let static_plain = self.decrypt_and_hash(&message[offset..offset + 48])?;
        offset += 48;
        if static_plain.len() != 32 {
            return Err(ProtocolError::Protocol(
                "EasyTier Noise responder static key has invalid length".into(),
            ));
        }
        self.remote_static.copy_from_slice(&static_plain);
        // es
        let shared = dh(&self.ephemeral_private, &self.remote_static)?;
        self.mix_key(&shared)?;
        // payload
        self.decrypt_and_hash(&message[offset..])
    }

    /// Write handshake message 3 (`-> s, se` + payload).
    pub fn write_message3(&mut self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(48 + payload.len() + 16);
        let static_public = self.static_public;
        let encrypted_static = self.encrypt_and_hash(&static_public)?;
        out.extend_from_slice(&encrypted_static);
        // se
        let shared = dh(&self.static_private, &self.remote_ephemeral)?;
        self.mix_key(&shared)?;
        out.extend_from_slice(&self.encrypt_and_hash(payload)?);
        Ok(out)
    }
}
